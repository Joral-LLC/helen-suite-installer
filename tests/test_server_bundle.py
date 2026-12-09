"""Tests for the Wave 3 Linux server bundle in server/.

Covers docker-compose.yml, .env.example and install-helen-server.sh, plus the
helen-server-<version>.tar.gz that installer/windows/build_release.py packs from them.

Standard library only. PyYAML is not required: the compose file is read by a strict parser for the
YAML subset it uses (block mappings and sequences, quoted and plain scalars, one-line flow
sequences; anchors, tags, block scalars and flow mappings are refused). When PyYAML or Docker
Compose happen to be installed they are used as extra cross-checks, never as a replacement.

Installer runs happen in a TemporaryDirectory against a copy of the bundle, with fake docker and
nvidia-smi programs, so no test touches the host's Docker, GPUs, systemd or server/.env. They need
bash (on Windows, the one that ships with Git); without it they fail rather than skip.

Owners and modes the tests cannot create without root (another user's folder, a group-writable
folder on Windows, where Git's bash reports every file as the current user's with mode 755) come
from a stat test double placed first on PATH. Its answers are fixed per path through FAKE_STAT;
every other path gets the real stat. Test doubles for ln and cat do the same for a file system
without hard links and for a short write. Directory links are junctions on Windows (bash sees them
as symbolic links; no privilege needed) and symbolic links elsewhere.
"""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any, Sequence

import support

BR = support.build_release()
SCAN = support.scanner()
SERVER = support.SERVER_DIR
COMPOSE_PATH = SERVER / "docker-compose.yml"
ENV_EXAMPLE_PATH = SERVER / ".env.example"
SCRIPT_PATH = SERVER / "install-helen-server.sh"
README_PATH = SERVER / "README.md"
BUNDLE_FILES = ("docker-compose.yml", ".env.example", "install-helen-server.sh", "README.md")
MANIFEST = json.loads((support.REPO_ROOT / "manifest.json").read_text(encoding="utf-8"))
RELEASE = MANIFEST["version"]
PROFILES: dict[str, list[str]] = MANIFEST["wave3Server"]["profiles"]
BASH = support.find_bash()

EXIT_USAGE = 1
EXIT_REFUSED = 2
PLACEHOLDER = "CHANGE_ME"
SECRET_KEY_RE = re.compile(r"_(TOKEN|SECRET|PASSWORD|PASSWD|KEY)$")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
VAR_RE = re.compile(r"\$\{(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?:(?P<op>:?[-?])(?P<arg>[^}]*))?\}")
ENV_LINE_RE = re.compile(r"(?P<key>[A-Z][A-Z0-9_]*)=(?P<value>[^\s\"'#]*)")
DOC_VAR_RE = re.compile(r"^#\s*(?P<key>HELEN_[A-Z0-9_]+)=", re.MULTILINE)
SCRIPT_VAR_RE = re.compile(r"\bHELEN_[A-Z0-9_]+\b")
PORT_RE = re.compile(r"\$\{HELEN_BIND_ADDRESS:-127\.0\.0\.1\}:\$\{(?P<var>HELEN_[A-Z_]+_PORT):-(?P<host>\d+)\}"
                     r":(?P<container>\d+)")
HEALTH_URL_RE = re.compile(r"http://127\.0\.0\.1:(?P<port>\d+)/healthz")
IPV4_RE = re.compile(r"(?<![\w.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\w.])")
FORBIDDEN_SERVICE_KEYS = ("privileged", "network_mode", "pid", "ipc", "cap_add", "devices", "env_file",
                          "volumes_from", "userns_mode", "extra_hosts", "secrets", "build")
SYSTEM_UNIT_DIR = "/etc/systemd/system"
ROOT_INSTALL_DIR = "/opt/helen/server"
ROOT_DATA_DIR = "/var/lib/helen/server"
ROOT_SSH_DIR = "/etc/helen/ssh"
SSH_MOUNT = {"type": "bind", "source": "${HELEN_SSH_AUTH_DIR:?set HELEN_SSH_AUTH_DIR in .env}",
             "target": ROOT_SSH_DIR, "read_only": True, "bind": {"create_host_path": False}}
ENV_BIN = "/usr/bin/env"
UNIT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
STAGE_PREFIX = ".helen-stage."
OTHER_UID = "4242"
COMPOSE_PROJECT = "helen-server"
PROJECT_FLAG = f"--project-name {COMPOSE_PROJECT}"


# ---------------------------------------------------------------------------
# A strict parser for the YAML subset docker-compose.yml uses
# ---------------------------------------------------------------------------

class YamlSubsetError(ValueError):
    """The text is outside the supported YAML subset or is malformed."""


_KEY_RE = re.compile(r"(?P<key>[A-Za-z0-9_.-]+):(?: (?P<rest>.*))?")
_INT_RE = re.compile(r"[-+]?[0-9]+")
_UNSUPPORTED_START = "{}[],&*!|>%@`"


def _strip_comment(line: str) -> str:
    in_single = in_double = escaped = False
    for index, char in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_double = False
        elif in_single:
            if char == "'":
                in_single = False
        elif char == '"':
            in_double = True
        elif char == "'":
            in_single = True
        elif char == "#" and (index == 0 or line[index - 1] == " "):
            return line[:index]
    return line


def _is_item(text: str) -> bool:
    return text == "-" or text.startswith("- ")


def _scalar(text: str, number: int) -> Any:
    if not text:
        raise YamlSubsetError(f"line {number}: empty value")
    if text[0] == '"':
        if len(text) < 2 or text[-1] != '"':
            raise YamlSubsetError(f"line {number}: unterminated double-quoted string")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise YamlSubsetError(f"line {number}: bad double-quoted string ({exc})") from exc
    if text[0] == "'":
        inner = text[1:-1]
        if len(text) < 2 or text[-1] != "'" or "'" in inner.replace("''", ""):
            raise YamlSubsetError(f"line {number}: bad single-quoted string")
        return inner.replace("''", "'")
    if text[0] in _UNSUPPORTED_START:
        raise YamlSubsetError(f"line {number}: unsupported YAML syntax {text!r}")
    if ": " in text or text.endswith(":") or '"' in text or "'" in text:
        raise YamlSubsetError(f"line {number}: ambiguous plain scalar {text!r}; quote it")
    if text in ("true", "false"):
        return text == "true"
    if text in ("null", "~"):
        return None
    if _INT_RE.fullmatch(text):
        return int(text)
    return text


def _flow_items(inner: str, number: int) -> list[str]:
    items: list[str] = []
    current: list[str] = []
    quote = ""
    for char in inner:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
            current.append(char)
        elif char in "[]{}":
            raise YamlSubsetError(f"line {number}: nested flow collections are not supported")
        elif char == ",":
            items.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if quote:
        raise YamlSubsetError(f"line {number}: unterminated string in flow sequence")
    items.append("".join(current).strip())
    return items


def _value(text: str, number: int) -> Any:
    if text.startswith("["):
        if not text.endswith("]"):
            raise YamlSubsetError(f"line {number}: flow sequence must end on the same line")
        inner = text[1:-1].strip()
        return [] if not inner else [_scalar(item, number) for item in _flow_items(inner, number)]
    return _scalar(text, number)


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines: list[list[Any]] = []
        for number, raw in enumerate(text.split("\n"), 1):
            if "\r" in raw or "\t" in raw:
                raise YamlSubsetError(f"line {number}: carriage returns and tabs are not allowed")
            body = _strip_comment(raw).rstrip(" ")
            stripped = body.lstrip(" ")
            if not stripped:
                continue
            if stripped in ("---", "..."):
                raise YamlSubsetError(f"line {number}: document markers are not supported")
            self.lines.append([number, len(body) - len(stripped), stripped])
        self.pos = 0

    def parse(self) -> Any:
        if not self.lines:
            return None
        value = self.block(self.lines[0][1])
        if self.pos != len(self.lines):
            raise YamlSubsetError(f"line {self.lines[self.pos][0]}: unexpected content")
        return value

    def block(self, indent: int) -> Any:
        number, ind, text = self.lines[self.pos]
        if ind != indent:
            raise YamlSubsetError(f"line {number}: bad indentation")
        return self.sequence(indent) if _is_item(text) else self.mapping(indent)

    def nested(self, indent: int, allow_same_indent_items: bool) -> Any:
        if self.pos < len(self.lines):
            _, ind, text = self.lines[self.pos]
            if ind > indent:
                return self.block(ind)
            if allow_same_indent_items and ind == indent and _is_item(text):
                return self.sequence(indent)
        return None

    def mapping(self, indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while self.pos < len(self.lines):
            number, ind, text = self.lines[self.pos]
            if ind < indent:
                break
            if ind > indent:
                raise YamlSubsetError(f"line {number}: unexpected indentation")
            match = _KEY_RE.fullmatch(text)
            if match is None:
                raise YamlSubsetError(f"line {number}: expected 'key: value', got {text!r}")
            key, rest = match.group("key"), match.group("rest")
            if key in result:
                raise YamlSubsetError(f"line {number}: duplicate key {key!r}")
            self.pos += 1
            if rest is None or not rest.strip():
                result[key] = self.nested(indent, allow_same_indent_items=True)
            else:
                result[key] = _value(rest.strip(), number)
        return result

    def sequence(self, indent: int) -> list[Any]:
        result: list[Any] = []
        while self.pos < len(self.lines):
            number, ind, text = self.lines[self.pos]
            if ind < indent or (ind == indent and not _is_item(text)):
                break
            if ind > indent:
                raise YamlSubsetError(f"line {number}: unexpected indentation")
            item = text[1:].lstrip(" ")
            if not item:
                self.pos += 1
                result.append(self.nested(indent, allow_same_indent_items=False))
            elif _KEY_RE.fullmatch(item):
                offset = len(text) - len(item)
                self.lines[self.pos] = [number, indent + offset, item]
                result.append(self.mapping(indent + offset))
            else:
                result.append(_value(item, number))
                self.pos += 1
        return result


def parse_yaml_subset(text: str) -> Any:
    return _Parser(text).parse()


# ---------------------------------------------------------------------------
# Shared readers
# ---------------------------------------------------------------------------

def compose_text() -> str:
    return COMPOSE_PATH.read_bytes().decode("utf-8")


def compose_doc() -> dict[str, Any]:
    return parse_yaml_subset(compose_text())


def env_example() -> dict[str, str]:
    """Active KEY=VALUE settings of .env.example, in file order."""
    pairs: dict[str, str] = {}
    for line in ENV_EXAMPLE_PATH.read_bytes().decode("utf-8").split("\n"):
        if not line or line.startswith("#"):
            continue
        match = ENV_LINE_RE.fullmatch(line)
        if match is None:
            raise AssertionError(f".env.example line is not KEY=VALUE: {line!r}")
        if match.group("key") in pairs:
            raise AssertionError(f".env.example sets {match.group('key')} twice")
        pairs[match.group("key")] = match.group("value")
    return pairs


def documented_overrides() -> set[str]:
    return set(DOC_VAR_RE.findall(ENV_EXAMPLE_PATH.read_text(encoding="utf-8")))


def compose_vars() -> dict[str, list[tuple[str, str]]]:
    """Variable name -> [(operator, argument)] for every ${...} reference."""
    found: dict[str, list[tuple[str, str]]] = {}
    for match in VAR_RE.finditer(compose_text()):
        found.setdefault(match.group("name"), []).append((match.group("op") or "", match.group("arg") or ""))
    return found


def script_text() -> str:
    return SCRIPT_PATH.read_bytes().decode("utf-8")


def script_vars() -> set[str]:
    return set(SCRIPT_VAR_RE.findall(script_text()))


def script_dirs(name: str) -> list[str]:
    match = re.search(rf"^readonly {name}=\((?P<items>[^)]*)\)$", script_text(), re.MULTILINE)
    if match is None:
        raise AssertionError(f"install-helen-server.sh does not define {name}")
    return match.group("items").split()


def volume_folder(doc: dict[str, Any], volume: str) -> str:
    device = doc["volumes"][volume]["driver_opts"]["device"]
    return device.rsplit("/", 1)[1]


def profile_folders(doc: dict[str, Any], profile: str) -> list[str]:
    """Data folders of the profile's named volumes (the read-only SSH key bind is not one)."""
    folders: list[str] = []
    for name in PROFILES[profile]:
        for mount in doc["services"][name]["volumes"]:
            if isinstance(mount, str):
                folders.append(volume_folder(doc, mount.split(":", 1)[0]))
    return folders


def script_env_line_re() -> re.Pattern[str]:
    match = re.search(r"^readonly env_line_re='(?P<re>[^']+)'$", script_text(), re.MULTILINE)
    if match is None:
        raise AssertionError("install-helen-server.sh does not define env_line_re")
    return re.compile(match.group("re"))


def docker_compose_available() -> bool:
    docker = shutil.which("docker")
    if docker is None:
        return False
    try:
        proc = subprocess.run([docker, "compose", "version", "--short"], capture_output=True, text=True,
                              timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and proc.stdout.strip().lstrip("v").split(".")[0].isdigit()


def is_unset(value: str) -> bool:
    """Empty or a legacy CHANGE_ME placeholder: the values the installer refuses in an env file."""
    return not value or value.startswith(PLACEHOLDER)


def filled_env(**overrides: str) -> str:
    """.env text built from .env.example with every empty value filled in."""
    lines = []
    for key, value in env_example().items():
        if key in overrides:
            value = overrides[key]
        elif key == "HELEN_DATA_DIR":
            value = "/srv/helen-test"
        elif is_unset(value):
            value = secrets.token_hex(32)
        lines.append(f"{key}={value}")
    return "\n".join(lines) + "\n"


def profile_images(profile: str, prefix: str = "localhost/helen", tag: str = RELEASE) -> list[str]:
    names = PROFILES["core"] + (PROFILES["gpu"] if profile == "gpu" else [])
    return [f"{prefix}/{name}:{tag}" for name in names]


def make_dir_link(target: Path, link: Path) -> None:
    """A Windows junction (needs no privilege) or a POSIX symbolic link."""
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def remove_link(link: Path) -> None:
    if not os.path.lexists(link):
        return
    if os.name == "nt":
        os.rmdir(link)
    else:
        os.unlink(link)


def _chain_is_trusted(path: Path) -> bool:
    uid = os.getuid()  # POSIX only; callers check os.name first
    for part in (path, *path.parents):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid not in (0, uid) or info.st_mode & 0o022:
            return False
    return True


def installer_temp_base() -> str | None:
    """Parent for the per-test folders.

    --install-systemd refuses any path with a group- or world-writable folder above it, and on most
    Linux hosts the default temporary folder is /tmp (mode 1777). There the tests use the first of
    the temporary folder and the home folder whose whole parent chain passes the same rule. On
    Windows, Git's bash reports every folder as the current user's with mode 755, so the default is
    kept.
    """
    if os.name == "nt":
        return None
    for candidate in (Path(tempfile.gettempdir()), Path.home()):
        real = Path(os.path.realpath(candidate))
        if _chain_is_trusted(real):
            return str(real)
    raise AssertionError("no temporary folder whose parent chain is owned by root or by you and is not group- or "
                         "world-writable; point TMPDIR at one")


# ---------------------------------------------------------------------------
# Fake docker / nvidia-smi for installer runs
# ---------------------------------------------------------------------------

# Every call is logged to $FAKE_DOCKER_LOG, and every HELEN_* or COMPOSE_* variable the call can see,
# and every Docker client variable that picks the Docker Engine (DOCKER_HOST, DOCKER_CONTEXT,
# DOCKER_TLS_VERIFY, DOCKER_CERT_PATH), to $FAKE_DOCKER_LOG.env. "compose ... config --images" lists
# the profile's images from the env
# file's HELEN_IMAGE_PREFIX and HELEN_IMAGE_TAG; "image inspect" finds the names in FAKE_IMAGES
# ("all" by default, "none", or a space-separated list). FAKE_CREATE_ON_CONFIG names a file that the
# first compose project call creates, to play another program racing the installer, and every
# compose project call copies FAKE_SWAP_SRC over FAKE_SWAP_DEST when both are set. The DOCKER_CONFIG
# each call sees is logged to $FAKE_DOCKER_LOG.config ("<unset>" when it has none).
FAKE_DOCKER = """#!/usr/bin/env bash
printf '%s\\n' "$*" >>"$FAKE_DOCKER_LOG"
env | grep -E '^(HELEN_|COMPOSE_|DOCKER_(HOST|CONTEXT|TLS_VERIFY|CERT_PATH)=)' >>"$FAKE_DOCKER_LOG.env" || true
printf '%s\\n' "${DOCKER_CONFIG-<unset>}" >>"$FAKE_DOCKER_LOG.config"
case "${1:-}" in
  version)
    if [ "${FAKE_DOCKER_DAEMON:-up}" != up ]; then
      echo "Cannot connect to the Docker daemon" >&2
      exit 1
    fi
    echo "27.3.1"
    ;;
  info)
    if [ "${FAKE_DOCKER_NVIDIA:-0}" = 1 ]; then
      echo '{"nvidia":{"path":"nvidia-container-runtime"},"runc":{"path":"runc"}}'
    else
      echo '{"runc":{"path":"runc"}}'
    fi
    ;;
  compose)
    if [ "${2:-}" = version ]; then
      if [ "${FAKE_COMPOSE_VERSION:-v2.29.7}" = missing ]; then
        echo "docker: 'compose' is not a docker command." >&2
        exit 1
      fi
      echo "${FAKE_COMPOSE_VERSION:-v2.29.7}"
      exit 0
    fi
    if [ -n "${FAKE_CREATE_ON_CONFIG:-}" ] && [ ! -e "$FAKE_CREATE_ON_CONFIG" ]; then
      printf 'INTRUDER=1\\n' >"$FAKE_CREATE_ON_CONFIG"
    fi
    if [ -n "${FAKE_SWAP_SRC:-}" ] && [ -n "${FAKE_SWAP_DEST:-}" ]; then
      cp -- "$FAKE_SWAP_SRC" "$FAKE_SWAP_DEST"
    fi
    if [ "${FAKE_COMPOSE_CONFIG:-ok}" != ok ]; then
      echo "invalid compose project" >&2
      exit 15
    fi
    env_file=""
    profiles=""
    images=0
    prev=""
    for arg in "$@"; do
      case "$prev" in
        --env-file) env_file="$arg" ;;
        --profile) profiles="$profiles $arg" ;;
      esac
      if [ "$arg" = --images ]; then
        images=1
      fi
      prev="$arg"
    done
    if [ "$images" = 1 ]; then
      if [ "${FAKE_COMPOSE_IMAGES:-ok}" != ok ]; then
        echo "unknown flag: --images" >&2
        exit 16
      fi
      prefix="$(sed -n 's/^HELEN_IMAGE_PREFIX=//p' "$env_file" | tail -n 1)"
      tag="$(sed -n 's/^HELEN_IMAGE_TAG=//p' "$env_file" | tail -n 1)"
      services="@CORE@"
      case "$profiles" in
        *gpu*) services="$services @GPU@" ;;
      esac
      for service in $services; do
        echo "$prefix/$service:$tag"
      done
    fi
    ;;
  image)
    for image in "$@"; do
      :
    done
    case " ${FAKE_IMAGES:-all} " in
      " all ") ;;
      *" $image "*) ;;
      *)
        echo "Error: No such image: $image" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    exit 3
    ;;
esac
""".replace("@CORE@", " ".join(PROFILES["core"])).replace("@GPU@", " ".join(PROFILES["gpu"]))

# stat test double: "uid gid mode" from FAKE_STAT ("PATH=uid gid mode;PATH=...") for the paths it
# lists, the real stat for everything else.
FAKE_STAT = """#!/usr/bin/env bash
if [ "$#" -eq 4 ] && [ "$1" = -c ] && [ "$2" = '%u %g %a' ] && [ "$3" = -- ]; then
  IFS=';'
  for entry in ${FAKE_STAT:-}; do
    if [ "${entry%%=*}" = "$4" ]; then
      printf '%s\\n' "${entry#*=}"
      exit 0
    fi
  done
fi
exec /usr/bin/stat "$@"
"""

# ln test double: a file system that cannot make hard links.
FAKE_LN = """#!/usr/bin/env bash
echo "ln: failed to create hard link: Operation not permitted" >&2
exit 1
"""

# cat test double: copying the new settings stops after 40 bytes and still reports success, as a
# full disk can. Every other file is copied in full.
FAKE_CAT = """#!/usr/bin/env bash
for last in "$@"; do
  :
done
case "$last" in
  */new-settings.env)
    head -c 40 -- "$last"
    exit 0
    ;;
esac
exec /usr/bin/cat "$@"
"""

SHIMS = {"stat": FAKE_STAT, "ln": FAKE_LN, "cat": FAKE_CAT}

# Lists FAKE_GPU_COUNT GPUs (default 1). When FAKE_SMI_LOG is set, every run is logged there, so a
# test can prove that an untrusted nvidia-smi never ran.
FAKE_NVIDIA_SMI = """#!/usr/bin/env bash
if [ -n "${FAKE_SMI_LOG:-}" ]; then
  printf '%s\\n' "$*" >>"$FAKE_SMI_LOG"
fi
count="${FAKE_GPU_COUNT:-1}"
i=0
while [ "$i" -lt "$count" ]; do
  echo "GPU $i: Example Accelerator"
  i=$((i + 1))
done
"""

FAKE_HOOK = "#!/usr/bin/env bash\nexit 0\n"

# For the README key check: sudo runs the command as given, reading $FAKE_ENV_FILE in place of the
# root install's env file.
FAKE_SUDO = """#!/usr/bin/env bash
args=()
for arg in "$@"; do
  if [ "$arg" = /opt/helen/server/.env ]; then
    arg="$FAKE_ENV_FILE"
  fi
  args+=("$arg")
done
exec "${args[@]}"
"""

# ssh-keygen -lf - that reads exactly one line and accepts it only when it looks like an ed25519
# public key, so the README check is proven to send each key line on its own.
FAKE_SSH_KEYGEN = """#!/usr/bin/env bash
if [ "$*" != "-lf -" ]; then
  echo "unexpected arguments: $*" >&2
  exit 64
fi
lines=0
key=""
while IFS= read -r line; do
  lines=$((lines + 1))
  key="$line"
done
case "$lines:$key" in
  "1:ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"*)
    set -- $key
    echo "256 SHA256:fake-$2 $3 (ED25519)"
    exit 0
    ;;
esac
echo "(stdin) is not a public key file." >&2
exit 255
"""

# Stands in for the Docker Compose plugin file that the installer checks (HELEN_DOCKER_COMPOSE_PLUGIN).
# The fake docker answers "compose" itself, so this file is checked but never run.
FAKE_COMPOSE_PLUGIN = "#!/usr/bin/env bash\nexit 0\n"


def write_program(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o755)


_BASH_PATHS: dict[str, str] = {}


def bash_path(path: Path) -> str:
    """The path as bash sees it (MSYS form on Windows)."""
    if os.name != "nt":
        return str(path)
    key = str(path)
    if key not in _BASH_PATHS:
        if BASH is None:
            raise AssertionError("bash is required")
        proc = subprocess.run([BASH, "-c", 'cygpath -u "$1"', "bash", key], capture_output=True, text=True,
                              timeout=60, check=False)
        if proc.returncode != 0 or not proc.stdout.strip().startswith("/"):
            raise AssertionError(f"cygpath failed for {key}: {proc.stderr}")
        _BASH_PATHS[key] = proc.stdout.strip()
    return _BASH_PATHS[key]


_IDS: list[str] = []


def bash_ids() -> tuple[str, str]:
    """(uid, gid) as the installer sees them."""
    if not _IDS:
        proc = subprocess.run([BASH or "bash", "-c", "id -u; id -g"], capture_output=True, text=True, timeout=60,
                              check=True)
        _IDS.extend(proc.stdout.split())
    return _IDS[0], _IDS[1]


def tree_snapshot(root: Path, skip: set[str]) -> dict[str, bytes | None]:
    snap: dict[str, bytes | None] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if rel in skip:
            continue
        snap[rel] = None if path.is_dir() else path.read_bytes()
    return snap


# ---------------------------------------------------------------------------
# The YAML subset parser itself
# ---------------------------------------------------------------------------

class YamlSubsetParserTests(unittest.TestCase):
    def test_parses_the_shapes_compose_uses(self):
        text = (
            "name: demo  # trailing comment\n"
            "services:\n"
            "  app:\n"
            "    image: \"x/y:${TAG:?set it}\"\n"
            "    ports:\n"
            "      - \"127.0.0.1:80:80\"\n"
            "    read_only: true\n"
            "    retries: 3\n"
            "    test: [\"CMD\", 'curl', plain]\n"
            "    devices:\n"
            "      - driver: nvidia\n"
            "        count: all\n"
            "        capabilities: [\"gpu\"]\n"
            "    list:\n"
            "    - a\n"
            "    - b\n"
            "    empty:\n"
        )
        self.assertEqual(parse_yaml_subset(text), {
            "name": "demo",
            "services": {"app": {
                "image": "x/y:${TAG:?set it}", "ports": ["127.0.0.1:80:80"], "read_only": True, "retries": 3,
                "test": ["CMD", "curl", "plain"],
                "devices": [{"driver": "nvidia", "count": "all", "capabilities": ["gpu"]}],
                "list": ["a", "b"], "empty": None,
            }},
        })

    def test_refuses_what_it_does_not_understand(self):
        bad = {
            "anchor": "key: &x 1\n",
            "alias": "key: *x\n",
            "merge": "key:\n  <<: *x\n",
            "tag": "key: !!str 1\n",
            "block scalar": "key: |\n  text\n",
            "flow mapping": "key: {child: 1}\n",
            "nested flow": "key: [[1]]\n",
            "duplicate key": "key: 1\nkey: 2\n",
            "tab": "key:\n\tchild: 1\n",
            "carriage return": "key: 1\r\n",
            "bad indent": "key:\n    child: 1\n  other: 2\n",
            "ambiguous scalar": "key: child: 1\n",
            "unterminated": "key: \"x\n",
            "document marker": "---\nkey: 1\n",
            "item in mapping": "key: 1\n- item\n",
        }
        for label, text in bad.items():
            with self.subTest(label):
                with self.assertRaises(YamlSubsetError):
                    parse_yaml_subset(text)


# ---------------------------------------------------------------------------
# docker-compose.yml
# ---------------------------------------------------------------------------

class ComposeFileTests(unittest.TestCase):
    doc: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = compose_doc()

    def services(self, profile: str | None = None) -> dict[str, dict[str, Any]]:
        names = PROFILES[profile] if profile else PROFILES["core"] + PROFILES["gpu"]
        return {name: self.doc["services"][name] for name in names}

    def test_file_is_clean_lf_text_without_tabs(self):
        raw = COMPOSE_PATH.read_bytes()
        self.assertNotIn(b"\r", raw)
        self.assertNotIn(b"\t", raw)
        self.assertTrue(raw.endswith(b"\n"))
        raw.decode("ascii")

    def test_parses_as_compose_v2_with_only_known_top_level_keys(self):
        self.assertIsInstance(self.doc, dict)
        self.assertEqual(set(self.doc), {"name", "services", "volumes"})
        self.assertNotIn("version", self.doc, "Compose v2 files do not carry the obsolete version key")
        self.assertEqual(self.doc["name"], "helen-server")

    def test_matches_pyyaml_when_it_is_installed(self):
        try:
            yaml = importlib.import_module("yaml")  # optional; untyped third-party module
        except ImportError:
            yaml = None
        if yaml is not None:  # an extra cross-check only; the subset parser is the gate
            self.assertEqual(yaml.safe_load(compose_text()), self.doc)

    def test_docker_compose_accepts_both_profiles_when_docker_is_installed(self):
        if not docker_compose_available():
            return  # an extra cross-check only; the structural tests below are the gate
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / "test.env"
            env.write_text(filled_env(), encoding="utf-8", newline="\n")
            for profiles in (["core"], ["core", "gpu"]):
                args = ["docker", "compose", "--env-file", str(env), "-f", str(COMPOSE_PATH)]
                for profile in profiles:
                    args += ["--profile", profile]
                proc = subprocess.run(args + ["config", "--quiet"], capture_output=True, text=True, timeout=120,
                                      check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            missing = "".join(line + "\n" for line in filled_env().splitlines()
                              if not line.startswith("HELEN_MCP_GATEWAY_TOKEN="))
            env.write_text(missing, encoding="utf-8", newline="\n")
            proc = subprocess.run(["docker", "compose", "--env-file", str(env), "-f", str(COMPOSE_PATH),
                                   "--profile", "core", "config", "--quiet"], capture_output=True, text=True,
                                  timeout=120, check=False)
            self.assertNotEqual(proc.returncode, 0, "a missing secret must stop docker compose")
            proc = subprocess.run(["docker", "compose", "--env-file", str(ENV_EXAMPLE_PATH), "-f", str(COMPOSE_PATH),
                                   "--profile", "core", "config", "--quiet"], capture_output=True, text=True,
                                  timeout=120, check=False)
            self.assertNotEqual(proc.returncode, 0, "an unedited copy of .env.example must stop docker compose")

    def test_profiles_split_four_core_and_three_gpu_services_as_in_the_manifest(self):
        self.assertEqual(len(PROFILES["core"]), 4)
        self.assertEqual(len(PROFILES["gpu"]), 3)
        self.assertEqual(list(self.doc["services"]), PROFILES["core"] + PROFILES["gpu"])
        for profile in ("core", "gpu"):
            for name, service in self.services(profile).items():
                with self.subTest(service=name):
                    self.assertEqual(service.get("profiles"), [profile])

    def test_every_service_is_hardened_and_runs_as_non_root(self):
        for name, service in self.services().items():
            with self.subTest(service=name):
                self.assertEqual(service["image"], "${HELEN_IMAGE_PREFIX:-localhost/helen}/" + name
                                 + ":${HELEN_IMAGE_TAG:?set HELEN_IMAGE_TAG in .env}")
                self.assertEqual(service["restart"], "unless-stopped")
                self.assertIs(service["init"], True)
                self.assertEqual(service["user"], "${HELEN_UID:-10001}:${HELEN_GID:-10001}")
                self.assertIs(service["read_only"], True)
                self.assertEqual(service["cap_drop"], ["ALL"])
                self.assertIn("no-new-privileges:true", service["security_opt"])
                self.assertEqual(service["tmpfs"], ["/tmp"])
                for key in FORBIDDEN_SERVICE_KEYS:
                    self.assertNotIn(key, service)
                logging = service["logging"]
                self.assertEqual(logging["driver"], "json-file")
                self.assertEqual(set(logging["options"]), {"max-size", "max-file"})

    def test_every_service_has_a_healthcheck_on_its_own_port(self):
        for name, service in self.services().items():
            with self.subTest(service=name):
                check = service["healthcheck"]
                self.assertEqual(check["test"][0], "CMD")
                self.assertIn("--fail", check["test"])
                url = HEALTH_URL_RE.fullmatch(check["test"][-1])
                self.assertIsNotNone(url, check["test"])
                for key in ("interval", "timeout", "start_period"):
                    self.assertRegex(check[key], r"^\d+s$")
                self.assertIsInstance(check["retries"], int)
                self.assertGreaterEqual(check["retries"], 1)
                container_ports = {PORT_RE.fullmatch(p).group("container") for p in service["ports"]}
                if name == "mnemonic-git-hub":  # SSH is published; health is on an internal port
                    self.assertEqual(url.group("port"), "8081")
                    self.assertNotIn("8081", container_ports)
                else:
                    self.assertIn(url.group("port"), container_ports)

    def test_ports_bind_only_to_the_configurable_loopback_default(self):
        seen: set[str] = set()
        for name, service in self.services().items():
            with self.subTest(service=name):
                self.assertTrue(service["ports"])
                for port in service["ports"]:
                    match = PORT_RE.fullmatch(port)
                    self.assertIsNotNone(match, f"{port!r} must bind to ${{HELEN_BIND_ADDRESS}}")
                    self.assertEqual(match.group("host"), match.group("container"))
                    self.assertNotIn(match.group("var"), seen)
                    seen.add(match.group("var"))
        self.assertEqual(env_example()["HELEN_BIND_ADDRESS"], "127.0.0.1")

    def test_services_use_only_their_own_named_volumes(self):
        used: list[str] = []
        for name, service in self.services().items():
            with self.subTest(service=name):
                for mount in service["volumes"]:
                    if isinstance(mount, dict):  # the SSH key folder, checked in the next test
                        self.assertEqual((name, mount), ("mnemonic-git-hub", SSH_MOUNT))
                        continue
                    source, target = mount.split(":", 1)
                    self.assertIn(source, self.doc["volumes"], f"{mount!r} must use a named volume")
                    self.assertEqual(target, "/data")
                    self.assertFalse(source.startswith(("/", ".", "~", "$")))
                    self.assertNotIn("docker.sock", mount)
                    used.append(source)
        self.assertEqual(sorted(used), sorted(self.doc["volumes"]), "every volume is used by exactly one service")

    def test_ssh_keys_come_from_a_read_only_folder_outside_the_data_dir(self):
        """authorized_keys must not sit in the container-writable data dir (R3b #6)."""
        mounts = self.doc["services"]["mnemonic-git-hub"]["volumes"]
        self.assertEqual(mounts, ["mnemonic-git-data:/data", SSH_MOUNT])
        self.assertNotIn("HELEN_DATA_DIR", SSH_MOUNT["source"])
        self.assertEqual(env_example()["HELEN_SSH_AUTH_DIR"], ROOT_SSH_DIR)
        self.assertIn("HELEN_SSH_AUTH_DIR", compose_vars())
        for name, service in self.services().items():
            if name != "mnemonic-git-hub":
                with self.subTest(service=name):
                    self.assertTrue(all(isinstance(mount, str) for mount in service["volumes"]))

    def test_named_volumes_are_bind_backed_folders_under_the_data_dir(self):
        folders = []
        for name, volume in self.doc["volumes"].items():
            with self.subTest(volume=name):
                self.assertEqual(volume["driver"], "local")
                opts = volume["driver_opts"]
                self.assertEqual(opts["type"], "none")
                self.assertEqual(opts["o"], "bind")
                self.assertRegex(opts["device"], r"^\$\{HELEN_DATA_DIR:\?[^}]+\}/[a-z][a-z-]+$")
                folders.append(volume_folder(self.doc, name))
        self.assertEqual(len(folders), len(set(folders)))

    def test_installer_creates_the_same_folders_as_the_volumes(self):
        self.assertEqual(sorted(script_dirs("core_dirs")), sorted(profile_folders(self.doc, "core")))
        self.assertEqual(sorted(script_dirs("gpu_dirs")), sorted(profile_folders(self.doc, "gpu")))

    def test_only_gpu_services_reserve_gpus(self):
        for name, service in self.services("gpu").items():
            with self.subTest(service=name):
                devices = service["deploy"]["resources"]["reservations"]["devices"]
                self.assertEqual(len(devices), 1)
                self.assertEqual(devices[0]["driver"], "nvidia")
                self.assertIn("gpu", devices[0]["capabilities"])
        for name, service in self.services("core").items():
            with self.subTest(service=name):
                self.assertNotIn("deploy", service)
                self.assertNotIn("runtime", service)
                self.assertNotIn("nvidia", json.dumps(service).lower())

    def test_depends_on_stays_inside_one_profile_and_waits_for_health(self):
        for profile in ("core", "gpu"):
            for name, service in self.services(profile).items():
                for dependency, rule in (service.get("depends_on") or {}).items():
                    with self.subTest(service=name, dependency=dependency):
                        self.assertIn(dependency, PROFILES[profile])
                        self.assertEqual(rule, {"condition": "service_healthy"})

    def test_secrets_have_no_defaults_and_fail_closed(self):
        variables = compose_vars()
        for name, service in self.services().items():
            for key, value in service.get("environment", {}).items():
                with self.subTest(service=name, key=key):
                    self.assertIsInstance(value, str)
                    if SECRET_KEY_RE.search(key):
                        self.assertRegex(value, r"^\$\{" + key + r":\?[^}]+\}$")
        for name, uses in variables.items():
            if SECRET_KEY_RE.search(name) or name in ("HELEN_DATA_DIR", "HELEN_IMAGE_TAG"):
                with self.subTest(variable=name):
                    self.assertEqual({op for op, _ in uses}, {":?"})

    def test_variables_are_documented_and_defaults_match_env_example(self):
        example = env_example()
        variables = compose_vars()
        self.assertEqual(re.findall(r"\$(?!\{)", compose_text()), [], "use ${VAR}, never bare $VAR or $$")
        for name, uses in variables.items():
            with self.subTest(variable=name):
                self.assertIn(name, example, f"{name} is used by docker-compose.yml but not set in .env.example")
                for op, arg in uses:
                    self.assertIn(op, (":-", ":?"), f"{name} needs an explicit default or a :? guard")
                    if op == ":-":
                        self.assertEqual(arg, example[name], f"default for {name} differs from .env.example")

    def test_no_secrets_hosts_or_private_addresses(self):
        text = compose_text()
        self.assertEqual(SCAN.scan_text("server/docker-compose.yml", text), [])
        self.assertEqual(set(IPV4_RE.findall(text)), {"127.0.0.1"})


# ---------------------------------------------------------------------------
# .env.example
# ---------------------------------------------------------------------------

class EnvExampleTests(unittest.TestCase):
    def test_file_is_lf_ascii_key_value_text(self):
        raw = ENV_EXAMPLE_PATH.read_bytes()
        self.assertNotIn(b"\r", raw)
        self.assertNotIn(b"\t", raw)
        self.assertTrue(raw.endswith(b"\n"))
        raw.decode("ascii")
        self.assertTrue(env_example())

    def test_secrets_and_data_dir_are_empty_and_everything_else_has_a_default(self):
        example = env_example()
        secret_keys = [key for key in example if SECRET_KEY_RE.search(key)]
        self.assertEqual(len(secret_keys), 6)
        for key, value in example.items():
            with self.subTest(key=key):
                self.assertFalse(value.startswith(PLACEHOLDER), "no CHANGE_ME value: an unedited copy must fail closed")
                self.assertFalse(HEX64_RE.search(value))
                if key in secret_keys or key == "HELEN_DATA_DIR":
                    self.assertEqual(value, "", f"{key} must be empty in the template")
                else:
                    self.assertNotEqual(value, "", f"{key} is not a secret and keeps a safe default")

    def test_an_unedited_copy_fails_closed_in_docker_compose(self):
        """Every empty value is guarded by ${VAR:?...}, so Compose refuses the template as it is."""
        variables = compose_vars()
        empty = [key for key, value in env_example().items() if not value]
        self.assertTrue(empty)
        for key in empty:
            with self.subTest(key=key):
                self.assertIn(key, variables, f"{key} is empty but docker-compose.yml never reads it")
                self.assertEqual({op for op, _ in variables[key]}, {":?"})

    def test_header_explains_how_to_fill_the_empty_values(self):
        text = ENV_EXAMPLE_PATH.read_text(encoding="utf-8")
        header = text.split("\n\n", 1)[0]
        for phrase in ("openssl rand -hex 32", "fails closed", "HELEN_DATA_DIR", "helen-server.service"):
            self.assertIn(phrase, header)

    def test_passes_the_privacy_scanner_and_names_no_host(self):
        text = ENV_EXAMPLE_PATH.read_text(encoding="utf-8")
        self.assertEqual(SCAN.scan_text("server/.env.example", text), [])
        self.assertEqual(set(IPV4_RE.findall(text)), {"127.0.0.1", "0.0.0.0"})
        self.assertEqual(env_example()["HELEN_IMAGE_PREFIX"], "localhost/helen", "no public registry by default")

    def test_every_line_passes_the_installers_strict_grammar(self):
        """The installer refuses anything Compose could read differently; the template must pass."""
        pattern = script_env_line_re()
        for number, line in enumerate(ENV_EXAMPLE_PATH.read_text(encoding="utf-8").split("\n"), 1):
            if line and not line.startswith("#"):
                with self.subTest(line=number):
                    self.assertIsNotNone(pattern.fullmatch(line), line)
        for bad in ("export HELEN_TZ=UTC", 'HELEN_TZ="UTC"', "HELEN_TZ=UTC # zone", " HELEN_TZ=UTC",
                    "HELEN_TZ =UTC", "HELEN_TZ=${TZ}", "HELEN_TZ=UT\\", "HELEN_TZ: UTC", "helen_tz=UTC"):
            with self.subTest(bad=bad):
                self.assertIsNone(pattern.fullmatch(bad))

    def test_sets_only_helen_keys_so_the_installer_allowlist_has_no_compose_setting(self):
        """R4b: .env.example is the list of keys an env file may set; Compose reads COMPOSE_* itself."""
        for key in env_example():
            with self.subTest(key=key):
                self.assertTrue(key.startswith("HELEN_"))
        self.assertIn('[[ "$key" == HELEN_* ]] || refuse ".env.example sets $key', script_text())

    def test_image_tag_matches_the_release_version(self):
        self.assertEqual(env_example()["HELEN_IMAGE_TAG"], RELEASE)

    def test_covers_every_compose_and_installer_variable_and_nothing_stale(self):
        active = set(env_example())
        documented = documented_overrides()
        compose = set(compose_vars())
        script = script_vars()
        self.assertFalse(active & documented, "a variable is both set and documented as an override")
        self.assertLessEqual(compose, active, "docker-compose.yml uses variables .env.example does not set")
        self.assertLessEqual(script, active | documented,
                             "install-helen-server.sh uses variables .env.example does not document")
        self.assertLessEqual(documented, script, ".env.example documents overrides the installer does not read")
        self.assertLessEqual(active, compose | script, ".env.example sets variables nothing reads")


# ---------------------------------------------------------------------------
# install-helen-server.sh: static checks (always run)
# ---------------------------------------------------------------------------

class InstallScriptStaticTests(unittest.TestCase):
    def test_lf_line_endings_shebang_and_strict_mode(self):
        raw = SCRIPT_PATH.read_bytes()
        self.assertNotIn(b"\r", raw, "install-helen-server.sh must use LF line endings")
        self.assertTrue(raw.startswith(b"#!/usr/bin/env bash\n"))
        self.assertTrue(raw.endswith(b"\n"))
        code = [line for line in raw.decode("utf-8").split("\n") if line.strip() and not line.startswith("#")]
        self.assertEqual(code[0], "set -euo pipefail")

    def test_gitattributes_keeps_bundle_text_files_lf(self):
        rules = (support.REPO_ROOT / ".gitattributes").read_text(encoding="utf-8").split("\n")
        for rule in ("*.sh text eol=lf", "*.yml text eol=lf", "*.md text eol=lf", "*.example text eol=lf"):
            self.assertIn(rule, rules)

    def test_shell_structure_is_balanced(self):
        """A bash-free structural check, so the syntax gate holds even where bash is missing."""
        text = script_text()
        lines = text.split("\n")
        heredocs = re.findall(r"<<'(\w+)'", text)
        for marker in heredocs:
            self.assertIn(marker, lines, f"heredoc {marker} is never closed")
        body = re.sub(r"<<'(\w+)'.*?^\1$", "", text, flags=re.MULTILINE | re.DOTALL)

        def count(pattern: str) -> int:
            return len(re.findall(pattern, body, re.MULTILINE))

        self.assertEqual(count(r"^\s*if\s"), count(r"^\s*fi\s*$"))
        self.assertEqual(count(r"^\s*case\s"), count(r"^\s*esac\s*$"))
        self.assertEqual(count(r"^\s*(?:while|for)\s"), count(r"^\s*done\b"))
        self.assertEqual(count(r"^[a-z_]+\(\) \{$"), count(r"^\}$"))
        self.assertEqual(body.count("[["), body.count("]]"))
        self.assertEqual(body.count("{"), body.count("}"))

    def test_bash_syntax_check(self):
        if BASH is None:
            self.fail("bash is required for the syntax check; install Git for Windows or bash")
        proc = subprocess.run([BASH, "-n", bash_path(SCRIPT_PATH)], capture_output=True, text=True, timeout=60,
                              check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_never_overwrites_files_and_keeps_secrets_private(self):
        text = script_text()
        self.assertIn("umask 077", text)
        self.assertEqual(text.count('ln -- "$tmp" "$dest"'), 1, "one publish step, a hard link that never replaces")
        self.assertIn('mv -n -- "$tmp" "$dest"', text)
        self.assertIn('publish_new_file "$settings_file" "$env_file" 600', text)
        self.assertIn('publish_new_file "$unit_staged" "$unit_file" 644', text)
        self.assertIn('mv -f -T -- "$tmp" "$dest"', text, "a replaced file is renamed over the old one, never followed")
        self.assertNotRegex(text, r"mv -f -- ", "every replacing rename uses -T")
        self.assertNotRegex(text, r'>>?\s*"\$(?:env_file|unit_file)"', "final files are only published, never written")
        self.assertNotRegex(text, r"\$\(\s*ensure_private_dir", "the private folder must be created in the main shell")
        self.assertNotRegex(text, r"(?m)^[^#]*\bsource\b|^\s*\.\s", "the env file is parsed, never sourced")
        self.assertNotRegex(text, r"\beval\b")
        self.assertNotRegex(text, r"(?m)^[^#]*\bsudo\b")

    def test_root_defaults_and_unit_isolation_are_fixed_in_the_script(self):
        text = script_text()
        self.assertIn(f'readonly root_install_dir="{ROOT_INSTALL_DIR}"', text)
        self.assertIn(f'readonly root_data_dir="{ROOT_DATA_DIR}"', text)
        self.assertIn(f'readonly root_ssh_dir="{ROOT_SSH_DIR}"', text)
        self.assertIn(f'readonly env_bin="{ENV_BIN}"', text)
        self.assertIn(f'readonly unit_path="{UNIT_PATH}"', text)
        self.assertIn('start="$env_bin -i PATH=$unit_path DOCKER_CONFIG=$unit_docker_config $(compose_cmd)"', text)
        self.assertIn(f'readonly compose_project="{COMPOSE_PROJECT}"', text)
        self.assertIn("compose --project-name %s --env-file", text)
        self.assertNotIn("UnsetEnvironment", text, "a fixed name list cannot clear every inherited variable")
        self.assertIn("done < <(compgen -e)", text)
        self.assertIn("HELEN_* | COMPOSE_*)", text)

    def test_passes_the_privacy_scanner(self):
        for path in (SCRIPT_PATH, README_PATH):
            with self.subTest(path=path.name):
                rel = "server/" + path.name
                self.assertEqual(SCAN.scan_text(rel, path.read_text(encoding="utf-8")), [])

    def test_readme_and_help_list_exactly_the_installer_overrides(self):
        """R5b (Elder 2 P1 #13): the README and --help name every override the installer reads, and
        the Docker Engine variables it clears."""
        text = script_text()
        read = set(re.findall(r'^\w+="\$\{(HELEN_[A-Z_]+):-[^}]*\}"$', text, re.MULTILINE))
        self.assertEqual(read, {"HELEN_DOCKER_BIN", "HELEN_DOCKER_COMPOSE_PLUGIN", "HELEN_NVIDIA_SMI_BIN",
                                "HELEN_NVIDIA_HOOK_BIN"})
        cleared = re.search(r"^\s*(HELEN_[A-Z_]+(?: \| HELEN_[A-Z_]+)*)\)$", text, re.MULTILINE)
        self.assertIsNotNone(cleared)
        self.assertEqual(set(cleared.group(1).split(" | ")), read, "each override is cleared after it is read")
        readme = README_PATH.read_text(encoding="utf-8")
        section = readme.split("\n## Shell variables the installer clears\n", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(set(re.findall(r"^\| `(HELEN_[A-Z_]+)` \|", section, re.MULTILINE)), read)
        self.assertNotRegex(readme, r"only (?:one|two|three) of them")
        help_text = text.split("<<'EOF'", 1)[1].split("\nEOF\n", 1)[0]
        for name in sorted(read):
            self.assertIn(name, help_text)
        daemon = re.search(r"^readonly docker_daemon_vars=\((?P<names>[^)]*)\)$", text, re.MULTILINE)
        self.assertIsNotNone(daemon)
        self.assertEqual(daemon.group("names").split(),
                         ["DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"])
        for name in daemon.group("names").split():
            self.assertIn(name, section)
            self.assertIn(name, help_text)

    def test_readme_ssh_key_check_fails_on_any_bad_line_in_the_configured_folder(self):
        """R5b (Elder 1 P2-5): ssh-keygen -lf on a whole file exits 0 when any one key reads, so the
        upgrade step sends each key line through ssh-keygen on its own, reads HELEN_SSH_AUTH_DIR
        from the env file, and asks for a fingerprint review before the restart."""
        if BASH is None:
            self.fail("bash is required to run the README key check; install Git for Windows or bash")
        readme = README_PATH.read_text(encoding="utf-8")
        upgrade = readme.split("\n## Upgrade\n", 1)[1].split("\n## ", 1)[0]
        blocks = re.findall(r"^ *```bash\n(.*?)^ *```$", upgrade, re.MULTILINE | re.DOTALL)
        self.assertEqual(len(blocks), 1, "the upgrade steps hold one bash key check")
        snippet = textwrap.dedent(blocks[0])
        self.assertIn('keys="${HELEN_SSH_AUTH_DIR:-/etc/helen/ssh}/authorized_keys"', snippet)
        self.assertNotIn("fails on a line it cannot read", upgrade)
        after = upgrade.split("```bash", 1)[1]
        self.assertIn("systemctl restart helen-server.service", after)
        review = after.split("systemctl restart helen-server.service", 1)[0]
        self.assertIn("count", review)
        self.assertIn("fingerprint", review)
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(os.path.realpath(raw))
            fakes = tmp / "fakes"
            write_program(fakes / "sudo", FAKE_SUDO)
            write_program(fakes / "ssh-keygen", FAKE_SSH_KEYGEN)
            ssh_dir = tmp / "custom-ssh"
            ssh_dir.mkdir()
            keys = ssh_dir / "authorized_keys"
            env_file = tmp / "helen.env"
            env_file.write_bytes(f"HELEN_SSH_AUTH_DIR={bash_path(ssh_dir)}\n".encode("utf-8"))
            check = tmp / "check.sh"
            check.write_bytes(snippet.encode("utf-8"))
            good = ("# Helen SSH users\n"
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyOne user1@workstation\n"
                    "\n"
                    "   # an indented comment\n"
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyTwo user2@workstation\n")
            env = {**support.clean_env(), "FAKE_ENV_FILE": bash_path(env_file)}

            def run() -> subprocess.CompletedProcess[str]:
                return subprocess.run([BASH, "-c", 'PATH="$1:$PATH"; exec "$BASH" "$2"', "readme-key-check",
                                       bash_path(fakes), bash_path(check)], cwd=tmp, env=env, capture_output=True,
                                      text=True, encoding="utf-8", errors="replace", timeout=120, check=False)

            keys.write_bytes(good.encode("utf-8"))
            proc = run()
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self.assertIn(f"2 key(s) read from {bash_path(keys)}", proc.stdout)
            self.assertIn("SHA256:fake-AAAAC3NzaC1lZDI1NTE5AAAAIKeyOne user1@workstation", proc.stdout)
            self.assertIn("every key line is valid", proc.stdout)

            keys.write_bytes((good + "ssh-ed25519 AAAAbroken user3@workstation\n").encode("utf-8"))
            proc = run()
            self.assertEqual(proc.returncode, 1, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self.assertIn(f"line 6 of {bash_path(keys)} is not a valid public key", proc.stderr)
            self.assertIn("2 key(s) read", proc.stdout)
            self.assertNotIn("every key line is valid", proc.stdout)


# ---------------------------------------------------------------------------
# install-helen-server.sh: behaviour (needs bash)
# ---------------------------------------------------------------------------

class InstallScriptRunTests(unittest.TestCase):
    def setUp(self) -> None:
        if BASH is None:
            self.fail("bash is required to run install-helen-server.sh; install Git for Windows or bash")
        tmp = tempfile.TemporaryDirectory(dir=installer_temp_base())
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        self.root = bash_path(self.tmp)
        self.bundle = self.tmp / "bundle"
        self.bundle.mkdir()
        for name in BUNDLE_FILES:
            shutil.copyfile(SERVER / name, self.bundle / name)
        self.bin = self.tmp / "bin"
        write_program(self.bin / "fake-docker", FAKE_DOCKER)
        write_program(self.bin / "fake-nvidia-smi", FAKE_NVIDIA_SMI)
        write_program(self.bin / "fake-nvidia-hook", FAKE_HOOK)
        self.plugin = self.bin / "fake-docker-compose"
        write_program(self.plugin, FAKE_COMPOSE_PLUGIN)
        self.shim_dirs: dict[str, Path] = {}
        for name, text in SHIMS.items():
            self.shim_dirs[name] = self.tmp / "shims" / name
            write_program(self.shim_dirs[name] / name, text)
        self.private = self.tmp / "private-tmp"
        self.private.mkdir()
        self.log = self.tmp / "docker.log"
        self.env_log = self.tmp / "docker.log.env"
        self.config_log = self.tmp / "docker.log.config"
        self.env_file = self.tmp / "conf" / "helen.env"
        self.data = self.tmp / "data"
        self.ssh = self.tmp / "etc" / "ssh"
        self.units = self.tmp / "units"
        self.install = self.tmp / "opt" / "helen-server"

    def b(self, path: Path) -> str:
        rel = path.relative_to(self.tmp).as_posix()
        return self.root if rel == "." else f"{self.root}/{rel}"

    def link(self, target: Path, link: Path) -> None:
        target.mkdir(parents=True, exist_ok=True)
        link.parent.mkdir(parents=True, exist_ok=True)
        make_dir_link(target, link)
        self.addCleanup(remove_link, link)

    def run_script(self, *args: str, shims: Sequence[str] = (), script: Path | None = None,
                   **env_overrides: str) -> subprocess.CompletedProcess[str]:
        env = {k: v for k, v in support.clean_env().items() if not k.startswith(("HELEN_", "FAKE_", "COMPOSE_"))}
        env = {k: v for k, v in env.items() if k != "DOCKER_CONFIG"}
        env.update(HELEN_DOCKER_BIN=self.b(self.bin / "fake-docker"),
                   HELEN_DOCKER_COMPOSE_PLUGIN=self.b(self.plugin),
                   HELEN_NVIDIA_SMI_BIN=self.b(self.bin / "fake-nvidia-smi"),
                   HELEN_NVIDIA_HOOK_BIN=self.b(self.bin / "no-such-hook"),
                   FAKE_DOCKER_LOG=self.b(self.log), TMPDIR=self.b(self.private),
                   XDG_CONFIG_HOME=self.b(self.tmp / "xdg-config"))
        env.update(env_overrides)
        target = self.b(script or self.bundle / "install-helen-server.sh")
        if shims:
            # Git's bin/bash.exe launcher puts its own folders first on PATH, so the test doubles are
            # put in front from inside bash, just before the installer starts.
            prefix = "".join(self.b(self.shim_dirs[name]) + ":" for name in shims)
            command = [BASH, "-c", 'PATH="$1$PATH"; shift; exec "$BASH" "$@"', "with-test-doubles", prefix, target,
                       *args]
        else:
            command = [BASH, target, *args]
        proc = subprocess.run(command, cwd=self.tmp, env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=180, check=False)
        self.assertEqual(sorted(p.name for p in self.private.iterdir()), [],
                         "the private temporary folder must be gone when the installer exits")
        return proc

    def base_args(self) -> list[str]:
        return ["--env-file", self.b(self.env_file), "--data-dir", self.b(self.data), *self.ssh_args()]

    def ssh_args(self) -> list[str]:
        return ["--ssh-auth-dir", self.b(self.ssh)]

    def systemd_args(self, install: Path | None = None, units: Path | None = None) -> list[str]:
        return ["--install-systemd", "--install-dir", self.b(install or self.install),
                "--systemd-dir", self.b(units or self.units)]

    def docker_calls(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def project_calls(self) -> list[str]:
        return [call for call in self.docker_calls() if call.startswith("compose ")
                and not call.startswith("compose version")]

    def assert_exit(self, proc: subprocess.CompletedProcess[str], code: int) -> None:
        self.assertEqual(proc.returncode, code, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")

    def assert_refused(self, proc: subprocess.CompletedProcess[str], *messages: str) -> None:
        self.assert_exit(proc, EXIT_REFUSED)
        for message in messages:
            self.assertIn(message, proc.stderr)

    def assert_nothing_written(self) -> None:
        self.assertFalse(self.env_file.exists(), "the env file must not be created")
        self.assertFalse(self.env_file.parent.exists(), "the env folder must not be created")
        self.assertFalse(self.data.exists(), "the data dir must not be created")
        self.assertFalse(self.ssh.parent.exists(), "the SSH key folder must not be created")
        self.assertFalse(self.install.exists(), "the install dir must not be created")
        self.assertFalse((self.units / "helen-server.service").exists(), "the unit must not be written")

    def assert_no_stage_files(self, folder: Path) -> None:
        if folder.exists():
            self.assertEqual([p.name for p in folder.iterdir() if p.name.startswith(STAGE_PREFIX)], [],
                             f"a staged temporary file was left in {folder}")

    def write_env(self, **overrides: str) -> bytes:
        uid, gid = self.expected_ids()
        values = {"HELEN_DATA_DIR": self.b(self.data), "HELEN_SSH_AUTH_DIR": self.b(self.ssh), "HELEN_UID": uid,
                  "HELEN_GID": gid}
        values.update(overrides)
        text = filled_env(**values)
        self.env_file.parent.mkdir(parents=True, exist_ok=True)
        self.env_file.write_bytes(text.encode("utf-8"))
        return self.env_file.read_bytes()

    def env_values(self, path: Path | None = None) -> dict[str, str]:
        text = (path or self.env_file).read_bytes().decode("utf-8")
        return dict(line.split("=", 1) for line in text.split("\n") if line and not line.startswith("#"))

    def expected_ids(self) -> tuple[str, str]:
        uid, gid = bash_ids()
        return ("10001", "10001") if uid == "0" else (uid, gid)

    def fake_stat(self, entries: dict[Path, str]) -> str:
        return ";".join(f"{self.b(path)}={value}" for path, value in entries.items())

    def own(self, mode: str) -> str:
        uid, gid = bash_ids()
        return f"{uid} {gid} {mode}"

    # --- arguments -----------------------------------------------------------------------------

    def test_help_documents_every_flag(self):
        proc = self.run_script("--help")
        self.assert_exit(proc, 0)
        for flag in ("--profile core|gpu", "--env-file", "--data-dir", "--ssh-auth-dir", "--install-dir",
                     "--systemd-dir", "--install-systemd", "--dry-run", "--help", "HELEN_*", ROOT_INSTALL_DIR,
                     ROOT_SSH_DIR, "env -i"):
            self.assertIn(flag, proc.stdout)
        self.assertEqual(self.docker_calls(), [])

    def test_bad_arguments_are_usage_errors_and_write_nothing(self):
        self.units.mkdir()
        cases = {
            "unknown profile": ["--profile", "cpu"],
            "empty profile": ["--profile="],
            "profile without value": ["--profile"],
            "flag as value": ["--env-file", "--dry-run"],
            "unknown flag": ["--force"],
            "positional": ["core"],
            "systemd dir alone": ["--systemd-dir", self.b(self.units)],
            "install dir alone": ["--install-dir", self.b(self.install)],
            "install dir without value": ["--install-systemd", "--install-dir"],
        }
        for label, args in cases.items():
            with self.subTest(label):
                proc = self.run_script(*self.base_args(), *args)
                self.assert_exit(proc, EXIT_USAGE)
                self.assertIn("error:", proc.stderr)
                self.assert_nothing_written()
        self.assertEqual(self.docker_calls(), [], "argument errors stop before any docker call")

    def test_unsafe_paths_are_usage_errors(self):
        self.units.mkdir()
        for label, args in {
            "space in data dir": ["--env-file", self.b(self.env_file), "--data-dir", self.b(self.tmp) + "/my data"],
            "percent in env file": ["--env-file", self.b(self.tmp) + "/conf/50%.env", "--data-dir", self.b(self.data)],
            "dollar in data dir": ["--env-file", self.b(self.env_file), "--data-dir", self.b(self.tmp) + "/$data"],
            "space in install dir": [*self.base_args(), "--install-systemd", "--systemd-dir", self.b(self.units),
                                     "--install-dir", self.b(self.tmp) + "/my opt"],
            "env file is a bundle file": ["--env-file", self.b(self.bundle / "docker-compose.yml"),
                                          "--data-dir", self.b(self.data)],
        }.items():
            with self.subTest(label):
                proc = self.run_script(*args, "--dry-run")
                self.assert_exit(proc, EXIT_USAGE)
                self.assert_nothing_written()

    # --- prerequisites -------------------------------------------------------------------------

    def test_missing_docker_is_refused(self):
        proc = self.run_script(*self.base_args(), HELEN_DOCKER_BIN=self.b(self.bin / "no-such-docker"))
        self.assert_refused(proc, "Docker CLI")
        self.assert_nothing_written()

    def test_unreachable_docker_engine_is_refused(self):
        proc = self.run_script(*self.base_args(), FAKE_DOCKER_DAEMON="down")
        self.assert_refused(proc, "Docker Engine is not reachable")
        self.assert_nothing_written()

    def test_compose_v1_or_missing_plugin_is_refused(self):
        for version, message in (("1.29.2", "too old"), ("missing", "Compose v2 plugin"), ("garbage", "too old")):
            with self.subTest(version=version):
                proc = self.run_script(*self.base_args(), FAKE_COMPOSE_VERSION=version)
                self.assert_refused(proc, message)
                self.assert_nothing_written()

    def test_gpu_profile_needs_driver_gpu_and_container_toolkit(self):
        cases = {
            "no nvidia-smi": ({"HELEN_NVIDIA_SMI_BIN": self.b(self.bin / "no-such-smi"), "FAKE_DOCKER_NVIDIA": "1"},
                              "NVIDIA driver"),
            "no GPU listed": ({"FAKE_GPU_COUNT": "0", "FAKE_DOCKER_NVIDIA": "1"}, "lists no GPU"),
            "no toolkit": ({}, "NVIDIA Container Toolkit"),
        }
        for label, (env, message) in cases.items():
            with self.subTest(label):
                proc = self.run_script(*self.base_args(), "--profile", "gpu", **env)
                self.assert_refused(proc, message)
                self.assert_nothing_written()
        for label, env in {"nvidia runtime": {"FAKE_DOCKER_NVIDIA": "1"},
                           "toolkit hook": {"HELEN_NVIDIA_HOOK_BIN": self.b(self.bin / "fake-nvidia-hook")}}.items():
            with self.subTest(label):
                proc = self.run_script(*self.base_args(), "--profile", "gpu", "--dry-run", **env)
                self.assert_exit(proc, 0)
                self.assertIn("NVIDIA: 1 GPU(s)", proc.stdout)

    def test_nvidia_smi_must_be_trusted_before_it_runs(self):
        """R5b (Elder 2 P1): the installer runs nvidia-smi itself, as root on a server, so the program
        named by HELEN_NVIDIA_SMI_BIN or found on PATH, every folder above it and every link on the way
        get the same walk as docker before it runs, with or without --dry-run."""
        gpu_bin = self.tmp / "gpu-bin"
        smi = gpu_bin / "nvidia-smi"
        write_program(smi, FAKE_NVIDIA_SMI)
        self.shim_dirs["nvidia"] = gpu_bin
        linked = self.tmp / "gpu-bin-link"
        self.link(gpu_bin, linked)
        smi_log = self.tmp / "smi.log"
        base_env = {"HELEN_NVIDIA_SMI_BIN": self.b(smi), "FAKE_DOCKER_NVIDIA": "1", "FAKE_SMI_LOG": self.b(smi_log)}
        via_link = {"HELEN_NVIDIA_SMI_BIN": self.b(linked / "nvidia-smi")}
        on_path = {"HELEN_NVIDIA_SMI_BIN": "nvidia-smi"}
        uid, _ = bash_ids()
        owners = "root" if uid == "0" else f"root or uid {uid}"
        cases = {
            "nvidia-smi of another user": (
                {smi: f"{OTHER_UID} {OTHER_UID} 755"}, {},
                f"nvidia-smi: {self.b(smi)} belongs to uid {OTHER_UID}, but root relies on it, so it must belong "
                f"to {owners}"),
            "group-writable nvidia-smi": ({smi: self.own("775")}, {}, f"nvidia-smi: {self.b(smi)} can be changed"),
            "group-writable folder above nvidia-smi": ({gpu_bin: self.own("775")}, {},
                                                       f"nvidia-smi: {self.b(gpu_bin)} can be changed"),
            "link of another user": ({linked: f"{OTHER_UID} {OTHER_UID} 777"}, via_link,
                                     f"nvidia-smi: {self.b(linked)} belongs to uid {OTHER_UID}"),
            "group-writable folder behind a link": ({gpu_bin: self.own("775")}, via_link,
                                                    f"nvidia-smi: {self.b(gpu_bin)} can be changed"),
            "untrusted nvidia-smi found on PATH": ({gpu_bin: self.own("775")}, on_path,
                                                   f"nvidia-smi: {self.b(gpu_bin)} can be changed"),
        }
        for label, (entries, env, message) in cases.items():
            modes = ([], ["--dry-run"]) if label == "nvidia-smi of another user" else (["--dry-run"],)
            for mode in modes:
                with self.subTest(label, mode=mode):
                    self.log.unlink(missing_ok=True)
                    proc = self.run_script(*self.base_args(), "--profile", "gpu", *mode, shims=("stat", "nvidia"),
                                           FAKE_STAT=self.fake_stat(entries), **{**base_env, **env})
                    self.assert_refused(proc, message)
                    self.assert_nothing_written()
                    self.assertFalse(smi_log.exists(), "an untrusted nvidia-smi must never run")
                    self.assertFalse(any(call.startswith("info") for call in self.docker_calls()))
        # A trusted nvidia-smi, named directly, through a trusted link or found on PATH, runs with -L.
        for label, env in {"named": {}, "through a link": via_link, "on PATH": on_path}.items():
            with self.subTest(f"trusted nvidia-smi {label}"):
                smi_log.unlink(missing_ok=True)
                proc = self.run_script(*self.base_args(), "--profile", "gpu", "--dry-run", shims=("nvidia",),
                                       **{**base_env, **env})
                self.assert_exit(proc, 0)
                self.assertIn("NVIDIA: 1 GPU(s)", proc.stdout)
                self.assertEqual(smi_log.read_text(encoding="utf-8").splitlines(), ["-L"])

    def test_core_profile_never_checks_for_a_gpu(self):
        proc = self.run_script(*self.base_args(), "--dry-run", HELEN_NVIDIA_SMI_BIN=self.b(self.bin / "no-such-smi"))
        self.assert_exit(proc, 0)
        self.assertNotIn("NVIDIA", proc.stdout)
        self.assertFalse(any(call.startswith("info") for call in self.docker_calls()))

    # --- calling-shell variables ---------------------------------------------------------------

    def test_inherited_helen_and_compose_variables_never_reach_docker(self):
        leaked = "leaked-" + secrets.token_hex(8)
        proc = self.run_script(*self.base_args(), HELEN_BIND_ADDRESS="0.0.0.0", HELEN_DATA_DIR="/elsewhere",
                               HELEN_UID="0", HELEN_WEB_SESSION_SECRET=leaked, HELEN_IMAGE_TAG="9.9.9",
                               COMPOSE_PROFILES="gpu", COMPOSE_PROJECT_NAME="other")
        self.assert_exit(proc, 0)
        seen = self.env_log.read_text(encoding="utf-8") if self.env_log.exists() else ""
        self.assertEqual(seen, "", "docker must not see any HELEN_* or COMPOSE_* variable from the calling shell")
        for name in ("HELEN_BIND_ADDRESS", "HELEN_DATA_DIR", "HELEN_UID", "HELEN_WEB_SESSION_SECRET",
                     "COMPOSE_PROFILES", "COMPOSE_PROJECT_NAME"):
            self.assertIn(name, proc.stderr, "each ignored variable is named")
            self.assertIn(f"-u {name}", proc.stdout, "the printed start command unsets it too")
        self.assertNotIn(leaked, proc.stdout + proc.stderr, "values are never printed")
        values = self.env_values()
        uid, _ = self.expected_ids()
        self.assertEqual(values["HELEN_BIND_ADDRESS"], "127.0.0.1")
        self.assertEqual(values["HELEN_DATA_DIR"], self.b(self.data))
        self.assertEqual(values["HELEN_UID"], uid)
        self.assertEqual(values["HELEN_IMAGE_TAG"], RELEASE)
        self.assertNotEqual(values["HELEN_WEB_SESSION_SECRET"], leaked)
        self.assertTrue(all("--profile gpu" not in call for call in self.project_calls()))
        self.assertTrue(all(call.endswith(f":{RELEASE}") for call in self.docker_calls()
                            if call.startswith("image inspect")))

    def test_inherited_docker_engine_variables_never_reach_docker(self):
        """R5b (Elder 2 P2): the unit starts without DOCKER_HOST, DOCKER_CONTEXT, DOCKER_TLS_VERIFY and
        DOCKER_CERT_PATH, so the installer's own checks must not see them either; otherwise the image
        check could look at another Docker Engine than the one the service uses."""
        self.units.mkdir()
        inherited = {"DOCKER_HOST": "unix:///run/inherited-engine/docker.sock",
                     "DOCKER_CONTEXT": "inherited-context", "DOCKER_TLS_VERIFY": "1",
                     "DOCKER_CERT_PATH": self.b(self.tmp / "inherited-certs")}
        for label, args in {"without a unit": [], "with --install-systemd": self.systemd_args()}.items():
            with self.subTest(label):
                self.log.unlink(missing_ok=True)
                self.env_log.unlink(missing_ok=True)
                proc = self.run_script(*self.base_args(), *args, **inherited)
                self.assert_exit(proc, 0)
                self.assertTrue(self.docker_calls())
                seen = self.env_log.read_text(encoding="utf-8") if self.env_log.exists() else ""
                self.assertEqual(seen, "", "docker must not see DOCKER_HOST or another Docker Engine variable")
                for name in inherited:
                    self.assertIn(name, proc.stderr, "each ignored variable is named")
                    self.assertIn(f"-u {name}", proc.stdout, "the printed start command unsets it too")
                for name in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CERT_PATH"):
                    self.assertNotIn(inherited[name], proc.stdout + proc.stderr, "values are never printed")
        unit = (self.units / "helen-server.service").read_text(encoding="utf-8")
        for name in inherited:
            self.assertNotIn(name, unit)

    # --- dry run -------------------------------------------------------------------------------

    def test_dry_run_validates_privately_and_writes_nothing(self):
        self.units.mkdir()
        logs = {"docker.log", "docker.log.env", "docker.log.config"}
        before = tree_snapshot(self.tmp, logs)
        proc = self.run_script(*self.base_args(), "--profile", "gpu", *self.systemd_args(), "--dry-run",
                               FAKE_DOCKER_NVIDIA="1")
        self.assert_exit(proc, 0)
        self.assertEqual(tree_snapshot(self.tmp, logs), before)
        self.assertIn("dry run: nothing was written", proc.stdout)
        self.assertIn(f"would create {self.b(self.env_file)} (mode 600)", proc.stdout)
        self.assertIn("with 6 fresh random secret(s)", proc.stdout)
        self.assertIn(f"would create {self.b(self.data)}/render-daemon", proc.stdout)
        self.assertIn(f"would install {self.b(self.install)}/docker-compose.yml", proc.stdout)
        self.assertIn(f"would create {self.b(self.ssh)} (mode 755)", proc.stdout)
        self.assertIn(f"would create {self.b(self.ssh)}/authorized_keys (mode 644, empty)", proc.stdout)
        self.assertIn(f"ExecStart={ENV_BIN} -i PATH={UNIT_PATH} DOCKER_CONFIG={self.b(self.install)}/docker-config ",
                      proc.stdout)
        self.assertNotIn("UnsetEnvironment=", proc.stdout)
        config = re.compile(rf"compose {PROJECT_FLAG} --env-file {re.escape(self.b(self.private))}/[^/ ]+/new-settings\.env "
                            rf"-f {re.escape(self.b(self.bundle))}/docker-compose\.yml --profile core --profile gpu "
                            r"config --(?:quiet|images)")
        calls = [call for call in self.project_calls()]
        self.assertEqual(len(calls), 2, calls)
        self.assertTrue(all(config.fullmatch(call) for call in calls), calls)
        self.assertIn("images: all 7 image(s) for profile gpu", proc.stdout)

    def test_dry_run_with_a_rejected_configuration_is_refused_and_writes_nothing(self):
        proc = self.run_script(*self.base_args(), "--dry-run", FAKE_COMPOSE_CONFIG="bad")
        self.assert_refused(proc, "docker compose rejected the configuration")
        self.assert_nothing_written()

    def test_dry_run_defaults_data_dir_to_xdg_state_home(self):
        proc = self.run_script("--env-file", self.b(self.env_file), "--dry-run",
                               XDG_STATE_HOME=self.b(self.tmp / "state"))
        self.assert_exit(proc, 0)
        uid, _ = bash_ids()
        expected = ROOT_DATA_DIR if uid == "0" else self.b(self.tmp / "state") + "/helen/server"
        self.assertIn(f"would create {expected}/web-portal", proc.stdout)
        self.assertFalse((self.tmp / "state").exists())
        ssh = ROOT_SSH_DIR if uid == "0" else self.b(self.tmp / "xdg-config") + "/helen/ssh"
        self.assertIn(f"would create {ssh} (mode 755)", proc.stdout)
        self.assertFalse((self.tmp / "xdg-config").exists())

    # --- fresh install -------------------------------------------------------------------------

    def test_fresh_install_creates_private_env_with_generated_secrets(self):
        proc = self.run_script(*self.base_args())
        self.assert_exit(proc, 0)
        example = env_example()
        created = self.env_file.read_bytes().decode("utf-8")
        self.assertNotIn("\r", created)
        self.assertEqual(created.count("\n"), ENV_EXAMPLE_PATH.read_text(encoding="utf-8").count("\n"),
                         "comments and layout of .env.example are kept")
        values = self.env_values()
        self.assertFalse([key for key, value in values.items() if is_unset(value)], "no empty or placeholder value")
        self.assertEqual(list(values), list(example))
        uid, gid = self.expected_ids()
        generated = []
        for key, value in values.items():
            with self.subTest(key=key):
                if key == "HELEN_DATA_DIR":
                    self.assertEqual(value, self.b(self.data))
                elif key == "HELEN_SSH_AUTH_DIR":
                    self.assertEqual(value, self.b(self.ssh))
                elif key in ("HELEN_UID", "HELEN_GID"):
                    self.assertEqual(value, uid if key == "HELEN_UID" else gid)
                elif is_unset(example[key]):
                    self.assertRegex(value, HEX64_RE)
                    generated.append(value)
                else:
                    self.assertEqual(value, example[key])
        self.assertEqual(len(generated), 6)
        self.assertEqual(len(set(generated)), 6, "every secret is generated separately")
        if os.name != "nt":
            self.assertEqual(self.env_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(p.name for p in self.env_file.parent.iterdir()), ["helen.env"],
                         "no temporary file is left behind")
        self.assertIn("with 6 new secret(s)", proc.stdout)
        for value in generated:
            self.assertNotIn(value, proc.stdout + proc.stderr, "secrets are never printed")

    def test_fresh_install_creates_volume_folders_and_validates_the_profile(self):
        doc = compose_doc()
        for profile, args, env in (("core", [], {}), ("gpu", ["--profile", "gpu"], {"FAKE_DOCKER_NVIDIA": "1"})):
            with self.subTest(profile=profile):
                if self.env_file.exists():
                    self.env_file.unlink()
                if self.data.exists():
                    shutil.rmtree(self.data)
                self.log.unlink(missing_ok=True)
                proc = self.run_script(*self.base_args(), *args, **env)
                self.assert_exit(proc, 0)
                expected = profile_folders(doc, "core") + (profile_folders(doc, "gpu") if profile == "gpu" else [])
                self.assertEqual(sorted(p.name for p in self.data.iterdir()), sorted(expected))
                if os.name != "nt":
                    for folder in self.data.iterdir():
                        self.assertEqual(folder.stat().st_mode & 0o777, 0o750)
                profile_flags = "--profile core --profile gpu" if profile == "gpu" else "--profile core"
                config = re.compile(rf"compose {PROJECT_FLAG} --env-file \S+/new-settings\.env "
                                    rf"-f {re.escape(self.b(self.bundle))}"
                                    rf"/docker-compose\.yml {profile_flags} config --quiet")
                self.assertTrue(any(config.fullmatch(call) for call in self.docker_calls()), self.docker_calls())
                for call in self.project_calls():
                    self.assertRegex(call, r" config --(?:quiet|images)$",
                                     "the installer only validates and never starts, stops or pulls the stack")
                self.assertIn(f"{profile_flags} up -d", proc.stdout)

    def test_compose_rejection_is_refused_before_any_write(self):
        proc = self.run_script(*self.base_args(), FAKE_COMPOSE_CONFIG="bad")
        self.assert_refused(proc, "docker compose rejected the configuration")
        self.assert_nothing_written()

    # --- atomic env file -----------------------------------------------------------------------

    def test_env_file_that_appears_during_the_run_is_never_replaced(self):
        self.env_file.parent.mkdir()
        for label, shims in (("hard link", ()), ("rename without replace", ("ln",))):
            with self.subTest(label):
                self.env_file.unlink(missing_ok=True)
                proc = self.run_script(*self.base_args(), shims=shims, FAKE_CREATE_ON_CONFIG=self.b(self.env_file))
                self.assert_refused(proc, "appeared while the installer was running")
                self.assertEqual(self.env_file.read_bytes(), b"INTRUDER=1\n", "the other program's file is kept")
                self.assert_no_stage_files(self.env_file.parent)
                self.assertFalse(self.data.exists())

    def test_a_short_write_never_leaves_a_partial_env_file(self):
        proc = self.run_script(*self.base_args(), shims=("cat",))
        self.assert_refused(proc, "could not write", "completely")
        self.assertFalse(self.env_file.exists(), "no partial env file under the final name")
        self.assert_no_stage_files(self.env_file.parent)
        self.assertFalse(self.data.exists())

    def test_without_hard_links_the_env_file_is_renamed_into_place(self):
        proc = self.run_script(*self.base_args(), shims=("ln",))
        self.assert_exit(proc, 0)
        values = self.env_values()
        self.assertEqual(len([v for k, v in values.items() if SECRET_KEY_RE.search(k) and HEX64_RE.fullmatch(v)]), 6)
        self.assertEqual(sorted(p.name for p in self.env_file.parent.iterdir()), ["helen.env"])

    # --- existing env file ---------------------------------------------------------------------

    def test_existing_env_is_never_overwritten(self):
        original = self.write_env(HELEN_WEB_PORT="9443", HELEN_MCP_GATEWAY_TOKEN="kept-" + "a1" * 20)
        for args, env in (([], {}), (["--profile", "gpu"], {"FAKE_DOCKER_NVIDIA": "1"}), (["--dry-run"], {})):
            with self.subTest(args=args):
                proc = self.run_script(*self.base_args(), *args, **env)
                self.assert_exit(proc, 0)
                self.assertEqual(self.env_file.read_bytes(), original)
                prefix = "would keep" if "--dry-run" in args else "kept"
                self.assertIn(f"{prefix} {self.b(self.env_file)}", proc.stdout)

    def test_rerun_after_fresh_install_keeps_the_same_env(self):
        self.assert_exit(self.run_script(*self.base_args()), 0)
        first = self.env_file.read_bytes()
        self.assert_exit(self.run_script(*self.base_args()), 0)
        self.assertEqual(self.env_file.read_bytes(), first)

    def test_existing_env_missing_keys_is_refused_untouched(self):
        self.write_env()
        lines = [line for line in self.env_file.read_text(encoding="utf-8").split("\n")
                 if not line.startswith(("HELEN_RENDER_DAEMON_TOKEN=", "HELEN_TZ="))]
        self.env_file.write_bytes("\n".join(lines).encode("utf-8"))
        original = self.env_file.read_bytes()
        proc = self.run_script(*self.base_args())
        self.assert_refused(proc, "HELEN_RENDER_DAEMON_TOKEN", "HELEN_TZ")
        self.assertEqual(self.env_file.read_bytes(), original)
        self.assertFalse(self.data.exists())

    def test_existing_env_with_empty_or_placeholder_values_is_refused_untouched(self):
        cases = {
            "unedited copy of .env.example": None,
            "empty secret": {"HELEN_WEB_SESSION_SECRET": ""},
            "legacy CHANGE_ME secret": {"HELEN_MCP_GATEWAY_TOKEN": "CHANGE_ME_GENERATED_ON_INSTALL"},
            "empty data dir": {"HELEN_DATA_DIR": ""},
        }
        for label, overrides in cases.items():
            with self.subTest(label):
                if overrides is None:
                    self.env_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(ENV_EXAMPLE_PATH, self.env_file)
                    key = "HELEN_MCP_GATEWAY_TOKEN"
                else:
                    self.write_env(**overrides)
                    key = next(iter(overrides))
                original = self.env_file.read_bytes()
                proc = self.run_script(*self.base_args())
                self.assert_refused(proc, "empty or CHANGE_ME", key)
                self.assertEqual(self.env_file.read_bytes(), original)
                self.assertFalse(self.data.exists())

    def test_env_syntax_that_compose_reads_differently_is_refused_untouched(self):
        """R3b: the preflight must see exactly the settings Docker Compose will use, so any line the two
        could read differently, and any key set twice, is refused before docker compose runs."""
        secret = "q" + secrets.token_hex(20)
        cases = {
            "export prefix": ("export HELEN_UID=0", "is not a plain KEY=VALUE line"),
            "double quotes": (f'HELEN_WEB_SESSION_SECRET="{secret}"', "is not a plain KEY=VALUE line"),
            "single quotes": ("HELEN_TZ='UTC'", "is not a plain KEY=VALUE line"),
            "interpolation": ("HELEN_DATA_DIR=${HOME}/elsewhere", "is not a plain KEY=VALUE line"),
            "inline comment": ("HELEN_TZ=UTC # zone", "is not a plain KEY=VALUE line"),
            "leading space": (" HELEN_UID=0", "is not a plain KEY=VALUE line"),
            "space before =": ("HELEN_UID =0", "is not a plain KEY=VALUE line"),
            "line continuation": ("HELEN_TZ=UT\\", "is not a plain KEY=VALUE line"),
            "yaml style": ("HELEN_UID: 0", "is not a plain KEY=VALUE line"),
            "repeated key": ("HELEN_UID=0", "sets HELEN_UID more than once"),
        }
        for label, (extra, message) in cases.items():
            with self.subTest(label):
                self.log.unlink(missing_ok=True)
                text = self.write_env().decode("utf-8")
                number = text.count("\n") + 1
                self.env_file.write_bytes((text + extra + "\n").encode("utf-8"))
                original = self.env_file.read_bytes()
                proc = self.run_script(*self.base_args())
                self.assert_refused(proc, message, f"line {number}")
                self.assertNotIn(secret, proc.stdout + proc.stderr, "values are never printed")
                self.assertEqual(self.env_file.read_bytes(), original)
                self.assertEqual(self.project_calls(), [], "refused before docker compose reads the file")
                self.assertFalse(self.data.exists())
                self.assertFalse(self.ssh.exists())
        self.write_env()
        self.env_file.write_bytes(self.env_file.read_bytes().replace(b"\n", b"\r\n"))
        self.assert_refused(self.run_script(*self.base_args()), "Windows line endings")

    def test_nul_byte_in_env_file_or_template_is_refused_untouched(self):
        """R4b (Elder 2 P1 #6): bash "read" drops NUL bytes that Docker Compose keeps."""
        text = self.write_env()
        self.assertIn(b"\nHELEN_TZ=UTC\n", text)
        self.env_file.write_bytes(text.replace(b"\nHELEN_TZ=UTC\n", b"\nHELEN_TZ=UT\x00C\n"))
        original = self.env_file.read_bytes()
        proc = self.run_script(*self.base_args())
        self.assert_refused(proc, f"{self.b(self.env_file)} contains a NUL byte")
        self.assertEqual(self.env_file.read_bytes(), original)
        self.assertEqual(self.project_calls(), [], "refused before docker compose reads the file")
        self.assertFalse(self.data.exists())
        self.assertFalse(self.ssh.exists())
        with self.subTest(".env.example"):
            self.env_file.unlink()
            self.log.unlink(missing_ok=True)
            example = self.bundle / ".env.example"
            example.write_bytes(example.read_bytes().replace(b"\nHELEN_TZ=UTC\n", b"\nHELEN_TZ=UTC\x00\n"))
            proc = self.run_script(*self.base_args())
            self.assert_refused(proc, ".env.example contains a NUL byte")
            self.assertFalse(self.env_file.exists())
            self.assertFalse(self.data.exists())
            self.assertFalse(self.ssh.exists())
            self.assertEqual(self.docker_calls(), [], "refused before docker runs")

    def test_env_keys_outside_the_template_are_refused_untouched(self):
        """R4b (Elder 2 P1): only the keys .env.example lists; Compose reads COMPOSE_* as its own settings."""
        for extra in ("COMPOSE_PROJECT_NAME=other", "COMPOSE_PROFILES=gpu", "COMPOSE_FILE=/srv/other/compose.yml",
                      "DOCKER_HOST=unix:///run/other.sock", "HELEN_NOT_A_SETTING=1"):
            key = extra.split("=", 1)[0]
            with self.subTest(key):
                self.log.unlink(missing_ok=True)
                text = self.write_env()
                self.env_file.write_bytes(text + extra.encode("utf-8") + b"\n")
                original = self.env_file.read_bytes()
                proc = self.run_script(*self.base_args())
                self.assert_refused(proc, f"sets keys that .env.example does not list: {key}.")
                self.assertEqual(self.env_file.read_bytes(), original)
                self.assertEqual(self.project_calls(), [], "refused before docker compose reads the file")
                self.assertFalse(self.data.exists())
                self.assertFalse(self.ssh.exists())

    def test_root_folder_is_refused_for_every_path_setting(self):
        """R4b (Elder 2 P0 #6): "/" + "/" is "//", which slipped past the data dir overlap check."""
        self.units.mkdir()
        plain = ["--env-file", self.b(self.env_file), "--data-dir", self.b(self.data)]
        cases = {
            "--ssh-auth-dir /": ([*plain, "--ssh-auth-dir", "/"], EXIT_REFUSED, "the SSH key folder must not be /"),
            "--data-dir /": (["--env-file", self.b(self.env_file), "--data-dir", "/", *self.ssh_args()], EXIT_REFUSED,
                             "the data dir must not be /"),
            "--install-dir /": ([*self.base_args(), "--install-systemd", "--systemd-dir", self.b(self.units),
                                 "--install-dir", "/"], EXIT_USAGE, "--install-dir must not be /"),
            "--systemd-dir /": ([*self.base_args(), "--install-systemd", "--install-dir", self.b(self.install),
                                 "--systemd-dir", "/"], EXIT_USAGE, "--systemd-dir must not be /"),
        }
        for label, (args, code, message) in cases.items():
            modes = ([], ["--dry-run"]) if label == "--ssh-auth-dir /" else ([],)
            for mode in modes:
                with self.subTest(label, mode=mode):
                    proc = self.run_script(*args, *mode)
                    self.assert_exit(proc, code)
                    self.assertIn(message, proc.stderr)
                    self.assert_nothing_written()
                    self.assertEqual(self.project_calls(), [])
        with self.subTest("HELEN_SSH_AUTH_DIR=/ in an existing env file"):
            original = self.write_env(HELEN_SSH_AUTH_DIR="/")
            proc = self.run_script("--env-file", self.b(self.env_file))
            self.assert_refused(proc, "the SSH key folder must not be /")
            self.assertEqual(self.env_file.read_bytes(), original)
            self.assertFalse(self.data.exists())
            self.assertEqual(self.project_calls(), [])

    def test_data_dir_that_disagrees_with_existing_env_is_refused(self):
        original = self.write_env()
        proc = self.run_script("--env-file", self.b(self.env_file), "--data-dir", self.b(self.tmp / "elsewhere"))
        self.assert_refused(proc, "differs from HELEN_DATA_DIR")
        self.assertEqual(self.env_file.read_bytes(), original)
        self.assertFalse((self.tmp / "elsewhere").exists())

    def test_existing_env_data_dir_must_be_canonical(self):
        for label, value in {"trailing slash": self.b(self.data) + "/",
                             "dot-dot": self.b(self.tmp) + "/x/../data",
                             "double slash": self.root + "//data",
                             "dot": self.b(self.tmp) + "/./data"}.items():
            with self.subTest(label):
                original = self.write_env(HELEN_DATA_DIR=value)
                proc = self.run_script("--env-file", self.b(self.env_file))
                self.assert_refused(proc, "not in canonical form", f"write it as {self.b(self.data)}")
                self.assertEqual(self.env_file.read_bytes(), original)
                self.assertFalse(self.data.exists())
        # Values the strict line grammar accepts, but that are not an absolute plain path, reach the
        # path check, which names the key. The file stays untouched and docker compose never runs.
        for label, value in {"relative": "data",
                             "relative dot-dot": "../data",
                             "tilde": "~/data",
                             "colon": self.b(self.tmp) + "/a:b",
                             "comma": self.b(self.tmp) + "/a,b",
                             "equals": self.b(self.tmp) + "/a=b",
                             "percent": self.b(self.tmp) + "/50%data"}.items():
            with self.subTest(label):
                self.log.unlink(missing_ok=True)
                original = self.write_env(HELEN_DATA_DIR=value)
                proc = self.run_script("--env-file", self.b(self.env_file))
                self.assert_refused(proc, "HELEN_DATA_DIR in", f"must be an absolute plain path, not '{value}'")
                self.assertNotIn("is not a plain KEY=VALUE line", proc.stderr)
                self.assertEqual(self.env_file.read_bytes(), original)
                self.assertFalse(self.data.exists())
                self.assertEqual(self.project_calls(), [], "refused before docker compose reads the file")
        # A space never reaches the path check: the line grammar refuses the line first and names it.
        with self.subTest("space"):
            self.log.unlink(missing_ok=True)
            line = f"HELEN_DATA_DIR={self.b(self.tmp)}/my data"
            original = self.write_env(HELEN_DATA_DIR=self.b(self.tmp) + "/my data")
            number = original.decode("utf-8").split("\n").index(line) + 1
            proc = self.run_script("--env-file", self.b(self.env_file))
            self.assert_refused(proc, f"line {number} is not a plain KEY=VALUE line")
            self.assertNotIn("absolute plain path", proc.stderr)
            self.assertEqual(self.env_file.read_bytes(), original)
            self.assertFalse(self.data.exists())
            self.assertEqual(self.project_calls(), [], "refused before docker compose reads the file")

    def test_root_container_ids_are_refused(self):
        original = self.write_env(HELEN_UID="0")
        proc = self.run_script(*self.base_args())
        self.assert_refused(proc, "must not be 0")
        self.assertEqual(self.env_file.read_bytes(), original)

    def test_env_file_that_is_a_folder_is_refused(self):
        self.env_file.mkdir(parents=True)
        proc = self.run_script(*self.base_args())
        self.assert_exit(proc, EXIT_REFUSED)
        self.assertFalse(self.data.exists())

    # --- data dir containment and ownership ----------------------------------------------------

    def test_symbolic_links_in_the_data_path_are_refused(self):
        real = self.tmp / "real"
        cases = {
            "data dir is a link": (self.tmp / "data-link", self.tmp / "data-link"),
            "a folder above it is a link": (self.tmp / "parent-link", self.tmp / "parent-link" / "data"),
        }
        for label, (link, data) in cases.items():
            with self.subTest(label):
                self.link(real, link)
                proc = self.run_script("--env-file", self.b(self.env_file), "--data-dir", self.b(data))
                self.assert_refused(proc, f"{self.b(link)} is a symbolic link")
                self.assertEqual(list(real.iterdir()), [], "nothing is created through the link")
                self.assertFalse(self.env_file.exists())

    def test_service_folder_that_is_a_link_is_refused(self):
        self.data.mkdir()
        elsewhere = self.tmp / "elsewhere"
        self.link(elsewhere, self.data / "web-portal")
        proc = self.run_script(*self.base_args())
        self.assert_refused(proc, f"data folder {self.b(self.data)}/web-portal is a symbolic link")
        self.assertEqual(sorted(p.name for p in self.data.iterdir()), ["web-portal"])
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertFalse(self.env_file.exists())

    def test_service_folders_must_belong_to_the_container_user(self):
        self.assert_exit(self.run_script(*self.base_args()), 0)
        original = self.env_file.read_bytes()
        folder = self.data / "web-portal"
        cases = {
            "another owner": (f"{OTHER_UID} {OTHER_UID} 750", f"belongs to {OTHER_UID}:{OTHER_UID}"),
            "writable by everyone": (self.own("757"), "writable by every user"),
            "owner cannot write": (self.own("550"), "cannot read and write"),
        }
        for label, (meta, message) in cases.items():
            with self.subTest(label):
                proc = self.run_script(*self.base_args(), shims=("stat",), FAKE_STAT=self.fake_stat({folder: meta}))
                self.assert_refused(proc, message)
                self.assertEqual(self.env_file.read_bytes(), original)
        proc = self.run_script(*self.base_args(), shims=("stat",), FAKE_STAT=self.fake_stat({self.data: self.own("777")}))
        self.assert_refused(proc, "data dir", "writable by every user")

    def test_a_new_service_folder_with_the_wrong_owner_is_refused(self):
        folder = self.data / "update-feed"
        proc = self.run_script(*self.base_args(), shims=("stat",),
                               FAKE_STAT=self.fake_stat({folder: f"{OTHER_UID} {OTHER_UID} 750"}))
        self.assert_refused(proc, f"created {self.b(folder)}, but it belongs to {OTHER_UID}:{OTHER_UID}")

    def test_non_root_installer_cannot_create_folders_for_another_user(self):
        self.write_env(HELEN_UID="10001", HELEN_GID="10001")
        proc = self.run_script(*self.base_args())
        uid, _ = bash_ids()
        if uid == "0":
            self.assert_exit(proc, 0)  # root gives the new folders to 10001:10001
        else:
            self.assert_refused(proc, "cannot give new data folders to another user")
            self.assertFalse(self.data.exists())

    # --- SSH key folder (R3b #6) ----------------------------------------------------------------

    def test_fresh_install_creates_the_ssh_key_folder_outside_the_data_dir(self):
        proc = self.run_script(*self.base_args())
        self.assert_exit(proc, 0)
        keys = self.ssh / "authorized_keys"
        self.assertEqual(keys.read_bytes(), b"")
        if os.name != "nt":
            self.assertEqual(self.ssh.stat().st_mode & 0o777, 0o755)
            self.assertEqual(keys.stat().st_mode & 0o777, 0o644)
        self.assertIn(f"created {self.b(keys)} (mode 644, empty)", proc.stdout)
        self.assertEqual(sorted(p.name for p in self.ssh.iterdir()), ["authorized_keys"], "no staged file is left")
        self.assertEqual(list((self.data / "mnemonic-git").iterdir()), [], "nothing is put in the data dir")
        self.assertEqual(self.env_values()["HELEN_SSH_AUTH_DIR"], self.b(self.ssh))
        keys.write_bytes(b"# one public key per line\n")
        rerun = self.run_script(*self.base_args())
        self.assert_exit(rerun, 0)
        self.assertIn(f"kept {self.b(keys)}", rerun.stdout)
        self.assertEqual(keys.read_bytes(), b"# one public key per line\n", "an existing key file is never replaced")

    def test_ssh_key_folder_in_or_around_the_data_dir_is_refused(self):
        plain = ["--env-file", self.b(self.env_file), "--data-dir", self.b(self.data)]
        for label, path in {"inside a service folder": self.data / "mnemonic-git" / "ssh",
                            "the data dir itself": self.data,
                            "a folder that holds the data dir": self.tmp}.items():
            with self.subTest(label):
                proc = self.run_script(*plain, "--ssh-auth-dir", self.b(path))
                self.assert_refused(proc, "must be outside the data dir")
                self.assertFalse(self.env_file.exists())
                self.assertFalse(self.data.exists())
        with self.subTest("value from an existing env file"):
            original = self.write_env(HELEN_SSH_AUTH_DIR=self.b(self.data / "mnemonic-git"))
            proc = self.run_script("--env-file", self.b(self.env_file))
            self.assert_refused(proc, "must be outside the data dir")
            self.assertEqual(self.env_file.read_bytes(), original)
            self.assertFalse(self.data.exists())
        with self.subTest("flag that disagrees with the env file"):
            original = self.write_env()
            proc = self.run_script(*plain, "--ssh-auth-dir", self.b(self.tmp / "other-ssh"))
            self.assert_refused(proc, "differs from HELEN_SSH_AUTH_DIR")
            self.assertEqual(self.env_file.read_bytes(), original)
        with self.subTest("env value not in canonical form"):
            self.write_env(HELEN_SSH_AUTH_DIR=self.b(self.ssh) + "/")
            self.assert_refused(self.run_script("--env-file", self.b(self.env_file)), "not in canonical form")

    def test_ssh_key_folder_links_owners_and_modes_are_checked(self):
        real = self.tmp / "real-etc"
        linked = self.tmp / "link-etc"
        self.link(real, linked)
        proc = self.run_script("--env-file", self.b(self.env_file), "--data-dir", self.b(self.data),
                               "--ssh-auth-dir", self.b(linked / "ssh"))
        self.assert_refused(proc, f"SSH key folder: {self.b(linked)} is a symbolic link")
        self.assertEqual(list(real.iterdir()), [], "nothing is created through the link")
        self.assertFalse(self.env_file.exists())
        keys = self.ssh / "authorized_keys"
        self.ssh.mkdir(parents=True)
        keys.write_bytes(b"")
        cases = {
            "folder of another user": ({self.ssh: f"{OTHER_UID} {OTHER_UID} 755"},
                                       f"SSH key folder: {self.b(self.ssh)} belongs to uid {OTHER_UID}"),
            "group-writable folder": ({self.ssh: self.own("775")}, f"SSH key folder: {self.b(self.ssh)} can be changed"),
            "world-writable folder above it": ({self.ssh.parent: self.own("777")},
                                               f"SSH key folder: {self.b(self.ssh.parent)} can be changed"),
            "key file of the container user": ({keys: f"{OTHER_UID} {OTHER_UID} 644"},
                                               f"SSH key file: {self.b(keys)} belongs to uid {OTHER_UID}"),
            "world-writable key file": ({keys: self.own("666")}, f"SSH key file: {self.b(keys)} can be changed"),
        }
        for label, (entries, message) in cases.items():
            with self.subTest(label):
                proc = self.run_script(*self.base_args(), shims=("stat",), FAKE_STAT=self.fake_stat(entries))
                self.assert_refused(proc, message)
                self.assertFalse(self.env_file.exists())
                self.assertFalse(self.data.exists())
                self.assertEqual(keys.read_bytes(), b"")
        keys.unlink()
        keys.mkdir()
        proc = self.run_script(*self.base_args())
        self.assert_refused(proc, f"SSH key file: {self.b(keys)} is not a regular file")
        self.assertFalse(self.env_file.exists())

    # --- images --------------------------------------------------------------------------------

    def test_ready_only_when_every_image_is_on_the_host(self):
        proc = self.run_script(*self.base_args())
        self.assert_exit(proc, 0)
        self.assertIn("images: all 4 image(s) for profile core are on this host", proc.stdout)
        self.assertIn("ready: profile core", proc.stdout)
        inspected = [call.rsplit(" ", 1)[1] for call in self.docker_calls() if call.startswith("image inspect")]
        self.assertEqual(inspected, profile_images("core"))

    def test_missing_images_are_listed_with_load_steps_and_ready_is_not_claimed(self):
        cases = {
            "none": ("none", 4, profile_images("core")),
            "one present": (profile_images("core")[0], 3, profile_images("core")[1:]),
        }
        for label, (present, count, missing) in cases.items():
            with self.subTest(label):
                proc = self.run_script(*self.base_args(), FAKE_IMAGES=present)
                self.assert_exit(proc, 0)
                self.assertNotIn("ready:", proc.stdout)
                self.assertIn("prepared, images missing: profile core", proc.stdout)
                self.assertIn(f"{count} of 4 image(s) for profile core are not on this host yet", proc.stderr)
                for image in missing:
                    self.assertIn(f"  {image}\n", proc.stderr)
                self.assertIn("docker load -i", proc.stderr)
                self.assertIn("--profile core pull", proc.stderr)

    def test_gpu_profile_checks_all_seven_images_from_the_env_file(self):
        self.write_env(HELEN_IMAGE_PREFIX="registry.example.com/helen")
        proc = self.run_script(*self.base_args(), "--profile", "gpu", FAKE_DOCKER_NVIDIA="1", FAKE_IMAGES="none")
        self.assert_exit(proc, 0)
        self.assertIn("7 of 7 image(s) for profile gpu", proc.stderr)
        inspected = [call.rsplit(" ", 1)[1] for call in self.docker_calls() if call.startswith("image inspect")]
        self.assertEqual(inspected, profile_images("gpu", prefix="registry.example.com/helen"))

    def test_image_listing_failure_is_reported_honestly(self):
        proc = self.run_script(*self.base_args(), FAKE_COMPOSE_IMAGES="fail")
        self.assert_exit(proc, 0)
        self.assertIn("could not list the images", proc.stderr)
        self.assertIn("the images were not checked", proc.stdout)
        self.assertNotIn("ready:", proc.stdout)

    # --- systemd -------------------------------------------------------------------------------

    def unit_lines(self, install: Path, env_file: Path, profile_flags: str) -> list[str]:
        command = (f"{ENV_BIN} -i PATH={UNIT_PATH} DOCKER_CONFIG={self.b(install)}/docker-config "
                   f"{self.b(self.bin / 'fake-docker')} compose {PROJECT_FLAG} "
                   f"--env-file {self.b(env_file)} -f {self.b(install)}/docker-compose.yml {profile_flags}")
        return ["Requires=docker.service", "Type=oneshot", "RemainAfterExit=yes",
                f"WorkingDirectory={self.b(install)}", f"ExecStart={command} up -d --remove-orphans",
                f"ExecStop={command} down", "WantedBy=multi-user.target"]

    def test_install_systemd_copies_the_bundle_and_writes_a_unit_for_each_profile(self):
        for profile, args, env, flags in (
                ("core", [], {}, "--profile core"),
                ("gpu", ["--profile", "gpu"], {"FAKE_DOCKER_NVIDIA": "1"}, "--profile core --profile gpu")):
            with self.subTest(profile=profile):
                units = self.tmp / f"units-{profile}"
                install = self.tmp / f"opt-{profile}"
                units.mkdir()
                proc = self.run_script(*self.base_args(), *args, *self.systemd_args(install, units), **env)
                self.assert_exit(proc, 0)
                unit = units / "helen-server.service"
                text = unit.read_text(encoding="utf-8")
                for expected in self.unit_lines(install, self.env_file, flags):
                    self.assertIn(expected, text.split("\n"))
                self.assertNotIn("\r", text)
                self.assertNotIn("UnsetEnvironment", text)
                self.assertNotIn(self.b(self.bundle), text, "the unit never runs the unpacked bundle folder")
                for name in BUNDLE_FILES:
                    self.assertEqual((install / name).read_bytes(), (SERVER / name).read_bytes())
                self.assert_no_stage_files(install)
                if os.name != "nt":
                    self.assertEqual(unit.stat().st_mode & 0o777, 0o644)
                    self.assertEqual((install / "install-helen-server.sh").stat().st_mode & 0o777, 0o755)
                    self.assertEqual((install / "docker-compose.yml").stat().st_mode & 0o777, 0o644)
                self.assertIn("systemctl was not run", proc.stdout)
                rerun = self.run_script(*self.base_args(), *args, *self.systemd_args(install, units), **env)
                self.assert_exit(rerun, 0)
                self.assertIn("already up to date", rerun.stdout)
                self.assertIn(f"kept {self.b(install)}/docker-compose.yml", rerun.stdout)

    def test_install_dir_holds_the_env_file_by_default(self):
        self.units.mkdir()
        proc = self.run_script("--data-dir", self.b(self.data), *self.ssh_args(), *self.systemd_args())
        self.assert_exit(proc, 0)
        env_file = self.install / ".env"
        self.assertTrue(env_file.is_file())
        self.assertFalse((self.bundle / ".env").exists())
        text = (self.units / "helen-server.service").read_text(encoding="utf-8")
        for expected in self.unit_lines(self.install, env_file, "--profile core"):
            self.assertIn(expected, text.split("\n"))
        self.assertEqual(sorted(p.name for p in self.install.iterdir()), sorted([".env", *BUNDLE_FILES]))

    def test_upgrade_replaces_bundle_files_but_never_the_env_file(self):
        self.units.mkdir()
        self.assert_exit(self.run_script(*self.base_args(), *self.systemd_args()), 0)
        env_before = self.env_file.read_bytes()
        (self.install / "docker-compose.yml").write_bytes(b"name: older-release\n")
        proc = self.run_script(*self.base_args(), *self.systemd_args())
        self.assert_exit(proc, 0)
        self.assertIn(f"installed {self.b(self.install)}/docker-compose.yml", proc.stdout)
        self.assertEqual((self.install / "docker-compose.yml").read_bytes(), COMPOSE_PATH.read_bytes())
        self.assertEqual(self.env_file.read_bytes(), env_before)
        self.assert_no_stage_files(self.install)

    def test_running_from_the_install_dir_copies_nothing(self):
        self.units.mkdir()
        self.assert_exit(self.run_script(*self.base_args(), *self.systemd_args()), 0)
        proc = self.run_script(*self.base_args(), *self.systemd_args(), script=self.install / "install-helen-server.sh")
        self.assert_exit(proc, 0)
        self.assertIn(f"the bundle already runs from {self.b(self.install)}", proc.stdout)
        self.assertIn("already up to date", proc.stdout)

    def test_existing_unit_with_other_content_is_refused_before_any_write(self):
        self.units.mkdir()
        unit = self.units / "helen-server.service"
        unit.write_bytes(b"[Unit]\nDescription=someone else's unit\n")
        proc = self.run_script(*self.base_args(), *self.systemd_args())
        self.assert_exit(proc, EXIT_REFUSED)
        self.assertEqual(unit.read_bytes(), b"[Unit]\nDescription=someone else's unit\n")
        self.assertFalse(self.env_file.exists(), "preflight refuses before the env file is created")
        self.assertFalse(self.data.exists())
        self.assertFalse(self.install.exists())

    def test_missing_unit_folder_is_refused(self):
        proc = self.run_script(*self.base_args(), *self.systemd_args())
        self.assert_exit(proc, EXIT_REFUSED)
        self.assert_nothing_written()

    def test_bundle_name_in_the_install_dir_that_is_not_a_file_is_refused(self):
        self.units.mkdir()
        (self.install / "docker-compose.yml").mkdir(parents=True)
        proc = self.run_script(*self.base_args(), *self.systemd_args())
        self.assert_refused(proc, "is not a regular file")
        self.assertFalse(self.env_file.exists())
        self.assertFalse(self.data.exists())

    def test_install_dir_that_is_a_link_is_refused(self):
        self.units.mkdir()
        real = self.tmp / "real-opt"
        self.link(real, self.install)
        proc = self.run_script(*self.base_args(), *self.systemd_args())
        self.assert_refused(proc, "symbolic link")
        self.assertEqual(list(real.iterdir()), [])
        self.assertFalse(self.env_file.exists())
        self.assertFalse(self.data.exists())

    def test_systemd_paths_must_be_owned_by_root_or_the_installer_and_not_group_writable(self):
        self.units.mkdir()
        (self.tmp / "opt").mkdir()
        self.env_file.parent.mkdir()
        (self.tmp / "var").mkdir()
        data = self.tmp / "var" / "data"
        uid, _ = bash_ids()
        owners = "root" if uid == "0" else f"root or uid {uid}"
        cases = {
            "install dir parent of another user": (
                {self.tmp / "opt": f"{OTHER_UID} {OTHER_UID} 755"},
                f"install dir: {self.b(self.tmp / 'opt')} belongs to uid {OTHER_UID}, but root relies on it, so it "
                f"must belong to {owners}"),
            "group-writable env folder": (
                {self.env_file.parent: self.own("775")},
                f"env file: {self.b(self.env_file.parent)} can be changed by its group or by other users"),
            "world-writable sticky folder above the data dir": (
                {self.tmp / "var": "0 0 1777"},
                f"data dir: {self.b(self.tmp / 'var')} can be changed by its group or by other users (mode 1777)"),
            "group-writable unit folder": (
                {self.units: self.own("775")},
                f"unit folder: {self.b(self.units)} can be changed"),
            "group-writable folder high up the chain": (
                {self.tmp: self.own("770")},
                f"{self.b(self.tmp)} can be changed"),
        }
        for label, (entries, message) in cases.items():
            with self.subTest(label):
                proc = self.run_script("--env-file", self.b(self.env_file), "--data-dir", self.b(data),
                                       *self.ssh_args(), *self.systemd_args(), shims=("stat",),
                                       FAKE_STAT=self.fake_stat(entries))
                self.assert_refused(proc, message)
                self.assertFalse(self.env_file.exists())
                self.assertFalse(data.exists())
                self.assertFalse(self.install.exists())
                self.assertFalse((self.units / "helen-server.service").exists())
        # The same group-writable env folder is accepted when no unit is installed.
        proc = self.run_script("--env-file", self.b(self.env_file), "--data-dir", self.b(data), *self.ssh_args(),
                               shims=("stat",), FAKE_STAT=self.fake_stat({self.env_file.parent: self.own("775")}))
        self.assert_exit(proc, 0)

    def test_existing_env_file_of_another_user_is_refused_for_systemd(self):
        self.units.mkdir()
        original = self.write_env()
        proc = self.run_script(*self.base_args(), *self.systemd_args(), shims=("stat",),
                               FAKE_STAT=self.fake_stat({self.env_file: f"{OTHER_UID} {OTHER_UID} 600"}))
        self.assert_refused(proc, f"env file: {self.b(self.env_file)} belongs to uid {OTHER_UID}")
        self.assertEqual(self.env_file.read_bytes(), original)
        self.assertFalse(self.install.exists())
        self.assertFalse(self.data.exists())

    def test_kept_unit_and_bundle_files_must_be_trusted(self):
        """R3b #1, R4b: a matching file root would keep is only kept when it is trusted at that moment;
        a matching file that root cannot trust is replaced by a staged copy, never kept."""
        self.units.mkdir()
        self.assert_exit(self.run_script(*self.base_args(), *self.systemd_args()), 0)
        unit = self.units / "helen-server.service"
        compose = self.install / "docker-compose.yml"
        unit_bytes = unit.read_bytes()
        env_before = self.env_file.read_bytes()
        cases = {
            "kept unit of another user": ({unit: f"{OTHER_UID} {OTHER_UID} 644"}, unit,
                                          f"replaced {self.b(unit)}: it matched"),
            "group-writable kept unit": ({unit: self.own("664")}, unit, f"replaced {self.b(unit)}: it matched"),
            "kept compose file of another user": ({compose: f"{OTHER_UID} {OTHER_UID} 644"}, compose,
                                                  f"installed {self.b(compose)}"),
            "world-writable kept compose file": ({compose: self.own("646")}, compose, f"installed {self.b(compose)}"),
        }
        for label, (entries, path, message) in cases.items():
            with self.subTest(label):
                if "of another user" in label:  # the dry run reports the same decision; one run per file
                    dry = self.run_script(*self.base_args(), *self.systemd_args(), "--dry-run", shims=("stat",),
                                          FAKE_STAT=self.fake_stat(entries))
                    self.assert_exit(dry, 0)
                    self.assertNotIn(f"would keep {self.b(path)}", dry.stdout)
                proc = self.run_script(*self.base_args(), *self.systemd_args(), shims=("stat",),
                                       FAKE_STAT=self.fake_stat(entries))
                self.assert_exit(proc, 0)
                self.assertIn(message, proc.stdout)
                self.assertNotIn(f"kept {self.b(path)}", proc.stdout)
                self.assertEqual(unit.read_bytes(), unit_bytes)
                self.assertEqual(compose.read_bytes(), COMPOSE_PATH.read_bytes())
                self.assertEqual(self.env_file.read_bytes(), env_before)
                self.assert_no_stage_files(self.install)
                self.assert_no_stage_files(self.units)
        # A compose file that differs is replaced by a new file, so the old file's owner does not matter.
        compose.write_bytes(b"name: older-release\n")
        proc = self.run_script(*self.base_args(), *self.systemd_args(), shims=("stat",),
                               FAKE_STAT=self.fake_stat({compose: f"{OTHER_UID} {OTHER_UID} 644"}))
        self.assert_exit(proc, 0)
        self.assertEqual(compose.read_bytes(), COMPOSE_PATH.read_bytes())

    def test_bundle_file_swapped_during_the_run_is_replaced_not_kept(self):
        """R4b (Elder 2 P0 #1): a compose file that differs at preflight and is swapped for a matching
        copy owned by another user while the installer runs must not be kept unchecked."""
        self.units.mkdir()
        self.assert_exit(self.run_script(*self.base_args(), *self.systemd_args()), 0)
        compose = self.install / "docker-compose.yml"
        compose.write_bytes(b"name: older-release\n")
        proc = self.run_script(*self.base_args(), *self.systemd_args(), shims=("stat",),
                               FAKE_STAT=self.fake_stat({compose: f"{OTHER_UID} {OTHER_UID} 644"}),
                               FAKE_SWAP_SRC=self.b(self.bundle / "docker-compose.yml"),
                               FAKE_SWAP_DEST=self.b(compose))
        self.assert_exit(proc, 0)
        self.assertIn(f"installed {self.b(compose)}", proc.stdout)
        self.assertNotIn(f"kept {self.b(compose)}", proc.stdout)
        self.assertEqual(compose.read_bytes(), COMPOSE_PATH.read_bytes())
        self.assert_no_stage_files(self.install)

    def test_running_from_an_untrusted_install_dir_copy_is_refused(self):
        """A bundle that already runs from the install dir is used in place, so its files must be trusted."""
        self.units.mkdir()
        self.assert_exit(self.run_script(*self.base_args(), *self.systemd_args()), 0)
        compose = self.install / "docker-compose.yml"
        proc = self.run_script(*self.base_args(), *self.systemd_args(), script=self.install / "install-helen-server.sh",
                               shims=("stat",), FAKE_STAT=self.fake_stat({compose: f"{OTHER_UID} {OTHER_UID} 644"}))
        self.assert_refused(proc, f"install dir: {self.b(compose)} belongs to uid {OTHER_UID}")

    def test_docker_cli_and_every_link_to_it_must_be_trusted_for_systemd(self):
        """R3b #1: root runs the docker path written into ExecStart, so the file, every folder above it
        and every link on the way must be root's (or the installer user's) and not group-writable."""
        self.units.mkdir()
        docker = self.bin / "fake-docker"
        linked = self.tmp / "bin-link"
        self.link(self.bin, linked)
        via_link = {"HELEN_DOCKER_BIN": self.b(linked / "fake-docker")}
        cases = {
            "docker of another user": ({docker: f"{OTHER_UID} {OTHER_UID} 755"}, {},
                                       f"Docker CLI: {self.b(docker)} belongs to uid {OTHER_UID}"),
            "group-writable docker": ({docker: self.own("775")}, {}, f"Docker CLI: {self.b(docker)} can be changed"),
            "group-writable folder above docker": ({self.bin: self.own("775")}, {},
                                                   f"Docker CLI: {self.b(self.bin)} can be changed"),
            "link of another user": ({linked: f"{OTHER_UID} {OTHER_UID} 777"}, via_link,
                                     f"Docker CLI: {self.b(linked)} belongs to uid {OTHER_UID}"),
            "group-writable folder behind a link": ({self.bin: self.own("775")}, via_link,
                                                    f"Docker CLI: {self.b(self.bin)} can be changed"),
        }
        for label, (entries, env, message) in cases.items():
            # R4b: --dry-run runs the same checks first; one case proves it.
            modes = ([], ["--dry-run"]) if label == "docker of another user" else ([],)
            for mode in modes:
                with self.subTest(label, mode=mode):
                    proc = self.run_script(*self.base_args(), *self.systemd_args(), *mode, shims=("stat",),
                                           FAKE_STAT=self.fake_stat(entries), **env)
                    self.assert_refused(proc, message)
                    self.assert_nothing_written()
                    self.assertEqual(self.docker_calls(), [], "R4b: refused before docker runs even once")
        # A trusted link is accepted and written into the unit as given.
        proc = self.run_script(*self.base_args(), *self.systemd_args(), "--dry-run", **via_link)
        self.assert_exit(proc, 0)
        self.assertIn(f"ExecStart={ENV_BIN} -i PATH={UNIT_PATH} DOCKER_CONFIG={self.b(self.install)}/docker-config "
                      f"{self.b(linked)}/fake-docker compose ", proc.stdout)
        # Without --install-systemd, docker only runs as root when this script does; only then is the
        # docker path checked.
        self.log.unlink(missing_ok=True)
        proc = self.run_script(*self.base_args(), "--dry-run", shims=("stat",),
                               FAKE_STAT=self.fake_stat({docker: f"{OTHER_UID} {OTHER_UID} 755"}))
        uid, _ = bash_ids()
        if uid == "0":
            self.assert_refused(proc, f"Docker CLI: {self.b(docker)} belongs to uid {OTHER_UID}")
            self.assertEqual(self.docker_calls(), [])
        else:
            self.assert_exit(proc, 0)

    def test_compose_plugin_must_be_trusted_before_docker_runs(self):
        """R4b (Elder 2 P0): root never runs docker or its Compose plugin before both pass the trust walk,
        with or without --dry-run."""
        self.units.mkdir()
        cases = {
            "plugin of another user": ({self.plugin: f"{OTHER_UID} {OTHER_UID} 755"}, {},
                                       f"Docker Compose plugin: {self.b(self.plugin)} belongs to uid {OTHER_UID}"),
            "group-writable plugin": ({self.plugin: self.own("775")}, {},
                                      f"Docker Compose plugin: {self.b(self.plugin)} can be changed"),
            "missing plugin": ({}, {"HELEN_DOCKER_COMPOSE_PLUGIN": self.b(self.bin / "no-such-plugin")},
                               f"Docker Compose plugin: {self.b(self.bin / 'no-such-plugin')} does not exist"),
        }
        for label, (entries, env, message) in cases.items():
            modes = ([], ["--dry-run"]) if label == "plugin of another user" else ([],)
            for mode in modes:
                with self.subTest(label, mode=mode):
                    proc = self.run_script(*self.base_args(), *self.systemd_args(), *mode, shims=("stat",),
                                           FAKE_STAT=self.fake_stat(entries), **env)
                    self.assert_refused(proc, message)
                    self.assert_nothing_written()
                    self.assertEqual(self.docker_calls(), [], "refused before docker runs even once")

    def test_untrusted_temporary_folder_is_refused_before_docker_runs(self):
        """R5b (Elder 2 P0 #1): the private folder that holds root's Docker client config, new secrets
        and the staged unit is only made in a folder whose whole chain nobody else can rename entries
        in; a sticky folder owned by root, such as /tmp, passes."""
        self.units.mkdir()
        uid, _ = bash_ids()
        owners = "root" if uid == "0" else f"root or uid {uid}"
        temp = self.b(self.private)
        linked = self.tmp / "tmp-link"
        self.link(self.private, linked)
        missing = self.tmp / "no-such-tmp"
        cases = {
            "folder of another user": (
                {self.private: f"{OTHER_UID} {OTHER_UID} 700"}, {},
                f"temporary folder: {temp} belongs to uid {OTHER_UID}, but the installer keeps private files "
                f"below it, so it must belong to {owners}"),
            "sticky folder of another user": ({self.private: f"{OTHER_UID} {OTHER_UID} 1777"}, {},
                                              f"temporary folder: {temp} belongs to uid {OTHER_UID}"),
            "group-writable folder": ({self.private: self.own("770")}, {},
                                      f"temporary folder: {temp} can be changed by its group or by other users "
                                      "(mode 770)"),
            "world-writable folder of root without the sticky bit": (
                {self.private: "0 0 777"}, {},
                f"temporary folder: {temp} can be changed by its group or by other users (mode 777) and is not a "
                "sticky folder owned by root"),
            "group-writable folder above it": ({self.tmp: self.own("775")}, {},
                                               f"temporary folder: {self.b(self.tmp)} can be changed"),
            "symbolic link": ({}, {"TMPDIR": self.b(linked)}, f"temporary folder: {self.b(linked)} is a symbolic link"),
            "missing folder": ({}, {"TMPDIR": self.b(missing)},
                               f"temporary folder: {self.b(missing)} is not an existing folder"),
        }
        if uid != "0":
            cases["sticky folder of the installer user, not root"] = (
                {self.private: self.own("1777")}, {},
                f"temporary folder: {temp} can be changed by its group or by other users (mode 1777) and is not a "
                "sticky folder owned by root")
        for label, (entries, env, message) in cases.items():
            modes = ([], [*self.systemd_args(), "--dry-run"]) if label == "folder of another user" else ([],)
            for mode in modes:
                with self.subTest(label, mode=mode):
                    proc = self.run_script(*self.base_args(), *mode, shims=("stat",),
                                           FAKE_STAT=self.fake_stat(entries), **env)
                    self.assert_refused(proc, message)
                    self.assert_nothing_written()
                    self.assertEqual(self.docker_calls(), [], "refused before docker runs even once")
                    self.assertFalse(missing.exists())
        # A sticky folder owned by root, like /tmp, is used: every docker call sees a config folder in it.
        proc = self.run_script(*self.base_args(), *self.systemd_args(), "--dry-run", shims=("stat",),
                               FAKE_STAT=self.fake_stat({self.private: "0 0 1777"}))
        self.assert_exit(proc, 0)
        seen = self.config_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(seen)
        for value in seen:
            self.assertRegex(value, rf"^{re.escape(temp)}/helen-install\.[^/]+/docker-config$")

    def test_docker_runs_with_an_isolated_client_config(self):
        """R4b (Elder 2 P0): root preflight and the unit never read a CLI plugin from a home folder."""
        self.units.mkdir()
        user_config = self.tmp / "home" / ".docker"
        write_program(user_config / "cli-plugins" / "docker-compose", FAKE_COMPOSE_PLUGIN)
        proc = self.run_script(*self.base_args(), *self.systemd_args(), "--dry-run",
                               DOCKER_CONFIG=self.b(user_config))
        self.assert_exit(proc, 0)
        seen = self.config_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(seen)
        isolated = re.compile(rf"{re.escape(self.b(self.private))}/[^/]+/docker-config")
        for value in seen:
            self.assertRegex(value, isolated, "every docker call sees the private, empty config folder")
        self.assertIn(f"ExecStart={ENV_BIN} -i PATH={UNIT_PATH} DOCKER_CONFIG={self.b(self.install)}/docker-config ",
                      proc.stdout)
        # Without root and without a unit, docker runs as the calling user with that user's own config.
        uid, _ = bash_ids()
        if uid != "0":
            self.config_log.unlink()
            self.assert_exit(self.run_script(*self.base_args(), "--dry-run", DOCKER_CONFIG=self.b(user_config)), 0)
            self.assertEqual(set(self.config_log.read_text(encoding="utf-8").splitlines()), {self.b(user_config)})

    def test_unit_docker_config_folder_must_hold_no_config_or_plugins(self):
        self.units.mkdir()
        folder = self.install / "docker-config"
        for name in ("config.json", "cli-plugins"):
            with self.subTest(name):
                path = folder / name
                if name == "config.json":
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'{"cliPluginsExtraDirs": ["/srv/untrusted-plugins"]}\n')
                else:
                    path.mkdir(parents=True)
                proc = self.run_script(*self.base_args(), *self.systemd_args())
                self.assert_refused(proc, f"Docker config folder: {self.b(path)} exists")
                self.assertFalse(self.env_file.exists())
                self.assertFalse(self.data.exists())
                self.assertFalse((self.units / "helen-server.service").exists())
                if path.is_dir():
                    path.rmdir()
                else:
                    path.unlink()
        with self.subTest("empty folder"):
            self.assert_exit(self.run_script(*self.base_args(), *self.systemd_args(), "--dry-run"), 0)
        with self.subTest("folder of another user"):
            proc = self.run_script(*self.base_args(), *self.systemd_args(), shims=("stat",),
                                   FAKE_STAT=self.fake_stat({folder: f"{OTHER_UID} {OTHER_UID} 755"}))
            self.assert_refused(proc, f"Docker config folder: {self.b(folder)} belongs to uid {OTHER_UID}")
        folder.rmdir()
        with self.subTest("link"):
            self.link(self.tmp / "elsewhere-config", folder)
            proc = self.run_script(*self.base_args(), *self.systemd_args())
            self.assert_refused(proc, f"Docker config folder: {self.b(folder)} is a symbolic link")

    def test_unit_path_folders_must_be_trusted(self):
        """R4b (Elder 1 P2): Docker may start helpers from the unit's PATH, so its folders are walked."""
        self.units.mkdir()
        fake = f"/bin={OTHER_UID} {OTHER_UID} 755"
        proc = self.run_script(*self.base_args(), *self.systemd_args(), "--dry-run", shims=("stat",), FAKE_STAT=fake)
        self.assert_refused(proc, f"unit PATH folder: /bin belongs to uid {OTHER_UID}")
        self.assertEqual(self.docker_calls(), [])
        uid, _ = bash_ids()
        if uid != "0":  # no unit and no root: the unit PATH is not used
            self.assert_exit(self.run_script(*self.base_args(), "--dry-run", shims=("stat",), FAKE_STAT=fake), 0)

    def test_compose_project_name_is_pinned_everywhere(self):
        """R4b (Elder 2 P1): no COMPOSE_PROJECT_NAME can point "up --remove-orphans" at another stack."""
        self.assertEqual(compose_doc()["name"], COMPOSE_PROJECT)
        self.units.mkdir()
        proc = self.run_script(*self.base_args(), *self.systemd_args())
        self.assert_exit(proc, 0)
        calls = self.project_calls()
        self.assertTrue(calls)
        for call in calls:
            self.assertTrue(call.startswith(f"compose {PROJECT_FLAG} --env-file "), call)
        text = (self.units / "helen-server.service").read_text(encoding="utf-8")
        for prefix, action in (("ExecStart=", " up -d --remove-orphans"), ("ExecStop=", " down")):
            line = next(line for line in text.split("\n") if line.startswith(prefix))
            self.assertTrue(line.endswith(action), line)
            self.assertIn(f" compose {PROJECT_FLAG} --env-file ", line)
            self.assertLess(line.index(PROJECT_FLAG), line.index(action))
        plain = self.run_script(*self.base_args())
        self.assert_exit(plain, 0)
        self.assertIn(f"compose {PROJECT_FLAG} --env-file {self.b(self.env_file)} ", plain.stdout)

    def test_unit_start_command_passes_no_inherited_variable_to_compose(self):
        """R3b #6 (P1): every HELEN_*, COMPOSE_* or other variable of the service manager is dropped."""
        self.units.mkdir()
        self.assert_exit(self.run_script(*self.base_args(), *self.systemd_args()), 0)
        text = (self.units / "helen-server.service").read_text(encoding="utf-8")
        start = next(line for line in text.split("\n") if line.startswith("ExecStart="))
        argv = start[len("ExecStart="):].split()
        self.assertEqual(argv[:3], [ENV_BIN, "-i", f"PATH={UNIT_PATH}"])
        write_program(self.bin / "fake-docker", "#!/usr/bin/env bash\nenv\n")  # prints what Compose would see
        env = {k: v for k, v in support.clean_env().items() if not k.startswith(("HELEN_", "COMPOSE_", "FAKE_"))}
        env.update(HELEN_BIND_ADDRESS="0.0.0.0", HELEN_DATA_DIR="/elsewhere", HELEN_SOME_NEW_SETTING="1",
                   COMPOSE_PROFILES="gpu", COMPOSE_PROJECT_NAME="other", COMPOSE_ANY_FUTURE_NAME="1",
                   UNRELATED_MANAGER_VARIABLE="1")
        proc = subprocess.run([BASH, "-c", 'exec "$@"', "unit", *argv], cwd=self.tmp, env=env, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=120, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        names = {line.split("=", 1)[0] for line in proc.stdout.splitlines() if "=" in line}
        self.assertEqual({n for n in names if n.startswith(("HELEN_", "COMPOSE_"))}, set(), proc.stdout)
        self.assertNotIn("UNRELATED_MANAGER_VARIABLE", names)
        self.assertIn(f"PATH={UNIT_PATH}", proc.stdout.splitlines())
        self.assertIn(f"DOCKER_CONFIG={self.b(self.install)}/docker-config", proc.stdout.splitlines())

    def test_default_unit_folder_is_the_system_folder(self):
        self.assertIn(f'readonly system_unit_dir="{SYSTEM_UNIT_DIR}"', script_text())


# ---------------------------------------------------------------------------
# Packaging through installer/windows/build_release.py
# ---------------------------------------------------------------------------

def run_build_release(*argv: object) -> tuple[int, dict]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = BR.main([str(a) for a in argv] + ["--json"], env={})
    try:
        return code, json.loads(out.getvalue())
    except json.JSONDecodeError as exc:
        raise AssertionError(f"no JSON report (exit {code}): {out.getvalue()}{err.getvalue()}") from exc


class ServerBundlePackagingTests(unittest.TestCase):
    def setUp(self) -> None:
        # Run as root, the installer walks the docker path, so the temporary folder must pass that walk.
        tmp = tempfile.TemporaryDirectory(dir=installer_temp_base())
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        code, report = run_build_release("smoke-payload", "--dest", self.tmp / "payload")
        self.assertEqual(code, 0, report)
        self.prefix = BR.SERVER_PREFIX.format(version=RELEASE)

    def build(self, out: Path, server: Path | None = None) -> dict:
        args: list[object] = ["build", "--input", self.tmp / "payload", "--out", out]
        if server is not None:
            args += ["--server-dir", server]
        code, report = run_build_release(*args)
        self.assertEqual(code, 0, report)
        self.assertFalse(any("docker-compose.yml" in w for w in report["warnings"]), report["warnings"])
        return report

    def members(self, report: dict) -> dict[str, tarfile.TarInfo]:
        archive = Path(report["distDir"]) / BR.SERVER_ARCHIVE.format(version=RELEASE)
        with tarfile.open(archive, "r:gz") as tar:
            return {m.name: m for m in tar.getmembers()}

    def test_repository_bundle_ships_exactly_the_four_files(self):
        report = self.build(self.tmp / "out")
        members = self.members(report)
        expected = {self.prefix} | {f"{self.prefix}/{name}" for name in BUNDLE_FILES}
        self.assertEqual(set(members), expected)
        self.assertEqual(members[f"{self.prefix}/install-helen-server.sh"].mode, 0o755)
        for name in ("docker-compose.yml", ".env.example", "README.md"):
            self.assertEqual(members[f"{self.prefix}/{name}"].mode, 0o644)
        code, verify = run_build_release("verify", "--dist", report["distDir"])
        self.assertEqual(code, 0, verify)

    def test_real_env_files_are_excluded_and_the_template_kept(self):
        server = self.tmp / "server"
        shutil.copytree(SERVER, server, ignore=lambda _dir, names: [n for n in names if n not in BUNDLE_FILES])
        (server / ".env").write_bytes(filled_env().encode("utf-8"))
        (server / ".env.4242.tmp").write_bytes(filled_env().encode("utf-8"))
        (server / ".env.local").write_bytes(b"HELEN_TZ=UTC\n")
        report = self.build(self.tmp / "out", server)
        names = set(self.members(report))
        for name in (".env", ".env.4242.tmp", ".env.local"):
            self.assertNotIn(f"{self.prefix}/{name}", names)
        self.assertIn(f"{self.prefix}/.env.example", names)
        # R3a: the report names each left-out file only by the SHA-256 of its path, never the path.
        excluded = report["server"]["excluded"]
        for item in excluded:
            self.assertEqual(sorted(item), ["pathSha256", "reason"], item)
        reasons = {item["pathSha256"]: item["reason"] for item in excluded}
        self.assertEqual(reasons, {BR.path_digest(".env"): "secret", BR.path_digest(".env.local"): "secret",
                                   BR.path_digest(".env.4242.tmp"): "transient"})
        self.assertEqual(report["server"]["excludedCounts"], {"secret": 2, "transient": 1})
        self.assertNotIn(BR.path_digest(".env.example"), reasons, "the template is shipped, not left out")
        written = (self.tmp / "out" / BR.REPORT_NAME).read_text(encoding="utf-8")
        for text in (json.dumps(report), written):
            for name in ('".env"', ".env.local", ".env.4242.tmp"):
                self.assertNotIn(name, text, "no left-out path reaches the build report")

    def test_shipped_files_are_byte_identical_lf_and_the_installer_runs(self):
        if BASH is None:
            self.fail("bash is required to run the packaged installer; install Git for Windows or bash")
        report = self.build(self.tmp / "out")
        archive = Path(report["distDir"]) / BR.SERVER_ARCHIVE.format(version=RELEASE)
        unpacked = self.tmp / "unpacked"
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(unpacked, filter="data")
        bundle = unpacked / self.prefix
        for name in BUNDLE_FILES:
            with self.subTest(name=name):
                shipped = (bundle / name).read_bytes()
                self.assertEqual(shipped, (SERVER / name).read_bytes())
                self.assertNotIn(b"\r", shipped)
        write_program(self.tmp / "bin" / "fake-docker", FAKE_DOCKER)
        write_program(self.tmp / "bin" / "fake-docker-compose", FAKE_COMPOSE_PLUGIN)
        env = {k: v for k, v in support.clean_env().items() if not k.startswith(("HELEN_", "FAKE_"))}
        env.update(HELEN_DOCKER_BIN=bash_path(self.tmp / "bin" / "fake-docker"),
                   HELEN_DOCKER_COMPOSE_PLUGIN=bash_path(self.tmp / "bin" / "fake-docker-compose"),
                   FAKE_DOCKER_LOG=bash_path(self.tmp) + "/docker.log")
        proc = subprocess.run([BASH, bash_path(bundle / "install-helen-server.sh"), "--env-file",
                               bash_path(self.tmp) + "/conf/helen.env", "--data-dir", bash_path(self.tmp) + "/data",
                               "--ssh-auth-dir", bash_path(self.tmp) + "/ssh", "--dry-run"], cwd=self.tmp, env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=180, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("dry run: nothing was written", proc.stdout)
        self.assertFalse((self.tmp / "conf").exists())


if __name__ == "__main__":
    unittest.main()
