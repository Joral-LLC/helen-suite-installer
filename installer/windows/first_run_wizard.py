#!/usr/bin/env python3
r"""Helen Suite First-Run Setup Wizard (Wave 1).

Standard library only. Runs under the embedded runtime in isolated mode:

    python -I -B first_run_wizard.py                         guided prompts
    python -I -B first_run_wizard.py --non-interactive --mode local-only --providers claude,gemini
    python -I -B first_run_wizard.py --non-interactive --mode server --server-url https://helen.example.com
    python -I -B first_run_wizard.py --unwire --non-interactive    remove this install's MCP entries
    python -I -B first_run_wizard.py --restore-lifecycle <quarantine .json> [--dry-run]

Steps:
  1. Choose the install root (default %LOCALAPPDATA%\Helen\Suite) and initialise <root>\State with
     MnemonicVault and GutLayer settings for Local-Only mode (no server) or Server mode (https only).
     No folder or file from the install root down to a State or Org Pack target may be a symbolic
     link, junction or other reparse point.
  2. Optionally load an Org Pack (https URL or local .zip/.json). The orgPack block of
     <root>\manifest.json is the release's policy: "required" makes a pack mandatory, and a pinned
     "sourceUrl" or "sha256" is used as the default and must match what the user passes. The
     pack's SHA-256 (upper- or lower-case hex) is checked before any byte of it is parsed or
     extracted. A download that is redirected to another host or away from https is refused, and
     a local pack on a network share (a UNC path, a mapped network drive or a link to one) is
     refused before it is opened. Zip entries that would land outside the target folder, and
     entries that fail their CRC check, are refused.
  3. Detect the Claude Code, Codex and Gemini CLIs, print the vendors' official install steps for
     missing ones, and merge the helen, mnemonic and gut MCP server entries into each selected
     seat config (the install folders stay launcher, mnemonic-vault and gut-layer). Claude Code
     entries go into the top-level mcpServers map only, of the default config or of every
     --claude-config-dir given. Other servers and settings are kept exactly as they were, numbers
     included (a JSON number is written back with its original digits). An entry counts as this
     install's own only when it carries the HELEN_WIRED_BY marker and its program, script and
     HELEN_HOME paths match this install root exactly. An own entry under an alpha key
     (mnemonic-vault, gut-layer) is folded into its new key; a foreign entry under any of these
     keys is never overwritten, not even with --replace-existing, which takes over only an entry
     another Helen install wrote.
  4. Optionally evaluate an Org Pack mcp-lifecycle.json (schema helen.mcp-lifecycle/1, or a file
     given with --lifecycle-rules) that retires or replaces named legacy MCP entries matched by
     their command, arguments, URL or environment. Without --apply-lifecycle the rules are only
     previewed. With it, every entry removed is recorded with its exact payload in a quarantine
     file under <root>\State\lifecycle-quarantine, written in the same transaction as the seat
     configs, and --restore-lifecycle puts the backed-up seat configs back.

The wizard never bundles, downloads or runs vendor CLIs and never reads or stores API keys,
OAuth tokens or passwords; users sign in to their own vendor accounts. Every write is planned
and validated first. Existing files are copied to <file>.bak-<UTC stamp> before an atomic
replace; the backup and the replacement keep the original file's access rules (the Windows DACL,
or the POSIX mode bits). A failure part-way through rolls back every change made in the same run,
except a file another program changed after the wizard wrote it: that file is left as it is and
named in the error. --unwire handles each AI seat on its own, so one malformed seat config does
not stop the others from being cleaned. A virus scanner or the search indexer can hold a file
that was just written for a moment; Windows then refuses the rename or delete with "access
denied" or "sharing violation", so those two errors are retried briefly. Every other error stops
the run at once.

Exit codes (the same convention as module_manager.py and the tools/ checkers):
  0  success
  2  refused: an input, digest, safety check or the user said no; nothing was changed (for
     --restore-lifecycle: at least one file was skipped by its checks; every file that passed
     them was restored, and the report names the status of each one)
  1  usage or I/O error: bad command line or install folder, or a file could not be read or
     written (every change from the run was rolled back)
"""
from __future__ import annotations

import argparse
import codecs
import copy
import datetime as _dt
import errno
import hashlib
import hmac
import importlib.util
import io
import ipaddress
import json
import math
import ntpath
import os
import posixpath
import re
import secrets
import shutil
import stat
import sys
import time
import tomllib
import urllib.error
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

TOOL = "helen-first-run-wizard"
VERSION = "0.1.0"
EXIT_OK = 0
EXIT_ERROR = 1  # usage or I/O error
EXIT_REFUSED = 2  # input, digest or safety refusal, or the user cancelled

# Windows refuses a rename or delete for a moment while another program (virus scanner, search
# indexer, backup agent) has the file open. Only these two codes are retried, only on Windows.
TRANSIENT_WINERRORS = (5, 32)  # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
RETRY_ATTEMPTS = 8
RETRY_FIRST_DELAY = 0.01  # seconds; doubles after each refusal
RETRY_MAX_DELAY = 0.25  # worst case about 0.8 s in total before the error is raised
_ON_WINDOWS = os.name == "nt"
_sleep = time.sleep

MODES = ("local-only", "server")
STATE_DIRNAME = "State"
MANIFEST_FILENAME = "manifest.json"
CONFIG_SCHEMA = "helen.desktop.config/1"
SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")  # either case; stored and compared in lower case
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_ORG_PACK_BYTES = 64 * 1024 * 1024
MAX_ORG_PACK_UNPACKED_BYTES = 256 * 1024 * 1024
MAX_ORG_PACK_ENTRIES = 5000
MAX_LINK_HOPS = 8
DOWNLOAD_TIMEOUT_SECONDS = 60
ORG_PACK_MANIFEST = "org-pack.json"
# A private Org Pack carries signed helen.entitlements/1 claims at its root. The verifier lives
# next to this file and decides, fail closed, whether this Windows user may apply the pack.
ENTITLEMENTS_FILENAME = "entitlements.json"
ENTITLEMENTS_MODULE = "helen_entitlements.py"
# An encrypted Org Pack (helen.orgpack.enc/1, .hope) starts with this magic. Its SHA-256 pin is
# checked on the ciphertext; it is decrypted only by the private-access check, as this user.
HOPE_MAGIC = b"HOPE1\x00"

# MCP server keys this wizard owns, and the entry point each Wave 1 component stages under the
# install root (layout contract shared with helen-suite.iss). The server keys are short; the
# install folders keep their component names.
HELEN_SERVER_NAMES = ("helen", "mnemonic", "gut")
MCP_ENTRYPOINTS = {
    "helen": ("launcher", "mcp_server.py"),
    "mnemonic": ("mnemonic-vault", "mcp_server.py"),
    "gut": ("gut-layer", "mcp_server.py"),
}
# Server keys the alpha builds wired, and the key each one became. An entry under an old key is
# folded into the new key (setup) or removed (--unwire) only when it is this install's own.
LEGACY_SERVER_NAMES = {"mnemonic-vault": "mnemonic", "gut-layer": "gut"}
ALL_HELEN_KEYS = (*HELEN_SERVER_NAMES, *LEGACY_SERVER_NAMES)

# Org Pack MCP lifecycle rules (mcp-lifecycle.json) and the quarantine file an applied run writes.
LIFECYCLE_SCHEMA = "helen.mcp-lifecycle/1"
LIFECYCLE_FILENAME = "mcp-lifecycle.json"
LIFECYCLE_SCOPES = ("claude-top", "claude-project", "codex", "gemini")
LIFECYCLE_ACTIONS = ("retire", "replace")
LIFECYCLE_MATCHERS = ("commandContains", "argsContains", "urlEquals", "urlPrefixes", "envContains")
LIFECYCLE_RULE_KEYS = frozenset({"id", "action", "serverName", "scopes", "match", "requiredSuccessor", "reason"})
LIFECYCLE_TOP_KEYS = frozenset({"schema", "protectedNames", "protectedPathFragments", "rules"})
MAX_LIFECYCLE_BYTES = 1024 * 1024
MAX_LIFECYCLE_RULES = 500
MAX_LIFECYCLE_TEXT = 4096
QUARANTINE_SCHEMA = "helen.mcp-lifecycle-quarantine/1"
QUARANTINE_DIRNAME = "lifecycle-quarantine"
MAX_RESTORE_BYTES = 4 * 1024 * 1024  # a quarantine file, a seat config or its backup
SEAT_CONFIG_NAMES = frozenset({".claude.json", "config.toml", "settings.json"})
# Written into the env of every MCP entry this wizard creates. Together with exact path matches it
# marks the entry as this install's own (see owned_by_install).
OWNER_ENV_KEY = "HELEN_WIRED_BY"
OWNER_ENV_VALUE = TOOL

_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_DRIVE_REMOTE = 4  # GetDriveTypeW: a mapped network drive

_WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}
)
_BAD_NAME_CHARS = frozenset('<>:"|?*')


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class WizardError(Exception):
    """Base error. Nothing was left half-written."""

    code = "failed"
    exit_code = EXIT_ERROR


class UsageError(WizardError):
    """Bad command line, install folder or environment."""

    code = "usage"


class IOFailure(WizardError):
    """A file could not be read or written, or a download failed."""

    code = "io"


class RefusedError(WizardError):
    """An input, digest or safety check refused the run before anything was changed."""

    code = "refused"
    exit_code = EXIT_REFUSED


class InsecureUrlError(RefusedError):
    code = "insecure-url"


class OrgPackError(RefusedError):
    code = "org-pack"


class SeatConfigError(RefusedError):
    code = "seat-config"


class CancelledError(RefusedError):
    code = "cancelled"


class UnsafePathError(RefusedError):
    code = "unsafe-path"


class LifecycleError(RefusedError):
    code = "lifecycle"


class PrivateAccessError(RefusedError):
    """The private-access boundary (helen.entitlements/1) denied this Windows user."""

    code = "private-access"


# ---------------------------------------------------------------------------
# AI seat providers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    executable: str
    config_format: str  # "json" or "toml"
    servers_key: str
    install_steps: tuple[str, ...]


_NODE_LTS = "winget install --id OpenJS.NodeJS.LTS -e"
PROVIDER_ORDER = ("claude", "codex", "gemini")
PROVIDERS: dict[str, Provider] = {
    "claude": Provider(
        "claude", "Claude Code", "claude", "json", "mcpServers",
        (
            "winget install --id Anthropic.ClaudeCode -e",
            "Official guide: https://docs.claude.com/en/docs/claude-code/setup",
            "Then run 'claude' once and sign in with your own Anthropic account.",
        ),
    ),
    "codex": Provider(
        "codex", "OpenAI Codex CLI", "codex", "toml", "mcp_servers",
        (
            "npm install -g @openai/codex   (needs Node.js LTS: " + _NODE_LTS + ")",
            "Official guide: https://developers.openai.com/codex/cli",
            "Then run 'codex' once and sign in with your own OpenAI account.",
        ),
    ),
    "gemini": Provider(
        "gemini", "Gemini CLI", "gemini", "json", "mcpServers",
        (
            "npm install -g @google/gemini-cli   (needs Node.js LTS: " + _NODE_LTS + ")",
            "Official guide: https://github.com/google-gemini/gemini-cli",
            "Then run 'gemini' once and sign in with your own Google account.",
        ),
    ),
}


# ---------------------------------------------------------------------------
# Environment and paths
# ---------------------------------------------------------------------------

def _getenv(env: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive lookup so plain dicts behave like the Windows environment."""
    if name in env:
        return env[name]
    upper = name.upper()
    for key, value in env.items():
        if key.upper() == upper:
            return value
    return None


def user_home(env: Mapping[str, str]) -> Path:
    value = _getenv(env, "USERPROFILE" if os.name == "nt" else "HOME")
    return Path(value) if value else Path.home()


def default_install_root(env: Mapping[str, str]) -> Path:
    """%LOCALAPPDATA%\\Helen\\Suite on Windows (never %LOCALAPPDATA%\\Helen itself, whose Launcher
    folder a standalone Helen Launcher install may own); ${XDG_STATE_HOME:-~/.local/state}/helen
    elsewhere."""
    if os.name == "nt":
        base = _getenv(env, "LOCALAPPDATA")
        if not base:
            raise UsageError("LOCALAPPDATA is not set; pass --install-root with an absolute local folder")
        return Path(base) / "Helen" / "Suite"
    base = _getenv(env, "XDG_STATE_HOME") or str(user_home(env) / ".local" / "state")
    return Path(base) / "helen"


def validate_install_root(raw: str | os.PathLike[str]) -> Path:
    text = os.fspath(raw).strip()
    if not text or "\x00" in text:
        raise UsageError("install root is empty or invalid")
    if text.startswith(("\\\\", "//")):
        raise UsageError("install root must be on a local disk, not a network share")
    path = Path(text)
    if not path.is_absolute():
        raise UsageError(f"install root must be an absolute path: {text}")
    if any(part == ".." for part in path.parts):
        raise UsageError("install root must not contain '..'")
    return Path(os.path.normpath(str(path)))


def runtime_python(install_root: Path) -> Path:
    if os.name == "nt":
        return install_root / "runtime" / "python" / "python.exe"
    return install_root / "runtime" / "python" / "bin" / "python3"


def seat_config_path(provider_id: str, env: Mapping[str, str]) -> Path:
    home = user_home(env)
    if provider_id == "claude":
        base = _getenv(env, "CLAUDE_CONFIG_DIR")
        return Path(base) / ".claude.json" if base else home / ".claude.json"
    if provider_id == "codex":
        base = _getenv(env, "CODEX_HOME")
        return Path(base) / "config.toml" if base else home / ".codex" / "config.toml"
    if provider_id == "gemini":
        return home / ".gemini" / "settings.json"
    raise UsageError(f"unknown provider: {provider_id}")


def validate_claude_config_dir(raw: str) -> Path:
    """One --claude-config-dir value: an absolute folder on a local disk that exists, with no
    symbolic link, junction or other reparse point on the way down to it (a link could point the
    wizard at another account's seat config)."""
    text = (raw or "").strip()
    if not text or "\x00" in text:
        raise UsageError("--claude-config-dir is empty or invalid")
    if _is_remote_text(text):
        raise UsageError(f"--claude-config-dir must be a folder on a local disk, not a network share: {text}")
    path = Path(text)
    if not path.is_absolute():
        raise UsageError(f"--claude-config-dir must be an absolute path: {text}")
    if any(part == ".." for part in path.parts):
        raise UsageError(f"--claude-config-dir must not contain '..': {text}")
    path = Path(os.path.normpath(str(path)))
    if _drive_is_remote(str(path)):
        raise UsageError(f"--claude-config-dir is on a mapped network drive: {path}")
    probe = Path(path.anchor)
    for part in path.parts[1:]:
        probe = probe / part
        if _is_link(probe):
            raise UnsafePathError(f"--claude-config-dir {path} goes through the link or junction {probe}; refused. "
                                  "Pass the real folder instead. Nothing was changed")
    if not path.is_dir():
        raise UsageError(f"--claude-config-dir is not an existing folder: {path}")
    if _is_link(path / ".claude.json"):
        raise UnsafePathError(f"{path / '.claude.json'} is a symbolic link; Helen never writes through one. Nothing "
                              "was changed")
    return path


def seat_config_paths(provider_id: str, env: Mapping[str, str],
                      claude_config_dirs: Sequence[str] | None = None) -> list[Path]:
    """Every seat config to handle for one provider. Claude Code takes the --claude-config-dir
    folders when any are given (each folder once, compared without regard to case on Windows);
    otherwise, like every other provider, the one config its environment points to."""
    if provider_id != "claude" or not claude_config_dirs:
        return [seat_config_path(provider_id, env)]
    paths: list[Path] = []
    seen: set[str] = set()
    for raw in claude_config_dirs:
        folder = validate_claude_config_dir(raw)
        key = os.path.normcase(str(folder))
        if key not in seen:
            seen.add(key)
            paths.append(folder / ".claude.json")
    return paths


def _within(child: str, root: str) -> bool:
    try:
        child_n = os.path.normcase(os.path.normpath(child))
        root_n = os.path.normcase(os.path.normpath(root))
        return child_n != root_n and os.path.commonpath([child_n, root_n]) == root_n
    except ValueError:
        return False


def _same_path(a: Any, b: str | os.PathLike[str]) -> bool:
    if not isinstance(a, str) or not a or "\x00" in a:
        return False
    try:
        return os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(os.fspath(b)))
    except ValueError:
        return False


def _is_link(path: Path) -> bool:
    """True for symbolic links and for Windows junctions or other reparse points."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def check_confined(root: Path, target: Path) -> None:
    """Refuse when the install root, or any existing folder or file between it and target, is a
    symbolic link, junction or other reparse point. Nothing below a missing folder can exist yet."""
    if not _within(str(target), str(root)):
        raise UnsafePathError(f"{target} is outside the install folder {root}; refused")
    probe = root
    for part in (None, *target.relative_to(root).parts):
        if part is not None:
            probe = probe / part
        if _is_link(probe):
            raise UnsafePathError(f"{probe} is a symbolic link or junction; Helen never writes through one under "
                                  f"{root}. Nothing was changed")
        if not os.path.lexists(probe):
            return


# ---------------------------------------------------------------------------
# CLI detection (presence only; vendor programs are never executed)
# ---------------------------------------------------------------------------

def _executable_names(executable: str) -> list[str]:
    if os.name == "nt":
        return [executable + ext for ext in (".exe", ".cmd", ".bat", ".com")]
    return [executable]


def _path_dirs(env: Mapping[str, str]) -> list[Path]:
    dirs: list[Path] = []
    for item in (_getenv(env, "PATH") or "").split(os.pathsep):
        item = item.strip().strip('"')
        if not item:
            continue
        candidate = Path(item)
        if candidate.is_absolute():  # relative PATH entries could resolve into the current folder
            dirs.append(candidate)
    return dirs


def _standard_dirs(provider_id: str, env: Mapping[str, str]) -> list[Path]:
    home = user_home(env)
    dirs = [home / ".local" / "bin"]
    if provider_id == "claude":
        dirs.append(home / ".claude" / "local")
    if os.name == "nt":
        roaming = _getenv(env, "APPDATA")
        local = _getenv(env, "LOCALAPPDATA")
        if roaming:
            dirs.append(Path(roaming) / "npm")
        if local:
            dirs.append(Path(local) / "Microsoft" / "WinGet" / "Links")
    else:
        dirs.append(home / ".npm-global" / "bin")
    return dirs


def _is_runnable(candidate: Path) -> bool:
    try:
        if not candidate.is_file():
            return False
    except OSError:
        return False
    return os.name == "nt" or os.access(candidate, os.X_OK)


def detect_cli(provider_id: str, env: Mapping[str, str]) -> Path | None:
    provider = PROVIDERS[provider_id]
    names = _executable_names(provider.executable)
    for directory in [*_path_dirs(env), *_standard_dirs(provider_id, env)]:
        for name in names:
            candidate = directory / name
            if _is_runnable(candidate):
                return candidate
    return None


def detect_all(env: Mapping[str, str]) -> dict[str, Path | None]:
    return {pid: detect_cli(pid, env) for pid in PROVIDER_ORDER}


def install_guidance(provider_id: str) -> list[str]:
    return list(PROVIDERS[provider_id].install_steps)


# ---------------------------------------------------------------------------
# Server URL
# ---------------------------------------------------------------------------

def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_server_url(raw: str | None, allow_insecure_local: bool = False) -> str:
    text = (raw or "").strip()
    if not text:
        raise InsecureUrlError("server mode needs a server URL (https://...)")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise InsecureUrlError("server URL contains spaces or control characters")
    try:
        # urlsplit refuses a malformed bracketed host such as https://[::1 or https://[name]/.
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise InsecureUrlError(f"server URL is not a valid URL ({exc})") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise InsecureUrlError("server URL must start with https://")
    if "@" in parts.netloc:
        raise InsecureUrlError("server URL must not contain a user name or password")
    if not host:
        raise InsecureUrlError("server URL has no host name")
    if parts.query or parts.fragment:
        raise InsecureUrlError("server URL must not carry a query string or fragment; tokens are never stored")
    if scheme == "http":
        if not allow_insecure_local:
            raise InsecureUrlError("http:// is refused; use https:// (--allow-insecure-local permits http only for a "
                                   "localhost test server)")
        if not _is_loopback(host):
            raise InsecureUrlError("--allow-insecure-local only permits http:// to localhost, 127.0.0.1 or ::1")
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    return f"{scheme}://{netloc}{parts.path.rstrip('/')}"


# ---------------------------------------------------------------------------
# Strict JSON
# ---------------------------------------------------------------------------

def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON value {name}")


@dataclass(frozen=True)
class JsonNumber:
    """A JSON number with a fraction or an exponent, kept as the text it was written with.

    float() would turn 0.10000000000000000555 into 0.1 and 1.0E2 into 100.0, so a seat config the
    wizard rewrites would change numbers it never meant to touch. Two JsonNumbers are equal when
    their text is equal."""

    text: str


def _json_number(text: str) -> JsonNumber:
    value = float(text)
    if math.isinf(value) or math.isnan(value):
        raise ValueError(f"number out of range: {text}")
    return JsonNumber(text)


def parse_json_object(data: bytes, label: str, error: type[WizardError] = SeatConfigError) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_no_duplicate_keys,
                           parse_constant=_reject_constant, parse_float=_json_number)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise error(f"{label} is not valid JSON ({exc}); nothing was changed") from exc
    if not isinstance(value, dict):
        raise error(f"{label} must contain a JSON object; nothing was changed")
    return value


def _encode_json(value: Any, level: int, out: list[str]) -> None:
    """Same layout as json.dumps(indent=2, ensure_ascii=False), plus JsonNumber written verbatim."""
    if isinstance(value, JsonNumber):
        out.append(value.text)
    elif value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, int):
        out.append(int.__repr__(value))
    elif isinstance(value, float):
        if math.isinf(value) or math.isnan(value):
            raise SeatConfigError(f"cannot write the number {value!r} as JSON")
        out.append(float.__repr__(value))
    elif isinstance(value, (dict, list, tuple)):
        if not value:
            out.append("{}" if isinstance(value, dict) else "[]")
            return
        inner = "\n" + "  " * (level + 1)
        out.append("{" if isinstance(value, dict) else "[")
        items = value.items() if isinstance(value, dict) else enumerate(value)
        for index, (key, item) in enumerate(items):
            out.append(("," if index else "") + inner)
            if isinstance(value, dict):
                if not isinstance(key, str):
                    raise SeatConfigError(f"cannot write the JSON key {key!r}")
                out.append(json.dumps(key, ensure_ascii=False) + ": ")
            _encode_json(item, level + 1, out)
        out.append("\n" + "  " * level + ("}" if isinstance(value, dict) else "]"))
    else:
        raise SeatConfigError(f"cannot write {type(value).__name__} values as JSON")


def json_bytes(value: Any, bom: bool = False) -> bytes:
    out: list[str] = []
    try:
        _encode_json(value, 0, out)
    except RecursionError as exc:
        raise SeatConfigError("the JSON is nested too deeply to rewrite safely; nothing was changed") from exc
    text = "".join(out) + "\n"
    return (codecs.BOM_UTF8 if bom else b"") + text.encode("utf-8")


# ---------------------------------------------------------------------------
# Org Pack
# ---------------------------------------------------------------------------

@dataclass
class OrgPack:
    sha256: str
    payload: str  # "zip", "json", or "hope" (encrypted helen.orgpack.enc/1, opened after the access check)
    source: str  # "url" or "file"
    data: bytes
    manifest: dict[str, Any] | None
    members: list[tuple[zipfile.ZipInfo, str]] = field(default_factory=list)
    lifecycle: bytes | None = None  # raw mcp-lifecycle.json at the root of a zip pack
    entitlements: bytes | None = None  # raw entitlements.json at the root of a zip pack
    key_name: str | None = None  # this user's Org Pack key in the Software KSP (a .hope pack only)
    encrypted: bool = False  # True once a .hope pack has been decrypted into data/members

    @property
    def file_count(self) -> int:
        if self.payload == "json":
            return 1
        return sum(1 for info, _ in self.members if not info.is_dir())

    @property
    def server_url(self) -> str | None:
        if not self.manifest or "serverUrl" not in self.manifest:
            return None
        value = self.manifest["serverUrl"]
        if not isinstance(value, str):
            raise OrgPackError("Org Pack serverUrl must be a string")
        return value


def _url_origin(url: str) -> tuple[str, str, int]:
    """(scheme, host, port) of an absolute URL; raises ValueError for a malformed one."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port
    host = (parts.hostname or "").lower()
    return scheme, host, port if port is not None else (443 if scheme == "https" else 80)


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https on the same host and port. Anything else would make the
    workstation contact a host nobody pinned before the pack's digest is even checked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            new_scheme, new_host, new_port = _url_origin(newurl)
            _, old_host, old_port = _url_origin(req.full_url)
        except ValueError as exc:
            raise OrgPackError(f"Org Pack download was redirected to a malformed URL ({exc}); refused") from exc
        if new_scheme != "https":
            raise OrgPackError("Org Pack download was redirected away from https://; refused")
        if "@" in urlsplit(newurl).netloc:
            raise OrgPackError("Org Pack download was redirected to a URL with a user name or password; refused")
        if (new_host, new_port) != (old_host, old_port):
            raise OrgPackError(f"Org Pack download was redirected from {old_host} to another host ({new_host}); "
                               "refused. Pin the final download URL instead")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def validate_sha256(value: str | None) -> str:
    """64 hexadecimal characters in either case; returned in lower case."""
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise OrgPackError("--org-pack-sha256 must be exactly 64 hexadecimal characters")
    return value.lower()


def canonical_https_url(text: str, label: str = "Org Pack URL") -> str:
    """Check an https URL (host, no user name or password, valid port, no spaces) and return it
    with the scheme and host in lower case and the default port dropped, for comparison."""
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise OrgPackError(f"{label} must not contain spaces or control characters")
    try:
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise OrgPackError(f"{label} is not a valid URL ({exc})") from exc
    if parts.scheme.lower() != "https":
        raise OrgPackError(f"{label} must use https:// (pass a local pack as a file path, not a file:// URL)")
    if "@" in parts.netloc or not host:
        raise OrgPackError(f"{label} must name a host and must not contain a user name or password")
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != 443:
        netloc += f":{port}"
    query = f"?{parts.query}" if parts.query else ""
    return f"https://{netloc}{parts.path or '/'}{query}"


def _is_remote_text(text: str) -> bool:
    """True for a UNC path (two leading slashes or backslashes), an extended-length UNC path and
    every device-namespace path. An extended-length path to a drive letter is local."""
    s = text.replace("/", "\\")
    if s.startswith(("\\\\?\\", "\\\\.\\")):
        rest = s[4:]
        return not (s[2] == "?" and len(rest) >= 3 and rest[1] == ":" and rest[2] == "\\")
    return s.startswith("\\\\")


def _drive_is_remote(path: str) -> bool:
    """True when path is on a mapped network drive (Windows only; asks no server)."""
    if os.name != "nt":
        return False
    drive = os.path.splitdrive(path)[0]
    if drive.startswith("\\\\?\\"):
        drive = drive[4:]
    if len(drive) != 2 or drive[1] != ":":
        return False
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetDriveTypeW.restype = wintypes.UINT
    return kernel32.GetDriveTypeW(drive + "\\") == _DRIVE_REMOTE


def _is_link_path(path: Path) -> bool:
    return os.path.islink(path) or os.path.isjunction(path)


def _read_link(path: Path) -> str:
    return os.readlink(path)


def check_local_pack_path(text: str, hops: int = 0, label: str = "Org Pack",
                          error: type[WizardError] = OrgPackError) -> Path:
    """Refuse a local pack path that reaches a network share, before anything there is opened.

    The raw text must not be a UNC or device path, its drive must not be a mapped network drive,
    and every folder on the way is examined without following links: a link or junction is read
    (os.readlink, which contacts no server) and its target is checked the same way. The same
    check guards --lifecycle-rules and --restore-lifecycle files (label and error say which)."""
    if hops > MAX_LINK_HOPS:
        raise error(f"{label} file path goes through too many links; refused")
    # abspath only joins text with the current folder (no file system access). A relative path
    # typed while the current folder is a network share becomes a UNC path here, so the check
    # below sees the canonical path before anything on the way is opened.
    absolute = os.path.abspath(text)
    if _is_remote_text(text) or _is_remote_text(absolute):
        raise error(f"{label} file must be on a local disk; network (UNC) and device paths are refused, "
                    "including a relative path while the current folder is on a network share. "
                    "Copy the file to a local folder first")
    path = Path(absolute)
    if _drive_is_remote(str(path)):
        raise error(f"{label} file {path} is on a mapped network drive; copy it to a local folder first")
    probe = Path(path.anchor)
    parts = path.parts[1:]
    for index, part in enumerate(parts):
        probe = probe / part
        try:
            os.lstat(probe)
        except FileNotFoundError:
            return path
        except OSError as exc:
            raise IOFailure(f"cannot read {label} path {probe}: {exc.strerror or exc}") from exc
        if _is_link_path(probe):
            try:
                target = _read_link(probe)
            except OSError as exc:
                raise error(f"{label} path {probe} is a link Helen cannot read; refused") from exc
            if not _is_remote_text(target) and not os.path.isabs(target):
                target = os.path.join(str(probe.parent), target)
            check_local_pack_path(os.path.join(target, *parts[index + 1:]), hops + 1, label, error)
            return path
    return path


def _download(url: str, opener: Any = None) -> bytes:
    opener = opener or urllib.request.build_opener(_HttpsOnlyRedirects())
    request = urllib.request.Request(url, headers={"User-Agent": f"{TOOL}/{VERSION}"})
    try:
        with opener.open(request, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            data = response.read(MAX_ORG_PACK_BYTES + 1)
    except OrgPackError:
        raise
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise IOFailure(f"Org Pack download failed: {exc}") from exc
    if len(data) > MAX_ORG_PACK_BYTES:
        raise OrgPackError(f"Org Pack is larger than {MAX_ORG_PACK_BYTES} bytes; refused")
    return data


def read_org_pack_source(source: str, opener: Any = None) -> tuple[bytes, str, str]:
    """Return (raw bytes, payload kind, source kind). Nothing is parsed here."""
    text = (source or "").strip()
    if not text:
        raise OrgPackError("Org Pack source is empty")
    if "://" in text:
        # Same contract as tools/validate_manifest.py for orgPack.sourceUrl: https only, a host
        # name, no user name or password, a valid port. A local pack is a file path, never file://.
        canonical_https_url(text)
        data = _download(text, opener)
        suffix = PurePosixPath(urlsplit(text).path).suffix.lower()
        if suffix in (".zip", ".json", ".hope"):
            return data, suffix[1:], "url"
        if data.startswith(HOPE_MAGIC):
            return data, "hope", "url"
        return data, "zip" if data.startswith(b"PK\x03\x04") else "json", "url"
    suffix = Path(text).suffix.lower()
    if suffix not in (".zip", ".json", ".hope"):
        raise OrgPackError("Org Pack file must be a .zip, .json or .hope file")
    path = check_local_pack_path(text)  # before the first access to the file itself
    try:
        if not path.is_file():
            raise IOFailure(f"Org Pack file not found: {path}")
        if path.stat().st_size > MAX_ORG_PACK_BYTES:
            raise OrgPackError(f"Org Pack is larger than {MAX_ORG_PACK_BYTES} bytes; refused")
        return path.read_bytes(), suffix[1:], "file"
    except OSError as exc:
        raise IOFailure(f"cannot read Org Pack file: {exc.strerror or exc}") from exc


def safe_member_name(name: str) -> str:
    """Normalise one zip entry name or refuse it (absolute, traversal, device or stream names)."""
    if not name or "\x00" in name:
        raise OrgPackError("Org Pack zip has an empty or invalid entry name")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        raise OrgPackError(f"Org Pack zip entry uses an absolute path: {name!r}")
    parts = normalized.rstrip("/").split("/")
    if len(parts[0]) >= 2 and parts[0][1] == ":":
        raise OrgPackError(f"Org Pack zip entry uses an absolute path: {name!r}")
    for part in parts:
        if part == "..":
            raise OrgPackError(f"Org Pack zip entry escapes the pack folder (path traversal): {name!r}")
        if part in ("", "."):
            raise OrgPackError(f"Org Pack zip entry has an empty path segment: {name!r}")
        if any(ch in _BAD_NAME_CHARS or ord(ch) < 0x20 for ch in part):
            raise OrgPackError(f"Org Pack zip entry has characters Windows cannot store: {name!r}")
        if part != part.rstrip(" .") or part.split(".")[0].lower() in _WINDOWS_RESERVED_NAMES:
            raise OrgPackError(f"Org Pack zip entry uses a reserved Windows name: {name!r}")
    return "/".join(parts)


def inspect_org_pack_zip(data: bytes) -> tuple[list[tuple[zipfile.ZipInfo, str]], dict[str, Any] | None,
                                               bytes | None, bytes | None]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError) as exc:
        raise OrgPackError(f"Org Pack is not a valid zip file ({exc})") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_ORG_PACK_ENTRIES:
            raise OrgPackError(f"Org Pack zip has more than {MAX_ORG_PACK_ENTRIES} entries; refused")
        members: list[tuple[zipfile.ZipInfo, str]] = []
        seen: set[str] = set()
        files: set[str] = set()
        parents: set[str] = set()
        total = 0
        for info in infos:
            rel = safe_member_name(info.filename)
            if stat.S_ISLNK(info.external_attr >> 16):
                raise OrgPackError(f"Org Pack zip entry is a symbolic link: {info.filename!r}")
            if info.flag_bits & 0x1:
                raise OrgPackError(f"Org Pack zip entry is encrypted: {info.filename!r}")
            key = rel.casefold()
            if key in seen:
                raise OrgPackError(f"Org Pack zip has a duplicate entry: {info.filename!r}")
            seen.add(key)
            segments = key.split("/")
            parents.update("/".join(segments[:i]) for i in range(1, len(segments)))
            if info.is_dir():
                parents.add(key)
            else:
                files.add(key)
                total += info.file_size
                if total > MAX_ORG_PACK_UNPACKED_BYTES:
                    raise OrgPackError(f"Org Pack unpacks to more than {MAX_ORG_PACK_UNPACKED_BYTES} bytes; refused")
            members.append((info, rel))
        if files & parents:
            raise OrgPackError("Org Pack zip uses one name for both a file and a folder; refused")
        manifest = None
        lifecycle = None
        entitlements = None
        for info, rel in members:
            if info.is_dir():
                continue
            # Every member is read once here (CRC and declared size checked) so a corrupt or
            # unsupported member stops the run before a single file is written.
            raw = _read_member(archive, info)
            if rel.casefold() == ORG_PACK_MANIFEST:
                manifest = parse_json_object(raw, "Org Pack " + ORG_PACK_MANIFEST, OrgPackError)
            elif rel.casefold() == LIFECYCLE_FILENAME:
                lifecycle = raw
            elif rel.casefold() == ENTITLEMENTS_FILENAME:
                entitlements = raw
    return members, manifest, lifecycle, entitlements


_ZIP_READ_ERRORS = (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError, RuntimeError,
                    NotImplementedError)


def _read_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """Read one member completely, refusing more bytes than declared, fewer, or a bad CRC."""
    chunks: list[bytes] = []
    remaining = info.file_size
    try:
        with archive.open(info) as source:
            while chunk := source.read(min(1 << 20, remaining + 1)):
                remaining -= len(chunk)
                if remaining < 0:
                    raise OrgPackError(f"Org Pack zip entry is larger than declared: {info.filename!r}")
                chunks.append(chunk)
    except OrgPackError:
        raise
    except _ZIP_READ_ERRORS as exc:
        raise OrgPackError(f"Org Pack zip entry {info.filename!r} is corrupt or cannot be unpacked ({exc}); "
                           "refused") from exc
    if remaining:
        raise OrgPackError(f"Org Pack zip entry is shorter than declared: {info.filename!r}")
    return b"".join(chunks)


def load_org_pack(source: str, expected_sha256: str | None, opener: Any = None) -> OrgPack:
    """Read the raw bytes, verify SHA-256, and only then look inside."""
    expected = validate_sha256(expected_sha256)
    data, payload, origin = read_org_pack_source(source, opener)
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise OrgPackError(f"Org Pack SHA-256 mismatch (expected {expected}, got {actual}); refused before "
                           "reading its contents")
    if payload == "json":
        manifest = parse_json_object(data, "Org Pack JSON", OrgPackError)
        return OrgPack(expected, "json", origin, data, manifest)
    if payload == "hope" or data.startswith(HOPE_MAGIC):
        if not data.startswith(HOPE_MAGIC):
            raise OrgPackError("a .hope Org Pack must start with HOPE1\\0; refused")
        return OrgPack(expected, "hope", origin, data, None)  # opened only by the private-access check
    members, manifest, lifecycle, entitlements = inspect_org_pack_zip(data)
    return OrgPack(expected, "zip", origin, data, manifest, members, lifecycle, entitlements)


# ---------------------------------------------------------------------------
# Private-access boundary (helen.entitlements/1)
# ---------------------------------------------------------------------------

_ENTITLEMENTS: Any = None

# access(pack) returns None for a public pack (no entitlements.json and no machine enrollment), or
# an authorization decision with .allowed, .code, .message, .recheck() and .as_report().
AccessCheck = Callable[[OrgPack], Any]


def load_entitlements_module() -> Any:
    """Load helen_entitlements.py from this file's own folder (python -I does not put the script
    folder on sys.path). A missing or broken verifier refuses private access."""
    global _ENTITLEMENTS
    if _ENTITLEMENTS is not None:
        return _ENTITLEMENTS
    path = Path(__file__).resolve().with_name(ENTITLEMENTS_MODULE)
    loaded = sys.modules.get("helen_entitlements")
    if loaded is not None and path.is_file() and getattr(loaded, "__file__", None) and \
            os.path.normcase(str(Path(loaded.__file__).resolve())) == os.path.normcase(str(path)):
        _ENTITLEMENTS = loaded  # the same file, already loaded in this process (relay or tests)
        return loaded
    try:
        if not path.is_file():
            raise FileNotFoundError(str(path))
        spec = importlib.util.spec_from_file_location("helen_entitlements", path)
        if spec is None or spec.loader is None:
            raise ImportError(str(path))
        module = importlib.util.module_from_spec(spec)
        sys.modules["helen_entitlements"] = module  # dataclasses resolve their module while loading
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop("helen_entitlements", None)
            raise
    except Exception as exc:  # any failure to load the verifier is a refusal, never a bypass
        raise PrivateAccessError(f"the private-access verifier {ENTITLEMENTS_MODULE} is missing or broken "
                                 f"({type(exc).__name__}); private Org Packs are refused") from exc
    _ENTITLEMENTS = module
    return module


class HopeAccess:
    """An allowed decision for an encrypted (.hope) Org Pack, carrying the verified plaintext ZIP."""

    def __init__(self, decision: Any, plaintext: bytes | None, plaintext_sha256: str | None) -> None:
        self.decision = decision
        self.plaintext = plaintext
        self.plaintext_sha256 = plaintext_sha256

    @property
    def allowed(self) -> bool:
        return bool(getattr(self.decision, "allowed", False)) and self.plaintext is not None

    @property
    def code(self) -> str:
        return getattr(self.decision, "code", "denied")

    @property
    def message(self) -> str:
        return getattr(self.decision, "message", "")

    def recheck(self) -> Any:
        return self.decision.recheck()

    def as_report(self) -> dict[str, Any]:
        report = dict(self.decision.as_report())
        if self.allowed:
            report.update({"format": "hope", "plaintextSha256": self.plaintext_sha256})
        return report


def default_private_access(pack: OrgPack, platform: Any = None, clock: Any = None, *,
                           expected_nonce: str | None = None, nonces: Any = None) -> Any:
    """Gate a pack that carries entitlements.json, every encrypted pack, and every pack on an
    enrolled machine.

    Remote mode and nonces: the command-line wizard issues no challenge, so it passes no
    ``expected_nonce`` and a remote-mode pack is authorized by a live fetch with a fresh
    single-use nonce (entitlements carried in the pack are never a fallback for the endpoint). A
    caller that ran an interactive challenge (``helen_entitlements.issue_nonce`` or its own
    ``NonceLedger``) and received a pack whose remote claims echo that nonce passes it here as
    ``expected_nonce`` (with the same ``nonces`` ledger); it is checked and consumed exactly once,
    so a replay of the same pack is refused."""
    ent = load_entitlements_module()
    platform = platform or ent.default_platform()
    if pack.payload == "hope":
        if not pack.key_name:
            return ent.deny("key_missing", "an encrypted .hope Org Pack needs --org-pack-key-name (this user's key "
                                           "in the Software Key Storage Provider)")
        decision, hope = ent.authorize_hope(pack.data, expected_sha256=pack.sha256, key_name=pack.key_name,
                                            platform=platform, clock=clock, expected_nonce=expected_nonce,
                                            nonces=nonces)
        if hope is None:
            return decision
        return HopeAccess(decision, hope.plaintext, hope.plaintext_sha256)
    if pack.entitlements is None and not ent.enrollment_present(platform):
        return None
    return ent.authorize_private_access(pack_sha256=pack.sha256, pack_entitlements=pack.entitlements,
                                        platform=platform, clock=clock, expected_nonce=expected_nonce,
                                        nonces=nonces)


def open_encrypted_pack(pack: OrgPack, access: Any) -> OrgPack:
    """After an allowed .hope decision, read the decrypted ZIP with the same guards as any zip pack."""
    plaintext = getattr(access, "plaintext", None)
    if not isinstance(plaintext, (bytes, bytearray)) or not getattr(access, "allowed", False):
        raise PrivateAccessError("an encrypted .hope Org Pack is opened only by an allowed private-access check")
    members, manifest, lifecycle, entitlements = inspect_org_pack_zip(bytes(plaintext))
    return OrgPack(pack.sha256, "zip", pack.source, bytes(plaintext), manifest, members, lifecycle, entitlements,
                   key_name=pack.key_name, encrypted=True)


def require_private_access(decision: Any, opts: "Options") -> None:
    if decision is None:
        return
    if not getattr(decision, "allowed", False):
        raise PrivateAccessError(f"private access denied ({getattr(decision, 'code', 'denied')}): "
                                 f"{getattr(decision, 'message', '')}")
    if opts.allow_insecure_local:
        raise PrivateAccessError("--allow-insecure-local is a test exception for a public localhost server and "
                                 "never applies to a private Org Pack; use an https:// server")


def org_pack_dir(state_dir: Path, pack: OrgPack) -> Path:
    return state_dir / "org-pack" / pack.sha256[:16]


@dataclass(frozen=True)
class OrgPackPolicy:
    """The orgPack block of the release manifest.json that the installer put in the install root."""

    required: bool = False
    source_url: str | None = None
    sha256: str | None = None


def load_org_pack_policy(install_root: Path) -> OrgPackPolicy:
    """Read the release policy. No manifest.json means no policy (a developer checkout); a
    manifest that is present but unreadable, oversized, a link or malformed is refused."""
    path = install_root / MANIFEST_FILENAME
    label = f"release manifest {path}"
    check_confined(install_root, path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return OrgPackPolicy()
    except OSError as exc:
        raise IOFailure(f"cannot read {label}: {exc.strerror or exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise OrgPackError(f"{label} is not a regular file; refused")
    if info.st_size > MAX_MANIFEST_BYTES:
        raise OrgPackError(f"{label} is larger than {MAX_MANIFEST_BYTES} bytes; refused")
    raw = read_bytes_or_none(path)
    if raw is None:
        return OrgPackPolicy()
    block = parse_json_object(raw, label, OrgPackError).get("orgPack")
    if block is None:
        return OrgPackPolicy()
    if not isinstance(block, dict):
        raise OrgPackError(f"{label}: orgPack must be an object; refused")
    required = block.get("required", False)
    if not isinstance(required, bool):
        raise OrgPackError(f"{label}: orgPack.required must be true or false; refused")
    url = block.get("sourceUrl")
    if url is not None:
        if not isinstance(url, str):
            raise OrgPackError(f"{label}: orgPack.sourceUrl must be a string or null; refused")
        canonical_https_url(url, f"{label}: orgPack.sourceUrl")
    sha = block.get("sha256")
    if sha is not None:
        if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
            raise OrgPackError(f"{label}: orgPack.sha256 must be 64 hexadecimal characters or null; refused")
        sha = sha.lower()
    return OrgPackPolicy(required, url, sha)


def resolve_org_pack(policy: OrgPackPolicy, source: str | None,
                     sha256: str | None) -> tuple[str | None, str | None]:
    """Apply the release policy to what the user passed and return the (source, digest) to load.

    A pinned URL or digest is the default and must match what the user passes. Under a pinned
    URL a local copy is accepted only when the digest is pinned too, so it holds the same bytes."""
    source = (source or "").strip() or None
    sha256 = sha256 or None  # never trimmed: a digest must be given exactly
    if source is None:
        source = policy.source_url
        if source is None:
            if policy.required:
                raise OrgPackError("this Helen release requires an Org Pack; pass --org-pack and --org-pack-sha256 "
                                   "from your administrator")
            if sha256:
                raise UsageError("--org-pack-sha256 was given without --org-pack")
            return None, None
    if policy.sha256 is not None:
        if sha256 is not None and validate_sha256(sha256) != policy.sha256:
            raise OrgPackError("--org-pack-sha256 differs from the SHA-256 pinned in manifest.json; refused")
        sha256 = policy.sha256
    if policy.source_url is not None:
        if "://" in source:
            pinned = canonical_https_url(policy.source_url, "pinned Org Pack URL")
            if canonical_https_url(source) != pinned:
                raise OrgPackError(f"Org Pack URL differs from the one pinned in manifest.json ({pinned}); refused")
        elif policy.sha256 is None:
            raise OrgPackError("this release pins the Org Pack URL; a local copy is accepted only when manifest.json "
                               "also pins its SHA-256")
    return source, sha256


# ---------------------------------------------------------------------------
# File writes: backups, atomic replace, transaction with rollback
# ---------------------------------------------------------------------------

def utc_stamp() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def read_bytes_or_none(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise IOFailure(f"cannot read {path}: {exc.strerror or exc}") from exc


def is_transient_error(exc: BaseException) -> bool:
    """True only for the brief Windows refusals another program's open handle causes."""
    return (_ON_WINDOWS and isinstance(exc, PermissionError)
            and getattr(exc, "winerror", None) in TRANSIENT_WINERRORS)


def retry_transient(action: Callable[..., Any], *args: Any) -> Any:
    """Run action(*args); retry with a short, growing pause while Windows reports a transient
    refusal. Any other error, or the last refusal, is raised at once."""
    delay = RETRY_FIRST_DELAY
    attempt = 1
    while True:
        try:
            return action(*args)
        except PermissionError as exc:
            if attempt >= RETRY_ATTEMPTS or not is_transient_error(exc):
                raise
        _sleep(delay)
        attempt += 1
        delay = min(delay * 2, RETRY_MAX_DELAY)


def replace_path(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
    """os.replace with the transient Windows refusals retried."""
    retry_transient(os.replace, src, dst)


_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
_SE_DACL_PROTECTED = 0x1000
_advapi32_lib: Any = None


def _advapi32() -> Any:
    global _advapi32_lib
    if _advapi32_lib is None:
        lib = ctypes.WinDLL("advapi32", use_last_error=True)
        lib.GetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD)]
        lib.GetFileSecurityW.restype = wintypes.BOOL
        lib.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
        lib.SetFileSecurityW.restype = wintypes.BOOL
        lib.GetSecurityDescriptorControl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.WORD),
                                                     ctypes.POINTER(wintypes.DWORD)]
        lib.GetSecurityDescriptorControl.restype = wintypes.BOOL
        _advapi32_lib = lib
    return _advapi32_lib


def _win_error(what: str, path: Any) -> OSError:
    code = ctypes.get_last_error()
    return OSError(None, f"{what} failed ({ctypes.FormatError(code).strip()})", str(path), code)


def copy_access_rules(src: Path, dst: str | os.PathLike[str]) -> None:
    """Give dst the access rules of src: the whole Windows DACL (protected or inheriting, exactly
    as src has it), or the POSIX mode bits. A file the user locked down stays locked down after
    the wizard rewrites it, and its backup is no more open than the original."""
    if os.name != "nt":
        shutil.copymode(src, dst)
        return
    lib = _advapi32()
    needed = wintypes.DWORD(0)
    lib.GetFileSecurityW(str(src), _DACL_SECURITY_INFORMATION, None, 0, ctypes.byref(needed))
    if not needed.value:
        raise _win_error("reading the access rules", src)
    descriptor = ctypes.create_string_buffer(needed.value)
    if not lib.GetFileSecurityW(str(src), _DACL_SECURITY_INFORMATION, descriptor, needed, ctypes.byref(needed)):
        raise _win_error("reading the access rules", src)
    control = wintypes.WORD(0)
    revision = wintypes.DWORD(0)
    if not lib.GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision)):
        raise _win_error("reading the access rules", src)
    flags = _DACL_SECURITY_INFORMATION | (_PROTECTED_DACL_SECURITY_INFORMATION if control.value & _SE_DACL_PROTECTED
                                          else _UNPROTECTED_DACL_SECURITY_INFORMATION)
    if not lib.SetFileSecurityW(os.fspath(dst), flags, descriptor):
        raise _win_error("copying the access rules", dst)


_SDDL_REVISION_1 = 1
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_kernel32_lib: Any = None


def _kernel32() -> Any:
    global _kernel32_lib
    if _kernel32_lib is None:
        lib = ctypes.WinDLL("kernel32", use_last_error=True)
        lib.GetCurrentProcess.restype = wintypes.HANDLE
        lib.CloseHandle.argtypes = [wintypes.HANDLE]
        lib.LocalFree.argtypes = [ctypes.c_void_p]
        lib.LocalFree.restype = ctypes.c_void_p
        _kernel32_lib = lib
    return _kernel32_lib


def current_user_sid() -> str:
    """The SID string (S-1-5-...) of the user this process runs as (Windows only)."""
    kernel32, advapi = _kernel32(), ctypes.WinDLL("advapi32", use_last_error=True)
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                           ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise _win_error("reading the current user", "process token")
    try:
        needed = wintypes.DWORD(0)
        advapi.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(needed))
        buffer = ctypes.create_string_buffer(needed.value)
        if not needed.value or not advapi.GetTokenInformation(token, _TOKEN_USER, buffer, needed,
                                                              ctypes.byref(needed)):
            raise _win_error("reading the current user", "process token")
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]  # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise _win_error("reading the current user", "process token")
        try:
            return str(text.value)
        finally:
            kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))
    finally:
        kernel32.CloseHandle(token)


_GENERIC_WRITE = 0x40000000
_CREATE_NEW = 1
_FILE_ATTRIBUTE_NORMAL = 0x80
_ERROR_FILE_EXISTS = 80
_ERROR_ALREADY_EXISTS = 183


def owner_only_sddl() -> str:
    """A protected DACL with one full-control entry for the current user and nothing inherited."""
    return f"D:P(A;;FA;;;{current_user_sid()})"


def create_owner_only(path: str | os.PathLike[str]) -> int:
    """Create path, which must not exist yet, and return a write-only file descriptor for it. Only
    the current user can open the file from the moment it exists, so sensitive bytes are never in
    a file other accounts could read, not even for an instant between creating it and locking it:

    - Windows: CreateFileW (CREATE_NEW) receives the owner-only DACL in its SECURITY_ATTRIBUTES,
      so the file is created with it and never carries an inherited entry.
    - POSIX: os.open with O_CREAT | O_EXCL and mode 0600, never following a link.

    Raises FileExistsError when path exists. copy_access_rules can later give a finished file the
    target's own rules."""
    if os.name != "nt":
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        return os.open(path, flags, 0o600)
    import msvcrt

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]

    kernel32 = _kernel32()
    convert = ctypes.WinDLL("advapi32", use_last_error=True).ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                        ctypes.POINTER(wintypes.ULONG)]
    convert.restype = wintypes.BOOL
    create = kernel32.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                       wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    descriptor = ctypes.c_void_p()
    if not convert(owner_only_sddl(), _SDDL_REVISION_1, ctypes.byref(descriptor), None):
        raise _win_error("building owner-only access rules", path)
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = create(os.fspath(path), _GENERIC_WRITE, 0, ctypes.byref(attributes), _CREATE_NEW,
                        _FILE_ATTRIBUTE_NORMAL, None)
        if handle is None or handle == ctypes.c_void_p(-1).value:
            code = ctypes.get_last_error()
            if code in (_ERROR_FILE_EXISTS, _ERROR_ALREADY_EXISTS):
                raise FileExistsError(errno.EEXIST, "the file exists", os.fspath(path))
            raise _win_error("creating an owner-only file", path)
    finally:
        kernel32.LocalFree(descriptor)
    try:
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except BaseException:
        kernel32.CloseHandle(handle)
        raise


def atomic_write(path: Path, data: bytes) -> None:
    """Write next to the target into a new temporary file that only the current user can open
    from the moment it exists (create_owner_only), flush to disk, give it the target's own access
    rules, then replace in one step. A new file keeps the owner-only rules."""
    for _ in range(100):
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.helen-tmp")
        try:
            fd = create_owner_only(tmp)
        except FileExistsError:
            continue
        break
    else:
        raise SeatConfigError(f"cannot choose a free temporary file name next to {path}")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():
            copy_access_rules(path, tmp)
        replace_path(tmp, path)
    except BaseException:
        try:
            retry_transient(os.unlink, tmp)
        except OSError:
            pass
        raise


def write_backup(path: Path, data: bytes, stamp: str) -> Path:
    """Copy the original bytes to <name>.bak-<stamp>; never overwrite an existing backup. The new
    backup is created owner-only (create_owner_only) before the bytes are written."""
    for attempt in range(1, 1000):
        suffix = f".bak-{stamp}" if attempt == 1 else f".bak-{stamp}-{attempt}"
        candidate = path.with_name(path.name + suffix)
        try:
            fd = create_owner_only(candidate)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if os.name == "nt":  # POSIX keeps 0600, which is never more open than the original
                copy_access_rules(path, candidate)
        except BaseException:
            _unlink_quiet(candidate)
            raise
        return candidate
    raise SeatConfigError(f"cannot choose a free backup name for {path}")


def _unlink_quiet(path: Path) -> None:
    try:
        retry_transient(os.unlink, path)
    except FileNotFoundError:
        pass


def _rmdir_if_empty(path: Path) -> None:
    try:
        retry_transient(os.rmdir, path)
    except OSError:
        pass


def folder_fingerprint(folder: Path) -> str:
    """SHA-256 over every path (links recorded, never followed) and file digest under folder. A
    folder that cannot be listed raises instead of being left out."""
    rows: list[str] = []

    def unreadable(exc: OSError) -> None:
        raise exc

    for dirpath, dirnames, filenames in os.walk(folder, onerror=unreadable, followlinks=False):
        base = Path(dirpath)
        for name in sorted(dirnames):
            rows.append(f"{'L' if _is_link_path(base / name) else 'D'}\0{(base / name).relative_to(folder).as_posix()}")
        dirnames[:] = sorted(n for n in dirnames if not _is_link_path(base / n))
        for name in sorted(filenames):
            path = base / name
            rel = path.relative_to(folder).as_posix()
            if _is_link_path(path):
                rows.append(f"L\0{rel}")
                continue
            rows.append(f"F\0{rel}\0{hashlib.sha256(path.read_bytes()).hexdigest()}")
    return hashlib.sha256("\n".join(sorted(rows)).encode("utf-8", "surrogatepass")).hexdigest()


def remove_tree(path: Path) -> None:
    """shutil.rmtree that clears the read-only flag and rides out brief Windows refusals; any
    other error is raised, never ignored."""
    def retry_writable(func: Callable[..., Any], target: str, exc: BaseException) -> None:
        if isinstance(exc, FileNotFoundError):
            return
        try:
            make_writable(target)
            retry_transient(func, target)
        except OSError:
            raise exc from None

    shutil.rmtree(path, onexc=retry_writable)


def make_writable(target: str | os.PathLike[str]) -> None:
    """Let the owner delete target: clear the Windows read-only flag, or on POSIX add the owner's
    write bit to target and its folder (plus read and search on folders) while keeping every bit
    already set. A bare chmod(S_IWRITE) would leave a POSIX folder unreadable."""
    if os.name == "nt":
        os.chmod(target, stat.S_IWRITE)
        return
    for path in (os.fspath(target), os.path.dirname(os.fspath(target)) or "."):
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            continue
        extra = stat.S_IWUSR | (stat.S_IRUSR | stat.S_IXUSR if stat.S_ISDIR(info.st_mode) else 0)
        os.chmod(path, stat.S_IMODE(info.st_mode) | extra)


@dataclass
class PlannedWrite:
    path: Path
    original: bytes | None
    new: bytes
    label: str

    @property
    def status(self) -> str:
        if self.original is None:
            return "created"
        return "unchanged" if self.original == self.new else "updated"


def _restore_if_ours(path: Path, written: bytes, original: bytes | None) -> None:
    """Undo one write, but only while the file still holds exactly what the wizard wrote.

    The bytes are compared (not a timestamp, which a copy or a coarse file system can keep), so an
    edit another program made since the write is never overwritten or deleted."""
    current = read_bytes_or_none(path)
    if current is None and original is None:
        return
    if current is None or hashlib.sha256(current).digest() != hashlib.sha256(written).digest():
        raise SeatConfigError(f"{path} was changed by another program after the wizard wrote it; it was left "
                              "as it is")
    if original is None:
        _unlink_quiet(path)
    else:
        atomic_write(path, original)


class Transaction:
    """Applies planned writes in order; rollback() undoes every change it made, except a file that
    another program changed in the meantime, which it leaves alone and reports."""

    def __init__(self, stamp: str, guard: Callable[[Path], None] | None = None) -> None:
        self.stamp = stamp
        # Called with the target right before each write (its backup and the atomic replace); it
        # raises to refuse that write, which the caller turns into a full rollback.
        self.guard = guard
        self.backups: dict[Path, Path] = {}
        self.warnings: list[str] = []
        # Damage an undo step cannot repair (a previous copy that could not be moved back). Every
        # rollback reports it, so no caller can say the run was rolled back completely.
        self.stranded: list[str] = []
        self._undo: list[Callable[[], None]] = []
        self._on_commit: list[Callable[[], None]] = []

    def mkdirs(self, path: Path) -> None:
        missing: list[Path] = []
        probe = path
        while not probe.exists():
            missing.append(probe)
            if probe.parent == probe:
                break
            probe = probe.parent
        path.mkdir(parents=True, exist_ok=True)
        for created in reversed(missing):
            self._undo.append(lambda d=created: _rmdir_if_empty(d))

    def write(self, planned: PlannedWrite) -> None:
        if planned.status == "unchanged":
            return
        if self.guard is not None:
            self.guard(planned.path)
        if read_bytes_or_none(planned.path) != planned.original:
            raise SeatConfigError(f"{planned.path} changed while the wizard was running; it was left as it is")
        self.mkdirs(planned.path.parent)
        if planned.original is not None:
            self.backups[planned.path] = write_backup(planned.path, planned.original, self.stamp)
        atomic_write(planned.path, planned.new)
        self._undo.append(lambda p=planned.path, new=planned.new, old=planned.original: _restore_if_ours(p, new, old))

    def swap_in_dir(self, staging: Path, final: Path) -> None:
        written = folder_fingerprint(staging)
        old = None
        if final.exists():
            old = final.with_name(f".old-{final.name}-{secrets.token_hex(4)}")
            replace_path(final, old)
        try:
            replace_path(staging, final)
        except OSError:
            if old is not None:
                try:
                    replace_path(old, final)
                except OSError as exc:
                    self.stranded.append(f"the previous copy of {final} could not be moved back "
                                         f"({exc.strerror or exc}); the previous copy is kept in {old}")
            raise

        def undo(final: Path = final, old: Path | None = old) -> None:
            # Delete the folder the wizard swapped in only while it still holds exactly what the
            # wizard wrote; an edit made since then is left alone, and so is the previous copy.
            keep = f"; the previous copy is kept in {old}" if old is not None else ""
            if os.path.lexists(final):
                try:
                    changed = _is_link_path(final) or folder_fingerprint(final) != written
                except OSError as exc:
                    raise SeatConfigError(f"could not check {final} while rolling back "
                                          f"({exc.strerror or exc}); it was left as it is{keep}") from exc
                if changed:
                    raise SeatConfigError(f"{final} was changed by another program after the wizard wrote it; it "
                                          f"was left as it is{keep}")
                try:
                    remove_tree(final)
                except OSError as exc:  # a half-deleted folder is reported, never hidden
                    raise SeatConfigError(f"could not remove {final} while rolling back "
                                          f"({exc.strerror or exc}){keep}") from exc
            if old is not None:
                try:
                    replace_path(old, final)
                except OSError as exc:
                    raise SeatConfigError(f"could not move the previous copy back to {final} while rolling back "
                                          f"({exc.strerror or exc}){keep}") from exc

        self._undo.append(undo)
        if old is not None:
            self._on_commit.append(lambda o=old: self._cleanup(o))

    def _cleanup(self, folder: Path) -> None:
        try:
            remove_tree(folder)
        except OSError as exc:
            self.warnings.append(f"could not delete the previous copy {folder} ({exc.strerror or exc}); delete it "
                                 "by hand")

    def rollback(self) -> list[str]:
        problems: list[str] = list(self.stranded)
        for undo in reversed(self._undo):
            try:
                undo()
            except (OSError, WizardError) as exc:
                problems.append(str(exc))
        self._undo.clear()
        self._on_commit.clear()
        return problems

    def commit(self) -> None:
        for action in self._on_commit:
            action()
        self._undo.clear()
        self._on_commit.clear()


def extract_org_pack(pack: OrgPack, state_dir: Path, txn: Transaction) -> Path:
    final = org_pack_dir(state_dir, pack)
    txn.mkdirs(final.parent)
    staging = final.parent / f".staging-{secrets.token_hex(6)}"
    staging.mkdir()
    try:
        staging_root = staging.resolve()
        if pack.payload == "json":
            with open(staging / ORG_PACK_MANIFEST, "xb") as handle:
                handle.write(pack.data)
        else:
            with zipfile.ZipFile(io.BytesIO(pack.data)) as archive:
                for info, rel in pack.members:
                    target = staging.joinpath(*rel.split("/"))
                    if not _within(str(target.resolve()), str(staging_root)):
                        raise OrgPackError(f"Org Pack zip entry escapes the pack folder: {info.filename!r}")
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with open(target, "xb") as dst:
                        dst.write(_read_member(archive, info))
        txn.swap_in_dir(staging, final)
    except zipfile.BadZipFile as exc:
        shutil.rmtree(staging, ignore_errors=True)
        raise OrgPackError(f"Org Pack zip cannot be unpacked ({exc}); refused") from exc
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return final


# ---------------------------------------------------------------------------
# MCP entries and seat config merge
# ---------------------------------------------------------------------------

def mcp_server_specs(install_root: Path, state_dir: Path, mode: str, server_url: str | None) -> dict[str, dict]:
    """Launch specs for the Helen-owned servers. Only paths, mode and server URL; never credentials."""
    env = {"HELEN_HOME": str(install_root), "HELEN_STATE_DIR": str(state_dir), "HELEN_MODE": mode}
    if server_url:
        env["HELEN_SERVER_URL"] = server_url
    env[OWNER_ENV_KEY] = OWNER_ENV_VALUE
    python = str(runtime_python(install_root))
    specs: dict[str, dict] = {}
    for name in HELEN_SERVER_NAMES:
        folder, script = MCP_ENTRYPOINTS[name]
        specs[name] = {"command": python, "args": ["-I", "-B", str(install_root / folder / script)], "env": dict(env)}
    return specs


def seat_entry(provider: Provider, spec: dict) -> dict:
    if provider.id == "claude":
        return {"type": "stdio", **copy.deepcopy(spec)}
    return copy.deepcopy(spec)


def owned_by_install(entry: Any, install_root: Path, name: str) -> bool:
    """True only for an entry this wizard wrote for this install root: it carries the
    HELEN_WIRED_BY marker, HELEN_HOME is this root, the command is this root's bundled Python and
    the arguments name this root's entry script for the server. A path match alone is not
    enough; another tool may launch something from the same folder. An alpha key (mnemonic-vault,
    gut-layer) is checked against the entry script of the key it became."""
    canonical = LEGACY_SERVER_NAMES.get(name, name)
    if not isinstance(entry, dict) or canonical not in MCP_ENTRYPOINTS:
        return False
    env = entry.get("env")
    if not isinstance(env, dict) or env.get(OWNER_ENV_KEY) != OWNER_ENV_VALUE:
        return False
    if not _same_path(env.get("HELEN_HOME"), install_root):
        return False
    if not _same_path(entry.get("command"), runtime_python(install_root)):
        return False
    folder, script = MCP_ENTRYPOINTS[canonical]
    args = entry.get("args")
    return isinstance(args, list) and any(_same_path(arg, install_root / folder / script) for arg in args)


def helen_wired(entry: Any) -> bool:
    """True for an entry some Helen install wrote (it carries the HELEN_WIRED_BY marker), whatever
    its install root. Only such an entry may be taken over with --replace-existing."""
    if not isinstance(entry, dict):
        return False
    env = entry.get("env")
    return isinstance(env, dict) and env.get(OWNER_ENV_KEY) == OWNER_ENV_VALUE


def _owned_keys(servers: Mapping[str, Any], install_root: Path) -> list[str]:
    """Keys of a server map that hold this install's own entries, alpha keys included."""
    return [name for name in servers if name in ALL_HELEN_KEYS and owned_by_install(servers[name], install_root, name)]


# --- Org Pack MCP lifecycle rules (mcp-lifecycle.json, schema helen.mcp-lifecycle/1) ------------

@dataclass(frozen=True)
class LifecycleRule:
    id: str
    action: str  # "retire" or "replace"
    server_name: str  # matched against server keys without regard to case
    scopes: tuple[str, ...]
    match: Mapping[str, Any]
    successor: str | None
    reason: str


@dataclass(frozen=True)
class LifecycleRules:
    source: str  # "org-pack" or "file"
    location: str
    sha256: str
    protected_names: frozenset[str]  # case-folded
    protected_fragments: tuple[str, ...]  # forward slashes, case-folded
    rules: tuple[LifecycleRule, ...]

    def protection(self, name: str, entry: Any) -> str | None:
        """Why an entry must never be modified, replaced or retired, or None."""
        if name.casefold() in self.protected_names:
            return f"its server name '{name}' is listed in protectedNames"
        if self.protected_fragments:
            tokens = _entry_path_tokens(entry)
            for fragment in self.protected_fragments:
                if any(fragment in token for token in tokens):
                    return f"one of its paths contains the protectedPathFragments value '{fragment}'"
        return None


def _slashed(text: str) -> str:
    return text.replace("\\", "/").casefold()


def _is_absolute_token(text: str) -> bool:
    return ntpath.isabs(text) or posixpath.isabs(text) or bool(ntpath.splitdrive(text)[0])


def _entry_path_tokens(entry: Any) -> list[str]:
    """Every path-like string of an entry, slash-normalised and case-folded: cwd, command, each
    argument, the URL, and cwd joined with each relative command or argument (a relative launch
    path only says where it points once it is read against cwd)."""
    if not isinstance(entry, dict):
        return []
    cwd = entry.get("cwd") if isinstance(entry.get("cwd"), str) else None
    launch = [entry["command"]] if isinstance(entry.get("command"), str) else []
    args = entry.get("args")
    if isinstance(args, list):
        launch.extend(arg for arg in args if isinstance(arg, str))
    raw = list(launch)
    raw.extend(_entry_urls(entry))
    if cwd:
        raw.append(cwd)
        raw.extend(cwd.rstrip("/\\") + "/" + token for token in launch if token and not _is_absolute_token(token))
    tokens: list[str] = []
    for item in raw:
        text = _slashed(item)
        tokens.append(text)
        if text:
            normal = posixpath.normpath(text)
            if normal != text:
                tokens.append(normal)
    return tokens


def _entry_urls(entry: dict) -> list[str]:
    return [entry[key] for key in ("url", "httpUrl") if isinstance(entry.get(key), str)]


def rule_matches(rule: LifecycleRule, entry: Any) -> bool:
    """Every matcher the rule names must hold. Paths compare slash-normalised and case-folded."""
    if not isinstance(entry, dict):
        return False
    match = rule.match
    if "commandContains" in match:
        command = entry.get("command")
        if not isinstance(command, str) or _slashed(match["commandContains"]) not in _slashed(command):
            return False
    if "argsContains" in match:
        needle = _slashed(match["argsContains"])
        args = entry.get("args")
        if not isinstance(args, list) or not any(isinstance(a, str) and needle in _slashed(a) for a in args):
            return False
    urls = _entry_urls(entry)
    if "urlEquals" in match and match["urlEquals"] not in urls:
        return False
    if "urlPrefixes" in match and not any(url.startswith(prefix) for url in urls for prefix in match["urlPrefixes"]):
        return False
    if "envContains" in match:
        env = entry.get("env")
        if not isinstance(env, dict):
            return False
        for name, needle in match["envContains"].items():
            value = env.get(name)
            if not isinstance(value, str) or needle.casefold() not in value.casefold():
                return False
    return True


def _rules_text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise LifecycleError(f"{where} must be a non-empty string; refused")
    if len(value) > MAX_LIFECYCLE_TEXT:
        raise LifecycleError(f"{where} is longer than {MAX_LIFECYCLE_TEXT} characters; refused")
    return value


def _rules_text_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list):
        raise LifecycleError(f"{where} must be a list of non-empty strings; refused")
    return [_rules_text(item, f"{where}[{index}]") for index, item in enumerate(value)]


def _parse_rule_match(value: Any, where: str) -> dict[str, Any]:
    """A match object needs at least one concrete signature, so no rule can remove an entry by its
    name alone."""
    if not isinstance(value, dict) or not value:
        raise LifecycleError(f"{where} must be a non-empty object naming at least one of "
                             f"{', '.join(LIFECYCLE_MATCHERS)}; a rule never matches by server name alone; refused")
    unknown = sorted(set(value) - set(LIFECYCLE_MATCHERS))
    if unknown:
        raise LifecycleError(f"{where} uses unsupported matchers {unknown}; supported: "
                             f"{', '.join(LIFECYCLE_MATCHERS)}; refused")
    match: dict[str, Any] = {}
    for key in ("commandContains", "argsContains", "urlEquals"):
        if key in value:
            match[key] = _rules_text(value[key], f"{where}.{key}")
    if "urlPrefixes" in value:
        prefixes = _rules_text_list(value["urlPrefixes"], f"{where}.urlPrefixes")
        if not prefixes:
            raise LifecycleError(f"{where}.urlPrefixes must not be empty; refused")
        match["urlPrefixes"] = tuple(prefixes)
    if "envContains" in value:
        env = value["envContains"]
        if not isinstance(env, dict) or not env:
            raise LifecycleError(f"{where}.envContains must be a non-empty object of variable names and the text "
                                 "each value must contain; refused")
        match["envContains"] = {
            _rules_text(name, f"{where}.envContains key"): _rules_text(text, f"{where}.envContains.{name}")
            for name, text in env.items()}
    return match


def parse_lifecycle_rules(raw: bytes, source: str, location: str) -> LifecycleRules:
    """Strictly validate an mcp-lifecycle.json document; any doubt refuses the whole file."""
    label = f"MCP lifecycle rules ({location})"
    if len(raw) > MAX_LIFECYCLE_BYTES:
        raise LifecycleError(f"{label} is larger than {MAX_LIFECYCLE_BYTES} bytes; refused")
    doc = parse_json_object(raw, label, LifecycleError)
    unknown = sorted(set(doc) - LIFECYCLE_TOP_KEYS)
    if unknown:
        raise LifecycleError(f"{label} has unknown keys {unknown}; refused")
    if doc.get("schema") != LIFECYCLE_SCHEMA:
        raise LifecycleError(f"{label}: schema must be \"{LIFECYCLE_SCHEMA}\"; refused")
    names = _rules_text_list(doc.get("protectedNames", []), f"{label}: protectedNames")
    fragments = _rules_text_list(doc.get("protectedPathFragments", []), f"{label}: protectedPathFragments")
    if "rules" not in doc:
        raise LifecycleError(f"{label}: rules is missing (use [] for a file that only protects entries); refused")
    items = doc["rules"]
    if not isinstance(items, list):
        raise LifecycleError(f"{label}: rules must be a list; refused")
    if len(items) > MAX_LIFECYCLE_RULES:
        raise LifecycleError(f"{label} has more than {MAX_LIFECYCLE_RULES} rules; refused")
    rules: list[LifecycleRule] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        where = f"{label}: rules[{index}]"
        if not isinstance(item, dict):
            raise LifecycleError(f"{where} must be an object; refused")
        extra = sorted(set(item) - LIFECYCLE_RULE_KEYS)
        if extra:
            raise LifecycleError(f"{where} has unknown keys {extra}; refused")
        rule_id = _rules_text(item.get("id"), f"{where}.id")
        if rule_id.casefold() in seen:
            raise LifecycleError(f"{where}.id '{rule_id}' is used by another rule; refused")
        seen.add(rule_id.casefold())
        action = item.get("action")
        if action not in LIFECYCLE_ACTIONS:
            raise LifecycleError(f"{where}.action must be \"retire\" or \"replace\"; refused")
        server = _rules_text(item.get("serverName"), f"{where}.serverName")
        if action == "replace" and server.casefold() not in HELEN_SERVER_NAMES:
            raise LifecycleError(f"{where}: a replace rule puts this install's own entry in place of the one it "
                                 f"matches, so serverName must be one of {', '.join(HELEN_SERVER_NAMES)}; refused")
        scopes = _rules_text_list(item.get("scopes", list(LIFECYCLE_SCOPES)), f"{where}.scopes")
        if not scopes or len(set(scopes)) != len(scopes) or not set(scopes) <= set(LIFECYCLE_SCOPES):
            raise LifecycleError(f"{where}.scopes must be a non-empty list without repeats taken from "
                                 f"{', '.join(LIFECYCLE_SCOPES)}; refused")
        match = _parse_rule_match(item.get("match"), f"{where}.match")
        successor = item.get("requiredSuccessor")
        if successor is not None:
            successor = _rules_text(successor, f"{where}.requiredSuccessor")
            if successor.casefold() == server.casefold():
                raise LifecycleError(f"{where}: requiredSuccessor must name another server; refused")
        reason = _rules_text(item.get("reason"), f"{where}.reason")
        rules.append(LifecycleRule(rule_id, action, server, tuple(scopes), match, successor, reason))
    return LifecycleRules(source, location, hashlib.sha256(raw).hexdigest(), frozenset(n.casefold() for n in names),
                          tuple(_slashed(f) for f in fragments), tuple(rules))


def _read_small_local_file(text: str, label: str, limit: int) -> tuple[Path, bytes]:
    """Read a local .json file with the Org Pack path checks (no network share; links on the way
    examined without being followed), and also: a regular file, not a link, at most limit bytes."""
    text = (text or "").strip()
    if not text or Path(text).suffix.lower() != ".json":
        raise LifecycleError(f"{label} must be a .json file; refused")
    path = check_local_pack_path(text, label=label, error=LifecycleError)
    try:
        info = os.lstat(path)
    except FileNotFoundError as exc:
        raise IOFailure(f"{label} not found: {path}") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read {label} {path}: {exc.strerror or exc}") from exc
    if _is_link(path) or not stat.S_ISREG(info.st_mode):
        raise LifecycleError(f"{label} {path} is not a regular file; refused")
    if info.st_size > limit:
        raise LifecycleError(f"{label} {path} is larger than {limit} bytes; refused")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise IOFailure(f"cannot read {label} {path}: {exc.strerror or exc}") from exc
    if len(data) > limit:
        raise LifecycleError(f"{label} {path} is larger than {limit} bytes; refused")
    return path, data


def load_lifecycle_file(text: str) -> LifecycleRules:
    path, data = _read_small_local_file(text, "MCP lifecycle rules", MAX_LIFECYCLE_BYTES)
    return parse_lifecycle_rules(data, "file", str(path))


@dataclass
class LifecycleItem:
    """One seat entry a lifecycle rule matched, and what happens to it."""

    provider: str
    seat: Path
    scope: str
    project: str | None
    server_name: str
    rule: LifecycleRule
    # planned, protected, skipped_missing_successor, skipped_own_entry or top_level_foreign_preserved
    status: str
    detail: str
    payload: Any

    def report(self, applied: bool) -> dict:
        """The report row. The entry itself (it may carry a token in its env) stays out of the
        report and goes only into the owner-only quarantine file."""
        return {
            "provider": self.provider, "configPath": str(self.seat), "scope": self.scope, "project": self.project,
            "serverName": self.server_name, "ruleId": self.rule.id, "action": self.rule.action,
            "reason": self.rule.reason, "requiredSuccessor": self.rule.successor,
            "status": "applied" if applied and self.status == "planned" else self.status, "detail": self.detail,
        }


@dataclass(frozen=True)
class SeatPolicy:
    install_root: Path
    replace_existing: bool = False
    lifecycle: LifecycleRules | None = None
    apply_lifecycle: bool = False


def _lifecycle_matches(policy: SeatPolicy, provider_id: str, seat: Path, scope: str, servers: Mapping[str, Any],
                       project: str | None) -> list[LifecycleItem]:
    """The entries of one server map that a rule for this scope matches (the first matching rule
    wins). This install's own entries and protected entries are reported, never planned."""
    rules = policy.lifecycle
    items: list[LifecycleItem] = []
    if rules is None:
        return items
    for name, entry in servers.items():
        rule = next((r for r in rules.rules if scope in r.scopes and r.server_name.casefold() == name.casefold()
                     and rule_matches(r, entry)), None)
        if rule is None:
            continue
        status, detail = "planned", ""
        guard = rules.protection(name, entry)  # protection is checked first, even for own entries
        if guard:
            status, detail = "protected", f"left untouched: {guard}"
        elif name in ALL_HELEN_KEYS and owned_by_install(entry, policy.install_root, name):
            status, detail = "skipped_own_entry", "this install wrote the entry; lifecycle rules never remove it"
        items.append(LifecycleItem(provider_id, seat, scope, project, name, rule, status, detail, copy.deepcopy(entry)))
    return items


def _check_successors(items: list[LifecycleItem], keys: Sequence[str], wired: Sequence[str],
                      also: Sequence[str] = ()) -> None:
    """A rule with requiredSuccessor runs only when that server stays in the seat after this run,
    or is one this run wires. Checked as if every planned item ran, so a successor that another
    rule removes counts as missing."""
    leaving = {item.server_name.casefold() for item in items if item.status == "planned"}
    staying = {k.casefold() for k in keys} - leaving
    staying |= {k.casefold() for k in (*wired, *also)}
    for item in items:
        successor = item.rule.successor
        if item.status == "planned" and successor and successor.casefold() not in staying:
            item.status = "skipped_missing_successor"
            item.detail = (f"left untouched: its successor '{successor}' is not in this seat and is not wired by "
                           "this run")


# --- Seat config merge ------------------------------------------------------------------------

@dataclass
class SeatPlan:
    provider: Provider
    config_path: Path
    write: PlannedWrite | None
    status: str
    kept: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    lifecycle: list[LifecycleItem] = field(default_factory=list)


@dataclass
class _Outcome:
    new_bytes: bytes | None = None
    kept: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    items: list[LifecycleItem] = field(default_factory=list)


def _servers_table(data: dict[str, Any], key: str, label: str) -> dict[str, Any]:
    servers = data.get(key)
    if servers is None:
        return {}
    if not isinstance(servers, dict):
        raise SeatConfigError(f"{label}: '{key}' is not an object/table; nothing was changed")
    return servers


def _protected_note(name: str, path: Path, guard: str) -> str:
    return f"kept the existing '{name}' entry in {path}: the MCP lifecycle rules protect it ({guard})"


def _decide(servers: Mapping[str, Any], wanted: dict[str, dict], policy: SeatPolicy, path: Path,
            pending: Mapping[str, LifecycleRule]) -> tuple[dict[str, dict], list[str], list[str]]:
    """Pick the Helen entries to write. Protection comes first: an entry the lifecycle rules
    protect is never refreshed or taken over, not even this install's own entry and not in a
    preview. This install's other own entries are refreshed. An entry another Helen install wrote
    is taken over only with --replace-existing, and never while a lifecycle rule that runs only
    with --apply-lifecycle matches it. Any other entry is foreign and is always kept: an unknown
    entry is never overwritten blindly. pending maps a key to the lifecycle rule that would free it
    with --apply-lifecycle."""
    root = policy.install_root
    to_write: dict[str, dict] = {}
    kept: list[str] = []
    notes: list[str] = []
    for name, entry in wanted.items():
        if name not in servers:
            to_write[name] = entry
            continue
        existing = servers[name]
        if existing == entry:
            continue
        guard = policy.lifecycle.protection(name, existing) if policy.lifecycle else None
        if guard:
            kept.append(name)
            notes.append(_protected_note(name, path, guard))
            continue
        if owned_by_install(existing, root, name):
            to_write[name] = entry
            continue
        other_helen = helen_wired(existing)
        if name in pending:
            # A preview-only lifecycle rule matches the entry: it stays as it is until the rules are
            # applied, so --replace-existing never changes it without the quarantine copy.
            rule = pending[name]
            kept.append(name)
            wait = " (--replace-existing waits for the rule as well)" if other_helen and policy.replace_existing else ""
            notes.append(f"kept the existing '{name}' entry in {path} for now: lifecycle rule '{rule.id}' would "
                         f"{rule.action} it; rerun with --apply-lifecycle to apply the rules{wait}")
            continue
        if other_helen and policy.replace_existing:
            to_write[name] = entry
            notes.append(f"took over the '{name}' entry in {path} that another Helen install wrote (--replace-existing)")
            continue
        kept.append(name)
        if other_helen:
            notes.append(f"kept the existing '{name}' entry in {path}; another Helen install created it (rerun with "
                         "--replace-existing to take it over)")
        else:
            notes.append(f"kept the existing '{name}' entry in {path}; Helen did not write it. Unknown foreign entries "
                         "are never overwritten blindly, not even with --replace-existing. To retire or replace it, "
                         f"add a rule to an Org Pack {LIFECYCLE_FILENAME} or pass --lifecycle-rules FILE, and rerun "
                         "with --apply-lifecycle")
    return to_write, kept, notes


def _foldable(servers: Mapping[str, Any], wanted: Mapping[str, dict], to_write: Mapping[str, dict],
              policy: SeatPolicy, path: Path, outcome: _Outcome) -> list[str]:
    """Alpha keys (mnemonic-vault, gut-layer) holding this install's own entry, whose new key holds
    this install's entry after this run. A foreign entry under an alpha key, or an own one whose
    new key a foreign entry keeps, stays where it is. So does an own alpha entry the lifecycle
    rules protect; it is reported as kept."""
    folded = []
    for legacy, canonical in LEGACY_SERVER_NAMES.items():
        if not (legacy in servers and owned_by_install(servers[legacy], policy.install_root, legacy) and (
                canonical in to_write or servers.get(canonical) == wanted.get(canonical))):
            continue
        guard = policy.lifecycle.protection(legacy, servers[legacy]) if policy.lifecycle else None
        if guard:
            outcome.kept.append(legacy)
            outcome.notes.append(_protected_note(legacy, path, guard))
            continue
        folded.append(legacy)
    return folded


def _claude_projects(data: Mapping[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """(project path, its mcpServers map) for every Claude Code project that has one. Anything
    else under projects is left exactly as it is."""
    projects = data.get("projects")
    if not isinstance(projects, dict):
        return []
    return [(key, value["mcpServers"]) for key, value in projects.items()
            if isinstance(value, dict) and isinstance(value.get("mcpServers"), dict)]


def _plan_json(provider: Provider, path: Path, original: bytes | None, wanted: dict[str, dict] | None,
               policy: SeatPolicy) -> _Outcome:
    label = f"{provider.name} config {path}"
    data = parse_json_object(original, label) if original is not None else {}
    bom = original is not None and original.startswith(codecs.BOM_UTF8)
    servers = _servers_table(data, provider.servers_key, label)
    root = policy.install_root
    outcome = _Outcome()
    projects = _claude_projects(data) if provider.id == "claude" else []
    new_servers = dict(servers)
    new_projects: dict[str, dict[str, Any]] = {}
    if wanted is None:  # unwire: the top level and every project map, alpha keys included
        doomed = _owned_keys(servers, root)
        for name in doomed:
            del new_servers[name]
        for project, project_servers in projects:
            gone = _owned_keys(project_servers, root)
            if gone:
                new_projects[project] = {k: v for k, v in project_servers.items() if k not in gone}
        if not doomed and not new_projects:
            return outcome
    else:
        top_scope = "claude-top" if provider.id == "claude" else provider.id
        items = _lifecycle_matches(policy, provider.id, path, top_scope, servers, None)
        _check_successors(items, list(servers), list(wanted))
        planned_top = {i.server_name for i in items if i.status == "planned"}
        top_after = [k for k in servers if k not in planned_top]
        # Resolve who holds each Helen key at the top level once the rules are applied, before any
        # project replace is approved: removing a project's own entry hands that project to the
        # top-level entry, so it is done only when that entry is this install's.
        as_applied = {k: v for k, v in servers.items() if k not in planned_top}
        top_write, _, _ = _decide(as_applied, wanted, policy, path, {})
        helen_top = {k for k in wanted if k in top_write or owned_by_install(as_applied.get(k), root, k)}
        for project, project_servers in projects:
            project_items = _lifecycle_matches(policy, provider.id, path, "claude-project", project_servers, project)
            _check_successors(project_items, list(project_servers), list(wanted), top_after)
            for item in project_items:
                key = item.rule.server_name.casefold()
                if item.status == "planned" and item.rule.action == "replace" and key not in helen_top:
                    item.status = "top_level_foreign_preserved"
                    item.detail = (f"left untouched: the top-level '{key}' entry in this config is not this "
                                   "install's after this run, so removing the project entry would hand the project "
                                   "to that entry instead of Helen")
            items.extend(project_items)
            gone = {i.server_name for i in project_items if i.status == "planned"}
            if policy.apply_lifecycle and gone:
                new_projects[project] = {k: v for k, v in project_servers.items() if k not in gone}
        removed = planned_top if policy.apply_lifecycle else set()
        for name in removed:
            del new_servers[name]
        pending = {} if policy.apply_lifecycle else {
            i.server_name: i.rule for i in items if i.status == "planned" and i.scope != "claude-project"}
        to_write, outcome.kept, outcome.notes = _decide(new_servers, wanted, policy, path, pending)
        folded = _foldable(new_servers, wanted, to_write, policy, path, outcome)
        for name in folded:
            del new_servers[name]
            outcome.notes.append(f"folded this install's alpha '{name}' entry into '{LEGACY_SERVER_NAMES[name]}' "
                                 f"in {path}")
        new_servers.update(to_write)
        outcome.items = items
        # Setup writes the top-level map only. A project map that defines a Helen key of its own
        # shadows Helen in that project; it is reported, never overwritten.
        for project, project_servers in projects:
            for name, entry in new_projects.get(project, project_servers).items():
                if name.casefold() in ALL_HELEN_KEYS and not owned_by_install(entry, root, name):
                    outcome.notes.append(
                        f"the Claude Code project '{project}' in {path} has its own '{name}' MCP entry, which Claude "
                        "Code uses in that project instead of Helen's; it was left untouched")
        if not (to_write or folded or removed or new_projects) and original is not None:
            return outcome
    new_data = dict(data)
    if provider.servers_key in data or wanted is not None:
        new_data[provider.servers_key] = new_servers
    if new_projects:
        all_projects = dict(data["projects"])
        for project, project_servers in new_projects.items():
            all_projects[project] = {**all_projects[project], "mcpServers": project_servers}
        new_data["projects"] = all_projects
    new_bytes = json_bytes(new_data, bom)
    if parse_json_object(new_bytes, label) != new_data:
        raise SeatConfigError(f"{label}: merged result did not round-trip; nothing was changed")
    outcome.new_bytes = new_bytes
    return outcome


# --- TOML (Codex keeps its MCP servers in config.toml under [mcp_servers.<name>]) -----------------

_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")


def _toml_string(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\u%04X" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _toml_key(key: str) -> str:
    return key if _BARE_KEY_RE.fullmatch(key) else _toml_string(key)


def _toml_value(value: Any) -> str:
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()) + " }"
    raise SeatConfigError(f"cannot write {type(value).__name__} values to TOML")


def _toml_table(name: str, entry: dict, newline: str) -> str:
    lines = [f"[mcp_servers.{_toml_key(name)}]"]
    lines.extend(f"{_toml_key(key)} = {_toml_value(value)}" for key, value in entry.items())
    return newline.join(lines) + newline


def _parse_toml_header(line: str) -> tuple[str, ...] | None:
    """Key path of a [table] or [[array]] header line, or None for any other line."""
    text = line.strip()
    if not text.startswith("["):
        return None
    i = 2 if text.startswith("[[") else 1
    keys: list[str] = []
    while True:
        while i < len(text) and text[i] in " \t":
            i += 1
        if i >= len(text):
            return None
        if text[i] in "\"'":
            quote = text[i]
            end = i + 1
            while end < len(text) and text[end] != quote:
                end += 2 if quote == '"' and text[end] == "\\" else 1
            if end >= len(text):
                return None
            raw = text[i + 1:end]
            if quote == '"' and "\\" in raw:
                try:
                    raw = json.loads('"' + raw + '"')
                except ValueError:
                    return None
            keys.append(raw)
            i = end + 1
        else:
            match = _BARE_KEY_RE.match(text, i)
            if match is None:
                return None
            keys.append(match.group(0))
            i = match.end()
        while i < len(text) and text[i] in " \t":
            i += 1
        if i < len(text) and text[i] == ".":
            i += 1
            continue
        if i < len(text) and text[i] == "]":
            return tuple(keys)
        return None


def _toml_remove_servers(text: str, names: set[str]) -> str:
    out: list[str] = []
    skipping = False
    for line in text.splitlines(keepends=True):
        header = _parse_toml_header(line)
        if header is not None:
            skipping = len(header) >= 2 and header[0] == "mcp_servers" and header[1] in names
        if not skipping:
            out.append(line)
    return "".join(out)


def _toml_normalized(data: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(data)
    if result.get("mcp_servers") == {}:
        del result["mcp_servers"]
    return result


def _plan_toml(provider: Provider, path: Path, original: bytes | None, wanted: dict[str, dict] | None,
               policy: SeatPolicy) -> _Outcome:
    label = f"{provider.name} config {path}"
    bom = original is not None and original.startswith(codecs.BOM_UTF8)
    try:
        text = original.decode("utf-8-sig") if original is not None else ""
        # Floats stay as their text so the round-trip check below compares exact digits.
        data = tomllib.loads(text, parse_float=str)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SeatConfigError(f"{label} is not valid TOML ({exc}); nothing was changed") from exc
    servers = _servers_table(data, provider.servers_key, label)
    root = policy.install_root
    outcome = _Outcome()
    expected = copy.deepcopy(data)
    expected_servers = expected.setdefault("mcp_servers", {})
    if wanted is None:  # unwire, alpha keys included
        doomed = set(_owned_keys(servers, root))
        if not doomed:
            return outcome
        for name in doomed:
            del expected_servers[name]
        new_text = _toml_remove_servers(text, doomed)
    else:
        items = _lifecycle_matches(policy, provider.id, path, provider.id, servers, None)
        _check_successors(items, list(servers), list(wanted))
        outcome.items = items
        removed = {i.server_name for i in items if i.status == "planned"} if policy.apply_lifecycle else set()
        remaining = {k: v for k, v in servers.items() if k not in removed}
        pending = {} if policy.apply_lifecycle else {i.server_name: i.rule for i in items if i.status == "planned"}
        to_write, outcome.kept, outcome.notes = _decide(remaining, wanted, policy, path, pending)
        folded = set(_foldable(remaining, wanted, to_write, policy, path, outcome))
        outcome.notes.extend(f"folded this install's alpha '{name}' entry into '{LEGACY_SERVER_NAMES[name]}' in {path}"
                             for name in sorted(folded))
        if not (to_write or removed or folded) and original is not None:
            return outcome
        for name in removed | folded:
            del expected_servers[name]
        expected_servers.update(copy.deepcopy(to_write))
        newline = "\r\n" if "\r\n" in text else "\n"
        body = _toml_remove_servers(text, removed | folded | (set(to_write) & set(servers)))
        if body and not body.endswith("\n"):
            body += newline
        if body.strip():
            body += newline
        new_text = body + newline.join(_toml_table(name, entry, newline) for name, entry in to_write.items())
    try:
        reparsed = tomllib.loads(new_text, parse_float=str)
    except tomllib.TOMLDecodeError as exc:
        raise SeatConfigError(f"{label}: this TOML layout cannot be updated safely ({exc}); nothing was "
                              "changed") from exc
    if _toml_normalized(reparsed) != _toml_normalized(expected):
        raise SeatConfigError(f"{label}: this TOML layout cannot be updated safely; nothing was changed")
    outcome.new_bytes = (codecs.BOM_UTF8 if bom else b"") + new_text.encode("utf-8")
    return outcome


def plan_seat(provider_id: str, env: Mapping[str, str], specs: dict[str, dict] | None, install_root: Path,
              replace_existing: bool = False, *, path: Path | None = None,
              policy: SeatPolicy | None = None) -> SeatPlan:
    """Plan the merge (specs given) or removal (specs None) for one seat config. Never writes."""
    provider = PROVIDERS[provider_id]
    path = path if path is not None else seat_config_path(provider_id, env)
    policy = policy if policy is not None else SeatPolicy(install_root, replace_existing)
    original = read_bytes_or_none(path)
    wanted = None if specs is None else {name: seat_entry(provider, spec) for name, spec in specs.items()}
    planner = _plan_toml if provider.config_format == "toml" else _plan_json
    outcome = planner(provider, path, original, wanted, policy)
    if outcome.new_bytes is None:
        return SeatPlan(provider, path, None, "unchanged", outcome.kept, outcome.notes, outcome.items)
    write = PlannedWrite(path, original, outcome.new_bytes, f"{provider.name} config")
    status = "removed" if specs is None else write.status
    return SeatPlan(provider, path, write, status, outcome.kept, outcome.notes, outcome.items)


# ---------------------------------------------------------------------------
# State folder
# ---------------------------------------------------------------------------

def _recorded_seats(seats: Sequence[SeatPlan], recorded_claude: Sequence[str]) -> list[dict[str, str]]:
    """This run's seats plus every Claude Code config folder an earlier setup recorded that still
    exists (each config once), so --unwire later cleans the folders of every run, not only the
    last one."""
    rows = [{"provider": seat.provider.id, "config": str(seat.config_path)} for seat in seats]
    seen = {os.path.normcase(row["config"]) for row in rows if row["provider"] == "claude"}
    for folder in recorded_claude:
        config = str(Path(folder) / ".claude.json")
        if os.path.normcase(config) not in seen and os.path.isdir(folder):
            seen.add(os.path.normcase(config))
            rows.append({"provider": "claude", "config": config})
    return rows


def plan_state_files(install_root: Path, state_dir: Path, mode: str, server_url: str | None,
                     pack: OrgPack | None, seats: Sequence[SeatPlan],
                     recorded_claude: Sequence[str] = ()) -> list[PlannedWrite]:
    config = {
        "schema": CONFIG_SCHEMA,
        "mode": mode,
        "installRoot": str(install_root),
        "stateDir": str(state_dir),
        "server": {"url": server_url} if server_url else None,
        "orgPack": None if pack is None else {
            "sha256": pack.sha256, "format": pack.payload, "source": pack.source,
            "path": str(org_pack_dir(state_dir, pack)),
        },
        "mcpServers": list(HELEN_SERVER_NAMES),
        "seats": _recorded_seats(seats, recorded_claude),
    }
    mnemonic = {
        "schema": "helen.mnemonic-vault.config/1",
        "mode": "local" if mode == "local-only" else "server",
        "vaultDir": str(state_dir / "mnemonic-vault" / "vault"),
        "serverUrl": server_url,
    }
    gut = {"schema": "helen.gut-layer.config/1", "database": str(state_dir / "gut-layer" / "gut.sqlite3")}
    writes = []
    for path, value, label in (
        (state_dir / "helen-config.json", config, "Helen settings"),
        (state_dir / "mnemonic-vault" / "config.json", mnemonic, "MnemonicVault settings"),
        (state_dir / "gut-layer" / "config.json", gut, "GutLayer settings"),
    ):
        writes.append(PlannedWrite(path, read_bytes_or_none(path), json_bytes(value), label))
    return writes


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------

@dataclass
class Options:
    install_root: Path
    mode: str = "local-only"
    server_url: str | None = None
    allow_insecure_local: bool = False
    org_pack: str | None = None
    org_pack_sha256: str | None = None
    org_pack_key_name: str | None = None  # Software KSP key that opens an encrypted .hope Org Pack
    providers: list[str] | None = None  # None means "the detected ones"
    replace_existing: bool = False
    dry_run: bool = False
    claude_config_dirs: list[str] | None = None  # None means CLAUDE_CONFIG_DIR or the home folder
    lifecycle_rules: str | None = None  # a local mcp-lifecycle.json when the Org Pack carries none
    apply_lifecycle: bool = False


def _detection_report(detected: dict[str, Path | None]) -> list[dict]:
    rows = []
    for pid in PROVIDER_ORDER:
        path = detected[pid]
        rows.append({
            "provider": pid, "name": PROVIDERS[pid].name, "detected": path is not None,
            "cliPath": str(path) if path else None,
            "installSteps": [] if path else install_guidance(pid),
        })
    return rows


def _seat_report(seats: Sequence[SeatPlan], txn: Transaction | None) -> list[dict]:
    rows = []
    for seat in seats:
        backup = txn.backups.get(seat.config_path) if txn else None
        rows.append({
            "provider": seat.provider.id, "name": seat.provider.name, "configPath": str(seat.config_path),
            "format": seat.provider.config_format, "status": seat.status,
            "backup": str(backup) if backup else None, "kept": list(seat.kept), "error": None,
        })
    return rows


def _apply(writes: Sequence[PlannedWrite], txn: Transaction, before: Callable[[], None] | None = None,
           after: Callable[[], None] | None = None) -> None:
    try:
        if before is not None:
            before()
        for planned in writes:
            txn.write(planned)
        if after is not None:
            after()
    except BaseException as exc:
        problems = txn.rollback()
        note = "every change from this run was rolled back"
        if problems:
            note = "rollback was incomplete: " + "; ".join(problems)
        if isinstance(exc, WizardError):
            raise type(exc)(f"{exc} ({note})") from exc
        if isinstance(exc, OSError):
            raise IOFailure(f"write failed: {exc.strerror or exc} ({note})") from exc
        raise
    txn.commit()


def resolve_providers(chosen: list[str] | None, claude_config_dirs: Sequence[str] | None,
                      detected: Mapping[str, Path | None]) -> list[str]:
    """The seats to wire: the ones chosen, or the detected ones. --claude-config-dir selects
    Claude Code when no list was chosen; a chosen list without claude refuses it."""
    providers = list(chosen) if chosen is not None else [p for p in PROVIDER_ORDER if detected[p]]
    if claude_config_dirs and "claude" not in providers:
        if chosen is not None:
            raise UsageError("--claude-config-dir is for Claude Code; add claude to --providers")
        providers = [p for p in PROVIDER_ORDER if p in providers or p == "claude"]
    return providers


def resolve_lifecycle(opts: Options, pack: OrgPack | None) -> LifecycleRules | None:
    """The MCP lifecycle rules for this run: the Org Pack's mcp-lifecycle.json (verified with the
    pack's SHA-256), or the file given with --lifecycle-rules, never both."""
    in_pack = pack.lifecycle if pack is not None else None
    rules = None
    if opts.lifecycle_rules:
        if in_pack is not None:
            raise UsageError(f"the Org Pack already carries {LIFECYCLE_FILENAME}; pass --lifecycle-rules only with a "
                             "pack that has none")
        rules = load_lifecycle_file(opts.lifecycle_rules)
    elif in_pack is not None:
        rules = parse_lifecycle_rules(in_pack, "org-pack", f"Org Pack {pack.sha256} {LIFECYCLE_FILENAME}")
    if opts.apply_lifecycle and rules is None:
        raise UsageError(f"--apply-lifecycle needs MCP lifecycle rules: an Org Pack with {LIFECYCLE_FILENAME}, or "
                         "--lifecycle-rules FILE")
    return rules


def _jsonable(value: Any) -> Any:
    """A seat entry as JSON: TOML dates and times become their ISO text, numbers keep their digits."""
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if value is None or isinstance(value, (str, bool, int, float, JsonNumber)):
        return value
    if isinstance(value, (_dt.datetime, _dt.date, _dt.time)):
        return value.isoformat()
    return str(value)


def quarantine_document(install_root: Path, rules: LifecycleRules, stamp: str, seats: Sequence[SeatPlan],
                        txn: Transaction) -> dict:
    """Every entry an applied run removed, with its exact payload, and every seat config it
    changed, with the backup and the SHA-256 of what was written (--restore-lifecycle checks both)."""
    files: list[dict] = []
    entries: list[dict] = []
    for seat in seats:
        applied = [item for item in seat.lifecycle if item.status == "planned"]
        if not applied or seat.write is None or seat.write.original is None:
            continue
        backup = txn.backups.get(seat.config_path)
        backup_text = str(backup) if backup else None
        post = hashlib.sha256(seat.write.new).hexdigest()
        files.append({
            "provider": seat.provider.id, "path": str(seat.config_path), "backup": backup_text,
            "backupSha256": hashlib.sha256(seat.write.original).hexdigest(), "postWriteSha256": post,
            "postWriteSize": len(seat.write.new),
        })
        for item in applied:
            entries.append({
                "provider": item.provider, "seatPath": str(seat.config_path), "scope": item.scope,
                "project": item.project, "serverName": item.server_name, "ruleId": item.rule.id,
                "action": item.rule.action, "reason": item.rule.reason, "backup": backup_text,
                "postWriteSha256": post, "payload": _jsonable(item.payload),
            })
    return {
        "schema": QUARANTINE_SCHEMA, "tool": TOOL, "version": VERSION, "createdUtc": stamp,
        "installRoot": str(install_root),
        "rules": {"source": rules.source, "location": rules.location, "sha256": rules.sha256},
        "files": files, "entries": entries,
    }


def _lifecycle_report(rules: LifecycleRules | None, seats: Sequence[SeatPlan], applied: bool,
                      quarantine: Path | None) -> dict | None:
    if rules is None:
        return None
    rows = [item.report(applied) for seat in seats for item in seat.lifecycle]
    return {
        "schema": LIFECYCLE_SCHEMA, "source": rules.source, "location": rules.location, "sha256": rules.sha256,
        "rules": len(rules.rules), "applied": applied,
        "planned": [row for row in rows if row["status"] in ("planned", "applied")],
        "protected": [row for row in rows if row["status"] == "protected"],
        "skipped_missing_successor": [row for row in rows if row["status"] == "skipped_missing_successor"],
        "skipped": [row for row in rows if row["status"] in ("skipped_own_entry", "top_level_foreign_preserved")],
        "quarantine": str(quarantine) if quarantine else None,
    }


def run_setup(opts: Options, env: Mapping[str, str], opener: Any = None, access: AccessCheck | None = None) -> dict:
    root = validate_install_root(opts.install_root)
    state_dir = root / STATE_DIRNAME
    if opts.mode not in MODES:
        raise UsageError(f"unknown mode {opts.mode!r}; choose local-only or server")
    if opts.server_url and opts.mode != "server":
        raise UsageError("--server-url is only used with --mode server")
    check_confined(root, state_dir)
    source, digest = resolve_org_pack(load_org_pack_policy(root), opts.org_pack, opts.org_pack_sha256)
    pack = load_org_pack(source, digest, opener) if source else None
    if pack is not None:
        pack.key_name = opts.org_pack_key_name
    private = None if pack is None else (access or default_private_access)(pack)
    if pack is not None and pack.payload == "hope" and private is None:
        raise PrivateAccessError("an encrypted .hope Org Pack is always private; the access check gave no decision")
    require_private_access(private, opts)
    if pack is not None and pack.payload == "hope":
        pack = open_encrypted_pack(pack, private)
    lifecycle = resolve_lifecycle(opts, pack)
    server_url = None
    if opts.mode == "server":
        server_url = validate_server_url(opts.server_url or (pack.server_url if pack else None),
                                         opts.allow_insecure_local)
    detected = detect_all(env)
    providers = resolve_providers(opts.providers, opts.claude_config_dirs, detected)
    specs = mcp_server_specs(root, state_dir, opts.mode, server_url)
    policy = SeatPolicy(root, opts.replace_existing, lifecycle, opts.apply_lifecycle)
    seats = [plan_seat(pid, env, specs, root, path=path, policy=policy)
             for pid in providers for path in seat_config_paths(pid, env, opts.claude_config_dirs)]
    recorded_claude, record_warnings = recorded_claude_dirs(root)
    state_writes = plan_state_files(root, state_dir, opts.mode, server_url, pack, seats, recorded_claude)
    stamp = utc_stamp()
    quarantine = None
    if opts.apply_lifecycle and any(item.status == "planned" for seat in seats for item in seat.lifecycle):
        quarantine = state_dir / QUARANTINE_DIRNAME / f"{stamp}-{secrets.token_hex(4)}.json"
    targets = [w.path for w in state_writes]
    if pack is not None:
        targets.append(org_pack_dir(state_dir, pack))
    if quarantine is not None:
        targets.append(quarantine)
    for target in targets:
        check_confined(root, target)

    warnings = list(record_warnings)
    for name, (folder, script) in MCP_ENTRYPOINTS.items():
        entry = root / folder / script
        if not entry.is_file():
            warnings.append(f"MCP entry point for '{name}' not found yet: {entry} (installed by Helen-Suite-Setup.exe)")
    for seat in seats:
        warnings.extend(seat.notes)
    if lifecycle is not None and not opts.apply_lifecycle and any(
            item.status == "planned" for seat in seats for item in seat.lifecycle):
        warnings.append("MCP lifecycle rules were previewed only; nothing they match was changed. Rerun with "
                        "--apply-lifecycle to apply them")

    txn = None
    if not opts.dry_run:
        txn = Transaction(stamp)

        def prepare() -> None:
            # The private-access window is checked again right before the first write.
            if private is not None:
                require_private_access(private.recheck(), opts)
            # Checked again right before the first write: no link or junction may have appeared
            # between the install root and any State or Org Pack target since planning.
            for target in targets:
                check_confined(root, target)
            for folder in (state_dir, state_dir / "mnemonic-vault" / "vault", state_dir / "gut-layer"):
                check_confined(root, folder)
                txn.mkdirs(folder)
            if pack is not None:
                check_confined(root, org_pack_dir(state_dir, pack).parent)
                extract_org_pack(pack, state_dir, txn)
            for target in targets:
                check_confined(root, target)

        def record_quarantine() -> None:
            # Written last, inside the same transaction, so it names the backups just made; a
            # failure here rolls back every seat config change as well.
            if quarantine is None or lifecycle is None:
                return
            check_confined(root, quarantine)
            txn.mkdirs(quarantine.parent)
            check_confined(root, quarantine)
            data = json_bytes(quarantine_document(root, lifecycle, stamp, seats, txn))
            if len(data) > MAX_RESTORE_BYTES:
                # --restore-lifecycle reads at most MAX_RESTORE_BYTES, so a larger file could never
                # undo this run: refuse it, which rolls back every seat config change as well.
                raise LifecycleError(f"the MCP lifecycle quarantine file would be {len(data)} bytes, above the "
                                     f"{MAX_RESTORE_BYTES}-byte limit --restore-lifecycle reads; refused")
            txn.write(PlannedWrite(quarantine, None, data, "MCP lifecycle quarantine"))

        _apply([*state_writes, *(s.write for s in seats if s.write is not None)], txn, prepare, record_quarantine)
        warnings.extend(txn.warnings)

    return {
        "tool": TOOL, "version": VERSION, "ok": True, "action": "setup", "dryRun": opts.dry_run,
        "installRoot": str(root), "stateDir": str(state_dir), "mode": opts.mode, "serverUrl": server_url,
        "orgPack": None if pack is None else {
            "sha256": pack.sha256, "format": pack.payload, "source": pack.source, "files": pack.file_count,
            "path": str(org_pack_dir(state_dir, pack)),
        },
        "privateAccess": None if private is None else private.as_report(),
        "detection": _detection_report(detected),
        "seats": _seat_report(seats, txn),
        "stateFiles": [{"path": str(w.path), "status": w.status,
                        "backup": str(txn.backups[w.path]) if txn and w.path in txn.backups else None}
                       for w in state_writes],
        "lifecycle": _lifecycle_report(lifecycle, seats, opts.apply_lifecycle and txn is not None,
                                       quarantine if txn is not None else None),
        "warnings": warnings,
        "error": None,
    }


def recorded_claude_dirs(install_root: Path) -> tuple[list[str], list[str]]:
    """The Claude Code config folders the last setup recorded in State\\helen-config.json, so the
    uninstaller (which passes no --claude-config-dir) also cleans the folders a user wired with
    it. Returns (folders, warnings); an unreadable record is a warning, never a failure."""
    path = install_root / STATE_DIRNAME / "helen-config.json"
    try:
        check_confined(install_root, path)
        info = os.lstat(path)
    except FileNotFoundError:
        return [], []
    except (OSError, WizardError) as exc:
        return [], [f"could not read the AI seats recorded in {path} ({exc}); only the default and given seats "
                    "were cleaned"]
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES:
        return [], [f"{path} is not a regular file of at most {MAX_MANIFEST_BYTES} bytes; the AI seats recorded "
                    "there were not read"]
    try:
        doc = parse_json_object(read_bytes_or_none(path) or b"", f"Helen settings {path}")
    except WizardError as exc:
        return [], [f"could not read the AI seats recorded in {path} ({exc})"]
    seats = doc.get("seats")
    if not isinstance(seats, list):
        return [], []
    folders = []
    for seat in seats:
        config = seat.get("config") if isinstance(seat, dict) and seat.get("provider") == "claude" else None
        if isinstance(config, str) and config and "\x00" not in config and Path(config).name == ".claude.json":
            folders.append(str(Path(config).parent))
    return folders, []


def _unwire_targets(root: Path, providers: Sequence[str], env: Mapping[str, str],
                    claude_config_dirs: Sequence[str] | None) -> tuple[list[tuple[str, Path]], list[str]]:
    targets: list[tuple[str, Path]] = []
    warnings: list[str] = []
    for pid in providers:
        paths = seat_config_paths(pid, env, claude_config_dirs)
        if pid == "claude":
            known = {os.path.normcase(str(p)) for p in paths}
            folders, warnings = recorded_claude_dirs(root)
            for folder in folders:
                if not os.path.isdir(folder):
                    continue  # gone since setup: nothing is left to clean there
                try:
                    config = validate_claude_config_dir(folder) / ".claude.json"
                except WizardError as exc:
                    warnings.append(f"skipped the recorded Claude Code config folder {folder}: {exc}")
                    continue
                if os.path.normcase(str(config)) not in known:
                    known.add(os.path.normcase(str(config)))
                    paths.append(config)
        targets.extend((pid, path) for path in paths)
    return targets, warnings


def run_unwire(install_root: Path, providers: Sequence[str], env: Mapping[str, str],
               dry_run: bool, claude_config_dirs: Sequence[str] | None = None) -> tuple[dict, int]:
    """Remove this install's entries (alpha keys included, and from Claude Code project maps too)
    seat by seat: the default seat configs or the --claude-config-dir folders given, plus every
    Claude Code config folder the last setup recorded. A seat whose config cannot be read, parsed
    or written is reported and rolled back on its own; the other seats are still cleaned."""
    root = validate_install_root(install_root)
    if claude_config_dirs and "claude" not in providers:
        raise UsageError("--claude-config-dir is for Claude Code; add claude to --providers")
    targets, warnings = _unwire_targets(root, providers, env, claude_config_dirs)
    rows: list[dict] = []
    failed: list[WizardError] = []
    for pid, path in targets:
        provider = PROVIDERS[pid]
        try:
            seat = plan_seat(pid, env, None, root, path=path)
            txn = None
            if not dry_run and seat.write is not None:
                txn = Transaction(utc_stamp())
                _apply([seat.write], txn)
            rows.extend(_seat_report([seat], txn))
        except WizardError as exc:
            failed.append(exc)
            rows.append({
                "provider": pid, "name": provider.name, "configPath": str(path),
                "format": provider.config_format, "status": "failed", "backup": None, "kept": [],
                "error": {"code": exc.code, "message": str(exc)},
            })
    error = None
    if failed:
        error = {"code": failed[0].code,
                 "message": f"{len(failed)} of {len(rows)} AI seat config(s) could not be cleaned; every other seat "
                            "was handled"}
    report = {
        "tool": TOOL, "version": VERSION, "ok": not failed, "action": "unwire", "dryRun": dry_run,
        "installRoot": str(root), "seats": rows, "warnings": warnings, "error": error,
    }
    return report, failed[0].exit_code if failed else EXIT_OK


# --- Restore from a lifecycle quarantine file ------------------------------------------------

@dataclass(frozen=True)
class RestoreRecord:
    provider: str
    target: Path
    backup: Path
    backup_sha256: str
    post_sha256: str


def _restore_path(value: Any, where: str) -> Path:
    if not isinstance(value, str) or not value or "\x00" in value or _is_remote_text(value):
        raise LifecycleError(f"{where} must be an absolute path on a local disk; refused")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise LifecycleError(f"{where} must be an absolute path on a local disk; refused")
    return Path(os.path.normpath(value))


def load_quarantine(text: str) -> tuple[Path, list[RestoreRecord]]:
    """Read and validate a quarantine file. Each record must name an AI seat config and a backup
    of it in the same folder; a file that names anything else is refused as a whole."""
    path, data = _read_small_local_file(text, "MCP lifecycle quarantine", MAX_RESTORE_BYTES)
    label = f"MCP lifecycle quarantine {path}"
    doc = parse_json_object(data, label, LifecycleError)
    if doc.get("schema") != QUARANTINE_SCHEMA:
        raise LifecycleError(f"{label}: schema must be \"{QUARANTINE_SCHEMA}\"; refused")
    files = doc.get("files")
    if not isinstance(files, list) or not files:
        raise LifecycleError(f"{label}: files must be a non-empty list; refused")
    records: list[RestoreRecord] = []
    seen: set[str] = set()
    for index, item in enumerate(files):
        where = f"{label}: files[{index}]"
        if not isinstance(item, dict):
            raise LifecycleError(f"{where} must be an object; refused")
        target = _restore_path(item.get("path"), f"{where}.path")
        backup = _restore_path(item.get("backup"), f"{where}.backup")
        digests = []
        for key in ("backupSha256", "postWriteSha256"):
            value = item.get(key)
            if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
                raise LifecycleError(f"{where}.{key} must be 64 hexadecimal characters; refused")
            digests.append(value.lower())
        if target.name not in SEAT_CONFIG_NAMES:
            raise LifecycleError(f"{where}.path {target} is not an AI seat config; refused")
        if (os.path.normcase(str(backup.parent)) != os.path.normcase(str(target.parent))
                or not backup.name.startswith(target.name + ".bak-")):
            raise LifecycleError(f"{where}.backup must be a backup of {target.name} in the same folder; refused")
        key = os.path.normcase(str(target))
        if key in seen:
            raise LifecycleError(f"{where}.path {target} is listed twice; refused")
        seen.add(key)
        provider = item.get("provider") if isinstance(item.get("provider"), str) else ""
        records.append(RestoreRecord(provider, target, backup, digests[0], digests[1]))
    return path, records


def _restore_path_problem(path: Path) -> str | None:
    """The skip status for a restore path that is not plainly local, or None. The path must not be
    a UNC or device path or sit on a mapped network drive, and no folder on the way from the drive
    root down (nor the file itself) may be a symbolic link, junction or other reparse point."""
    text = str(path)
    if _is_remote_text(text) or _drive_is_remote(text):
        return "skipped_remote"
    probe = Path(path.anchor)
    for part in path.parts[1:]:
        probe = probe / part
        if not os.path.lexists(probe):
            break  # nothing below a missing folder can exist
        if _is_link(probe) or _is_link_path(probe):
            return "skipped_unsafe"
    return None


def _require_restore_paths(target: Path, backup: Path) -> None:
    """Checked again right before a restore write; a link, junction or network path that appeared
    since the checks refuses the write, which rolls back every restore of this run."""
    for path in (target, backup):
        problem = _restore_path_problem(path)
        if problem is not None:
            raise UnsafePathError(f"{path}: {_RESTORE_DETAILS[problem]} (found right before the write)")


def _read_for_restore(path: Path) -> tuple[str, bytes | None]:
    """("ok", bytes) for a regular local file of at most MAX_RESTORE_BYTES reached without any
    link, junction or reparse point on the way, or (skip status, None)."""
    problem = _restore_path_problem(path)
    if problem is not None:
        return problem, None
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "skipped_missing", None
    except OSError:
        return "skipped_unreadable", None
    if _is_link(path) or not stat.S_ISREG(info.st_mode):
        return "skipped_unsafe", None
    if info.st_size > MAX_RESTORE_BYTES:
        return "skipped_oversized", None
    try:
        data = path.read_bytes()
    except OSError:
        return "skipped_unreadable", None
    if len(data) > MAX_RESTORE_BYTES:
        return "skipped_oversized", None
    return "ok", data


_RESTORE_DETAILS = {
    "skipped_modified": "the file changed after the lifecycle run wrote it; it was left as it is",
    "skipped_missing": "the file is gone; nothing was written",
    "skipped_unsafe": ("the file, or a folder on the way to it or its backup, is a link, junction or other reparse "
                       "point, or the file is not a regular file; it was left as it is"),
    "skipped_remote": ("the file or its backup is on a network share or a mapped network drive; it was left as "
                       "it is"),
    "skipped_oversized": f"the file or its backup is larger than {MAX_RESTORE_BYTES} bytes; it was left as it is",
    "skipped_unreadable": "the file or its backup cannot be read; it was left as it is",
    "skipped_backup_missing": "the backup named in the quarantine file is gone; the file was left as it is",
    "skipped_backup_modified": "the backup differs from the one the lifecycle run made; the file was left as it is",
}


def run_restore(text: str, dry_run: bool) -> tuple[dict, int]:
    """Put back the seat configs an applied lifecycle run changed. Every file is checked before
    any is written: it must still hold exactly what the run wrote, and its backup exactly what
    the run saved. The files that pass are restored together in one transaction (each one backed
    up first, its access rules kept); the others are skipped and named."""
    path, records = load_quarantine(text)
    rows: list[dict] = []
    ready: list[tuple[RestoreRecord, dict, bytes, bytes]] = []
    for record in records:
        row = {"provider": record.provider, "configPath": str(record.target), "backup": str(record.backup),
               "status": "", "detail": "", "safetyBackup": None}
        status, current = _read_for_restore(record.target)
        saved = None
        if status == "ok" and hashlib.sha256(current).hexdigest() != record.post_sha256:
            status = "skipped_modified"
        if status == "ok":
            status, saved = _read_for_restore(record.backup)
            if status == "skipped_missing":
                status = "skipped_backup_missing"
            elif status == "ok" and hashlib.sha256(saved).hexdigest() != record.backup_sha256:
                status = "skipped_backup_modified"
        if status == "ok":
            row["status"] = "would_restore" if dry_run else "restored"
            ready.append((record, row, current, saved))
        else:
            row["status"], row["detail"] = status, _RESTORE_DETAILS[status]
        rows.append(row)
    if ready and not dry_run:
        backups = {record.target: record.backup for record, _row, _current, _saved in ready}
        txn = Transaction(utc_stamp(), guard=lambda target: _require_restore_paths(target, backups[target]))
        _apply([PlannedWrite(record.target, current, saved, "AI seat config restore")
                for record, _row, current, saved in ready], txn)
        for record, row, current, saved in ready:
            if current == saved:
                row["status"] = "unchanged"
            backup = txn.backups.get(record.target)
            row["safetyBackup"] = str(backup) if backup else None
    skipped = [row for row in rows if row["status"].startswith("skipped")]
    error = None
    if skipped:
        error = {"code": LifecycleError.code,
                 "message": f"{len(skipped)} of {len(rows)} seat config(s) were skipped by the restore checks; every "
                            f"other one was {'checked' if dry_run else 'restored'}"}
    report = {
        "tool": TOOL, "version": VERSION, "ok": not skipped, "action": "restore-lifecycle", "dryRun": dry_run,
        "quarantine": str(path), "files": rows, "warnings": [], "error": error,
    }
    return report, EXIT_REFUSED if skipped else EXIT_OK


def failure_report(exc: WizardError) -> dict:
    return {"tool": TOOL, "version": VERSION, "ok": False,
            "error": {"code": exc.code, "message": str(exc)}}


# ---------------------------------------------------------------------------
# Guided prompts
# ---------------------------------------------------------------------------

def parse_providers(value: str) -> list[str] | None:
    """'detected' (or blank) -> None, 'none' -> [], 'all' -> every provider, or a comma list."""
    text = (value or "").strip().lower()
    if text in ("", "detected"):
        return None
    if text == "none":
        return []
    if text == "all":
        return list(PROVIDER_ORDER)
    chosen = set()
    for raw in text.split(","):
        item = raw.strip()
        if not item:
            continue
        if item not in PROVIDERS:
            raise UsageError(f"unknown AI seat {item!r}; choose from claude, codex, gemini")
        chosen.add(item)
    return [pid for pid in PROVIDER_ORDER if pid in chosen]


def _providers_arg(value: str) -> list[str] | None:
    try:
        return parse_providers(value)
    except WizardError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _retry(ask: Callable[[str], str], say: Callable[[str], None], prompt: str,
           convert: Callable[[str], Any], attempts: int = 3) -> Any:
    for _ in range(attempts):
        answer = ask(prompt).strip()
        try:
            return convert(answer)
        except WizardError as exc:
            say(f"  {exc}")
    raise RefusedError("too many invalid answers; nothing was changed")


def interactive_options(args: argparse.Namespace, env: Mapping[str, str], ask: Callable[[str], str],
                        say: Callable[[str], None]) -> Options:
    try:
        return _interactive(args, env, ask, say)
    except EOFError as exc:
        raise UsageError("no answer received; rerun with --non-interactive and the options you need") from exc


def _interactive(args: argparse.Namespace, env: Mapping[str, str], ask: Callable[[str], str],
                 say: Callable[[str], None]) -> Options:
    say(f"Helen Suite First-Run Setup {VERSION}")
    say("Sets up Helen for this Windows account. It never installs AI vendor programs and never stores API keys.")
    say("")
    default_root = args.install_root if args.install_root is not None else str(default_install_root(env))
    root = _retry(ask, say, f"Install folder [{default_root}]: ", lambda a: validate_install_root(a or default_root))

    default_mode = args.mode or "local-only"

    def pick_mode(answer: str) -> str:
        choice = answer.lower() or ("1" if default_mode == "local-only" else "2")
        if choice in ("1", "local", "local-only"):
            return "local-only"
        if choice in ("2", "server"):
            return "server"
        raise UsageError("answer 1 or 2")

    mode = _retry(ask, say, "Mode: 1) Local-only (no server needed)  2) Connect to a Helen server  "
                            f"[{'1' if default_mode == 'local-only' else '2'}]: ", pick_mode)
    server_url = None
    if mode == "server":
        preset = args.server_url

        def pick_url(answer: str) -> str | None:
            # Enter keeps the --server-url given on the command line (or defers to the Org Pack).
            chosen = answer or preset
            return validate_server_url(chosen, args.allow_insecure_local) if chosen else None

        url_prompt = (f"Server URL [{preset}]: " if preset
                      else "Server URL (https://...), or press Enter to take it from an Org Pack: ")
        server_url = _retry(ask, say, url_prompt, pick_url)
    elif args.server_url:
        say("  Local-only mode does not use the --server-url value; it was set aside.")
    policy = load_org_pack_policy(root)
    org_pack = args.org_pack
    if org_pack is None:
        if policy.source_url:
            pack_prompt = f"Org Pack URL or .zip/.json file [{policy.source_url}]: "
        elif policy.required:
            pack_prompt = "Org Pack URL or .zip/.json file (required by this release): "
        elif mode == "server" and not server_url:
            pack_prompt = "Org Pack URL or .zip/.json file (required without a server URL): "
        else:
            pack_prompt = "Org Pack URL or .zip/.json file (press Enter to skip): "

        def pick_pack(answer: str) -> str | None:
            chosen = answer or policy.source_url
            if not chosen and policy.required:
                raise OrgPackError("this Helen release requires an Org Pack")
            return chosen or None

        org_pack = _retry(ask, say, pack_prompt, pick_pack)
    sha = args.org_pack_sha256
    if org_pack and not sha and policy.sha256 is None:
        sha = _retry(ask, say, "Org Pack SHA-256 (64 hexadecimal characters): ", validate_sha256)
    if mode == "server" and not server_url and not org_pack:
        raise InsecureUrlError("server mode needs a server URL or an Org Pack that names one")

    detected = detect_all(env)
    say("")
    say("AI seats on this PC:")
    for pid in PROVIDER_ORDER:
        path = detected[pid]
        say(f"  {PROVIDERS[pid].name:18} {'found: ' + str(path) if path else 'not found'}")
        if not path:
            for step in install_guidance(pid):
                say(f"      {step}")
    defaults = args.providers if args.providers is not None else [p for p in PROVIDER_ORDER if detected[p]]

    def pick_providers(answer: str) -> list[str]:
        picked = parse_providers(answer)
        return defaults if picked is None else picked

    providers = _retry(
        ask, say, f"Wire Helen into which AI seats? (claude,codex,gemini, all or none) [{','.join(defaults) or 'none'}]: ",
        pick_providers)

    say("")
    say(f"Install folder : {root}")
    say(f"Mode           : {mode}" + (f" ({server_url})" if server_url else ""))
    say(f"Org Pack       : {'yes (verified by SHA-256 before use)' if org_pack else 'none'}")
    say(f"AI seats       : {', '.join(providers) or 'none'}")
    if args.lifecycle_rules or args.apply_lifecycle:
        rules_from = f"rules file {args.lifecycle_rules}" if args.lifecycle_rules else f"Org Pack {LIFECYCLE_FILENAME}"
        state = "apply (removed entries go to a quarantine file)" if args.apply_lifecycle else "preview only"
        say(f"MCP lifecycle  : {state}, {rules_from}")
    if ask("Apply these changes now? [y/N]: ").strip().lower() not in ("y", "yes"):
        raise CancelledError("cancelled; nothing was changed")
    return Options(install_root=root, mode=mode, server_url=server_url, allow_insecure_local=args.allow_insecure_local,
                   org_pack=org_pack, org_pack_sha256=sha, org_pack_key_name=args.org_pack_key_name,
                   providers=providers,
                   replace_existing=args.replace_existing, dry_run=args.dry_run,
                   claude_config_dirs=args.claude_config_dir, lifecycle_rules=args.lifecycle_rules,
                   apply_lifecycle=args.apply_lifecycle)


# ---------------------------------------------------------------------------
# Output and CLI
# ---------------------------------------------------------------------------

def _render_lifecycle(life: dict) -> list[str]:
    state = "applied" if life["applied"] else "preview only; nothing they match was changed"
    lines = [f"  MCP lifecycle  : {life['rules']} rule(s) from {life['location']} ({state})"]
    for group in ("planned", "protected", "skipped_missing_successor", "skipped"):
        for row in life[group]:
            text = (f"    {row['status']:25} {row['action']} '{row['serverName']}' ({row['scope']}"
                    + (f" {row['project']}" if row["project"] else "") + f") in {row['configPath']}, rule "
                    f"'{row['ruleId']}'")
            if row["detail"]:
                text += f": {row['detail']}"
            lines.append(text)
    if life["quarantine"]:
        lines.append(f"    Quarantine file: {life['quarantine']} (undo with --restore-lifecycle)")
    return lines


def render_text(report: dict) -> str:
    if report.get("action") == "restore-lifecycle":
        lines = ["Helen MCP lifecycle restore" + (" (dry run; nothing was written):" if report["dryRun"] else ":")]
        if not report["ok"]:
            lines.insert(0, f"Helen restore finished with problems: {report['error']['message']}.")
        for row in report["files"]:
            text = f"  {row['status']:24} {row['configPath']}"
            if row["safetyBackup"]:
                text += f"  (backup: {row['safetyBackup']})"
            if row["detail"]:
                text += f"\n      {row['detail']}"
            lines.append(text)
        return "\n".join(lines)
    if not report["ok"] and "seats" not in report:
        error = report["error"]
        tail = "" if error["code"] == "cancelled" else "\nNothing was left half-written."
        return f"Helen setup stopped: {error['message']}{tail}"
    lines: list[str] = []
    if report["action"] == "unwire":
        lines.append("Helen MCP entries" + (" that would be removed (dry run):" if report["dryRun"] else " removed:"))
        if not report["ok"]:
            lines.insert(0, f"Helen unwire finished with problems: {report['error']['message']}.")
    else:
        lines.append("Helen setup plan (dry run; nothing was written)" if report["dryRun"] else "Helen setup complete")
        lines.append(f"  Install folder : {report['installRoot']}")
        lines.append(f"  State folder   : {report['stateDir']}")
        lines.append(f"  Mode           : {report['mode']}" + (f" ({report['serverUrl']})" if report["serverUrl"] else ""))
        pack = report["orgPack"]
        lines.append("  Org Pack       : " + (f"verified {pack['sha256']} ({pack['format']}, {pack['files']} file(s))"
                                             if pack else "none"))
        for row in report["detection"]:
            if not row["detected"]:
                lines.append(f"  {row['name']} was not found. To install it:")
                lines.extend(f"      {step}" for step in row["installSteps"])
    for seat in report["seats"]:
        text = f"  {seat['name']:18} {seat['status']:9} {seat['configPath']}"
        if seat["backup"]:
            text += f"  (backup: {seat['backup']})"
        if seat.get("error"):
            text += f"\n      {seat['error']['message']}"
        lines.append(text)
    if not report["seats"]:
        lines.append("  No AI seats selected.")
    if report.get("lifecycle"):
        lines.extend(_render_lifecycle(report["lifecycle"]))
    lines.extend(f"  Note: {w}" for w in report["warnings"])
    if report["action"] == "setup" and report["seats"] and not report["dryRun"]:
        lines.append("Restart any open Claude Code, Codex or Gemini sessions to load the Helen MCP servers.")
    return "\n".join(lines)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _stdin_is_tty() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def _terminal_ask(to_stderr: bool) -> Callable[[str], str]:
    def ask(prompt: str) -> str:
        stream = sys.stderr if to_stderr else sys.stdout
        stream.write(prompt)
        stream.flush()
        line = sys.stdin.readline()
        if not line:
            raise EOFError
        return line.rstrip("\r\n")
    return ask


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # argparse would exit 2, which means "refused" here
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_ERROR)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="first_run_wizard",
                     description="Helen Suite First-Run Setup Wizard, Wave 1 (exit 0 ok, 2 refused, 1 usage or I/O "
                                 "error).")
    parser.add_argument("--non-interactive", action="store_true", help="Use only these options; never prompt.")
    parser.add_argument("--install-root", help="Helen install folder (default: %%LOCALAPPDATA%%\\Helen\\Suite).")
    parser.add_argument("--mode", choices=MODES, help="local-only (default) or server.")
    parser.add_argument("--server-url", help="Helen server base URL; must start with https://.")
    parser.add_argument("--allow-insecure-local", action="store_true",
                        help="Allow http:// only for a localhost, 127.0.0.1 or ::1 test server.")
    parser.add_argument("--org-pack", metavar="URL_OR_FILE", help="Org Pack: https:// URL or local .zip/.json file.")
    parser.add_argument("--org-pack-sha256", metavar="HEX",
                        help="Expected Org Pack SHA-256 (64 hexadecimal characters, either case).")
    parser.add_argument("--org-pack-key-name", metavar="NAME",
                        help="Your Org Pack key in the Software Key Storage Provider; opens an encrypted .hope pack.")
    parser.add_argument("--providers", type=_providers_arg, metavar="LIST",
                        help="AI seats to wire: claude,codex,gemini (comma list), all, none, or detected (default).")
    parser.add_argument("--claude-config-dir", action="append", default=None, metavar="DIR",
                        help="Claude Code config folder to wire or unwire; repeat it for several (default: "
                             "CLAUDE_CONFIG_DIR, or your home folder).")
    parser.add_argument("--replace-existing", action="store_true",
                        help="Take over a helen, mnemonic or gut entry that another Helen install wrote. An entry "
                             "Helen did not write is never overwritten; retire or replace it with a rule in an Org "
                             "Pack mcp-lifecycle.json (or pass --lifecycle-rules FILE) and --apply-lifecycle.")
    parser.add_argument("--lifecycle-rules", metavar="FILE",
                        help="Local mcp-lifecycle.json (schema helen.mcp-lifecycle/1), when the Org Pack has none.")
    parser.add_argument("--apply-lifecycle", action="store_true",
                        help="Apply the MCP lifecycle rules (default: preview them only). Every entry removed is kept "
                             "in a quarantine file under State.")
    parser.add_argument("--restore-lifecycle", metavar="QUARANTINE_JSON",
                        help="Put back the seat configs an applied lifecycle run changed, from its quarantine file.")
    parser.add_argument("--unwire", action="store_true",
                        help="Remove this install's MCP entries from the seat configs (used by the uninstaller).")
    parser.add_argument("--dry-run", action="store_true", help="Validate and print the plan; write nothing.")
    parser.add_argument("--json", action="store_true", help="Print a JSON report on stdout.")
    parser.add_argument("--pause-on-exit", action="store_true", help="Wait for Enter before closing the window.")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return parser


def main(argv: Sequence[str] | None = None, *, env: Mapping[str, str] | None = None,
         ask: Callable[[str], str] | None = None, opener: Any = None, access: AccessCheck | None = None) -> int:
    _utf8_stdio()
    args = build_parser().parse_args(argv)
    environ: Mapping[str, str] = os.environ if env is None else env

    def say(text: str) -> None:
        print(text, file=sys.stderr if args.json else sys.stdout)

    code = EXIT_OK
    try:
        if args.restore_lifecycle is not None:
            if args.unwire or args.apply_lifecycle or args.lifecycle_rules or args.org_pack or args.claude_config_dir:
                raise UsageError("--restore-lifecycle runs on its own; pass only --dry-run and --json with it")
            report, code = run_restore(args.restore_lifecycle, args.dry_run)
        elif args.unwire:
            if args.apply_lifecycle or args.lifecycle_rules:
                raise UsageError("--unwire removes only this install's own entries; the MCP lifecycle options do not "
                                 "apply to it")
            root = args.install_root if args.install_root is not None else default_install_root(environ)
            providers = list(PROVIDER_ORDER) if args.providers is None else args.providers
            report, code = run_unwire(root, providers, environ, args.dry_run, args.claude_config_dir)
        else:
            if args.non_interactive:
                opts = Options(
                    install_root=validate_install_root(
                        args.install_root if args.install_root is not None else default_install_root(environ)),
                    mode=args.mode or "local-only", server_url=args.server_url,
                    allow_insecure_local=args.allow_insecure_local, org_pack=args.org_pack,
                    org_pack_sha256=args.org_pack_sha256, org_pack_key_name=args.org_pack_key_name,
                    providers=args.providers,
                    replace_existing=args.replace_existing, dry_run=args.dry_run,
                    claude_config_dirs=args.claude_config_dir, lifecycle_rules=args.lifecycle_rules,
                    apply_lifecycle=args.apply_lifecycle)
            else:
                prompt = ask
                if prompt is None:
                    if not _stdin_is_tty():
                        raise UsageError("no terminal for prompts; rerun with --non-interactive and the options "
                                         "you need")
                    prompt = _terminal_ask(args.json)
                opts = interactive_options(args, environ, prompt, say)
            report = run_setup(opts, environ, opener, access)
    except WizardError as exc:
        report = failure_report(exc)
        code = exc.exit_code

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report), file=sys.stdout if report["ok"] else sys.stderr)
    if args.pause_on_exit and ask is None and _stdin_is_tty():
        try:
            input("Press Enter to close this window.")
        except EOFError:
            pass
    return code


if __name__ == "__main__":
    sys.exit(main())
