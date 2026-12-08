#!/usr/bin/env python3
r"""Helen Suite First-Run Setup Wizard (Wave 1).

Standard library only. Runs under the embedded runtime in isolated mode:

    python -I -B first_run_wizard.py                         guided prompts
    python -I -B first_run_wizard.py --non-interactive --mode local-only --providers claude,gemini
    python -I -B first_run_wizard.py --non-interactive --mode server --server-url https://helen.example.com
    python -I -B first_run_wizard.py --unwire --non-interactive    remove this install's MCP entries

Steps:
  1. Choose the install root (default %LOCALAPPDATA%\Helen) and initialise <root>\State with
     MnemonicVault and GutLayer settings for Local-Only mode (no server) or Server mode (https only).
  2. Optionally load an Org Pack (https URL or local .zip/.json). Its SHA-256 is checked before
     any byte of it is parsed or extracted; zip entries that would land outside the target folder
     are refused.
  3. Detect the Claude Code, Codex and Gemini CLIs, print the vendors' official install steps for
     missing ones, and merge the helen, mnemonic-vault and gut-layer MCP server entries into each
     selected seat config. Other servers and settings are kept exactly as they were.

The wizard never bundles, downloads or runs vendor CLIs and never reads or stores API keys,
OAuth tokens or passwords; users sign in to their own vendor accounts. Every write is planned
and validated first. Existing files are copied to <file>.bak-<UTC stamp> before an atomic
replace, and a failure part-way through rolls back every change made in the same run. A virus
scanner or the search indexer can hold a file that was just written for a moment; Windows then
refuses the rename or delete with "access denied" or "sharing violation", so those two errors
are retried briefly. Every other error stops the run at once.

Exit codes (the same convention as module_manager.py and the tools/ checkers):
  0  success
  2  refused: an input, digest, safety check or the user said no; nothing was changed
  1  usage or I/O error: bad command line or install folder, or a file could not be read or
     written (every change from the run was rolled back)
"""
from __future__ import annotations

import argparse
import codecs
import copy
import datetime as _dt
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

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
CONFIG_SCHEMA = "helen.desktop.config/1"
SHA256_RE = re.compile(r"[0-9a-f]{64}")
MAX_ORG_PACK_BYTES = 64 * 1024 * 1024
MAX_ORG_PACK_UNPACKED_BYTES = 256 * 1024 * 1024
MAX_ORG_PACK_ENTRIES = 5000
DOWNLOAD_TIMEOUT_SECONDS = 60
ORG_PACK_MANIFEST = "org-pack.json"

# MCP servers this wizard owns, and the entry point each Wave 1 component stages under the
# install root (layout contract shared with helen-suite.iss).
HELEN_SERVER_NAMES = ("helen", "mnemonic-vault", "gut-layer")
MCP_ENTRYPOINTS = {
    "helen": ("launcher", "mcp_server.py"),
    "mnemonic-vault": ("mnemonic-vault", "mcp_server.py"),
    "gut-layer": ("gut-layer", "mcp_server.py"),
}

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
    """%LOCALAPPDATA%\\Helen on Windows; ${XDG_STATE_HOME:-~/.local/state}/helen elsewhere."""
    if os.name == "nt":
        base = _getenv(env, "LOCALAPPDATA")
        if not base:
            raise UsageError("LOCALAPPDATA is not set; pass --install-root with an absolute local folder")
        return Path(base) / "Helen"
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


def _within(child: str, root: str) -> bool:
    try:
        child_n = os.path.normcase(os.path.normpath(child))
        root_n = os.path.normcase(os.path.normpath(root))
        return child_n != root_n and os.path.commonpath([child_n, root_n]) == root_n
    except ValueError:
        return False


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
    if any(ch.isspace() or ord(ch) < 0x20 for ch in text):
        raise InsecureUrlError("server URL contains spaces or control characters")
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise InsecureUrlError("server URL must start with https://")
    if "@" in parts.netloc:
        raise InsecureUrlError("server URL must not contain a user name or password")
    host = parts.hostname
    if not host:
        raise InsecureUrlError("server URL has no host name")
    if parts.query or parts.fragment:
        raise InsecureUrlError("server URL must not carry a query string or fragment; tokens are never stored")
    try:
        port = parts.port
    except ValueError as exc:
        raise InsecureUrlError("server URL has an invalid port") from exc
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


def _finite_float(text: str) -> float:
    value = float(text)
    if math.isinf(value) or math.isnan(value):
        raise ValueError(f"number out of range: {text}")
    return value


def parse_json_object(data: bytes, label: str, error: type[WizardError] = SeatConfigError) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_no_duplicate_keys,
                           parse_constant=_reject_constant, parse_float=_finite_float)
    except (UnicodeDecodeError, ValueError) as exc:
        raise error(f"{label} is not valid JSON ({exc}); nothing was changed") from exc
    if not isinstance(value, dict):
        raise error(f"{label} must contain a JSON object; nothing was changed")
    return value


def json_bytes(value: Any, bom: bool = False) -> bytes:
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    return (codecs.BOM_UTF8 if bom else b"") + text.encode("utf-8")


# ---------------------------------------------------------------------------
# Org Pack
# ---------------------------------------------------------------------------

@dataclass
class OrgPack:
    sha256: str
    payload: str  # "zip" or "json"
    source: str  # "url" or "file"
    data: bytes
    manifest: dict[str, Any] | None
    members: list[tuple[zipfile.ZipInfo, str]] = field(default_factory=list)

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


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme.lower() != "https":
            raise OrgPackError("Org Pack download was redirected away from https://; refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def validate_sha256(value: str | None) -> str:
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise OrgPackError("--org-pack-sha256 must be exactly 64 lower-case hexadecimal characters")
    return value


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
        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
            raise OrgPackError("Org Pack URL must not contain spaces or control characters")
        try:
            parts = urlsplit(text)
            _ = parts.port  # raises ValueError for a malformed port
        except ValueError as exc:
            raise OrgPackError("Org Pack URL is not a valid URL") from exc
        if parts.scheme.lower() != "https":
            raise OrgPackError("Org Pack URL must use https:// (pass a local pack as a file path, not a file:// URL)")
        if "@" in parts.netloc or not parts.hostname:
            raise OrgPackError("Org Pack URL must name a host and must not contain a user name or password")
        data = _download(text, opener)
        suffix = PurePosixPath(parts.path).suffix.lower()
        if suffix in (".zip", ".json"):
            return data, suffix[1:], "url"
        return data, "zip" if data.startswith(b"PK\x03\x04") else "json", "url"
    path = Path(text)
    suffix = path.suffix.lower()
    if suffix not in (".zip", ".json"):
        raise OrgPackError("Org Pack file must be a .zip or .json file")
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


def inspect_org_pack_zip(data: bytes) -> tuple[list[tuple[zipfile.ZipInfo, str]], dict[str, Any] | None]:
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
        for info, rel in members:
            if rel.casefold() == ORG_PACK_MANIFEST and not info.is_dir():
                if info.file_size > MAX_ORG_PACK_BYTES:
                    raise OrgPackError("Org Pack manifest is too large")
                try:
                    raw = archive.read(info)
                except (zipfile.BadZipFile, OSError, ValueError) as exc:
                    raise OrgPackError(f"Org Pack manifest cannot be read ({exc})") from exc
                manifest = parse_json_object(raw, "Org Pack " + ORG_PACK_MANIFEST, OrgPackError)
    return members, manifest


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
    members, manifest = inspect_org_pack_zip(data)
    return OrgPack(expected, "zip", origin, data, manifest, members)


def org_pack_dir(state_dir: Path, pack: OrgPack) -> Path:
    return state_dir / "org-pack" / pack.sha256[:16]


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


def atomic_write(path: Path, data: bytes) -> None:
    """Write next to the target, flush to disk, then replace in one step."""
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".helen-tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt" and path.exists():  # keep POSIX permission bits; Windows ACLs are inherited
            shutil.copymode(path, tmp)
        replace_path(tmp, path)
    except BaseException:
        try:
            retry_transient(os.unlink, tmp)
        except OSError:
            pass
        raise


def write_backup(path: Path, data: bytes, stamp: str) -> Path:
    """Copy the original bytes to <name>.bak-<stamp>; never overwrite an existing backup."""
    for attempt in range(1, 1000):
        suffix = f".bak-{stamp}" if attempt == 1 else f".bak-{stamp}-{attempt}"
        candidate = path.with_name(path.name + suffix)
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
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


class Transaction:
    """Applies planned writes in order; rollback() undoes every change it made."""

    def __init__(self, stamp: str) -> None:
        self.stamp = stamp
        self.backups: dict[Path, Path] = {}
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
        if read_bytes_or_none(planned.path) != planned.original:
            raise SeatConfigError(f"{planned.path} changed while the wizard was running; it was left as it is")
        self.mkdirs(planned.path.parent)
        if planned.original is not None:
            self.backups[planned.path] = write_backup(planned.path, planned.original, self.stamp)
        atomic_write(planned.path, planned.new)
        if planned.original is None:
            self._undo.append(lambda p=planned.path: _unlink_quiet(p))
        else:
            self._undo.append(lambda p=planned.path, data=planned.original: atomic_write(p, data))

    def swap_in_dir(self, staging: Path, final: Path) -> None:
        old = None
        if final.exists():
            old = final.with_name(f".old-{final.name}-{secrets.token_hex(4)}")
            replace_path(final, old)
        try:
            replace_path(staging, final)
        except OSError:
            if old is not None:
                replace_path(old, final)
            raise

        def undo(final: Path = final, old: Path | None = old) -> None:
            shutil.rmtree(final, ignore_errors=True)
            if old is not None:
                replace_path(old, final)

        self._undo.append(undo)
        if old is not None:
            self._on_commit.append(lambda o=old: shutil.rmtree(o, ignore_errors=True))

    def rollback(self) -> list[str]:
        problems: list[str] = []
        for undo in reversed(self._undo):
            try:
                undo()
            except OSError as exc:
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
                    remaining = info.file_size
                    with archive.open(info) as src, open(target, "xb") as dst:
                        while True:
                            chunk = src.read(min(1 << 20, remaining + 1))
                            if not chunk:
                                break
                            remaining -= len(chunk)
                            if remaining < 0:
                                raise OrgPackError(f"Org Pack zip entry is larger than declared: {info.filename!r}")
                            dst.write(chunk)
        txn.swap_in_dir(staging, final)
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


def owned_by_install(entry: Any, install_root: Path) -> bool:
    """True when an existing entry launches a program inside this install root."""
    if not isinstance(entry, dict):
        return False
    command = entry.get("command")
    return isinstance(command, str) and bool(command) and _within(command, str(install_root))


@dataclass
class SeatPlan:
    provider: Provider
    config_path: Path
    write: PlannedWrite | None
    status: str
    kept: list[str] = field(default_factory=list)


def _servers_table(data: dict[str, Any], key: str, label: str) -> dict[str, Any]:
    servers = data.get(key)
    if servers is None:
        return {}
    if not isinstance(servers, dict):
        raise SeatConfigError(f"{label}: '{key}' is not an object/table; nothing was changed")
    return servers


def _decide(servers: dict[str, Any], wanted: dict[str, dict], install_root: Path,
            replace_existing: bool) -> tuple[dict[str, dict], list[str]]:
    """Pick the Helen entries to write; keep entries another setup created unless told to replace."""
    to_write: dict[str, dict] = {}
    kept: list[str] = []
    for name, entry in wanted.items():
        if name in servers:
            existing = servers[name]
            if existing == entry:
                continue
            if not replace_existing and not owned_by_install(existing, install_root):
                kept.append(name)
                continue
        to_write[name] = entry
    return to_write, kept


def _plan_json(provider: Provider, path: Path, original: bytes | None, wanted: dict[str, dict] | None,
               install_root: Path, replace_existing: bool) -> tuple[bytes | None, list[str]]:
    label = f"{provider.name} config {path}"
    data = parse_json_object(original, label) if original is not None else {}
    bom = original is not None and original.startswith(codecs.BOM_UTF8)
    servers = _servers_table(data, provider.servers_key, label)
    if wanted is None:  # unwire
        doomed = [name for name in HELEN_SERVER_NAMES if name in servers and owned_by_install(servers[name], install_root)]
        if not doomed:
            return None, []
        new_servers = {k: v for k, v in servers.items() if k not in doomed}
        kept: list[str] = []
    else:
        to_write, kept = _decide(servers, wanted, install_root, replace_existing)
        if not to_write and original is not None:
            return None, kept
        new_servers = dict(servers)
        new_servers.update(to_write)
    new_data = dict(data)
    new_data[provider.servers_key] = new_servers
    new_bytes = json_bytes(new_data, bom)
    if parse_json_object(new_bytes, label) != new_data:
        raise SeatConfigError(f"{label}: merged result did not round-trip; nothing was changed")
    return new_bytes, kept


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
               install_root: Path, replace_existing: bool) -> tuple[bytes | None, list[str]]:
    label = f"{provider.name} config {path}"
    bom = original is not None and original.startswith(codecs.BOM_UTF8)
    try:
        text = original.decode("utf-8-sig") if original is not None else ""
        data = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SeatConfigError(f"{label} is not valid TOML ({exc}); nothing was changed") from exc
    servers = _servers_table(data, provider.servers_key, label)
    expected = copy.deepcopy(data)
    expected_servers = expected.setdefault("mcp_servers", {})
    kept: list[str] = []
    if wanted is None:  # unwire
        doomed = {name for name in HELEN_SERVER_NAMES if name in servers and owned_by_install(servers[name], install_root)}
        if not doomed:
            return None, []
        for name in doomed:
            del expected_servers[name]
        new_text = _toml_remove_servers(text, doomed)
    else:
        to_write, kept = _decide(servers, wanted, install_root, replace_existing)
        if not to_write and original is not None:
            return None, kept
        expected_servers.update(copy.deepcopy(to_write))
        newline = "\r\n" if "\r\n" in text else "\n"
        body = _toml_remove_servers(text, set(to_write) & set(servers))
        if body and not body.endswith("\n"):
            body += newline
        if body.strip():
            body += newline
        new_text = body + newline.join(_toml_table(name, entry, newline) for name, entry in to_write.items())
    try:
        reparsed = tomllib.loads(new_text)
    except tomllib.TOMLDecodeError as exc:
        raise SeatConfigError(f"{label}: this TOML layout cannot be updated safely ({exc}); nothing was "
                              "changed") from exc
    if _toml_normalized(reparsed) != _toml_normalized(expected):
        raise SeatConfigError(f"{label}: this TOML layout cannot be updated safely; nothing was changed")
    return (codecs.BOM_UTF8 if bom else b"") + new_text.encode("utf-8"), kept


def plan_seat(provider_id: str, env: Mapping[str, str], specs: dict[str, dict] | None, install_root: Path,
              replace_existing: bool = False) -> SeatPlan:
    """Plan the merge (specs given) or removal (specs None) for one seat. Never writes."""
    provider = PROVIDERS[provider_id]
    path = seat_config_path(provider_id, env)
    original = read_bytes_or_none(path)
    wanted = None if specs is None else {name: seat_entry(provider, spec) for name, spec in specs.items()}
    planner = _plan_toml if provider.config_format == "toml" else _plan_json
    new_bytes, kept = planner(provider, path, original, wanted, install_root, replace_existing)
    if new_bytes is None:
        return SeatPlan(provider, path, None, "unchanged", kept)
    write = PlannedWrite(path, original, new_bytes, f"{provider.name} config")
    status = "removed" if specs is None else write.status
    return SeatPlan(provider, path, write, status, kept)


# ---------------------------------------------------------------------------
# State folder
# ---------------------------------------------------------------------------

def plan_state_files(install_root: Path, state_dir: Path, mode: str, server_url: str | None,
                     pack: OrgPack | None, seats: Sequence[SeatPlan]) -> list[PlannedWrite]:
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
        "seats": [{"provider": seat.provider.id, "config": str(seat.config_path)} for seat in seats],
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
    providers: list[str] | None = None  # None means "the detected ones"
    replace_existing: bool = False
    dry_run: bool = False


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
            "backup": str(backup) if backup else None, "kept": list(seat.kept),
        })
    return rows


def _apply(writes: Sequence[PlannedWrite], txn: Transaction, before: Callable[[], None] | None = None) -> None:
    try:
        if before is not None:
            before()
        for planned in writes:
            txn.write(planned)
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


def run_setup(opts: Options, env: Mapping[str, str], opener: Any = None) -> dict:
    root = validate_install_root(opts.install_root)
    state_dir = root / STATE_DIRNAME
    if opts.mode not in MODES:
        raise UsageError(f"unknown mode {opts.mode!r}; choose local-only or server")
    if opts.org_pack_sha256 and not opts.org_pack:
        raise UsageError("--org-pack-sha256 was given without --org-pack")
    if opts.server_url and opts.mode != "server":
        raise UsageError("--server-url is only used with --mode server")
    pack = load_org_pack(opts.org_pack, opts.org_pack_sha256, opener) if opts.org_pack else None
    server_url = None
    if opts.mode == "server":
        server_url = validate_server_url(opts.server_url or (pack.server_url if pack else None),
                                         opts.allow_insecure_local)
    detected = detect_all(env)
    providers = opts.providers if opts.providers is not None else [p for p in PROVIDER_ORDER if detected[p]]
    specs = mcp_server_specs(root, state_dir, opts.mode, server_url)
    seats = [plan_seat(pid, env, specs, root, opts.replace_existing) for pid in providers]
    state_writes = plan_state_files(root, state_dir, opts.mode, server_url, pack, seats)

    warnings = []
    for name, (folder, script) in MCP_ENTRYPOINTS.items():
        entry = root / folder / script
        if not entry.is_file():
            warnings.append(f"MCP entry point for '{name}' not found yet: {entry} (installed by Helen-Suite-Setup.exe)")
    for seat in seats:
        for name in seat.kept:
            warnings.append(f"kept the existing '{name}' entry in {seat.config_path}; another setup created it "
                            "(rerun with --replace-existing to take it over)")

    txn = None
    if not opts.dry_run:
        txn = Transaction(utc_stamp())

        def prepare() -> None:
            for folder in (state_dir, state_dir / "mnemonic-vault" / "vault", state_dir / "gut-layer"):
                txn.mkdirs(folder)
            if pack is not None:
                extract_org_pack(pack, state_dir, txn)

        _apply([*state_writes, *(s.write for s in seats if s.write is not None)], txn, prepare)

    return {
        "tool": TOOL, "version": VERSION, "ok": True, "action": "setup", "dryRun": opts.dry_run,
        "installRoot": str(root), "stateDir": str(state_dir), "mode": opts.mode, "serverUrl": server_url,
        "orgPack": None if pack is None else {
            "sha256": pack.sha256, "format": pack.payload, "source": pack.source, "files": pack.file_count,
            "path": str(org_pack_dir(state_dir, pack)),
        },
        "detection": _detection_report(detected),
        "seats": _seat_report(seats, txn),
        "stateFiles": [{"path": str(w.path), "status": w.status,
                        "backup": str(txn.backups[w.path]) if txn and w.path in txn.backups else None}
                       for w in state_writes],
        "warnings": warnings,
        "error": None,
    }


def run_unwire(install_root: Path, providers: Sequence[str], env: Mapping[str, str], dry_run: bool) -> dict:
    root = validate_install_root(install_root)
    seats = [plan_seat(pid, env, None, root) for pid in providers]
    txn = None
    if not dry_run:
        txn = Transaction(utc_stamp())
        _apply([s.write for s in seats if s.write is not None], txn)
    return {
        "tool": TOOL, "version": VERSION, "ok": True, "action": "unwire", "dryRun": dry_run,
        "installRoot": str(root), "seats": _seat_report(seats, txn), "warnings": [], "error": None,
    }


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
    server_url = args.server_url
    if mode == "server":
        server_url = _retry(
            ask, say, "Server URL (https://...), or press Enter to take it from an Org Pack: ",
            lambda a: validate_server_url(a, args.allow_insecure_local) if a else None)
    org_pack = args.org_pack
    if org_pack is None:
        prompt = "Org Pack URL or .zip/.json file" + (" (required without a server URL): " if mode == "server"
                                                       and not server_url else " (press Enter to skip): ")
        org_pack = ask(prompt).strip() or None
    sha = args.org_pack_sha256
    if org_pack and not sha:
        sha = _retry(ask, say, "Org Pack SHA-256 (64 lower-case hex characters): ", validate_sha256)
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
    if ask("Apply these changes now? [y/N]: ").strip().lower() not in ("y", "yes"):
        raise CancelledError("cancelled; nothing was changed")
    return Options(install_root=root, mode=mode, server_url=server_url, allow_insecure_local=args.allow_insecure_local,
                   org_pack=org_pack, org_pack_sha256=sha, providers=providers,
                   replace_existing=args.replace_existing, dry_run=args.dry_run)


# ---------------------------------------------------------------------------
# Output and CLI
# ---------------------------------------------------------------------------

def render_text(report: dict) -> str:
    if not report["ok"]:
        error = report["error"]
        tail = "" if error["code"] == "cancelled" else "\nNothing was left half-written."
        return f"Helen setup stopped: {error['message']}{tail}"
    lines: list[str] = []
    if report["action"] == "unwire":
        lines.append("Helen MCP entries" + (" that would be removed (dry run):" if report["dryRun"] else " removed:"))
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
        lines.append(text)
    if not report["seats"]:
        lines.append("  No AI seats selected.")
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
    parser.add_argument("--install-root", help="Helen install folder (default: %%LOCALAPPDATA%%\\Helen).")
    parser.add_argument("--mode", choices=MODES, help="local-only (default) or server.")
    parser.add_argument("--server-url", help="Helen server base URL; must start with https://.")
    parser.add_argument("--allow-insecure-local", action="store_true",
                        help="Allow http:// only for a localhost, 127.0.0.1 or ::1 test server.")
    parser.add_argument("--org-pack", metavar="URL_OR_FILE", help="Org Pack: https:// URL or local .zip/.json file.")
    parser.add_argument("--org-pack-sha256", metavar="HEX", help="Expected Org Pack SHA-256 (64 lower-case hex).")
    parser.add_argument("--providers", type=_providers_arg, metavar="LIST",
                        help="AI seats to wire: claude,codex,gemini (comma list), all, none, or detected (default).")
    parser.add_argument("--replace-existing", action="store_true",
                        help="Take over helen, mnemonic-vault and gut-layer entries that another setup created.")
    parser.add_argument("--unwire", action="store_true",
                        help="Remove this install's MCP entries from the seat configs (used by the uninstaller).")
    parser.add_argument("--dry-run", action="store_true", help="Validate and print the plan; write nothing.")
    parser.add_argument("--json", action="store_true", help="Print a JSON report on stdout.")
    parser.add_argument("--pause-on-exit", action="store_true", help="Wait for Enter before closing the window.")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return parser


def main(argv: Sequence[str] | None = None, *, env: Mapping[str, str] | None = None,
         ask: Callable[[str], str] | None = None, opener: Any = None) -> int:
    _utf8_stdio()
    args = build_parser().parse_args(argv)
    environ: Mapping[str, str] = os.environ if env is None else env

    def say(text: str) -> None:
        print(text, file=sys.stderr if args.json else sys.stdout)

    code = EXIT_OK
    try:
        if args.unwire:
            root = args.install_root if args.install_root is not None else default_install_root(environ)
            providers = list(PROVIDER_ORDER) if args.providers is None else args.providers
            report = run_unwire(root, providers, environ, args.dry_run)
        else:
            if args.non_interactive:
                opts = Options(
                    install_root=validate_install_root(
                        args.install_root if args.install_root is not None else default_install_root(environ)),
                    mode=args.mode or "local-only", server_url=args.server_url,
                    allow_insecure_local=args.allow_insecure_local, org_pack=args.org_pack,
                    org_pack_sha256=args.org_pack_sha256, providers=args.providers,
                    replace_existing=args.replace_existing, dry_run=args.dry_run)
            else:
                prompt = ask
                if prompt is None:
                    if not _stdin_is_tty():
                        raise UsageError("no terminal for prompts; rerun with --non-interactive and the options "
                                         "you need")
                    prompt = _terminal_ask(args.json)
                opts = interactive_options(args, environ, prompt, say)
            report = run_setup(opts, environ, opener)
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
