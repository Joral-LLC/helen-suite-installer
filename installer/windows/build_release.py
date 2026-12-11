#!/usr/bin/env python3
r"""Helen Suite release builder (CI and developer PCs).

Standard library only. Runs in isolated mode from anywhere:

    python -I -B installer/windows/build_release.py layout
    python -I -B installer/windows/build_release.py smoke-payload --dest build/input
    python -I -B installer/windows/build_release.py build --input build/input --out build/release
    python -I -B installer/windows/build_release.py build --input-archive payload.zip --input-sha256 HEX \
        --out build/release --release --expect-version 1.2.3 --pins-file release-pins.json --require-denylist
    python -I -B installer/windows/build_release.py checksums --dist build/release/dist
    python -I -B installer/windows/build_release.py verify --dist build/release/dist

What "build" does, in order. It takes an exclusive lock next to --out (.<out name>.helen-build.lock),
does all of its work in a private folder beside --out, and moves stage/, dist/ and the report into
--out only after every check has passed. A refused or failed build leaves --out as it found it,
and a second build aimed at the same --out is refused while the lock is held:
  1. Reads helen-suite.iss. Each "{#StageDir}\<folder>\*" entry in [Files] is a folder the payload
     must hold, installed to the same path under {app}. The module folders must match manifest.json
     wave2OptionalModules one for one, and every local source next to the .iss must exist.
     --pins-file (JSON, schema helen.installer.release-pins/1) supplies the authoritative embedded
     Python version and SHA-256 and the 40-character commit of every Wave 1 component; they are
     checked here and later written into dist/manifest.json.
  2. Copies the payload (a folder, or a zip verified by SHA-256 before it is opened) into the
     private stage, reading each source file once. Every later check reads the staged copy, so a
     source file swapped during the build cannot reach the release. A folder that cannot be listed
     stops the build. Transient files (__pycache__, *.pyc, editor and OS litter) are left out.
     Secret-looking files (.env files, SSH and certificate key stores, credential files) are left
     out. The report and the console name each left-out file only by its reason and the SHA-256
     of its payload-relative path, never by the path itself.
  3. Checks the staged payload: every folder the .iss installs is present and not empty, the
     launcher, runtime and MCP entry points exist, nothing lies outside the layout, there are no
     links or junctions, every name can be stored on Windows, and no file holds a private key.
     --release also refuses a smoke payload (SMOKE-PAYLOAD.txt, or required files that are empty or
     smoke-payload stand-ins) and requires every required .exe to be a real x64 PE executable with
     a code section. Whenever the manifest (after the pins) holds a real embedded Python SHA-256,
     it must equal the tree digest of the staged runtime/python folder (runtime_tree_digest).
  4. Stages server/ the same way. docker-compose.yml, install-helen-server.sh and .env.example are
     required.
  5. Runs tools/privacy_leak_scan.py over every staged byte (payload and server bundle, text and
     binary, UTF-16 strings included) with the denylist from HELEN_LEAKSCAN_DENYLIST and
     --denylist. Any finding refuses the build; --require-denylist refuses an empty denylist.
     --vendor-baseline FILE (schema helen.vendor-baseline/1) is checked before the build starts;
     when manifest.json or the pins file pins runtime.embeddedPython.baselineSha256, the file must
     hash to it (--release requires that pin). It is handed to the payload scan only after the
     staged runtime has matched its pinned tree digest, and then exempts only hash-matched stock
     files, rule by rule, with every downgrade counted in the build report.
  6. Writes dist/helen-module-<id>-<version>.zip for each Wave 2 module and
     dist/helen-server-<version>.tar.gz, and checks each archive against the staged file and folder
     counts and the module manager's own limits (installer/windows/module_manager.py).
  7. Writes dist/manifest.json: manifest.json with the pins and each module's archive SHA-256
     filled in, checked by tools/validate_manifest.py (--strict-release rules with --release, so
     no placeholder may remain). CI passes it to ISCC as /DManifestFile.
  8. Writes dist/SHA256SUMS.txt ("<sha256>  <name>" per artifact, sorted by name). Run
     "checksums" again after adding Helen-Suite-Setup.exe to the dist folder.

"verify" checks SHA256SUMS.txt against the dist folder (every file listed, nothing missing or
changed, sorted, LF endings) and, when dist/manifest.json is present, that every module archive and
the server bundle exist, that each module digest in the manifest matches, and that the archives
pass the same entry checks and limits as the module manager (the server bundle: one top folder,
plain files and folders only, the required server files present).

Determinism: entries are sorted, every timestamp is SOURCE_DATE_EPOCH (default 1980-01-01, the
earliest time a zip can hold), owners are 0, permission bits are fixed (0644, 0755 for folders and
*.sh), and the gzip header holds no file name. The same inputs built with the same Python give
byte-identical artifacts.

Exit codes (the same convention as the installer scripts and the tools/ checkers):
  0  success
  2  refused: layout, safety, privacy, checksum or manifest check failed; nothing is left in --out
  1  usage or I/O error
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import hmac
import importlib.util
import json
import os
import re
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import time
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Iterable, Mapping, Sequence

TOOL = "helen-build-release"
VERSION = "0.1.0"
EXIT_OK = 0
EXIT_ERROR = 1  # usage or I/O error
EXIT_REFUSED = 2  # layout, safety, checksum or manifest refusal

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ISS = REPO_ROOT / "installer" / "windows" / "helen-suite.iss"
DEFAULT_MANIFEST = REPO_ROOT / "manifest.json"
DEFAULT_SERVER_DIR = REPO_ROOT / "server"
VALIDATOR_PATH = REPO_ROOT / "tools" / "validate_manifest.py"
SCANNER_PATH = REPO_ROOT / "tools" / "privacy_leak_scan.py"
MODULE_MANAGER_PATH = Path(__file__).resolve().parent / "module_manager.py"

COMMANDS = ("layout", "smoke-payload", "build", "checksums", "verify")
STAGE_DIRNAME = "stage"
DIST_DIRNAME = "dist"
INPUT_DIRNAME = "input"
SERVER_STAGE_DIRNAME = "server"
LOCK_SUFFIX = ".helen-build.lock"
WORK_INFIX = ".helen-build-"
PINS_SCHEMA = "helen.installer.release-pins/1"
PINS_KEYS = ("schema", "version", "embeddedPython", "pinnedCommits")
PINS_PYTHON_KEYS = ("version", "sha256")
PINS_PYTHON_OPTIONAL_KEYS = ("baselineSha256",)
MAX_PINS_BYTES = 64 * 1024
# The server bundle is useless without these; build and verify both require them. .env.example is
# the documented template install-helen-server.sh copies to .env on first install.
SERVER_REQUIRED_FILES = ("docker-compose.yml", "install-helen-server.sh", ".env.example")
REPORT_NAME = "build-report.json"
SUMS_NAME = "SHA256SUMS.txt"
MANIFEST_NAME = "manifest.json"
INSTALLER_NAME = "Helen-Suite-Setup.exe"
SMOKE_MARKER = "SMOKE-PAYLOAD.txt"
SMOKE_STANDIN_TAG = "smoke-test stand-in"
MODULE_ARCHIVE = "helen-module-{id}-{version}.zip"
SERVER_ARCHIVE = "helen-server-{version}.tar.gz"
SERVER_PREFIX = "helen-server-{version}"
DIGEST_PLACEHOLDER = "REPLACE_IN_CI"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

DEFAULT_SOURCE_DATE_EPOCH = 315532800  # 1980-01-01T00:00:00Z
MAX_SOURCE_DATE_EPOCH = 4354819199  # 2107-12-31T23:59:59Z, the latest time a zip can hold
COMPRESS_LEVEL = 9
FILE_MODE = 0o644
EXEC_MODE = 0o755
DIR_MODE = 0o755
EXECUTABLE_SUFFIXES = (".sh",)

CHUNK_BYTES = 1 << 20

# A virus scanner or the search indexer briefly holds a freshly written archive or folder open, and
# Windows then refuses a rename with one of these codes. Each rename retries them with a short,
# growing pause, the same bounded policy as first_run_wizard.py and module_manager.py (the tests
# check that the values stay equal). Any other error is raised at once, with no pause.
TRANSIENT_WINERRORS = (5, 32)  # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
RETRY_ATTEMPTS = 8
RETRY_FIRST_DELAY = 0.01  # seconds; doubles after each refusal
RETRY_MAX_DELAY = 0.25  # worst case about 0.8 s in total before the error is raised
_ON_WINDOWS = os.name == "nt"
_sleep = time.sleep

# Limits for the whole input payload zip (runtime, launcher, UI and every module together). The
# per-archive limits for module zips and the server bundle are the module manager's own
# MAX_ARCHIVE_BYTES, MAX_UNPACKED_BYTES and MAX_ENTRIES, read from module_manager.py (module_limits)
# so a release can never hold an archive the installed module manager would refuse.
MAX_INPUT_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024
MAX_INPUT_UNPACKED_BYTES = 16 * 1024 * 1024 * 1024
MAX_INPUT_ENTRIES = 200000

# A required .exe in a --release payload must be a real Windows PE executable, not a stand-in. It
# must be built for x64: helen-suite.iss sets ArchitecturesAllowed=x64compatible, so an x86 or
# ARM64 launcher or runtime would install and then fail to run (or run emulated) on every PC.
MIN_PE_BYTES = 1024
PE_MACHINES = {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}
PE_REQUIRED_MACHINE = 0x8664
PE_SUBSYSTEMS = {2: "windows-gui", 3: "windows-console"}
_PE_EXECUTABLE_IMAGE = 0x0002
_PE_DLL = 0x2000
_PE_SCN_CNT_CODE = 0x00000020
_PE_SCN_MEM_EXECUTE = 0x20000000

# Files the installed suite needs inside the payload beyond "the folder is not empty": the embedded
# runtime (Run-First-Run-Wizard.cmd) and its windowless twin (the helen-suite.iss shortcuts start
# helen_suite_launcher.py with pythonw.exe), the launcher (helen-suite.iss LauncherExe), the three
# MCP entry points (first_run_wizard.py MCP_ENTRYPOINTS), and the versioned payload's descriptor
# and signed catalog (helen.suite.descriptor/1, seeded into versions\<version> by setup).
# tests/test_build_release.py checks this table against all of those sources.
REQUIRED_STAGE_FILES = (
    "runtime/python/python.exe",
    "runtime/python/pythonw.exe",
    "launcher/{launcher_exe}",
    "launcher/mcp_server.py",
    "mnemonic-vault/mcp_server.py",
    "gut-layer/mcp_server.py",
    "suite-payload/descriptor.json",
    "suite-payload/helen-suite.cat",
)

# Left out silently: build and editor litter that must never ship.
TRANSIENT_DIR_NAMES = frozenset({"__pycache__", ".git", ".hg", ".svn", ".pytest_cache", ".mypy_cache",
                                 ".ruff_cache", ".tox", ".idea", ".vscode", ".ipynb_checkpoints"})
TRANSIENT_FILE_NAMES = frozenset({".ds_store", "thumbs.db", "ehthumbs.db", "desktop.ini", ".coverage"})
TRANSIENT_SUFFIXES = (".pyc", ".pyo", ".tmp", ".temp", ".swp", ".swo", ".bak", ".orig", ".rej", ".log",
                      ".helen-tmp", "~")
# Left out and listed in the report: files that hold or usually hold credentials.
SECRET_FILE_NAMES = frozenset({".env", ".netrc", "_netrc", ".pypirc", ".npmrc", ".git-credentials",
                               "credentials.json", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})
SECRET_SUFFIXES = (".env", ".pfx", ".p12", ".key", ".kdbx", ".ppk", ".jks", ".keystore")
ENV_TEMPLATES = frozenset({".env.example"})  # documented templates with safe defaults are kept
# Private organization material a public build never carries, at any depth of any stage folder
# (core, modules, launcher, wizard, suite-payload, the stage root): a private access file (*.hope),
# an Org Pack folder or file (org-pack, org-pack.*) or an entitlements.json. Compared case-folded.
PRIVATE_MATERIAL_NAMES = frozenset({"org-pack", "entitlements.json"})
PRIVATE_MATERIAL_PREFIXES = ("org-pack.",)
PRIVATE_MATERIAL_SUFFIXES = (".hope",)
# Stage folders helen-suite.iss installs somewhere other than {app}\<same folder>: the versioned
# payload is staged in an installer-owned folder and deleted after install (deleteafterinstall).
STAGED_ELSEWHERE = {"suite-payload": "{app}\\.staging\\setup-payload"}
# dontcopy entries PrepareToInstall extracts to Setup's private {tmp} folder for the pre-commit
# payload check; they mirror a stage folder or a packaged local file and are never installed.
VERIFY_DEST_PREFIX = "{tmp}\\helen-verify\\"

_PRIVATE_KEY_RE = re.compile(rb"-{5}BEGIN[ A-Z0-9]{0,24}PRIVATE KE[Y](?: BLOCK)?-{5}")
_PRIVATE_KEY_OVERLAP = 64
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_SUMS_LINE_RE = re.compile(r"(?P<digest>[0-9a-f]{64})  (?P<name>[^\r\n/\\]+)")
_DEFINE_RE = re.compile(r'^\s*#define\s+(?P<name>\w+)\s+"(?P<value>[^"]*)"', re.MULTILINE)
_ISS_PARAM_RE = re.compile(r'\s*([A-Za-z]+):\s*("(?:[^"]|"")*"|[^;]*)\s*(?:;|$)')
_ISS_SECTION_RE = re.compile(r"\[([A-Za-z]+)\]")
_STAGE_SOURCE = "{#StageDir}\\"
_MANIFEST_SOURCE = "{#ManifestFile}"
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}
)
_BAD_NAME_CHARS = frozenset('<>:"|?*')


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class BuildError(Exception):
    """Base error."""

    code = "failed"
    exit_code = EXIT_ERROR


class UsageError(BuildError):
    code = "usage"


class IOFailure(BuildError):
    code = "io"


class RefusedError(BuildError):
    code = "refused"
    exit_code = EXIT_REFUSED


class LayoutError(RefusedError):
    code = "layout"


class UnsafeInputError(RefusedError):
    code = "unsafe-input"


class SecretError(RefusedError):
    code = "secret"


class ChecksumError(RefusedError):
    code = "checksum"


class ManifestError(RefusedError):
    code = "manifest"


class TargetError(RefusedError):
    code = "unsafe-target"


class SmokePayloadError(RefusedError):
    code = "smoke-payload"


class PinsError(RefusedError):
    code = "pins"


class VendorBaselineError(RefusedError):
    code = "vendor-baseline"


class PrivacyLeakError(RefusedError):
    code = "privacy-leak"


class ExecutableError(RefusedError):
    code = "executable"


class LockedError(RefusedError):
    code = "locked"


class RecoveryError(BuildError):
    """A move back during a rollback failed. What could not be moved back is left where it is (and
    the work folder is kept), so nothing is deleted that may be the only copy."""

    code = "recovery"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _is_link(path: Path) -> bool:
    """True for symbolic links and for Windows junctions or other reparse points."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def _within(child: Path, root: Path) -> bool:
    try:
        child_n = os.path.normcase(os.path.abspath(child))
        root_n = os.path.normcase(os.path.abspath(root))
        return os.path.commonpath([child_n, root_n]) == root_n
    except ValueError:
        return False


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def check_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ChecksumError(f"{label} must be exactly 64 lower-case hexadecimal characters")
    if value == EMPTY_SHA256 or len(set(value)) == 1:
        raise ChecksumError(f"{label} is a filler value or the digest of empty input, not a real digest")
    return value


def check_relpath(name: str, label: str) -> str:
    """Normalise one relative path or refuse it. Same rules as module_manager.safe_member_name, so
    every archive this tool writes passes the module manager's checks."""
    if not name or "\x00" in name:
        raise UnsafeInputError(f"{label}: empty or invalid name")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        raise UnsafeInputError(f"{label}: absolute path {shown_name(name)}")
    parts = normalized.rstrip("/").split("/")
    if len(parts[0]) >= 2 and parts[0][1] == ":":
        raise UnsafeInputError(f"{label}: drive prefix in {shown_name(name)}")
    for part in parts:
        if part == "..":
            raise UnsafeInputError(f"{label}: {shown_name(name)} climbs out of its folder (path traversal)")
        if part in ("", "."):
            raise UnsafeInputError(f"{label}: empty path segment in {shown_name(name)}")
        if any(ch in _BAD_NAME_CHARS or ord(ch) < 0x20 for ch in part):
            raise UnsafeInputError(f"{label}: {shown_name(name)} has characters Windows cannot store")
        if part != part.rstrip(" .") or part.split(".")[0].lower() in _WINDOWS_RESERVED_NAMES:
            raise UnsafeInputError(f"{label}: {shown_name(name)} uses a reserved Windows name")
    return "/".join(parts)


def classify(name: str, is_dir: bool) -> str | None:
    """'transient' or 'secret' for a name that must not ship, None for one that may."""
    lowered = name.lower()
    if is_dir:
        return "transient" if lowered in TRANSIENT_DIR_NAMES else None
    if lowered in TRANSIENT_FILE_NAMES or lowered.endswith(TRANSIENT_SUFFIXES):
        return "transient"
    if lowered in ENV_TEMPLATES:
        return None
    if lowered in SECRET_FILE_NAMES or lowered.startswith(".env.") or lowered.endswith(SECRET_SUFFIXES):
        return "secret"
    return None


def path_digest(rel: str) -> str:
    """SHA-256 of a payload-relative POSIX path: how the report and the console name a file that
    was left out or refused for holding a secret, so its name never reaches a CI log or artifact."""
    return hashlib.sha256(rel.encode("utf-8", "surrogatepass")).hexdigest()


def _secret_like(name: str) -> bool:
    """True when any segment of name (as written, without trailing dots or spaces, or before an
    NTFS stream colon) is a name classify() keeps out of a release as a secret."""
    for part in name.replace("\\", "/").split("/"):
        for candidate in {part, part.rstrip(" ."), part.split(":")[0]}:
            if candidate and classify(candidate, is_dir=False) == "secret":
                return True
    return False


def shown_name(name: str) -> str:
    """How a refusal or diagnostic names a path or archive member: quoted as is, or, when the name
    looks like a secret, only by its path SHA-256, so the name never reaches stdout, stderr, the
    JSON report or a CI log, even when the build stops on it."""
    if _secret_like(name):
        return f"<a secret-looking name, path SHA-256 {path_digest(name.replace(chr(92), '/'))}>"
    return repr(name)


def shown_path(path: str | os.PathLike[str]) -> str:
    """How a diagnostic names a folder or file path: as is, or, when any part of it looks like a
    secret, only by its path SHA-256 (see shown_name)."""
    text = os.fspath(path)
    return shown_name(text) if _secret_like(text) else text


def os_reason(exc: OSError) -> str:
    """Why an OS call failed, for a diagnostic. Python's strerror never holds the file name; the
    fallback text can, so a secret-looking file name in it is replaced by its path SHA-256."""
    if exc.strerror:
        return exc.strerror
    text = str(exc)
    for name in (exc.filename, exc.filename2):
        if isinstance(name, (str, os.PathLike)):
            raw = os.fspath(name)
            if raw and _secret_like(raw):
                text = text.replace(repr(raw), shown_path(raw)).replace(raw, shown_path(raw))
    return text


def excluded_entry(rel: str, reason: str) -> dict[str, str]:
    return {"reason": reason, "pathSha256": path_digest(rel)}


def excluded_counts(entries: Iterable[Mapping[str, str]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in entries:
        counts[entry["reason"]] = counts.get(entry["reason"], 0) + 1
    return dict(sorted(counts.items()))


def holds_private_key(path: Path) -> bool:
    tail = b""
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK_BYTES):
            if _PRIVATE_KEY_RE.search(tail + chunk):
                return True
            tail = (tail + chunk)[-_PRIVATE_KEY_OVERLAP:]
    return False


def _mode_for(rel: str, is_dir: bool) -> int:
    if is_dir:
        return DIR_MODE
    return EXEC_MODE if rel.lower().endswith(EXECUTABLE_SUFFIXES) else FILE_MODE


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


def _rmtree(path: Path) -> None:
    def retry_writable(func: Callable[..., Any], target: str, exc: BaseException) -> None:
        if isinstance(exc, FileNotFoundError):
            return
        try:
            make_writable(target)
            func(target)
        except OSError:
            raise exc from None

    shutil.rmtree(path, onexc=retry_writable)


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


def _replace(src: Path, dst: Path) -> None:
    """os.replace with the transient Windows refusals retried."""
    retry_transient(os.replace, src, dst)


def _write_text(path: Path, text: str) -> None:
    with open(path, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


# ---------------------------------------------------------------------------
# Manifest (through tools/validate_manifest.py, so there is one schema)
# ---------------------------------------------------------------------------

_LOADED: dict[str, ModuleType] = {}


def _load_tool(name: str, path: Path, what: str) -> ModuleType:
    """Import a sibling tool by file path once, so every tool shares one rule set."""
    if name not in _LOADED:
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise IOFailure(f"cannot load the {what} {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module  # dataclasses look their module up while the file runs
        spec.loader.exec_module(module)
        _LOADED[name] = module
    return _LOADED[name]


def validator() -> ModuleType:
    return _load_tool("helen_build_release_validate_manifest", VALIDATOR_PATH, "manifest validator")


def scanner() -> ModuleType:
    return _load_tool("helen_build_release_privacy_leak_scan", SCANNER_PATH, "privacy leak scanner")


def module_manager() -> ModuleType:
    return _load_tool("helen_build_release_module_manager", MODULE_MANAGER_PATH, "module manager")


@dataclass(frozen=True)
class ArchiveLimits:
    archive_bytes: int
    unpacked_bytes: int
    entries: int


INPUT_LIMITS = ArchiveLimits(MAX_INPUT_ARCHIVE_BYTES, MAX_INPUT_UNPACKED_BYTES, MAX_INPUT_ENTRIES)


def module_limits() -> ArchiveLimits:
    """The installed module manager's limits; module zips and the server bundle must fit them."""
    mm = module_manager()
    return ArchiveLimits(mm.MAX_ARCHIVE_BYTES, mm.MAX_UNPACKED_BYTES, mm.MAX_ENTRIES)


def _issues_text(issues: Sequence[Any], limit: int = 6) -> str:
    shown = "; ".join(issue.render() for issue in issues[:limit])
    more = f" (and {len(issues) - limit} more)" if len(issues) > limit else ""
    return shown + more


def read_manifest(path: Path) -> dict[str, Any]:
    v = validator()
    try:
        doc = v.load_manifest(path)
    except v.ManifestReadError as exc:
        raise IOFailure(f"manifest {path}: {exc}") from exc
    except v.ManifestFormatError as exc:
        raise ManifestError(f"manifest {path}: {exc}") from exc
    result = v.validate(doc, public=True)  # this public build never names or requires a private Org Pack
    if result.issues:
        raise ManifestError(f"manifest {path} is invalid: {_issues_text(result.issues)}")
    return doc


def inject_digests(doc: Mapping[str, Any], digests: Mapping[str, str]) -> dict[str, Any]:
    """Copy of the manifest with each module's archive SHA-256 filled in. A digest the manifest
    already pins must equal the archive that was just built."""
    new = copy.deepcopy(dict(doc))
    modules = new["wave2OptionalModules"]
    if [m["id"] for m in modules] != list(digests):
        raise ManifestError("built module archives do not match manifest.json wave2OptionalModules")
    for item in modules:
        built = digests[item["id"]]
        pinned = item.get("sha256")
        if pinned not in (None, DIGEST_PLACEHOLDER) and not hmac.compare_digest(str(pinned), built):
            raise ManifestError(f"manifest.json pins {item['id']!r} to sha256 {pinned}, but the archive built from "
                                f"this payload is {built}; refused")
        item["sha256"] = built
    return new


def manifest_bytes(doc: Mapping[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# Release pins (--pins-file): the authoritative values a v* tag build writes into dist/manifest.json
# ---------------------------------------------------------------------------

_COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}")
_EXACT_PYTHON_RE = re.compile(r"3\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)")


@dataclass(frozen=True)
class ReleasePins:
    version: str
    python_version: str
    python_sha256: str
    commits: dict[str, str]
    sha256: str  # of the pins file itself, for the build report
    python_baseline_sha256: str | None = None  # of the helen.vendor-baseline/1 file, when pinned


def _pins_keys(obj: Any, where: str, keys: Sequence[str], optional: Sequence[str] = ()) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise PinsError(f"pins file: {where} must be a JSON object")
    missing = [k for k in keys if k not in obj]
    unknown = sorted(k for k in obj if k not in keys and k not in optional)
    if missing or unknown:
        raise PinsError(f"pins file: {where} needs exactly the keys {', '.join(keys)}"
                        + (f"; missing {', '.join(missing)}" if missing else "")
                        + (f"; unknown {', '.join(unknown)}" if unknown else ""))
    return obj


def load_pins(path: Path) -> ReleasePins:
    """Read and check a pins file. Strict JSON (no duplicate keys, no NaN), no unknown keys, full
    40-character commits, a real SHA-256 and an exact Python version."""
    try:
        size = path.stat().st_size
        if size > MAX_PINS_BYTES:
            raise PinsError(f"pins file is {size} bytes, above the {MAX_PINS_BYTES}-byte limit")
        data = path.read_bytes()
    except FileNotFoundError as exc:
        raise IOFailure(f"pins file not found: {path}") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read pins file {path}: {os_reason(exc)}") from exc
    v = validator()
    try:
        doc = v.parse_manifest(data)
    except v.ManifestFormatError as exc:
        raise PinsError(f"pins file is not strict JSON: {exc}") from exc
    doc = _pins_keys(doc, "the top level", PINS_KEYS)
    if doc["schema"] != PINS_SCHEMA:
        raise PinsError(f"pins file: schema must be {PINS_SCHEMA!r}")
    if not isinstance(doc["version"], str) or not doc["version"]:
        raise PinsError("pins file: version must be the release version string")
    python = _pins_keys(doc["embeddedPython"], "embeddedPython", PINS_PYTHON_KEYS, PINS_PYTHON_OPTIONAL_KEYS)
    if not isinstance(python["version"], str) or not _EXACT_PYTHON_RE.fullmatch(python["version"]):
        raise PinsError("pins file: embeddedPython.version must be an exact Python 3 version such as 3.14.2")
    try:
        python_sha = check_digest(python["sha256"], "pins file embeddedPython.sha256")
        baseline_sha = (check_digest(python["baselineSha256"], "pins file embeddedPython.baselineSha256")
                        if "baselineSha256" in python else None)
    except ChecksumError as exc:
        raise PinsError(str(exc)) from exc
    commits = doc["pinnedCommits"]
    if not isinstance(commits, dict) or not commits:
        raise PinsError("pins file: pinnedCommits must map each Wave 1 component id to its commit")
    for component_id, sha in commits.items():
        if not isinstance(sha, str) or not _COMMIT_SHA_RE.fullmatch(sha) or len(set(sha)) == 1:
            raise PinsError(f"pins file: pinnedCommits[{component_id!r}] must be a full 40-character lower-case "
                            "commit SHA")
    return ReleasePins(doc["version"], python["version"], python_sha, dict(commits),
                       hashlib.sha256(data).hexdigest(), baseline_sha)


def apply_pins(doc: Mapping[str, Any], pins: ReleasePins) -> dict[str, Any]:
    """Copy of the manifest with the pins written in. A value the manifest already pins must agree
    with the pins file; a placeholder is replaced."""
    v = validator()
    new = copy.deepcopy(dict(doc))
    if pins.version != new["version"]:
        raise PinsError(f"pins file is for release {pins.version!r}, but manifest.json is {new['version']!r}")
    components = new["wave1Core"]["components"]
    ids = [item["id"] for item in components]
    missing = [i for i in ids if i not in pins.commits]
    extra = sorted(set(pins.commits) - set(ids))
    if missing or extra:
        raise PinsError("pins file pinnedCommits must list every Wave 1 component and nothing else"
                        + (f"; missing {', '.join(missing)}" if missing else "")
                        + (f"; not in manifest.json {', '.join(extra)}" if extra else ""))
    for item in components:
        pinned, current = pins.commits[item["id"]], item["pinnedCommit"]
        if current != v.COMMIT_PLACEHOLDER and not pinned.startswith(current):
            raise PinsError(f"manifest.json pins {item['id']!r} to commit {current}, but the pins file says "
                            f"{pinned}; refused")
        item["pinnedCommit"] = pinned
    python = new["runtime"]["embeddedPython"]
    current_version = python["version"]
    if current_version.endswith(".x"):
        if not pins.python_version.startswith(current_version[:-1]):
            raise PinsError(f"pins file embedded Python {pins.python_version} is outside manifest.json "
                            f"{current_version}; refused")
    elif current_version != pins.python_version:
        raise PinsError(f"manifest.json embeds Python {current_version}, but the pins file says "
                        f"{pins.python_version}; refused")
    if python["sha256"] != v.DIGEST_PLACEHOLDER and not hmac.compare_digest(python["sha256"], pins.python_sha256):
        raise PinsError("manifest.json embeddedPython.sha256 differs from the pins file; refused")
    python["version"], python["sha256"] = pins.python_version, pins.python_sha256
    if pins.python_baseline_sha256 is not None:
        current_baseline = python.get("baselineSha256", v.DIGEST_PLACEHOLDER)
        if current_baseline != v.DIGEST_PLACEHOLDER and not hmac.compare_digest(str(current_baseline),
                                                                                pins.python_baseline_sha256):
            raise PinsError("manifest.json embeddedPython.baselineSha256 differs from the pins file; refused")
        python["baselineSha256"] = pins.python_baseline_sha256
    return new


# ---------------------------------------------------------------------------
# Vendor baseline (--vendor-baseline): hash-bound exemptions for the stock embedded runtime
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LoadedBaseline:
    baseline: Any  # privacy_leak_scan.VendorBaseline
    sha256: str
    pinned: bool  # True when its digest matched a pinned baselineSha256


def load_vendor_baseline(path: Path, doc: Mapping[str, Any], release: bool) -> LoadedBaseline:
    """Read and check a helen.vendor-baseline/1 file with the scanner's own rules, then hold it to
    runtime.embeddedPython.baselineSha256 (pins applied) when that is pinned. A release build
    refuses a baseline nobody pinned."""
    sc = scanner()
    try:
        with open(path, "rb") as handle:
            data = handle.read(sc.MAX_VENDOR_BASELINE_BYTES + 1)
    except OSError as exc:
        raise IOFailure(f"cannot read --vendor-baseline {shown_path(path)}: {os_reason(exc)}") from exc
    try:
        baseline = sc.parse_vendor_baseline(data)
    except sc.ConfigError as exc:
        raise VendorBaselineError(f"--vendor-baseline is not a valid {sc.VENDOR_BASELINE_SCHEMA} file: {exc}") from exc
    actual = hashlib.sha256(data).hexdigest()
    pinned = doc["runtime"]["embeddedPython"].get("baselineSha256", validator().DIGEST_PLACEHOLDER)
    if pinned == validator().DIGEST_PLACEHOLDER:
        if release:
            raise PinsError("--release with --vendor-baseline needs runtime.embeddedPython.baselineSha256 pinned in "
                            "manifest.json or the pins file; refused")
        return LoadedBaseline(baseline, actual, False)
    if not hmac.compare_digest(actual, str(pinned)):
        raise PinsError(f"embeddedPython.baselineSha256 is {pinned}, but --vendor-baseline hashes to {actual}; the "
                        "pinned vendor baseline is not the one supplied; refused")
    return LoadedBaseline(baseline, actual, True)


# ---------------------------------------------------------------------------
# Windows PE executables (--release)
# ---------------------------------------------------------------------------

def _has_nonzero_bytes(handle: Any, offset: int, length: int) -> bool:
    handle.seek(offset)
    remaining = length
    while remaining > 0:
        chunk = handle.read(min(CHUNK_BYTES, remaining))
        if not chunk:
            return False
        if chunk.strip(b"\0"):
            return True
        remaining -= len(chunk)
    return False


def check_pe_executable(path: Path, label: str) -> dict[str, Any]:
    """Refuse anything but a Windows x64 PE executable image with real code: DOS 'MZ' header,
    'PE\\0\\0' signature, the x64 machine type (helen-suite.iss ArchitecturesAllowed=x64compatible),
    the executable-image flag without the DLL flag, a PE32 or PE32+ optional header with the GUI or
    console subsystem, and at least one code section marked both as code (IMAGE_SCN_CNT_CODE) and
    as executable (IMAGE_SCN_MEM_EXECUTE) whose raw data starts after the headers (at or past
    SizeOfHeaders and the end of the section table, so a fake section laid over the headers cannot
    count), ends inside the file, and is not all zero bytes."""
    try:
        size = path.stat().st_size
        with open(path, "rb") as handle:
            dos = handle.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                raise ExecutableError(f"{label} is not a Windows executable (no MZ header)")
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            if pe_offset < 64 or pe_offset + 24 > size:
                raise ExecutableError(f"{label} has no PE header inside the file")
            handle.seek(pe_offset)
            header = handle.read(24)
            if header[:4] != b"PE\0\0":
                raise ExecutableError(f"{label} has an MZ header but no PE signature (a stub, not a program)")
            machine, sections, _, _, _, optional_size, flags = struct.unpack_from("<HHIIIHH", header, 4)
            optional = handle.read(optional_size)
            section_table = handle.read(40 * sections)
            # SizeOfHeaders sits at offset 60 of both the PE32 and the PE32+ optional header.
            headers_end = pe_offset + 24 + optional_size + 40 * sections
            if len(optional) >= 64:
                headers_end = max(headers_end, struct.unpack_from("<I", optional, 60)[0])
            code_flags = _PE_SCN_CNT_CODE | _PE_SCN_MEM_EXECUTE
            code_sections: list[tuple[int, int]] = []
            for index in range(len(section_table) // 40):
                raw_size, raw_pointer = struct.unpack_from("<II", section_table, 40 * index + 16)
                characteristics = struct.unpack_from("<I", section_table, 40 * index + 36)[0]
                if raw_size and characteristics & code_flags == code_flags \
                        and raw_pointer >= headers_end and raw_pointer + raw_size <= size:
                    code_sections.append((raw_pointer, raw_size))
            has_code = any(_has_nonzero_bytes(handle, pointer, length) for pointer, length in code_sections)
    except OSError as exc:
        raise IOFailure(f"cannot read {label}: {os_reason(exc)}") from exc
    if machine not in PE_MACHINES:
        raise ExecutableError(f"{label} targets an unknown machine type 0x{machine:04x}")
    if machine != PE_REQUIRED_MACHINE:
        raise ExecutableError(f"{label} is built for {PE_MACHINES[machine]}, but helen-suite.iss installs only on x64 "
                              "(ArchitecturesAllowed=x64compatible); a release needs the x64 program")
    if not flags & _PE_EXECUTABLE_IMAGE or flags & _PE_DLL:
        raise ExecutableError(f"{label} is not an executable image (a DLL or an object file)")
    if len(optional) != optional_size or optional_size < 70:
        raise ExecutableError(f"{label} has a truncated optional header")
    magic = struct.unpack_from("<H", optional, 0)[0]
    if magic not in (0x10B, 0x20B):
        raise ExecutableError(f"{label} optional header is neither PE32 nor PE32+")
    subsystem = struct.unpack_from("<H", optional, 68)[0]
    if subsystem not in PE_SUBSYSTEMS:
        raise ExecutableError(f"{label} is not a Windows GUI or console program (subsystem {subsystem})")
    if sections < 1 or len(section_table) != 40 * sections:
        raise ExecutableError(f"{label} has no complete section table")
    has_data = False
    for index in range(sections):
        raw_size, raw_pointer = struct.unpack_from("<II", section_table, 40 * index + 16)
        if raw_size and raw_pointer + raw_size > size:
            raise ExecutableError(f"{label} section {index} runs past the end of the file")
        has_data = has_data or raw_size > 0
    if not has_data or size < MIN_PE_BYTES:
        raise ExecutableError(f"{label} is a stub ({size} bytes, no section data); a release needs the real program")
    if not has_code:
        raise ExecutableError(f"{label} has no code section with real (non-zero) code bytes; a release needs the real "
                              "program")
    return {"machine": PE_MACHINES[machine], "subsystem": PE_SUBSYSTEMS[subsystem], "bytes": size}


def runtime_tree_digest(folder: Path) -> str:
    """The embedded Python SHA-256 a release pins: the module manager's tree digest (every path and
    file SHA-256, links recorded and never followed) of the staged runtime/python folder."""
    return module_manager().tree_digest(folder)[0]


def check_runtime_pin(stage: Path, doc: Mapping[str, Any]) -> str | None:
    """When the manifest (pins applied) holds a real embedded Python SHA-256, it must be the tree
    digest of the runtime that was actually staged, not just a value copied from the pins file.
    Returns the staged digest, or None when the manifest still holds the placeholder."""
    pinned = doc["runtime"]["embeddedPython"]["sha256"]
    if pinned == validator().DIGEST_PLACEHOLDER:
        return None
    folder = stage / "runtime" / "python"
    try:
        actual = runtime_tree_digest(folder)
    except OSError as exc:
        raise IOFailure(f"cannot read the staged runtime {folder}: {os_reason(exc)}") from exc
    if not hmac.compare_digest(actual, str(pinned)):
        raise PinsError(f"embeddedPython.sha256 is {pinned}, but the staged runtime/python tree hashes to {actual}; "
                        "the pinned runtime is not the one in this payload; refused")
    return actual


# ---------------------------------------------------------------------------
# helen-suite.iss layout
# ---------------------------------------------------------------------------

def _iss_params(line: str) -> dict[str, str]:
    params: dict[str, str] = {}
    for match in _ISS_PARAM_RE.finditer(line):
        value = match.group(2).strip()
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1].replace('""', '"')
        params[match.group(1)] = value
    return params


def _iss_section_lines(text: str, wanted: str) -> list[str]:
    lines: list[str] = []
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith((";", "#")):
            continue
        match = _ISS_SECTION_RE.fullmatch(line)
        if match:
            current = match.group(1).lower()
        elif current == wanted:
            lines.append(line)
    return lines


@dataclass(frozen=True)
class Layout:
    iss: Path
    launcher_exe: str
    stage_dirs: tuple[str, ...]  # payload folders, POSIX style, in .iss order
    local_files: tuple[str, ...]  # files next to the .iss that the installer packages
    module_ids: tuple[str, ...]
    required_files: tuple[str, ...]

    def owner(self, rel: str) -> str | None:
        """The stage folder that holds rel, or None."""
        for folder in self.stage_dirs:
            if rel.startswith(folder + "/"):
                return folder
        return None

    def allows_dir(self, rel: str) -> bool:
        return any(folder == rel or folder.startswith(rel + "/") or rel.startswith(folder + "/")
                   for folder in self.stage_dirs)

    def as_dict(self) -> dict[str, Any]:
        return {"iss": str(self.iss), "launcherExe": self.launcher_exe, "stageDirs": list(self.stage_dirs),
                "requiredFiles": list(self.required_files), "localFiles": list(self.local_files),
                "modules": list(self.module_ids)}


def load_layout(iss_path: Path, module_ids: Sequence[str]) -> Layout:
    try:
        text = iss_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise IOFailure(f"cannot read {iss_path}: {os_reason(exc)}") from exc
    defines = {m.group("name"): m.group("value") for m in _DEFINE_RE.finditer(text)}
    launcher_exe = defines.get("LauncherExe")
    if not launcher_exe or "/" in launcher_exe or "\\" in launcher_exe:
        raise LayoutError(f"{iss_path}: #define LauncherExe must name the launcher program")
    stage_dirs: list[str] = []
    local_files: list[str] = []
    verify_dirs: list[str] = []
    verify_files: list[str] = []
    for line in _iss_section_lines(text, "files"):
        params = _iss_params(line)
        source, dest = params.get("Source", ""), params.get("DestDir", "")
        flags = params.get("Flags", "").split()
        if source == _MANIFEST_SOURCE:
            continue
        if dest.startswith(VERIFY_DEST_PREFIX):
            # Pre-commit check copy: extracted to {tmp} only, never installed, so it must be dontcopy.
            if "dontcopy" not in flags or "Components" in params:
                raise LayoutError(f"{iss_path}: {source!r} goes to {dest!r} and must be Flags: dontcopy with no "
                                  "Components (it is extracted for the pre-install check only)")
            if source.startswith(_STAGE_SOURCE) and source.endswith("\\*"):
                folder = source[len(_STAGE_SOURCE):-2]
                if dest != VERIFY_DEST_PREFIX + folder or "recursesubdirs" not in flags:
                    raise LayoutError(f"{iss_path}: check copy of {folder!r} must go to {VERIFY_DEST_PREFIX}{folder} "
                                      "with Flags: recursesubdirs")
                verify_dirs.append(check_relpath(folder.replace("\\", "/"), f"{iss_path} [Files]"))
            elif source and "{" not in source and "\\" not in source and "/" not in source:
                verify_files.append(source)
            else:
                raise LayoutError(f"{iss_path}: check copy {source!r} is not a stage folder or a local file")
            continue
        if "dontcopy" in flags:
            raise LayoutError(f"{iss_path}: {source!r} is dontcopy but not a {VERIFY_DEST_PREFIX} check copy")
        if source.startswith(_STAGE_SOURCE):
            rest = source[len(_STAGE_SOURCE):]
            if not rest.endswith("\\*"):
                raise LayoutError(f"{iss_path}: payload entry {source!r} must copy a whole folder (\\*)")
            folder = check_relpath(rest[:-2], f"{iss_path} [Files]")
            elsewhere = STAGED_ELSEWHERE.get(folder)
            if elsewhere is not None:
                if dest != elsewhere or "deleteafterinstall" not in flags:
                    raise LayoutError(f"{iss_path}: payload folder {folder!r} must be staged only in {elsewhere} "
                                      "with Flags: deleteafterinstall (never kept as a permanent copy)")
            elif dest != "{app}\\" + rest[:-2]:
                raise LayoutError(f"{iss_path}: payload folder {folder!r} is installed to {dest!r}; the payload "
                                  "layout must mirror the install layout ({app}\\<same folder>)")
            if "recursesubdirs" not in flags:
                raise LayoutError(f"{iss_path}: payload folder {folder!r} needs Flags: recursesubdirs")
            if folder in stage_dirs:
                raise LayoutError(f"{iss_path}: payload folder {folder!r} is listed twice")
            stage_dirs.append(folder)
        elif source and "{" not in source and "\\" not in source and "/" not in source:
            if not (iss_path.parent / source).is_file():
                raise LayoutError(f"{iss_path}: packaged file {source!r} is missing next to the .iss")
            local_files.append(source)
        else:
            raise LayoutError(f"{iss_path}: [Files] source {source!r} is not one build_release knows how to stage")
    for folder in verify_dirs:
        if folder not in stage_dirs:
            raise LayoutError(f"{iss_path}: check copy of {folder!r} is not a payload folder the installer stages")
    for name in verify_files:
        if name not in local_files:
            raise LayoutError(f"{iss_path}: check copy of {name!r} is not a file the installer packages")
    for folder in stage_dirs:
        for other in stage_dirs:
            if other != folder and other.startswith(folder + "/"):
                raise LayoutError(f"{iss_path}: payload folders {folder!r} and {other!r} overlap")
    iss_modules = [folder.split("/", 1)[1] for folder in stage_dirs if folder.startswith("modules/")]
    if any("/" in module for module in iss_modules):
        raise LayoutError(f"{iss_path}: module payload folders must be modules\\<id>")
    if iss_modules != list(module_ids):
        raise LayoutError(f"{iss_path} installs modules {iss_modules} but manifest.json wave2OptionalModules lists "
                          f"{list(module_ids)}; they must match one for one, in order")
    required = tuple(rel.format(launcher_exe=launcher_exe) for rel in REQUIRED_STAGE_FILES)
    layout = Layout(iss_path, launcher_exe, tuple(stage_dirs), tuple(local_files), tuple(module_ids), required)
    for rel in required:
        if layout.owner(rel) is None:
            raise LayoutError(f"{iss_path}: required payload file {rel!r} is not inside any folder the installer copies")
    return layout


# ---------------------------------------------------------------------------
# Collecting a source tree
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FileEntry:
    rel: str
    path: Path
    size: int


@dataclass
class Tree:
    root: Path
    files: list[FileEntry] = field(default_factory=list)
    dirs: list[str] = field(default_factory=list)
    excluded: list[dict[str, str]] = field(default_factory=list)

    @property
    def bytes(self) -> int:
        return sum(entry.size for entry in self.files)

    def under(self, folder: str) -> tuple[list[FileEntry], list[str]]:
        """Files and folders below folder, with paths made relative to it."""
        prefix = folder + "/"
        files = [FileEntry(e.rel[len(prefix):], e.path, e.size) for e in self.files if e.rel.startswith(prefix)]
        dirs = [d[len(prefix):] for d in self.dirs if d.startswith(prefix)]
        return files, dirs


def is_private_material(name: str) -> bool:
    """A file or folder name a public build must never carry, at any depth."""
    folded = unicodedata.normalize("NFC", name).casefold().rstrip(" .")
    return (folded in PRIVATE_MATERIAL_NAMES or folded.startswith(PRIVATE_MATERIAL_PREFIXES)
            or folded.endswith(PRIVATE_MATERIAL_SUFFIXES))


def refuse_private_material(root: Path, label: str, onerror: Callable[[OSError], None]) -> None:
    """Refuse private organization material anywhere under root, before anything is pruned: the
    walk enters transient folders (__pycache__, .git and the rest) too, so a *.hope file, Org Pack
    or entitlements.json hidden in one fails the build instead of being dropped without a word.
    It does not enter links or junctions; collect_tree refuses those itself."""
    for dirpath, dirnames, filenames in os.walk(root, onerror=onerror, followlinks=False):
        base = Path(dirpath)
        for name in (*dirnames, *filenames):
            if is_private_material(name):
                raise UnsafeInputError(f"{label}: {shown_name((base / name).relative_to(root).as_posix())} is private "
                                       "organization material (*.hope, org-pack, org-pack.*, entitlements.json); a "
                                       "public build never carries it")
        dirnames[:] = [name for name in dirnames if not _is_link(base / name)]


def collect_tree(root: Path, label: str) -> Tree:
    """Walk root without following links. Refuses links, junctions, special files, names Windows
    cannot store, case-insensitive duplicates and private keys; drops transient and secret files.
    A folder that cannot be listed stops the walk (fail closed): os.walk would otherwise skip it
    and its files would silently be missing from the release."""
    if _is_link(root):
        raise UnsafeInputError(f"{label} folder {shown_path(root)} is a link or junction; refused")
    if not root.is_dir():
        raise IOFailure(f"{label} folder not found: {shown_path(root)}")
    tree = Tree(root)
    seen: dict[str, str] = {}

    def remember(rel: str) -> None:
        key = unicodedata.normalize("NFC", rel).casefold()
        if key in seen:
            raise UnsafeInputError(f"{label}: {shown_name(rel)} and {shown_name(seen[key])} differ only in letter case")
        seen[key] = rel

    def unreadable(exc: OSError) -> None:
        where = shown_path(os.fspath(exc.filename) if exc.filename else root)
        raise IOFailure(f"cannot list a {label} folder ({where}): {os_reason(exc)}; the build "
                        "stops instead of leaving its files out") from exc

    refuse_private_material(root, label, unreadable)
    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable, followlinks=False):
        base = Path(dirpath)
        keep: list[str] = []
        for name in sorted(dirnames):
            path = base / name
            rel = check_relpath(path.relative_to(root).as_posix(), label)
            if _is_link(path):
                raise UnsafeInputError(f"{label}: {shown_name(rel)} is a link or junction; refused")
            reason = classify(name, is_dir=True)
            if reason:
                tree.excluded.append(excluded_entry(rel + "/", reason))
                continue
            remember(rel)
            tree.dirs.append(rel)
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = base / name
            rel = check_relpath(path.relative_to(root).as_posix(), label)
            if _is_link(path):
                raise UnsafeInputError(f"{label}: {shown_name(rel)} is a link; refused")
            reason = classify(name, is_dir=False)
            if reason:
                tree.excluded.append(excluded_entry(rel, reason))
                continue
            try:
                info = os.lstat(path)
            except OSError as exc:
                raise IOFailure(f"cannot read {label} file {shown_name(rel)}: {os_reason(exc)}") from exc
            if not stat.S_ISREG(info.st_mode):
                raise UnsafeInputError(f"{label}: {shown_name(rel)} is not a regular file; refused")
            try:
                if holds_private_key(path):
                    raise SecretError(f"{label}: a file contains a private key (path SHA-256 {path_digest(rel)}); "
                                      "remove it from the payload. To find it on a private machine run "
                                      "tools/privacy_leak_scan.py --payload <folder> --show-matches")
            except OSError as exc:
                raise IOFailure(f"cannot read a {label} file: {os_reason(exc)}") from exc
            remember(rel)
            tree.files.append(FileEntry(rel, path, info.st_size))
    tree.files.sort(key=lambda e: e.rel)
    tree.dirs.sort()
    tree.excluded.sort(key=lambda e: (e["reason"], e["pathSha256"]))
    return tree


def check_payload(root: Path, layout: Layout) -> tuple[Tree, bool]:
    """Collect the payload and hold it to the .iss layout. Returns (tree, is_smoke_payload)."""
    tree = collect_tree(root, "payload")
    smoke = any(e.rel == SMOKE_MARKER for e in tree.files)
    tree.files = [e for e in tree.files if e.rel != SMOKE_MARKER]
    for entry in tree.files:
        if layout.owner(entry.rel) is None:
            raise LayoutError(f"payload file {shown_name(entry.rel)} is outside every folder helen-suite.iss installs; "
                              f"expected only {', '.join(layout.stage_dirs)}")
    for rel in tree.dirs:
        if not layout.allows_dir(rel):
            raise LayoutError(f"payload folder {shown_name(rel)} is not one helen-suite.iss installs")
    for folder in layout.stage_dirs:
        if not any(e.rel.startswith(folder + "/") for e in tree.files):
            raise LayoutError(f"payload folder {folder!r} is missing or empty; helen-suite.iss installs it")
    present = {e.rel for e in tree.files}
    for rel in layout.required_files:
        if rel not in present:
            raise LayoutError(f"required payload file {rel!r} is missing")
    return tree, smoke


def smoke_standins(tree: Tree, layout: Layout) -> list[str]:
    """Required files that are empty or start like a smoke-payload stand-in."""
    found: list[str] = []
    by_rel = {e.rel: e for e in tree.files}
    for rel in layout.required_files:
        entry = by_rel[rel]
        if entry.size == 0:
            found.append(rel)
            continue
        with open(entry.path, "rb") as handle:
            head = handle.read(256)
        if SMOKE_STANDIN_TAG.encode("ascii") in head.split(b"\n", 1)[0]:
            found.append(rel)
    return found


def copy_tree(tree: Tree, dest: Path) -> None:
    dest.mkdir()
    for rel in tree.dirs:
        dest.joinpath(*rel.split("/")).mkdir(parents=True, exist_ok=True)
    for entry in tree.files:
        target = dest.joinpath(*entry.rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        copied = 0
        with open(entry.path, "rb") as src, open(target, "xb") as dst:
            while chunk := src.read(CHUNK_BYTES):
                copied += len(chunk)
                dst.write(chunk)
        if copied != entry.size:
            raise IOFailure(f"{shown_path(entry.path)} changed while the release was being built")


# ---------------------------------------------------------------------------
# Deterministic archives
# ---------------------------------------------------------------------------

def zip_date_time(epoch: int) -> tuple[int, int, int, int, int, int]:
    return time.gmtime(max(epoch, DEFAULT_SOURCE_DATE_EPOCH))[:6]


def _set_zip_level(info: zipfile.ZipInfo) -> None:
    if hasattr(info, "compress_level"):
        info.compress_level = COMPRESS_LEVEL
    else:  # Python before 3.13
        info._compresslevel = COMPRESS_LEVEL


def write_zip(dest: Path, files: Sequence[FileEntry], dirs: Sequence[str], epoch: int) -> None:
    """Sorted entries, one timestamp, Unix permission bits, no comment and no extra fields. Folder
    entries are kept (empty folders too), so privacy_scan scans every staged folder name as well
    (tools/privacy_leak_scan.py scans folder names in a --payload walk)."""
    when = zip_date_time(epoch)
    names: list[tuple[str, FileEntry | None]] = [(d + "/", None) for d in dirs]
    names += [(f.rel, f) for f in files]
    names.sort(key=lambda item: item[0])
    with zipfile.ZipFile(dest, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=COMPRESS_LEVEL) as archive:
        for name, entry in names:
            info = zipfile.ZipInfo(name, when)
            info.create_system = 3
            if entry is None:
                info.external_attr = ((stat.S_IFDIR | DIR_MODE) << 16) | 0x10
                info.compress_type = zipfile.ZIP_STORED
                archive.writestr(info, b"")
                continue
            info.external_attr = (stat.S_IFREG | _mode_for(entry.rel, False)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            _set_zip_level(info)
            info.file_size = entry.size
            copied = 0
            with open(entry.path, "rb") as src, archive.open(info, "w", force_zip64=entry.size > 0x7FFF0000) as dst:
                while chunk := src.read(CHUNK_BYTES):
                    copied += len(chunk)
                    dst.write(chunk)
            if copied != entry.size:
                raise IOFailure(f"{shown_path(entry.path)} changed while the release was being built")


def write_tarball(dest: Path, prefix: str, files: Sequence[FileEntry], dirs: Sequence[str], epoch: int) -> None:
    """Sorted members under one top folder, one mtime, owner 0, fixed modes, no gzip file name."""
    members: list[tuple[str, FileEntry | None]] = [(prefix, None)]
    members += [(f"{prefix}/{d}", None) for d in dirs]
    members += [(f"{prefix}/{f.rel}", f) for f in files]
    members.sort(key=lambda item: item[0])
    with open(dest, "xb") as raw, \
            gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=COMPRESS_LEVEL, mtime=epoch) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, entry in members:
            info = tarfile.TarInfo(name)
            info.mtime = epoch
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if entry is None:
                info.type = tarfile.DIRTYPE
                info.mode = DIR_MODE
                tar.addfile(info)
                continue
            info.type = tarfile.REGTYPE
            info.mode = _mode_for(entry.rel, False)
            info.size = entry.size
            with open(entry.path, "rb") as src:
                try:
                    tar.addfile(info, src)
                except OSError as exc:  # tarfile reports a file that shrank as "unexpected end of data"
                    raise IOFailure(f"{shown_path(entry.path)} changed while the release was being built") from exc
                if src.read(1):
                    raise IOFailure(f"{shown_path(entry.path)} changed while the release was being built")


def check_zip(path: Path, label: str, limits: ArchiveLimits | None = None) -> tuple[int, int]:
    """Refuse an archive the module manager would refuse. Returns (files, unpacked bytes).
    limits defaults to the module manager's own (module_limits)."""
    try:
        with open(path, "rb") as handle:
            return check_zip_stream(handle, os.fstat(handle.fileno()).st_size, label, limits)
    except OSError as exc:
        raise IOFailure(f"cannot read {label}: {os_reason(exc)}") from exc


def check_zip_stream(handle: Any, size: int, label: str, limits: ArchiveLimits | None = None) -> tuple[int, int]:
    """check_zip on an open binary handle of size bytes."""
    limits = limits or module_limits()
    if size > limits.archive_bytes:
        raise UnsafeInputError(f"{label} is larger than {limits.archive_bytes} bytes; refused")
    try:
        archive = zipfile.ZipFile(handle)
    except (zipfile.BadZipFile, ValueError, EOFError) as exc:
        raise UnsafeInputError(f"{label} is not a valid zip file ({exc})") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read {label}: {os_reason(exc)}") from exc
    seen: set[str] = set()
    files: set[str] = set()
    parents: set[str] = set()
    total = 0
    with archive:
        infos = archive.infolist()
        if len(infos) > limits.entries:
            raise UnsafeInputError(f"{label} has more than {limits.entries} entries; refused")
        for info in infos:
            rel = check_relpath(info.filename, label)
            if stat.S_ISLNK(info.external_attr >> 16):
                raise UnsafeInputError(f"{label}: entry {shown_name(info.filename)} is a symbolic link")
            if info.flag_bits & 0x1:
                raise UnsafeInputError(f"{label}: entry {shown_name(info.filename)} is encrypted")
            key = unicodedata.normalize("NFC", rel).casefold()
            if key in seen:
                raise UnsafeInputError(f"{label}: duplicate entry {shown_name(info.filename)}")
            seen.add(key)
            segments = key.split("/")
            parents.update("/".join(segments[:i]) for i in range(1, len(segments)))
            if info.filename.replace("\\", "/").endswith("/"):
                parents.add(key)
            else:
                files.add(key)
                total += info.file_size
                if total > limits.unpacked_bytes:
                    raise UnsafeInputError(f"{label} unpacks to more than {limits.unpacked_bytes} bytes; refused")
    if files & parents:
        raise UnsafeInputError(f"{label} uses one name for both a file and a folder; refused")
    if not files:
        raise UnsafeInputError(f"{label} holds no files; refused")
    return len(files), total


@dataclass(frozen=True)
class TarballStats:
    files: int
    dirs: int  # folders below the top folder
    bytes: int


def check_tarball(path: Path, prefix: str, label: str, limits: ArchiveLimits | None = None) -> TarballStats:
    """The first member is the top folder prefix/ (a folder, exactly once); every other member is
    a plain file or folder under it with a safe, unique name; SERVER_REQUIRED_FILES are plain
    files; the module manager's entry and size limits hold."""
    limits = limits or module_limits()
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise IOFailure(f"cannot read {label}: {os_reason(exc)}") from exc
    if size > limits.archive_bytes:
        raise UnsafeInputError(f"{label} is larger than {limits.archive_bytes} bytes; refused")
    files: set[str] = set()
    seen: set[str] = set()
    dirs = total = entries = 0
    root_seen = False
    try:
        with tarfile.open(path, "r:gz") as tar:
            for member in tar:
                entries += 1
                if entries > limits.entries:
                    raise UnsafeInputError(f"{label} has more than {limits.entries} entries; refused")
                if member.name.rstrip("/") == prefix:
                    if root_seen or entries != 1:
                        raise UnsafeInputError(f"{label}: the top folder {prefix}/ must be the first member, once")
                    if not member.isdir():
                        raise UnsafeInputError(f"{label}: the top member {prefix!r} is not a folder")
                    root_seen = True
                    continue
                if not root_seen:
                    raise UnsafeInputError(f"{label}: the first member must be the top folder {prefix}/")
                if not member.name.startswith(prefix + "/"):
                    raise UnsafeInputError(f"{label}: member {shown_name(member.name)} is outside {prefix}/")
                rel = check_relpath(member.name[len(prefix) + 1:], label)
                if not (member.isreg() or member.isdir()):
                    raise UnsafeInputError(f"{label}: member {shown_name(member.name)} is not a plain file or folder")
                key = unicodedata.normalize("NFC", rel).casefold()
                if key in seen:
                    raise UnsafeInputError(f"{label}: duplicate member {shown_name(member.name)}")
                seen.add(key)
                if member.isdir():
                    dirs += 1
                    continue
                files.add(rel)
                total += member.size
                if total > limits.unpacked_bytes:
                    raise UnsafeInputError(f"{label} unpacks to more than {limits.unpacked_bytes} bytes; refused")
    except (tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        raise UnsafeInputError(f"{label} is not a valid .tar.gz ({exc})") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read {label}: {os_reason(exc)}") from exc
    if not root_seen:
        raise UnsafeInputError(f"{label} has no top folder {prefix}/")
    missing = [name for name in SERVER_REQUIRED_FILES if name not in files]
    if missing:
        raise UnsafeInputError(f"{label} is missing the required server file(s) {', '.join(missing)}")
    return TarballStats(len(files), dirs, total)


def extract_input_archive(archive: Path, expected: str, dest: Path) -> None:
    """Verify the payload zip's SHA-256 before opening it, then unpack it with zip-slip checks."""
    expected = check_digest(expected, "--input-sha256")
    try:
        size = archive.stat().st_size
    except FileNotFoundError as exc:
        raise IOFailure(f"input archive not found: {shown_path(archive)}") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read input archive {shown_path(archive)}: {os_reason(exc)}") from exc
    if size > MAX_INPUT_ARCHIVE_BYTES:
        raise UnsafeInputError(f"input archive is larger than {MAX_INPUT_ARCHIVE_BYTES} bytes; refused")
    # Single-stage copy: the zip is read once, into a private copy beside dest, and hashed while it
    # is copied. Only the private copy is checked and unpacked, so the bytes that were verified are
    # the bytes that are unpacked even if the file at the input path is replaced meanwhile.
    private = dest.parent / (dest.name + ".zip")
    digest = hashlib.sha256()
    copied = 0
    with open(archive, "rb") as src, open(private, "xb") as dst:
        while chunk := src.read(CHUNK_BYTES):
            copied += len(chunk)
            if copied > MAX_INPUT_ARCHIVE_BYTES:
                raise UnsafeInputError(f"input archive is larger than {MAX_INPUT_ARCHIVE_BYTES} bytes; refused")
            digest.update(chunk)
            dst.write(chunk)
    actual = digest.hexdigest()
    try:
        if not hmac.compare_digest(actual, expected):
            raise ChecksumError(f"input archive SHA-256 mismatch (expected {expected}, got {actual}); refused before "
                                "unpacking")
        with open(private, "rb") as handle:
            check_zip_stream(handle, copied, "input archive", INPUT_LIMITS)
            handle.seek(0)
            _unpack_zip_stream(handle, dest)
    finally:
        private.unlink()


def _unpack_zip_stream(handle: Any, dest: Path) -> None:
    dest.mkdir()
    root = dest.resolve()
    with zipfile.ZipFile(handle) as zf:
        for info in zf.infolist():
            rel = check_relpath(info.filename, "input archive")
            target = dest.joinpath(*rel.split("/"))
            if not _within(target.resolve(), root):
                raise UnsafeInputError(f"input archive entry escapes the payload folder: {shown_name(info.filename)}")
            if info.filename.replace("\\", "/").endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            remaining = info.file_size
            with zf.open(info) as src, open(target, "xb") as dst:
                while chunk := src.read(min(CHUNK_BYTES, remaining + 1)):
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise UnsafeInputError(f"input archive entry is larger than declared: {shown_name(info.filename)}")
                    dst.write(chunk)
            if remaining:
                raise UnsafeInputError(f"input archive entry is shorter than declared: {shown_name(info.filename)}")


# ---------------------------------------------------------------------------
# SHA256SUMS.txt
# ---------------------------------------------------------------------------

def dist_files(dist: Path) -> list[Path]:
    if _is_link(dist) or not dist.is_dir():
        raise IOFailure(f"dist folder not found: {shown_path(dist)}")
    found: list[Path] = []
    for path in dist.iterdir():
        if path.name == SUMS_NAME:
            continue
        if _is_link(path) or not path.is_file():
            raise TargetError(f"{shown_path(path)} is not a plain file; the dist folder must hold release files only")
        if not _SUMS_LINE_RE.fullmatch("0" * 64 + "  " + path.name):
            raise TargetError(f"{shown_name(path.name)} cannot be listed in {SUMS_NAME}")
        found.append(path)
    return sorted(found, key=lambda p: p.name)


def write_checksums(dist: Path) -> tuple[Path, int]:
    lines = [f"{sha256_file(path)}  {path.name}\n" for path in dist_files(dist)]
    if not lines:
        raise TargetError(f"{shown_path(dist)} holds no release files to list")
    target = dist / SUMS_NAME
    tmp = dist / (SUMS_NAME + ".tmp")
    try:
        with open(tmp, "w", encoding="ascii", newline="\n") as handle:
            handle.writelines(lines)
        _replace(tmp, target)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)
    return target, len(lines)


def verify_dist(dist: Path) -> dict[str, Any]:
    """Check SHA256SUMS.txt against the folder, and the release manifest against the archives.
    manifest.json must be there, and the folder may hold only the release files it names: the
    module archives, the server bundle and the installer, beside manifest.json and SHA256SUMS.txt."""
    present = {path.name: path for path in dist_files(dist)}
    sums = dist / SUMS_NAME
    try:
        text = sums.read_bytes().decode("ascii")
    except FileNotFoundError as exc:
        raise ChecksumError(f"{shown_path(sums)} is missing") from exc
    except UnicodeDecodeError as exc:
        raise ChecksumError(f"{shown_path(sums)} is not plain ASCII") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read {shown_path(sums)}: {os_reason(exc)}") from exc
    problems: list[str] = []
    if not text.endswith("\n") or "\r" in text:
        problems.append(f"{SUMS_NAME} must use LF line endings and end with a newline")
    listed: dict[str, str] = {}
    order: list[str] = []
    for number, line in enumerate(text.splitlines(), 1):
        match = _SUMS_LINE_RE.fullmatch(line)
        if match is None:
            problems.append(f"{SUMS_NAME} line {number} is not '<sha256>  <file name>'")
            continue
        name = match.group("name")
        if name in listed:
            problems.append(f"{shown_path(name)} is listed twice")
        listed[name] = match.group("digest")
        order.append(name)
    if order != sorted(order):
        problems.append(f"{SUMS_NAME} is not sorted by file name")
    for name in sorted(set(present) - set(listed)):
        problems.append(f"{shown_path(name)} is in the dist folder but not in {SUMS_NAME}")
    for name in sorted(set(listed) - set(present)):
        problems.append(f"{shown_path(name)} is listed in {SUMS_NAME} but missing")
    for name in sorted(set(listed) & set(present)):
        if not hmac.compare_digest(sha256_file(present[name]), listed[name]):
            problems.append(f"{shown_path(name)} does not match its SHA-256 in {SUMS_NAME}")
    modules: list[dict[str, Any]] = []
    stats: TarballStats | None = None
    manifest_path = dist / MANIFEST_NAME
    if MANIFEST_NAME not in present:
        problems.append(f"{MANIFEST_NAME} is missing from the dist folder, so the archives cannot be checked")
    elif not problems:
        doc = read_manifest(manifest_path)
        release = doc["version"]
        expected = {MANIFEST_NAME, INSTALLER_NAME, SERVER_ARCHIVE.format(version=release)}
        expected.update(MODULE_ARCHIVE.format(id=item["id"], version=release) for item in doc["wave2OptionalModules"])
        for name in sorted(set(present) - expected):
            problems.append(f"{shown_path(name)} is not a release file; the dist folder holds only {MANIFEST_NAME}, "
                            f"{SUMS_NAME}, {INSTALLER_NAME} and the archives {MANIFEST_NAME} names")
        for item in doc["wave2OptionalModules"]:
            name = MODULE_ARCHIVE.format(id=item["id"], version=release)
            if name not in present:
                problems.append(f"{name} is missing for module {item['id']!r}")
            elif item.get("sha256") != listed.get(name):
                problems.append(f"manifest.json sha256 for {item['id']!r} does not match {name}")
            else:
                files, total = check_zip(present[name], name)
                modules.append({"id": item["id"], "archive": name, "files": files, "bytes": total})
        server = SERVER_ARCHIVE.format(version=release)
        if server not in present:
            problems.append(f"{server} (the Wave 3 server bundle) is missing")
        else:
            stats = check_tarball(present[server], SERVER_PREFIX.format(version=release), server)
    if problems:
        raise ChecksumError("; ".join(problems))
    server_report = None if stats is None else {"files": stats.files, "dirs": stats.dirs, "bytes": stats.bytes}
    return {"tool": TOOL, "version": VERSION, "ok": True, "action": "verify", "distDir": str(dist),
            "entries": len(listed), "modules": modules, "server": server_report, "warnings": [], "error": None}


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

@dataclass
class Options:
    command: str
    iss: Path = DEFAULT_ISS
    manifest: Path = DEFAULT_MANIFEST
    server_dir: Path = DEFAULT_SERVER_DIR
    out: Path | None = None
    input_dir: Path | None = None
    input_archive: Path | None = None
    input_sha256: str | None = None
    dest: Path | None = None
    dist: Path | None = None
    epoch: int = DEFAULT_SOURCE_DATE_EPOCH
    expect_version: str | None = None
    release: bool = False
    pins_file: Path | None = None
    vendor_baseline: Path | None = None
    denylist: tuple[str, ...] = ()
    require_denylist: bool = False
    environ: Mapping[str, str] = field(default_factory=dict)  # source of HELEN_LEAKSCAN_DENYLIST


def _base_report(action: str) -> dict[str, Any]:
    return {"tool": TOOL, "version": VERSION, "ok": True, "action": action, "warnings": [], "error": None}


def _layout_from(opts: Options) -> tuple[dict[str, Any], Layout]:
    doc = read_manifest(opts.manifest)
    ids = [item["id"] for item in doc["wave2OptionalModules"]]
    return doc, load_layout(opts.iss, ids)


def run_layout(opts: Options) -> dict[str, Any]:
    doc, layout = _layout_from(opts)
    report = _base_report("layout")
    report.update(releaseVersion=doc["version"], layout=layout.as_dict())
    return report


def _empty_target(path: Path, label: str) -> bool:
    """Refuse a link or a non-empty folder. Returns True when the folder already existed."""
    if _is_link(path):
        raise TargetError(f"{label} {shown_path(path)} is a link or junction; refused")
    if not os.path.lexists(path):
        return False
    if not path.is_dir():
        raise TargetError(f"{label} {shown_path(path)} is not a folder; refused")
    if any(path.iterdir()):
        raise TargetError(f"{label} {shown_path(path)} is not empty; use a fresh folder so no stale file is released")
    return True


def run_smoke_payload(opts: Options) -> dict[str, Any]:
    """Write clearly marked stand-in files for every path the layout needs (pipeline tests only)."""
    _, layout = _layout_from(opts)
    dest = Path(opts.dest or "").absolute()
    existed = _empty_target(dest, "--dest")
    if not existed:
        dest.mkdir(parents=True)
    written: list[str] = []

    def put(rel: str, text: str) -> None:
        target = dest.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_text(target, text)
        written.append(rel)

    put(SMOKE_MARKER, "Synthetic smoke-test payload written by build_release.py smoke-payload.\n"
                      "Every file is a stand-in. An installer built from it is for pipeline tests only;\n"
                      "build_release.py --release refuses it, so it is never published.\n")
    for rel in layout.required_files:
        comment = "#" if rel.endswith(".py") else "rem"
        put(rel, f"{comment} {SMOKE_STANDIN_TAG} for {rel}\n")
    for folder in layout.stage_dirs:
        if any(rel.startswith(folder + "/") for rel in written):
            continue
        if folder.startswith("modules/"):
            module_id = folder.split("/", 1)[1]
            put(f"{folder}/module.json", json.dumps({"id": module_id, "smokeTest": True}) + "\n")
        else:
            put(f"{folder}/README.txt", f"Smoke-test stand-in for the {folder} payload folder.\n")
    report = _base_report("smoke-payload")
    report.update(dest=str(dest), files=sorted(written))
    return report


def _acquire_lock(out: Path) -> Path:
    """Exclusive build lock beside --out. Created with O_EXCL, so a second build aimed at the same
    --out is refused instead of writing into, or rolling back, the first one's output."""
    lock = out.parent / f".{out.name}{LOCK_SUFFIX}"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise LockedError(f"another build holds the lock {shown_path(lock)} for --out {shown_path(out)}; if no build "
                          "is running, delete that lock file") from exc
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
        handle.write(f"{os.getpid()}\n")
    return lock


def _publish(work: Path, out: Path, names: Sequence[str]) -> None:
    """Move the finished stage/, dist/ and report from the private work folder into --out. --out is
    checked again under the lock; a failure part-way moves everything back. Each move, and each
    move back, rides out the brief refusals a virus scanner or indexer causes (retry_transient).
    A move back that still fails is never hidden: what it could not move stays in --out, nothing
    is deleted, and RecoveryError names every item left behind."""
    existed = _empty_target(out, "--out")
    if not existed:
        out.mkdir()
    moved: list[str] = []
    try:
        for name in names:
            _replace(work / name, out / name)
            moved.append(name)
    except BaseException as exc:
        stuck: list[str] = []
        for name in reversed(moved):
            try:
                _replace(out / name, work / name)
            except OSError as back:
                stuck.append(f"{shown_path(out / name)} ({os_reason(back)})")
        if stuck:
            reason = os_reason(exc) if isinstance(exc, OSError) else exc
            raise RecoveryError(f"publishing into --out failed ({reason}), and moving the published items back also "
                                f"failed, so they were left in place for you to remove by hand: {'; '.join(stuck)}. "
                                f"The work folder {shown_path(work)} is kept as well") from exc
        if not existed:
            try:
                out.rmdir()
            except OSError:
                pass
        raise


def _privacy_config(opts: Options) -> Any:
    sc = scanner()
    try:
        sources = sc.load_denylist_sources(list(opts.denylist), use_env=True, use_default=False,
                                           environ=opts.environ)
        if opts.require_denylist:
            sc.require_active_sources(sources)
    except sc.ConfigError as exc:
        raise PrivacyLeakError(f"privacy leak scan cannot start: {exc}") from exc
    return sc.ScanConfig(tuple(entry for _, parsed in sources for entry in parsed))


def privacy_scan(parts: Sequence[tuple[str, Path]], config: Any,
                 vendor: LoadedBaseline | None = None) -> dict[str, Any]:
    """Run the public leak scanner over every byte of each staged folder (no skipped folders, text
    and binary, UTF-16 strings included). Any finding refuses the build; the message shows rule
    ids and redacted paths only, never the matched text. A vendor baseline applies to the
    "payload" part only, and its downgrades are counted in the result."""
    sc = scanner()
    findings: list[tuple[str, Any]] = []
    files = binary = 0
    vendor_summary: dict[str, Any] | None = None
    for label, folder in parts:
        baseline = vendor.baseline if vendor is not None and label == "payload" else None
        try:
            report = sc.scan_tree(folder, config=config, payload=True, vendor_baseline=baseline)
        except sc.ConfigError as exc:
            raise PrivacyLeakError(f"privacy leak scan cannot run: {exc}") from exc
        files += report.files_scanned
        binary += report.binary_files
        findings.extend((label, finding) for finding in report.findings)
        if report.vendor is not None and vendor is not None:
            vendor_summary = dict(report.vendor.as_dict(), pinned=vendor.pinned,
                                  downgraded=dict(sorted(report.vendor.downgraded.items())))
    if findings:
        shown = sc.path_display_names([f.path for _, f in findings], config)
        listed = [f"{label}/{f.render(False, shown.get(f.path))}" for label, f in findings[:8]]
        more = f" (and {len(findings) - 8} more)" if len(findings) > 8 else ""
        raise PrivacyLeakError(f"privacy leak scan of the staged release found {len(findings)} finding(s); run "
                               "tools/privacy_leak_scan.py --payload on the payload with --show-matches on a private "
                               "machine to see them: " + "; ".join(listed) + more)
    return {"files": files, "binaryFiles": binary, "denylistEntries": len(config.denylist),
            "vendorBaseline": vendor_summary}


def run_build(opts: Options) -> dict[str, Any]:
    if (opts.input_dir is None) == (opts.input_archive is None):
        raise UsageError("build needs exactly one of --input FOLDER or --input-archive ZIP")
    if (opts.input_archive is None) != (opts.input_sha256 is None):
        raise UsageError("--input-archive and --input-sha256 go together")
    if opts.out is None:
        raise UsageError("build needs --out FOLDER")
    doc, layout = _layout_from(opts)
    release = doc["version"]
    if opts.expect_version is not None and opts.expect_version != release:
        raise ManifestError(f"manifest.json version {release!r} does not match the expected release "
                            f"{opts.expect_version!r} (from the version tag); refused")
    pins = load_pins(opts.pins_file) if opts.pins_file is not None else None
    if pins is not None:
        doc = apply_pins(doc, pins)
    vendor = (load_vendor_baseline(opts.vendor_baseline.absolute(), doc, opts.release)
              if opts.vendor_baseline is not None else None)
    privacy = _privacy_config(opts)
    out = opts.out.absolute()
    if not out.name:
        raise UsageError(f"--out {shown_path(out)} must name a folder, not a drive or share root")
    server_dir = opts.server_dir.absolute()
    sources = [server_dir] + ([opts.input_dir.absolute()] if opts.input_dir is not None else [])
    for source in sources:
        if _within(out, source) or _within(source, out):
            raise UsageError(f"--out {shown_path(out)} must not be inside, or contain, the source folder "
                             f"{shown_path(source)}")
    if _is_link(out.parent):
        raise TargetError(f"the folder that holds --out ({shown_path(out.parent)}) is a link or junction; refused")
    out.parent.mkdir(parents=True, exist_ok=True)
    lock = _acquire_lock(out)
    work: Path | None = None
    keep_work = False
    try:
        _empty_target(out, "--out")
        work = Path(tempfile.mkdtemp(prefix=f".{out.name}{WORK_INFIX}", dir=out.parent))
        report = _build_in(work, out, opts, doc, layout, pins, privacy, server_dir, vendor)
        try:
            _publish(work, out, (STAGE_DIRNAME, DIST_DIRNAME, REPORT_NAME))
        except RecoveryError:
            keep_work = True  # a rollback that did not finish: delete nothing
            raise
    finally:
        problems: list[str] = []
        if keep_work:
            problems.append(f"the work folder {shown_path(work)} was kept because the rollback did not finish")
        elif work is not None and os.path.lexists(work):
            try:
                _rmtree(work)
            except OSError as exc:
                problems.append(f"could not remove the work folder {shown_path(work)}: {os_reason(exc)}")
        try:
            lock.unlink()
        except OSError as exc:
            problems.append(f"could not remove the build lock {shown_path(lock)}: {os_reason(exc)}")
        for problem in problems:
            print(f"{TOOL}: warning: {problem}", file=sys.stderr)
    return report


def _build_in(work: Path, out: Path, opts: Options, doc: dict[str, Any], layout: Layout,
              pins: ReleasePins | None, privacy: Any, server_dir: Path,
              vendor: LoadedBaseline | None = None) -> dict[str, Any]:
    """Every build step, inside the private work folder. Returns the report (paths name --out)."""
    release = doc["version"]
    warnings: list[str] = []
    if opts.input_archive is not None:
        payload_root = work / INPUT_DIRNAME
        extract_input_archive(opts.input_archive.absolute(), opts.input_sha256 or "", payload_root)
        payload_kind = "archive"
    else:
        payload_root = opts.input_dir.absolute()
        payload_kind = "folder"

    # One read of the payload into the private stage; every check below reads the staged copy.
    source_tree = collect_tree(payload_root, "payload")
    smoke = any(e.rel == SMOKE_MARKER for e in source_tree.files)
    source_tree.files = [e for e in source_tree.files if e.rel != SMOKE_MARKER]
    stage = work / STAGE_DIRNAME
    copy_tree(source_tree, stage)
    if payload_kind == "archive":
        _rmtree(payload_root)
    tree, _ = check_payload(stage, layout)
    executables: dict[str, Any] = {}
    if opts.release and smoke:
        raise SmokePayloadError(f"the payload holds {SMOKE_MARKER}: a smoke-test payload is never released")
    if opts.release:
        standins = smoke_standins(tree, layout)
        if standins:
            raise SmokePayloadError("required payload files are empty or smoke-test stand-ins, so this payload "
                                    f"is never released: {', '.join(standins)}")
        for rel in layout.required_files:
            if rel.lower().endswith(".exe"):
                executables[rel] = check_pe_executable(stage.joinpath(*rel.split("/")), f"payload file {rel}")
    if smoke:
        payload_kind = "smoke"
        warnings.append("smoke-test payload: the installer and archives are for pipeline tests only")
    runtime_sha256 = check_runtime_pin(stage, doc)
    if vendor is not None and runtime_sha256 is None:
        raise PinsError("--vendor-baseline needs a pinned embeddedPython.sha256, so the baseline only ever applies "
                        "to the verified stock runtime; refused")

    server_source = collect_tree(server_dir, "server bundle")
    server_stage = work / SERVER_STAGE_DIRNAME
    copy_tree(server_source, server_stage)
    server_tree = collect_tree(server_stage, "server bundle")
    present = {e.rel for e in server_tree.files}
    missing = [name for name in SERVER_REQUIRED_FILES if name not in present]
    if missing:
        raise LayoutError(f"server bundle folder {server_dir} is missing {', '.join(missing)}; the Wave 3 bundle "
                          f"needs {', '.join(SERVER_REQUIRED_FILES)}")

    scanned = privacy_scan([("payload", stage), ("server", server_stage)], privacy, vendor)

    dist = work / DIST_DIRNAME
    dist.mkdir()
    limits = module_limits()
    digests: dict[str, str] = {}
    modules: list[dict[str, Any]] = []
    for module_id in layout.module_ids:
        files, dirs = tree.under(f"modules/{module_id}")
        name = MODULE_ARCHIVE.format(id=module_id, version=release)
        path = dist / name
        write_zip(path, files, dirs, opts.epoch)
        count, total = check_zip(path, name, limits)
        if count != len(files) or total != sum(f.size for f in files):
            raise UnsafeInputError(f"{name} holds {count} file(s) and {total} bytes, but the stage holds "
                                   f"{len(files)} file(s); refused")
        digests[module_id] = sha256_file(path)
        modules.append({"id": module_id, "archive": name, "sha256": digests[module_id], "files": count,
                        "bytes": total})

    server_name = SERVER_ARCHIVE.format(version=release)
    server_path = dist / server_name
    prefix = SERVER_PREFIX.format(version=release)
    write_tarball(server_path, prefix, server_tree.files, server_tree.dirs, opts.epoch)
    stats = check_tarball(server_path, prefix, server_name, limits)
    if (stats.files, stats.dirs, stats.bytes) != (len(server_tree.files), len(server_tree.dirs), server_tree.bytes):
        raise UnsafeInputError(f"{server_name} holds {stats.files} file(s) and {stats.dirs} folder(s), but the "
                               f"staged server bundle holds {len(server_tree.files)} and {len(server_tree.dirs)}")

    release_doc = inject_digests(doc, digests)
    v = validator()
    result = v.validate(release_doc, strict_release=opts.release, public=True)
    if result.issues:
        mode = "--strict-release" if opts.release else "default"
        hint = "; pass --pins-file with the release pins" if opts.release and pins is None else ""
        raise ManifestError(f"release manifest fails {mode} validation: {_issues_text(result.issues)}{hint}")
    manifest_data = manifest_bytes(release_doc)
    manifest_findings, _ = scanner().scan_bytes(f"{DIST_DIRNAME}/{MANIFEST_NAME}", manifest_data, privacy)
    if manifest_findings:
        raise PrivacyLeakError(f"privacy leak scan of dist/{MANIFEST_NAME} found {len(manifest_findings)} "
                               "finding(s); refused")
    with open(dist / MANIFEST_NAME, "xb") as handle:
        handle.write(manifest_data)
    _, entries = write_checksums(dist)

    final_dist = out / DIST_DIRNAME
    report = _base_report("build")
    report.update(
        releaseVersion=release, release=opts.release, payload=payload_kind, sourceDateEpoch=opts.epoch,
        stageDir=str(out / STAGE_DIRNAME), distDir=str(final_dist),
        stage={"files": len(tree.files), "bytes": tree.bytes, "excluded": source_tree.excluded,
               "excludedCounts": excluded_counts(source_tree.excluded)},
        executables=executables,
        runtime={"treeSha256": runtime_sha256},
        modules=modules,
        server={"archive": server_name, "sha256": sha256_file(server_path), "files": stats.files,
                "bytes": server_tree.bytes, "excluded": server_source.excluded,
                "excludedCounts": excluded_counts(server_source.excluded)},
        privacyScan=scanned,
        manifest={"path": str(final_dist / MANIFEST_NAME), "sha256": hashlib.sha256(manifest_data).hexdigest(),
                  "placeholders": list(result.placeholders),
                  "pins": None if pins is None else {"sha256": pins.sha256}},
        checksums={"path": str(final_dist / SUMS_NAME), "entries": entries},
        warnings=warnings,
    )
    with open(work / REPORT_NAME, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return report


def run_checksums(opts: Options) -> dict[str, Any]:
    dist = Path(opts.dist or "").absolute()
    path, entries = write_checksums(dist)
    report = _base_report("checksums")
    report.update(distDir=str(dist), path=str(path), entries=entries)
    return report


def run(opts: Options) -> dict[str, Any]:
    if opts.command not in COMMANDS:
        raise UsageError(f"unknown command {opts.command!r}; choose from {', '.join(COMMANDS)}")
    try:
        if opts.command == "layout":
            return run_layout(opts)
        if opts.command == "smoke-payload":
            return run_smoke_payload(opts)
        if opts.command == "build":
            return run_build(opts)
        if opts.command == "checksums":
            return run_checksums(opts)
        return verify_dist(Path(opts.dist or "").absolute())
    except OSError as exc:
        raise IOFailure(f"{os_reason(exc)}") from exc


def failure_report(action: str, exc: BuildError) -> dict[str, Any]:
    return {"tool": TOOL, "version": VERSION, "ok": False, "action": action,
            "error": {"code": exc.code, "message": str(exc)}}


# ---------------------------------------------------------------------------
# Output and CLI
# ---------------------------------------------------------------------------

def render_text(report: dict[str, Any]) -> str:
    if not report["ok"]:
        return f"Helen release build stopped: {report['error']['message']}"
    action = report["action"]
    lines: list[str] = []
    if action == "layout":
        layout = report["layout"]
        lines.append(f"Payload layout from {layout['iss']} (release {report['releaseVersion']})")
        lines.extend(f"  folder   {folder}" for folder in layout["stageDirs"])
        lines.extend(f"  required {rel}" for rel in layout["requiredFiles"])
        lines.extend(f"  packaged {name} (next to the .iss)" for name in layout["localFiles"])
    elif action == "smoke-payload":
        lines.append(f"Smoke-test payload written to {report['dest']} ({len(report['files'])} stand-in files)")
    elif action == "build":
        lines.append(f"Helen release {report['releaseVersion']} built ({report['payload']} payload)")
        lines.append(f"  stage    {report['stageDir']} ({report['stage']['files']} files)")
        for module in report["modules"]:
            lines.append(f"  module   {module['archive']}  {module['sha256']}")
        lines.append(f"  server   {report['server']['archive']}  {report['server']['sha256']}")
        for rel, info in report.get("executables", {}).items():
            lines.append(f"  program  {rel} (PE {info['machine']}, {info['subsystem']})")
        scan = report.get("privacyScan") or {}
        if scan:
            lines.append(f"  privacy  {scan['files']} staged file(s) scanned, no findings "
                         f"({scan['denylistEntries']} denylist rule(s))")
            vendor = scan.get("vendorBaseline")
            if vendor:
                rules = ", ".join(f"{rule}={count}" for rule, count in vendor["downgraded"].items()) or "none"
                lines.append(f"  vendor   {vendor['vendor']} {vendor['version']} baseline sha256 "
                             f"{vendor['baselineSha256']}: {vendor['files_matched']} stock file(s) hash-matched; "
                             f"vendor_baseline_downgraded {vendor['downgraded_total']} ({rules})")
        lines.append(f"  manifest {report['manifest']['path']}")
        if report["manifest"].get("pins"):
            lines.append(f"  pins     sha256 {report['manifest']['pins']['sha256']}")
        lines.append(f"  sums     {report['checksums']['path']} ({report['checksums']['entries']} entries)")
        secrets_left_out = sum(part.get("excludedCounts", {}).get("secret", 0)
                               for part in (report["stage"], report["server"]))
        if secrets_left_out:
            lines.append(f"  left out {secrets_left_out} secret-looking file(s); {REPORT_NAME} lists each one by the "
                         "SHA-256 of its path only")
    elif action == "checksums":
        lines.append(f"{report['path']} lists {report['entries']} file(s)")
    else:
        lines.append(f"{report['distDir']}: {report['entries']} file(s) match {SUMS_NAME}")
    lines.extend(f"  Note: {w}" for w in report["warnings"])
    return "\n".join(lines)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # argparse would exit 2, which means "refused" here
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_ERROR)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="build_release",
                     description="Helen Suite release builder (exit 0 ok, 2 refused, 1 usage or I/O error).")
    parser.add_argument("command", choices=COMMANDS, help="What to do.")
    parser.add_argument("--iss", type=Path, default=DEFAULT_ISS, help="Inno Setup script (default: helen-suite.iss).")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST,
                        help="Release manifest (default: manifest.json in the repository).")
    parser.add_argument("--server-dir", type=Path, default=DEFAULT_SERVER_DIR,
                        help="Wave 3 server bundle folder (default: server/ in the repository).")
    parser.add_argument("--input", dest="input_dir", type=Path, help="build: payload folder in the stage layout.")
    parser.add_argument("--input-archive", type=Path, help="build: payload zip, verified before it is opened.")
    parser.add_argument("--input-sha256", metavar="HEX", help="build: expected SHA-256 of --input-archive.")
    parser.add_argument("--out", type=Path, help="build: new or empty output folder.")
    parser.add_argument("--dest", type=Path, help="smoke-payload: new or empty folder for the stand-in payload.")
    parser.add_argument("--dist", type=Path, help="checksums/verify: the dist folder of a build.")
    parser.add_argument("--source-date-epoch", type=int, metavar="SECONDS",
                        help="Timestamp for every archive entry (default: SOURCE_DATE_EPOCH or 1980-01-01).")
    parser.add_argument("--expect-version", metavar="X.Y.Z", help="build: refuse unless manifest.json has this version.")
    parser.add_argument("--release", action="store_true",
                        help="build: release gate (strict manifest rules, smoke payload refused, PE check).")
    parser.add_argument("--pins-file", type=Path, metavar="JSON",
                        help=f"build: release pins ({PINS_SCHEMA}) with the embedded Python SHA-256 and the "
                             "pinned commits, written into dist/manifest.json.")
    parser.add_argument("--vendor-baseline", type=Path, metavar="JSON",
                        help="build: helen.vendor-baseline/1 file for the stock embedded runtime; must match "
                             "runtime.embeddedPython.baselineSha256 when pinned (required with --release).")
    parser.add_argument("--denylist", action="append", metavar="FILE",
                        help="build: extra privacy denylist file for the staged-payload scan (repeatable). "
                             "HELEN_LEAKSCAN_DENYLIST and HELEN_LEAKSCAN_DENYLIST_FILE are read too.")
    parser.add_argument("--require-denylist", action="store_true",
                        help="build: refuse unless every denylist source supplies at least one rule.")
    parser.add_argument("--json", action="store_true", help="Print a JSON report on stdout.")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return parser


def _epoch(value: int | None, env: Mapping[str, str]) -> int:
    if value is None:
        raw = env.get("SOURCE_DATE_EPOCH", "").strip()
        if not raw:
            return DEFAULT_SOURCE_DATE_EPOCH
        if not raw.isdigit():
            raise UsageError("SOURCE_DATE_EPOCH must be a whole number of seconds")
        value = int(raw)
    if not 0 <= value <= MAX_SOURCE_DATE_EPOCH:
        raise UsageError(f"source date epoch must be between 0 and {MAX_SOURCE_DATE_EPOCH}")
    return value


def _check_command_options(args: argparse.Namespace) -> None:
    allowed = {
        "layout": set(),
        "smoke-payload": {"dest"},
        "build": {"input_dir", "input_archive", "input_sha256", "out", "source_date_epoch", "expect_version",
                  "release", "pins_file", "vendor_baseline", "denylist", "require_denylist"},
        "checksums": {"dist"},
        "verify": {"dist"},
    }[args.command]
    for name in ("input_dir", "input_archive", "input_sha256", "out", "dest", "dist", "source_date_epoch",
                 "expect_version", "release", "pins_file", "vendor_baseline", "denylist", "require_denylist"):
        if getattr(args, name) not in (None, False) and name not in allowed:
            raise UsageError(f"{args.command} does not take --{name.replace('_', '-').replace('input-dir', 'input')}")
    if args.command == "smoke-payload" and args.dest is None:
        raise UsageError("smoke-payload needs --dest FOLDER")
    if args.command in ("checksums", "verify") and args.dist is None:
        raise UsageError(f"{args.command} needs --dist FOLDER")


def main(argv: Sequence[str] | None = None, *, env: Mapping[str, str] | None = None) -> int:
    _utf8_stdio()
    args = build_parser().parse_args(argv)
    environ: Mapping[str, str] = os.environ if env is None else env
    code = EXIT_OK
    try:
        _check_command_options(args)
        opts = Options(command=args.command, iss=args.iss, manifest=args.manifest, server_dir=args.server_dir,
                       out=args.out, input_dir=args.input_dir, input_archive=args.input_archive,
                       input_sha256=args.input_sha256, dest=args.dest, dist=args.dist,
                       epoch=(_epoch(args.source_date_epoch, environ) if args.command == "build"
                              else DEFAULT_SOURCE_DATE_EPOCH),
                       expect_version=args.expect_version, release=args.release, pins_file=args.pins_file,
                       vendor_baseline=args.vendor_baseline,
                       denylist=tuple(args.denylist or ()), require_denylist=args.require_denylist,
                       environ=dict(environ))
        report = run(opts)
    except BuildError as exc:
        report = failure_report(args.command, exc)
        code = exc.exit_code
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report), file=sys.stdout if report["ok"] else sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
