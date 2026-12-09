#!/usr/bin/env python3
r"""Helen Suite Wave 2 Optional Module Manager.

Standard library only. Runs under the embedded runtime in isolated mode:

    python -I -B module_manager.py list
    python -I -B module_manager.py status [--module ID]
    python -I -B module_manager.py install --module ID --archive FILE.zip [--sha256 HEX]
    python -I -B module_manager.py upgrade --module ID --archive FILE.zip [--sha256 HEX]
    python -I -B module_manager.py remove --module ID
    python -I -B module_manager.py register-bundled [--module ID]
    python -I -B module_manager.py remove-all

Common options: --install-root DIR (default %LOCALAPPDATA%\Helen\Suite), --manifest FILE (default
<install root>\manifest.json), --dry-run (validate everything and print the plan; write nothing)
and --json.

register-bundled records a module folder that Helen-Suite-Setup.exe copied (a ticked Wave 2
component) in installed-modules.json: the release archive digest from the manifest, plus the file
tree the setup program placed, so status reports it as installed and checks its integrity. The
setup program runs it once per ticked module. A manifest without a real digest for the module
leaves the folder untracked. A folder is adopted only when Helen already owns it: it is tracked
already, or it holds the .helen-owned marker the setup program writes into a module folder it
creates (before it copies a file). A folder that was there before setup ran (it may hold the
user's own files) is never adopted, so remove-all can never delete it. remove-all is what the
uninstaller runs: it removes every module the state file tracks (also modules added later with
this tool, and modules a newer manifest no longer lists) and this tool's own leftover work
folders that are safe to delete. An .old- or .removing- folder that may hold the only copy of a
module, and any work folder this tool cannot identify, is kept and reported. Folders it does not
track are left alone. A module folder it keeps because the user's own files are in it loses its
.helen-owned marker, so a later setup can never adopt those files as Helen's. remove-all judges
every folder again after it takes the state lock, and acts only on that second judgement.

Only the optional modules listed in manifest.json wave2OptionalModules are installed. A module the
state file still tracks after a newer manifest retired it can still be removed. Wave 1 Core
component ids and Core folder names are refused outright. Nothing outside
<install root>\modules\<module id> and <install root>\State\installed-modules.json (plus its .bak
copy and the installed-modules.lock file) is ever written, moved or deleted, so the launcher,
operating layer, MnemonicVault, GutLayer, runtime and the user's vaults under State stay exactly as
they were.

Safety rules:
  * The archive's SHA-256 must equal the expected digest (64 lower-case hex characters) before a
    single byte of it is unpacked. The expected digest comes from --sha256 or from the manifest
    entry. A placeholder or missing manifest digest is refused unless --sha256 supplies the digest
    explicitly; verification itself can never be switched off. When both are real they must agree.
  * Zip entries that are absolute, carry a drive prefix, climb out with '..', are links, are
    encrypted, repeat (case-insensitively) or use names Windows cannot store are refused.
  * The archive is copied (and hashed again) into a staging folder beside the target, unpacked
    there and swapped in with renames. installed-modules.json is copied to installed-modules.json.bak
    and then replaced atomically. A failure part-way through restores the previous module folder,
    the state file and its backup.
  * A malformed installed-modules.json stops every command before anything is written, and a new
    state file larger than the size this tool reads back is refused before it is written.
  * Every command that writes holds an exclusive cross-process lock on
    State\installed-modules.lock (msvcrt.locking on Windows, fcntl.flock elsewhere) from the
    moment it reloads the state file until its commit or rollback has finished. A second module
    manager waits a few seconds and then stops without changing anything.
  * The install root, State and modules folders, the module folder and the state and lock files
    must not be symbolic links, junctions or other reparse points.
  * An upgrade with the archive that is already installed still checks the module's file tree; a
    module whose files no longer match the recorded tree is reinstalled from the archive.
  * A virus scanner or the search indexer can hold a freshly written file for a moment. Windows
    then refuses the rename or delete with "access denied" or "sharing violation"; only those
    two errors are retried briefly. Every other error stops the command at once.

Exit codes (the same convention as first_run_wizard.py and the tools/ checkers):
  0  success
  2  refused (validation, checksum or safety); nothing was changed
  1  usage or I/O error (every change was rolled back)
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
import errno
import hashlib
import hmac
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
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

if os.name == "nt":
    import msvcrt
else:
    import fcntl

TOOL = "helen-module-manager"
VERSION = "0.1.0"
EXIT_OK = 0
EXIT_ERROR = 1  # usage or I/O error
EXIT_REFUSED = 2  # validation, checksum or safety refusal

COMMANDS = ("list", "status", "install", "upgrade", "remove", "register-bundled", "remove-all")
MANIFEST_SCHEMA = "helen.installer.manifest/1"
STATE_SCHEMA = "helen.installed-modules/1"
MANIFEST_FILENAME = "manifest.json"
STATE_DIRNAME = "State"
STATE_FILENAME = "installed-modules.json"
LOCK_FILENAME = "installed-modules.lock"
MODULES_DIRNAME = "modules"
DIGEST_PLACEHOLDER = "REPLACE_IN_CI"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

MAX_MANIFEST_BYTES = 1024 * 1024
MAX_STATE_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024
MAX_UNPACKED_BYTES = 4 * 1024 * 1024 * 1024
MAX_ENTRIES = 20000
CHUNK_BYTES = 1 << 20

# Windows refuses a rename or delete for a moment while another program (virus scanner, search
# indexer, backup agent) has the file open. Only these two codes are retried, only on Windows.
TRANSIENT_WINERRORS = (5, 32)  # ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
RETRY_ATTEMPTS = 8
RETRY_FIRST_DELAY = 0.01  # seconds; doubles after each refusal
RETRY_MAX_DELAY = 0.25  # worst case about 0.8 s in total before the error is raised
_ON_WINDOWS = os.name == "nt"
_sleep = time.sleep

# How long a writing command waits for another module manager to release the state lock.
LOCK_ATTEMPTS = 50
LOCK_DELAY = 0.1  # seconds between attempts; about 5 s in total
_LOCK_BUSY_ERRNOS = frozenset({errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK,
                               getattr(errno, "EDEADLOCK", errno.EDEADLK), errno.EDEADLK})

# Wave 1 Core ids that are protected even if a manifest forgets to list them.
REQUIRED_CORE_IDS = ("desktop-launcher", "operating-layer", "mnemonic-vault", "gut-layer")
# Top-level folders of an install (layout contract shared with helen-suite.iss and the First-Run
# Wizard). A module id may never name one of them.
CORE_FOLDERS = ("launcher", "ui", "operating-layer", "mnemonic-vault", "gut-layer", "runtime", "wizard",
                "uninstall", "logs", "cache", STATE_DIRNAME, MODULES_DIRNAME)
# Prefixes of the temporary sibling folders this tool creates inside <install root>\modules.
WORK_PREFIXES = (".staging-", ".old-", ".failed-", ".removing-")
# Written by helen-suite.iss into a module folder it creates, before any file is copied into it.
# register-bundled adopts an untracked folder only when this marker is a plain file in it.
OWNER_MARKER = ".helen-owned"

STATE_ENTRY_KEYS = ("sha256", "treeSha256", "files", "bytes", "releaseVersion", "installedAt", "action")
# The files under a module folder that Helen put there (sorted relative paths). Uninstall deletes
# only these; any other file in the folder is the user's and stays. An entry written before this
# key existed is trusted only while its folder still matches its recorded tree.
INVENTORY_KEY = "inventory"
# "bundled": copied by Helen-Suite-Setup.exe and recorded with register-bundled.
STATE_ACTIONS = ("install", "upgrade", "bundled")

_ID_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# Work folder names this tool creates: <prefix><module id>-<12 hex characters>.
_WORK_NAME_RE = re.compile(r"\.(?P<kind>staging|old|failed|removing)-(?P<id>[a-z0-9]+(?:-[a-z0-9]+)*)-[0-9a-f]{12}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_STAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_MAX_ID_LENGTH = 64
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}
)
_BAD_NAME_CHARS = frozenset('<>:"|?*')


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class ModuleError(Exception):
    """Base error. Nothing was left half-written."""

    code = "failed"
    exit_code = EXIT_ERROR


class UsageError(ModuleError):
    code = "usage"


class IOFailure(ModuleError):
    code = "io"


class RefusedError(ModuleError):
    code = "refused"
    exit_code = EXIT_REFUSED


class ManifestError(RefusedError):
    code = "manifest"


class StateError(RefusedError):
    code = "state"


class CoreProtectedError(RefusedError):
    code = "core-protected"


class UnknownModuleError(RefusedError):
    code = "unknown-module"


class ChecksumError(RefusedError):
    code = "checksum"


class ArchiveError(RefusedError):
    code = "unsafe-archive"


class TargetError(RefusedError):
    code = "unsafe-target"


class ConflictError(RefusedError):
    code = "conflict"


class LockedError(RefusedError):
    code = "locked"


class NotOwnedError(RefusedError):
    code = "not-owned"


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


def default_install_root(env: Mapping[str, str]) -> Path:
    """%LOCALAPPDATA%\\Helen\\Suite on Windows (never %LOCALAPPDATA%\\Helen itself, whose Launcher
    folder a standalone Helen Launcher install may own); ${XDG_STATE_HOME:-~/.local/state}/helen
    elsewhere."""
    if os.name == "nt":
        base = _getenv(env, "LOCALAPPDATA")
        if not base:
            raise UsageError("LOCALAPPDATA is not set; pass --install-root with an absolute local folder")
        return Path(base) / "Helen" / "Suite"
    base = _getenv(env, "XDG_STATE_HOME")
    if not base:
        home = _getenv(env, "HOME")
        base = str((Path(home) if home else Path.home()) / ".local" / "state")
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


def _within(child: str, root: str) -> bool:
    try:
        child_n = os.path.normcase(os.path.normpath(child))
        root_n = os.path.normcase(os.path.normpath(root))
        return child_n != root_n and os.path.commonpath([child_n, root_n]) == root_n
    except ValueError:
        return False


def _is_link(path: Path) -> bool:
    """True for symbolic links and for Windows junctions or other reparse points."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def check_install_folders(root: Path) -> None:
    """Refuse an install root, State folder or modules folder that is a link, a junction or a file.
    Every state and module write goes through these three folders, so none of them may redirect
    it somewhere else."""
    for folder, label in ((root, "install folder"), (root / STATE_DIRNAME, "State folder"),
                          (root / MODULES_DIRNAME, "modules folder")):
        if _is_link(folder):
            raise TargetError(f"{label} {folder} is a symbolic link or junction; refused")
        if os.path.lexists(folder) and not folder.is_dir():
            raise TargetError(f"{label} {folder} is not a folder; refused")


def _try_lock(fd: int) -> bool:
    """Take the exclusive lock on fd without waiting. False while another process holds it."""
    try:
        if os.name == "nt":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in _LOCK_BUSY_ERRNOS:
            return False
        raise
    return True


def _unlock(fd: int) -> None:
    if os.name == "nt":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def state_lock(root: Path) -> Iterator[Path]:
    """Hold the exclusive cross-process lock on installed-modules.lock in the State folder.

    The lock file is kept between runs: deleting it while another process waits on it would let
    two processes lock two different files."""
    check_install_folders(root)
    state_dir = root / STATE_DIRNAME
    state_dir.mkdir(exist_ok=True)
    path = state_dir / LOCK_FILENAME
    if _is_link(path):
        raise TargetError(f"{path} is a symbolic link or junction; refused")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        for attempt in range(LOCK_ATTEMPTS):
            if _try_lock(fd):
                break
            if attempt + 1 < LOCK_ATTEMPTS:
                _sleep(LOCK_DELAY)
        else:
            raise LockedError(f"another Helen module manager is changing modules under {root} (lock {path}); "
                              "nothing was changed. Run the command again when it has finished")
        try:
            yield path
        finally:
            _unlock(fd)
    finally:
        os.close(fd)


def _is_core_name(value: str) -> bool:
    folded = value.casefold()
    return folded in {c.casefold() for c in (*REQUIRED_CORE_IDS, *CORE_FOLDERS)}


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= _MAX_ID_LENGTH and bool(_ID_RE.fullmatch(value))


def utc_stamp() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def parse_json_object(data: bytes, label: str, error: type[ModuleError]) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_no_duplicate_keys,
                           parse_constant=_reject_constant, parse_float=_finite_float)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise error(f"{label} is not valid JSON ({exc})") from exc
    if not isinstance(value, dict):
        raise error(f"{label} must contain a JSON object")
    return value


def _read_limited(path: Path, limit: int, label: str, too_big: type[ModuleError]) -> bytes:
    try:
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
    except FileNotFoundError as exc:
        raise IOFailure(f"{label} not found: {path}") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read {label} {path}: {exc.strerror or exc}") from exc
    if len(data) > limit:
        raise too_big(f"{label} {path} is larger than {limit} bytes; refused")
    return data


def check_digest(value: Any, label: str, error: type[ModuleError] = ChecksumError) -> str:
    """Return a real SHA-256 digest or raise. Placeholders and filler values never pass."""
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise error(f"{label} must be exactly 64 lower-case hexadecimal characters")
    if value == EMPTY_SHA256 or len(set(value)) == 1:
        raise error(f"{label} is a filler value or the digest of empty input, not a real archive digest")
    return value


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ModuleSpec:
    id: str
    name: str
    default_selected: bool
    sha256: str | None  # a real digest, or None when the manifest holds a placeholder or nothing
    digest_note: str  # "pinned", "placeholder" or "missing"


@dataclass(frozen=True)
class Catalog:
    path: Path
    release_version: str | None
    core_ids: frozenset[str]
    modules: dict[str, ModuleSpec]  # manifest order

    def is_core(self, value: str) -> bool:
        folded = value.casefold()
        return _is_core_name(value) or folded in {c.casefold() for c in self.core_ids}


def load_catalog(path: Path) -> Catalog:
    data = _read_limited(path, MAX_MANIFEST_BYTES, "manifest", ManifestError)
    label = f"manifest {path}"
    doc = parse_json_object(data, label, ManifestError)
    if doc.get("schema") != MANIFEST_SCHEMA:
        raise ManifestError(f"{label}: schema must be {MANIFEST_SCHEMA!r}")
    release = doc.get("version")
    if release is not None and not (isinstance(release, str) and release.strip()):
        raise ManifestError(f"{label}: version must be a non-empty string")

    core = doc.get("wave1Core")
    if not isinstance(core, dict) or not isinstance(core.get("components"), list):
        raise ManifestError(f"{label}: wave1Core.components must be an array")
    core_ids = set(REQUIRED_CORE_IDS)
    for index, item in enumerate(core["components"]):
        if not isinstance(item, dict) or not _valid_id(item.get("id")):
            raise ManifestError(f"{label}: wave1Core.components[{index}].id must be a lower-case id")
        core_ids.add(item["id"])

    raw_modules = doc.get("wave2OptionalModules")
    if not isinstance(raw_modules, list) or not raw_modules:
        raise ManifestError(f"{label}: wave2OptionalModules must be a non-empty array")
    folded_core = {c.casefold() for c in core_ids}
    modules: dict[str, ModuleSpec] = {}
    for index, item in enumerate(raw_modules):
        where = f"{label}: wave2OptionalModules[{index}]"
        if not isinstance(item, dict):
            raise ManifestError(f"{where} must be an object")
        module_id = item.get("id")
        if not _valid_id(module_id):
            raise ManifestError(f"{where}.id must be a lower-case id such as 'cad-bridge'")
        if module_id in modules:
            raise ManifestError(f"{where}.id {module_id!r} is listed twice")
        if module_id.casefold() in folded_core or _is_core_name(module_id):
            raise ManifestError(f"{where}.id {module_id!r} collides with Wave 1 Core; refused")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ManifestError(f"{where}.name must be a non-empty string")
        default_selected = item.get("defaultSelected", False)
        if not isinstance(default_selected, bool):
            raise ManifestError(f"{where}.defaultSelected must be true or false")
        if "sha256" not in item:
            digest, note = None, "missing"
        elif item["sha256"] == DIGEST_PLACEHOLDER:
            digest, note = None, "placeholder"
        else:
            digest, note = check_digest(item["sha256"], f"{where}.sha256", ManifestError), "pinned"
        modules[module_id] = ModuleSpec(module_id, name, default_selected, digest, note)
    return Catalog(path, release, frozenset(core_ids), modules)


def resolve_module(catalog: Catalog, module_id: str, tracked: Mapping[str, Any] | None = None) -> ModuleSpec:
    """The manifest entry for module_id. With tracked (the state file's modules), a module a newer
    manifest no longer lists but the state file still tracks resolves to a retired entry, so it
    can be inspected and removed; it can never be installed."""
    if catalog.is_core(module_id):
        raise CoreProtectedError(f"{module_id!r} is part of Wave 1 Core; the module manager never installs, "
                                 "upgrades or removes Wave 1 Core")
    if _valid_id(module_id) and module_id in catalog.modules:
        return catalog.modules[module_id]
    if tracked is not None and _valid_id(module_id) and module_id in tracked:
        return ModuleSpec(module_id, module_id, False, None, "retired")
    choices = ", ".join(catalog.modules)
    raise UnknownModuleError(f"{module_id!r} is not an optional module in {catalog.path}; choose from {choices}")


def expected_digest(spec: ModuleSpec, given: str | None) -> str:
    """Pick the digest the archive must match. Never returns a placeholder."""
    if given is not None:
        digest = check_digest(given, "--sha256")
        if spec.sha256 is not None and not hmac.compare_digest(digest, spec.sha256):
            raise ChecksumError(f"--sha256 {digest} disagrees with the manifest digest {spec.sha256} for "
                                f"{spec.id!r}; refused")
        return digest
    if spec.sha256 is None:
        raise ChecksumError(f"the manifest has no real SHA-256 for {spec.id!r} ({spec.digest_note}); pass the "
                            "published digest with --sha256")
    return spec.sha256


# ---------------------------------------------------------------------------
# State file
# ---------------------------------------------------------------------------

@dataclass
class State:
    path: Path
    raw: bytes | None
    modules: dict[str, dict[str, Any]]


def _state_problem(path: Path, detail: str) -> StateError:
    return StateError(f"{path} {detail}; nothing was changed. Fix the file or move it aside, then run the "
                      "command again")


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def load_state(path: Path, catalog: Catalog) -> State:
    if _is_link(path):
        raise _state_problem(path, "is a link")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return State(path, None, {})
    except OSError as exc:
        raise IOFailure(f"cannot read {path}: {exc.strerror or exc}") from exc
    if len(raw) > MAX_STATE_BYTES:
        raise _state_problem(path, f"is larger than {MAX_STATE_BYTES} bytes")
    try:
        doc = parse_json_object(raw, "it", StateError)
    except StateError as exc:
        raise _state_problem(path, f"is malformed: {exc}") from exc
    if set(doc) != {"schema", "modules"}:
        raise _state_problem(path, "must hold exactly the keys 'schema' and 'modules'")
    if doc["schema"] != STATE_SCHEMA:
        raise _state_problem(path, f"has schema {doc['schema']!r}, expected {STATE_SCHEMA!r}")
    modules = doc["modules"]
    if not isinstance(modules, dict):
        raise _state_problem(path, "'modules' must be an object")
    for module_id, entry in modules.items():
        where = f"entry {module_id!r}"
        if not _valid_id(module_id):
            raise _state_problem(path, f"{where} is not a valid module id")
        if catalog.is_core(module_id):
            raise _state_problem(path, f"{where} names a Wave 1 Core component")
        if not isinstance(entry, dict) or set(entry) - {INVENTORY_KEY} != set(STATE_ENTRY_KEYS):
            raise _state_problem(path, f"{where} must hold exactly {', '.join(STATE_ENTRY_KEYS)}, and may hold "
                                       f"{INVENTORY_KEY}")
        if INVENTORY_KEY in entry:
            inventory = entry[INVENTORY_KEY]
            if not isinstance(inventory, list) or not all(isinstance(rel, str) for rel in inventory) \
                    or inventory != sorted(set(inventory)):
                raise _state_problem(path, f"{where}: {INVENTORY_KEY} must be a sorted list of unique file paths")
            try:
                if any(safe_member_name(rel) != rel for rel in inventory):
                    raise _state_problem(path, f"{where}: {INVENTORY_KEY} paths must be plain relative paths")
            except ArchiveError as exc:
                raise _state_problem(path, f"{where}: {INVENTORY_KEY}: {exc}") from exc
        try:
            check_digest(entry["sha256"], "sha256", StateError)
            check_digest(entry["treeSha256"], "treeSha256", StateError)
        except StateError as exc:
            raise _state_problem(path, f"{where}: {exc}") from exc
        if not _count(entry["files"]) or not _count(entry["bytes"]):
            raise _state_problem(path, f"{where}: files and bytes must be whole numbers of zero or more")
        release = entry["releaseVersion"]
        if release is not None and not (isinstance(release, str) and release.strip()):
            raise _state_problem(path, f"{where}: releaseVersion must be a string or null")
        if not isinstance(entry["installedAt"], str) or not _STAMP_RE.fullmatch(entry["installedAt"]):
            raise _state_problem(path, f"{where}: installedAt must be a UTC time such as 2026-01-31T12:00:00Z")
        if entry["action"] not in STATE_ACTIONS:
            raise _state_problem(path, f"{where}: action must be one of {', '.join(STATE_ACTIONS)}")
    return State(path, raw, dict(modules))


def state_bytes(modules: Mapping[str, dict[str, Any]]) -> bytes:
    doc = {"schema": STATE_SCHEMA, "modules": {key: modules[key] for key in sorted(modules)}}
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# File operations and the rollback transaction
# ---------------------------------------------------------------------------

def read_bytes_or_none(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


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


def _replace(src: Path | str, dst: Path | str) -> None:
    """Rename in one step on the same volume, retrying only the transient Windows refusals."""
    retry_transient(os.replace, src, dst)


def atomic_write(path: Path, data: bytes) -> None:
    """Write next to the target, flush to disk, then replace in one step."""
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".helen-tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _replace(tmp, path)
    except BaseException:
        try:
            retry_transient(os.unlink, tmp)
        except OSError:
            pass
        raise


def _restore(path: Path, data: bytes | None) -> None:
    if data is None:
        try:
            retry_transient(os.unlink, path)
        except FileNotFoundError:
            pass
    else:
        atomic_write(path, data)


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
            retry_transient(func, target)
        except OSError:
            raise exc from None

    shutil.rmtree(path, onexc=retry_writable)


def _rmtree_quiet(path: Path) -> str | None:
    """Remove a work folder; return a problem description instead of raising."""
    if not os.path.lexists(path):
        return None
    try:
        _rmtree(path)
    except OSError as exc:
        return f"could not delete {path}: {exc.strerror or exc}"
    return None


def _rmdir_if_empty(path: Path) -> None:
    try:
        retry_transient(os.rmdir, path)
    except OSError:
        pass


class Transaction:
    """Records an undo step for every change; rollback() reverses them, newest first."""

    def __init__(self) -> None:
        self._undo: list[Callable[[], None]] = []
        self._on_commit: list[Callable[[], None]] = []

    def undo(self, action: Callable[[], None]) -> None:
        self._undo.append(action)

    def on_commit(self, action: Callable[[], None]) -> None:
        self._on_commit.append(action)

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

    def rollback(self) -> list[str]:
        problems: list[str] = []
        for action in reversed(self._undo):
            try:
                action()
            except OSError as exc:
                problems.append(str(exc))
        self._undo.clear()
        self._on_commit.clear()
        return problems

    def commit(self) -> list[str]:
        problems: list[str] = []
        for action in self._on_commit:
            try:
                action()
            except OSError as exc:
                problems.append(str(exc))
        self._undo.clear()
        self._on_commit.clear()
        return problems


def write_state(txn: Transaction, state: State, modules: Mapping[str, dict[str, Any]]) -> None:
    """Back up the current state file to <name>.bak, then replace it atomically. A new state file
    that load_state could not read back (larger than MAX_STATE_BYTES) is refused before the
    backup or the state file is touched, so status, upgrade and remove-all keep working."""
    path = state.path
    data = state_bytes(modules)
    if len(data) > MAX_STATE_BYTES:
        raise StateError(f"the new {path.name} would be {len(data)} bytes, more than the {MAX_STATE_BYTES}-byte "
                         "limit the module manager reads back; refused before the state file was written")
    txn.mkdirs(path.parent)
    if read_bytes_or_none(path) != state.raw:
        raise StateError(f"{path} changed while the module manager was running")
    if state.raw is not None:
        backup = path.with_name(path.name + ".bak")
        previous_backup = read_bytes_or_none(backup)
        atomic_write(backup, state.raw)
        txn.undo(lambda: _restore(backup, previous_backup))
    atomic_write(path, data)
    txn.undo(lambda: _restore(path, state.raw))


def swap_in(txn: Transaction, payload: Path, final: Path, tag: str) -> None:
    """Move the staged payload into place; keep the previous folder until commit."""
    old = final.with_name(f".old-{final.name}-{tag}")
    if os.path.lexists(final):
        _replace(final, old)
        txn.undo(lambda: _replace(old, final))
        txn.on_commit(lambda: _rmtree(old))
    _replace(payload, final)

    def undo_new() -> None:
        failed = final.with_name(f".failed-{final.name}-{tag}")
        _replace(final, failed)
        _rmtree(failed)

    txn.undo(undo_new)


# ---------------------------------------------------------------------------
# Archives
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Member:
    info: zipfile.ZipInfo
    rel: str
    is_dir: bool


@dataclass(frozen=True)
class ArchivePlan:
    members: tuple[Member, ...]
    files: int
    bytes: int


def check_archive_path(raw: str | os.PathLike[str]) -> Path:
    text = os.fspath(raw).strip()
    if not text or "\x00" in text:
        raise UsageError("--archive is empty or invalid")
    path = Path(text)
    try:
        info = path.stat()
    except FileNotFoundError as exc:
        raise IOFailure(f"archive not found: {path}") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read archive {path}: {exc.strerror or exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise IOFailure(f"archive is not a file: {path}")
    if info.st_size > MAX_ARCHIVE_BYTES:
        raise ArchiveError(f"archive is larger than {MAX_ARCHIVE_BYTES} bytes; refused")
    return path


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK_BYTES):
            size += len(chunk)
            if size > MAX_ARCHIVE_BYTES:
                raise ArchiveError(f"archive is larger than {MAX_ARCHIVE_BYTES} bytes; refused")
            digest.update(chunk)
    return digest.hexdigest()


def verify_archive(path: Path, expected: str) -> None:
    """Hash the archive read-only. A mismatch is refused before anything is written."""
    try:
        actual = hash_file(path)
    except OSError as exc:
        raise IOFailure(f"cannot read archive {path}: {exc.strerror or exc}") from exc
    if not hmac.compare_digest(actual, expected):
        raise ChecksumError(f"archive SHA-256 mismatch for {path} (expected {expected}, got {actual}); refused "
                            "before unpacking; nothing was written")


def copy_verified(src: Path, dst: Path, expected: str) -> None:
    """Copy the archive into staging, hashing the bytes that were actually copied."""
    digest = hashlib.sha256()
    size = 0
    with open(src, "rb") as source, open(dst, "xb") as target:
        while chunk := source.read(CHUNK_BYTES):
            size += len(chunk)
            if size > MAX_ARCHIVE_BYTES:
                raise ArchiveError(f"archive is larger than {MAX_ARCHIVE_BYTES} bytes; refused")
            digest.update(chunk)
            target.write(chunk)
        target.flush()
        os.fsync(target.fileno())
    if not hmac.compare_digest(digest.hexdigest(), expected):
        raise ChecksumError(f"archive {src} changed after it was verified; refused")


def safe_member_name(name: str) -> str:
    """Normalise one zip entry name or refuse it (absolute, traversal, device or stream names)."""
    if not name or "\x00" in name:
        raise ArchiveError("archive has an empty or invalid entry name")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        raise ArchiveError(f"archive entry uses an absolute path: {name!r}")
    parts = normalized.rstrip("/").split("/")
    if len(parts[0]) >= 2 and parts[0][1] == ":":
        raise ArchiveError(f"archive entry uses a drive prefix: {name!r}")
    for part in parts:
        if part == "..":
            raise ArchiveError(f"archive entry escapes the module folder (path traversal): {name!r}")
        if part in ("", "."):
            raise ArchiveError(f"archive entry has an empty path segment: {name!r}")
        if any(ch in _BAD_NAME_CHARS or ord(ch) < 0x20 for ch in part):
            raise ArchiveError(f"archive entry has characters Windows cannot store: {name!r}")
        if part != part.rstrip(" .") or part.split(".")[0].lower() in _WINDOWS_RESERVED_NAMES:
            raise ArchiveError(f"archive entry uses a reserved Windows name: {name!r}")
    return "/".join(parts)


def inspect_archive(path: Path) -> ArchivePlan:
    """Check every entry without unpacking anything."""
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, ValueError, EOFError) as exc:
        raise ArchiveError(f"archive is not a valid zip file ({exc})") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read archive {path}: {exc.strerror or exc}") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ArchiveError(f"archive has more than {MAX_ENTRIES} entries; refused")
        members: list[Member] = []
        seen: set[str] = set()
        files: set[str] = set()
        parents: set[str] = set()
        total = 0
        for info in infos:
            rel = safe_member_name(info.filename)
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ArchiveError(f"archive entry is a symbolic link: {info.filename!r}")
            if info.flag_bits & 0x1:
                raise ArchiveError(f"archive entry is encrypted: {info.filename!r}")
            key = unicodedata.normalize("NFC", rel).casefold()
            if key in seen:
                raise ArchiveError(f"archive has a duplicate entry: {info.filename!r}")
            seen.add(key)
            segments = key.split("/")
            parents.update("/".join(segments[:i]) for i in range(1, len(segments)))
            is_dir = info.filename.replace("\\", "/").endswith("/")
            if is_dir:
                parents.add(key)
            else:
                files.add(key)
                total += info.file_size
                if total > MAX_UNPACKED_BYTES:
                    raise ArchiveError(f"archive unpacks to more than {MAX_UNPACKED_BYTES} bytes; refused")
            members.append(Member(info, rel, is_dir))
        if files & parents:
            raise ArchiveError("archive uses one name for both a file and a folder; refused")
        if not files:
            raise ArchiveError("archive holds no files; refused")
    return ArchivePlan(tuple(members), len(files), total)


def _extract_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, target: Path) -> None:
    remaining = info.file_size
    with archive.open(info) as source, open(target, "xb") as sink:
        while True:
            chunk = source.read(min(CHUNK_BYTES, remaining + 1))
            if not chunk:
                break
            remaining -= len(chunk)
            if remaining < 0:
                raise ArchiveError(f"archive entry is larger than declared: {info.filename!r}")
            sink.write(chunk)
    if remaining:
        raise ArchiveError(f"archive entry is shorter than declared: {info.filename!r}")


def extract_archive(path: Path, plan: ArchivePlan, dest: Path) -> None:
    dest.mkdir()
    root = dest.resolve()
    try:
        with zipfile.ZipFile(path) as archive:
            for member in plan.members:
                target = dest.joinpath(*member.rel.split("/"))
                if not _within(str(target.resolve()), str(root)):
                    raise ArchiveError(f"archive entry escapes the module folder: {member.info.filename!r}")
                if member.is_dir:
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                _extract_member(archive, member.info, target)
    except (zipfile.BadZipFile, NotImplementedError, EOFError, zlib.error, RuntimeError) as exc:
        raise ArchiveError(f"archive cannot be unpacked ({exc})") from exc


def tree_digest(folder: Path) -> tuple[str, int, int]:
    """SHA-256 over every path and file digest under folder, plus file and byte counts. Links are
    recorded but never followed."""
    digest, files, total, _ = tree_rows(folder)
    return digest, files, total


def tree_inventory(folder: Path) -> tuple[str, int, int, list[str], list[str]]:
    """tree_digest plus the sorted relative paths of the plain files under folder and of every
    other non-folder entry (links), which is never a file Helen copied."""
    digest, files, total, rows = tree_rows(folder)
    return (digest, files, total, [rel for kind, rel, _ in rows if kind == "F"],
            [rel for kind, rel, _ in rows if kind == "L"])


def file_digests(folder: Path) -> tuple[dict[str, str], bool]:
    """{relative path: SHA-256} of the plain files under folder, and whether it holds any link."""
    _, _, _, rows = tree_rows(folder)
    return {rel: value for kind, rel, value in rows if kind == "F"}, any(kind == "L" for kind, _, _ in rows)


def tree_rows(folder: Path) -> tuple[str, int, int, list[tuple[str, str, str]]]:
    """tree_digest's digest, file and byte counts, and its sorted (kind, path, digest) rows."""
    rows: list[tuple[str, str, str]] = []
    files = 0
    total = 0

    def unreadable(exc: OSError) -> None:
        raise exc  # a folder that cannot be listed must not drop out of the recorded tree

    for dirpath, dirnames, filenames in os.walk(folder, onerror=unreadable, followlinks=False):
        base = Path(dirpath)
        keep: list[str] = []
        for name in sorted(dirnames):
            path = base / name
            rel = path.relative_to(folder).as_posix()
            if _is_link(path):
                rows.append(("L", rel, ""))
            else:
                rows.append(("D", rel, ""))
                keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = base / name
            rel = path.relative_to(folder).as_posix()
            if _is_link(path):
                rows.append(("L", rel, ""))
                continue
            digest = hashlib.sha256()
            with open(path, "rb") as handle:
                while chunk := handle.read(CHUNK_BYTES):
                    digest.update(chunk)
                    total += len(chunk)
            files += 1
            rows.append(("F", rel, digest.hexdigest()))
    rows.sort(key=lambda row: row[1])
    overall = hashlib.sha256()
    for kind, rel, value in rows:
        overall.update(f"{kind}\0{rel}\0{value}\n".encode("utf-8", "surrogatepass"))
    return overall.hexdigest(), files, total, rows


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

@dataclass
class Options:
    command: str
    install_root: str | os.PathLike[str] | None = None
    manifest: str | os.PathLike[str] | None = None
    module: str | None = None
    archive: str | os.PathLike[str] | None = None
    sha256: str | None = None
    dry_run: bool = False


@dataclass
class Context:
    root: Path
    catalog: Catalog
    state: State
    warnings: list[str] = field(default_factory=list)

    @property
    def modules_dir(self) -> Path:
        return self.root / MODULES_DIRNAME

    def module_dir(self, module_id: str) -> Path:
        return self.modules_dir / module_id

    def presence(self, module_id: str) -> str:
        tracked = module_id in self.state.modules
        exists = os.path.lexists(self.module_dir(module_id))
        if tracked and exists:
            return "installed"
        if exists:
            return "untracked"
        return "missing" if tracked else "absent"


def validate_options(opts: Options) -> None:
    if opts.command not in COMMANDS:
        raise UsageError(f"unknown command {opts.command!r}; choose from {', '.join(COMMANDS)}")
    if opts.module is not None and _is_core_name(opts.module):
        raise CoreProtectedError(f"{opts.module!r} is part of Wave 1 Core; the module manager never installs, "
                                 "upgrades or removes Wave 1 Core")
    if opts.command in ("install", "upgrade", "remove") and not opts.module:
        raise UsageError(f"{opts.command} needs --module ID")
    if opts.command == "remove-all" and opts.module:
        raise UsageError("remove-all does not take --module; use remove --module ID for one module")
    if opts.command in ("install", "upgrade") and not opts.archive:
        raise UsageError(f"{opts.command} needs --archive FILE.zip")
    if opts.command not in ("install", "upgrade") and (opts.archive or opts.sha256 is not None):
        raise UsageError(f"{opts.command} does not take --archive or --sha256")


def open_context(opts: Options, env: Mapping[str, str]) -> Context:
    root = validate_install_root(opts.install_root if opts.install_root is not None else default_install_root(env))
    manifest = Path(opts.manifest).absolute() if opts.manifest is not None else root / MANIFEST_FILENAME
    catalog = load_catalog(manifest)
    check_install_folders(root)
    state = load_state(root / STATE_DIRNAME / STATE_FILENAME, catalog)
    return Context(root, catalog, state)


@contextlib.contextmanager
def locked_state(ctx: Context) -> Iterator[None]:
    """Hold the state lock and reload installed-modules.json under it. If another process changed
    the state file after this command first read it, stop before anything is written: every
    decision so far was made on the older file."""
    with state_lock(ctx.root):
        fresh = load_state(ctx.state.path, ctx.catalog)
        if fresh.raw != ctx.state.raw:
            raise ConflictError(f"{ctx.state.path} was changed by another module manager while this command was "
                                "checking its input; nothing was changed. Run the command again")
        yield


def _tree_matches(ctx: Context, module_id: str) -> bool:
    """True when the module is tracked, its folder is a real folder and its files match the
    recorded tree."""
    entry = ctx.state.modules.get(module_id)
    folder = ctx.module_dir(module_id)
    if entry is None or _is_link(folder) or not folder.is_dir():
        return False
    tree, _, _ = tree_digest(folder)
    return hmac.compare_digest(tree, entry["treeSha256"])


def check_targets(ctx: Context, module_id: str) -> Path:
    """Refuse a modules folder or module folder that is a link, junction or plain file."""
    if _is_link(ctx.modules_dir) or (os.path.lexists(ctx.modules_dir) and not ctx.modules_dir.is_dir()):
        raise TargetError(f"{ctx.modules_dir} is a link or not a folder; refused")
    final = ctx.module_dir(module_id)
    if _is_link(final) or (os.path.lexists(final) and not final.is_dir()):
        raise TargetError(f"{final} is a link or not a folder; refused")
    return final


def _base_report(action: str, ctx: Context, dry_run: bool) -> dict[str, Any]:
    return {
        "tool": TOOL, "version": VERSION, "ok": True, "action": action, "dryRun": dry_run,
        "installRoot": str(ctx.root), "manifest": str(ctx.catalog.path), "stateFile": str(ctx.state.path),
        "releaseVersion": ctx.catalog.release_version, "warnings": ctx.warnings, "error": None,
    }


def run_list(ctx: Context, opts: Options) -> dict[str, Any]:
    specs = [resolve_module(ctx.catalog, opts.module)] if opts.module else list(ctx.catalog.modules.values())
    rows = []
    for spec in specs:
        entry = ctx.state.modules.get(spec.id)
        rows.append({
            "id": spec.id, "name": spec.name, "defaultSelected": spec.default_selected,
            "manifestSha256": spec.sha256, "digest": spec.digest_note, "status": ctx.presence(spec.id),
            "installedSha256": entry["sha256"] if entry else None,
        })
    report = _base_report("list", ctx, opts.dry_run)
    report["coreComponents"] = sorted(ctx.catalog.core_ids)
    report["modules"] = rows
    return report


def _status_row(ctx: Context, module_id: str, name: str | None) -> dict[str, Any]:
    entry = ctx.state.modules.get(module_id)
    folder = ctx.module_dir(module_id)
    presence = ctx.presence(module_id)
    integrity = presence
    if presence in ("installed", "untracked") and (_is_link(folder) or not folder.is_dir()):
        integrity = "unsafe"
    elif presence == "installed" and entry is not None:
        tree, _, _ = tree_digest(folder)
        integrity = "ok" if hmac.compare_digest(tree, entry["treeSha256"]) else "modified"
    row: dict[str, Any] = {"id": module_id, "name": name, "status": presence, "integrity": integrity,
                           "path": str(folder)}
    for key in STATE_ENTRY_KEYS:
        row[key] = entry[key] if entry else None
    return row


def backup_superseded(ctx: Context, module_id: str, backup: Path) -> bool:
    """True when an .old- or .removing- folder holds nothing the live module folder lacks: no file
    at all, or only files whose path and SHA-256 match a file in the live folder. The live
    module's recorded digest alone never decides it."""
    live = ctx.module_dir(module_id)
    try:
        saved, saved_links = file_digests(backup)
        if saved_links:
            return False
        if not saved:
            return True
        if _is_link(live) or not live.is_dir():
            return False
        current, _ = file_digests(live)
    except OSError:
        return False
    return all(rel in current and hmac.compare_digest(current[rel], digest) for rel, digest in saved.items())


def describe_leftover(ctx: Context, child: Path) -> dict[str, Any]:
    """Classify a work folder an interrupted operation left in the modules folder.

    .staging- and .failed- folders only ever hold a copy unpacked from an archive, so they are
    safe to delete. An .old- or .removing- folder holds the previous copy of a module: after a
    rollback that did not finish it can be the only copy, and it may hold files the user changed
    or added. It is called safe to delete only after its own files are read: when it holds no
    file at all, or when every file in it is byte for byte the same file in the live module
    folder. Any other file, a link, or a file that cannot be read keeps it."""
    match = _WORK_NAME_RE.fullmatch(child.name)
    kind = match.group("kind") if match else "unknown"
    module_id = match.group("id") if match else None
    row: dict[str, Any] = {"path": str(child), "kind": kind, "module": module_id, "safeToDelete": False}
    if kind in ("staging", "failed"):
        row["safeToDelete"] = True
        row["note"] = (f"leftover from an interrupted module operation: {child}; it holds only files unpacked from "
                       "an archive, so it is safe to delete")
    elif module_id is not None and backup_superseded(ctx, module_id, child):
        row["safeToDelete"] = True
        row["note"] = (f"previous copy of {module_id} left by an interrupted operation: {child}; it holds no file "
                       f"that is not also, unchanged, in {ctx.module_dir(module_id)}, so this copy can be deleted")
    else:
        target = module_id or "a module"
        row["note"] = (f"{child} may hold the only copy of {target} after a rollback that did not finish; do not "
                       f"delete it. Check 'status --module {target}' first: move this folder back to "
                       f"{ctx.modules_dir / target} or reinstall the module, and only then delete it")
    return row


def run_status(ctx: Context, opts: Options) -> dict[str, Any]:
    rows = []
    leftovers: list[dict[str, Any]] = []
    if opts.module:
        spec = resolve_module(ctx.catalog, opts.module, ctx.state.modules)
        row = _status_row(ctx, spec.id, None if spec.digest_note == "retired" else spec.name)
        if spec.digest_note == "retired":
            row["status"] = "not-in-manifest"
        rows.append(row)
    else:
        for spec in ctx.catalog.modules.values():
            if ctx.presence(spec.id) != "absent":
                rows.append(_status_row(ctx, spec.id, spec.name))
        for module_id in sorted(set(ctx.state.modules) - set(ctx.catalog.modules)):
            row = _status_row(ctx, module_id, None)
            row["status"] = "not-in-manifest"
            rows.append(row)
        if ctx.modules_dir.is_dir() and not _is_link(ctx.modules_dir):
            known = set(ctx.catalog.modules) | set(ctx.state.modules)
            for child in sorted(ctx.modules_dir.iterdir()):
                if child.name.startswith(WORK_PREFIXES):
                    leftover = describe_leftover(ctx, child)
                    leftovers.append(leftover)
                    ctx.warnings.append(leftover["note"])
                elif child.name not in known:
                    ctx.warnings.append(f"folder not listed in the manifest: {child}")
    report = _base_report("status", ctx, opts.dry_run)
    report["modules"] = rows
    report["leftovers"] = leftovers
    return report


def _with_rollback_note(exc: BaseException, problems: Sequence[str]) -> ModuleError | None:
    note = "every change was rolled back"
    if problems:
        note = "rollback was incomplete: " + "; ".join(problems)
    if isinstance(exc, ModuleError):
        return type(exc)(f"{exc} ({note})")
    if isinstance(exc, OSError):
        return IOFailure(f"write failed: {exc.strerror or exc} ({note})")
    return None


def run_install(ctx: Context, opts: Options, upgrade: bool) -> dict[str, Any]:
    action = "upgrade" if upgrade else "install"
    spec = resolve_module(ctx.catalog, opts.module or "")
    expected = expected_digest(spec, opts.sha256)
    final = check_targets(ctx, spec.id)
    presence = ctx.presence(spec.id)
    if not upgrade and os.path.lexists(final):
        raise ConflictError(f"{spec.id!r} is already present ({presence}) in {final}; use 'upgrade' to replace it")
    if upgrade and presence == "absent":
        raise ConflictError(f"{spec.id!r} is not installed; use 'install'")
    archive = check_archive_path(opts.archive or "")
    verify_archive(archive, expected)
    plan = inspect_archive(archive)
    previous = ctx.state.modules.get(spec.id)

    report = _base_report(action, ctx, opts.dry_run)
    module: dict[str, Any] = {
        "id": spec.id, "name": spec.name, "path": str(final), "sha256": expected,
        "previousSha256": previous["sha256"] if previous else None, "previousStatus": presence,
        "files": plan.files, "bytes": plan.bytes,
    }
    report["module"] = module
    repair = False
    if upgrade and presence == "installed" and previous and previous["sha256"] == expected:
        # Same archive: still compare the files on disk with the tree recorded at install time.
        if _tree_matches(ctx, spec.id):
            module.update(result="unchanged", integrity="ok")
            return report
        repair = True
        module["integrity"] = "modified"
        ctx.warnings.append(f"the files under {final} no longer match the tree recorded for this archive; they are "
                            "reinstalled from the archive")
    if opts.dry_run:
        module["result"] = "would-repair" if repair else f"would-{action}"
        return report
    if not ctx.root.is_dir():
        raise IOFailure(f"install root not found: {ctx.root}; install Helen Core first")

    with locked_state(ctx):
        # The folder may have changed while the archive was checked; decide again under the lock.
        final = check_targets(ctx, spec.id)
        if not upgrade and os.path.lexists(final):
            raise ConflictError(f"{spec.id!r} appeared in {final} while the archive was checked; use 'upgrade'")
        if upgrade and ctx.presence(spec.id) == "absent":
            raise ConflictError(f"{spec.id!r} was removed while the archive was checked; use 'install'")
        files, total = _install_locked(ctx, spec, expected, archive, final, action)
    module.update(files=files, bytes=total, result="repaired" if repair else ("upgraded" if upgrade else "installed"))
    return report


def _install_locked(ctx: Context, spec: ModuleSpec, expected: str, archive: Path, final: Path,
                    action: str) -> tuple[int, int]:
    """Stage, unpack, swap in and record one module. The caller holds the state lock."""
    txn = Transaction()
    tag = secrets.token_hex(6)
    staging = ctx.modules_dir / f".staging-{spec.id}-{tag}"
    try:
        txn.mkdirs(ctx.modules_dir)
        staging.mkdir()
        staged = staging / "archive.zip"
        copy_verified(archive, staged, expected)
        staged_plan = inspect_archive(staged)
        payload = staging / "payload"
        extract_archive(staged, staged_plan, payload)
        tree, files, total, owned, _ = tree_inventory(payload)
        swap_in(txn, payload, final, tag)
        modules = dict(ctx.state.modules)
        modules[spec.id] = {
            "sha256": expected, "treeSha256": tree, "files": files, "bytes": total,
            "releaseVersion": ctx.catalog.release_version, "installedAt": utc_stamp(), "action": action,
            INVENTORY_KEY: owned,
        }
        write_state(txn, ctx.state, modules)
    except BaseException as exc:
        leftover = _rmtree_quiet(staging)
        problems = txn.rollback()
        if leftover:
            problems.append(leftover)
        converted = _with_rollback_note(exc, problems)
        if converted is None:
            raise
        raise converted from exc
    for problem in [*txn.commit(), _rmtree_quiet(staging)]:
        if problem:
            ctx.warnings.append(f"cleanup: {problem}")
    return files, total


def run_remove(ctx: Context, opts: Options) -> dict[str, Any]:
    spec = resolve_module(ctx.catalog, opts.module or "", ctx.state.modules)
    retired = spec.digest_note == "retired"
    final = check_targets(ctx, spec.id)
    presence = ctx.presence(spec.id)
    if presence == "absent":
        raise ConflictError(f"{spec.id!r} is not installed; nothing to remove")
    previous = ctx.state.modules.get(spec.id)
    report = _base_report("remove", ctx, opts.dry_run)
    module: dict[str, Any] = {
        "id": spec.id, "name": None if retired else spec.name, "path": str(final), "previousStatus": presence,
        "inManifest": not retired,
        "sha256": previous["sha256"] if previous else None,
        "files": previous["files"] if previous else None, "bytes": previous["bytes"] if previous else None,
    }
    report["module"] = module
    if retired:
        ctx.warnings.append(f"{spec.id!r} is no longer listed in {ctx.catalog.path}; removing the copy the state "
                            "file still tracks")
    if opts.dry_run:
        module["result"] = "would-remove"
        return report

    with locked_state(ctx):
        final = check_targets(ctx, spec.id)
        txn = Transaction()
        doomed = ctx.modules_dir / f".removing-{spec.id}-{secrets.token_hex(6)}"
        try:
            if os.path.lexists(final):
                _replace(final, doomed)
                txn.undo(lambda: _replace(doomed, final))
                txn.on_commit(lambda: _rmtree(doomed))
            if previous is not None:
                write_state(txn, ctx.state, {k: v for k, v in ctx.state.modules.items() if k != spec.id})
        except BaseException as exc:
            converted = _with_rollback_note(exc, txn.rollback())
            if converted is None:
                raise
            raise converted from exc
        for problem in txn.commit():
            ctx.warnings.append(f"the module is unregistered but some files are still in use; delete {doomed} by "
                                f"hand ({problem})")
    module["result"] = "removed"
    return report


def owned_by_setup(folder: Path) -> bool:
    """True when folder holds the setup program's ownership marker as a plain file (not a link)."""
    marker = folder / OWNER_MARKER
    try:
        info = os.lstat(marker)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and not _is_link(marker)


def run_register_bundled(ctx: Context, opts: Options) -> dict[str, Any]:
    """Record module folders Helen-Suite-Setup.exe copied. Each gets the manifest's archive digest
    and the file tree that is on disk now, so status can tell later whether it was changed."""
    explicit = bool(opts.module)
    specs = [resolve_module(ctx.catalog, opts.module or "")] if explicit else list(ctx.catalog.modules.values())
    rows: list[dict[str, Any]] = []
    wanted: list[ModuleSpec] = []
    for spec in specs:
        folder = check_targets(ctx, spec.id)
        presence = ctx.presence(spec.id)
        row: dict[str, Any] = {"id": spec.id, "name": spec.name, "path": str(folder), "previousStatus": presence,
                               "sha256": spec.sha256}
        rows.append(row)
        if presence in ("absent", "missing"):
            if explicit:
                raise ConflictError(f"{spec.id!r} is not in {folder}; the setup program did not copy it, so there "
                                    "is nothing to register")
            row["result"] = "not-present"
            continue
        if spec.sha256 is None:
            if explicit:
                raise ChecksumError(f"the manifest has no real SHA-256 for {spec.id!r} ({spec.digest_note}); the "
                                    "copied folder stays untracked")
            ctx.warnings.append(f"{spec.id}: the manifest has no real SHA-256 ({spec.digest_note}); left untracked")
            row["result"] = "skipped"
            continue
        if spec.id not in ctx.state.modules and not owned_by_setup(folder):
            note = (f"{folder} has no {OWNER_MARKER} marker, so it was there before the setup program copied "
                    f"{spec.id!r} and may hold files that are not Helen's; it stays untracked so uninstalling "
                    "Helen never deletes them. Move your own files out and run setup again, or install the module "
                    "with 'install --module ID --archive FILE.zip' into an empty folder")
            if explicit:
                raise NotOwnedError(note)
            ctx.warnings.append(f"{spec.id}: {note}")
            row["result"] = "not-owned"
            continue
        wanted.append(spec)
        row["result"] = "pending"

    report = _base_report("register-bundled", ctx, opts.dry_run)
    report["modules"] = rows
    if not wanted:
        return report

    def record() -> dict[str, dict[str, Any]]:
        modules = dict(ctx.state.modules)
        by_id = {row["id"]: row for row in rows}
        for spec in wanted:
            row = by_id[spec.id]
            folder = check_targets(ctx, spec.id)
            if spec.id not in modules and not owned_by_setup(folder):
                raise NotOwnedError(f"the {OWNER_MARKER} marker in {folder} disappeared while the module manager was "
                                    "running; nothing was recorded")
            tree, files, total, present, _ = tree_inventory(folder)
            row.update(files=files, bytes=total, treeSha256=tree)
            previous = modules.get(spec.id)
            # Only files Helen put there are adopted. A folder registered for the first time holds
            # the marker setup wrote into it while it was still empty, so every file in it is
            # setup's. A folder tracked already adopts only the files it recorded before: anything
            # else may be the user's, so it stays untracked and uninstall leaves it alone (files
            # setup added in an upgrade are removed by setup's own uninstall log).
            if previous is None:
                owned = present
            else:
                earlier = previous.get(INVENTORY_KEY)
                if earlier is None:  # recorded before inventories: trusted only while unchanged
                    earlier = present if hmac.compare_digest(previous["treeSha256"], tree) else []
                owned = sorted(set(present) & set(earlier))
            foreign = sorted(set(present) - set(owned))
            if foreign:
                row["untrackedFiles"] = len(foreign)
                ctx.warnings.append(f"{spec.id}: {len(foreign)} file(s) in {folder} were not put there by Helen; they "
                                    "stay untracked, and uninstalling Helen leaves them in place")
            if previous and previous["sha256"] == spec.sha256 and hmac.compare_digest(previous["treeSha256"], tree) \
                    and previous.get(INVENTORY_KEY) == owned:
                row["result"] = "unchanged"
                continue
            row["result"] = "would-register" if opts.dry_run else "registered"
            modules[spec.id] = {
                "sha256": spec.sha256, "treeSha256": tree, "files": files, "bytes": total,
                "releaseVersion": ctx.catalog.release_version, "installedAt": utc_stamp(), "action": "bundled",
                INVENTORY_KEY: owned,
            }
        return modules

    if opts.dry_run:
        record()
        return report
    with locked_state(ctx):
        modules = record()
        if modules != ctx.state.modules:
            txn = Transaction()
            try:
                write_state(txn, ctx.state, modules)
            except BaseException as exc:
                converted = _with_rollback_note(exc, txn.rollback())
                if converted is None:
                    raise
                raise converted from exc
            txn.commit()
    return report


@dataclass
class RemovalPlan:
    """What remove-all would do to the install as it is now. Built once for the report (and the
    dry run) and again under the state lock, where only the second one is acted on."""
    rows: list[dict[str, Any]]
    owned_files: dict[str, list[str]]
    # Work folders safe to delete, each with the tree digest it had when it was judged (None for
    # a .staging- or .failed- folder, which holds only files unpacked from an archive).
    work: list[tuple[Path, str | None]]
    kept: list[dict[str, Any]]
    warnings: list[str]


def plan_remove_all(ctx: Context, dry_run: bool) -> RemovalPlan:
    """Classify every tracked module folder and every work folder without changing anything."""
    rows: list[dict[str, Any]] = []
    owned_files: dict[str, list[str]] = {}
    notes: list[str] = []
    for module_id in sorted(ctx.state.modules):
        folder = ctx.module_dir(module_id)
        row: dict[str, Any] = {"id": module_id, "path": str(folder), "previousStatus": ctx.presence(module_id),
                               "inManifest": module_id in ctx.catalog.modules}
        if _is_link(folder):
            row["result"] = "unregistered-link-left"
            notes.append(f"{folder} is a link or junction; it was unregistered and left in place (delete the link by "
                         "hand)")
        elif os.path.lexists(folder) and not folder.is_dir():
            row["result"] = "unregistered-file-left"
            notes.append(f"{folder} is not a folder; it was unregistered and left in place")
        elif os.path.lexists(folder):
            owned, others = owned_split(ctx, module_id, ctx.state.modules[module_id])
            if others:
                row["result"] = "would-remove-owned-files" if dry_run else "removed-owned-files"
                owned_files[module_id] = owned
                row["keptEntries"] = len(others)
                notes.append(f"{folder}: {len(others)} file(s) or link(s) there were not put there by Helen; only "
                             "Helen's files are removed and the folder is kept with them")
                if owned_by_setup(folder):
                    row["ownerMarker"] = "would-remove" if dry_run else "removed"
            else:
                row["result"] = "would-remove" if dry_run else "removed"
        else:
            row["result"] = "would-unregister" if dry_run else "unregistered"
        rows.append(row)
    # A work folder is deleted only when describe_leftover calls it safe: .staging- and .failed-
    # folders hold only files unpacked from an archive, and an .old- or .removing- copy is
    # superseded only while its module is installed and intact. Any other one may be the only
    # surviving copy of a module after a rollback that did not finish, so it is kept and reported.
    work: list[tuple[Path, str | None]] = []
    kept: list[dict[str, Any]] = []
    if ctx.modules_dir.is_dir() and not _is_link(ctx.modules_dir):
        for child in sorted(ctx.modules_dir.iterdir()):
            if not child.name.startswith(WORK_PREFIXES) or _is_link(child) or not child.is_dir():
                continue
            leftover = describe_leftover(ctx, child)
            if not leftover["safeToDelete"]:
                kept.append(leftover)
            elif leftover["kind"] in ("staging", "failed"):
                work.append((child, None))
            else:
                try:
                    work.append((child, tree_digest(child)[0]))
                except OSError:
                    kept.append(_changed_backup(child))
    notes.extend(f"kept {row['note']}" for row in kept)
    return RemovalPlan(rows, owned_files, work, kept, notes)


def _changed_backup(child: Path) -> dict[str, Any]:
    """The report row of a recovery copy that changed, or could not be read again, after it was
    judged safe to delete: it is kept."""
    match = _WORK_NAME_RE.fullmatch(child.name)
    module_id = match.group("id") if match else None
    target = module_id or "a module"
    return {"path": str(child), "kind": match.group("kind") if match else "unknown", "module": module_id,
            "safeToDelete": False,
            "note": (f"{child} changed or could not be read again after it was checked, so it may hold the only copy "
                     f"of {target}; do not delete it. Check 'status --module {target}' first")}


def _same_tree(folder: Path, digest: str) -> bool:
    try:
        return hmac.compare_digest(tree_digest(folder)[0], digest)
    except OSError:
        return False


def drop_owner_marker(txn: Transaction, folder: Path) -> None:
    """Delete the .helen-owned marker from a module folder remove-all leaves in place because it
    still holds the user's files. Kept, the marker would tell a later setup that every file in the
    folder is Helen's, and the next uninstall would delete the user's files. The marker comes back
    if the transaction rolls back (the module is then still tracked)."""
    if not owned_by_setup(folder):
        return
    marker = folder / OWNER_MARKER
    data = marker.read_bytes()
    try:
        retry_transient(os.unlink, marker)
    except PermissionError:
        make_writable(marker)
        retry_transient(os.unlink, marker)
    txn.undo(lambda: atomic_write(marker, data))


def _report_removal(report: dict[str, Any], ctx: Context, plan: RemovalPlan) -> dict[str, Any]:
    report["modules"] = plan.rows
    report["workFolders"] = [str(child) for child, _ in plan.work]
    report["keptWorkFolders"] = plan.kept
    ctx.warnings.extend(plan.warnings)
    return report


def run_remove_all(ctx: Context, opts: Options) -> dict[str, Any]:
    """Uninstall cleanup: remove every tracked module (retired ones too), unregister it, and delete
    this tool's own work folders. A tracked module folder that is a link is unregistered but left in
    place; untracked folders are never touched. Everything is judged again under the state lock,
    before any tracked module is moved, and only that judgement is acted on."""
    report = _base_report("remove-all", ctx, opts.dry_run)
    plan = plan_remove_all(ctx, opts.dry_run)
    if opts.dry_run or (not plan.rows and not plan.work):
        return _report_removal(report, ctx, plan)

    with locked_state(ctx):
        # No other module manager can change the modules folder now. A file added to a module or
        # to a recovery copy after the first look is seen here.
        plan = plan_remove_all(ctx, dry_run=False)
        txn = Transaction()
        doomed: list[Path] = []
        try:
            for row in plan.rows:
                if row["result"] == "removed-owned-files":
                    drop_owner_marker(txn, Path(row["path"]))
            for row in plan.rows:
                if row["result"] != "removed":
                    continue
                final = Path(row["path"])
                target = ctx.modules_dir / f".removing-{row['id']}-{secrets.token_hex(6)}"
                _replace(final, target)
                txn.undo(lambda f=final, t=target: _replace(t, f))
                doomed.append(target)
            if plan.rows:
                write_state(txn, ctx.state, {})
        except BaseException as exc:
            converted = _with_rollback_note(exc, txn.rollback())
            if converted is None:
                raise
            raise converted from exc
        txn.commit()
        problems = [_rmtree_quiet(folder) for folder in doomed]
        deleted: list[tuple[Path, str | None]] = []
        for folder, digest in plan.work:
            # A recovery copy is deleted only while it still holds exactly what was judged above.
            if digest is not None and not _same_tree(folder, digest):
                leftover = _changed_backup(folder)
                plan.kept.append(leftover)
                plan.warnings.append(f"kept {leftover['note']}")
                continue
            deleted.append((folder, digest))
            problems.append(_rmtree_quiet(folder))
        plan.work = deleted
        for row in plan.rows:
            if row["result"] == "removed-owned-files":
                problems.extend(remove_owned_files(Path(row["path"]), plan.owned_files[row["id"]]))
        plan.warnings.extend(f"cleanup: {problem}; delete it by hand" for problem in problems if problem)
    return _report_removal(report, ctx, plan)


def owned_split(ctx: Context, module_id: str, entry: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """(Helen's files present in a tracked module folder, every other file or link in it). An entry
    recorded before inventories existed vouches for its files only while the tree is unchanged."""
    tree, _, _, present, links = tree_inventory(ctx.module_dir(module_id))
    inventory = entry.get(INVENTORY_KEY)
    if inventory is None:
        if hmac.compare_digest(tree, entry["treeSha256"]):
            return present, links
        return [], sorted(present + links)
    recorded = set(inventory)
    return [rel for rel in present if rel in recorded], sorted([rel for rel in present if rel not in recorded] + links)


def remove_owned_files(folder: Path, owned: Sequence[str]) -> list[str]:
    """Delete Helen's files from a folder that also holds the user's, then every folder left empty
    (never a link, never the user's files). Returns the problems; nothing is raised."""
    problems: list[str] = []
    for rel in owned:
        path = folder.joinpath(*rel.split("/"))
        try:
            if _is_link(path) or not path.is_file():
                continue
            try:
                os.unlink(path)
            except PermissionError:
                os.chmod(path, stat.S_IWRITE)
                os.unlink(path)
        except OSError as exc:
            problems.append(f"cannot delete {path}: {exc.strerror or exc}")
    for dirpath, _, _ in os.walk(folder, topdown=False, followlinks=False):
        here = Path(dirpath)
        if here == folder or _is_link(here):
            continue
        with contextlib.suppress(OSError):  # not empty, or in use: it stays, which is the safe side
            if not any(here.iterdir()):
                here.rmdir()
    return problems


def run(opts: Options, env: Mapping[str, str]) -> dict[str, Any]:
    validate_options(opts)
    try:
        ctx = open_context(opts, env)
        if opts.command == "list":
            return run_list(ctx, opts)
        if opts.command == "status":
            return run_status(ctx, opts)
        if opts.command == "remove":
            return run_remove(ctx, opts)
        if opts.command == "register-bundled":
            return run_register_bundled(ctx, opts)
        if opts.command == "remove-all":
            return run_remove_all(ctx, opts)
        return run_install(ctx, opts, upgrade=opts.command == "upgrade")
    except OSError as exc:
        raise IOFailure(f"{exc.strerror or exc}") from exc


def failure_report(action: str, exc: ModuleError) -> dict[str, Any]:
    return {"tool": TOOL, "version": VERSION, "ok": False, "action": action,
            "error": {"code": exc.code, "message": str(exc)}}


# ---------------------------------------------------------------------------
# Output and CLI
# ---------------------------------------------------------------------------

def render_text(report: dict[str, Any]) -> str:
    if not report["ok"]:
        return f"Helen module manager stopped: {report['error']['message']}"
    lines: list[str] = []
    action = report["action"]
    if action == "list":
        lines.append(f"Helen optional modules (manifest {report['manifest']})")
        for row in report["modules"]:
            lines.append(f"  {row['id']:18} {row['status']:10} {row['name']}  [digest: {row['digest']}]")
        lines.append("  Wave 1 Core (protected): " + ", ".join(report["coreComponents"]))
    elif action == "status":
        lines.append(f"Helen optional modules under {report['installRoot']}")
        for row in report["modules"]:
            detail = f"{row['files']} file(s), sha256 {row['sha256']}" if row["sha256"] else "not tracked"
            lines.append(f"  {row['id']:18} {row['status']:16} {row['integrity']:10} {detail}")
        if not report["modules"]:
            lines.append("  No optional modules are installed.")
    elif action in ("register-bundled", "remove-all"):
        verb = "Registered" if action == "register-bundled" else "Removed"
        lines.append(f"{verb} optional modules under {report['installRoot']}"
                     + (" (dry run; nothing was written)" if report["dryRun"] else ""))
        for row in report["modules"]:
            lines.append(f"  {row['id']:18} {row['result']}")
        if not report["modules"]:
            lines.append("  No optional modules are tracked.")
    else:
        module = report["module"]
        result = module["result"]
        if result == "unchanged":
            lines.append(f"{module['id']} already matches sha256 {module['sha256']} and its files are intact; nothing "
                         "was changed.")
        elif result.startswith("would-"):
            lines.append(f"Dry run: would {result[6:]} {module['id']} in {module['path']}; nothing was written.")
        else:
            lines.append(f"{module['id']} {result}: {module['path']}")
            if module.get("sha256"):
                lines.append(f"  sha256 {module['sha256']}")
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
    parser = _Parser(prog="module_manager",
                     description="Helen Suite Wave 2 optional module manager (exit 0 ok, 2 refused, 1 usage or "
                                 "I/O error).")
    parser.add_argument("command", choices=COMMANDS, help="What to do.")
    parser.add_argument("--install-root", help="Helen install folder (default: %%LOCALAPPDATA%%\\Helen\\Suite).")
    parser.add_argument("--manifest", metavar="FILE", help="Release manifest (default: manifest.json in the "
                                                           "install folder).")
    parser.add_argument("--module", metavar="ID", help="Optional module id from wave2OptionalModules (remove and "
                                                       "status also accept a retired id the state file tracks).")
    parser.add_argument("--archive", metavar="ZIP", help="Module archive for install or upgrade.")
    parser.add_argument("--sha256", metavar="HEX", help="Expected archive SHA-256 (64 lower-case hex); needed when "
                                                        "the manifest holds a placeholder.")
    parser.add_argument("--dry-run", action="store_true", help="Validate everything and print the plan; write "
                                                               "nothing.")
    parser.add_argument("--json", action="store_true", help="Print a JSON report on stdout.")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return parser


def main(argv: Sequence[str] | None = None, *, env: Mapping[str, str] | None = None) -> int:
    _utf8_stdio()
    args = build_parser().parse_args(argv)
    environ: Mapping[str, str] = os.environ if env is None else env
    opts = Options(command=args.command, install_root=args.install_root, manifest=args.manifest,
                   module=args.module, archive=args.archive, sha256=args.sha256, dry_run=args.dry_run)
    code = EXIT_OK
    try:
        report = run(opts, environ)
    except ModuleError as exc:
        report = failure_report(opts.command, exc)
        code = exc.exit_code
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report), file=sys.stdout if report["ok"] else sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
