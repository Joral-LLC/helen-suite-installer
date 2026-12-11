#!/usr/bin/env python3
"""Helen Suite stable launcher and first-pointer seeding. Standard library only; starts no shell host.

Layout under the install root (default ``%LOCALAPPDATA%\\Helen\\Suite``), shared with the Monday
updater in StagingControl (``tools/monday_updater.py``)::

    versions\\<major.minor.patch>\\        immutable payload: descriptor.json, helen-suite.cat, files
    .staging\\                            same-volume staging, never launched
    State\\updater\\current.json           the only active pointer {"version", "catalog_sha256"}
    State\\updater\\updater.lock           per-install lock (opened with share mode 0)

``descriptor.json`` is ``helen.suite.descriptor/1``: ``schema``, ``version``, ``entry_point``
(an inventoried ``.py``, ``.pyw`` or ``.exe``), ``smoke_args``, ``health_args`` and ``inventory``
(``path``, ``size``, ``sha256`` for every payload file except the descriptor and the catalog).
``smoke_args`` and ``health_args`` are non-empty lists of non-empty strings and must differ; a
release payload (any signed check, or ``--release``) must declare exactly ``["--smoke"]`` and
``["--health"]``.
``catalog_sha256`` is the SHA-256 of ``helen-suite.cat``, the signed Windows catalog that covers
the descriptor and every inventory file; the updater's pin is exactly that pair.

Versions are canonical numeric ``major.minor.patch``. A release tag such as ``0.1.0-alpha.1`` is
not a valid updater pin: the updater names version folders and compares pins by the three numbers
only, so a pre-release suffix would either collide with ``0.1.0`` or need SemVer pre-release
ordering that the pin format deliberately leaves out. Release tooling maps a pre-release tag to
its own numeric version before building a feed package.

Feed integrity today rests on the Authenticode-signed Windows catalog (``helen-suite.cat``,
checked by ``helen_trust.py`` with a publisher pin and the leaf certificate's own UTC dates) and
the exact ``(version, catalog_sha256)`` pin. Ed25519 signatures on the update feed
(``ARCHITECTURE-3-WAVE.md``, gate 5) are still planned, not built; nothing here checks them.

Commands (exit 0 ok, 2 refused, 1 operational error)::

    python -I -B helen_suite_launcher.py seed --install-root DIR --payload DIR [--publisher-pin HEX ...]
                                              [--release] [--smoke] [--python EXE]
    python -I -B helen_suite_launcher.py verify --payload DIR [--publisher-pin HEX ...] [--release]
                                                [--smoke --python EXE]
    python -I -B helen_suite_launcher.py launch --install-root DIR [--base-entry REL] [-- ARGS...]
    python -I -B helen_suite_launcher.py health --install-root DIR    (also: --health --install-root DIR)
    python -I -B helen_suite_launcher.py make-descriptor --payload DIR --version X.Y.Z --entry-point REL
    python -I -B helen_suite_launcher.py check-version TEXT
    python -I -B helen_suite_launcher.py platform --install-root DIR

Installed stable entry point (layout shared with W2 ``tools/Helen-Suite.cmd``)::

    %LOCALAPPDATA%\\Helen\\Suite\\Helen-Suite.cmd [ARGS...]
      -> runtime\\python\\python.exe -I -B launcher\\helen_suite_launcher.py [ARGS...]

When the first argument is not one of the commands above, the installed copy (the one in
``launcher`` folder of the Suite root, next to ``Helen-Suite.cmd``) follows ``current.json`` and runs the
active entry point with ARGS, returning its exit code; ``--health`` alone runs ``health`` and
``--smoke`` alone runs the active version's smoke check. Pass
``--`` first to hand a word such as ``seed`` to the application. Launcher failures print one JSON
line on stderr and exit 70.

``seed`` installs ``versions\\<version>`` from a verified payload and writes the first pointer. A
valid pointer to a newer installed version is preserved on repair or reinstall, but only after its
descriptor, hashes and (for a signed seed) signer verify again. ``seed`` fails closed: a missing
payload, a refused check, a failed pre-activation smoke (``--smoke``), a failed last check of the
version folder right before activation, or a failed ``current.json`` write or read-back exits
non-zero, puts the previous ``current.json`` back byte for byte (or removes it when there was none)
and removes a version folder that run promoted. ``verify`` checks a candidate
payload (and smoke-runs it with ``--smoke``) without installing anything, so Setup can refuse a
bad payload before it copies a file. ``launch`` and
``health`` follow ``current.json`` on every run, so shortcuts and the updater's post-switch health
check always reach the active version through this one stable entry point.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Sequence

TOOL = "helen-suite-launcher"
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_REFUSED = 2
EXIT_UNHEALTHY = 3
LAUNCHER_FAILURE = 70  # Helen-Suite.cmd contract shared with W2 (runtime missing, no pointer, bad version)
STABLE_CMD_NAME = "Helen-Suite.cmd"
LAUNCHER_DIR = "launcher"
SUBCOMMANDS = frozenset({"seed", "verify", "launch", "health", "make-descriptor", "check-version", "platform"})

DESCRIPTOR_SCHEMA = "helen.suite.descriptor/1"
DESCRIPTOR_NAME = "descriptor.json"
CATALOG_NAME = "helen-suite.cat"
VERSIONS_DIR = "versions"
STAGING_DIR = ".staging"
POINTER_KEYS = frozenset({"version", "catalog_sha256"})
DESCRIPTOR_KEYS = frozenset({"schema", "version", "entry_point", "smoke_args", "health_args", "inventory"})
INVENTORY_KEYS = frozenset({"path", "size", "sha256"})
ENTRY_SUFFIXES = (".py", ".pyw", ".exe")
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_ARGS = 32
MAX_ARG_CHARS = 512
HEALTH_TIMEOUT_SECONDS = 30
SMOKE_TIMEOUT_SECONDS = 30
# The only argument lists a release payload may declare (helen.suite.descriptor/1).
RELEASE_SMOKE_ARGS = ("--smoke",)
RELEASE_HEALTH_ARGS = ("--health",)
# Windows 10 version 1709 (build 16299) added FileRenameInfoEx with POSIX semantics, which the
# updater uses to swap current.json; that also needs an NTFS volume.
MIN_UPDATER_BUILD = 16299
# A folder rename refused by a brief lock (a virus scanner reading files just copied) is retried
# after these pauses: ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION.
RENAME_RETRY_DELAYS = (0.1, 0.2, 0.4)
LOCKED_WINERRORS = frozenset({5, 32, 33})
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
WINDOWS_RESERVED = frozenset({"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)),
                              *(f"lpt{i}" for i in range(1, 10))})
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class LauncherError(Exception):
    exit_code = EXIT_ERROR

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class Refused(LauncherError):
    exit_code = EXIT_REFUSED


# ---------------------------------------------------------------------------
# Versions, strict JSON, paths
# ---------------------------------------------------------------------------

def canonical_version(text: Any) -> tuple[int, int, int]:
    """``major.minor.patch`` with no leading zeros, no pre-release and no build suffix."""
    if not isinstance(text, str) or not VERSION_RE.fullmatch(text):
        hint = ""
        if isinstance(text, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[-+].*", text):
            hint = (" (a pre-release or build tag cannot be an updater pin: version folders and pins use the "
                    "three numbers only; map the tag to its own numeric version)")
        raise Refused("version_invalid", f"version {text!r} is not canonical major.minor.patch{hint}")
    major, minor, patch = (int(part) for part in text.split("."))
    return major, minor, patch


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-finite number {name}")


def _reject_float(text: str) -> Any:
    raise ValueError(f"fractional number {text}")


def read_strict_json(path: Path, label: str) -> dict[str, Any]:
    """Size is checked before the read; then strict UTF-8, no BOM, no duplicates, one object."""
    try:
        if path.stat().st_size > MAX_JSON_BYTES:
            raise Refused("json_invalid", f"{label} is too large")
        with open(path, "rb") as handle:
            raw = handle.read(MAX_JSON_BYTES + 1)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise LauncherError("read_failed", f"cannot read {label} ({exc.strerror or exc})") from exc
    if len(raw) > MAX_JSON_BYTES or raw.startswith(b"\xef\xbb\xbf"):
        raise Refused("json_invalid", f"{label} is too large or starts with a byte order mark")
    try:
        text = raw.decode("utf-8")
        decoder = json.JSONDecoder(object_pairs_hook=_no_duplicates, parse_constant=_reject_constant,
                                   parse_float=_reject_float)
        value, end = decoder.raw_decode(text)
        if text[end:].strip():
            raise ValueError("data after the JSON value")
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise Refused("json_invalid", f"{label} is not strict JSON ({exc})") from exc
    if not isinstance(value, dict):
        raise Refused("json_invalid", f"{label} must be a JSON object")
    return value


def _exact_keys(obj: Any, keys: frozenset[str], label: str) -> None:
    if not isinstance(obj, dict) or set(obj) != keys:
        raise Refused("descriptor_invalid", f"{label} must hold exactly {sorted(keys)}")


def safe_relative(name: Any) -> PurePosixPath:
    """A relative POSIX path with no traversal, drive, stream, reserved or trailing-dot part."""
    if not isinstance(name, str) or not name or "\\" in name or name.startswith("/") or ":" in name \
            or "\x00" in name:
        raise Refused("descriptor_invalid", f"unsafe payload path {name!r}")
    path = PurePosixPath(name)
    for part in path.parts:
        if part in ("", ".", "..") or part != part.rstrip(" .") or part.lower().split(".")[0] in WINDOWS_RESERVED:
            raise Refused("descriptor_invalid", f"unsafe payload path {name!r}")
    return path


def is_link(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def check_no_links(path: Path) -> None:
    current = Path(os.path.abspath(str(path)))
    for part in (current, *current.parents):
        if os.path.lexists(part) and is_link(part):
            raise Refused("link_refused", f"a link, junction or reparse point is on the way to {path}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def walk_files(root: Path) -> dict[str, Path]:
    """Every regular file under root by POSIX relative path; links and special files refuse."""
    files: dict[str, Path] = {}
    folded: set[str] = set()
    for current, dirs, names in os.walk(root, followlinks=False):
        for name in dirs:
            if is_link(Path(current) / name):
                raise Refused("link_refused", f"payload holds a link or junction: {name}")
        for name in names:
            full = Path(current) / name
            if is_link(full) or not stat.S_ISREG(os.lstat(full).st_mode):
                raise Refused("link_refused", f"payload holds a link or special file: {name}")
            rel = full.relative_to(root).as_posix()
            if rel.casefold() in folded:
                raise Refused("descriptor_invalid", f"payload holds two files named {rel!r} ignoring case")
            folded.add(rel.casefold())
            files[rel] = full
    return files


# ---------------------------------------------------------------------------
# Descriptor and pointer
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Descriptor:
    version: str
    entry_point: str
    smoke_args: tuple[str, ...]
    health_args: tuple[str, ...]
    inventory: dict[str, tuple[int, str]]


def _args(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or len(value) > MAX_ARGS or not all(
            isinstance(a, str) and a and len(a) <= MAX_ARG_CHARS and "\x00" not in a for a in value):
        raise Refused("descriptor_invalid", f"descriptor {label} must be a non-empty short list of non-empty strings")
    return tuple(value)


def parse_descriptor(obj: dict[str, Any], *, release: bool = False) -> Descriptor:
    """Closed ``helen.suite.descriptor/1``. ``release`` also pins the smoke and health argument
    lists to exactly ``["--smoke"]`` and ``["--health"]``."""
    _exact_keys(obj, DESCRIPTOR_KEYS, "descriptor")
    if obj["schema"] != DESCRIPTOR_SCHEMA:
        raise Refused("descriptor_invalid", f"descriptor schema must be {DESCRIPTOR_SCHEMA!r}")
    canonical_version(obj["version"])
    inventory: dict[str, tuple[int, str]] = {}
    folded: set[str] = set()
    items = obj["inventory"]
    if not isinstance(items, list) or not items:
        raise Refused("descriptor_invalid", "descriptor inventory must be a non-empty list")
    for item in items:
        _exact_keys(item, INVENTORY_KEYS, "inventory item")
        rel = safe_relative(item["path"]).as_posix()
        if rel in (DESCRIPTOR_NAME, CATALOG_NAME) or rel.casefold() in folded:
            raise Refused("descriptor_invalid", f"inventory path {rel!r} is reserved or listed twice")
        size, digest = item["size"], item["sha256"]
        if type(size) is not int or size < 0 or not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise Refused("descriptor_invalid", f"inventory item {rel!r} has a bad size or sha256")
        folded.add(rel.casefold())
        inventory[rel] = (size, digest)
    entry = obj["entry_point"]
    if not isinstance(entry, str) or entry not in inventory or not entry.lower().endswith(ENTRY_SUFFIXES):
        raise Refused("descriptor_invalid", "entry_point must be an inventoried .py, .pyw or .exe")
    smoke_args, health_args = _args(obj["smoke_args"], "smoke_args"), _args(obj["health_args"], "health_args")
    if smoke_args == health_args:
        raise Refused("descriptor_invalid", "descriptor smoke_args and health_args must differ")
    if release and (smoke_args != RELEASE_SMOKE_ARGS or health_args != RELEASE_HEALTH_ARGS):
        raise Refused("descriptor_invalid", 'a release descriptor must declare smoke_args ["--smoke"] and '
                                            'health_args ["--health"]')
    return Descriptor(obj["version"], entry, smoke_args, health_args, inventory)


@dataclass(frozen=True)
class Pointer:
    version: str
    catalog_sha256: str

    def as_json(self) -> dict[str, str]:
        return {"version": self.version, "catalog_sha256": self.catalog_sha256}


def parse_pointer(obj: dict[str, Any]) -> Pointer:
    if set(obj) != POINTER_KEYS:
        raise Refused("pointer_invalid", "current.json must hold exactly version and catalog_sha256")
    canonical_version(obj["version"])
    if not isinstance(obj["catalog_sha256"], str) or not SHA256_RE.fullmatch(obj["catalog_sha256"]):
        raise Refused("pointer_invalid", "current.json catalog_sha256 must be lowercase 64-hex")
    return Pointer(obj["version"], obj["catalog_sha256"])


@dataclass(frozen=True)
class Layout:
    root: Path

    @property
    def versions(self) -> Path:
        return self.root / VERSIONS_DIR

    @property
    def staging(self) -> Path:
        return self.root / STAGING_DIR

    @property
    def updater(self) -> Path:
        return self.root / "State" / "updater"

    @property
    def current(self) -> Path:
        return self.updater / "current.json"

    @property
    def lock(self) -> Path:
        return self.updater / "updater.lock"


def read_pointer(layout: Layout) -> Pointer | None:
    if is_link(layout.current):
        raise Refused("link_refused", "current.json is a link or reparse point")
    try:
        return parse_pointer(read_strict_json(layout.current, "current.json"))
    except FileNotFoundError:
        return None


def verify_payload(payload: Path, *, expected_version: str | None = None,
                   expected_catalog_sha256: str | None = None, release: bool = False) -> tuple[Descriptor, str]:
    """Exact inventory (no extra, no missing file), sizes and SHA-256; returns (descriptor, catalog SHA-256)."""
    check_no_links(payload)
    if not payload.is_dir():
        raise Refused("payload_missing", f"payload folder not found: {payload}")
    files = walk_files(payload)
    if DESCRIPTOR_NAME not in files or CATALOG_NAME not in files:
        raise Refused("descriptor_invalid", f"payload must hold {DESCRIPTOR_NAME} and {CATALOG_NAME}")
    descriptor = parse_descriptor(read_strict_json(files[DESCRIPTOR_NAME], DESCRIPTOR_NAME), release=release)
    if expected_version is not None and descriptor.version != expected_version:
        raise Refused("version_mismatch", f"payload is {descriptor.version}, expected {expected_version}")
    expected = set(descriptor.inventory) | {DESCRIPTOR_NAME, CATALOG_NAME}
    if set(files) != expected:
        extra, missing = sorted(set(files) - expected), sorted(expected - set(files))
        raise Refused("inventory_mismatch", f"payload files differ from the inventory (extra={extra[:5]}, "
                                            f"missing={missing[:5]})")
    for rel, (size, digest) in descriptor.inventory.items():
        path = files[rel]
        if path.stat().st_size != size or not hmac.compare_digest(sha256_file(path), digest):
            raise Refused("inventory_mismatch", f"{rel} does not match its size or SHA-256")
    catalog_sha = sha256_file(files[CATALOG_NAME])
    if expected_catalog_sha256 is not None and not hmac.compare_digest(catalog_sha, expected_catalog_sha256):
        raise Refused("catalog_mismatch", "helen-suite.cat does not match the pinned catalog SHA-256")
    return descriptor, catalog_sha


def _trust_path() -> Path | None:
    """helen_trust.py next to this file (source tree, portable bundle), else in the installed
    layout: Suite\\wizard\\helen_trust.py (setup) or Suite\\helen_trust.py (portable)."""
    here = Path(__file__).resolve().parent
    for candidate in (here / "helen_trust.py", here.parent / "wizard" / "helen_trust.py",
                      here.parent / "helen_trust.py"):
        if candidate.is_file() and not is_link(candidate):
            return candidate
    return None


def _load_trust() -> Any:
    path = _trust_path()
    if path is None:
        raise Refused("trust_unavailable", "helen_trust.py is missing next to the launcher")
    loaded = sys.modules.get("helen_trust")
    if loaded is not None and os.path.normcase(str(getattr(loaded, "__file__", ""))) == os.path.normcase(str(path)):
        return loaded
    spec = importlib.util.spec_from_file_location("helen_trust", path)
    if spec is None or spec.loader is None:
        raise Refused("trust_unavailable", "helen_trust.py cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules["helen_trust"] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop("helen_trust", None)
        raise
    return module


def verify_signed_payload(payload: Path, publisher_pins: Sequence[str], *, trust: Any = None,
                          now: int | None = None, expected_version: str | None = None,
                          expected_catalog_sha256: str | None = None) -> tuple[Descriptor, str]:
    """Catalog membership and signer first (descriptor.json authenticated before it is parsed),
    then the exact inventory under the release descriptor rules. No pin refuses: a signed check
    never degrades to hash-only."""
    if not publisher_pins:
        raise Refused("pin_required", "a signed payload check needs at least one publisher pin")
    check_no_links(payload)
    trust = trust or _load_trust()
    verdict = trust.verify_catalog_bundle(payload / CATALOG_NAME, payload, publisher_pins, now=now,
                                          descriptor=DESCRIPTOR_NAME)
    if not verdict.accepted:
        raise Refused(f"signature_{verdict.code}", f"payload signature refused: {verdict.message}")
    return verify_payload(payload, expected_version=expected_version,
                          expected_catalog_sha256=expected_catalog_sha256, release=True)


def check_payload(payload: Path, publisher_pins: Sequence[str] = (), *, release: bool = False, trust: Any = None,
                  now: int | None = None, expected_version: str | None = None,
                  expected_catalog_sha256: str | None = None) -> tuple[Descriptor, str]:
    """The one payload check every caller uses. With pins: catalog signer and membership, then the
    release descriptor rules. ``release`` without a pin refuses: a public release never falls back
    to hash-only. With neither: hash-only, for explicit smoke and local builds."""
    if publisher_pins:
        return verify_signed_payload(payload, publisher_pins, trust=trust, now=now, expected_version=expected_version,
                                     expected_catalog_sha256=expected_catalog_sha256)
    if release:
        raise Refused("pin_required", "a release payload needs a publisher pin; hash-only seeding is only for "
                                      "explicit smoke and local builds")
    return verify_payload(payload, expected_version=expected_version, expected_catalog_sha256=expected_catalog_sha256)


# ---------------------------------------------------------------------------
# Lock, atomic pointer write, platform floor
# ---------------------------------------------------------------------------

class InstallLock:
    """The updater's per-install lock: State\\updater\\updater.lock opened with share mode 0."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._handle: Any = None

    def __enter__(self) -> "InstallLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        check_no_links(self.path)
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                             wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
            kernel32.CreateFileW.restype = wintypes.HANDLE
            # GENERIC_READ|GENERIC_WRITE, share mode 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL
            handle = kernel32.CreateFileW(str(self.path), 0xC0000000, 0, None, 4, 0x80, None)
            if not handle or handle == ctypes.c_void_p(-1).value:
                raise LauncherError("locked", "another Helen update or install is running (updater.lock is held)")
            self._handle = (kernel32, handle)
        else:
            self._handle = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        return self

    def __exit__(self, *exc: object) -> None:
        if self._handle is None:
            return
        if os.name == "nt":
            kernel32, handle = self._handle
            kernel32.CloseHandle.argtypes = [ctypes_handle_type()]
            kernel32.CloseHandle(handle)
        else:
            os.close(self._handle)
        self._handle = None


def ctypes_handle_type() -> Any:
    from ctypes import wintypes
    return wintypes.HANDLE


def write_pointer_atomic(layout: Layout, pointer: Pointer) -> None:
    """Write a sibling temp file, flush it to disk, then replace current.json in one rename."""
    _replace_current_bytes(layout, (json.dumps(pointer.as_json(), separators=(",", ":")) + "\n").encode("ascii"))


def _replace_current_bytes(layout: Layout, data: bytes) -> None:
    layout.updater.mkdir(parents=True, exist_ok=True)
    check_no_links(layout.updater)
    temp = layout.updater / f".current.{secrets.token_hex(6)}.tmp"
    try:
        with open(temp, "xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, layout.current)
    finally:
        if temp.exists():
            temp.unlink()


def _snapshot_pointer(layout: Layout) -> bytes | None:
    """current.json byte for byte as it is now (None when it does not exist), so a failed
    activation can put it back exactly."""
    if is_link(layout.current):
        raise Refused("link_refused", "current.json is a link or reparse point")
    try:
        with open(layout.current, "rb") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def _restore_pointer(layout: Layout, prior: bytes | None) -> None:
    """Put current.json back as it was before this seed: the same bytes in one rename, or no file."""
    if prior is not None:
        _replace_current_bytes(layout, prior)
        return
    try:
        os.unlink(layout.current)
    except FileNotFoundError:
        pass


def updater_platform(root: Path) -> dict[str, Any]:
    """Whether this host supports the updater's POSIX-semantics pointer swap (Windows 10 1709+, NTFS)."""
    if os.name != "nt":
        return {"supported": False, "reason": "not_windows"}
    build = sys.getwindowsversion().build
    if build < MIN_UPDATER_BUILD:
        return {"supported": False, "reason": f"windows_build_{build}_below_{MIN_UPDATER_BUILD}"}
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    kernel32.GetVolumePathNameW.restype = wintypes.BOOL
    kernel32.GetVolumeInformationW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
                                               ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                                               ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD]
    kernel32.GetVolumeInformationW.restype = wintypes.BOOL
    existing = Path(os.path.abspath(str(root)))
    while not existing.exists() and existing.parent != existing:
        existing = existing.parent
    volume = ctypes.create_unicode_buffer(261)
    fs_name = ctypes.create_unicode_buffer(32)
    if not kernel32.GetVolumePathNameW(str(existing), volume, 261) or not kernel32.GetVolumeInformationW(
            volume.value, None, 0, None, None, None, fs_name, 32):
        return {"supported": False, "reason": "volume_unreadable"}
    if fs_name.value.upper() != "NTFS":
        return {"supported": False, "reason": f"filesystem_{fs_name.value or 'unknown'}_not_ntfs"}
    return {"supported": True, "reason": "ok", "build": build}


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------

def _same_tree(installed: Path, descriptor: Descriptor, catalog_sha: str, publisher_pins: Sequence[str] = (), *,
               release: bool = False, trust: Any = None, now: int | None = None) -> bool:
    """An installed folder counts as this payload only when the whole descriptor (entry point,
    smoke and health arguments, inventory), the catalog SHA-256 and, for a signed seed, the
    catalog signer and membership all match."""
    try:
        have, have_cat = check_payload(installed, publisher_pins, release=release, trust=trust, now=now,
                                       expected_version=descriptor.version, expected_catalog_sha256=catalog_sha)
    except LauncherError:
        return False
    return have == descriptor and hmac.compare_digest(have_cat, catalog_sha)


def _pointer_target_ok(version_dir: Path, pointer: Pointer, publisher_pins: Sequence[str] = (), *,
                       release: bool = False, trust: Any = None, now: int | None = None) -> bool:
    if not version_dir.is_dir() or is_link(version_dir):
        return False
    try:
        check_payload(version_dir, publisher_pins, release=release, trust=trust, now=now,
                      expected_version=pointer.version, expected_catalog_sha256=pointer.catalog_sha256)
    except LauncherError:
        return False
    return True


def _verify_before_activation(target: Path, descriptor: Descriptor, catalog_sha: str,
                              publisher_pins: Sequence[str] = (), *, release: bool = False, trust: Any = None,
                              now: int | None = None) -> None:
    """The last check before current.json may name versions\\<version>, promoted now or reused:
    a real folder whose whole descriptor (entry point, smoke and health arguments, inventory)
    equals the authenticated one, whose files and catalog match their SHA-256 and, for a signed
    seed, whose catalog signer and membership verify again on this folder."""
    if not target.is_dir() or is_link(target):
        raise Refused("activation_refused", f"versions\\{descriptor.version} is missing or is a link")
    try:
        have, have_cat = check_payload(target, publisher_pins, release=release, trust=trust, now=now,
                                       expected_version=descriptor.version, expected_catalog_sha256=catalog_sha)
    except LauncherError as exc:
        raise Refused("activation_refused", f"versions\\{descriptor.version} failed its last check before "
                                            f"activation ({exc.code}: {exc})") from exc
    if have != descriptor or not hmac.compare_digest(have_cat, catalog_sha):
        raise Refused("activation_refused", f"versions\\{descriptor.version} no longer matches the authenticated "
                                            "descriptor; current.json was not changed")


def _rename_retrying(src: Path, dst: Path) -> None:
    """os.rename that rides out a brief lock (a virus scanner or indexer holding a file just
    copied): Windows errors 5, 32 and 33 are retried after 100, 200 and 400 ms, then refused as
    ``file_locked``. Any other error is raised at once."""
    for delay in (*RENAME_RETRY_DELAYS, None):
        try:
            os.rename(src, dst)
            return
        except OSError as exc:
            if getattr(exc, "winerror", None) not in LOCKED_WINERRORS:
                raise
            if delay is None:
                raise LauncherError("file_locked", f"{src.name} is still locked after {len(RENAME_RETRY_DELAYS)} "
                                                   f"retries ({exc.strerror or exc})") from exc
            time.sleep(delay)


def _remove_staged(staged: Path, primary: BaseException | None) -> None:
    """Delete a seed's staged copy and say so when that fails. With a primary error already in
    flight, its code and type are kept and ``; staging cleanup failed (<name>): <error>`` is added
    to its message; with none, ``staging_cleanup_failed`` is raised."""
    if not os.path.lexists(staged):
        return
    try:
        shutil.rmtree(staged)
    except OSError as exc:
        if not os.path.lexists(staged):
            return
        note = f"staging cleanup failed ({staged.name}): {exc}"
        if primary is None:
            raise LauncherError("staging_cleanup_failed", note) from exc
        if isinstance(primary, LauncherError):
            primary.args = (f"{primary}; {note}", *primary.args[1:])
        elif isinstance(primary, OSError) and primary.strerror is not None:
            primary.strerror = f"{primary.strerror}; {note}"
        else:
            primary.add_note(note)


def _discard_promoted(layout: Layout, target: Path) -> None:
    """Remove a versions\\<version> folder this seed promoted. It is moved into .staging first, so a
    partly deleted folder never stays under versions\\ looking like an installed version. Fails
    closed: if versions\\<version> still exists afterwards, ``rollback_failed`` is raised."""
    doomed = layout.staging / f"rollback-{secrets.token_hex(6)}"
    errors: list[str] = []
    try:
        _rename_retrying(target, doomed)
    except (OSError, LauncherError) as exc:
        errors.append(f"move: {getattr(exc, 'strerror', None) or exc}")
        doomed = target  # delete it in place instead

    def note(_func: Any, _path: Any, exc: BaseException) -> None:
        errors.append(f"delete: {getattr(exc, 'strerror', None) or exc}")

    shutil.rmtree(doomed, onexc=note)  # a leftover under .staging is never launched; versions\ is checked below
    if os.path.lexists(target):
        raise LauncherError("rollback_failed", f"the seed failed and versions\\{target.name}, which it promoted, "
                                               f"could not be removed ({'; '.join(errors) or 'still present'})")


def seed(install_root: Path, payload: Path, *, publisher_pins: Sequence[str] = (), trust: Any = None,
         now: int | None = None, consume_payload: bool = False, release: bool = False, smoke: bool = False,
         python: Path | None = None) -> dict[str, Any]:
    """Install versions\\<version> from a verified payload and seed current.json (never downgrading
    a valid newer pointer). Fails closed: a missing payload, a refused check, a failed smoke, a
    failed last check before activation, or a failed pointer write or read-back raises. current.json
    is then put back byte for byte (or removed when there was none), and a versions\\<version>
    folder this call promoted is removed; a folder that existed before is never deleted. ``smoke``
    runs the candidate's smoke_args from its staged copy before the folder is promoted or activated."""
    layout = Layout(Path(os.path.abspath(str(install_root))))
    payload = Path(os.path.abspath(str(payload)))
    check_no_links(layout.root)
    if not os.path.lexists(payload):
        raise Refused("no_payload", f"payload folder not found: {payload}")
    descriptor, catalog_sha = check_payload(payload, publisher_pins, release=release, trust=trust, now=now)
    signed = bool(publisher_pins)
    candidate = Pointer(descriptor.version, catalog_sha)
    target = layout.versions / descriptor.version
    smoked: dict[str, Any] | None = None
    with InstallLock(layout.lock):
        check_no_links(layout.versions)
        promoted = False  # True only once this call has renamed its staged copy to versions\<version>
        if os.path.lexists(target):
            if not _same_tree(target, descriptor, catalog_sha, publisher_pins, release=release, trust=trust, now=now):
                raise Refused("version_conflict", f"versions\\{descriptor.version} already exists with different "
                                                  "bytes or signer; an installed version is never overwritten")
            installed = "reused"
            if smoke:
                smoked = run_smoke(target, descriptor, install_root=layout.root, python=python)
        else:
            layout.versions.mkdir(parents=True, exist_ok=True)
            layout.staging.mkdir(parents=True, exist_ok=True)
            staged = layout.staging / f"seed-{secrets.token_hex(6)}"
            try:
                shutil.copytree(payload, staged, symlinks=True)
                verify_payload(staged, expected_version=descriptor.version, expected_catalog_sha256=catalog_sha,
                               release=signed)
                if smoke:  # pre-activation smoke on the candidate's own staged copy
                    smoked = run_smoke(staged, descriptor, install_root=layout.root, python=python)
                    verify_payload(staged, expected_version=descriptor.version, expected_catalog_sha256=catalog_sha)
                # Same volume; fails rather than replace an existing folder. A brief scanner lock is
                # retried; a lasting one is file_locked, with nothing promoted and current.json untouched.
                _rename_retrying(staged, target)
                promoted = True
            except BaseException as primary:
                _remove_staged(staged, primary)  # keeps primary's code and type; adds any cleanup failure
                raise
            try:
                _remove_staged(staged, None)  # normally gone already: the rename moved it
            except LauncherError:
                _discard_promoted(layout, target)  # nothing activated; leave nothing half-installed
                raise
            installed = "installed"
        keep_promoted = False  # set only when current.json could not be put back and may name target
        try:
            status = "seeded"
            try:
                existing = read_pointer(layout)
            except Refused:
                existing = None  # a damaged pointer is repaired with the installed version
            if existing is not None:
                if existing == candidate:
                    status = "unchanged"
                elif canonical_version(existing.version) > canonical_version(candidate.version) and \
                        _pointer_target_ok(layout.versions / existing.version, existing, publisher_pins,
                                           release=release, trust=trust, now=now):
                    status = "preserved_newer"  # kept only after its descriptor, hashes and signer verify
            # Last check, right before current.json can change: the tree that would go live still
            # matches the authenticated descriptor and, for a signed seed, its signed catalog.
            _verify_before_activation(target, descriptor, catalog_sha, publisher_pins, release=release,
                                      trust=trust, now=now)
            # The active pointer is fixed here, under the lock: the candidate (just written and read
            # back, or already current) or the verified newer pointer that was kept.
            active = existing if status == "preserved_newer" else candidate
            if status == "seeded":
                prior = _snapshot_pointer(layout)
                try:
                    write_pointer_atomic(layout, candidate)
                    if read_pointer(layout) != candidate:
                        raise LauncherError("pointer_write_failed", "current.json does not hold the seeded version")
                except BaseException:
                    try:
                        _restore_pointer(layout, prior)
                    except (OSError, LauncherError) as exc:
                        keep_promoted = True  # never leave current.json naming a folder that was removed
                        reason = getattr(exc, "strerror", None) or exc
                        raise LauncherError("rollback_failed", "the seed failed and current.json could not be "
                                                               f"put back ({reason})") from exc
                    raise
        except BaseException:
            if promoted and not keep_promoted:
                _discard_promoted(layout, target)
            raise
    # Activation is committed. Nothing below reads current.json again, and nothing below can turn
    # this seed into a reported failure: a leftover payload or an unreadable volume is only reported.
    if consume_payload:
        shutil.rmtree(payload, ignore_errors=True)
    try:
        platform = updater_platform(layout.root)
    except OSError:
        platform = {"supported": False, "reason": "volume_unreadable"}
    return {"status": status, "installed": installed, "version": descriptor.version, "catalogSha256": catalog_sha,
            "active": active.as_json(), "signed": signed, "smoke": smoked, "platform": platform}


# ---------------------------------------------------------------------------
# Stable entry point
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Active:
    pointer: Pointer
    version_dir: Path
    descriptor: Descriptor
    entry: Path


def resolve_active(install_root: Path) -> Active | None:
    """Follow current.json to the active version and verify it; None only when no pointer exists."""
    layout = Layout(Path(os.path.abspath(str(install_root))))
    check_no_links(layout.root)
    pointer = read_pointer(layout)
    if pointer is None:
        return None
    version_dir = layout.versions / pointer.version
    if not version_dir.is_dir():
        raise Refused("version_missing", f"current.json names {pointer.version}, which is not installed")
    descriptor, _ = verify_payload(version_dir, expected_version=pointer.version,
                                   expected_catalog_sha256=pointer.catalog_sha256)
    entry = version_dir.joinpath(*PurePosixPath(descriptor.entry_point).parts)
    return Active(pointer, version_dir, descriptor, entry)


def entry_command(install_root: Path, entry: Path, args: Sequence[str], python: Path | None = None) -> list[str]:
    suffix = entry.suffix.lower()
    if suffix == ".exe":
        return [str(entry), *args]
    runtime = Path(os.path.abspath(str(install_root))) / "runtime" / "python"
    interpreter = python or runtime / ("pythonw.exe" if suffix == ".pyw" else "python.exe")
    if suffix == ".pyw" and python is None and not interpreter.is_file():
        interpreter = runtime / "python.exe"
    if not Path(interpreter).is_file():
        # No bare "python" from PATH: only the bundled runtime runs Helen code.
        raise LauncherError("runtime_missing", f"the bundled Python runtime is missing: {interpreter}")
    return [str(interpreter), "-I", "-B", str(entry), *args]


def launch(install_root: Path, args: Sequence[str] = (), *, base_entry: str | None = None,
           python: Path | None = None) -> int:
    root = Path(os.path.abspath(str(install_root)))
    active = resolve_active(root)
    if active is None:
        if base_entry is None:
            raise LauncherError("not_installed", "no State\\updater\\current.json and no --base-entry")
        entry = root.joinpath(*safe_relative(base_entry).parts)
        check_no_links(entry)
        if not entry.is_file() or not entry.name.lower().endswith(ENTRY_SUFFIXES):
            raise LauncherError("not_installed", f"base entry {base_entry!r} is not installed")
        cwd = entry.parent
    else:
        entry, cwd = active.entry, active.version_dir
    return subprocess.call(entry_command(root, entry, args, python), cwd=str(cwd))


def _probe(install_root: Path, version_dir: Path, descriptor: Descriptor, args: Sequence[str], *,
           python: Path | None, timeout: float) -> tuple[bool, str]:
    """Run the entry point with args from its own folder. Passing means exit 0 and a last stdout
    line that is a JSON object reporting the descriptor's own version."""
    entry = version_dir.joinpath(*PurePosixPath(descriptor.entry_point).parts)
    try:
        proc = subprocess.run(entry_command(install_root, entry, args, python), cwd=str(version_dir),
                              capture_output=True, timeout=min(timeout, 30), check=False,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return False, "timeout"
    lines = proc.stdout.decode("utf-8", errors="replace").strip().splitlines()
    try:
        reported = json.loads(lines[-1]).get("version") if lines else None
    except (ValueError, AttributeError):
        reported = None
    passed = proc.returncode == 0 and reported == descriptor.version
    return passed, "ok" if passed else (f"exit_{proc.returncode}" if proc.returncode else f"reported_{reported!r}")


def run_smoke(candidate_dir: Path, descriptor: Descriptor, *, install_root: Path | None = None,
              python: Path | None = None, timeout: float = SMOKE_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Pre-activation smoke: run the candidate's smoke_args from its own folder. Refuses unless it
    exits 0 and reports its own version. A smoke run never activates anything."""
    root = Path(os.path.abspath(str(install_root or candidate_dir)))
    passed, reason = _probe(root, candidate_dir, descriptor, descriptor.smoke_args, python=python, timeout=timeout)
    if not passed:
        raise Refused("smoke_failed", f"candidate {descriptor.version} failed its smoke check ({reason})")
    return {"passed": True, "version": descriptor.version, "args": list(descriptor.smoke_args)}


def verify_candidate(payload: Path, publisher_pins: Sequence[str] = (), *, release: bool = False,
                     smoke: bool = False, python: Path | None = None, trust: Any = None,
                     now: int | None = None) -> dict[str, Any]:
    """Check a candidate payload without installing it: signer and catalog (with pins), exact
    inventory, descriptor rules and, with ``smoke``, a smoke run from the payload folder (which is
    verified again afterwards, so the smoke run cannot have changed it)."""
    payload = Path(os.path.abspath(str(payload)))
    if not os.path.lexists(payload):
        raise Refused("no_payload", f"payload folder not found: {payload}")
    descriptor, catalog_sha = check_payload(payload, publisher_pins, release=release, trust=trust, now=now)
    smoked = None
    if smoke:
        smoked = run_smoke(payload, descriptor, install_root=payload, python=python)
        verify_payload(payload, expected_version=descriptor.version, expected_catalog_sha256=catalog_sha)
    return {"status": "verified", "version": descriptor.version, "catalogSha256": catalog_sha,
            "signed": bool(publisher_pins), "smoke": smoked}


def health(install_root: Path, *, python: Path | None = None, timeout: float = HEALTH_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Run the active version's health check through current.json; the reported version must match."""
    root = Path(os.path.abspath(str(install_root)))
    active = resolve_active(root)
    if active is None:
        raise LauncherError("not_installed", "no State\\updater\\current.json; nothing to check")
    healthy, reason = _probe(root, active.version_dir, active.descriptor, active.descriptor.health_args,
                             python=python, timeout=timeout)
    return {"healthy": healthy, "reason": reason, "version": active.pointer.version,
            "catalog_sha256": active.pointer.catalog_sha256, "via": "stable-launcher"}


def smoke_active(install_root: Path, *, python: Path | None = None) -> dict[str, Any]:
    """``Helen-Suite.cmd --smoke``: the active version's smoke check through current.json."""
    root = Path(os.path.abspath(str(install_root)))
    active = resolve_active(root)
    if active is None:
        raise LauncherError("not_installed", "no State\\updater\\current.json; nothing to check")
    report = run_smoke(active.version_dir, active.descriptor, install_root=root, python=python)
    return {**report, "catalog_sha256": active.pointer.catalog_sha256, "via": "stable-launcher"}


# ---------------------------------------------------------------------------
# Release helper
# ---------------------------------------------------------------------------

def make_descriptor(payload: Path, version: str, entry_point: str, smoke_args: Sequence[str] = RELEASE_SMOKE_ARGS,
                    health_args: Sequence[str] = RELEASE_HEALTH_ARGS) -> dict[str, Any]:
    """Write descriptor.json for a payload folder (run before the catalog is built and signed).
    The defaults are the only release argument lists, ``["--smoke"]`` and ``["--health"]``."""
    canonical_version(version)
    payload = Path(os.path.abspath(str(payload)))
    check_no_links(payload)
    files = walk_files(payload)
    inventory = [{"path": rel, "size": path.stat().st_size, "sha256": sha256_file(path)}
                 for rel, path in sorted(files.items()) if rel not in (DESCRIPTOR_NAME, CATALOG_NAME)]
    doc = {"schema": DESCRIPTOR_SCHEMA, "version": version, "entry_point": entry_point,
           "smoke_args": list(smoke_args), "health_args": list(health_args), "inventory": inventory}
    parse_descriptor(doc)
    (payload / DESCRIPTOR_NAME).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_ERROR)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog=TOOL, description="Helen Suite stable launcher (exit 0 ok, 2 refused, 1 error).")
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("seed", help="Install versions\\<version> from a payload and seed current.json.")
    s.add_argument("--install-root", required=True)
    s.add_argument("--payload", required=True)
    s.add_argument("--publisher-pin", action="append", default=[], metavar="HEX")
    s.add_argument("--consume-payload", action="store_true", help="Delete the payload folder after seeding.")
    s.add_argument("--release", action="store_true", help="Public release: a publisher pin is required.")
    s.add_argument("--smoke", action="store_true", help="Smoke-run the staged candidate before activation.")
    s.add_argument("--python", help="Interpreter for the smoke run (default: the install root's bundled runtime).")
    v = sub.add_parser("verify", help="Check a candidate payload without installing it.")
    v.add_argument("--payload", required=True)
    v.add_argument("--publisher-pin", action="append", default=[], metavar="HEX")
    v.add_argument("--release", action="store_true", help="Public release: a publisher pin is required.")
    v.add_argument("--smoke", action="store_true", help="Smoke-run the candidate from its payload folder.")
    v.add_argument("--python", help="Interpreter for the smoke run of a .py or .pyw entry point.")
    lch = sub.add_parser("launch", help="Start the active version through current.json.")
    lch.add_argument("--install-root", required=True)
    lch.add_argument("--base-entry", help="Install-root-relative entry used only when no current.json exists.")
    lch.add_argument("args", nargs=argparse.REMAINDER)
    h = sub.add_parser("health", help="Health-check the active version through current.json.")
    h.add_argument("--install-root", required=True)
    m = sub.add_parser("make-descriptor", help="Write descriptor.json for a payload folder.")
    m.add_argument("--payload", required=True)
    m.add_argument("--version", required=True)
    m.add_argument("--entry-point", required=True)
    m.add_argument("--smoke-arg", action="append", default=None, help='Default: "--smoke".')
    m.add_argument("--health-arg", action="append", default=None, help='Default: "--health".')
    c = sub.add_parser("check-version", help="Is this a valid updater version?")
    c.add_argument("text")
    p = sub.add_parser("platform", help="Does this host support automatic updates?")
    p.add_argument("--install-root", required=True)
    return parser


def installed_root(script: Path | None = None) -> Path | None:
    """The Suite root when this file is the installed stable launcher
    (``launcher/helen_suite_launcher.py`` under the Suite root, next to its ``Helen-Suite.cmd``),
    else None."""
    here = Path(os.path.abspath(str(script or __file__))).parent
    if here.name.lower() != LAUNCHER_DIR or not (here.parent / STABLE_CMD_NAME).is_file():
        return None
    return here.parent


def _launcher_failure(code: str, message: str) -> int:
    sys.stderr.write(json.dumps({"launcher": "helen-suite", "error": code, "message": message}) + "\n")
    return LAUNCHER_FAILURE


def stable_entry(argv: Sequence[str], *, root: Path | None = None, python: Path | None = None) -> int:
    """``Helen-Suite.cmd [ARGS...]``: follow current.json now and run the active entry point with
    ARGS, returning its exit code. ``--health`` alone runs the pointer-following health check.
    Launcher failures print one JSON line on stderr and exit 70, as in the W2 reference launcher."""
    root = root or installed_root()
    if root is None:
        return _launcher_failure("not_installed", f"{STABLE_CMD_NAME} is not next to the {LAUNCHER_DIR} folder")
    args = list(argv)
    try:
        if args == ["--health"]:
            report = health(root, python=python)
            print(json.dumps(report))
            return EXIT_OK if report["healthy"] else EXIT_UNHEALTHY
        if args == ["--smoke"]:
            try:
                print(json.dumps(smoke_active(root, python=python)))
            except Refused as exc:
                if exc.code != "smoke_failed":
                    raise
                print(json.dumps({"passed": False, "reason": str(exc), "via": "stable-launcher"}))
                return EXIT_UNHEALTHY
            return EXIT_OK
        if args[:1] == ["--"]:
            args = args[1:]  # "Helen-Suite.cmd -- seed" passes "seed" through to the application
        active = resolve_active(root)
        if active is None:
            return _launcher_failure("not_installed", "State\\updater\\current.json does not exist")
        command = entry_command(root, active.entry, args, python)
    except LauncherError as exc:
        return _launcher_failure(exc.code, str(exc))
    except (OSError, ValueError) as exc:
        return _launcher_failure("io_error", str(exc))
    return subprocess.run(command, check=False).returncode


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--health"] and "--install-root" in argv:
        argv[0] = "health"  # explicit form: --health --install-root DIR
    elif not argv or argv[0] not in SUBCOMMANDS:
        return stable_entry(argv)  # Helen-Suite.cmd and shortcuts: pass-through to the active version
    args = build_parser().parse_args(argv)
    try:
        if args.command == "seed":
            print(json.dumps(seed(Path(args.install_root), Path(args.payload), publisher_pins=args.publisher_pin,
                                  consume_payload=args.consume_payload, release=args.release, smoke=args.smoke,
                                  python=Path(args.python) if args.python else None), indent=2))
        elif args.command == "verify":
            print(json.dumps(verify_candidate(Path(args.payload), args.publisher_pin, release=args.release,
                                              smoke=args.smoke, python=Path(args.python) if args.python else None),
                             indent=2))
        elif args.command == "launch":
            extra = list(args.args)
            if extra[:1] == ["--"]:
                extra = extra[1:]
            return launch(Path(args.install_root), extra, base_entry=args.base_entry)
        elif args.command == "health":
            report = health(Path(args.install_root))
            print(json.dumps(report))
            return EXIT_OK if report["healthy"] else EXIT_UNHEALTHY
        elif args.command == "make-descriptor":
            make_descriptor(Path(args.payload), args.version, args.entry_point,
                            args.smoke_arg or RELEASE_SMOKE_ARGS, args.health_arg or RELEASE_HEALTH_ARGS)
        elif args.command == "check-version":
            canonical_version(args.text)
            print(f"{args.text} is a valid updater version")
        else:
            report = updater_platform(Path(args.install_root))
            print(json.dumps(report))
            return EXIT_OK if report["supported"] else EXIT_REFUSED
    except LauncherError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)}), file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(json.dumps({"error": "io_error", "message": str(exc)}), file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
