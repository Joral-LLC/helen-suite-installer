#!/usr/bin/env python3
r"""Helen Suite release builder (CI and developer PCs).

Standard library only. Runs in isolated mode from anywhere:

    python -I -B installer/windows/build_release.py layout
    python -I -B installer/windows/build_release.py smoke-payload --dest build/input
    python -I -B installer/windows/build_release.py build --input build/input --out build/release
    python -I -B installer/windows/build_release.py build --input-archive payload.zip --input-sha256 HEX \
        --out build/release --release --expect-version 1.2.3
    python -I -B installer/windows/build_release.py checksums --dist build/release/dist
    python -I -B installer/windows/build_release.py verify --dist build/release/dist

What "build" does, in order. Every check runs before the first byte is written:
  1. Reads helen-suite.iss. Each "{#StageDir}\<folder>\*" entry in [Files] is a folder the payload
     must hold, installed to the same path under {app}. The module folders must match manifest.json
     wave2OptionalModules one for one, and every local source next to the .iss must exist.
  2. Checks the payload (a folder, or a zip verified by SHA-256 before it is opened): every folder
     the .iss installs is present and not empty, the launcher, runtime and MCP entry points exist,
     nothing lies outside the layout, there are no links or junctions, every name can be stored
     on Windows, and no file holds a private key. Transient files (__pycache__, *.pyc, editor and
     OS litter) are left out. Secret-looking files (.env files, SSH and certificate key stores,
     credential files) are left out and listed in the report.
  3. Copies the payload to <out>/stage, the folder CI passes to ISCC as /DStageDir.
  4. Writes <out>/dist/helen-module-<id>-<version>.zip for each Wave 2 module.
  5. Writes <out>/dist/helen-server-<version>.tar.gz from server/ with the same exclusions, so
     .env files, keys and transient files never reach the server bundle.
  6. Writes <out>/dist/manifest.json: manifest.json with each module's archive SHA-256 filled in,
     checked by tools/validate_manifest.py. --release applies the --strict-release rules (no
     placeholder may remain) and refuses a smoke payload: one that holds SMOKE-PAYLOAD.txt, or
     whose required files are empty or smoke-payload stand-ins. CI passes this file to ISCC as
     /DManifestFile so the installed module manager can verify module archives.
  7. Writes <out>/dist/SHA256SUMS.txt ("<sha256>  <name>" per artifact, sorted by name). Run
     "checksums" again after adding Helen-Suite-Setup.exe to the dist folder.

"verify" checks SHA256SUMS.txt against the dist folder (every file listed, nothing missing or
changed, sorted, LF endings) and, when dist/manifest.json is present, that every module archive and
the server bundle exist, that each module digest in the manifest matches, and that the archives
pass the same entry checks as the module manager.

Determinism: entries are sorted, every timestamp is SOURCE_DATE_EPOCH (default 1980-01-01, the
earliest time a zip can hold), owners are 0, permission bits are fixed (0644, 0755 for folders and
*.sh), and the gzip header holds no file name. The same inputs built with the same Python give
byte-identical artifacts.

Exit codes (the same convention as the installer scripts and the tools/ checkers):
  0  success
  2  refused: layout, safety, checksum or manifest check failed; nothing is left in --out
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
import sys
import tarfile
import time
import unicodedata
import zipfile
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

COMMANDS = ("layout", "smoke-payload", "build", "checksums", "verify")
STAGE_DIRNAME = "stage"
DIST_DIRNAME = "dist"
INPUT_DIRNAME = "input"
REPORT_NAME = "build-report.json"
SUMS_NAME = "SHA256SUMS.txt"
MANIFEST_NAME = "manifest.json"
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
MAX_INPUT_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024
MAX_INPUT_UNPACKED_BYTES = 16 * 1024 * 1024 * 1024
MAX_INPUT_ENTRIES = 200000

# Files the installed suite needs inside the payload beyond "the folder is not empty": the embedded
# runtime (Run-First-Run-Wizard.cmd), the launcher (helen-suite.iss LauncherExe) and the three MCP
# entry points (first_run_wizard.py MCP_ENTRYPOINTS). tests/test_build_release.py checks this table
# against all three sources.
REQUIRED_STAGE_FILES = (
    "runtime/python/python.exe",
    "launcher/{launcher_exe}",
    "launcher/mcp_server.py",
    "mnemonic-vault/mcp_server.py",
    "gut-layer/mcp_server.py",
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
        raise UnsafeInputError(f"{label}: absolute path {name!r}")
    parts = normalized.rstrip("/").split("/")
    if len(parts[0]) >= 2 and parts[0][1] == ":":
        raise UnsafeInputError(f"{label}: drive prefix in {name!r}")
    for part in parts:
        if part == "..":
            raise UnsafeInputError(f"{label}: {name!r} climbs out of its folder (path traversal)")
        if part in ("", "."):
            raise UnsafeInputError(f"{label}: empty path segment in {name!r}")
        if any(ch in _BAD_NAME_CHARS or ord(ch) < 0x20 for ch in part):
            raise UnsafeInputError(f"{label}: {name!r} has characters Windows cannot store")
        if part != part.rstrip(" .") or part.split(".")[0].lower() in _WINDOWS_RESERVED_NAMES:
            raise UnsafeInputError(f"{label}: {name!r} uses a reserved Windows name")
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


def _rmtree(path: Path) -> None:
    def retry_writable(func: Callable[..., Any], target: str, exc: BaseException) -> None:
        if isinstance(exc, FileNotFoundError):
            return
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except OSError:
            raise exc from None

    shutil.rmtree(path, onexc=retry_writable)


def _write_text(path: Path, text: str) -> None:
    with open(path, "x", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


# ---------------------------------------------------------------------------
# Manifest (through tools/validate_manifest.py, so there is one schema)
# ---------------------------------------------------------------------------

_VALIDATOR: ModuleType | None = None


def validator() -> ModuleType:
    global _VALIDATOR
    if _VALIDATOR is None:
        name = "helen_build_release_validate_manifest"
        spec = importlib.util.spec_from_file_location(name, VALIDATOR_PATH)
        if spec is None or spec.loader is None:
            raise IOFailure(f"cannot load the manifest validator {VALIDATOR_PATH}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module  # dataclasses look their module up while the file runs
        spec.loader.exec_module(module)
        _VALIDATOR = module
    return _VALIDATOR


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
    result = v.validate(doc)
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
        raise IOFailure(f"cannot read {iss_path}: {exc.strerror or exc}") from exc
    defines = {m.group("name"): m.group("value") for m in _DEFINE_RE.finditer(text)}
    launcher_exe = defines.get("LauncherExe")
    if not launcher_exe or "/" in launcher_exe or "\\" in launcher_exe:
        raise LayoutError(f"{iss_path}: #define LauncherExe must name the launcher program")
    stage_dirs: list[str] = []
    local_files: list[str] = []
    for line in _iss_section_lines(text, "files"):
        params = _iss_params(line)
        source, dest = params.get("Source", ""), params.get("DestDir", "")
        if source == _MANIFEST_SOURCE:
            continue
        if source.startswith(_STAGE_SOURCE):
            rest = source[len(_STAGE_SOURCE):]
            if not rest.endswith("\\*"):
                raise LayoutError(f"{iss_path}: payload entry {source!r} must copy a whole folder (\\*)")
            folder = check_relpath(rest[:-2], f"{iss_path} [Files]")
            if dest != "{app}\\" + rest[:-2]:
                raise LayoutError(f"{iss_path}: payload folder {folder!r} is installed to {dest!r}; the payload "
                                  "layout must mirror the install layout ({app}\\<same folder>)")
            if "recursesubdirs" not in params.get("Flags", "").split():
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


def collect_tree(root: Path, label: str) -> Tree:
    """Walk root without following links. Refuses links, junctions, special files, names Windows
    cannot store, case-insensitive duplicates and private keys; drops transient and secret files."""
    if _is_link(root):
        raise UnsafeInputError(f"{label} folder {root} is a link or junction; refused")
    if not root.is_dir():
        raise IOFailure(f"{label} folder not found: {root}")
    tree = Tree(root)
    seen: dict[str, str] = {}

    def remember(rel: str) -> None:
        key = unicodedata.normalize("NFC", rel).casefold()
        if key in seen:
            raise UnsafeInputError(f"{label}: {rel!r} and {seen[key]!r} differ only in letter case")
        seen[key] = rel

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        keep: list[str] = []
        for name in sorted(dirnames):
            path = base / name
            rel = check_relpath(path.relative_to(root).as_posix(), label)
            if _is_link(path):
                raise UnsafeInputError(f"{label}: {rel} is a link or junction; refused")
            reason = classify(name, is_dir=True)
            if reason:
                tree.excluded.append({"path": rel + "/", "reason": reason})
                continue
            remember(rel)
            tree.dirs.append(rel)
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = base / name
            rel = check_relpath(path.relative_to(root).as_posix(), label)
            if _is_link(path):
                raise UnsafeInputError(f"{label}: {rel} is a link; refused")
            reason = classify(name, is_dir=False)
            if reason:
                tree.excluded.append({"path": rel, "reason": reason})
                continue
            try:
                info = os.lstat(path)
            except OSError as exc:
                raise IOFailure(f"cannot read {path}: {exc.strerror or exc}") from exc
            if not stat.S_ISREG(info.st_mode):
                raise UnsafeInputError(f"{label}: {rel} is not a regular file; refused")
            try:
                if holds_private_key(path):
                    raise SecretError(f"{label}: {rel} contains a private key; remove it from the payload")
            except OSError as exc:
                raise IOFailure(f"cannot read {path}: {exc.strerror or exc}") from exc
            remember(rel)
            tree.files.append(FileEntry(rel, path, info.st_size))
    tree.files.sort(key=lambda e: e.rel)
    tree.dirs.sort()
    tree.excluded.sort(key=lambda e: e["path"])
    return tree


def check_payload(root: Path, layout: Layout) -> tuple[Tree, bool]:
    """Collect the payload and hold it to the .iss layout. Returns (tree, is_smoke_payload)."""
    tree = collect_tree(root, "payload")
    smoke = any(e.rel == SMOKE_MARKER for e in tree.files)
    tree.files = [e for e in tree.files if e.rel != SMOKE_MARKER]
    for entry in tree.files:
        if layout.owner(entry.rel) is None:
            raise LayoutError(f"payload file {entry.rel!r} is outside every folder helen-suite.iss installs; "
                              f"expected only {', '.join(layout.stage_dirs)}")
    for rel in tree.dirs:
        if not layout.allows_dir(rel):
            raise LayoutError(f"payload folder {rel!r} is not one helen-suite.iss installs")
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
            raise IOFailure(f"{entry.path} changed while the release was being built")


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
    """Sorted entries, one timestamp, Unix permission bits, no comment and no extra fields."""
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
                raise IOFailure(f"{entry.path} changed while the release was being built")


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
                    raise IOFailure(f"{entry.path} changed while the release was being built") from exc
                if src.read(1):
                    raise IOFailure(f"{entry.path} changed while the release was being built")


def check_zip(path: Path, label: str) -> tuple[int, int]:
    """Refuse an archive the module manager would refuse. Returns (files, unpacked bytes)."""
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, ValueError, EOFError) as exc:
        raise UnsafeInputError(f"{label} is not a valid zip file ({exc})") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read {label}: {exc.strerror or exc}") from exc
    seen: set[str] = set()
    files: set[str] = set()
    parents: set[str] = set()
    total = 0
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_INPUT_ENTRIES:
            raise UnsafeInputError(f"{label} has more than {MAX_INPUT_ENTRIES} entries; refused")
        for info in infos:
            rel = check_relpath(info.filename, label)
            if stat.S_ISLNK(info.external_attr >> 16):
                raise UnsafeInputError(f"{label}: entry {info.filename!r} is a symbolic link")
            if info.flag_bits & 0x1:
                raise UnsafeInputError(f"{label}: entry {info.filename!r} is encrypted")
            key = unicodedata.normalize("NFC", rel).casefold()
            if key in seen:
                raise UnsafeInputError(f"{label}: duplicate entry {info.filename!r}")
            seen.add(key)
            segments = key.split("/")
            parents.update("/".join(segments[:i]) for i in range(1, len(segments)))
            if info.filename.replace("\\", "/").endswith("/"):
                parents.add(key)
            else:
                files.add(key)
                total += info.file_size
                if total > MAX_INPUT_UNPACKED_BYTES:
                    raise UnsafeInputError(f"{label} unpacks to more than {MAX_INPUT_UNPACKED_BYTES} bytes; refused")
    if files & parents:
        raise UnsafeInputError(f"{label} uses one name for both a file and a folder; refused")
    if not files:
        raise UnsafeInputError(f"{label} holds no files; refused")
    return len(files), total


def check_tarball(path: Path, prefix: str, label: str) -> int:
    """Every member is a file or folder under prefix/ with a safe name. Returns the file count."""
    count = 0
    try:
        with tarfile.open(path, "r:gz") as tar:
            for member in tar:
                if member.name.rstrip("/") == prefix:
                    continue
                if not member.name.startswith(prefix + "/"):
                    raise UnsafeInputError(f"{label}: member {member.name!r} is outside {prefix}/")
                check_relpath(member.name[len(prefix) + 1:], label)
                if not (member.isreg() or member.isdir()):
                    raise UnsafeInputError(f"{label}: member {member.name!r} is not a plain file or folder")
                count += int(member.isreg())
    except (tarfile.TarError, EOFError, gzip.BadGzipFile) as exc:
        raise UnsafeInputError(f"{label} is not a valid .tar.gz ({exc})") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read {label}: {exc.strerror or exc}") from exc
    return count


def extract_input_archive(archive: Path, expected: str, dest: Path) -> None:
    """Verify the payload zip's SHA-256 before opening it, then unpack it with zip-slip checks."""
    expected = check_digest(expected, "--input-sha256")
    try:
        size = archive.stat().st_size
    except FileNotFoundError as exc:
        raise IOFailure(f"input archive not found: {archive}") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read input archive {archive}: {exc.strerror or exc}") from exc
    if size > MAX_INPUT_ARCHIVE_BYTES:
        raise UnsafeInputError(f"input archive is larger than {MAX_INPUT_ARCHIVE_BYTES} bytes; refused")
    actual = sha256_file(archive)
    if not hmac.compare_digest(actual, expected):
        raise ChecksumError(f"input archive SHA-256 mismatch (expected {expected}, got {actual}); refused before "
                            "unpacking")
    check_zip(archive, "input archive")
    dest.mkdir()
    root = dest.resolve()
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            rel = check_relpath(info.filename, "input archive")
            target = dest.joinpath(*rel.split("/"))
            if not _within(target.resolve(), root):
                raise UnsafeInputError(f"input archive entry escapes the payload folder: {info.filename!r}")
            if info.filename.replace("\\", "/").endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            remaining = info.file_size
            with zf.open(info) as src, open(target, "xb") as dst:
                while chunk := src.read(min(CHUNK_BYTES, remaining + 1)):
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise UnsafeInputError(f"input archive entry is larger than declared: {info.filename!r}")
                    dst.write(chunk)
            if remaining:
                raise UnsafeInputError(f"input archive entry is shorter than declared: {info.filename!r}")


# ---------------------------------------------------------------------------
# SHA256SUMS.txt
# ---------------------------------------------------------------------------

def dist_files(dist: Path) -> list[Path]:
    if _is_link(dist) or not dist.is_dir():
        raise IOFailure(f"dist folder not found: {dist}")
    found: list[Path] = []
    for path in dist.iterdir():
        if path.name == SUMS_NAME:
            continue
        if _is_link(path) or not path.is_file():
            raise TargetError(f"{path} is not a plain file; the dist folder must hold release files only")
        if not _SUMS_LINE_RE.fullmatch("0" * 64 + "  " + path.name):
            raise TargetError(f"{path.name!r} cannot be listed in {SUMS_NAME}")
        found.append(path)
    return sorted(found, key=lambda p: p.name)


def write_checksums(dist: Path) -> tuple[Path, int]:
    lines = [f"{sha256_file(path)}  {path.name}\n" for path in dist_files(dist)]
    if not lines:
        raise TargetError(f"{dist} holds no release files to list")
    target = dist / SUMS_NAME
    tmp = dist / (SUMS_NAME + ".tmp")
    try:
        with open(tmp, "w", encoding="ascii", newline="\n") as handle:
            handle.writelines(lines)
        os.replace(tmp, target)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)
    return target, len(lines)


def verify_dist(dist: Path) -> dict[str, Any]:
    """Check SHA256SUMS.txt against the folder, and the release manifest against the archives."""
    present = {path.name: path for path in dist_files(dist)}
    sums = dist / SUMS_NAME
    try:
        text = sums.read_bytes().decode("ascii")
    except FileNotFoundError as exc:
        raise ChecksumError(f"{sums} is missing") from exc
    except UnicodeDecodeError as exc:
        raise ChecksumError(f"{sums} is not plain ASCII") from exc
    except OSError as exc:
        raise IOFailure(f"cannot read {sums}: {exc.strerror or exc}") from exc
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
            problems.append(f"{name} is listed twice")
        listed[name] = match.group("digest")
        order.append(name)
    if order != sorted(order):
        problems.append(f"{SUMS_NAME} is not sorted by file name")
    for name in sorted(set(present) - set(listed)):
        problems.append(f"{name} is in the dist folder but not in {SUMS_NAME}")
    for name in sorted(set(listed) - set(present)):
        problems.append(f"{name} is listed in {SUMS_NAME} but missing")
    for name in sorted(set(listed) & set(present)):
        if not hmac.compare_digest(sha256_file(present[name]), listed[name]):
            problems.append(f"{name} does not match its SHA-256 in {SUMS_NAME}")
    modules: list[dict[str, Any]] = []
    manifest_path = dist / MANIFEST_NAME
    if manifest_path.name in present and not problems:
        doc = read_manifest(manifest_path)
        release = doc["version"]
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
            check_tarball(present[server], SERVER_PREFIX.format(version=release), server)
    if problems:
        raise ChecksumError("; ".join(problems))
    return {"tool": TOOL, "version": VERSION, "ok": True, "action": "verify", "distDir": str(dist),
            "entries": len(listed), "modules": modules, "warnings": [], "error": None}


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
        raise TargetError(f"{label} {path} is a link or junction; refused")
    if not os.path.lexists(path):
        return False
    if not path.is_dir():
        raise TargetError(f"{label} {path} is not a folder; refused")
    if any(path.iterdir()):
        raise TargetError(f"{label} {path} is not empty; use a fresh folder so no stale file is released")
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


def _cleanup_out(out: Path, existed: bool) -> str | None:
    """Remove what this run put in --out (it was empty or missing when the run started)."""
    try:
        if existed:
            for child in out.iterdir():
                if child.is_dir() and not _is_link(child):
                    _rmtree(child)
                else:
                    child.unlink()
        elif os.path.lexists(out):
            _rmtree(out)
    except OSError as exc:
        return f"could not clean {out}: {exc.strerror or exc}"
    return None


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
    out = opts.out.absolute()
    server_dir = opts.server_dir.absolute()
    sources = [server_dir] + ([opts.input_dir.absolute()] if opts.input_dir is not None else [])
    for source in sources:
        if _within(out, source) or _within(source, out):
            raise UsageError(f"--out {out} must not be inside, or contain, the source folder {source}")
    existed = _empty_target(out, "--out")
    warnings: list[str] = []
    try:
        out.mkdir(parents=True, exist_ok=True)
        if opts.input_archive is not None:
            payload_root = out / INPUT_DIRNAME
            extract_input_archive(opts.input_archive.absolute(), opts.input_sha256 or "", payload_root)
            payload_kind = "archive"
        else:
            payload_root = opts.input_dir.absolute()
            payload_kind = "folder"
        tree, smoke = check_payload(payload_root, layout)
        if opts.release and smoke:
            raise SmokePayloadError(f"the payload holds {SMOKE_MARKER}: a smoke-test payload is never released")
        if opts.release:
            standins = smoke_standins(tree, layout)
            if standins:
                raise SmokePayloadError("required payload files are empty or smoke-test stand-ins, so this payload "
                                        f"is never released: {', '.join(standins)}")
        if smoke:
            payload_kind = "smoke"
            warnings.append("smoke-test payload: the installer and archives are for pipeline tests only")
        server_tree = collect_tree(server_dir, "server bundle")
        if not server_tree.files:
            raise LayoutError(f"server bundle folder {server_dir} holds no files")
        if not any(e.rel == "docker-compose.yml" for e in server_tree.files):
            warnings.append("server/docker-compose.yml is not present yet; the server bundle holds documentation only")

        stage = out / STAGE_DIRNAME
        copy_tree(tree, stage)
        staged = collect_tree(stage, "stage")
        dist = out / DIST_DIRNAME
        dist.mkdir()
        digests: dict[str, str] = {}
        modules: list[dict[str, Any]] = []
        for module_id in layout.module_ids:
            files, dirs = staged.under(f"modules/{module_id}")
            name = MODULE_ARCHIVE.format(id=module_id, version=release)
            path = dist / name
            write_zip(path, files, dirs, opts.epoch)
            count, total = check_zip(path, name)
            digests[module_id] = sha256_file(path)
            modules.append({"id": module_id, "archive": name, "sha256": digests[module_id], "files": count,
                            "bytes": total})

        server_name = SERVER_ARCHIVE.format(version=release)
        server_path = dist / server_name
        write_tarball(server_path, SERVER_PREFIX.format(version=release), server_tree.files, server_tree.dirs,
                      opts.epoch)
        server_count = check_tarball(server_path, SERVER_PREFIX.format(version=release), server_name)

        release_doc = inject_digests(doc, digests)
        v = validator()
        result = v.validate(release_doc, strict_release=opts.release)
        if result.issues:
            mode = "--strict-release" if opts.release else "default"
            raise ManifestError(f"release manifest fails {mode} validation: {_issues_text(result.issues)}")
        manifest_path = dist / MANIFEST_NAME
        with open(manifest_path, "xb") as handle:
            handle.write(manifest_bytes(release_doc))
        sums_path, entries = write_checksums(dist)
    except BaseException:
        problem = _cleanup_out(out, existed)
        if problem:
            print(f"{TOOL}: warning: {problem}", file=sys.stderr)
        raise

    report = _base_report("build")
    report.update(
        releaseVersion=release, release=opts.release, payload=payload_kind, sourceDateEpoch=opts.epoch,
        stageDir=str(stage), distDir=str(dist),
        stage={"files": len(tree.files), "bytes": tree.bytes, "excluded": tree.excluded},
        modules=modules,
        server={"archive": server_name, "sha256": sha256_file(server_path), "files": server_count,
                "bytes": server_tree.bytes, "excluded": server_tree.excluded},
        manifest={"path": str(manifest_path), "sha256": sha256_file(manifest_path),
                  "placeholders": list(result.placeholders)},
        checksums={"path": str(sums_path), "entries": entries},
        warnings=warnings,
    )
    with open(out / REPORT_NAME, "x", encoding="utf-8", newline="\n") as handle:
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
        raise IOFailure(f"{exc.strerror or exc}") from exc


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
        lines.append(f"  manifest {report['manifest']['path']}")
        lines.append(f"  sums     {report['checksums']['path']} ({report['checksums']['entries']} entries)")
        excluded = report["stage"]["excluded"] + report["server"]["excluded"]
        for item in excluded:
            if item["reason"] == "secret":
                lines.append(f"  left out {item['path']} (secret-looking file)")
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
                        help="build: release gate (strict manifest rules, smoke payload refused).")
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
                  "release"},
        "checksums": {"dist"},
        "verify": {"dist"},
    }[args.command]
    for name in ("input_dir", "input_archive", "input_sha256", "out", "dest", "dist", "source_date_epoch",
                 "expect_version", "release"):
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
                       expect_version=args.expect_version, release=args.release)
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
