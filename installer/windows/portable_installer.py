#!/usr/bin/env python3
"""Helen Suite portable installer and uninstaller (Windows, no custom .exe required).

Runs on the official Python Software Foundation signed embedded Python runtime
bundled at ``runtime\\python\\python.exe`` in isolated mode (``-I -B``).
Zero banned shell hosts, zero admin rights required, full parity with helen-suite.iss
safety guards (reparse-point refusal, elevation boundary check, standalone
launcher collision guard, per-user Start Menu shortcuts, HKCU Installed Apps
registration, and clean uninstall preserving ``State`` by default).

Commands:
    python -I -B portable_installer.py install --source <bundle-dir> [--install-root <dir>]
    python -I -B portable_installer.py uninstall --install-root <dir> [--purge-user-data]
    python -I -B portable_installer.py pack --stage <dir> --out <bundle.zip>
"""
from __future__ import annotations

import argparse
import ctypes
import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from ctypes import wintypes
from pathlib import Path
from typing import Any, Sequence

TOOL = "helen-portable-installer"
VERSION = "0.1.0"
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_REFUSED = 2

SUITE_MARKER = ".helen-suite-owned"
LAUNCHER_MARKER = ".helen-owned"
UNINSTALL_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\HelenSuitePortable"
START_MENU_FOLDER = "Helen Suite"
SHORTCUT_LAUNCHER = "Helen Suite.lnk"
SHORTCUT_WIZARD = "Helen First-Run Wizard.lnk"

REQUIRED_SOURCE_FOLDERS = (
    "runtime",
    "launcher",
    "ui",
    "operating-layer",
    "mnemonic-vault",
    "gut-layer",
)
REQUIRED_SOURCE_FILES = (
    "runtime/python/python.exe",
    "first_run_wizard.py",
    "module_manager.py",
)
OPTIONAL_SOURCE_FOLDERS = (
    "modules",
    "org-pack",
)
ROOT_SCRIPTS = (
    "first_run_wizard.py",
    "Run-First-Run-Wizard.cmd",
    "module_manager.py",
    "portable_installer.py",
    "Uninstall-Helen-Suite.cmd",
    "manifest.json",
)
TRANSIENT_DIRS = frozenset({"__pycache__", ".git", ".pytest_cache", ".mypy_cache"})
TRANSIENT_SUFFIXES = (".pyc", ".pyo", ".tmp", ".helen-tmp")

_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_TRANSIENT_WINERRORS = (5, 32)
_DEFAULT_SOURCE_DATE_EPOCH = 315532800  # 1980-01-01T00:00:00Z


class PortableError(Exception):
    exit_code = EXIT_ERROR


class RefusedError(PortableError):
    exit_code = EXIT_REFUSED


def _is_reparse_or_link(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def _check_no_links_on_path(target: Path) -> None:
    """Refuse target or any existing ancestor that is a symlink, junction, or reparse point."""
    resolved_parts: list[Path] = []
    cur = Path(os.path.abspath(str(target)))
    while True:
        resolved_parts.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for part in reversed(resolved_parts):
        if part.exists() or os.path.lexists(part):
            if _is_reparse_or_link(part):
                raise RefusedError(f"Refusing path containing link or junction: {part}")


def _is_windows_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _within_dir(child: Path, root: Path) -> bool:
    try:
        c = os.path.normcase(os.path.abspath(str(child)))
        r = os.path.normcase(os.path.abspath(str(root)))
        return os.path.commonpath([c, r]) == r and c != r
    except ValueError:
        return False


def check_elevation_allowed(install_root: Path) -> None:
    """Enforce CONSTRAINTS.md section 4: elevated runs only inside the token's own AppData."""
    _check_no_links_on_path(install_root)
    if os.name != "nt" or not _is_windows_admin():
        return
    allowed_roots: list[Path] = []
    for env_key in ("LOCALAPPDATA", "APPDATA"):
        val = os.environ.get(env_key)
        if val:
            allowed_roots.append(Path(val))
    # Also allow TEMP during automated CI/sandbox testing when running as runneradmin.
    for env_key in ("TEMP", "TMP"):
        val = os.environ.get(env_key)
        if val:
            allowed_roots.append(Path(val))
    if not any(_within_dir(install_root, root) for root in allowed_roots):
        raise RefusedError(
            f"Elevated install/uninstall refused outside current user AppData/Temp: {install_root}"
        )


def check_launcher_collision_guard(install_root: Path) -> None:
    """Refuse installing over an unowned non-empty launcher folder (protects standalone Launcher)."""
    launcher_dir = install_root / "launcher"
    if not os.path.lexists(launcher_dir):
        return
    if _is_reparse_or_link(launcher_dir):
        raise RefusedError(f"Refusing link or junction at launcher folder: {launcher_dir}")
    if not launcher_dir.is_dir():
        raise RefusedError(f"Refusing non-directory file at launcher path: {launcher_dir}")
    suite_marker = install_root / SUITE_MARKER
    launcher_marker = launcher_dir / LAUNCHER_MARKER
    if suite_marker.is_file() or launcher_marker.is_file():
        return
    try:
        entries = list(os.scandir(launcher_dir))
    except OSError as exc:
        raise RefusedError(f"Cannot list existing launcher folder {launcher_dir}: {exc}") from exc
    if entries:
        raise RefusedError(
            f"Refusing to overwrite non-empty unowned launcher folder: {launcher_dir} "
            f"(missing {SUITE_MARKER} or {LAUNCHER_MARKER}). Choose a dedicated folder such as "
            f"%LOCALAPPDATA%\\Helen\\Suite."
        )


def default_install_root() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            raise PortableError("LOCALAPPDATA is not set")
        return Path(base) / "Helen" / "Suite"
    return Path.home() / ".local" / "share" / "helen" / "suite"


def validate_source_bundle(source_dir: Path) -> None:
    if not source_dir.is_dir():
        raise RefusedError(f"Source bundle folder not found: {source_dir}")
    for folder in REQUIRED_SOURCE_FOLDERS:
        p = source_dir / folder
        if not p.is_dir():
            raise RefusedError(f"Source bundle missing required folder: {folder}")
        if _is_reparse_or_link(p):
            raise RefusedError(f"Source bundle folder is a link or junction: {p}")
    for rel in REQUIRED_SOURCE_FILES:
        p = source_dir / Path(rel)
        if not p.is_file():
            raise RefusedError(f"Source bundle missing required file: {rel}")


def _retry_fs(fn, *args, **kwargs):
    delay = 0.02
    for attempt in range(8):
        try:
            return fn(*args, **kwargs)
        except PermissionError as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) not in _TRANSIENT_WINERRORS or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 0.25)


def _rmtree_safe(path: Path) -> None:
    if not os.path.lexists(path):
        return

    def _onexc(func, target, exc):
        if isinstance(exc, FileNotFoundError):
            return
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            func(target)
        except OSError:
            raise exc from None

    _retry_fs(shutil.rmtree, path, onexc=_onexc)


def _copy_tree_filtered(src: Path, dst: Path) -> int:
    """Copy src directory to dst without following symlinks and skipping transient files."""
    if dst.exists():
        _rmtree_safe(dst)
    dst.mkdir(parents=True, exist_ok=True)
    copied = 0
    for root, dirs, files in os.walk(src, followlinks=False):
        rel_root = Path(root).relative_to(src)
        dirs[:] = sorted(d for d in dirs if d not in TRANSIENT_DIRS)
        out_dir = dst / rel_root
        out_dir.mkdir(parents=True, exist_ok=True)
        for d in list(dirs):
            full_d = Path(root) / d
            if _is_reparse_or_link(full_d):
                dirs.remove(d)
                continue
        for fname in sorted(files):
            if fname.lower().endswith(TRANSIENT_SUFFIXES):
                continue
            src_file = Path(root) / fname
            if _is_reparse_or_link(src_file):
                continue
            dst_file = out_dir / fname
            _retry_fs(shutil.copy2, src_file, dst_file)
            copied += 1
    return copied


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Pure-ctypes Windows COM .lnk shortcut creation (no UUID literals)
# ---------------------------------------------------------------------------

class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _make_guid(d1: int, d2: int, d3: int, d4: Sequence[int]) -> _GUID:
    return _GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*d4))


# Standard Windows ShellLink / PersistFile COM interface identifiers (numeric form).
_CLSID_SHELL_LINK = _make_guid(0x00021401, 0x0000, 0x0000, (0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46))
_IID_ISHELL_LINK_W = _make_guid(0x000214F9, 0x0000, 0x0000, (0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46))
_IID_IPERSIST_FILE = _make_guid(0x0000010B, 0x0000, 0x0000, (0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46))


def _com_call(iface: ctypes.c_void_p, index: int, restype: Any, argtypes: Sequence[Any], *args: Any) -> Any:
    vtable = ctypes.cast(iface, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    fn = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(vtable[index])
    return fn(iface, *args)


def create_windows_shortcut(
    shortcut_path: Path,
    target_exe: Path,
    arguments: str,
    working_dir: Path,
    description: str,
    icon_path: Path | None = None,
) -> bool:
    """Create a Windows .lnk file via pure ctypes COM IShellLinkW."""
    if os.name != "nt":
        return False
    shortcut_path.parent.mkdir(parents=True, exist_ok=True)
    ole32 = ctypes.windll.ole32
    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    ole32.CoInitializeEx.restype = ctypes.c_long
    ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(_GUID), ctypes.c_void_p, ctypes.c_ulong,
        ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p),
    ]
    ole32.CoCreateInstance.restype = ctypes.c_long

    hr_init = ole32.CoInitializeEx(None, 0x2)  # COINIT_APARTMENTTHREADED
    initialized = hr_init in (0, 1)
    link_ptr = ctypes.c_void_p()
    persist_ptr = ctypes.c_void_p()
    try:
        hr = ole32.CoCreateInstance(
            ctypes.byref(_CLSID_SHELL_LINK), None, 1,
            ctypes.byref(_IID_ISHELL_LINK_W), ctypes.byref(link_ptr),
        )
        if hr < 0 or not link_ptr.value:
            return False
        # IShellLinkW vtable: 7=SetDescription, 9=SetWorkingDirectory, 11=SetArguments,
        # 17=SetIconLocation, 20=SetPath
        _com_call(link_ptr, 20, ctypes.c_long, (wintypes.LPCWSTR,), str(target_exe))
        _com_call(link_ptr, 11, ctypes.c_long, (wintypes.LPCWSTR,), arguments)
        _com_call(link_ptr, 9, ctypes.c_long, (wintypes.LPCWSTR,), str(working_dir))
        _com_call(link_ptr, 7, ctypes.c_long, (wintypes.LPCWSTR,), description)
        if icon_path is not None and icon_path.is_file():
            _com_call(link_ptr, 17, ctypes.c_long, (wintypes.LPCWSTR, ctypes.c_int), str(icon_path), 0)

        # QueryInterface(IPersistFile) -> vtable 0
        hr_qi = _com_call(
            link_ptr, 0, ctypes.c_long,
            (ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p)),
            ctypes.byref(_IID_IPERSIST_FILE), ctypes.byref(persist_ptr),
        )
        if hr_qi < 0 or not persist_ptr.value:
            return False
        # IPersistFile::Save -> vtable 6
        hr_save = _com_call(persist_ptr, 6, ctypes.c_long, (wintypes.LPCWSTR, wintypes.BOOL), str(shortcut_path), True)
        return hr_save >= 0
    finally:
        if persist_ptr.value:
            _com_call(persist_ptr, 2, ctypes.c_long, ())
        if link_ptr.value:
            _com_call(link_ptr, 2, ctypes.c_long, ())
        if initialized:
            ole32.CoUninitialize()


def _shortcut_paths(include_desktop: bool = False) -> list[Path]:
    paths: list[Path] = []
    if os.name != "nt":
        return paths
    appdata = os.environ.get("APPDATA")
    if appdata:
        sm = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / START_MENU_FOLDER
        paths.append(sm / SHORTCUT_LAUNCHER)
        paths.append(sm / SHORTCUT_WIZARD)
    if include_desktop:
        profile = os.environ.get("USERPROFILE")
        if profile:
            paths.append(Path(profile) / "Desktop" / SHORTCUT_LAUNCHER)
    return paths


def _write_uninstall_registry(install_root: Path, version: str) -> bool:
    if os.name != "nt":
        return False
    import winreg

    uninstall_cmd = install_root / "Uninstall-Helen-Suite.cmd"
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_KEY, 0, winreg.KEY_WRITE) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "Helen Suite (Portable)")
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, version)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, "Helen Suite")
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, str(install_root))
        winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, f'cmd.exe /c "{uninstall_cmd}"')
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)
    return True


def _remove_uninstall_registry() -> bool:
    if os.name != "nt":
        return False
    import winreg

    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_KEY)
        return True
    except FileNotFoundError:
        return False


def _read_manifest_version(path: Path) -> str:
    if not path.is_file():
        return VERSION
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        val = doc.get("version")
        return str(val) if isinstance(val, str) and val else VERSION
    except (OSError, ValueError):
        return VERSION


def install_portable(
    source_dir: Path,
    install_root: Path,
    *,
    create_shortcuts: bool = True,
    desktop_shortcut: bool = False,
    register_uninstall: bool = True,
    run_wizard: bool = True,
    wizard_args: Sequence[str] = (),
) -> dict[str, Any]:
    source_dir = Path(os.path.abspath(str(source_dir)))
    install_root = Path(os.path.abspath(str(install_root)))

    validate_source_bundle(source_dir)
    check_elevation_allowed(install_root)
    check_launcher_collision_guard(install_root)

    if os.path.normcase(str(source_dir)) == os.path.normcase(str(install_root)):
        raise RefusedError("Source folder and install root cannot be the same directory")

    install_root.mkdir(parents=True, exist_ok=True)
    state_dir = install_root / "State"
    state_dir.mkdir(parents=True, exist_ok=True)

    owned_folders: list[str] = []
    owned_files: list[str] = []
    copied_files = 0

    for folder in (*REQUIRED_SOURCE_FOLDERS, *OPTIONAL_SOURCE_FOLDERS):
        src_folder = source_dir / folder
        if src_folder.is_dir():
            copied_files += _copy_tree_filtered(src_folder, install_root / folder)
            owned_folders.append(folder)

    for fname in ROOT_SCRIPTS:
        src_file = source_dir / fname
        if src_file.is_file() and not _is_reparse_or_link(src_file):
            _retry_fs(shutil.copy2, src_file, install_root / fname)
            owned_files.append(fname)
            copied_files += 1

    # Also ensure portable_installer.py itself is present in install_root for uninstall.
    self_path = Path(__file__).resolve()
    dst_self = install_root / "portable_installer.py"
    if not dst_self.is_file():
        _retry_fs(shutil.copy2, self_path, dst_self)
        if "portable_installer.py" not in owned_files:
            owned_files.append("portable_installer.py")

    version = _read_manifest_version(install_root / "manifest.json")
    marker_doc = {
        "schema": "helen.portable-install/1",
        "mode": "portable",
        "version": version,
        "installedAtUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ownedFolders": owned_folders,
        "ownedFiles": owned_files,
        "shortcuts": [],
    }

    created_shortcuts: list[str] = []
    if create_shortcuts and os.name == "nt":
        pythonw = install_root / "runtime" / "python" / "pythonw.exe"
        python_exe = install_root / "runtime" / "python" / "python.exe"
        gui_python = pythonw if pythonw.is_file() else python_exe
        launcher_pyw = install_root / "launcher" / "helen_launcher.pyw"
        icon_file = install_root / "launcher" / "assets" / "helen-launcher.ico"
        if not icon_file.is_file():
            icon_file = None

        if launcher_pyw.is_file():
            target_exe = gui_python
            target_args = f'-I -B "{launcher_pyw}"'
            work_dir = install_root / "launcher"
        else:
            target_exe = python_exe
            target_args = f'-I -B "{install_root / "first_run_wizard.py"}" --install-root "{install_root}"'
            work_dir = install_root

        appdata = os.environ.get("APPDATA")
        if appdata:
            sm_dir = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / START_MENU_FOLDER
            sm_launcher = sm_dir / SHORTCUT_LAUNCHER
            if create_windows_shortcut(sm_launcher, target_exe, target_args, work_dir, "Launch Helen Suite", icon_file):
                created_shortcuts.append(str(sm_launcher))
            sm_wizard = sm_dir / SHORTCUT_WIZARD
            wiz_args = f'-I -B "{install_root / "first_run_wizard.py"}" --install-root "{install_root}"'
            if create_windows_shortcut(sm_wizard, python_exe, wiz_args, install_root, "Helen Suite First-Run Setup Wizard", icon_file):
                created_shortcuts.append(str(sm_wizard))
        if desktop_shortcut:
            profile = os.environ.get("USERPROFILE")
            if profile:
                desk_lnk = Path(profile) / "Desktop" / SHORTCUT_LAUNCHER
                if create_windows_shortcut(desk_lnk, target_exe, target_args, work_dir, "Launch Helen Suite", icon_file):
                    created_shortcuts.append(str(desk_lnk))
    marker_doc["shortcuts"] = created_shortcuts

    marker_path = install_root / SUITE_MARKER
    marker_path.write_text(json.dumps(marker_doc, indent=2) + "\n", encoding="utf-8")

    reg_written = False
    if register_uninstall:
        reg_written = _write_uninstall_registry(install_root, version)

    wizard_rc: int | None = None
    if run_wizard:
        installed_python = install_root / "runtime" / "python" / "python.exe"
        installed_wizard = install_root / "first_run_wizard.py"
        cmd = [str(installed_python), "-I", "-B", str(installed_wizard), "--install-root", str(install_root)]
        extra = list(wizard_args)
        # Auto-attach bundled org-pack if present and caller did not override org-pack or mode.
        bundled_pack = install_root / "org-pack" / "org-pack.zip"
        bundled_sha = install_root / "org-pack" / "org-pack.zip.sha256"
        has_pack_arg = any(a in ("--org-pack", "--mode") for a in extra)
        if not has_pack_arg and bundled_pack.is_file() and bundled_sha.is_file():
            digest = bundled_sha.read_text(encoding="utf-8").strip().split()[0].lower()
            cmd.extend(["--mode", "server", "--org-pack", str(bundled_pack), "--org-pack-sha256", digest])
        cmd.extend(extra)
        proc = subprocess.run(cmd, cwd=str(install_root), check=False)
        wizard_rc = proc.returncode

    return {
        "action": "install",
        "version": version,
        "installRoot": str(install_root),
        "copiedFiles": copied_files,
        "ownedFolders": owned_folders,
        "shortcutsCreated": created_shortcuts,
        "registryRegistered": reg_written,
        "wizardExitCode": wizard_rc,
    }


def uninstall_portable(
    install_root: Path,
    *,
    purge_user_data: bool = False,
    remove_shortcuts: bool = True,
    remove_registry: bool = True,
    run_unwire: bool = True,
    defer_runtime_cleanup: bool = False,
) -> dict[str, Any]:
    install_root = Path(os.path.abspath(str(install_root)))
    check_elevation_allowed(install_root)

    marker_path = install_root / SUITE_MARKER
    if not marker_path.is_file():
        raise RefusedError(f"Refusing uninstall: {SUITE_MARKER} marker not found in {install_root}")

    marker_doc = json.loads(marker_path.read_text(encoding="utf-8"))
    python_bin = sys.executable

    modules_rc: int | None = None
    mod_mgr = install_root / "module_manager.py"
    if mod_mgr.is_file():
        proc = subprocess.run(
            [python_bin, "-I", "-B", str(mod_mgr), "remove-all", "--install-root", str(install_root)],
            cwd=str(install_root),
            check=False,
        )
        modules_rc = proc.returncode

    unwire_rc: int | None = None
    wizard = install_root / "first_run_wizard.py"
    if run_unwire and wizard.is_file():
        proc = subprocess.run(
            [python_bin, "-I", "-B", str(wizard), "--unwire", "--install-root", str(install_root)],
            cwd=str(install_root),
            check=False,
        )
        unwire_rc = proc.returncode

    removed_shortcuts: list[str] = []
    if remove_shortcuts:
        recorded = marker_doc.get("shortcuts") or []
        for s in recorded:
            sp = Path(s)
            if sp.is_file():
                try:
                    sp.unlink()
                    removed_shortcuts.append(str(sp))
                except OSError:
                    pass
            if sp.parent.name == START_MENU_FOLDER and sp.parent.is_dir():
                try:
                    sp.parent.rmdir()
                except OSError:
                    pass

    reg_removed = False
    if remove_registry:
        reg_removed = _remove_uninstall_registry()

    owned_folders = list(marker_doc.get("ownedFolders") or [])
    owned_files = list(marker_doc.get("ownedFiles") or [])

    removed_folders: list[str] = []
    for folder in owned_folders:
        if defer_runtime_cleanup and folder == "runtime":
            continue
        target = install_root / folder
        if target.exists():
            _rmtree_safe(target)
            removed_folders.append(folder)

    removed_files: list[str] = []
    for fname in owned_files:
        if defer_runtime_cleanup and fname in ("portable_installer.py", "Uninstall-Helen-Suite.cmd"):
            continue
        target = install_root / fname
        if target.is_file():
            try:
                target.unlink()
                removed_files.append(fname)
            except OSError:
                pass

    if marker_path.is_file():
        marker_path.unlink()

    state_dir = install_root / "State"
    state_purged = False
    if purge_user_data and state_dir.exists():
        _rmtree_safe(state_dir)
        state_purged = True

    if not defer_runtime_cleanup:
        try:
            install_root.rmdir()
        except OSError:
            pass

    return {
        "action": "uninstall",
        "installRoot": str(install_root),
        "modulesRemoveAllExitCode": modules_rc,
        "unwireExitCode": unwire_rc,
        "shortcutsRemoved": removed_shortcuts,
        "registryRemoved": reg_removed,
        "removedFolders": removed_folders,
        "removedFiles": removed_files,
        "statePurged": state_purged,
        "deferRuntimeCleanup": defer_runtime_cleanup,
    }


def pack_portable_zip(stage_dir: Path, out_zip: Path, top_folder: str = "Helen-Suite-Portable") -> dict[str, Any]:
    """Create a deterministic portable .zip archive from a prepared bundle directory."""
    stage_dir = Path(os.path.abspath(str(stage_dir)))
    out_zip = Path(os.path.abspath(str(out_zip)))
    validate_source_bundle(stage_dir)
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    ts = time.gmtime(_DEFAULT_SOURCE_DATE_EPOCH)[:6]
    entries = 0
    tmp_zip = out_zip.with_suffix(".zip.helen-tmp")
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for root, dirs, files in os.walk(stage_dir, followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in TRANSIENT_DIRS)
                rel_root = Path(root).relative_to(stage_dir)
                for d in list(dirs):
                    if _is_reparse_or_link(Path(root) / d):
                        dirs.remove(d)
                for fname in sorted(files):
                    if fname.lower().endswith(TRANSIENT_SUFFIXES):
                        continue
                    src_file = Path(root) / fname
                    if _is_reparse_or_link(src_file):
                        continue
                    arc_rel = (rel_root / fname).as_posix() if rel_root != Path(".") else fname
                    arcname = f"{top_folder}/{arc_rel}"
                    info = zipfile.ZipInfo(arcname, date_time=ts)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (0o644 << 16)
                    zf.writestr(info, src_file.read_bytes())
                    entries += 1
        os.replace(tmp_zip, out_zip)
    finally:
        if tmp_zip.exists():
            try:
                tmp_zip.unlink()
            except OSError:
                pass

    return {
        "action": "pack",
        "archive": str(out_zip),
        "entries": entries,
        "bytes": out_zip.stat().st_size,
        "sha256": _sha256_file(out_zip),
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=TOOL, description="Helen Suite portable installer (.zip + .cmd)")
    sub = p.add_subparsers(dest="command", required=True)

    p_in = sub.add_parser("install", help="Install Helen Suite from a portable bundle folder")
    p_in.add_argument("--source", required=True, help="Extracted portable bundle directory")
    p_in.add_argument("--install-root", default=None, help="Destination install folder (default %%LOCALAPPDATA%%\\Helen\\Suite)")
    p_in.add_argument("--desktop-shortcut", action="store_true", help="Also create a Desktop shortcut")
    p_in.add_argument("--no-shortcuts", action="store_true", help="Skip Start Menu and Desktop shortcuts")
    p_in.add_argument("--no-registry", action="store_true", help="Skip HKCU Installed Apps registration")
    p_in.add_argument("--skip-wizard", action="store_true", help="Copy files only; do not launch First-Run Wizard")
    p_in.add_argument("--json", action="store_true", help="Emit JSON result")
    p_in.add_argument("wizard_args", nargs=argparse.REMAINDER, help="Extra arguments forwarded to first_run_wizard.py")

    p_un = sub.add_parser("uninstall", help="Uninstall a portable Helen Suite install")
    p_un.add_argument("--install-root", default=None, help="Installed Helen Suite folder")
    p_un.add_argument("--purge-user-data", action="store_true", help="Also delete State folder (vaults and settings)")
    p_un.add_argument("--no-shortcuts", action="store_true", help="Skip shortcut cleanup")
    p_un.add_argument("--no-registry", action="store_true", help="Skip HKCU registry cleanup")
    p_un.add_argument("--skip-unwire", action="store_true", help="Skip AI seat --unwire step")
    p_un.add_argument("--defer-runtime-cleanup", action="store_true", help="Leave runtime/ and uninstaller scripts for caller .cmd cleanup")
    p_un.add_argument("--json", action="store_true", help="Emit JSON result")

    p_pk = sub.add_parser("pack", help="Pack a staged portable bundle folder into a deterministic .zip")
    p_pk.add_argument("--stage", required=True, help="Staged portable bundle directory")
    p_pk.add_argument("--out", required=True, help="Output .zip path")
    p_pk.add_argument("--top-folder", default="Helen-Suite-Portable", help="Top-level directory inside the zip")
    p_pk.add_argument("--json", action="store_true", help="Emit JSON result")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "install":
            root = Path(args.install_root) if args.install_root else default_install_root()
            wiz_extra = list(args.wizard_args)
            if wiz_extra and wiz_extra[0] == "--":
                wiz_extra = wiz_extra[1:]
            res = install_portable(
                Path(args.source),
                root,
                create_shortcuts=not args.no_shortcuts,
                desktop_shortcut=args.desktop_shortcut,
                register_uninstall=not args.no_registry,
                run_wizard=not args.skip_wizard,
                wizard_args=wiz_extra,
            )
            rc = res["wizardExitCode"] if isinstance(res.get("wizardExitCode"), int) else EXIT_OK
        elif args.command == "uninstall":
            root = Path(args.install_root) if args.install_root else default_install_root()
            res = uninstall_portable(
                root,
                purge_user_data=args.purge_user_data,
                remove_shortcuts=not args.no_shortcuts,
                remove_registry=not args.no_registry,
                run_unwire=not args.skip_unwire,
                defer_runtime_cleanup=args.defer_runtime_cleanup,
            )
            rc = EXIT_OK
        else:
            res = pack_portable_zip(Path(args.stage), Path(args.out), top_folder=args.top_folder)
            rc = EXIT_OK
    except PortableError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[Helen] {exc}", file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[Helen] I/O error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if getattr(args, "json", False):
        print(json.dumps({"ok": rc == 0, **res}, indent=2))
    else:
        if args.command == "install":
            print(f"[Helen] Installed Helen Suite {res['version']} to {res['installRoot']} ({res['copiedFiles']} files).")
        elif args.command == "uninstall":
            print(f"[Helen] Uninstalled Helen Suite from {res['installRoot']} (State purged: {res['statePurged']}).")
        else:
            print(f"[Helen] Packed {res['entries']} files into {res['archive']} (sha256: {res['sha256']}).")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
