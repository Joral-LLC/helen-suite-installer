"""Tests for installer/windows/module_manager.py, the Wave 2 optional module manager.

Every test runs in a throw-away sandbox: a fake Helen install root holding Wave 1 Core files and
user State files, plus module archives built in memory. The environment is passed in explicitly,
so no real install is ever read or written. Fixtures that look like drive paths or network shares
are assembled at runtime, so this file stays clean under the repository privacy scan.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest import mock

import support

MM = support.module_manager()
SCAN = support.scanner()
MANAGER_PY = support.WINDOWS_DIR / "module_manager.py"
ISS_FILE = support.WINDOWS_DIR / "helen-suite.iss"
THIS_FILE = Path(__file__).resolve()
MANIFEST = support.REPO_ROOT / "manifest.json"

BS = "\\"
DRIVE = "".join(["C", ":"])
HOST = "".join(["p", "o", "wer", "s", "hell"])  # the banned scripting host
SHORT_HOST = "".join(["p", "w", "sh"])
EXT = "".join([".", "p", "s1"])
CORE_IDS = ("desktop-launcher", "operating-layer", "mnemonic-vault", "gut-layer")
MODULE_IDS = ("3d-engine", "2d-engine", "cad-bridge", "expense-reporter", "task-driver")
# The module manager's own files under State: the state file, its backup and the lock file. The
# lock file is created on the first write and then kept for good (see LockTests).
STATE_NAMES = ("installed-modules.json", "installed-modules.json.bak", "installed-modules.lock")
TAG = "a1b2c3d4e5f6"  # the 12 hex characters the module manager appends to its work folder names

CORE_FILES = {
    "launcher/mcp_server.py": b"# helen launcher entry point\n",
    "launcher/HelenLauncher.exe": b"MZ launcher stand-in",
    "ui/index.html": b"<!doctype html><title>Helen</title>\n",
    "operating-layer/skills/manifest.json": b'{"skills": []}\n',
    "mnemonic-vault/mcp_server.py": b"# mnemonic vault entry point\n",
    "gut-layer/mcp_server.py": b"# gut layer entry point\n",
    "runtime/python/python.exe": b"MZ runtime stand-in",
    "wizard/first_run_wizard.py": b"# wizard stand-in\n",
}
USER_STATE_FILES = {
    "State/helen-config.json": b'{"schema": "helen.desktop.config/1", "mode": "local-only"}\n',
    "State/mnemonic-vault/config.json": b'{"schema": "helen.mnemonic-vault.config/1"}\n',
    "State/mnemonic-vault/vault/notes/today.md": b"# private note\nkeep me byte for byte\n",
    "State/gut-layer/gut.sqlite3": bytes(range(256)) * 4,
}
V1 = {
    "module.json": b'{"id": "3d-engine", "build": 1}\n',
    "bin/adapter.py": b"print('adapter v1')\n",
    "assets/": b"",
    "assets/shader.bin": bytes(range(200)),
    "docs/OLD-ONLY.txt": b"removed by the upgrade\n",
}
V2 = {
    "module.json": b'{"id": "3d-engine", "build": 2}\n',
    "bin/adapter.py": b"print('adapter v2')\n",
    "bin/helper.py": b"print('new in v2')\n",
    "assets/shader.bin": bytes(range(255, 0, -1)),
}
OTHER = {"module.json": b'{"id": "2d-engine"}\n', "lib/vector.py": b"VECTOR = 2\n"}
OWNER_MARKER_TEXT = b"Created by Helen Suite Setup for this module. Uninstalling Helen Suite deletes this folder.\r\n"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_zip(entries: dict[str, bytes], symlink: str | None = None, extra: list[tuple[str, bytes]] = ()) -> bytes:
    """Build a zip in memory. Names are written exactly as given (no normalisation)."""
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns about the duplicate entries some tests need
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in [*entries.items(), *extra]:
                info = zipfile.ZipInfo(name)
                info.filename = name
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, data)
            if symlink:
                info = zipfile.ZipInfo(symlink)
                info.external_attr = 0o120777 << 16
                archive.writestr(info, "module.json")
    return buffer.getvalue()


class Box:
    """A fake Helen install root inside a temporary folder."""

    def __init__(self, test: unittest.TestCase) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="helen-modules-")
        test.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        home = self.base / "home"
        self.env = {"LOCALAPPDATA": str(self.base), "XDG_STATE_HOME": str(self.base), "HOME": str(home),
                    "USERPROFILE": str(home)}
        self.root = MM.default_install_root(self.env)
        self.downloads = self.base / "downloads"
        self.downloads.mkdir()
        manifest_bytes = MANIFEST.read_bytes()
        for rel, data in {**CORE_FILES, **USER_STATE_FILES, "manifest.json": manifest_bytes}.items():
            self.put(self.root / rel, data)

    @staticmethod
    def put(path: Path, data: bytes) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    @property
    def modules(self) -> Path:
        return self.root / "modules"

    @property
    def state_file(self) -> Path:
        return self.root / "State" / "installed-modules.json"

    @property
    def lock_file(self) -> Path:
        return self.root / "State" / MM.LOCK_FILENAME

    def archive(self, name: str, entries: dict[str, bytes], **kwargs) -> tuple[Path, str]:
        data = make_zip(entries, **kwargs)
        return self.put(self.downloads / name, data), sha256(data)

    def pinned_manifest(self, **digests: str) -> Path:
        """Copy of the repository manifest with real digests for the given module ids."""
        doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
        for item in doc["wave2OptionalModules"]:
            key = item["id"].replace("-", "_")
            if key in digests:
                if digests[key] is None:
                    del item["sha256"]
                else:
                    item["sha256"] = digests[key]
        return self.put(self.base / "pinned-manifest.json", json.dumps(doc, indent=2).encode("utf-8"))

    def run(self, *args: object, root: bool = True) -> tuple[int, dict]:
        argv = [str(a) for a in args] + ["--json"]
        if root:
            argv += ["--install-root", str(self.root)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = MM.main(argv, env=self.env)
        return code, json.loads(out.getvalue())

    def install(self, module: str, entries: dict[str, bytes], name: str = "module.zip",
                command: str = "install") -> tuple[int, dict]:
        path, digest = self.archive(name, entries)
        return self.run(command, "--module", module, "--archive", path, "--sha256", digest)

    def files(self) -> dict[str, str]:
        """Every file under the sandbox, as relative path -> SHA-256. The lock file is recorded by
        size only: while another process holds it, Windows refuses to read the locked byte."""
        found = {}
        for path in sorted(self.base.rglob("*")):
            if path.is_file():
                rel = path.relative_to(self.base).as_posix()
                found[rel] = (f"lock:{path.stat().st_size}" if path.name == MM.LOCK_FILENAME
                              else sha256(path.read_bytes()))
        return found

    def tree(self) -> set[str]:
        return {p.relative_to(self.base).as_posix() + ("/" if p.is_dir() else "") for p in self.base.rglob("*")}

    def protected(self) -> dict[str, bytes]:
        """Wave 1 Core and user State files: everything outside modules except the module manager's
        own state, backup and lock files (STATE_NAMES)."""
        found = {}
        for path in sorted(self.root.rglob("*")):
            rel = path.relative_to(self.root)
            if not path.is_file() or rel.parts[0] == "modules" or rel.as_posix() in [f"State/{n}" for n in STATE_NAMES]:
                continue
            found[rel.as_posix()] = path.read_bytes()
        return found

    def module_files(self, module: str) -> dict[str, bytes]:
        folder = self.modules / module
        return {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}

    def work_folders(self) -> list[str]:
        if not self.modules.is_dir():
            return []
        return sorted(p.name for p in self.modules.iterdir() if p.name.startswith("."))

    def lock_is_free(self) -> bool:
        """True when no process holds the state lock. Opens its own handle, as a second module
        manager would, so a lock held anywhere (this process included) is seen."""
        fd = os.open(self.lock_file, os.O_RDWR | getattr(os, "O_BINARY", 0))
        try:
            if not MM._try_lock(fd):
                return False
            MM._unlock(fd)
            return True
        finally:
            os.close(fd)

    def write_manifest(self, path: Path | None = None, drop: tuple[str, ...] = (), **digests: str) -> Path:
        """Write a manifest (by default the install's own manifest.json) with real digests for the
        given module ids and without the dropped module ids."""
        doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
        doc["wave2OptionalModules"] = [m for m in doc["wave2OptionalModules"] if m["id"] not in drop]
        for item in doc["wave2OptionalModules"]:
            key = item["id"].replace("-", "_")
            if key in digests:
                item["sha256"] = digests[key]
        return self.put(path or self.root / "manifest.json", json.dumps(doc, indent=2).encode("utf-8"))

    def place(self, module: str, entries: dict[str, bytes], *, marker: bool = True) -> Path:
        """Copy a module folder the way Helen-Suite-Setup.exe does: a folder that does not exist yet
        is first created with the .helen-owned marker (helen-suite.iss MarkNewModuleFolders, before
        any file is copied); then plain files are copied, no archive. marker=False copies into the
        folder without marking it, as setup does for a folder that was already there."""
        folder = self.modules / module
        if marker and not folder.exists():
            self.put(folder / MM.OWNER_MARKER, OWNER_MARKER_TEXT)
        for name, data in expected_files(entries).items():
            self.put(folder / name, data)
        return folder


def expected_files(entries: dict[str, bytes]) -> dict[str, bytes]:
    return {name: data for name, data in entries.items() if not name.endswith("/")}


def make_dir_link(target: Path, link: Path) -> None:
    """A junction on Windows (needs no extra privilege, unlike a symbolic link); a symlink elsewhere."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def tree_of(folder: Path) -> dict[str, bytes]:
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}


# ---------------------------------------------------------------------------
# list and status
# ---------------------------------------------------------------------------

class ListStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)

    def test_list_reads_wave2_modules_from_the_manifest(self):
        code, report = self.box.run("list")
        self.assertEqual(code, 0, report)
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual([m["id"] for m in report["modules"]], [m["id"] for m in manifest["wave2OptionalModules"]])
        self.assertEqual(tuple(m["id"] for m in report["modules"]), MODULE_IDS)
        for row, item in zip(report["modules"], manifest["wave2OptionalModules"]):
            self.assertEqual(row["name"], item["name"])
            self.assertEqual(row["status"], "absent")
            self.assertEqual(row["digest"], "placeholder")
            self.assertIsNone(row["manifestSha256"])
        self.assertTrue(set(CORE_IDS) <= set(report["coreComponents"]))
        self.assertEqual(report["releaseVersion"], manifest["version"])
        self.assertEqual(Path(report["manifest"]), self.box.root / "manifest.json")

    def test_status_of_a_fresh_install_lists_nothing(self):
        code, report = self.box.run("status")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["modules"], [])
        self.assertEqual(Path(report["stateFile"]), self.box.state_file)
        self.assertFalse(self.box.state_file.exists())

    def test_list_and_status_follow_installed_untracked_and_modified_modules(self):
        self.assertEqual(self.box.install("3d-engine", V1)[0], 0)
        self.box.put(self.box.modules / "cad-bridge" / "from-setup.txt", b"placed by Helen-Suite-Setup.exe\n")
        (self.box.modules / ".staging-task-driver-abc123").mkdir()
        code, report = self.box.run("list")
        self.assertEqual(code, 0, report)
        rows = {m["id"]: m for m in report["modules"]}
        self.assertEqual(rows["3d-engine"]["status"], "installed")
        self.assertEqual(rows["3d-engine"]["installedSha256"], sha256((self.box.downloads / "module.zip").read_bytes()))
        self.assertEqual(rows["cad-bridge"]["status"], "untracked")
        self.assertEqual(rows["task-driver"]["status"], "absent")

        code, report = self.box.run("status")
        self.assertEqual(code, 0, report)
        rows = {m["id"]: m for m in report["modules"]}
        self.assertEqual(set(rows), {"3d-engine", "cad-bridge"})
        self.assertEqual(rows["3d-engine"]["integrity"], "ok")
        self.assertEqual(rows["3d-engine"]["files"], len(expected_files(V1)))
        self.assertEqual(rows["3d-engine"]["action"], "install")
        self.assertEqual(rows["cad-bridge"]["integrity"], "untracked")
        self.assertTrue(any(".staging-task-driver" in w for w in report["warnings"]), report["warnings"])

        (self.box.modules / "3d-engine" / "bin" / "adapter.py").write_bytes(b"tampered\n")
        code, report = self.box.run("status", "--module", "3d-engine")
        self.assertEqual(code, 0, report)
        self.assertEqual([(r["id"], r["integrity"]) for r in report["modules"]], [("3d-engine", "modified")])

    def test_human_output_names_every_module(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = MM.main(["list", "--install-root", str(self.box.root)], env=self.box.env)
        self.assertEqual(code, 0)
        for module_id in MODULE_IDS:
            self.assertIn(module_id, out.getvalue())
        self.assertIn("Wave 1 Core (protected)", out.getvalue())


# ---------------------------------------------------------------------------
# install, upgrade, remove
# ---------------------------------------------------------------------------

class RoundTripTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)

    def test_install_upgrade_remove_keeps_core_and_user_state_byte_for_byte(self):
        box = self.box
        protected = box.protected()
        self.assertEqual(len(protected), len(CORE_FILES) + len(USER_STATE_FILES) + 1)

        code, report = box.install("3d-engine", V1, "engine-v1.zip")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["module"]["result"], "installed")
        self.assertEqual(box.module_files("3d-engine"), expected_files(V1))
        self.assertTrue((box.modules / "3d-engine" / "assets").is_dir())
        v1_digest = sha256((box.downloads / "engine-v1.zip").read_bytes())
        state = json.loads(box.state_file.read_text(encoding="utf-8"))
        self.assertEqual(state["schema"], "helen.installed-modules/1")
        self.assertEqual(state["modules"]["3d-engine"]["sha256"], v1_digest)
        self.assertEqual(state["modules"]["3d-engine"]["action"], "install")
        self.assertEqual(state["modules"]["3d-engine"]["files"], len(expected_files(V1)))
        self.assertEqual(box.protected(), protected)
        # The first write creates the lock file; it stays empty and is released when the command ends.
        self.assertEqual(box.lock_file.read_bytes(), b"")
        self.assertTrue(box.lock_is_free())
        lock_identity = os.stat(box.lock_file).st_ino

        self.assertEqual(box.install("2d-engine", OTHER, "vector.zip")[0], 0)
        other_files = box.module_files("2d-engine")
        state_before_upgrade = box.state_file.read_bytes()

        code, report = box.install("3d-engine", V2, "engine-v2.zip", command="upgrade")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["module"]["result"], "upgraded")
        self.assertEqual(report["module"]["previousSha256"], v1_digest)
        self.assertEqual(box.module_files("3d-engine"), expected_files(V2))
        self.assertFalse((box.modules / "3d-engine" / "docs").exists())
        state = json.loads(box.state_file.read_text(encoding="utf-8"))
        self.assertEqual(state["modules"]["3d-engine"]["sha256"], sha256((box.downloads / "engine-v2.zip").read_bytes()))
        self.assertEqual(state["modules"]["3d-engine"]["action"], "upgrade")
        self.assertEqual((box.state_file.parent / "installed-modules.json.bak").read_bytes(), state_before_upgrade)
        self.assertEqual(box.module_files("2d-engine"), other_files)
        self.assertEqual(box.protected(), protected)
        self.assertEqual(box.work_folders(), [])

        code, report = box.run("remove", "--module", "3d-engine")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["module"]["result"], "removed")
        self.assertFalse((box.modules / "3d-engine").exists())
        state = json.loads(box.state_file.read_text(encoding="utf-8"))
        self.assertEqual(set(state["modules"]), {"2d-engine"})
        self.assertEqual(box.module_files("2d-engine"), other_files)
        self.assertEqual(box.protected(), protected)
        self.assertEqual(box.work_folders(), [])

        self.assertEqual(box.run("remove", "--module", "2d-engine")[0], 0)
        self.assertEqual(json.loads(box.state_file.read_text(encoding="utf-8"))["modules"], {})
        self.assertEqual(list(box.modules.iterdir()), [])
        self.assertEqual(box.protected(), protected)
        # The same lock file served every command: it was never deleted and created again.
        self.assertEqual(os.stat(box.lock_file).st_ino, lock_identity)
        self.assertEqual(box.lock_file.read_bytes(), b"")
        self.assertTrue(box.lock_is_free())
        self.assertEqual(sorted(p.name for p in box.state_file.parent.iterdir() if p.is_file()),
                         sorted(STATE_NAMES + ("helen-config.json",)))

    def test_pinned_manifest_digest_is_used_and_must_agree_with_sha256(self):
        path, digest = self.box.archive("engine.zip", V1)
        manifest = self.box.pinned_manifest(cad_bridge=digest)
        before = self.box.files()
        wrong = sha256(b"some other archive")
        code, report = self.box.run("install", "--module", "cad-bridge", "--archive", path, "--sha256", wrong,
                                    "--manifest", manifest)
        self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
        self.assertIn("disagrees", report["error"]["message"])
        self.assertEqual(self.box.files(), before)

        code, report = self.box.run("install", "--module", "cad-bridge", "--archive", path, "--manifest", manifest)
        self.assertEqual(code, 0, report)
        self.assertEqual(report["module"]["sha256"], digest)
        code, report = self.box.run("list", "--manifest", manifest)
        rows = {m["id"]: m for m in report["modules"]}
        self.assertEqual((rows["cad-bridge"]["digest"], rows["cad-bridge"]["manifestSha256"]), ("pinned", digest))

    def test_install_refuses_a_present_module_and_upgrade_or_remove_refuse_an_absent_one(self):
        self.assertEqual(self.box.install("task-driver", V1)[0], 0)
        before = self.box.files()
        code, report = self.box.install("task-driver", V2, "again.zip")
        self.assertEqual((code, report["error"]["code"]), (2, "conflict"), report)
        self.assertIn("upgrade", report["error"]["message"])
        code, report = self.box.install("expense-reporter", V1, "new.zip", command="upgrade")
        self.assertEqual((code, report["error"]["code"]), (2, "conflict"), report)
        code, report = self.box.run("remove", "--module", "expense-reporter")
        self.assertEqual((code, report["error"]["code"]), (2, "conflict"), report)
        after = self.box.files()
        for name in ("downloads/again.zip", "downloads/new.zip"):
            after.pop(name)
        self.assertEqual(after, before)

    def test_upgrade_with_the_installed_archive_changes_nothing(self):
        path, digest = self.box.archive("engine.zip", V1)
        self.assertEqual(self.box.run("install", "--module", "3d-engine", "--archive", path, "--sha256", digest)[0], 0)
        before = self.box.files()
        code, report = self.box.run("upgrade", "--module", "3d-engine", "--archive", path, "--sha256", digest)
        self.assertEqual(code, 0, report)
        self.assertEqual(report["module"]["result"], "unchanged")
        self.assertEqual(self.box.files(), before)

    def test_upgrade_adopts_a_folder_the_setup_program_placed(self):
        self.box.put(self.box.modules / "cad-bridge" / "from-setup.txt", b"old\n")
        code, report = self.box.install("cad-bridge", V1)
        self.assertEqual((code, report["error"]["code"]), (2, "conflict"), report)
        code, report = self.box.install("cad-bridge", V1, command="upgrade")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["module"]["previousStatus"], "untracked")
        self.assertEqual(self.box.module_files("cad-bridge"), expected_files(V1))
        self.assertEqual(self.box.work_folders(), [])

    def test_install_repairs_a_tracked_module_whose_folder_is_missing(self):
        self.assertEqual(self.box.install("2d-engine", OTHER)[0], 0)
        MM._rmtree(self.box.modules / "2d-engine")
        code, report = self.box.run("status", "--module", "2d-engine")
        self.assertEqual(report["modules"][0]["status"], "missing")
        code, report = self.box.install("2d-engine", OTHER, "again.zip")
        self.assertEqual(code, 0, report)
        self.assertEqual(self.box.module_files("2d-engine"), expected_files(OTHER))


# ---------------------------------------------------------------------------
# SHA-256 verification
# ---------------------------------------------------------------------------

class ChecksumTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)

    def assert_mismatch_refused(self, command: str, archive: Path, *extra: object, fragment: str = "mismatch") -> None:
        before_files, before_tree = self.box.files(), self.box.tree()
        code, report = self.box.run(command, "--module", "3d-engine", "--archive", archive, *extra)
        self.assertEqual((code, report["action"], report["error"]["code"]), (2, command, "checksum"), report)
        self.assertIn(fragment, report["error"]["message"])
        self.assertEqual(self.box.files(), before_files)
        self.assertEqual(self.box.tree(), before_tree)

    def test_sha256_mismatch_is_refused_with_zero_files_written(self):
        path, _ = self.box.archive("engine.zip", V1)
        self.assert_mismatch_refused("install", path, "--sha256", sha256(b"tampered" + path.read_bytes()))
        self.assertFalse(self.box.modules.exists())
        self.assertFalse(self.box.lock_file.exists())

    def test_upgrade_of_an_installed_module_refuses_a_mismatched_archive(self):
        """[P2] The upgrade path itself: the module is installed, so the refusal must come from the
        checksum check and not from the 'not installed' conflict."""
        self.assertEqual(self.box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        state_before = self.box.state_file.read_bytes()
        v2, v2_digest = self.box.archive("engine-v2.zip", V2)
        self.assert_mismatch_refused("upgrade", v2, "--sha256", sha256(b"tampered" + v2.read_bytes()))

        # A pinned manifest digest that the archive does not match, with no --sha256 at all.
        manifest = self.box.pinned_manifest(**{"3d_engine": v2_digest})
        tampered, _ = self.box.archive("engine-v2-tampered.zip", {**V2, "bin/adapter.py": b"print('evil')\n"})
        self.assert_mismatch_refused("upgrade", tampered, "--manifest", manifest)
        # The right digest on the command line but a manifest that pins another one.
        self.assert_mismatch_refused("upgrade", tampered, "--manifest", manifest, "--sha256",
                                     sha256(tampered.read_bytes()), fragment="disagrees")

        self.assertEqual(self.box.module_files("3d-engine"), expected_files(V1))
        self.assertEqual(self.box.state_file.read_bytes(), state_before)
        self.assertFalse((self.box.state_file.parent / "installed-modules.json.bak").exists())
        self.assertEqual(self.box.work_folders(), [])

    def test_upgrade_archive_changed_after_verification_is_refused_and_rolled_back(self):
        """The archive is hashed again while it is copied into staging, so swapping its bytes after
        the first check is caught under the lock and everything is rolled back."""
        self.assertEqual(self.box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        v2, v2_digest = self.box.archive("engine-v2.zip", V2)
        swapped = make_zip({**V2, "bin/adapter.py": b"print('swapped after the check')\n"})
        real = MM.inspect_archive
        calls: list[Path] = []

        def inspect_then_swap(path):
            plan = real(path)
            calls.append(Path(path))
            if len(calls) == 1:
                Path(path).write_bytes(swapped)
            return plan

        before_files, before_tree = self.box.files(), self.box.tree()
        with mock.patch.object(MM, "inspect_archive", side_effect=inspect_then_swap):
            code, report = self.box.run("upgrade", "--module", "3d-engine", "--archive", v2, "--sha256", v2_digest)
        self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
        self.assertIn("changed after it was verified", report["error"]["message"])
        self.assertIn("every change was rolled back", report["error"]["message"])
        self.assertEqual(len(calls), 1)  # stopped before the staged copy was unpacked
        before_files["downloads/engine-v2.zip"] = sha256(swapped)
        self.assertEqual(self.box.files(), before_files)
        self.assertEqual(self.box.tree(), before_tree)
        self.assertEqual(self.box.module_files("3d-engine"), expected_files(V1))
        self.assertEqual(self.box.work_folders(), [])
        self.assertTrue(self.box.lock_is_free())

    def test_placeholder_or_missing_manifest_digest_is_refused(self):
        path, _ = self.box.archive("engine.zip", V1)
        before = self.box.tree()
        code, report = self.box.run("install", "--module", "3d-engine", "--archive", path)
        self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
        self.assertIn("placeholder", report["error"]["message"])
        manifest = self.box.pinned_manifest(expense_reporter=None)
        code, report = self.box.run("install", "--module", "expense-reporter", "--archive", path,
                                    "--manifest", manifest)
        self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
        self.assertIn("missing", report["error"]["message"])
        code, report = self.box.run("install", "--module", "3d-engine", "--archive", path, "--sha256", "REPLACE_IN_CI")
        self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
        self.assertEqual(self.box.tree() - {"pinned-manifest.json"}, before)

    def test_sha256_must_be_exact_lower_case_hex(self):
        path, digest = self.box.archive("engine.zip", V1)
        before = self.box.files()
        for bad in (digest.upper(), digest[:-1], digest + "0", " " + digest, digest[:32], "",
                    sha256(b""), "a" * 64, "g" * 64):
            with self.subTest(bad=bad):
                code, report = self.box.run("install", "--module", "3d-engine", "--archive", path, "--sha256", bad)
                self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
                self.assertEqual(self.box.files(), before)

    def test_malformed_manifest_digest_is_refused(self):
        path, digest = self.box.archive("engine.zip", V1)
        manifest = self.box.pinned_manifest(task_driver=digest.upper())
        code, report = self.box.run("install", "--module", "task-driver", "--archive", path, "--sha256", digest,
                                    "--manifest", manifest)
        self.assertEqual((code, report["error"]["code"]), (2, "manifest"), report)
        self.assertFalse(self.box.modules.exists())


# ---------------------------------------------------------------------------
# Archive safety
# ---------------------------------------------------------------------------

class ArchiveSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)

    def assert_refused(self, data: bytes, fragment: str = "") -> None:
        path = self.box.put(self.box.downloads / "bad.zip", data)
        before_files, before_tree = self.box.files(), self.box.tree()
        for command in ("install", "upgrade"):
            if command == "upgrade":
                self.box.put(self.box.modules / "3d-engine" / "keep.txt", b"keep\n")
                before_files, before_tree = self.box.files(), self.box.tree()
            code, report = self.box.run(command, "--module", "3d-engine", "--archive", path, "--sha256", sha256(data))
            self.assertEqual((code, report["error"]["code"]), (2, "unsafe-archive"), report)
            self.assertIn(fragment, report["error"]["message"])
            self.assertEqual(self.box.files(), before_files)
            self.assertEqual(self.box.tree(), before_tree)
        MM._rmtree(self.box.modules)
        for leaked in ("escape.txt", "evil.txt"):
            self.assertEqual(list(self.box.base.rglob(leaked)), [])

    def test_zip_slip_entries_are_blocked(self):
        for name in ("../escape.txt", "bin/../../escape.txt", ".." + BS + "escape.txt", "bin" + BS + ".." + BS
                     + ".." + BS + "escape.txt", "./escape.txt", "bin//escape.txt"):
            with self.subTest(name=name):
                self.assert_refused(make_zip({"module.json": b"{}", name: b"x"}))

    def test_absolute_and_drive_prefixed_entries_are_blocked(self):
        for name, fragment in (("/abs/escape.txt", "absolute"), (BS + "abs" + BS + "escape.txt", "absolute"),
                               (DRIVE + "/escape.txt", "drive"), (DRIVE + "escape.txt", "drive"),
                               (DRIVE + BS + "escape.txt", "drive")):
            with self.subTest(name=name):
                self.assert_refused(make_zip({"module.json": b"{}", name: b"x"}), fragment)

    def test_device_names_and_stream_syntax_are_blocked(self):
        for name in ("con.txt", "bin/NUL", "bin/evil.txt:stream", "bin/trailing. ", "bin/a?b"):
            with self.subTest(name=name):
                self.assert_refused(make_zip({"module.json": b"{}", name: b"x"}))

    def test_symlink_entry_is_blocked(self):
        self.assert_refused(make_zip({"module.json": b"{}"}, symlink="bin/evil.txt"), "symbolic link")

    def test_duplicate_entries_are_blocked(self):
        cases = (
            make_zip({"module.json": b"{}", "bin/a.py": b"1"}, extra=[("bin/a.py", b"2")]),
            make_zip({"module.json": b"{}", "Readme.txt": b"1", "README.TXT": b"2"}),
            make_zip({"module.json": b"{}", "bin/a.py": b"1", "bin" + BS + "a.py": b"2"}),
        )
        for data in cases:
            with self.subTest(size=len(data)):
                self.assert_refused(data, "duplicate")

    def test_file_and_folder_with_one_name_is_blocked(self):
        self.assert_refused(make_zip({"module.json": b"{}", "bin": b"file", "bin/a.py": b"1"}), "both")

    def test_not_a_zip_and_an_empty_archive_are_refused(self):
        self.assert_refused(b"this is not a zip file", "not a valid zip")
        self.assert_refused(make_zip({"only-a-folder/": b""}), "no files")


# ---------------------------------------------------------------------------
# Wave 1 Core protection and module ids
# ---------------------------------------------------------------------------

class CoreProtectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)

    def test_wave1_core_ids_are_refused_for_every_command(self):
        path, digest = self.box.archive("core.zip", V1)
        before = self.box.files()
        protected = self.box.protected()
        for core_id in CORE_IDS:
            for args in (("install", "--archive", path, "--sha256", digest),
                         ("upgrade", "--archive", path, "--sha256", digest),
                         ("remove",), ("status",), ("list",)):
                with self.subTest(core_id=core_id, command=args[0]):
                    code, report = self.box.run(args[0], "--module", core_id, *args[1:])
                    self.assertEqual((code, report["error"]["code"]), (2, "core-protected"), report)
                    self.assertIn("Wave 1 Core", report["error"]["message"])
                    self.assertEqual(self.box.files(), before)
        self.assertEqual(self.box.protected(), protected)
        self.assertFalse(self.box.modules.exists())

    def test_core_folder_names_and_unknown_ids_are_refused(self):
        path, digest = self.box.archive("x.zip", V1)
        before = self.box.files()
        for module_id, code_name in (("launcher", "core-protected"), ("runtime", "core-protected"),
                                     ("State", "core-protected"), ("modules", "core-protected"),
                                     ("not-a-module", "unknown-module"), ("../launcher", "unknown-module"),
                                     ("3D-ENGINE", "unknown-module"), ("3d-engine/..", "unknown-module")):
            with self.subTest(module_id=module_id):
                code, report = self.box.run("install", "--module", module_id, "--archive", path, "--sha256", digest)
                self.assertEqual((code, report["error"]["code"]), (2, code_name), report)
                self.assertEqual(self.box.files(), before)

    def test_manifest_that_lists_a_core_id_as_a_module_is_refused(self):
        doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
        doc["wave2OptionalModules"][0]["id"] = "gut-layer"
        manifest = self.box.put(self.box.base / "bad-manifest.json", json.dumps(doc).encode("utf-8"))
        code, report = self.box.run("list", "--manifest", manifest)
        self.assertEqual((code, report["error"]["code"]), (2, "manifest"), report)
        self.assertIn("collides with Wave 1 Core", report["error"]["message"])

    def test_malformed_manifest_is_refused_and_a_missing_one_is_an_io_error(self):
        bad = self.box.put(self.box.base / "dup.json", b'{"schema": "x", "schema": "y"}')
        code, report = self.box.run("list", "--manifest", bad)
        self.assertEqual((code, report["error"]["code"]), (2, "manifest"), report)
        code, report = self.box.run("list", "--manifest", self.box.base / "absent.json")
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)

    def test_module_folder_that_is_a_link_or_junction_is_refused(self):
        target = self.box.put(self.box.base / "elsewhere" / "keep.txt", b"outside the install\n").parent
        self.box.modules.mkdir()
        make_dir_link(target, self.box.modules / "3d-engine")
        path, digest = self.box.archive("engine.zip", V1)
        before = self.box.files()
        for args in (("remove",), ("upgrade", "--archive", path, "--sha256", digest)):
            with self.subTest(args[0]):
                code, report = self.box.run(args[0], "--module", "3d-engine", *args[1:])
                self.assertEqual((code, report["error"]["code"]), (2, "unsafe-target"), report)
                self.assertEqual(self.box.files(), before)
        self.assertEqual((target / "keep.txt").read_bytes(), b"outside the install\n")
        self.assertEqual(sorted(p.name for p in target.iterdir()), ["keep.txt"])


# ---------------------------------------------------------------------------
# Rollback
# ---------------------------------------------------------------------------

class RollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)
        self.assertEqual(self.box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        self.v2_path, self.v2_digest = self.box.archive("engine-v2.zip", V2)
        self.before = self.box.files()
        self.before_tree = self.box.tree()

    def assert_restored(self, code: int, report: dict) -> None:
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        self.assertIn("rolled back", report["error"]["message"])
        self.assertEqual(self.box.files(), self.before)
        self.assertEqual(self.box.tree(), self.before_tree)
        self.assertEqual(self.box.module_files("3d-engine"), expected_files(V1))
        self.assertEqual(self.box.work_folders(), [])

    def upgrade(self) -> tuple[int, dict]:
        return self.box.run("upgrade", "--module", "3d-engine", "--archive", self.v2_path, "--sha256", self.v2_digest)

    def test_state_write_failure_during_upgrade_restores_the_previous_module(self):
        real = MM.atomic_write

        def flaky(path, data):
            if Path(path).name == "installed-modules.json":
                raise OSError(28, "No space left on device")
            return real(path, data)

        with mock.patch.object(MM, "atomic_write", side_effect=flaky):
            code, report = self.upgrade()
        self.assert_restored(code, report)

    def test_swap_failure_during_upgrade_restores_the_previous_module(self):
        real = MM._replace

        def flaky(src, dst):
            if Path(src).name == "payload":
                raise OSError(13, "Access is denied")
            return real(src, dst)

        with mock.patch.object(MM, "_replace", side_effect=flaky):
            code, report = self.upgrade()
        self.assert_restored(code, report)

    def test_failure_mid_extraction_of_a_fresh_install_leaves_no_trace(self):
        MM._rmtree(self.box.modules)
        self.box.state_file.unlink()
        before, before_tree = self.box.files(), self.box.tree()
        real = MM._extract_member
        calls = []

        def flaky(archive, info, target):
            calls.append(info.filename)
            if len(calls) == 2:
                raise OSError(28, "No space left on device")
            return real(archive, info, target)

        with mock.patch.object(MM, "_extract_member", side_effect=flaky):
            code, report = self.box.run("install", "--module", "3d-engine", "--archive", self.v2_path,
                                        "--sha256", self.v2_digest)
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        self.assertEqual(self.box.files(), before)
        self.assertEqual(self.box.tree(), before_tree)
        self.assertFalse(self.box.modules.exists())

    def test_state_write_failure_during_remove_restores_the_module(self):
        real = MM.atomic_write

        def flaky(path, data):
            if Path(path).name == "installed-modules.json":
                raise OSError(28, "No space left on device")
            return real(path, data)

        with mock.patch.object(MM, "atomic_write", side_effect=flaky):
            code, report = self.box.run("remove", "--module", "3d-engine")
        self.assert_restored(code, report)


# ---------------------------------------------------------------------------
# Transient Windows refusals (virus scanner or indexer holding a fresh file)
# ---------------------------------------------------------------------------

def win_error(winerror: int) -> PermissionError:
    """A PermissionError shaped like the one Windows raises; works on every platform."""
    exc = PermissionError(13, "Access is denied" if winerror == 5 else "The file is in use by another process")
    exc.winerror = winerror
    return exc


class TransientRetryTests(unittest.TestCase):
    def setUp(self) -> None:
        windows = mock.patch.object(MM, "_ON_WINDOWS", True)
        windows.start()
        self.addCleanup(windows.stop)
        # Record every pause but still wait, so a real refusal from this PC's virus scanner is
        # retried exactly as it would be outside the tests.
        sleeper = mock.patch.object(MM, "_sleep", side_effect=time.sleep)
        self.pause = sleeper.start()
        self.addCleanup(sleeper.stop)

    def test_only_winerror_5_and_32_are_retried(self):
        failures = [win_error(32), win_error(5)]
        calls = []

        def action(value):
            calls.append(value)
            if failures:
                raise failures.pop(0)
            return value * 2

        self.assertEqual(MM.retry_transient(action, 21), 42)
        self.assertEqual(calls, [21, 21, 21])
        self.assertEqual([c.args[0] for c in self.pause.call_args_list],
                         [MM.RETRY_FIRST_DELAY, MM.RETRY_FIRST_DELAY * 2])
        for error in (OSError(28, "No space left on device"), PermissionError(13, "Permission denied"),
                      win_error(1224), FileExistsError(17, "File exists")):
            with self.subTest(error=repr(error)):
                self.pause.reset_mock()
                tries = []

                def refuse(error=error):
                    tries.append(1)
                    raise error

                with self.assertRaises(type(error)):
                    MM.retry_transient(refuse)
                self.assertEqual((len(tries), self.pause.call_count), (1, 0))

    def test_retries_are_bounded_and_skipped_off_windows(self):
        tries = []

        def always_busy():
            tries.append(1)
            raise win_error(32)

        with self.assertRaises(PermissionError):
            MM.retry_transient(always_busy)
        self.assertEqual(len(tries), MM.RETRY_ATTEMPTS)
        self.assertLess(sum(c.args[0] for c in self.pause.call_args_list), 1.0)
        tries.clear()
        with mock.patch.object(MM, "_ON_WINDOWS", False), self.assertRaises(PermissionError):
            MM.retry_transient(always_busy)
        self.assertEqual(len(tries), 1)

    def test_upgrade_survives_brief_refusals_of_the_swap_and_the_state_file(self):
        box = Box(self)
        self.assertEqual(box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        protected = box.protected()
        real = os.replace
        refused: list[str] = []

        def replace(src, dst):
            if Path(src).name == "payload" and "payload" not in refused:
                refused.append("payload")
                raise win_error(32)
            if Path(dst).name == "installed-modules.json" and refused.count("state") < 2:
                refused.append("state")
                raise win_error(5)
            return real(src, dst)

        with mock.patch("os.replace", side_effect=replace):
            code, report = box.install("3d-engine", V2, "engine-v2.zip", command="upgrade")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["module"]["result"], "upgraded")
        self.assertEqual(refused, ["payload", "state", "state"])
        self.assertEqual(box.module_files("3d-engine"), expected_files(V2))
        state = json.loads(box.state_file.read_text(encoding="utf-8"))
        self.assertEqual(state["modules"]["3d-engine"]["sha256"], sha256((box.downloads / "engine-v2.zip").read_bytes()))
        self.assertEqual(box.protected(), protected)
        self.assertEqual(box.work_folders(), [])

    def test_rollback_completes_when_the_restore_is_briefly_refused(self):
        box = Box(self)
        self.assertEqual(box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        v2_path, v2_digest = box.archive("engine-v2.zip", V2)
        before, before_tree = box.files(), box.tree()
        real_write, real_replace = MM.atomic_write, os.replace
        refused: list[str] = []

        def flaky_write(path, data):
            if Path(path).name == "installed-modules.json":
                raise OSError(28, "No space left on device")
            return real_write(path, data)

        def replace(src, dst):  # putting the previous module folder back is refused once
            if Path(src).name.startswith(".old-3d-engine-") and not refused:
                refused.append(str(dst))
                raise win_error(32)
            return real_replace(src, dst)

        with mock.patch.object(MM, "atomic_write", side_effect=flaky_write), \
                mock.patch("os.replace", side_effect=replace):
            code, report = box.run("upgrade", "--module", "3d-engine", "--archive", v2_path, "--sha256", v2_digest)
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        self.assertIn("every change was rolled back", report["error"]["message"])
        self.assertEqual(len(refused), 1)
        self.assertEqual(box.files(), before)
        self.assertEqual(box.tree(), before_tree)
        self.assertEqual(box.module_files("3d-engine"), expected_files(V1))
        self.assertEqual(box.work_folders(), [])


# ---------------------------------------------------------------------------
# Malformed installed-modules.json
# ---------------------------------------------------------------------------

def state_doc(**entry_overrides) -> dict:
    entry = {"sha256": sha256(b"archive"), "treeSha256": sha256(b"tree"), "files": 1, "bytes": 3,
             "releaseVersion": "0.1.0", "installedAt": "2026-01-31T12:00:00Z", "action": "install"}
    entry.update(entry_overrides)
    return {"schema": "helen.installed-modules/1", "modules": {"3d-engine": entry}}


class MalformedStateTests(unittest.TestCase):
    def test_malformed_state_file_aborts_every_command_before_any_write(self):
        good = json.dumps(state_doc())
        cases = {
            "not json": b"{not json",
            "duplicate key": b'{"schema": "helen.installed-modules/1", "modules": {}, "modules": {}}',
            "wrong schema": json.dumps({"schema": "other/1", "modules": {}}).encode(),
            "modules is a list": json.dumps({"schema": "helen.installed-modules/1", "modules": []}).encode(),
            "extra top key": json.dumps({**state_doc(), "extra": 1}).encode(),
            "core id entry": good.replace('"3d-engine"', '"gut-layer"').encode(),
            "bad entry id": good.replace('"3d-engine"', '"../x"').encode(),
            "bad digest": json.dumps(state_doc(sha256="REPLACE_IN_CI")).encode(),
            "extra entry key": json.dumps(state_doc(note="x")).encode(),
            "boolean count": json.dumps(state_doc(files=True)).encode(),
            "negative count": json.dumps(state_doc(bytes=-1)).encode(),
            "bad timestamp": json.dumps(state_doc(installedAt="yesterday")).encode(),
            "bad action": json.dumps(state_doc(action="sideload")).encode(),
            "non-finite": good.replace('"files": 1', '"files": NaN').encode(),
            "array document": b"[]",
        }
        for label, raw in cases.items():
            with self.subTest(label):
                box = Box(self)
                box.put(box.state_file, raw)
                box.put(box.modules / "3d-engine" / "module.json", b"{}")
                path, digest = box.archive("engine.zip", V1)
                before_files, before_tree = box.files(), box.tree()
                for args in (("list",), ("status",), ("remove", "--module", "3d-engine"),
                             ("install", "--module", "cad-bridge", "--archive", path, "--sha256", digest),
                             ("upgrade", "--module", "3d-engine", "--archive", path, "--sha256", digest)):
                    code, report = box.run(*args)
                    self.assertEqual((code, report["error"]["code"]), (2, "state"), (label, args, report))
                    self.assertIn("nothing was changed", report["error"]["message"])
                    self.assertEqual(box.files(), before_files)
                    self.assertEqual(box.tree(), before_tree)

    def test_a_valid_state_file_is_accepted(self):
        box = Box(self)
        box.put(box.state_file, json.dumps(state_doc()).encode())
        code, report = box.run("status")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["modules"][0]["status"], "missing")


class StateSizeTests(unittest.TestCase):
    """The writer never produces a state file the reader refuses (MAX_STATE_BYTES)."""

    def test_an_oversized_state_write_is_refused_before_the_disk_changes(self):
        box = Box(self)
        self.assertEqual(box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        state_before = box.state_file.read_bytes()
        self.assertFalse(box.state_file.with_name("installed-modules.json.bak").exists())
        path, digest = box.archive("bridge.zip", {"bridge.py": b"BRIDGE = 1\n"})
        before_files, before_tree = box.files(), box.tree()
        # The current file still loads; the one the install would write would not.
        with mock.patch.object(MM, "MAX_STATE_BYTES", len(state_before) + 16):
            code, report = box.run("install", "--module", "cad-bridge", "--archive", path, "--sha256", digest)
        self.assertEqual((code, report["error"]["code"]), (2, "state"), report)
        self.assertIn("refused before the state file was written", report["error"]["message"])
        self.assertIn("every change was rolled back", report["error"]["message"])
        self.assertEqual(box.files(), before_files)
        self.assertEqual(box.tree(), before_tree)
        self.assertEqual(box.state_file.read_bytes(), state_before)
        self.assertEqual(box.work_folders(), [])
        self.assertTrue(box.lock_is_free())
        code, report = box.run("status")
        self.assertEqual((code, [r["id"] for r in report["modules"]]), (0, ["3d-engine"]), report)

    def test_write_state_checks_the_size_before_the_backup_or_the_file(self):
        box = Box(self)
        raw = (json.dumps(state_doc()) + "\n").encode("utf-8")
        box.put(box.state_file, raw)
        state = MM.State(box.state_file, raw, {})
        big = {"3d-engine": {**state_doc()["modules"]["3d-engine"],
                             "inventory": [f"assets/{i:06d}-{'x' * 40}.bin" for i in range(30000)]}}
        self.assertGreater(len(MM.state_bytes(big)), MM.MAX_STATE_BYTES)
        txn = MM.Transaction()
        with self.assertRaises(MM.StateError) as caught:
            MM.write_state(txn, state, big)
        self.assertIn(f"{MM.MAX_STATE_BYTES}-byte limit", str(caught.exception))
        self.assertEqual(txn.rollback(), [])
        self.assertEqual(box.state_file.read_bytes(), raw)
        self.assertFalse(box.state_file.with_name("installed-modules.json.bak").exists())
        self.assertEqual([p.name for p in box.state_file.parent.iterdir() if p.name.endswith(".helen-tmp")], [])
        # At the limit itself the file is written, and the reader takes it back.
        small = {"3d-engine": state_doc()["modules"]["3d-engine"]}
        with mock.patch.object(MM, "MAX_STATE_BYTES", len(MM.state_bytes(small))):
            MM.write_state(MM.Transaction(), state, small)
            catalog = MM.load_catalog(MANIFEST)
            self.assertEqual(set(MM.load_state(box.state_file, catalog).modules), {"3d-engine"})


# ---------------------------------------------------------------------------
# Dry run, paths and source hygiene
# ---------------------------------------------------------------------------

class DryRunAndPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)

    def test_dry_run_writes_nothing(self):
        v1, d1 = self.box.archive("v1.zip", V1)
        v2, d2 = self.box.archive("v2.zip", V2)
        before_files, before_tree = self.box.files(), self.box.tree()
        code, report = self.box.run("install", "--module", "3d-engine", "--archive", v1, "--sha256", d1, "--dry-run")
        self.assertEqual(code, 0, report)
        self.assertTrue(report["dryRun"])
        self.assertEqual(report["module"]["result"], "would-install")
        self.assertEqual(report["module"]["files"], len(expected_files(V1)))
        self.assertEqual(self.box.files(), before_files)
        self.assertEqual(self.box.tree(), before_tree)

        self.assertEqual(self.box.run("install", "--module", "3d-engine", "--archive", v1, "--sha256", d1)[0], 0)
        before_files, before_tree = self.box.files(), self.box.tree()
        for args, result in ((("upgrade", "--archive", v2, "--sha256", d2), "would-upgrade"),
                             (("remove",), "would-remove")):
            with self.subTest(args[0]):
                code, report = self.box.run(args[0], "--module", "3d-engine", *args[1:], "--dry-run")
                self.assertEqual(code, 0, report)
                self.assertEqual(report["module"]["result"], result)
                self.assertEqual(self.box.files(), before_files)
                self.assertEqual(self.box.tree(), before_tree)

    def test_dry_run_still_verifies_the_digest_and_the_entries(self):
        path, digest = self.box.archive("slip.zip", {"module.json": b"{}", "../escape.txt": b"x"})
        code, report = self.box.run("install", "--module", "3d-engine", "--archive", path, "--sha256",
                                    sha256(b"x"), "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
        code, report = self.box.run("install", "--module", "3d-engine", "--archive", path, "--sha256", digest,
                                    "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "unsafe-archive"), report)

    def test_default_install_root_and_manifest_come_from_the_environment(self):
        if os.name == "nt":
            self.assertEqual(self.box.root, self.box.base / "Helen" / "Suite")
            with self.assertRaises(MM.UsageError):
                MM.default_install_root({})
        else:
            self.assertEqual(self.box.root, self.box.base / "helen")
        code, report = self.box.run("list", root=False)
        self.assertEqual(code, 0, report)
        self.assertEqual(Path(report["installRoot"]), self.box.root)
        self.assertEqual(Path(report["manifest"]), self.box.root / "manifest.json")
        self.assertEqual(Path(report["stateFile"]), self.box.root / "State" / "installed-modules.json")

    def test_relative_or_network_install_roots_are_refused(self):
        for bad in ("relative" + BS + "Helen", "relative/Helen", BS * 2 + "buildbox" + BS + "share",
                    "//buildbox/share", ""):
            with self.subTest(bad=bad):
                code, report = self.box.run("list", "--install-root", bad, root=False)
                self.assertEqual((code, report["error"]["code"]), (1, "usage"), report)

    def test_sources_hold_no_hard_coded_paths_or_private_strings(self):
        for path in (MANAGER_PY, THIS_FILE):
            with self.subTest(path.name):
                text = path.read_text(encoding="utf-8")
                rel = path.relative_to(support.REPO_ROOT).as_posix()
                self.assertEqual(SCAN.scan_text(rel, text), [])
                lowered = text.lower()
                for token in (HOST, SHORT_HOST, EXT):
                    self.assertNotIn(token, lowered)
        source = MANAGER_PY.read_text(encoding="utf-8")
        self.assertIn('_getenv(env, "LOCALAPPDATA")', source)
        self.assertNotIn("REPO_ROOT", source)


# ---------------------------------------------------------------------------
# Same-archive upgrade: the installed file tree is checked again
# ---------------------------------------------------------------------------

class SameArchiveRepairTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)
        self.path, self.digest = self.box.archive("engine.zip", V1)
        self.assertEqual(self.command("install")[0], 0)
        self.entry = json.loads(self.box.state_file.read_text(encoding="utf-8"))["modules"]["3d-engine"]

    def command(self, name: str, *extra: str) -> tuple[int, dict]:
        return self.box.run(name, "--module", "3d-engine", "--archive", self.path, "--sha256", self.digest, *extra)

    def test_intact_module_is_reported_unchanged_with_its_integrity(self):
        before = self.box.files()
        code, report = self.command("upgrade")
        self.assertEqual(code, 0, report)
        self.assertEqual((report["module"]["result"], report["module"]["integrity"]), ("unchanged", "ok"))
        self.assertEqual(report["warnings"], [])
        self.assertEqual(self.box.files(), before)

    def test_changed_installed_files_are_not_masked_as_unchanged(self):
        folder = self.box.modules / "3d-engine"
        tamperings = {
            "modified file": lambda: (folder / "bin" / "adapter.py").write_bytes(b"print('tampered')\n"),
            "deleted file": lambda: (folder / "module.json").unlink(),
            "added file": lambda: self.box.put(folder / "bin" / "dropped.py", b"print('extra')\n"),
            "emptied folder": lambda: (MM._rmtree(folder), folder.mkdir()),
        }
        for label, tamper in tamperings.items():
            with self.subTest(label):
                tamper()
                code, report = self.box.run("status", "--module", "3d-engine")
                self.assertEqual(report["modules"][0]["integrity"], "modified", report)
                code, report = self.command("upgrade")
                self.assertEqual(code, 0, report)
                self.assertEqual((report["module"]["result"], report["module"]["integrity"]), ("repaired", "modified"))
                self.assertTrue(any("no longer match" in w for w in report["warnings"]), report["warnings"])
                self.assertEqual(self.box.module_files("3d-engine"), expected_files(V1))
                entry = json.loads(self.box.state_file.read_text(encoding="utf-8"))["modules"]["3d-engine"]
                self.assertEqual((entry["sha256"], entry["treeSha256"], entry["action"]),
                                 (self.digest, self.entry["treeSha256"], "upgrade"))
                self.assertEqual(self.box.work_folders(), [])
                code, report = self.box.run("status", "--module", "3d-engine")
                self.assertEqual(report["modules"][0]["integrity"], "ok", report)

    def test_dry_run_reports_the_repair_and_writes_nothing(self):
        (self.box.modules / "3d-engine" / "bin" / "adapter.py").write_bytes(b"print('tampered')\n")
        before_files, before_tree = self.box.files(), self.box.tree()
        code, report = self.command("upgrade", "--dry-run")
        self.assertEqual(code, 0, report)
        self.assertEqual((report["module"]["result"], report["module"]["integrity"]), ("would-repair", "modified"))
        self.assertEqual(self.box.files(), before_files)
        self.assertEqual(self.box.tree(), before_tree)

    def test_human_output_says_the_files_are_intact(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = MM.main(["upgrade", "--module", "3d-engine", "--archive", str(self.path), "--sha256", self.digest,
                            "--install-root", str(self.box.root)], env=self.box.env)
        self.assertEqual(code, 0)
        self.assertIn("its files are intact; nothing was changed", out.getvalue())


# ---------------------------------------------------------------------------
# Cross-process state lock
# ---------------------------------------------------------------------------

HOLDER = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import module_manager
with module_manager.state_lock(Path(sys.argv[2])):
    print("locked", flush=True)
    sys.stdin.readline()
print("released", flush=True)
"""


class LockHolder:
    """A second Python process (isolated mode) that holds the state lock until release()."""

    def __init__(self, test: unittest.TestCase, root: Path) -> None:
        self.released = False
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", HOLDER, str(support.WINDOWS_DIR), str(root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            env=support.clean_env())
        test.addCleanup(self.close)
        line = self.proc.stdout.readline().strip()
        if line != "locked":
            self.close()
            raise AssertionError(f"the lock holder did not take the lock: {line!r}")

    def release(self) -> None:
        if self.released:
            return
        self.released = True
        self.proc.stdin.write("\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline().strip()
        self.proc.wait(timeout=60)
        if line != "released":
            raise AssertionError(f"the lock holder did not release the lock: {line!r}")

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=60)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None:
                stream.close()


class LockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)
        self.assertEqual(self.box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        self.v2, self.v2_digest = self.box.archive("engine-v2.zip", V2)
        self.other, self.other_digest = self.box.archive("vector.zip", OTHER)
        self.box.place("cad-bridge", OTHER)
        self.box.write_manifest(cad_bridge=sha256(b"cad-bridge release archive"))
        # Waiting for the lock costs no time here; every other pause still really waits.
        pause = mock.patch.object(MM, "_sleep", side_effect=lambda d: None if d == MM.LOCK_DELAY else time.sleep(d))
        self.pause = pause.start()
        self.addCleanup(pause.stop)

    def lock_waits(self) -> int:
        return sum(1 for c in self.pause.call_args_list if c.args == (MM.LOCK_DELAY,))

    def writing_commands(self) -> list[tuple[object, ...]]:
        return [
            ("install", "--module", "2d-engine", "--archive", self.other, "--sha256", self.other_digest),
            ("upgrade", "--module", "3d-engine", "--archive", self.v2, "--sha256", self.v2_digest),
            ("remove", "--module", "3d-engine"),
            ("register-bundled", "--module", "cad-bridge"),
            ("remove-all",),
        ]

    def test_lock_held_by_a_second_process_stops_every_writer_unchanged(self):
        holder = LockHolder(self, self.box.root)
        before_files, before_tree = self.box.files(), self.box.tree()
        for args in self.writing_commands():
            with self.subTest(args[0]):
                self.pause.reset_mock()
                code, report = self.box.run(*args)
                self.assertEqual((code, report["error"]["code"]), (2, "locked"), report)
                self.assertIn("another Helen module manager", report["error"]["message"])
                self.assertIn("nothing was changed", report["error"]["message"])
                self.assertEqual(self.lock_waits(), MM.LOCK_ATTEMPTS - 1)
                self.assertEqual(self.box.files(), before_files)
                self.assertEqual(self.box.tree(), before_tree)
        # Reading and dry runs never take the lock, so they still work.
        for args in (("list",), ("status",), ("remove", "--module", "3d-engine", "--dry-run"),
                     ("upgrade", "--module", "3d-engine", "--archive", self.v2, "--sha256", self.v2_digest,
                      "--dry-run")):
            with self.subTest(args):
                self.assertEqual(self.box.run(*args)[0], 0)
        self.assertEqual(self.box.files(), before_files)
        holder.release()
        code, report = self.box.run("upgrade", "--module", "3d-engine", "--archive", self.v2, "--sha256", self.v2_digest)
        self.assertEqual((code, report["module"]["result"]), (0, "upgraded"), report)
        self.assertTrue(self.box.lock_is_free())

    def test_a_writer_waits_for_a_short_lock_and_then_goes_ahead(self):
        holder = LockHolder(self, self.box.root)
        self.pause.side_effect = lambda d: holder.release() if d == MM.LOCK_DELAY else time.sleep(d)
        code, report = self.box.run("upgrade", "--module", "3d-engine", "--archive", self.v2, "--sha256", self.v2_digest)
        self.assertEqual((code, report["module"]["result"]), (0, "upgraded"), report)
        self.assertEqual(self.lock_waits(), 1)
        self.assertEqual(self.box.module_files("3d-engine"), expected_files(V2))
        self.assertTrue(self.box.lock_is_free())

    def test_the_lock_is_held_from_the_state_reload_until_the_commit(self):
        real_load, real_write = MM.load_state, MM.write_state
        seen: list[tuple[str, bool]] = []

        def load(path, catalog):
            seen.append(("load", self.box.lock_is_free()))
            return real_load(path, catalog)

        def write(txn, state, modules):
            seen.append(("write", self.box.lock_is_free()))
            return real_write(txn, state, modules)

        with mock.patch.object(MM, "load_state", side_effect=load), \
                mock.patch.object(MM, "write_state", side_effect=write):
            for args in self.writing_commands():
                with self.subTest(args[0]):
                    seen.clear()
                    code, report = self.box.run(*args)
                    self.assertEqual(code, 0, report)
                    self.assertEqual(seen, [("load", True), ("load", False), ("write", False)])
                    self.assertTrue(self.box.lock_is_free())
        self.assertEqual(list(self.box.modules.iterdir()), [])

    def test_the_lock_file_is_kept_and_released_after_success_refusal_and_rollback(self):
        identity = os.stat(self.box.lock_file).st_ino
        self.assertEqual(self.box.run("remove", "--module", "3d-engine")[0], 0)
        code, report = self.box.run("install", "--module", "2d-engine", "--archive", self.other, "--sha256",
                                    sha256(b"wrong"))
        self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
        with mock.patch.object(MM, "atomic_write", side_effect=OSError(28, "No space left on device")):
            code, report = self.box.run("install", "--module", "2d-engine", "--archive", self.other, "--sha256",
                                        self.other_digest)
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        self.assertEqual(self.box.run("remove-all")[0], 0)
        self.assertEqual(os.stat(self.box.lock_file).st_ino, identity)
        self.assertEqual(self.box.lock_file.read_bytes(), b"")
        self.assertTrue(self.box.lock_is_free())

    def test_a_state_file_changed_before_the_lock_was_taken_stops_the_command(self):
        real_lock = MM.state_lock
        original = self.box.state_file.read_bytes()
        written: list[bytes] = []

        @contextlib.contextmanager
        def other_manager_commits_first(root):
            doc = json.loads(self.box.state_file.read_text(encoding="utf-8"))
            doc["modules"]["task-driver"] = dict(doc["modules"]["3d-engine"])
            written.append((json.dumps(doc, indent=2) + "\n").encode("utf-8"))
            self.box.state_file.write_bytes(written[-1])
            with real_lock(root) as path:
                yield path

        for args in self.writing_commands():
            with self.subTest(args[0]):
                self.box.state_file.write_bytes(original)
                modules_before = tree_of(self.box.modules)
                with mock.patch.object(MM, "state_lock", other_manager_commits_first):
                    code, report = self.box.run(*args)
                self.assertEqual((code, report["error"]["code"]), (2, "conflict"), report)
                self.assertIn("changed by another module manager", report["error"]["message"])
                self.assertEqual(tree_of(self.box.modules), modules_before)
                self.assertEqual(self.box.state_file.read_bytes(), written[-1])
                self.assertFalse(self.box.state_file.with_name("installed-modules.json.bak").exists())
                self.assertTrue(self.box.lock_is_free())

    def test_a_lock_file_that_is_a_link_is_refused(self):
        self.box.lock_file.unlink()
        elsewhere = self.box.base / "elsewhere"
        elsewhere.mkdir()
        make_dir_link(elsewhere, self.box.lock_file)
        before_files, before_tree = self.box.files(), self.box.tree()
        for args in self.writing_commands():
            with self.subTest(args[0]):
                code, report = self.box.run(*args)
                self.assertEqual((code, report["error"]["code"]), (2, "unsafe-target"), report)
                self.assertIn(MM.LOCK_FILENAME, report["error"]["message"])
                self.assertEqual(self.box.files(), before_files)
                self.assertEqual(self.box.tree(), before_tree)
        self.assertEqual(list(elsewhere.iterdir()), [])


# ---------------------------------------------------------------------------
# Install root, State and modules folders that are links
# ---------------------------------------------------------------------------

class InstallFolderLinkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)
        self.assertEqual(self.box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        self.v2, self.v2_digest = self.box.archive("engine-v2.zip", V2)
        self.box.write_manifest(cad_bridge=sha256(b"cad-bridge release archive"))
        self.elsewhere = self.box.base / "elsewhere"

    def commands(self) -> list[tuple[object, ...]]:
        return [("list",), ("status",), ("status", "--module", "3d-engine"),
                ("install", "--module", "2d-engine", "--archive", self.v2, "--sha256", self.v2_digest),
                ("upgrade", "--module", "3d-engine", "--archive", self.v2, "--sha256", self.v2_digest),
                ("remove", "--module", "3d-engine"), ("register-bundled",), ("remove-all",),
                ("remove", "--module", "3d-engine", "--dry-run")]

    def assert_every_command_refused(self, fragment: str, root: Path | None = None) -> None:
        before_files, before_tree = self.box.files(), self.box.tree()
        outside = tree_of(self.elsewhere)
        for args in self.commands():
            with self.subTest(args):
                extra = ("--install-root", root) if root is not None else ()
                code, report = self.box.run(*args, *extra, root=root is None)
                self.assertEqual((code, report["error"]["code"]), (2, "unsafe-target"), report)
                self.assertIn(fragment, report["error"]["message"])
                self.assertEqual(self.box.files(), before_files)
                self.assertEqual(self.box.tree(), before_tree)
                self.assertEqual(tree_of(self.elsewhere), outside)

    def test_state_folder_that_is_a_link_is_refused(self):
        os.replace(self.box.root / "State", self.elsewhere)
        make_dir_link(self.elsewhere, self.box.root / "State")
        names_before = sorted(p.name for p in self.elsewhere.iterdir())
        self.assert_every_command_refused("State folder")
        # No lock, state or backup file was created or changed through the link.
        self.assertEqual(sorted(p.name for p in self.elsewhere.iterdir()), names_before)

    def test_state_folder_that_is_a_file_is_refused(self):
        os.replace(self.box.root / "State", self.elsewhere)
        self.box.put(self.box.root / "State", b"not a folder\n")
        self.assert_every_command_refused("not a folder")

    def test_modules_folder_that_is_a_link_is_refused(self):
        os.replace(self.box.modules, self.elsewhere)
        make_dir_link(self.elsewhere, self.box.modules)
        self.assert_every_command_refused("modules folder")
        self.assertEqual(tree_of(self.elsewhere / "3d-engine"), expected_files(V1))

    def test_install_root_that_is_a_link_is_refused(self):
        self.elsewhere.mkdir()
        link = self.box.base / "HelenLink"
        make_dir_link(self.box.root, link)
        self.assert_every_command_refused("install folder", root=link)


# ---------------------------------------------------------------------------
# Work folders left by an interrupted operation
# ---------------------------------------------------------------------------

class LeftoverReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)
        self.assertEqual(self.box.install("3d-engine", V1, "engine-v1.zip")[0], 0)

    def leftovers(self) -> dict[str, dict]:
        code, report = self.box.run("status")
        self.assertEqual(code, 0, report)
        for row in report["leftovers"]:
            self.assertIn(row["note"], report["warnings"])
        return {Path(row["path"]).name: row for row in report["leftovers"]}

    def test_work_folders_are_labelled_by_what_they_may_hold(self):
        expected = {
            f".staging-2d-engine-{TAG}": ("staging", "2d-engine", True),
            f".failed-3d-engine-{TAG}": ("failed", "3d-engine", True),
            f".old-3d-engine-{TAG}": ("old", "3d-engine", True),
            f".removing-3d-engine-{TAG}": ("removing", "3d-engine", True),
            f".old-2d-engine-{TAG}": ("old", "2d-engine", False),
            f".removing-cad-bridge-{TAG}": ("removing", "cad-bridge", False),
            ".old-hand-made": ("unknown", None, False),
        }
        for name in expected:
            if name.startswith((".old-3d-engine", ".removing-3d-engine")):
                # Byte for byte the files of the installed copy: nothing in it is unique.
                shutil.copytree(self.box.modules / "3d-engine", self.box.modules / name)
            else:
                self.box.put(self.box.modules / name / "module.json", b"{}")
        rows = self.leftovers()
        self.assertEqual({n: (r["kind"], r["module"], r["safeToDelete"]) for n, r in rows.items()}, expected)
        for name, row in rows.items():
            with self.subTest(name):
                self.assertIn(str(self.box.modules / name), row["note"])
                if row["safeToDelete"]:
                    self.assertNotIn("do not delete", row["note"])
                else:
                    self.assertIn("do not delete", row["note"])
        # Once the installed copy no longer matches its recorded tree, its previous copies may be
        # the only good ones left, so they are no longer called safe to delete.
        (self.box.modules / "3d-engine" / "bin" / "adapter.py").write_bytes(b"tampered\n")
        rows = self.leftovers()
        self.assertFalse(rows[f".old-3d-engine-{TAG}"]["safeToDelete"])
        self.assertFalse(rows[f".removing-3d-engine-{TAG}"]["safeToDelete"])
        self.assertTrue(rows[f".failed-3d-engine-{TAG}"]["safeToDelete"])

    def test_a_backup_is_judged_by_its_own_files_not_by_the_live_digest(self):
        live = self.box.modules / "3d-engine"

        def changed(d: Path) -> None:
            shutil.copytree(live, d)
            (d / "module.json").write_bytes(b'{"mine": 1}')

        def extra(d: Path) -> None:
            shutil.copytree(live, d)
            self.box.put(d / "notes" / "only-here.md", b"unique\n")

        cases = {
            "identical": (lambda d: shutil.copytree(live, d), True),
            "empty": (lambda d: d.mkdir(), True),
            "identical subset": (lambda d: self.box.put(d / "module.json", (live / "module.json").read_bytes()), True),
            "a file the user changed": (changed, False),
            "a file the live copy lacks": (extra, False),
        }
        for label, (make, safe) in cases.items():
            for kind in ("old", "removing"):
                with self.subTest(label, kind=kind):
                    backup = self.box.modules / f".{kind}-3d-engine-{TAG}"
                    make(backup)
                    # The live copy is installed and matches its recorded tree in every case.
                    code, status = self.box.run("status", "--module", "3d-engine")
                    self.assertEqual(status["modules"][0]["integrity"], "ok", status)
                    row = self.leftovers()[backup.name]
                    self.assertEqual(row["safeToDelete"], safe, row)
                    before = {p.relative_to(backup).as_posix(): p.read_bytes() for p in backup.rglob("*") if p.is_file()}
                    code, report = self.box.run("remove-all")
                    self.assertEqual(code, 0, report)
                    self.assertEqual(backup.exists(), not safe)
                    if not safe:
                        after = {p.relative_to(backup).as_posix(): p.read_bytes() for p in backup.rglob("*")
                                 if p.is_file()}
                        self.assertEqual(after, before)
                        shutil.rmtree(backup)
                    self.assertEqual(self.box.install("3d-engine", V1, "engine-v1.zip")[0], 0)

    def test_previous_copy_left_by_an_incomplete_rollback_is_kept_and_labelled(self):
        v2, v2_digest = self.box.archive("engine-v2.zip", V2)
        state_before = self.box.state_file.read_bytes()
        real_write, real_replace = MM.atomic_write, os.replace

        def flaky_write(path, data):
            if Path(path).name == "installed-modules.json":
                raise OSError(28, "No space left on device")
            return real_write(path, data)

        def replace(src, dst):  # putting the previous copy back fails for good
            if Path(src).name.startswith(".old-3d-engine-"):
                raise OSError(5, "Input/output error")
            return real_replace(src, dst)

        with mock.patch.object(MM, "atomic_write", side_effect=flaky_write), \
                mock.patch("os.replace", side_effect=replace):
            code, report = self.box.run("upgrade", "--module", "3d-engine", "--archive", v2, "--sha256", v2_digest)
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        self.assertIn("rollback was incomplete", report["error"]["message"])
        self.assertEqual(self.box.state_file.read_bytes(), state_before)
        self.assertFalse((self.box.modules / "3d-engine").exists())
        work = self.box.work_folders()
        self.assertEqual(len(work), 1, work)
        old = work[0]
        self.assertRegex(old, r"^\.old-3d-engine-[0-9a-f]{12}$")
        self.assertEqual(tree_of(self.box.modules / old), expected_files(V1))
        self.assertTrue(self.box.lock_is_free())

        code, report = self.box.run("status", "--module", "3d-engine")
        self.assertEqual(report["modules"][0]["status"], "missing", report)
        rows = self.leftovers()
        self.assertEqual(list(rows), [old])
        row = rows[old]
        self.assertEqual((row["kind"], row["module"], row["safeToDelete"]), ("old", "3d-engine", False))
        self.assertIn("do not delete", row["note"])
        self.assertIn(str(self.box.modules / "3d-engine"), row["note"])

        # Following the note: move the copy back; the module is intact and nothing is left over.
        os.replace(self.box.modules / old, self.box.modules / "3d-engine")
        code, report = self.box.run("status")
        self.assertEqual([(r["id"], r["integrity"]) for r in report["modules"]], [("3d-engine", "ok")])
        self.assertEqual(report["leftovers"], [])


# ---------------------------------------------------------------------------
# Modules a newer manifest no longer lists
# ---------------------------------------------------------------------------

class RetiredModuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)
        self.assertEqual(self.box.install("3d-engine", V1, "engine-v1.zip")[0], 0)
        self.assertEqual(self.box.install("2d-engine", OTHER, "vector.zip")[0], 0)
        self.newer = self.box.write_manifest(self.box.base / "newer-manifest.json", drop=("3d-engine",))

    def run_newer(self, *args: object) -> tuple[int, dict]:
        return self.box.run(*args, "--manifest", self.newer)

    def test_status_reports_a_retired_module_as_not_in_manifest(self):
        code, report = self.run_newer("status")
        self.assertEqual(code, 0, report)
        rows = {r["id"]: (r["status"], r["integrity"], r["name"]) for r in report["modules"]}
        self.assertEqual(rows["3d-engine"], ("not-in-manifest", "ok", None))
        self.assertEqual(rows["2d-engine"][:2], ("installed", "ok"))
        code, report = self.run_newer("status", "--module", "3d-engine")
        self.assertEqual(code, 0, report)
        self.assertEqual([(r["id"], r["status"]) for r in report["modules"]], [("3d-engine", "not-in-manifest")])
        code, report = self.run_newer("list")
        self.assertNotIn("3d-engine", [r["id"] for r in report["modules"]])

    def test_a_retired_module_can_be_removed_but_never_installed(self):
        path, digest = self.box.archive("engine-v2.zip", V2)
        before_files, before_tree = self.box.files(), self.box.tree()
        for args in (("install", "--module", "3d-engine", "--archive", path, "--sha256", digest),
                     ("upgrade", "--module", "3d-engine", "--archive", path, "--sha256", digest),
                     ("list", "--module", "3d-engine"), ("register-bundled", "--module", "3d-engine")):
            with self.subTest(args[0]):
                code, report = self.run_newer(*args)
                self.assertEqual((code, report["error"]["code"]), (2, "unknown-module"), report)
                self.assertEqual(self.box.files(), before_files)
                self.assertEqual(self.box.tree(), before_tree)
        code, report = self.run_newer("remove", "--module", "3d-engine", "--dry-run")
        self.assertEqual((code, report["module"]["result"], report["module"]["inManifest"]), (0, "would-remove", False))
        self.assertEqual(self.box.files(), before_files)

        protected, other = self.box.protected(), self.box.module_files("2d-engine")
        code, report = self.run_newer("remove", "--module", "3d-engine")
        self.assertEqual(code, 0, report)
        module = report["module"]
        self.assertEqual((module["result"], module["inManifest"], module["name"], module["previousStatus"]),
                         ("removed", False, None, "installed"))
        self.assertTrue(any("no longer listed" in w for w in report["warnings"]), report["warnings"])
        self.assertFalse((self.box.modules / "3d-engine").exists())
        self.assertEqual(set(json.loads(self.box.state_file.read_text(encoding="utf-8"))["modules"]), {"2d-engine"})
        self.assertEqual(self.box.module_files("2d-engine"), other)
        self.assertEqual(self.box.protected(), protected)
        self.assertEqual(self.box.work_folders(), [])
        # Once it is no longer tracked, the retired id is unknown like any other.
        code, report = self.run_newer("remove", "--module", "3d-engine")
        self.assertEqual((code, report["error"]["code"]), (2, "unknown-module"), report)

    def test_a_retired_module_whose_folder_is_gone_is_only_unregistered(self):
        MM._rmtree(self.box.modules / "3d-engine")
        code, report = self.run_newer("remove", "--module", "3d-engine")
        self.assertEqual(code, 0, report)
        self.assertEqual((report["module"]["result"], report["module"]["previousStatus"]), ("removed", "missing"))
        self.assertEqual(set(json.loads(self.box.state_file.read_text(encoding="utf-8"))["modules"]), {"2d-engine"})

    def test_remove_all_removes_retired_modules_too(self):
        protected = self.box.protected()
        code, report = self.run_newer("remove-all")
        self.assertEqual(code, 0, report)
        self.assertEqual({r["id"]: (r["result"], r["inManifest"]) for r in report["modules"]},
                         {"2d-engine": ("removed", True), "3d-engine": ("removed", False)})
        self.assertEqual(list(self.box.modules.iterdir()), [])
        self.assertEqual(json.loads(self.box.state_file.read_text(encoding="utf-8"))["modules"], {})
        self.assertEqual(self.box.protected(), protected)


# ---------------------------------------------------------------------------
# Helen-Suite-Setup.exe parity: the module_manager.py lines of helen-suite.iss, run for real
# ---------------------------------------------------------------------------

APP = "{app}"
PYTHON_EXE = BS.join([APP, "runtime", "python", "python.exe"])
MANAGER_SCRIPT = BS.join([APP, "wizard", "module_manager.py"])
MODULES_DEST = BS.join([APP, "modules"]) + BS
# The ISPP directives helen-suite.iss may use. Add one here only when the script needs it.
# "error" stops a compile on purpose: helen-suite.iss refuses a /DReleaseBuild without /DPublisherPin.
ISPP_DIRECTIVES = frozenset({"define", "ifdef", "ifndef", "else", "endif", "include", "pragma", "error"})


def ispp_directive_problems(text: str) -> list[tuple[int, str]]:
    """(1-based line number, line) for every line whose first non-blank character is # but that
    does not start with a known ISPP directive. ISPP treats every such line as a directive."""
    problems = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if not stripped.startswith("#"):
            continue
        match = re.match(r"#([A-Za-z]+)\b", stripped)
        if match is None or match.group(1) not in ISPP_DIRECTIVES:
            problems.append((number, line))
    return problems


def iss_entries(section: str) -> list[dict[str, str]]:
    """Parameter lines of one helen-suite.iss section (Inno doubles quotes inside quoted values)."""
    entries: list[dict[str, str]] = []
    current = None
    for raw in ISS_FILE.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith((";", "#")):
            continue
        header = re.fullmatch(r"\[([A-Za-z]+)\]", line)
        if header:
            current = header.group(1).lower()
        elif current == section.lower():
            params = {}
            for match in re.finditer(r'\s*([A-Za-z]+):\s*("(?:[^"]|"")*"|[^;]*)\s*(?:;|$)', line):
                value = match.group(2).strip()
                params[match.group(1)] = value[1:-1].replace('""', '"') if value.startswith('"') else value
            entries.append(params)
    return entries


def iss_tokens(parameters: str) -> list[str]:
    return [quoted or bare for quoted, bare in re.findall(r'"([^"]*)"|(\S+)', parameters)]


class SetupParityTests(unittest.TestCase):
    """Copies module folders the way Helen-Suite-Setup.exe does for ticked Wave 2 components, then
    runs the exact module_manager.py command lines of helen-suite.iss with {app} set to the sandbox."""

    def setUp(self) -> None:
        self.box = Box(self)
        self.folders = {e["Components"]: e["DestDir"][len(MODULES_DEST):] for e in iss_entries("Files")
                        if e["DestDir"].startswith(MODULES_DEST)}
        self.register = [e for e in iss_entries("Run") if e["Filename"] == PYTHON_EXE]
        self.cleanup = [e for e in iss_entries("UninstallRun") if e["Filename"] == PYTHON_EXE]
        # CI writes the release manifest with real digests; setup installs it as {app}\manifest.json.
        self.digests = {m.replace("-", "_"): sha256(f"{m} release archive".encode()) for m in MODULE_IDS}
        self.box.write_manifest(**self.digests)
        self.payloads = {"3d-engine": V1, "2d-engine": OTHER, "cad-bridge": {"bridge.py": b"BRIDGE = 1\n"},
                         "expense-reporter": {"report.py": b"REPORT = 1\n"}, "task-driver": {"tasks.py": b"TASKS = 1\n"}}

    def component(self, module_id: str) -> str:
        return next(c for c, folder in self.folders.items() if folder == module_id)

    def invoke(self, entry: dict[str, str]) -> tuple[int, dict]:
        tokens = iss_tokens(entry["Parameters"])
        self.assertEqual(tokens[:3], ["-I", "-B", MANAGER_SCRIPT])
        argv = [t.replace(APP, str(self.box.root)) for t in tokens[3:]] + ["--json"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = MM.main(argv, env=self.box.env)
        return code, json.loads(out.getvalue())

    def run_setup(self, *module_ids: str) -> list[tuple[int, dict]]:
        """Inno copies the ticked components' folders, then runs only the [Run] lines whose
        Components value is ticked."""
        ticked = {self.component(m) for m in module_ids}
        for module_id in module_ids:
            self.box.place(module_id, self.payloads[module_id])
        return [self.invoke(e) for e in self.register if e["Components"] in ticked]

    def state(self) -> dict:
        return json.loads(self.box.state_file.read_text(encoding="utf-8"))["modules"]

    def test_every_module_component_registers_the_folder_its_files_entry_fills(self):
        self.assertEqual(sorted(self.folders.values()), sorted(MODULE_IDS))
        parser = MM.build_parser()
        registered: dict[str, list] = {}
        for entry in self.register:
            registered.setdefault(entry["Components"], []).append(parser.parse_args(iss_tokens(entry["Parameters"])[3:]))
            self.assertIn("waituntilterminated", entry["Flags"].split())
        self.assertEqual(set(registered), set(self.folders))
        for component, parsed in registered.items():
            with self.subTest(component):
                self.assertEqual(len(parsed), 1)
                self.assertEqual((parsed[0].command, parsed[0].module, parsed[0].install_root),
                                 ("register-bundled", self.folders[component], APP))
        self.assertEqual(len(self.cleanup), 1)
        args = parser.parse_args(iss_tokens(self.cleanup[0]["Parameters"])[3:])
        self.assertEqual((args.command, args.module, args.install_root), ("remove-all", None, APP))
        self.assertNotIn("Components", self.cleanup[0])  # runs on every uninstall, whatever was ticked
        self.assertIn("waituntilterminated", self.cleanup[0]["Flags"].split())

    def test_setup_registers_exactly_the_ticked_modules(self):
        protected = self.box.protected()
        results = self.run_setup("3d-engine", "cad-bridge")
        self.assertEqual(len(results), 2)
        for code, report in results:
            self.assertEqual(code, 0, report)
            self.assertEqual([r["result"] for r in report["modules"]], ["registered"])
        state = self.state()
        self.assertEqual(set(state), {"3d-engine", "cad-bridge"})
        for module_id, entry in state.items():
            self.assertEqual((entry["action"], entry["sha256"]), ("bundled", self.digests[module_id.replace("-", "_")]))
            # The payload files plus the .helen-owned marker setup wrote before copying them.
            self.assertEqual(entry["files"], len(expected_files(self.payloads[module_id])) + 1)
        code, report = self.box.run("status")
        self.assertEqual({r["id"]: (r["status"], r["integrity"], r["action"]) for r in report["modules"]},
                         {"3d-engine": ("installed", "ok", "bundled"), "cad-bridge": ("installed", "ok", "bundled")})
        self.assertEqual(self.box.protected(), protected)
        self.assertTrue(self.box.lock_is_free())

        # Running setup again over the same install (a repair) writes neither the state file nor its backup.
        backup = self.box.state_file.with_name("installed-modules.json.bak")
        state_bytes, backup_bytes = self.box.state_file.read_bytes(), backup.read_bytes()
        for code, report in self.run_setup("3d-engine", "cad-bridge"):
            self.assertEqual((code, report["modules"][0]["result"]), (0, "unchanged"), report)
        self.assertEqual((self.box.state_file.read_bytes(), backup.read_bytes()), (state_bytes, backup_bytes))

        # A registered bundled module upgrades later from its release archive like any other.
        path, digest = self.box.archive("engine-v2.zip", V2)
        self.box.write_manifest(**{**self.digests, "3d_engine": digest})
        code, report = self.box.run("upgrade", "--module", "3d-engine", "--archive", path)
        self.assertEqual((code, report["module"]["result"], report["module"]["previousStatus"]),
                         (0, "upgraded", "installed"), report)
        self.assertEqual(self.box.module_files("3d-engine"), expected_files(V2))

    def test_ticked_module_without_a_release_digest_stays_untracked(self):
        self.box.write_manifest(**{**self.digests, "task_driver": MM.DIGEST_PLACEHOLDER})
        [(code, report)] = self.run_setup("task-driver")
        self.assertEqual((code, report["error"]["code"]), (2, "checksum"), report)
        self.assertIn("stays untracked", report["error"]["message"])
        self.assertFalse(self.box.state_file.exists())
        self.assertFalse(self.box.lock_file.exists())
        code, report = self.box.run("status")
        self.assertEqual([(r["id"], r["status"]) for r in report["modules"]], [("task-driver", "untracked")])

    def test_register_bundled_without_a_module_syncs_every_copied_folder(self):
        self.box.write_manifest(**{**self.digests, "task_driver": MM.DIGEST_PLACEHOLDER})
        self.box.place("3d-engine", V1)
        self.box.place("task-driver", self.payloads["task-driver"])
        code, report = self.box.run("register-bundled")
        self.assertEqual(code, 0, report)
        self.assertEqual({r["id"]: r["result"] for r in report["modules"]},
                         {"3d-engine": "registered", "2d-engine": "not-present", "cad-bridge": "not-present",
                          "expense-reporter": "not-present", "task-driver": "skipped"})
        self.assertTrue(any(w.startswith("task-driver:") and "left untracked" in w for w in report["warnings"]))
        self.assertEqual(set(self.state()), {"3d-engine"})
        state_bytes = self.box.state_file.read_bytes()
        code, report = self.box.run("register-bundled")
        self.assertEqual({r["id"]: r["result"] for r in report["modules"]}["3d-engine"], "unchanged")
        self.assertEqual(self.box.state_file.read_bytes(), state_bytes)

        # A newer setup copied other files for the same release: a dry run only reports it, a real
        # run records the new tree so status checks against what is on disk now.
        self.box.put(self.box.modules / "3d-engine" / "bin" / "adapter.py", b"print('patched by setup')\n")
        before_files, before_tree = self.box.files(), self.box.tree()
        code, report = self.box.run("register-bundled", "--module", "3d-engine", "--dry-run")
        self.assertEqual((code, report["modules"][0]["result"]), (0, "would-register"), report)
        self.assertEqual(self.box.files(), before_files)
        self.assertEqual(self.box.tree(), before_tree)
        code, report = self.box.run("register-bundled", "--module", "3d-engine")
        self.assertEqual((code, report["modules"][0]["result"]), (0, "registered"), report)
        self.assertEqual(self.box.state_file.with_name("installed-modules.json.bak").read_bytes(), state_bytes)
        code, report = self.box.run("status", "--module", "3d-engine")
        self.assertEqual((report["modules"][0]["integrity"], report["modules"][0]["action"]), ("ok", "bundled"))

    def test_register_bundled_refusals_write_nothing(self):
        self.box.write_manifest(**{**self.digests, "task_driver": MM.DIGEST_PLACEHOLDER})
        self.box.place("task-driver", self.payloads["task-driver"])
        outside = self.box.put(self.box.base / "elsewhere" / "keep.txt", b"outside the install\n").parent
        make_dir_link(outside, self.box.modules / "3d-engine")
        before_files, before_tree = self.box.files(), self.box.tree()
        for args, expected in ((("register-bundled", "--module", "cad-bridge"), (2, "conflict")),
                               (("register-bundled", "--module", "task-driver"), (2, "checksum")),
                               (("register-bundled", "--module", "3d-engine"), (2, "unsafe-target")),
                               (("register-bundled", "--module", "gut-layer"), (2, "core-protected")),
                               (("register-bundled", "--module", "not-a-module"), (2, "unknown-module")),
                               (("register-bundled",), (2, "unsafe-target")),
                               (("remove-all", "--module", "task-driver"), (1, "usage"))):
            with self.subTest(args):
                code, report = self.box.run(*args)
                self.assertEqual((code, report["error"]["code"]), expected, report)
                self.assertEqual(self.box.files(), before_files)
                self.assertEqual(self.box.tree(), before_tree)
        self.assertFalse(self.box.state_file.exists())
        self.assertFalse(self.box.lock_file.exists())
        self.assertEqual(tree_of(outside), {"keep.txt": b"outside the install\n"})

    def test_uninstall_cleanup_removes_every_tracked_module_and_nothing_else(self):
        self.run_setup("3d-engine", "task-driver")
        path, digest = self.box.archive("vector.zip", OTHER)
        self.box.write_manifest(**{**self.digests, "2d_engine": digest})
        self.assertEqual(self.box.run("install", "--module", "2d-engine", "--archive", path)[0], 0)  # added later
        notes = self.box.put(self.box.modules / "my-notes" / "keep.md", b"a folder the user made\n")
        work = sorted([f".staging-cad-bridge-{TAG}", f".old-3d-engine-{TAG}"])
        self.box.put(self.box.modules / f".staging-cad-bridge-{TAG}" / "module.json", b"{}")
        shutil.copytree(self.box.modules / "3d-engine", self.box.modules / f".old-3d-engine-{TAG}")
        protected = self.box.protected()

        code, report = self.invoke(self.cleanup[0])
        self.assertEqual(code, 0, report)
        self.assertEqual({r["id"]: (r["result"], r["previousStatus"]) for r in report["modules"]},
                         {m: ("removed", "installed") for m in ("2d-engine", "3d-engine", "task-driver")})
        self.assertEqual(sorted(Path(p).name for p in report["workFolders"]), work)
        self.assertEqual(sorted(p.name for p in self.box.modules.iterdir()), ["my-notes"])
        self.assertEqual(notes.read_bytes(), b"a folder the user made\n")
        self.assertEqual(self.state(), {})
        self.assertEqual(self.box.protected(), protected)
        # The lock file stays in State with the user's data, empty and released, so neither a later
        # reinstall nor the uninstaller's confirmed delete of State is blocked by it.
        self.assertEqual(self.box.lock_file.read_bytes(), b"")
        self.assertTrue(self.box.lock_is_free())

        # Running the cleanup line again finds nothing to do and writes nothing.
        before_files, before_tree = self.box.files(), self.box.tree()
        code, report = self.invoke(self.cleanup[0])
        self.assertEqual((code, report["modules"], report["workFolders"]), (0, [], []), report)
        self.assertEqual(self.box.files(), before_files)
        self.assertEqual(self.box.tree(), before_tree)

    def test_uninstall_cleanup_never_deletes_through_a_link(self):
        self.run_setup("3d-engine")
        outside = self.box.put(self.box.base / "elsewhere" / "keep.txt", b"outside the install\n").parent
        MM._rmtree(self.box.modules / "3d-engine")
        make_dir_link(outside, self.box.modules / "3d-engine")
        code, report = self.invoke(self.cleanup[0])
        self.assertEqual(code, 0, report)
        self.assertEqual([(r["id"], r["result"]) for r in report["modules"]], [("3d-engine", "unregistered-link-left")])
        self.assertTrue(any("link or junction" in w for w in report["warnings"]), report["warnings"])
        self.assertEqual(tree_of(outside), {"keep.txt": b"outside the install\n"})
        self.assertTrue(MM._is_link(self.box.modules / "3d-engine"))
        self.assertEqual(self.state(), {})

    def test_uninstall_cleanup_dry_run_writes_nothing_and_a_failure_rolls_back(self):
        self.run_setup("3d-engine", "cad-bridge")
        before_files, before_tree = self.box.files(), self.box.tree()
        code, report = self.box.run("remove-all", "--dry-run")
        self.assertEqual(code, 0, report)
        self.assertEqual({r["id"]: r["result"] for r in report["modules"]},
                         {"3d-engine": "would-remove", "cad-bridge": "would-remove"})
        self.assertEqual(self.box.files(), before_files)
        self.assertEqual(self.box.tree(), before_tree)

        real = MM.atomic_write

        def flaky(path, data):
            if Path(path).name == "installed-modules.json":
                raise OSError(28, "No space left on device")
            return real(path, data)

        with mock.patch.object(MM, "atomic_write", side_effect=flaky):
            code, report = self.box.run("remove-all")
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        self.assertIn("every change was rolled back", report["error"]["message"])
        self.assertEqual(self.box.files(), before_files)
        self.assertEqual(self.box.tree(), before_tree)
        self.assertEqual(self.box.work_folders(), [])
        self.assertTrue(self.box.lock_is_free())

    def test_a_folder_that_was_there_before_setup_is_never_adopted_or_deleted(self):
        # The user's own files were in modules\cad-bridge before setup ran, so setup did not mark
        # the folder (MarkNewModuleFolders only marks a folder it creates) and copied into it.
        mine = self.box.put(self.box.modules / "cad-bridge" / "my-own-notes.md", b"the user's own file\n")
        self.box.place("cad-bridge", self.payloads["cad-bridge"], marker=False)
        self.box.place("3d-engine", V1)
        [(code, report)] = [self.invoke(e) for e in self.register if e["Components"] == self.component("cad-bridge")]
        self.assertEqual((code, report["error"]["code"]), (2, "not-owned"), report)
        self.assertIn(MM.OWNER_MARKER, report["error"]["message"])
        self.assertFalse(self.box.state_file.exists())
        self.assertFalse(self.box.lock_file.exists())

        # Without --module the other ticked module is still registered; this one is only reported.
        code, report = self.box.run("register-bundled")
        self.assertEqual(code, 0, report)
        results = {r["id"]: r["result"] for r in report["modules"]}
        self.assertEqual((results["cad-bridge"], results["3d-engine"]), ("not-owned", "registered"))
        self.assertTrue(any(w.startswith("cad-bridge:") and "stays untracked" in w for w in report["warnings"]))
        self.assertEqual(set(self.state()), {"3d-engine"})

        # Uninstall removes only what Helen owns: the user's folder and file stay byte for byte.
        cad_before = tree_of(self.box.modules / "cad-bridge")
        code, report = self.invoke(self.cleanup[0])
        self.assertEqual(code, 0, report)
        self.assertEqual([r["id"] for r in report["modules"]], ["3d-engine"])
        self.assertFalse((self.box.modules / "3d-engine").exists())
        self.assertEqual(tree_of(self.box.modules / "cad-bridge"), cad_before)
        self.assertEqual(mine.read_bytes(), b"the user's own file\n")

    def test_user_files_in_a_registered_module_are_never_adopted_or_deleted(self):
        [(code, report)] = self.run_setup("3d-engine")
        self.assertEqual(code, 0, report)
        folder = self.box.modules / "3d-engine"
        owned = sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())
        self.assertEqual(self.state()["3d-engine"]["inventory"], owned)
        self.assertIn(MM.OWNER_MARKER, owned)
        # The user adds files, then setup runs again (a repair, or the same version over it).
        mine = self.box.put(folder / "presets" / "fast.json", b'{"mine": true}\n')
        beside = self.box.put(folder / "notes.md", b"my notes\n")
        [(code, report)] = self.run_setup("3d-engine")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["modules"][0]["untrackedFiles"], 2, report)
        self.assertTrue(any("not put there by Helen" in w for w in report["warnings"]), report["warnings"])
        self.assertEqual(self.state()["3d-engine"]["inventory"], owned)

        code, report = self.box.run("remove-all", "--dry-run")
        self.assertEqual((code, report["modules"][0]["result"]), (0, "would-remove-owned-files"), report)
        self.assertNotIn("ownedFiles", report["modules"][0])
        code, report = self.invoke(self.cleanup[0])
        self.assertEqual(code, 0, report)
        self.assertEqual((report["modules"][0]["result"], report["modules"][0]["keptEntries"]),
                         ("removed-owned-files", 2), report)
        # Every Helen file is gone, the user's two files are byte for byte intact, and the folder
        # stays only because it holds them.
        self.assertEqual(sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*")),
                         ["notes.md", "presets", "presets/fast.json"])
        self.assertEqual((mine.read_bytes(), beside.read_bytes()), (b'{"mine": true}\n', b"my notes\n"))
        self.assertEqual(self.state(), {})

    def test_an_entry_recorded_before_inventories_is_trusted_only_while_unchanged(self):
        self.run_setup("3d-engine", "task-driver")
        doc = json.loads(self.box.state_file.read_text(encoding="utf-8"))
        for entry in doc["modules"].values():
            del entry["inventory"]
        self.box.state_file.write_text(json.dumps(doc), encoding="utf-8")
        mine = self.box.put(self.box.modules / "task-driver" / "mine.txt", b"the user's\n")
        code, report = self.invoke(self.cleanup[0])
        self.assertEqual(code, 0, report)
        results = {r["id"]: r["result"] for r in report["modules"]}
        self.assertEqual(results, {"3d-engine": "removed", "task-driver": "removed-owned-files"})
        self.assertFalse((self.box.modules / "3d-engine").exists())
        # The changed folder cannot tell Helen's files from the user's, so none of them is deleted.
        # Only the ownership marker goes: kept, it would let the next setup adopt the user's file.
        self.assertEqual(mine.read_bytes(), b"the user's\n")
        self.assertTrue((self.box.modules / "task-driver" / "tasks.py").exists())
        self.assertFalse((self.box.modules / "task-driver" / MM.OWNER_MARKER).exists())
        self.assertEqual({r["id"]: r.get("ownerMarker") for r in report["modules"]},
                         {"3d-engine": None, "task-driver": "removed"})

    def test_a_user_file_survives_two_install_and_uninstall_cycles(self):
        for legacy in (True, False):
            with self.subTest(legacy=legacy):
                folder = self.box.modules / "task-driver"
                shutil.rmtree(folder, ignore_errors=True)
                self.box.state_file.unlink(missing_ok=True)
                # Cycle 1: setup creates and marks the folder, registers it (a legacy entry has no
                # inventory), the user adds a file, then Helen is uninstalled.
                [(code, report)] = self.run_setup("task-driver")
                self.assertEqual(code, 0, report)
                if legacy:
                    doc = json.loads(self.box.state_file.read_text(encoding="utf-8"))
                    del doc["modules"]["task-driver"]["inventory"]
                    self.box.state_file.write_text(json.dumps(doc), encoding="utf-8")
                mine = self.box.put(folder / "my-tasks.md", b"the user's own tasks\n")
                code, report = self.box.run("remove-all", "--dry-run")
                self.assertEqual(report["modules"][0].get("ownerMarker"), "would-remove", report)
                self.assertTrue((folder / MM.OWNER_MARKER).exists())
                code, report = self.invoke(self.cleanup[0])
                self.assertEqual((code, report["modules"][0]["result"]), (0, "removed-owned-files"), report)
                self.assertEqual(mine.read_bytes(), b"the user's own tasks\n")
                self.assertFalse((folder / MM.OWNER_MARKER).exists())
                self.assertEqual(self.state(), {})

                # Cycle 2: setup runs again. The folder exists, so it is not marked again, and
                # register-bundled must not adopt it: the user's file is not Helen's.
                [(code, report)] = self.run_setup("task-driver")
                self.assertEqual((code, report["error"]["code"]), (2, "not-owned"), report)
                code, report = self.box.run("register-bundled")
                self.assertEqual(code, 0, report)
                self.assertEqual({r["id"]: r["result"] for r in report["modules"]}["task-driver"], "not-owned")
                self.assertEqual(self.state(), {})
                code, report = self.invoke(self.cleanup[0])
                self.assertEqual((code, report["modules"]), (0, []), report)
                self.assertEqual(mine.read_bytes(), b"the user's own tasks\n")
                self.assertTrue((folder / "tasks.py").exists())

    def test_a_state_inventory_must_be_sorted_unique_and_relative(self):
        self.run_setup("3d-engine")
        good = self.box.state_file.read_bytes()
        for bad in (["b.txt", "a.txt"], ["a.txt", "a.txt"], ["../escape.txt"], "a.txt", [1]):
            with self.subTest(bad=bad):
                doc = json.loads(good)
                doc["modules"]["3d-engine"]["inventory"] = bad
                self.box.state_file.write_text(json.dumps(doc), encoding="utf-8")
                code, report = self.box.run("status")
                self.assertEqual((code, report["error"]["code"]), (2, "state"), report)
        self.box.state_file.write_bytes(good)

    def test_only_a_plain_marker_file_proves_ownership(self):
        folder = self.box.place("cad-bridge", self.payloads["cad-bridge"], marker=False)
        (folder / MM.OWNER_MARKER).mkdir()  # a folder with the marker's name is not the marker
        code, report = self.box.run("register-bundled", "--module", "cad-bridge")
        self.assertEqual((code, report["error"]["code"]), (2, "not-owned"), report)
        self.assertFalse(MM.owned_by_setup(folder))
        (folder / MM.OWNER_MARKER).rmdir()
        self.box.put(folder / MM.OWNER_MARKER, OWNER_MARKER_TEXT)
        self.assertTrue(MM.owned_by_setup(folder))
        code, report = self.box.run("register-bundled", "--module", "cad-bridge", "--dry-run")
        self.assertEqual((code, report["modules"][0]["result"]), (0, "would-register"), report)
        self.assertFalse(self.box.state_file.exists())

    def test_a_tracked_module_is_registered_again_without_a_marker(self):
        # Installed from its archive (no marker), then setup copies the same module over it again.
        path, digest = self.box.archive("bridge.zip", self.payloads["cad-bridge"])
        self.box.write_manifest(**{**self.digests, "cad_bridge": digest})
        self.assertEqual(self.box.run("install", "--module", "cad-bridge", "--archive", path)[0], 0)
        self.assertFalse((self.box.modules / "cad-bridge" / MM.OWNER_MARKER).exists())
        [(code, report)] = self.run_setup("cad-bridge")
        self.assertEqual((code, report["modules"][0]["result"]), (0, "unchanged"), report)

    def test_uninstall_keeps_every_work_folder_that_may_hold_the_only_copy(self):
        self.run_setup("3d-engine")
        # The .old- copy of 3d-engine is identical to the installed one, so it is superseded; the
        # .removing- copy of the same installed module differs, so it may hold the only copy.
        safe = sorted([f".staging-cad-bridge-{TAG}", f".failed-3d-engine-{TAG}", f".old-3d-engine-{TAG}"])
        unsafe = sorted([f".old-2d-engine-{TAG}", f".removing-cad-bridge-{TAG}", ".old-hand-made",
                         f".removing-task-driver-{TAG}", f".removing-3d-engine-{TAG}"])
        for name in safe + unsafe:
            if name == f".old-3d-engine-{TAG}":
                shutil.copytree(self.box.modules / "3d-engine", self.box.modules / name)
            else:
                self.box.put(self.box.modules / name / "module.json", f'{{"copy": "{name}"}}'.encode())
        kept_before = {name: tree_of(self.box.modules / name) for name in unsafe}

        code, report = self.box.run("remove-all", "--dry-run")
        self.assertEqual(code, 0, report)
        self.assertEqual(sorted(Path(p).name for p in report["workFolders"]), safe)
        self.assertEqual(sorted(Path(r["path"]).name for r in report["keptWorkFolders"]), unsafe)

        code, report = self.invoke(self.cleanup[0])
        self.assertEqual(code, 0, report)
        self.assertEqual(sorted(Path(p).name for p in report["workFolders"]), safe)
        self.assertEqual(sorted(Path(r["path"]).name for r in report["keptWorkFolders"]), unsafe)
        for row in report["keptWorkFolders"]:
            self.assertFalse(row["safeToDelete"])
            self.assertIn("do not delete", row["note"])
            self.assertTrue(any(row["note"] in w for w in report["warnings"]))
        self.assertEqual(sorted(p.name for p in self.box.modules.iterdir()), unsafe)
        self.assertEqual({name: tree_of(self.box.modules / name) for name in unsafe}, kept_before)
        self.assertEqual(self.state(), {})

    def test_recovery_copies_are_judged_again_under_the_lock(self):
        # Two copies of the installed module, identical to it: before the lock both are superseded.
        self.run_setup("3d-engine")
        live = self.box.modules / "3d-engine"
        early = self.box.modules / f".old-3d-engine-{TAG}"
        late = self.box.modules / f".removing-3d-engine-{'f' * 12}"
        for copy in (early, late):
            shutil.copytree(live, copy)
        code, report = self.box.run("remove-all", "--dry-run")
        self.assertEqual(sorted(Path(p).name for p in report["workFolders"]), sorted([early.name, late.name]))

        real_lock, real_write = MM.state_lock, MM.write_state

        @contextlib.contextmanager
        def lock_after_a_user_save(root):
            # The user saves a file into one copy after remove-all first looked, before the lock.
            self.box.put(early / "rescued.txt", b"saved before the lock\n")
            with real_lock(root) as path:
                yield path

        def write_after_a_user_save(*args, **kwargs):
            # And into the other one after it was judged again under the lock.
            self.box.put(late / "rescued.txt", b"saved under the lock\n")
            return real_write(*args, **kwargs)

        with mock.patch.object(MM, "state_lock", lock_after_a_user_save), \
                mock.patch.object(MM, "write_state", write_after_a_user_save):
            code, report = self.invoke(self.cleanup[0])
        self.assertEqual(code, 0, report)
        self.assertEqual(report["workFolders"], [])
        self.assertEqual(sorted(Path(r["path"]).name for r in report["keptWorkFolders"]),
                         sorted([early.name, late.name]))
        for row in report["keptWorkFolders"]:
            self.assertFalse(row["safeToDelete"])
            self.assertIn("do not delete", row["note"])
        self.assertEqual((early / "rescued.txt").read_bytes(), b"saved before the lock\n")
        self.assertEqual((late / "rescued.txt").read_bytes(), b"saved under the lock\n")
        self.assertFalse(live.exists())
        self.assertEqual(self.state(), {})

    def test_a_user_file_added_before_the_lock_keeps_the_module_folder(self):
        self.run_setup("3d-engine")
        folder = self.box.modules / "3d-engine"
        real_lock = MM.state_lock

        @contextlib.contextmanager
        def lock_after_a_user_save(root):
            self.box.put(folder / "late.md", b"added after the first look\n")
            with real_lock(root) as path:
                yield path

        with mock.patch.object(MM, "state_lock", lock_after_a_user_save):
            code, report = self.invoke(self.cleanup[0])
        self.assertEqual((code, report["modules"][0]["result"]), (0, "removed-owned-files"), report)
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["late.md"])

    def test_the_old_copy_of_a_modified_module_survives_uninstall(self):
        self.run_setup("3d-engine")
        old = self.box.put(self.box.modules / f".old-3d-engine-{TAG}" / "module.json", b"{}").parent
        (self.box.modules / "3d-engine" / "bin" / "adapter.py").write_bytes(b"tampered\n")
        code, report = self.invoke(self.cleanup[0])
        self.assertEqual(code, 0, report)
        self.assertEqual(report["workFolders"], [])
        self.assertEqual([Path(r["path"]).name for r in report["keptWorkFolders"]], [old.name])
        self.assertEqual(tree_of(old), {"module.json": b"{}"})

    def test_setup_marks_only_module_folders_it_creates(self):
        text = ISS_FILE.read_text(encoding="utf-8-sig")
        code = text[text.index("[Code]"):]
        ids = dict(re.findall(r"(\d+): Result := '([a-z0-9-]+)';", code[code.index("function ModuleId"):
                                                                          code.index("function ModuleComponent")]))
        components = dict(re.findall(r"(\d+): Result := '(modules\\[a-z0-9_]+)';",
                                     code[code.index("function ModuleComponent"):code.index("function InitializeUninstall")]))
        self.assertEqual({components[i]: ids[i] for i in ids}, self.folders)
        self.assertRegex(code, r"ModuleCount = 5;")
        self.assertEqual(len(ids), len(MODULE_IDS))
        mark = code[code.index("procedure MarkNewModuleFolders"):code.index("procedure CurStepChanged")]
        self.assertIn("WizardIsComponentSelected(ModuleComponent(I))", mark)
        self.assertIn("if not DirExists(Dir) and not FileExists(Dir) then", mark)
        self.assertIn("OwnerMarker", mark)
        self.assertIn("IsReparsePoint(Modules)", mark)
        self.assertEqual(re.search(r"OwnerMarker = '([^']+)';", code).group(1), MM.OWNER_MARKER)
        step = code[code.index("procedure CurStepChanged"):code.index("procedure DeleteOwnedFolder")]
        install = step[step.index("if CurStep = ssInstall then"):step.index("else if (CurStep = ssPostInstall)")]
        self.assertIn("MarkNewModuleFolders();", install)

    def test_elevated_setup_repair_and_uninstall_are_owner_aware(self):
        text = ISS_FILE.read_text(encoding="utf-8-sig")
        setup = text[text.index("[Setup]"):text.index("[Languages]")]
        self.assertIn("PrivilegesRequired=lowest", setup.splitlines())
        self.assertNotIn("PrivilegesRequiredOverridesAllowed", text)
        code = text[text.index("[Code]"):]

        def body(start: str, end: str) -> str:
            self.assertEqual(code.count(start), 1, start)
            return code[code.index(start):code.index(end)]

        # One shared check: a process without an admin token passes; an elevated one is refused
        # (Result := False) unless the folder is inside one of its token's own roots and no folder
        # from that root down to the install folder is a reparse point.
        check = body("function ElevationAllowed(const Dir, Action: String): Boolean;", "function ElevationRefusal")
        admin = check.index("if not (IsAdmin or IsAdminInstallMode) then")
        self.assertLess(check.index("Result := True;"), admin)
        refuse = check.index("Result := False;", admin)
        root = check.index("Root := OwnProfileRoot(Dir);")
        empty = check.index("if Root = '' then")
        links = check.index("if ReparsePointOnPath(Root, Dir) then")
        allow = check.rindex("Result := True;")
        self.assertLess(admin, refuse)
        self.assertLess(refuse, root)
        self.assertLess(root, empty)
        self.assertLess(empty, links)
        self.assertLess(links, allow)
        self.assertIn("Exit;", check[empty:links])
        self.assertIn("Exit;", check[links:allow])
        self.assertNotIn("USERPROFILE", check)

        # Only the two roots Windows derives from the process token, each matched
        # case-insensitively and only strictly below the root with a path boundary (a profile named
        # Admin2 is not inside Admin). %USERPROFILE% is an environment variable (runas /env).
        roots = body("function OwnProfileRoot(const Dir: String): String;", "function ReparsePointOnPath")
        for token_root in ("ExpandConstant('{localappdata}')", "ExpandConstant('{userappdata}')"):
            self.assertIn(f"IsStrictlyInside(Dir, {token_root})", roots)
            self.assertIn(f"Result := {token_root}", roots)
        self.assertNotIn("GetEnv", code)
        self.assertNotIn("InsideOwnProfile", code)

        # Every existing folder from the install folder up to and including the root is read with
        # GetFileAttributesW; a reparse point, or attributes that cannot be read, refuses the run.
        self.assertIn("function GetFileAttributesW(lpFileName: String): Integer;\n"
                      "  external 'GetFileAttributesW@kernel32.dll stdcall';", code)
        self.assertRegex(code, r"ReparsePointAttribute = \$00000400;")
        self.assertRegex(code, r"InvalidFileAttributes = -1;")
        walk = body("function ReparsePointOnPath(const Root, Path: String): Boolean;", "function ElevationAllowed")
        self.assertLess(walk.index("Result := True;"), walk.index("while True do"))
        self.assertIn("Attrs := GetFileAttributesW(Current);", walk)
        self.assertIn("(Attrs and ReparsePointAttribute) <> 0", walk)
        self.assertIn("if (LastError <> ErrorFileNotFound) and (LastError <> ErrorPathNotFound) then", walk)
        # The root itself is checked before the loop stops at it, and walking past it fails closed.
        self.assertLess(walk.index("Attrs := GetFileAttributesW(Current);"),
                        walk.index("if NormalizedFolder(Current) = Stop then"))
        self.assertIn("if (Parent = Current) or (Length(NormalizedFolder(Parent)) < Length(Stop)) then", walk)
        self.assertEqual(walk.count("Result := False;"), 1)
        self.assertGreater(walk.index("Result := False;"), walk.index("Current := Parent;"))
        normal = body("function NormalizedFolder(const Path: String): String;", "function IsStrictlyInside")
        self.assertIn("AddBackslash(Lowercase(ExpandFileName(Result)))", normal)
        self.assertIn("StringChangeEx(Result, '/', '\\', True);", normal)
        inside = body("function IsStrictlyInside(const Path, Root: String): Boolean;", "function OwnProfileRoot")
        self.assertIn("if (P = '') or (R = '') then", inside)
        self.assertIn("Result := (Length(P) > Length(R)) and (Copy(P, 1, Length(R)) = R);", inside)

        # Setup and repair (PrepareToInstall runs after the folder is chosen, also when silent)
        # and uninstall both use it on the resolved install folder.
        prepare = body("function PrepareToInstall(var NeedsRestart: Boolean): String;", "function InitializeUninstall")
        self.assertIn("if not ElevationAllowed(ExpandConstant('{app}'), 'setup') then", prepare)
        self.assertIn("Result := ElevationRefusal(", prepare)
        uninstall = body("function InitializeUninstall(): Boolean;", "function CommandLineHas")
        self.assertLess(uninstall.index("Result := True;"),
                        uninstall.index("if not ElevationAllowed(ExpandConstant('{app}'), 'uninstall') then"))
        refusal = uninstall[uninstall.index("if not ElevationAllowed"):]
        self.assertIn("Result := False;", refusal)
        self.assertIn("if not UninstallSilent then", refusal)
        self.assertNotIn("IsAdmin", uninstall)
        self.assertNotIn("IsAdmin", prepare)

    def test_the_owner_aware_rule_matches_its_documentation(self):
        text = (support.REPO_ROOT / "CONSTRAINTS.md").read_text(encoding="utf-8")
        section = text[text.index("## 4."):text.index("## 5.")]
        for phrase in ("inside the current user's own profile", "another user's profile",
                       "built-in Administrator", "`Admin2` never counts as inside one named `Admin`",
                       "`{localappdata}` or `{userappdata}`. `%USERPROFILE%` never counts",
                       "every folder between them that exists must be a real folder",
                       "symbolic link, junction or other reparse point",
                       "loses its `.helen-owned` marker"):
            self.assertIn(phrase, " ".join(section.split()))
        self.assertNotIn("or `%USERPROFILE%`", " ".join(section.split()))

    def test_uninstall_unmarks_every_module_folder_it_leaves(self):
        code = ISS_FILE.read_text(encoding="utf-8-sig")
        code = code[code.index("[Code]"):]
        unmark = code[code.index("procedure UnmarkModuleFolders"):code.index("procedure DeleteOwnedFolder")]
        self.assertIn("if (not DirExists(Modules)) or IsReparsePoint(Modules) then", unmark)
        self.assertIn("for I := 0 to ModuleCount - 1 do", unmark)
        self.assertIn("if DirExists(Dir) and (not IsReparsePoint(Dir)) and FileExists(Dir + '\\' + OwnerMarker) then",
                      unmark)
        self.assertIn("if DeleteFile(Dir + '\\' + OwnerMarker) then", unmark)
        self.assertNotIn("DelTree", unmark)
        post = code[code.index("else if CurUninstallStep = usPostUninstall then"):]
        self.assertLess(post.index("UnmarkModuleFolders();"), post.index("RemoveDir(ExpandConstant('{app}\\modules'));"))

    def iss_code(self) -> str:
        text = ISS_FILE.read_text(encoding="utf-8-sig")
        return text[text.index("[Code]"):]

    def iss_body(self, code: str, start: str, end: str) -> str:
        self.assertEqual(code.count(start), 1, start)
        return code[code.index(start):code.index(end, code.index(start))]

    def test_setup_refuses_a_launcher_folder_the_suite_does_not_own(self):
        """Windows folder names ignore case: {app}\\launcher is the same folder as the Launcher
        folder of a standalone install. PrepareToInstall refuses a link there, and a folder that
        holds anything unless a Suite marker shows the suite owns it."""
        code = self.iss_code()
        self.assertEqual(re.search(r"SuiteOwnerMarker = '([^']+)';", code).group(1), ".helen-suite-owned")
        self.assertEqual(re.search(r"\bOwnerMarker = '([^']+)';", code).group(1), MM.OWNER_MARKER)
        prepare = self.iss_body(code, "function PrepareToInstall(var NeedsRestart: Boolean): String;",
                                "function InitializeUninstall")
        self.assertLess(prepare.index("if not ElevationAllowed(ExpandConstant('{app}'), 'setup') then"),
                        prepare.index("Result := LauncherCollisionRefusal();"))
        self.assertIn("else\n    Result := LauncherCollisionRefusal();", prepare)  # read_text gives \n line ends
        # Pascal needs every function declared before its first use.
        for helper in ("function IsReparsePoint(const Path: String): Boolean;",
                       "function FindFirstFileW(lpFileName: String; lpFindFileData: String): Integer;",
                       "function FindNextFileW(hFindFile: Integer; lpFindFileData: String): Boolean;",
                       "function FindCloseHandle(hFindFile: Integer): Boolean;",
                       "function ExtractFindFileName(const Data: String): String;",
                       "function FolderEntryState(const Dir: String): Integer;",
                       "function MarkerPresent(const Path: String): Boolean;",
                       "function LauncherCollisionRefusal(): String;"):
            self.assertLess(code.index(helper), code.index("function PrepareToInstall"), helper)
        guard = self.iss_body(code, "function LauncherCollisionRefusal(): String;", "function PrepareToInstall")
        self.assertIn("Launcher := App + '\\launcher';", guard)
        self.assertIn("App := ExpandConstant('{app}');", guard)
        steps = [guard.index("if IsReparsePoint(Launcher) then"), guard.index("if FileExists(Launcher) then"),
                 guard.index("if not DirExists(Launcher) then"),
                 guard.index("if MarkerPresent(App + '\\' + SuiteOwnerMarker) or "
                             "MarkerPresent(Launcher + '\\' + OwnerMarker) then"),
                 guard.index("Listing := FolderEntryState(Launcher);"),
                 guard.index("if Listing = FolderUnlistable then"),
                 guard.index("if Listing = FolderNotEmpty then")]
        self.assertEqual(steps, sorted(steps))
        # The link, the file, the folder that cannot be listed and the foreign folder each give a
        # non-empty refusal; the missing folder and the owned one exit with the empty result first.
        self.assertLess(guard.index("Result := '';"), steps[0])
        refusals = re.findall(r"Result := 'Helen Suite cannot be installed into this folder:'", guard)
        self.assertEqual(len(refusals), 4)
        self.assertEqual(guard.count("Exit;"), 5)
        unlistable = guard[steps[5]:steps[6]]
        self.assertIn("Setup cannot read the contents of its launcher folder", unlistable)
        self.assertIn("Exit;", unlistable)
        foreign = guard[steps[6]:]
        self.assertIn("did not create", foreign)
        self.assertIn("Choose another install folder, or migrate or uninstall the standalone launcher first", foreign)
        self.assertIn("never installs through a link", guard)
        entries = self.iss_body(code, "function FolderEntryState(const Dir: String): Integer;", "function MarkerPresent")
        for token in ("Handle := FindFirstFileW(AddBackslash(Dir) + '*', Data);", "Name := ExtractFindFileName(Data);",
                      "(Name <> '.') and (Name <> '..')", "else if not FindNextFileW(Handle, Data) then",
                      "finally\n    FindCloseHandle(Handle);"):
            self.assertIn(token, entries)

    def test_setup_refuses_a_launcher_folder_it_cannot_list(self):
        """A failed listing is not an empty folder. FindFirstFileW failing means no entries only for
        ERROR_FILE_NOT_FOUND (2) or ERROR_NO_MORE_FILES (18); FindNextFileW failing after the . and
        .. entries means no more entries only for ERROR_NO_MORE_FILES (18). Any other code,
        ERROR_ACCESS_DENIED (5) among them, is FolderUnlistable and refused. Each code is read with
        DLLGetLastError straight after the direct Win32 call: the built-in FindFirst and FindNext
        return False for both cases and do not report why."""
        code = self.iss_code()
        consts = code[code.index("const"):code.index("var")]
        for name, value in (("ErrorFileNotFound", "2"), ("ErrorNoMoreFiles", "18"), ("InvalidHandleValue", "-1"),
                            ("FolderEmpty", "0"), ("FolderNotEmpty", "1"), ("FolderUnlistable", "2"),
                            ("FindNameFirstChar", "23"), ("FindNameMaxChars", "260")):
            self.assertRegex(consts, rf"\b{name} = {re.escape(value)};", name)
        self.assertIn("function FindFirstFileW(lpFileName: String; lpFindFileData: String): Integer;\n"
                      "  external 'FindFirstFileW@kernel32.dll stdcall';\n"
                      "function FindNextFileW(hFindFile: Integer; lpFindFileData: String): Boolean;\n"
                      "  external 'FindNextFileW@kernel32.dll stdcall';", code)
        self.assertIn("external 'FindClose@kernel32.dll stdcall';", code)
        self.assertNotIn("FindFirstError", code)  # the old separate error probe is gone

        # cFileName of WIN32_FIND_DATAW: byte offset 44 is UTF-16 character 23 (1-based), at most
        # MAX_PATH characters, ending at #0, and never read past the buffer's own length.
        name = self.iss_body(code, "function ExtractFindFileName(const Data: String): String;",
                             "function FolderEntryState")
        self.assertIn("Last := FindNameFirstChar + FindNameMaxChars - 1;", name)
        self.assertIn("if Last > Length(Data) then\n    Last := Length(Data);", name)
        self.assertIn("for I := FindNameFirstChar to Last do", name)
        self.assertIn("if Data[I] = #0 then\n      Exit;", name)
        self.assertLess(name.index("Result := '';"), name.index("for I := FindNameFirstChar to Last do"))

        entries = self.iss_body(code, "function FolderEntryState(const Dir: String): Integer;", "function MarkerPresent")
        for gone in ("TFindRec", "FindFirst(", "FindNext(", "Break"):
            self.assertNotIn(gone, entries)
        self.assertLess(entries.index("Result := FolderEmpty;"), entries.index("SetLength(Data, FindDataChars);"))
        self.assertLess(entries.index("SetLength(Data, FindDataChars);"), entries.index("FindFirstFileW("))

        # FindFirstFileW failed: only 2 and 18 leave the default FolderEmpty.
        first = entries[entries.index("if Handle = InvalidHandleValue then"):entries.index("\n  try\n")]
        self.assertIn("LastError := DLLGetLastError();", first)
        self.assertIn("if (LastError <> ErrorFileNotFound) and (LastError <> ErrorNoMoreFiles) then", first)
        self.assertIn("Result := FolderUnlistable;", first)
        self.assertIn("Exit;", first)
        self.assertNotIn("Result := FolderEmpty;", first)  # only the default before FindFirstFileW is empty

        # FindNextFileW failed: DLLGetLastError is read first, before any other call, and anything
        # but ERROR_NO_MORE_FILES is FolderUnlistable, never a silent FolderEmpty.
        loop = entries[entries.index("\n  try\n"):entries.index("finally")]
        self.assertIn("while More and (Result = FolderEmpty) do", loop)
        failed_next = loop[loop.index("else if not FindNextFileW(Handle, Data) then"):]
        self.assertEqual(failed_next.split("\n")[1:3], ["      begin", "        LastError := DLLGetLastError();"])
        after = failed_next[failed_next.index("LastError := DLLGetLastError();"):]
        self.assertIn("More := False;", after)
        self.assertLess(after.index("if LastError <> ErrorNoMoreFiles then"), after.index("Result := FolderUnlistable;"))
        self.assertNotIn("ErrorFileNotFound", after)  # 2 after the listing has started is an error, not "empty"
        self.assertNotIn("FolderHasEntries", code)
        marker = self.iss_body(code, "function MarkerPresent(const Path: String): Boolean;",
                               "function LauncherCollisionRefusal")
        self.assertIn("Result := FileExists(Path) and (not IsReparsePoint(Path));", marker)

    def test_suite_marker_is_written_on_install_and_removed_on_uninstall(self):
        code = self.iss_code()
        write = self.iss_body(code, "procedure WriteSuiteMarker();", "procedure CurStepChanged")
        self.assertIn("Marker := App + '\\' + SuiteOwnerMarker;", write)
        self.assertLess(write.index("if IsReparsePoint(App) then"), write.index("SaveStringToFile(Marker,"))
        self.assertIn("else if IsReparsePoint(Marker) or DirExists(Marker) then", write)
        self.assertIn("else if not FileExists(Marker) then", write)
        step = code[code.index("procedure CurStepChanged"):code.index("procedure DeleteOwnedFolder")]
        install = step[step.index("if CurStep = ssInstall then"):step.index("else if (CurStep = ssPostInstall)")]
        self.assertIn("WriteSuiteMarker();", install)
        self.assertLess(install.index("WriteSuiteMarker();"), install.index("MarkNewModuleFolders();"))
        remove = self.iss_body(code, "procedure RemoveSuiteMarker();", "procedure CurUninstallStepChanged")
        self.assertIn("Marker := App + '\\' + SuiteOwnerMarker;", remove)
        self.assertIn("if IsReparsePoint(App) then", remove)
        self.assertIn("else if MarkerPresent(Marker) then", remove)
        self.assertIn("if not DeleteFile(Marker) then", remove)
        self.assertNotIn("DelTree", remove)
        post = code[code.index("else if CurUninstallStep = usPostUninstall then"):]
        self.assertLess(post.index("UnmarkModuleFolders();"), post.index("RemoveSuiteMarker();"))
        self.assertLess(post.index("RemoveSuiteMarker();"), post.index("RemoveDir(ExpandConstant('{app}'));"))
        # The per-folder .helen-owned tracking is unchanged: launcher is still an owned folder.
        self.assertIn("1: Result := 'launcher';", code)
        self.assertIn("FolderForeign[I] := DirExists(Dir) and (IsReparsePoint(Dir) or not FileExists(Dir + '\\' + "
                      "OwnerMarker));", code)

    def test_pascal_brace_comments_never_hold_a_brace(self):
        # Pascal brace comments do not nest: a constant such as {app} written inside one ends the
        # comment early, and the rest of the comment is compiled as code.
        code = ISS_FILE.read_text(encoding="utf-8-sig")
        code = code[code.index("[Code]"):]
        problems, i = [], 0
        while i < len(code):
            if code[i] == "'":
                end = code.index("'", i + 1)
                while code.startswith("''", end):
                    end = code.index("'", end + 2)
                i = end + 1
            elif code.startswith("//", i):
                i = code.index("\n", i)
            elif code.startswith("(*", i):
                i = code.index("*)", i) + 2
            elif code[i] == "{":
                end = code.index("}", i)
                if "{" in code[i + 1:end]:
                    problems.append(code[i:end + 1])
                i = end + 1
            else:
                if code[i] == "}":
                    problems.append(code[max(0, i - 60):i + 1])
                i += 1
        self.assertEqual(problems, [])

    def test_only_preprocessor_directives_start_a_line_with_a_hash(self):
        """ISCC 6.7.3 runs ISPP over every line of the script, [Code] included, and reads any line
        whose first non-blank character is # as a preprocessor directive. A Pascal continuation
        line such as  #13#10#13#10 + 'text'  stops the build with "Unknown preprocessor directive",
        so a #13#10 character constant must follow the + on the line before (or a + on its own
        line), never start a line."""
        problems = ispp_directive_problems(ISS_FILE.read_text(encoding="utf-8-sig"))
        self.assertEqual(problems, [], "lines ISPP would read as unknown directives")
        # The checker itself catches the shape that broke the real ISCC build.
        bad = ("  Result := 'a:' + Dir +\n"
               "    #13#10#13#10 + 'Run it again.';\n"
               "      + #13#10 + 'ok';\n"
               "#ifdef SignToolName\n"
               "#definex Name\n")
        self.assertEqual([line for line, _ in ispp_directive_problems(bad)], [2, 5])


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

class CommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Box(self)
        self.env = dict(self.box.env)
        for key in ("SYSTEMROOT", "WINDIR"):
            if key in os.environ:
                self.env[key] = os.environ[key]

    def script(self, *args: object):
        return support.run_python(MANAGER_PY, *args, "--install-root", self.box.root, env=self.env)

    def test_isolated_script_round_trip(self):
        path, digest = self.box.archive("engine.zip", V1)
        proc = self.script("install", "--module", "3d-engine", "--archive", path, "--sha256", digest, "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["module"]["result"], "installed")
        proc = self.script("status")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("3d-engine", proc.stdout)
        proc = self.script("remove", "--module", "3d-engine")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse((self.box.modules / "3d-engine").exists())

    def test_isolated_script_registers_bundled_modules_and_removes_them_all(self):
        self.box.write_manifest(cad_bridge=sha256(b"cad-bridge release archive"))
        self.box.place("cad-bridge", OTHER)
        proc = self.script("register-bundled", "--module", "cad-bridge")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Registered optional modules under", proc.stdout)
        self.assertRegex(proc.stdout, r"cad-bridge\s+registered")
        proc = self.script("remove-all", "--module", "cad-bridge")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        proc = self.script("remove-all")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Removed optional modules under", proc.stdout)
        self.assertRegex(proc.stdout, r"cad-bridge\s+removed")
        self.assertFalse((self.box.modules / "cad-bridge").exists())
        proc = self.script("remove-all")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("No optional modules are tracked.", proc.stdout)

    def test_exit_codes(self):
        path, digest = self.box.archive("engine.zip", V1)
        usage = (("bogus",), ("install", "--module", "3d-engine"), ("install", "--archive", path),
                 ("remove", "--module", "3d-engine", "--archive", path), ("list", "--sha256", digest), ())
        for args in usage:
            with self.subTest(args=args):
                proc = self.script(*args)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        proc = self.script("install", "--module", "3d-engine", "--archive", self.box.downloads / "absent.zip",
                           "--sha256", digest)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        proc = self.script("remove", "--module", "mnemonic-vault")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("Wave 1 Core", proc.stderr)
        proc = self.script("install", "--module", "3d-engine", "--archive", path, "--sha256", sha256(b"x"))
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertFalse(self.box.modules.exists())


if __name__ == "__main__":
    unittest.main()
