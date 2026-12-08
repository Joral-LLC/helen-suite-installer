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
THIS_FILE = Path(__file__).resolve()
MANIFEST = support.REPO_ROOT / "manifest.json"

BS = "\\"
DRIVE = "".join(["C", ":"])
HOST = "".join(["p", "o", "wer", "s", "hell"])  # the banned scripting host
SHORT_HOST = "".join(["p", "w", "sh"])
EXT = "".join([".", "p", "s1"])
CORE_IDS = ("desktop-launcher", "operating-layer", "mnemonic-vault", "gut-layer")
MODULE_IDS = ("3d-engine", "2d-engine", "cad-bridge", "expense-reporter", "task-driver")
STATE_NAMES = ("installed-modules.json", "installed-modules.json.bak")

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
        """Every file under the sandbox, as relative path -> SHA-256."""
        return {p.relative_to(self.base).as_posix(): sha256(p.read_bytes())
                for p in sorted(self.base.rglob("*")) if p.is_file()}

    def tree(self) -> set[str]:
        return {p.relative_to(self.base).as_posix() + ("/" if p.is_dir() else "") for p in self.base.rglob("*")}

    def protected(self) -> dict[str, bytes]:
        """Wave 1 Core and user State files: everything outside modules except the module state file."""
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


def expected_files(entries: dict[str, bytes]) -> dict[str, bytes]:
    return {name: data for name, data in entries.items() if not name.endswith("/")}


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

    def test_sha256_mismatch_is_refused_with_zero_files_written(self):
        path, digest = self.box.archive("engine.zip", V1)
        before_files, before_tree = self.box.files(), self.box.tree()
        for command in ("install", "upgrade"):
            with self.subTest(command):
                code, report = self.box.run(command, "--module", "3d-engine", "--archive", path,
                                            "--sha256", sha256(b"tampered" + path.read_bytes()))
                self.assertEqual(code, 2, report)
                if command == "install":
                    self.assertEqual(report["error"]["code"], "checksum")
                    self.assertIn("mismatch", report["error"]["message"])
                self.assertEqual(self.box.files(), before_files)
                self.assertEqual(self.box.tree(), before_tree)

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
        link = self.box.modules / "3d-engine"
        if os.name == "nt":
            import _winapi  # junctions need no extra privilege, unlike symbolic links

            _winapi.CreateJunction(str(target), str(link))
        else:
            os.symlink(target, link, target_is_directory=True)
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
            self.assertEqual(self.box.root, self.box.base / "Helen")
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
