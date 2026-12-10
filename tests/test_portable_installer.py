"""Tests for installer/windows/portable_installer.py and portable .cmd wrappers."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PORTABLE_PATH = REPO_ROOT / "installer" / "windows" / "portable_installer.py"
INSTALL_CMD = REPO_ROOT / "installer" / "windows" / "Install-Helen-Suite.cmd"
UNINSTALL_CMD = REPO_ROOT / "installer" / "windows" / "Uninstall-Helen-Suite.cmd"
WIZARD_PATH = REPO_ROOT / "installer" / "windows" / "first_run_wizard.py"
MODMGR_PATH = REPO_ROOT / "installer" / "windows" / "module_manager.py"
RUN_WIZARD_CMD = REPO_ROOT / "installer" / "windows" / "Run-First-Run-Wizard.cmd"
MANIFEST_PATH = REPO_ROOT / "manifest.json"


def _load_portable():
    spec = importlib.util.spec_from_file_location("helen_portable_installer_test", PORTABLE_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["helen_portable_installer_test"] = mod
    spec.loader.exec_module(mod)
    return mod


PI = _load_portable()


def _make_bundle(root: Path) -> Path:
    src = root / "bundle"
    for folder in ("runtime/python", "launcher", "ui", "operating-layer", "mnemonic-vault", "gut-layer"):
        (src / folder).mkdir(parents=True, exist_ok=True)
    # Stand-in runtime marker for unit tests (real bundle ships official signed python.exe).
    (src / "runtime" / "python" / "python.exe").write_bytes(b"PY")
    (src / "launcher" / "helen_launcher.pyw").write_text("print('ok')\n", encoding="utf-8")
    (src / "launcher" / "mcp_server.py").write_text("print('helen')\n", encoding="utf-8")
    (src / "ui" / "index.html").write_text("<html></html>\n", encoding="utf-8")
    (src / "operating-layer" / "README.md").write_text("# Operating Layer\n", encoding="utf-8")
    (src / "mnemonic-vault" / "mcp_server.py").write_text("print('mnemonic')\n", encoding="utf-8")
    (src / "gut-layer" / "mcp_server.py").write_text("print('gut')\n", encoding="utf-8")
    for src_file in (WIZARD_PATH, MODMGR_PATH, RUN_WIZARD_CMD, PORTABLE_PATH, UNINSTALL_CMD, MANIFEST_PATH):
        (src / src_file.name).write_bytes(src_file.read_bytes())
    return src


class PortableInstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_cmd_wrappers_use_crlf_and_isolated_python(self):
        for cmd_file in (INSTALL_CMD, UNINSTALL_CMD):
            raw = cmd_file.read_bytes()
            self.assertIn(b"\r\n", raw, f"{cmd_file.name} must use CRLF")
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), f"{cmd_file.name} has bare LF")
            text = raw.decode("utf-8")
            self.assertIn('-I -B "%HELEN_INST%"', text)

    def test_install_preserves_state_and_uninstalls_cleanly(self):
        bundle = _make_bundle(self.root)
        dest = self.root / "InstallRoot"
        res = PI.install_portable(
            bundle,
            dest,
            create_shortcuts=False,
            register_uninstall=False,
            run_wizard=False,
        )
        self.assertEqual(res["action"], "install")
        self.assertTrue((dest / PI.SUITE_MARKER).is_file())
        self.assertTrue((dest / "State").is_dir())
        user_note = dest / "State" / "keep-me.txt"
        user_note.write_text("user vault data\n", encoding="utf-8")

        un = PI.uninstall_portable(
            dest,
            purge_user_data=False,
            remove_shortcuts=False,
            remove_registry=False,
            run_unwire=False,
        )
        self.assertFalse(un["statePurged"])
        self.assertFalse((dest / "launcher").exists())
        self.assertFalse((dest / PI.SUITE_MARKER).exists())
        self.assertTrue(user_note.is_file())

    def test_uninstall_with_purge_removes_state(self):
        bundle = _make_bundle(self.root)
        dest = self.root / "InstallPurge"
        PI.install_portable(
            bundle,
            dest,
            create_shortcuts=False,
            register_uninstall=False,
            run_wizard=False,
        )
        (dest / "State" / "vault.db").write_bytes(b"db")
        un = PI.uninstall_portable(
            dest,
            purge_user_data=True,
            remove_shortcuts=False,
            remove_registry=False,
            run_unwire=False,
        )
        self.assertTrue(un["statePurged"])
        self.assertFalse(dest.exists())

    def test_collision_guard_refuses_unowned_standalone_launcher(self):
        bundle = _make_bundle(self.root)
        dest = self.root / "Helen"
        (dest / "launcher").mkdir(parents=True)
        (dest / "launcher" / "standalone.py").write_text("# existing\n", encoding="utf-8")
        with self.assertRaises(PI.RefusedError):
            PI.install_portable(
                bundle,
                dest,
                create_shortcuts=False,
                register_uninstall=False,
                run_wizard=False,
            )
        self.assertTrue((dest / "launcher" / "standalone.py").is_file())

    def test_collision_guard_allows_upgrade_when_marker_present(self):
        bundle = _make_bundle(self.root)
        dest = self.root / "HelenUpgrade"
        (dest / "launcher").mkdir(parents=True)
        (dest / "launcher" / PI.LAUNCHER_MARKER).write_text("owned\n", encoding="utf-8")
        res = PI.install_portable(
            bundle,
            dest,
            create_shortcuts=False,
            register_uninstall=False,
            run_wizard=False,
        )
        self.assertGreater(res["copiedFiles"], 0)
        self.assertTrue((dest / PI.SUITE_MARKER).is_file())

    def test_pack_creates_deterministic_portable_zip(self):
        bundle = _make_bundle(self.root)
        out1 = self.root / "p1.zip"
        out2 = self.root / "p2.zip"
        r1 = PI.pack_portable_zip(bundle, out1)
        r2 = PI.pack_portable_zip(bundle, out2)
        self.assertEqual(r1["sha256"], r2["sha256"])
        with zipfile.ZipFile(out1, "r") as zf:
            names = set(zf.namelist())
        self.assertIn("Helen-Suite-Portable/runtime/python/python.exe", names)
        self.assertIn("Helen-Suite-Portable/portable_installer.py", names)
        self.assertIn("Helen-Suite-Portable/first_run_wizard.py", names)

    def test_windows_shortcut_creation_via_com(self):
        if os.name != "nt":
            self.skipTest("Windows COM shortcut test")
        lnk = self.root / "Helen Suite.lnk"
        ok = PI.create_windows_shortcut(
            lnk,
            Path(sys.executable),
            "-I -B --version",
            self.root,
            "Helen Suite test shortcut",
        )
        self.assertTrue(ok)
        self.assertTrue(lnk.is_file())
        self.assertGreater(lnk.stat().st_size, 100)

    def test_cli_parser_builds_cleanly(self):
        parser = PI.build_parser()
        ns = parser.parse_args(["install", "--source", str(self.root), "--skip-wizard"])
        self.assertEqual(ns.command, "install")
        self.assertTrue(ns.skip_wizard)


if __name__ == "__main__":
    unittest.main()
