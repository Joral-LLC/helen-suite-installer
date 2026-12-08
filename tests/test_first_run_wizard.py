"""Tests for the Wave 1 Windows installer: first_run_wizard.py, helen-suite.iss and Run-First-Run-Wizard.cmd.

Every wizard test runs inside a throw-away sandbox: home, LOCALAPPDATA, APPDATA and PATH all point
into a temporary folder and the environment is passed in explicitly, so no real seat config is
ever read or written. Fixtures that look like private paths, credentials or the banned scripting
host are assembled at runtime from fragments, so this file stays clean under the repository scan.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest import mock

import support

WIZ = support.wizard()
MM = support.module_manager()
SCAN = support.scanner()
WIZARD_PY = support.WINDOWS_DIR / "first_run_wizard.py"
CMD_FILE = support.WINDOWS_DIR / "Run-First-Run-Wizard.cmd"
ISS_FILE = support.WINDOWS_DIR / "helen-suite.iss"
MANIFEST = support.REPO_ROOT / "manifest.json"

BS = "\\"
DRIVE = "".join(["C", ":"])
HOST = "".join(["p", "o", "wer", "s", "hell"])  # the banned scripting host
SHORT_HOST = "".join(["p", "w", "sh"])
EXT = "".join([".", "p", "s1"])
HELEN_NAMES = ("helen", "mnemonic-vault", "gut-layer")
ALLOWED_ENTRY_ENV = {"HELEN_HOME", "HELEN_STATE_DIR", "HELEN_MODE", "HELEN_SERVER_URL", "HELEN_WIRED_BY"}
UNC_PREFIX = BS + BS  # assembled so this file holds no literal network path


def make_link(link: Path, target: Path) -> None:
    """A directory junction on Windows (no privilege needed), a symbolic link elsewhere."""
    link.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    _ADVAPI = ctypes.WinDLL("advapi32", use_last_error=True)
    _ADVAPI.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
    _ADVAPI.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _ADVAPI.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.ULONG)]
    _ADVAPI.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    _ADVAPI.GetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD)]
    _ADVAPI.GetFileSecurityW.restype = wintypes.BOOL
    _ADVAPI.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    _ADVAPI.SetFileSecurityW.restype = wintypes.BOOL

    def set_sddl_dacl(path: Path, sddl: str) -> None:
        descriptor = ctypes.c_void_p()
        size = wintypes.ULONG()
        if not _ADVAPI.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor),
                                                                            ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not _ADVAPI.SetFileSecurityW(str(path), 4 | 0x80000000, descriptor):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            ctypes.windll.kernel32.LocalFree(descriptor)

    def get_sddl_dacl(path: Path) -> str:
        needed = wintypes.DWORD(0)
        _ADVAPI.GetFileSecurityW(str(path), 4, None, 0, ctypes.byref(needed))
        buffer = ctypes.create_string_buffer(needed.value)
        if not _ADVAPI.GetFileSecurityW(str(path), 4, buffer, needed, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        text = wintypes.LPWSTR()
        if not _ADVAPI.ConvertSecurityDescriptorToStringSecurityDescriptorW(buffer, 1, 4, ctypes.byref(text), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return text.value


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def win(*parts: str) -> str:
    return BS.join(parts)


def make_zip(entries: dict[str, bytes], symlink: str | None = None) -> bytes:
    """Build a zip in memory. Names are written exactly as given (no normalisation)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            info.filename = name
            archive.writestr(info, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = 0o120777 << 16
            archive.writestr(info, "target.txt")
    return buffer.getvalue()


def scripted(*answers: str):
    queue = list(answers)
    prompts: list[str] = []

    def ask(prompt: str) -> str:
        prompts.append(prompt)
        if not queue:
            raise EOFError
        return queue.pop(0)

    ask.prompts = prompts
    return ask


class FakeOpener:
    """Stands in for urllib's opener so the https download path runs without a network."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.requested: list[str] = []

    def open(self, request, timeout=None):
        self.requested.append(request.full_url)
        return io.BytesIO(self.data)


class Sandbox:
    def __init__(self, test: unittest.TestCase) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="helen-wizard-")
        test.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.home = self.base / "home"
        self.local = self.home / "AppData" / "Local"
        self.roaming = self.home / "AppData" / "Roaming"
        self.bin = self.base / "bin"
        for folder in (self.home, self.local, self.roaming, self.bin):
            folder.mkdir(parents=True)
        self.env = {"USERPROFILE": str(self.home), "HOME": str(self.home), "LOCALAPPDATA": str(self.local),
                    "APPDATA": str(self.roaming), "PATH": str(self.bin)}

    @property
    def install_root(self) -> Path:
        return WIZ.default_install_root(self.env)

    @property
    def state_dir(self) -> Path:
        return self.install_root / "State"

    def config(self, provider: str) -> Path:
        return WIZ.seat_config_path(provider, self.env)

    def add_cli(self, name: str, folder: Path | None = None) -> Path:
        folder = folder or self.bin
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / (name + ".exe" if os.name == "nt" else name)
        path.write_bytes(b"")
        if os.name != "nt":
            path.chmod(0o755)
        return path

    def write(self, path: Path, data: bytes | str) -> bytes:
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = data.encode("utf-8") if isinstance(data, str) else data
        path.write_bytes(raw)
        return raw

    def run(self, *argv: object, ask=None, opener=None) -> tuple[int, dict]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = WIZ.main(["--json", *(str(a) for a in argv)], env=self.env, ask=ask, opener=opener)
        return code, json.loads(out.getvalue())

    def setup(self, *argv: object, opener=None) -> tuple[int, dict]:
        return self.run("--non-interactive", *argv, opener=opener)

    def tree(self) -> set[str]:
        return {p.relative_to(self.base).as_posix() for p in self.base.rglob("*")}

    def snapshot(self) -> dict[str, bytes]:
        return {p.relative_to(self.base).as_posix(): p.read_bytes() for p in self.base.rglob("*") if p.is_file()}

    def load(self, provider: str) -> dict:
        path = self.config(provider)
        if provider == "codex":
            return tomllib.loads(path.read_text(encoding="utf-8"))
        return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# AI seat detection
# ---------------------------------------------------------------------------

class CliDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox(self)

    def test_detects_cli_on_path(self):
        exe = self.box.add_cli("claude")
        self.assertEqual(WIZ.detect_cli("claude", self.box.env), exe)
        self.assertIsNone(WIZ.detect_cli("codex", self.box.env))
        self.assertIsNone(WIZ.detect_cli("gemini", self.box.env))

    def test_detects_standard_per_user_location_off_path(self):
        exe = self.box.add_cli("codex", self.box.home / ".local" / "bin")
        self.assertEqual(WIZ.detect_cli("codex", self.box.env), exe)

    def test_relative_path_entries_are_ignored(self):
        self.box.add_cli("gemini", self.box.base)
        self.box.add_cli("gemini", self.box.base / "cwd-bin")
        env = dict(self.box.env, PATH=os.pathsep.join([".", "cwd-bin"]))
        previous = os.getcwd()
        os.chdir(self.box.base)
        self.addCleanup(os.chdir, previous)
        self.assertIsNone(WIZ.detect_cli("gemini", env))

    def test_missing_clis_get_official_install_steps(self):
        code, report = self.box.setup("--providers", "none", "--dry-run")
        self.assertEqual(code, 0, report)
        rows = {row["provider"]: row for row in report["detection"]}
        self.assertEqual(set(rows), {"claude", "codex", "gemini"})
        for pid, row in rows.items():
            with self.subTest(pid):
                self.assertFalse(row["detected"])
                self.assertIsNone(row["cliPath"])
                steps = row["installSteps"]
                self.assertTrue(any(s.startswith("Official guide: https://") for s in steps), steps)
                self.assertTrue(any("sign in with your own" in s for s in steps), steps)
        self.assertIn("winget install --id Anthropic.ClaudeCode -e", rows["claude"]["installSteps"])
        for pid in ("codex", "gemini"):
            self.assertTrue(any("winget install --id OpenJS.NodeJS.LTS -e" in s for s in rows[pid]["installSteps"]))

    def test_detected_cli_needs_no_steps_and_is_wired_by_default(self):
        exe = self.box.add_cli("claude")
        code, report = self.box.setup("--dry-run")
        self.assertEqual(code, 0, report)
        self.assertEqual([s["provider"] for s in report["seats"]], ["claude"])
        claude = report["detection"][0]
        self.assertEqual((claude["provider"], claude["detected"], claude["cliPath"]), ("claude", True, str(exe)))
        self.assertEqual(claude["installSteps"], [])

    def test_human_report_prints_install_steps(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = WIZ.main(["--non-interactive", "--providers", "none"], env=self.box.env)
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("Helen setup complete", text)
        self.assertIn(str(self.box.install_root), text)
        self.assertIn("Claude Code was not found", text)
        self.assertIn("Official guide: https://", text)

    def test_wizard_never_runs_or_bundles_vendor_programs(self):
        source = WIZARD_PY.read_text(encoding="utf-8")
        for banned in ("import subprocess", "os.system", "os.startfile", "os.exec", "os.spawn", "Popen"):
            self.assertNotIn(banned, source)
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertFalse(manifest["wave1Core"]["aiSeatWizard"]["bundleVendorBinaries"])
        self.assertEqual(list(WIZ.PROVIDER_ORDER), manifest["wave1Core"]["aiSeatWizard"]["providers"])


# ---------------------------------------------------------------------------
# Local-only mode and install root
# ---------------------------------------------------------------------------

class LocalOnlyModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox(self)

    def test_initialises_state_without_a_server(self):
        code, report = self.box.setup("--mode", "local-only", "--providers", "none")
        self.assertEqual(code, 0, report)
        state = self.box.state_dir
        self.assertEqual(report["stateDir"], str(state))
        config = json.loads((state / "helen-config.json").read_text(encoding="utf-8"))
        self.assertEqual(config["schema"], "helen.desktop.config/1")
        self.assertEqual(config["mode"], "local-only")
        self.assertIsNone(config["server"])
        self.assertEqual(config["installRoot"], str(self.box.install_root))
        mnemonic = json.loads((state / "mnemonic-vault" / "config.json").read_text(encoding="utf-8"))
        self.assertEqual((mnemonic["mode"], mnemonic["serverUrl"]), ("local", None))
        self.assertTrue((state / "mnemonic-vault" / "vault").is_dir())
        gut = json.loads((state / "gut-layer" / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(gut["database"], str(state / "gut-layer" / "gut.sqlite3"))

    def test_default_install_root_comes_from_the_environment(self):
        if os.name == "nt":
            self.assertEqual(WIZ.default_install_root(self.box.env), self.box.local / "Helen")
            env = {k: v for k, v in self.box.env.items() if k != "LOCALAPPDATA"}
            with self.assertRaises(WIZ.WizardError):
                WIZ.default_install_root(env)
        else:
            self.assertEqual(WIZ.default_install_root(self.box.env), self.box.home / ".local" / "state" / "helen")
            env = dict(self.box.env, XDG_STATE_HOME=str(self.box.base / "xdg"))
            self.assertEqual(WIZ.default_install_root(env), self.box.base / "xdg" / "helen")

    def test_explicit_install_root_and_no_hard_coded_paths_in_source(self):
        custom = self.box.base / "Custom Helen"
        code, report = self.box.setup("--install-root", custom, "--providers", "none")
        self.assertEqual(code, 0, report)
        self.assertTrue((custom / "State" / "helen-config.json").is_file())
        self.assertFalse(self.box.install_root.exists())
        source = WIZARD_PY.read_text(encoding="utf-8")
        self.assertEqual(SCAN.scan_text("installer/windows/first_run_wizard.py", source), [])

    def test_relative_drive_relative_or_network_install_root_is_refused(self):
        for bad in ("relative" + BS + "Helen", DRIVE + "Helen", win("", "", "buildbox", "share", "Helen"),
                    "//buildbox/share/Helen", ""):
            with self.subTest(bad):
                before = self.box.tree()
                code, report = self.box.setup("--install-root", bad, "--providers", "none")
                self.assertEqual((code, report["error"]["code"]), (1, "usage"), report)
                self.assertFalse(report["ok"])
                self.assertEqual(self.box.tree(), before)

    def test_dry_run_writes_nothing(self):
        self.box.add_cli("claude")
        self.box.add_cli("gemini")
        before = self.box.snapshot()
        before_tree = self.box.tree()
        code, report = self.box.setup("--dry-run", "--providers", "all")
        self.assertEqual(code, 0, report)
        self.assertTrue(report["dryRun"])
        self.assertEqual({s["status"] for s in report["seats"]}, {"created"})
        self.assertEqual(self.box.snapshot(), before)
        self.assertEqual(self.box.tree(), before_tree)

    def test_rerun_is_idempotent(self):
        self.assertEqual(self.box.setup("--providers", "all")[0], 0)
        first = self.box.snapshot()
        code, report = self.box.setup("--providers", "all")
        self.assertEqual(code, 0, report)
        self.assertEqual({s["status"] for s in report["seats"]}, {"unchanged"})
        self.assertEqual({s["status"] for s in report["stateFiles"]}, {"unchanged"})
        self.assertEqual(self.box.snapshot(), first)
        self.assertFalse([p for p in self.box.tree() if ".bak-" in p])

    def test_server_url_needs_server_mode(self):
        code, report = self.box.setup("--server-url", "https://helen.example.com", "--providers", "none")
        self.assertEqual((code, report["error"]["code"]), (1, "usage"), report)
        self.assertIn("--mode server", report["error"]["message"])


# ---------------------------------------------------------------------------
# Server mode
# ---------------------------------------------------------------------------

class ServerModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox(self)

    def test_https_server_is_accepted_and_normalised(self):
        code, report = self.box.setup("--mode", "server", "--server-url", "https://Helen.Example.com:8443/api/",
                                      "--providers", "claude")
        self.assertEqual(code, 0, report)
        url = "https://helen.example.com:8443/api"
        self.assertEqual(report["serverUrl"], url)
        config = json.loads((self.box.state_dir / "helen-config.json").read_text(encoding="utf-8"))
        self.assertEqual(config["server"], {"url": url})
        env = self.box.load("claude")["mcpServers"]["helen"]["env"]
        self.assertEqual((env["HELEN_MODE"], env["HELEN_SERVER_URL"]), ("server", url))

    def test_plain_http_remote_server_is_refused(self):
        for extra in ([], ["--allow-insecure-local"]):
            with self.subTest(extra=extra):
                before = self.box.tree()
                code, report = self.box.setup("--mode", "server", "--server-url", "http://helen.example.com",
                                              "--providers", "none", *extra)
                self.assertEqual(code, 2, report)
                self.assertEqual(report["error"]["code"], "insecure-url")
                self.assertEqual(self.box.tree(), before)

    def test_http_loopback_needs_the_explicit_flag(self):
        for url in ("http://127.0.0.1:8787", "http://localhost:8787", "http://[::1]:8787"):
            with self.subTest(url):
                code, report = self.box.setup("--mode", "server", "--server-url", url, "--providers", "none",
                                              "--dry-run")
                self.assertEqual((code, report["error"]["code"]), (2, "insecure-url"))
                code, report = self.box.setup("--mode", "server", "--server-url", url, "--providers", "none",
                                              "--dry-run", "--allow-insecure-local")
                self.assertEqual(code, 0, report)
                self.assertEqual(report["serverUrl"], url)

    def test_missing_malformed_or_developer_path_server_urls_are_refused(self):
        bad_urls = {
            "missing": None,
            "empty": "",
            "no scheme": "helen.example.com",
            "ftp": "ftp://helen.example.com",
            "developer drive path": win(DRIVE, "dev", "helen-server"),
            "file URL to a drive": "file" + ":///" + DRIVE + "/dev/helen",
            "embedded user info": "https://" + "admin" + ":" + "hunter2x" + "@" + "helen.example.com",
            "token in query": "https://helen.example.com/?" + "to" + "ken=" + "abc123",
            "no host": "https://",
        }
        for label, url in bad_urls.items():
            with self.subTest(label):
                args = ["--mode", "server", "--providers", "none", "--dry-run"]
                if url is not None:
                    args += ["--server-url", url]
                code, report = self.box.setup(*args)
                self.assertEqual(code, 2, report)
                self.assertEqual(report["error"]["code"], "insecure-url")

    def test_server_url_can_come_from_a_verified_org_pack(self):
        pack = json.dumps({"serverUrl": "https://helen.example.com/"}).encode("utf-8")
        path = self.box.base / "packs" / "org.json"
        self.box.write(path, pack)
        code, report = self.box.setup("--mode", "server", "--org-pack", path, "--org-pack-sha256", sha256(pack),
                                      "--providers", "none")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["serverUrl"], "https://helen.example.com")

        insecure = json.dumps({"serverUrl": "http://helen.example.com"}).encode("utf-8")
        self.box.write(path, insecure)
        code, report = self.box.setup("--mode", "server", "--org-pack", path, "--org-pack-sha256",
                                      sha256(insecure), "--providers", "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "insecure-url"))

    def test_url_validation_unit(self):
        self.assertEqual(WIZ.validate_server_url("https://[::1]:9000/x/", False), "https://[::1]:9000/x")
        with self.assertRaises(WIZ.InsecureUrlError):
            WIZ.validate_server_url("https://helen.example.com/#frag")
        with self.assertRaises(WIZ.InsecureUrlError):
            WIZ.validate_server_url("https://helen.example.com:99999")


# ---------------------------------------------------------------------------
# Org Pack
# ---------------------------------------------------------------------------

class OrgPackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox(self)
        self.packs = self.box.base / "packs"

    def pack_file(self, name: str, data: bytes) -> Path:
        path = self.packs / name
        self.box.write(path, data)
        return path

    def test_valid_json_pack_is_verified_and_stored(self):
        data = json.dumps({"name": "Example Org", "skills": []}).encode("utf-8")
        path = self.pack_file("org.json", data)
        code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(data), "--providers", "none")
        self.assertEqual(code, 0, report)
        pack = report["orgPack"]
        self.assertEqual((pack["sha256"], pack["format"], pack["source"], pack["files"]),
                         (sha256(data), "json", "file", 1))
        self.assertEqual((Path(pack["path"]) / "org-pack.json").read_bytes(), data)
        config = json.loads((self.box.state_dir / "helen-config.json").read_text(encoding="utf-8"))
        self.assertEqual(config["orgPack"]["sha256"], sha256(data))

    def test_valid_zip_pack_is_extracted(self):
        data = make_zip({"org-pack.json": b'{"name": "Example Org"}', "rules/": b"",
                         "skills/readme.md": b"# Skills\n"})
        path = self.pack_file("org.zip", data)
        code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(data), "--providers", "none")
        self.assertEqual(code, 0, report)
        folder = Path(report["orgPack"]["path"])
        self.assertEqual(report["orgPack"]["files"], 2)
        self.assertEqual((folder / "skills" / "readme.md").read_bytes(), b"# Skills\n")
        self.assertTrue((folder / "rules").is_dir())
        self.assertFalse([p for p in folder.parent.iterdir() if p.name.startswith(".")])

    def test_sha256_mismatch_fails_closed_before_parsing(self):
        cases = {"broken json": ("org.json", b"{ this is not json"),
                 "traversal zip": ("org.zip", make_zip({"../evil.txt": b"x"}))}
        for label, (name, data) in cases.items():
            with self.subTest(label):
                path = self.pack_file(name, data)
                before = self.box.tree()
                code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(b"other bytes"),
                                              "--providers", "none")
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"))
                self.assertIn("SHA-256 mismatch", report["error"]["message"])
                self.assertEqual(self.box.tree(), before)

    def test_sha256_must_be_64_hex_digits_in_either_case(self):
        data = b"{}"
        path = self.pack_file("org.json", data)
        good = sha256(data)
        for accepted in (good.upper(), good[:32].upper() + good[32:]):
            with self.subTest(accepted=accepted):
                code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", accepted, "--providers",
                                              "none", "--dry-run")
                self.assertEqual(code, 0, report)
                self.assertEqual(report["orgPack"]["sha256"], good)  # stored in lower case
        self.assertEqual(WIZ.validate_sha256(good.upper()), good)
        for bad in (good[:-1], good + "0", "g" * 64, " " + good, good + " ", ""):
            with self.subTest(bad=bad):
                code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", bad, "--providers", "none",
                                              "--dry-run")
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"))
        code, report = self.box.setup("--org-pack", path, "--providers", "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"))
        code, report = self.box.setup("--org-pack-sha256", good, "--providers", "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (1, "usage"))
        self.assertIn("without --org-pack", report["error"]["message"])
        self.assertEqual(self.box.setup("--org-pack", path, "--org-pack-sha256", good, "--providers", "none",
                                        "--dry-run")[0], 0)

    def test_zip_slip_and_unsafe_entries_are_blocked(self):
        cases = {
            "parent traversal": "../evil.txt",
            "nested traversal": "skills/../../evil.txt",
            "backslash traversal": ".." + BS + "evil.txt",
            "absolute posix path": "/evil.txt",
            "absolute drive path": DRIVE + "/evil.txt",
            "alternate data stream": "notes.txt:evil",
            "reserved device name": "skills/con.txt",
        }
        for label, name in cases.items():
            with self.subTest(label):
                data = make_zip({"org-pack.json": b"{}", name: b"owned"})
                path = self.pack_file("org.zip", data)
                before = self.box.tree()
                code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(data),
                                              "--providers", "none")
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
                self.assertIn("Org Pack zip entry", report["error"]["message"])
                self.assertEqual(self.box.tree(), before)
                self.assertFalse((self.box.base.parent / "evil.txt").exists())

    def test_symlink_and_duplicate_entries_are_blocked(self):
        cases = {"symbolic link": make_zip({"a.txt": b"x"}, symlink="link"),
                 "duplicate": make_zip({"A.txt": b"x", "a.txt": b"y"})}
        for label, data in cases.items():
            with self.subTest(label):
                path = self.pack_file("org.zip", data)
                code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(data),
                                              "--providers", "none", "--dry-run")
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"))

    def test_pack_location_must_be_https_or_a_zip_or_json_file(self):
        tar = self.pack_file("org.tar", b"data")
        for source in ("http://packs.example.com/org.zip", "ftp://packs.example.com/org.zip", str(tar)):
            with self.subTest(source):
                code, report = self.box.setup("--org-pack", source, "--org-pack-sha256", sha256(b"data"),
                                              "--providers", "none", "--dry-run")
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"))
        before = self.box.tree()
        code, report = self.box.setup("--org-pack", self.packs / "missing.zip", "--org-pack-sha256",
                                      sha256(b"data"), "--providers", "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        self.assertIn("not found", report["error"]["message"])
        self.assertEqual(self.box.tree(), before)

    def test_https_download_is_verified(self):
        data = make_zip({"org-pack.json": b'{"serverUrl": "https://helen.example.com"}'})
        opener = FakeOpener(data)
        url = "https://packs.example.com/org.zip"
        code, report = self.box.setup("--mode", "server", "--org-pack", url, "--org-pack-sha256", sha256(data),
                                      "--providers", "none", opener=opener)
        self.assertEqual(code, 0, report)
        self.assertEqual(opener.requested, [url])
        self.assertEqual((report["orgPack"]["source"], report["serverUrl"]), ("url", "https://helen.example.com"))

        tampered = FakeOpener(data + b"!")
        code, report = self.box.setup("--org-pack", url, "--org-pack-sha256", sha256(data), "--providers", "none",
                                      "--dry-run", opener=tampered)
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"))
        self.assertIn("SHA-256 mismatch", report["error"]["message"])

    def test_redirects_stay_on_https_and_the_same_host(self):
        handler = WIZ._HttpsOnlyRedirects()
        request = urllib.request.Request("https://packs.example.com/org.zip")
        refused = {
            "plain http": ("http://packs.example.com/org.zip", "away from https"),
            "another host": ("https://cdn.example.com/org.zip", "another host"),
            "look-alike host": ("https://packs.example.com.evil.example/org.zip", "another host"),
            "another port": ("https://packs.example.com:8443/org.zip", "another host"),
            "user info": ("https://" + "user" + "@" + "packs.example.com/org.zip", "user name"),
            "malformed host": ("https://[packs.example.com/org.zip", "malformed"),
        }
        for label, (target, message) in refused.items():
            with self.subTest(label):
                with self.assertRaises(WIZ.OrgPackError) as caught:
                    handler.redirect_request(request, None, 302, "Found", {}, target)
                self.assertIn(message, str(caught.exception))
        for target in ("https://packs.example.com/v2/org.zip", "https://PACKS.example.com:443/org.zip"):
            with self.subTest(target):
                moved = handler.redirect_request(request, None, 302, "Found", {}, target)
                self.assertEqual(moved.full_url, target)

    def test_a_cross_host_redirect_stops_the_download_before_the_digest_check(self):
        class RedirectingOpener:
            def __init__(self) -> None:
                self.handler = WIZ._HttpsOnlyRedirects()

            def open(self, request, timeout=None):
                self.handler.redirect_request(request, None, 302, "Found", {}, "https://cdn.example.com/org.zip")
                raise AssertionError("the redirect should have been refused")

        before = self.box.tree()
        code, report = self.box.setup("--org-pack", "https://packs.example.com/org.zip", "--org-pack-sha256",
                                      sha256(b"x"), "--providers", "none", opener=RedirectingOpener())
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.assertIn("another host", report["error"]["message"])
        self.assertEqual(self.box.tree(), before)

    def test_corrupt_zip_members_are_refused_before_any_write(self):
        good = make_zip({"org-pack.json": b'{"name": "Example Org"}', "skills/readme.md": b"# Skills, intact\n"})
        cases = {
            "corrupt data member": good.replace(b"# Skills, intact", b"# Skills, broken"),
            "corrupt manifest member": good.replace(b"Example Org", b"Example Orc"),
        }
        for label, data in cases.items():
            with self.subTest(label):
                self.assertNotEqual(data, good)
                path = self.pack_file("org.zip", data)
                before = self.box.tree()
                code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(data),
                                              "--providers", "none")
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
                self.assertIn("corrupt", report["error"]["message"])
                self.assertEqual(self.box.tree(), before)
                self.assertFalse(self.box.state_dir.exists())

    def test_declared_size_must_match_the_member(self):
        data = make_zip({"org-pack.json": b"{}", "notes.txt": b"0123456789"})
        info = zipfile.ZipFile(io.BytesIO(data)).getinfo("notes.txt")
        for declared in (4, 20):
            with self.subTest(declared=declared):
                info.file_size = declared
                with zipfile.ZipFile(io.BytesIO(data)) as archive, self.assertRaises(WIZ.OrgPackError) as caught:
                    WIZ._read_member(archive, info)
                self.assertIn("notes.txt", str(caught.exception))

    def test_network_and_device_paths_are_refused_before_they_are_opened(self):
        sources = {
            "unc": win("", "", "packserver", "share", "org.zip"),
            "unc with forward slashes": "//packserver/share/org.zip",
            "extended unc": win("", "", "?", "UNC", "packserver", "share", "org.zip"),
            "device namespace": win("", "", ".", DRIVE, "packs", "org.zip"),
        }
        real_lstat, real_stat = os.lstat, os.stat

        def guard(real):
            def call(path, *args, **kwargs):
                text = os.fspath(path) if not isinstance(path, int) else ""
                if text.replace("/", BS).startswith(UNC_PREFIX):
                    raise AssertionError(f"a network or device path was touched: {text}")
                return real(path, *args, **kwargs)
            return call

        for label, source in sources.items():
            with self.subTest(label):
                with mock.patch("os.lstat", side_effect=guard(real_lstat)), \
                        mock.patch("os.stat", side_effect=guard(real_stat)):
                    code, report = self.box.setup("--org-pack", source, "--org-pack-sha256", sha256(b"x"),
                                                  "--providers", "none", "--dry-run")
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
                self.assertIn("local disk", report["error"]["message"])

    def test_a_relative_path_is_made_absolute_before_the_network_check(self):
        """A relative path typed while the current folder is a network share: abspath turns it into
        a UNC path, and that is refused before anything on the way is opened."""
        share = UNC_PREFIX + win("packserver", "share")
        typed = win("packs", "org.zip")
        seen: list[str] = []

        def abspath(text):
            seen.append(os.fspath(text))
            return share + BS + os.fspath(text)

        with mock.patch.object(WIZ.os.path, "abspath", side_effect=abspath), \
                mock.patch.object(WIZ.os, "lstat", side_effect=AssertionError("a path was opened")) as lstat, \
                mock.patch.object(WIZ, "_drive_is_remote", side_effect=AssertionError("drive asked")) as drive:
            with self.assertRaises(WIZ.OrgPackError) as caught:
                WIZ.check_local_pack_path(typed)
        self.assertIn("relative path while the current folder is on a network share", str(caught.exception))
        self.assertEqual(seen, [typed])
        lstat.assert_not_called()
        drive.assert_not_called()

    def test_mapped_network_drives_and_links_to_shares_are_refused(self):
        data = b"{}"
        path = self.pack_file("org.json", data)
        with mock.patch.object(WIZ, "_drive_is_remote", return_value=True):
            code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(data), "--providers",
                                          "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.assertIn("mapped network drive", report["error"]["message"])

        remote = UNC_PREFIX + win("packserver", "share")
        with mock.patch.object(WIZ, "_is_link_path", side_effect=lambda p: Path(p) == self.packs), \
                mock.patch.object(WIZ, "_read_link", return_value=remote) as read_link:
            code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(data), "--providers",
                                          "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.assertIn("local disk", report["error"]["message"])
        read_link.assert_called_once()

        with mock.patch.object(WIZ, "_is_link_path", return_value=True), \
                mock.patch.object(WIZ, "_read_link", side_effect=lambda p: str(p)):
            code, report = self.box.setup("--org-pack", path, "--org-pack-sha256", sha256(data), "--providers",
                                          "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.assertIn("too many links", report["error"]["message"])

    def test_a_link_to_a_local_folder_is_followed_and_accepted(self):
        data = b'{"name": "Example Org"}'
        self.pack_file("org.json", data)
        link = self.box.base / "pack-link"
        make_link(link, self.packs)
        code, report = self.box.setup("--org-pack", link / "org.json", "--org-pack-sha256", sha256(data),
                                      "--providers", "none", "--dry-run")
        self.assertEqual(code, 0, report)
        if os.name == "nt":  # an extended-length path to a local drive is not a network path
            extended = win("", "", "?", str(self.packs / "org.json"))
            code, report = self.box.setup("--org-pack", extended, "--org-pack-sha256", sha256(data),
                                          "--providers", "none", "--dry-run")
            self.assertEqual(code, 0, report)
        else:
            self.assertFalse(WIZ._drive_is_remote(str(self.packs / "org.json")))

    def test_malformed_bracketed_pack_urls_are_refused(self):
        for url in ("https://[packs.example.com/org.zip", "https://[::1/org.zip", "https://[not-an-ip]/org.zip",
                    "https://packs.example.com:99999/org.zip"):
            with self.subTest(url):
                code, report = self.box.setup("--org-pack", url, "--org-pack-sha256", sha256(b"x"), "--providers",
                                              "none", "--dry-run", opener=FakeOpener(b"x"))
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
                self.assertIn("not a valid URL", report["error"]["message"])


class OrgPackPolicyTests(unittest.TestCase):
    """The orgPack block of <install root>\\manifest.json is the release's policy."""

    PINNED_URL = "https://packs.example.com/org.zip"

    def setUp(self) -> None:
        self.box = Sandbox(self)
        self.data = make_zip({"org-pack.json": b'{"name": "Example Org"}'})
        self.local = self.box.base / "packs" / "org.zip"
        self.box.write(self.local, self.data)

    def policy(self, required: bool = False, url: str | None = None, digest: str | None = None) -> None:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        manifest["orgPack"] = {"required": required, "sourceUrl": url, "sha256": digest}
        self.box.write(self.box.install_root / "manifest.json", json.dumps(manifest, indent=2))

    def test_the_repository_manifest_sets_no_policy(self):
        self.box.write(self.box.install_root / "manifest.json", MANIFEST.read_bytes())
        self.assertEqual(WIZ.load_org_pack_policy(self.box.install_root), WIZ.OrgPackPolicy(False, None, None))
        self.assertEqual(WIZ.load_org_pack_policy(self.box.base / "no-manifest-here"), WIZ.OrgPackPolicy())

    def test_a_required_pack_cannot_be_skipped(self):
        self.policy(required=True)
        before = self.box.tree()
        code, report = self.box.setup("--providers", "none")
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.assertIn("requires an Org Pack", report["error"]["message"])
        self.assertEqual(self.box.tree(), before)
        code, report = self.box.setup("--org-pack", self.local, "--org-pack-sha256", sha256(self.data),
                                      "--providers", "none")
        self.assertEqual(code, 0, report)

    def test_a_pinned_digest_is_the_default_and_must_match(self):
        self.policy(digest=sha256(self.data))
        code, report = self.box.setup("--org-pack", self.local, "--providers", "none", "--dry-run")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["orgPack"]["sha256"], sha256(self.data))
        code, report = self.box.setup("--org-pack", self.local, "--org-pack-sha256", sha256(self.data).upper(),
                                      "--providers", "none", "--dry-run")
        self.assertEqual(code, 0, report)
        code, report = self.box.setup("--org-pack", self.local, "--org-pack-sha256", sha256(b"other"),
                                      "--providers", "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.assertIn("pinned in manifest.json", report["error"]["message"])

    def test_a_pinned_url_is_the_default_and_must_match(self):
        self.policy(url=self.PINNED_URL)
        opener = FakeOpener(self.data)
        code, report = self.box.setup("--org-pack-sha256", sha256(self.data), "--providers", "none",
                                      opener=opener)
        self.assertEqual(code, 0, report)
        self.assertEqual(opener.requested, [self.PINNED_URL])
        same = FakeOpener(self.data)  # same URL written differently
        code, report = self.box.setup("--org-pack", "https://PACKS.example.com:443/org.zip", "--org-pack-sha256",
                                      sha256(self.data), "--providers", "none", "--dry-run", opener=same)
        self.assertEqual(code, 0, report)
        other = FakeOpener(self.data)
        code, report = self.box.setup("--org-pack", "https://mirror.example.com/org.zip", "--org-pack-sha256",
                                      sha256(self.data), "--providers", "none", "--dry-run", opener=other)
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.assertIn("pinned in manifest.json", report["error"]["message"])
        self.assertEqual(other.requested, [])

    def test_a_local_copy_needs_a_pinned_digest_when_the_url_is_pinned(self):
        self.policy(url=self.PINNED_URL)
        code, report = self.box.setup("--org-pack", self.local, "--org-pack-sha256", sha256(self.data),
                                      "--providers", "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.assertIn("also pins its SHA-256", report["error"]["message"])
        self.policy(url=self.PINNED_URL, digest=sha256(self.data))
        code, report = self.box.setup("--org-pack", self.local, "--providers", "none", "--dry-run")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["orgPack"]["source"], "file")

    def test_a_malformed_policy_is_refused(self):
        cases = {
            "required not a boolean": {"required": "yes", "sourceUrl": None, "sha256": None},
            "http url": {"required": False, "sourceUrl": "http://packs.example.com/org.zip", "sha256": None},
            "short digest": {"required": False, "sourceUrl": None, "sha256": "ab" * 10},
            "not an object": [],
        }
        for label, block in cases.items():
            with self.subTest(label):
                manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
                manifest["orgPack"] = block
                self.box.write(self.box.install_root / "manifest.json", json.dumps(manifest))
                code, report = self.box.setup("--providers", "none", "--dry-run")
                self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)
        self.box.write(self.box.install_root / "manifest.json", "{ not json")
        code, report = self.box.setup("--providers", "none", "--dry-run")
        self.assertEqual((code, report["error"]["code"]), (2, "org-pack"), report)


class ConfinementTests(unittest.TestCase):
    """No link or junction between the install root and a State or Org Pack target."""

    def setUp(self) -> None:
        self.box = Sandbox(self)
        self.elsewhere = self.box.base / "elsewhere"
        self.elsewhere.mkdir()

    def assert_refused(self, *argv: object) -> dict:
        code, report = self.box.setup("--providers", "none", *argv)
        self.assertEqual((code, report["error"]["code"]), (2, "unsafe-path"), report)
        self.assertIn("symbolic link or junction", report["error"]["message"])
        self.assertEqual(list(self.elsewhere.iterdir()), [])
        return report

    def test_a_linked_state_folder_is_refused(self):
        make_link(self.box.state_dir, self.elsewhere)
        self.assert_refused()
        self.assert_refused("--dry-run")

    def test_a_linked_folder_inside_state_is_refused(self):
        make_link(self.box.state_dir / "gut-layer", self.elsewhere)
        self.assert_refused()

    def test_a_linked_org_pack_folder_is_refused(self):
        data = b'{"name": "Example Org"}'
        path = self.box.base / "packs" / "org.json"
        self.box.write(path, data)
        make_link(self.box.state_dir / "org-pack", self.elsewhere)
        self.assert_refused("--org-pack", path, "--org-pack-sha256", sha256(data))

    def test_a_linked_install_root_is_refused(self):
        make_link(self.box.install_root, self.elsewhere)
        self.assert_refused()

    def test_a_link_that_appears_after_planning_is_caught_before_writing(self):
        real = WIZ.Transaction.mkdirs
        planted: list[Path] = []

        def mkdirs(txn, path):
            if not planted:
                planted.append(path)
                make_link(self.box.state_dir / "mnemonic-vault", self.elsewhere)
            return real(txn, path)

        with mock.patch.object(WIZ.Transaction, "mkdirs", mkdirs):
            code, report = self.box.setup("--providers", "none")
        self.assertEqual((code, report["error"]["code"]), (2, "unsafe-path"), report)
        self.assertEqual(list(self.elsewhere.iterdir()), [])

    def test_check_confined_unit(self):
        root = self.box.base / "root"
        root.mkdir()
        WIZ.check_confined(root, root / "State" / "x.json")  # nothing exists yet: fine
        with self.assertRaises(WIZ.UnsafePathError):
            WIZ.check_confined(root, self.box.base / "outside.json")


# ---------------------------------------------------------------------------
# MCP config merge
# ---------------------------------------------------------------------------

class SeatMergeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox(self)

    def assert_helen_entry(self, entry: dict) -> None:
        root = str(self.box.install_root)
        self.assertEqual(entry["command"], str(WIZ.runtime_python(self.box.install_root)))
        self.assertEqual(entry["args"][:2], ["-I", "-B"])
        self.assertTrue(entry["args"][2].startswith(root) and entry["args"][2].endswith("mcp_server.py"))
        self.assertLessEqual(set(entry["env"]), ALLOWED_ENTRY_ENV)
        self.assertEqual(entry["env"]["HELEN_WIRED_BY"], WIZ.OWNER_ENV_VALUE)
        self.assertEqual(entry["env"]["HELEN_HOME"], root)

    def test_claude_merge_preserves_existing_servers_and_settings(self):
        original = {
            "numStartups": 7, "theme": "dark", "projects": {"demo": {"allowedTools": ["Read"]}},
            "mcpServers": {"other": {"type": "stdio", "command": "node", "args": ["server.js"],
                                     "env": {"OTHER_FLAG": "1"}}},
        }
        raw = self.box.write(self.box.config("claude"), json.dumps(original, indent=4))
        code, report = self.box.setup("--providers", "claude")
        self.assertEqual(code, 0, report)
        merged = self.box.load("claude")
        for key in ("numStartups", "theme", "projects"):
            self.assertEqual(merged[key], original[key])
        self.assertEqual(list(merged["mcpServers"]), ["other", *HELEN_NAMES])
        self.assertEqual(merged["mcpServers"]["other"], original["mcpServers"]["other"])
        for name in HELEN_NAMES:
            entry = merged["mcpServers"][name]
            self.assertEqual(entry["type"], "stdio")
            self.assert_helen_entry(entry)
        seat = report["seats"][0]
        self.assertEqual(seat["status"], "updated")
        backup = Path(seat["backup"])
        self.assertRegex(backup.name, r"^\.claude\.json\.bak-\d{8}T\d{6}Z$")
        self.assertEqual(backup.read_bytes(), raw)

    def test_gemini_merge_preserves_settings(self):
        original = {"theme": "GitHub", "selectedAuthType": "oauth-personal",
                    "mcpServers": {"other": {"command": "uvx", "args": ["tool"]}}}
        raw = self.box.write(self.box.config("gemini"), json.dumps(original))
        code, report = self.box.setup("--providers", "gemini")
        self.assertEqual(code, 0, report)
        merged = self.box.load("gemini")
        self.assertEqual((merged["theme"], merged["selectedAuthType"]), ("GitHub", "oauth-personal"))
        self.assertEqual(merged["mcpServers"]["other"], original["mcpServers"]["other"])
        for name in HELEN_NAMES:
            self.assertNotIn("type", merged["mcpServers"][name])
            self.assert_helen_entry(merged["mcpServers"][name])
        self.assertEqual(Path(report["seats"][0]["backup"]).read_bytes(), raw)

    def test_codex_toml_merge_keeps_original_text_and_tables(self):
        text = ('model = "o4-mini"\n# keep this comment\n\n[mcp_servers.other]\ncommand = "node"\n'
                'args = ["server.js"]\n\n[profiles.fast]\nmodel = "o4-mini"\n')
        raw = self.box.write(self.box.config("codex"), text)
        code, report = self.box.setup("--providers", "codex")
        self.assertEqual(code, 0, report)
        new_text = self.box.config("codex").read_text(encoding="utf-8")
        self.assertTrue(new_text.startswith(text))
        before, after = tomllib.loads(text), tomllib.loads(new_text)
        self.assertEqual(after["model"], before["model"])
        self.assertEqual(after["profiles"], before["profiles"])
        self.assertEqual(after["mcp_servers"]["other"], before["mcp_servers"]["other"])
        self.assertEqual(set(after["mcp_servers"]), {"other", *HELEN_NAMES})
        for name in HELEN_NAMES:
            self.assert_helen_entry(after["mcp_servers"][name])
        self.assertEqual(Path(report["seats"][0]["backup"]).read_bytes(), raw)

    def test_missing_seat_configs_are_created_without_backups(self):
        code, report = self.box.setup("--providers", "all")
        self.assertEqual(code, 0, report)
        self.assertEqual([(s["provider"], s["status"], s["backup"]) for s in report["seats"]],
                         [("claude", "created", None), ("codex", "created", None), ("gemini", "created", None)])
        for pid in ("claude", "codex", "gemini"):
            servers = self.box.load(pid)["mcpServers" if pid != "codex" else "mcp_servers"]
            self.assertEqual(list(servers), list(HELEN_NAMES))

    def test_entries_from_another_setup_are_kept_unless_replaced(self):
        foreign = {"command": "node", "args": ["other-helen.js"]}
        self.box.write(self.box.config("gemini"), json.dumps({"mcpServers": {"helen": foreign}}))
        code, report = self.box.setup("--providers", "gemini")
        self.assertEqual(code, 0, report)
        servers = self.box.load("gemini")["mcpServers"]
        self.assertEqual(servers["helen"], foreign)
        self.assertEqual(set(servers), set(HELEN_NAMES))
        self.assertEqual(report["seats"][0]["kept"], ["helen"])
        self.assertTrue(any("--replace-existing" in w for w in report["warnings"]))

        code, report = self.box.setup("--providers", "gemini", "--replace-existing")
        self.assertEqual(code, 0, report)
        self.assert_helen_entry(self.box.load("gemini")["mcpServers"]["helen"])
        self.assertEqual(report["seats"][0]["kept"], [])

    def test_own_entries_follow_a_mode_change(self):
        self.assertEqual(self.box.setup("--providers", "claude,codex")[0], 0)
        code, report = self.box.setup("--mode", "server", "--server-url", "https://helen.example.com",
                                      "--providers", "claude,codex")
        self.assertEqual(code, 0, report)
        self.assertEqual([s["status"] for s in report["seats"]], ["updated", "updated"])
        self.assertEqual(self.box.load("claude")["mcpServers"]["gut-layer"]["env"]["HELEN_MODE"], "server")
        codex = self.box.load("codex")["mcp_servers"]
        self.assertEqual(codex["helen"]["env"]["HELEN_SERVER_URL"], "https://helen.example.com")
        self.assertEqual(set(codex), set(HELEN_NAMES))

    def test_unwire_removes_only_this_installs_entries(self):
        self.assertEqual(self.box.setup("--providers", "all")[0], 0)
        other = {"command": "node", "args": ["server.js"]}
        claude = self.box.load("claude")
        claude["mcpServers"]["other"] = other
        self.box.write(self.box.config("claude"), json.dumps(claude))
        codex_path = self.box.config("codex")
        self.box.write(codex_path, codex_path.read_text(encoding="utf-8")
                       + '\n[mcp_servers.other]\ncommand = "node"\nargs = ["server.js"]\n')
        code, report = self.box.run("--unwire", "--non-interactive")
        self.assertEqual(code, 0, report)
        self.assertEqual([s["status"] for s in report["seats"]], ["removed"] * 3)
        self.assertTrue(all(Path(s["backup"]).is_file() for s in report["seats"]))
        self.assertEqual(self.box.load("claude")["mcpServers"], {"other": other})
        self.assertEqual(self.box.load("codex")["mcp_servers"], {"other": other})
        self.assertEqual(self.box.load("gemini")["mcpServers"], {})
        code, report = self.box.run("--unwire", "--non-interactive")
        self.assertEqual([s["status"] for s in report["seats"]], ["unchanged"] * 3)

    def test_ownership_needs_the_marker_and_exact_paths(self):
        root = self.box.install_root
        own = WIZ.seat_entry(WIZ.PROVIDERS["gemini"],
                             WIZ.mcp_server_specs(root, root / "State", "local-only", None)["helen"])
        self.assertTrue(WIZ.owned_by_install(own, root, "helen"))
        unmarked = json.loads(json.dumps(own))
        del unmarked["env"]["HELEN_WIRED_BY"]
        other_home = json.loads(json.dumps(own))
        other_home["env"]["HELEN_HOME"] = str(self.box.base / "Other Helen")
        other_script = json.loads(json.dumps(own))
        other_script["args"][-1] = str(root / "launcher" / "other_server.py")
        other_command = json.loads(json.dumps(own))
        other_command["command"] = str(root / "launcher" / "HelenLauncher.exe")
        wrong_marker = json.loads(json.dumps(own))
        wrong_marker["env"]["HELEN_WIRED_BY"] = "someone-else"
        for label, entry, name in (("no marker", unmarked, "helen"), ("other HELEN_HOME", other_home, "helen"),
                                   ("other script", other_script, "helen"), ("other program", other_command, "helen"),
                                   ("other marker", wrong_marker, "helen"), ("other server name", own, "gut-layer"),
                                   ("not an object", "helen", "helen"), ("no env", {"command": own["command"]}, "helen")):
            with self.subTest(label):
                self.assertFalse(WIZ.owned_by_install(entry, root, name))
        if os.name == "nt":  # Windows paths compare without regard to case
            upper = json.loads(json.dumps(own))
            upper["command"] = upper["command"].upper()
            self.assertTrue(WIZ.owned_by_install(upper, root, "helen"))

    def test_an_unmarked_entry_on_this_install_path_is_kept_and_never_unwired(self):
        root = self.box.install_root
        spec = WIZ.mcp_server_specs(root, root / "State", "local-only", None)["helen"]
        lookalike = {"command": spec["command"], "args": list(spec["args"]), "env": {"HELEN_HOME": str(root)}}
        self.box.write(self.box.config("gemini"), json.dumps({"mcpServers": {"helen": lookalike}}))
        code, report = self.box.setup("--providers", "gemini")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["seats"][0]["kept"], ["helen"])
        self.assertEqual(self.box.load("gemini")["mcpServers"]["helen"], lookalike)
        code, report = self.box.run("--unwire", "--non-interactive", "--providers", "gemini")
        self.assertEqual(code, 0, report)
        servers = self.box.load("gemini")["mcpServers"]
        self.assertEqual(servers, {"helen": lookalike})  # our two entries went, the look-alike stayed

    def test_numbers_keep_their_exact_digits(self):
        text = ('{"temperature": 0.10000000000000000555, "scale": 1.0E2, "tiny": -5e-324, '
                '"count": 123456789012345678901234567890, "list": [1.50, 2]}')
        self.box.write(self.box.config("gemini"), text)
        code, report = self.box.setup("--providers", "gemini")
        self.assertEqual(code, 0, report)
        new_text = self.box.config("gemini").read_text(encoding="utf-8")
        for literal in ("0.10000000000000000555", "1.0E2", "-5e-324", "123456789012345678901234567890", "1.50"):
            self.assertIn(literal, new_text)
        self.assertEqual(json.loads(new_text)["list"], [1.5, 2])
        toml_text = 'temperature = 0.10000000000000000555\nratio = 1.0e2\n'
        self.box.write(self.box.config("codex"), toml_text)
        code, report = self.box.setup("--providers", "codex")
        self.assertEqual(code, 0, report)
        self.assertTrue(self.box.config("codex").read_text(encoding="utf-8").startswith(toml_text))

    def test_json_writer_matches_the_standard_layout(self):
        value = {"a": [1, {"b": None, "c": True, "d": False}], "e": "ü\"\n", "f": {}, "g": [], "h": 2.5}
        self.assertEqual(WIZ.json_bytes(value), (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode())
        self.assertTrue(WIZ.json_bytes({}, bom=True).startswith(b"\xef\xbb\xbf"))
        with self.assertRaises(WIZ.SeatConfigError):
            WIZ.json_bytes({"x": float("nan")})
        with self.assertRaises(WIZ.SeatConfigError):
            WIZ.json_bytes({"x": object()})

    def test_unwire_cleans_every_seat_it_can_and_reports_the_rest(self):
        self.assertEqual(self.box.setup("--providers", "all")[0], 0)
        broken = self.box.write(self.box.config("gemini"), '{"mcpServers": ')
        code, report = self.box.run("--unwire", "--non-interactive")
        self.assertEqual(code, 2, report)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"]["code"], "seat-config")
        self.assertIn("1 of 3", report["error"]["message"])
        rows = {s["provider"]: s for s in report["seats"]}
        self.assertEqual({p: s["status"] for p, s in rows.items()},
                         {"claude": "removed", "codex": "removed", "gemini": "failed"})
        self.assertEqual(rows["gemini"]["error"]["code"], "seat-config")
        self.assertIsNone(rows["claude"]["error"])
        self.assertEqual(self.box.load("claude")["mcpServers"], {})
        self.assertEqual(self.box.load("codex").get("mcp_servers", {}), {})
        self.assertEqual(self.box.config("gemini").read_bytes(), broken)
        text = WIZ.render_text(report)
        self.assertIn("finished with problems", text)
        self.assertIn("not valid JSON", text)


# ---------------------------------------------------------------------------
# Fail closed: malformed configs, partial writes, rollback
# ---------------------------------------------------------------------------

class FailClosedTests(unittest.TestCase):
    def test_malformed_json_aborts_with_zero_partial_writes(self):
        box = Sandbox(self)
        box.write(box.config("claude"), json.dumps({"mcpServers": {"other": {"command": "node"}}}))
        box.write(box.config("gemini"), '{"mcpServers": {"other": ')
        before, before_tree = box.snapshot(), box.tree()
        code, report = box.setup("--providers", "claude,gemini")
        self.assertEqual((code, report["error"]["code"]), (2, "seat-config"))
        self.assertIn("not valid JSON", report["error"]["message"])
        self.assertEqual(box.snapshot(), before)
        self.assertEqual(box.tree(), before_tree)

    def test_other_malformed_configs_are_refused(self):
        cases = [
            ("claude", '{"mcpServers": {}, "mcpServers": {}}'),
            ("claude", '{"mcpServers": []}'),
            ("gemini", "[1, 2]"),
            ("gemini", '{"theme": NaN}'),
            ("gemini", '{"size": 1e999}'),
            ("gemini", ""),
            ("codex", 'model = "x"\n[mcp_servers\n'),
            ("codex", 'mcp_servers = "nope"\n'),
        ]
        for provider, text in cases:
            with self.subTest(provider=provider, text=text):
                box = Sandbox(self)
                box.write(box.config(provider), text)
                before = box.tree()
                code, report = box.setup("--providers", provider)
                self.assertEqual((code, report["error"]["code"]), (2, "seat-config"), report)
                self.assertEqual(box.tree(), before)
                self.assertEqual(box.config(provider).read_text(encoding="utf-8"), text)

    def test_toml_layout_that_cannot_be_merged_safely_is_left_alone(self):
        box = Sandbox(self)
        text = '[mcp_servers]\nhelen.command = "node"\n'
        box.write(box.config("codex"), text)
        before = box.tree()
        code, report = box.setup("--providers", "codex", "--replace-existing")
        self.assertEqual((code, report["error"]["code"]), (2, "seat-config"), report)
        self.assertIn("cannot be updated safely", report["error"]["message"])
        self.assertEqual(box.config("codex").read_text(encoding="utf-8"), text)
        self.assertEqual(box.tree(), before)

    def test_write_failure_rolls_back_every_change_and_keeps_backups(self):
        box = Sandbox(self)
        claude_raw = box.write(box.config("claude"), json.dumps({"mcpServers": {"other": {"command": "node"}}}))
        gemini_raw = box.write(box.config("gemini"), json.dumps({"theme": "dark"}))
        before = box.tree()
        real_write = WIZ.atomic_write
        failing = box.config("gemini")

        def flaky(path, data):
            if Path(path) == failing:
                raise OSError(28, "No space left on device")
            return real_write(path, data)

        with mock.patch.object(WIZ, "atomic_write", side_effect=flaky):
            code, report = box.setup("--providers", "claude,gemini")
        self.assertEqual((code, report["error"]["code"]), (1, "io"))
        self.assertIn("every change from this run was rolled back", report["error"]["message"])
        self.assertEqual(box.config("claude").read_bytes(), claude_raw)
        self.assertEqual(box.config("gemini").read_bytes(), gemini_raw)
        self.assertFalse(box.state_dir.exists())
        added = sorted(box.tree() - before)
        self.assertEqual(len(added), 2, added)
        for rel in added:
            backup = box.base / rel
            self.assertIn(".bak-", backup.name)
            self.assertEqual(backup.read_bytes(), claude_raw if backup.name.startswith(".claude") else gemini_raw)

    def test_rollback_never_overwrites_a_concurrent_edit(self):
        box = Sandbox(self)
        box.write(box.config("claude"), json.dumps({"mcpServers": {"other": {"command": "node"}}}))
        gemini_raw = box.write(box.config("gemini"), json.dumps({"theme": "dark"}))
        edited = b'{"edited": "by another program"}'
        real_write = WIZ.atomic_write

        def flaky(path, data):
            if Path(path) == box.config("gemini"):
                box.config("claude").write_bytes(edited)  # someone edits claude after the wizard wrote it
                raise OSError(28, "No space left on device")
            return real_write(path, data)

        with mock.patch.object(WIZ, "atomic_write", side_effect=flaky):
            code, report = box.setup("--providers", "claude,gemini")
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        message = report["error"]["message"]
        self.assertIn("rollback was incomplete", message)
        self.assertIn("changed by another program", message)
        self.assertIn(str(box.config("claude")), message)
        self.assertEqual(box.config("claude").read_bytes(), edited)
        self.assertEqual(box.config("gemini").read_bytes(), gemini_raw)
        self.assertFalse((box.state_dir / "helen-config.json").exists())  # the other undo steps still ran

    def test_rollback_of_a_created_file_keeps_a_concurrent_edit(self):
        box = Sandbox(self)
        path = box.base / "fresh.json"
        txn = WIZ.Transaction("20260101T000000Z")
        txn.write(WIZ.PlannedWrite(path, None, b"{}\n", "test"))
        path.write_bytes(b'{"mine": true}\n')
        problems = txn.rollback()
        self.assertEqual(len(problems), 1)
        self.assertIn("changed by another program", problems[0])
        self.assertEqual(path.read_bytes(), b'{"mine": true}\n')
        txn = WIZ.Transaction("20260101T000000Z")
        txn.write(WIZ.PlannedWrite(path, b'{"mine": true}\n', b"{}\n", "test"))
        self.assertEqual(txn.rollback(), [])
        self.assertEqual(path.read_bytes(), b'{"mine": true}\n')

    def test_access_rules_survive_the_rewrite_and_reach_the_backup(self):
        box = Sandbox(self)
        config = box.config("gemini")
        box.write(config, json.dumps({"theme": "dark"}))
        if os.name == "nt":
            locked = "D:P(A;;FA;;;OW)(A;;FA;;;SY)"
            set_sddl_dacl(config, locked)
            self.assertEqual(get_sddl_dacl(config), locked)
        else:
            config.chmod(0o600)
        code, report = box.setup("--providers", "gemini")
        self.assertEqual(code, 0, report)
        backup = Path(report["seats"][0]["backup"])
        if os.name == "nt":
            self.assertEqual(get_sddl_dacl(config), locked)
            self.assertEqual(get_sddl_dacl(backup), locked)
            inheriting = box.config("claude")
            box.write(inheriting, "{}")
            expected = get_sddl_dacl(inheriting)
            self.assertFalse(expected.startswith("D:P"))
            self.assertEqual(box.setup("--providers", "claude")[0], 0)
            self.assertEqual(get_sddl_dacl(inheriting), expected)
        else:
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.assertEqual(backup.stat().st_mode & 0o777, 0o600)


class OwnerOnlyWriteTests(unittest.TestCase):
    """Temporary and backup files are locked to the current user before the first byte lands."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def assert_owner_only(self, path: Path) -> None:
        if os.name == "nt":
            sid = WIZ.current_user_sid()
            self.assertTrue(sid.startswith("S-1-"), sid)
            dacl = get_sddl_dacl(path)
            match = re.fullmatch(r"D:P\(A;;FA;;;([^)]+)\)", dacl)
            self.assertIsNotNone(match, dacl)
            # SDDL shows a few well-known accounts by alias (SY for the system account).
            self.assertIn(match.group(1), (sid, {"S-1-5-18": "SY"}.get(sid, sid)))
        else:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_rules_are_set_when_the_file_is_created(self):
        existing = self.base / "seat.json"
        existing.write_bytes(b'{"theme": "dark"}\n')
        target = self.base / "fresh.json"
        real = WIZ.create_owner_only
        seen: list[tuple[str, int]] = []

        def spy(path):
            fd = real(path)
            # Checked the instant create_owner_only returns: the file exists, holds no byte yet,
            # and already carries only the owner-only rules. Nothing sets them afterwards.
            seen.append((Path(path).name, os.path.getsize(path)))
            self.assert_owner_only(Path(path))
            return fd

        with mock.patch.object(WIZ, "create_owner_only", side_effect=spy):
            WIZ.atomic_write(target, b'{"token-free": true}\n')
            backup = WIZ.write_backup(existing, existing.read_bytes(), "20260101T000000Z")
        self.assertEqual(len(seen), 2, seen)
        self.assertTrue(seen[0][0].startswith(".fresh.json.") and seen[0][0].endswith(".helen-tmp"), seen)
        self.assertEqual(seen[1][0], backup.name)
        self.assertEqual([size for _, size in seen], [0, 0])
        self.assertEqual(target.read_bytes(), b'{"token-free": true}\n')
        self.assert_owner_only(target)  # a new file keeps the owner-only rules
        self.assertEqual(backup.read_bytes(), b'{"theme": "dark"}\n')
        # The old two-step path (create, then restrict) is gone.
        self.assertFalse(hasattr(WIZ, "restrict_to_owner"))

    def test_create_owner_only_never_opens_an_existing_file(self):
        path = self.base / "taken.json"
        path.write_bytes(b"theirs\n")
        with self.assertRaises(FileExistsError):
            WIZ.create_owner_only(path)
        self.assertEqual(path.read_bytes(), b"theirs\n")
        fresh = self.base / "fresh.bin"
        fd = WIZ.create_owner_only(fresh)
        with os.fdopen(fd, "wb") as handle:
            handle.write(b"x")
        self.assert_owner_only(fresh)
        if os.name == "nt":
            # The folder's inheritable entries never reach the file: its DACL is protected (D:P).
            self.assertTrue(get_sddl_dacl(fresh).startswith("D:P"))

    def test_windows_creation_passes_the_dacl_to_createfilew(self):
        if os.name != "nt":  # the POSIX path is checked by test_posix_creation_uses_exclusive_owner_only_flags
            fd = WIZ.create_owner_only(self.base / "made.bin")
            os.close(fd)
            self.assert_owner_only(self.base / "made.bin")
            return
        calls: list[str] = []
        os.close(WIZ.create_owner_only(self.base / "warm.bin"))  # sets CreateFileW's argument types
        real_create = WIZ._kernel32().CreateFileW

        def spy(*args):
            calls.append(args[0])
            return real_create(*args)

        with mock.patch.object(WIZ._kernel32(), "CreateFileW", side_effect=spy):
            fd = WIZ.create_owner_only(self.base / "made.bin")
        os.close(fd)
        self.assertEqual(calls, [str(self.base / "made.bin")])
        self.assert_owner_only(self.base / "made.bin")

    def test_posix_creation_uses_exclusive_owner_only_flags(self):
        opened: list[tuple[int, int]] = []
        real_open = os.open

        def spy(path, flags, mode=0o777):
            opened.append((flags, mode))
            return real_open(path, flags & ~getattr(os, "O_NOFOLLOW", 0), mode)

        with mock.patch.object(WIZ.os, "name", "posix"), mock.patch.object(WIZ.os, "open", side_effect=spy):
            fd = WIZ.create_owner_only(self.base / "posix.bin")
        os.close(fd)
        [(flags, mode)] = opened
        for flag in ("O_WRONLY", "O_CREAT", "O_EXCL"):
            self.assertTrue(flags & getattr(os, flag), flag)
        self.assertEqual(mode, 0o600)

    def test_make_writable_keeps_existing_bits_on_posix(self):
        folder = self.base / "ro"
        folder.mkdir()
        chmods: list[tuple[str, int]] = []
        with mock.patch.object(WIZ.os, "name", "posix"), \
                mock.patch.object(WIZ.os, "chmod", side_effect=lambda p, m: chmods.append((os.fspath(p), m))):
            WIZ.make_writable(str(folder))
        # Read and search bits stay on a folder; only owner bits are added, none removed.
        for path, mode in chmods:
            self.assertTrue(mode & stat.S_IWUSR, path)
            if path == str(folder):
                self.assertEqual(mode & (stat.S_IRUSR | stat.S_IXUSR), stat.S_IRUSR | stat.S_IXUSR)
        self.assertEqual([p for p, _ in chmods], [str(folder), str(self.base)])

    def test_a_file_that_cannot_be_restricted_is_never_written(self):
        target = self.base / "fresh.json"
        existing = self.base / "seat.json"
        existing.write_bytes(b"{}\n")
        refused = OSError(5, "Access is denied")
        with mock.patch.object(WIZ, "create_owner_only", side_effect=refused):
            with self.assertRaises(OSError):
                WIZ.atomic_write(target, b"secret-free bytes\n")
            with self.assertRaises(OSError):
                WIZ.write_backup(existing, b"{}\n", "20260101T000000Z")
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["seat.json"])


class OrgPackSwapRollbackTests(unittest.TestCase):
    """Rolling back an Org Pack folder swap deletes only what the wizard wrote and says so when it cannot."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.final = self.base / "org-pack"
        self.fill(self.final, {"skills/old.md": b"old\n"})
        self.staging = self.base / ".staging-test"
        self.fill(self.staging, {"skills/new.md": b"new\n"})
        self.txn = WIZ.Transaction("20260101T000000Z")
        self.txn.swap_in_dir(self.staging, self.final)

    @staticmethod
    def fill(folder: Path, files: dict[str, bytes]) -> None:
        for rel, data in files.items():
            path = folder.joinpath(*rel.split("/"))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    @staticmethod
    def contents(folder: Path) -> dict[str, bytes]:
        return {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}

    def old_copies(self) -> list[Path]:
        return [p for p in self.base.iterdir() if p.name.startswith(".old-org-pack-")]

    def test_rollback_restores_the_previous_copy(self):
        self.assertEqual(self.contents(self.final), {"skills/new.md": b"new\n"})
        self.assertEqual(self.txn.rollback(), [])
        self.assertEqual(self.contents(self.final), {"skills/old.md": b"old\n"})
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["org-pack"])

    def test_a_folder_edited_since_the_swap_is_left_and_reported(self):
        for label, edit in (("added", lambda: self.fill(self.final, {"skills/mine.md": b"by hand\n"})),
                            ("changed", lambda: self.fill(self.final, {"skills/new.md": b"edited\n"})),
                            ("emptied", lambda: (self.final / "skills" / "new.md").unlink())):
            with self.subTest(label):
                self.setUp()
                edit()
                after_edit = self.contents(self.final)
                problems = self.txn.rollback()
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("changed by another program", problems[0])
                old = self.old_copies()
                self.assertEqual(len(old), 1)
                self.assertIn(str(old[0]), problems[0])
                self.assertEqual(self.contents(old[0]), {"skills/old.md": b"old\n"})
                self.assertEqual(self.contents(self.final), after_edit)

    def test_a_folder_that_cannot_be_deleted_is_reported_not_ignored(self):
        with mock.patch.object(WIZ.shutil, "rmtree", side_effect=PermissionError(13, "Permission denied")):
            problems = self.txn.rollback()
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(f"could not remove {self.final} while rolling back (Permission denied)", problems[0])
        old = self.old_copies()
        self.assertEqual(len(old), 1)
        self.assertIn(f"the previous copy is kept in {old[0]}", problems[0])
        self.assertEqual(self.contents(old[0]), {"skills/old.md": b"old\n"})
        self.assertEqual(self.contents(self.final), {"skills/new.md": b"new\n"})

    def test_a_failed_check_during_rollback_keeps_the_previous_copy_hint(self):
        with mock.patch.object(WIZ, "folder_fingerprint", side_effect=PermissionError(13, "Permission denied")):
            problems = self.txn.rollback()
        self.assertEqual(len(problems), 1, problems)
        old = self.old_copies()
        self.assertEqual(len(old), 1)
        self.assertIn(f"could not check {self.final} while rolling back", problems[0])
        self.assertIn(f"the previous copy is kept in {old[0]}", problems[0])
        self.assertEqual(self.contents(old[0]), {"skills/old.md": b"old\n"})

    def test_a_previous_copy_that_cannot_be_moved_back_is_reported(self):
        self.txn.rollback()
        self.fill(self.staging, {"skills/new.md": b"new\n"})
        txn = WIZ.Transaction("20260101T000000Z")
        real = WIZ.replace_path

        def fail_back(src, dst):
            if Path(src) == self.staging or Path(src).name.startswith(".old-org-pack-"):
                raise PermissionError(13, "Permission denied")
            return real(src, dst)

        with mock.patch.object(WIZ, "replace_path", side_effect=fail_back):
            with self.assertRaises(OSError):
                txn.swap_in_dir(self.staging, self.final)
        old = self.old_copies()
        self.assertEqual(len(old), 1)
        self.assertFalse(self.final.exists())
        problems = txn.rollback()
        self.assertEqual(len(problems), 1, problems)
        self.assertIn(f"the previous copy is kept in {old[0]}", problems[0])
        self.assertEqual(self.contents(old[0]), {"skills/old.md": b"old\n"})

    def test_the_run_never_claims_a_full_rollback_when_the_pack_is_stranded(self):
        self.txn.rollback()
        self.fill(self.staging, {"skills/new.md": b"new\n"})
        txn = WIZ.Transaction("20260101T000000Z")
        real = WIZ.replace_path

        def fail_back(src, dst):
            if Path(src) == self.staging or Path(src).name.startswith(".old-org-pack-"):
                raise PermissionError(13, "Permission denied")
            return real(src, dst)

        with mock.patch.object(WIZ, "replace_path", side_effect=fail_back):
            with self.assertRaises(WIZ.IOFailure) as caught:
                WIZ._apply([], txn, before=lambda: txn.swap_in_dir(self.staging, self.final))
        message = str(caught.exception)
        self.assertNotIn("every change from this run was rolled back", message)
        self.assertIn("rollback was incomplete", message)
        self.assertIn(f"the previous copy is kept in {self.old_copies()[0]}", message)

    def test_an_old_copy_that_cannot_be_deleted_after_commit_becomes_a_warning(self):
        with mock.patch.object(WIZ.shutil, "rmtree", side_effect=PermissionError(13, "Permission denied")):
            self.txn.commit()
        old = self.old_copies()
        self.assertEqual(len(old), 1)
        self.assertEqual(len(self.txn.warnings), 1)
        self.assertIn(f"could not delete the previous copy {old[0]}", self.txn.warnings[0])
        self.txn.commit()  # a second commit has nothing left to do
        self.assertEqual(self.contents(self.final), {"skills/new.md": b"new\n"})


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
        windows = mock.patch.object(WIZ, "_ON_WINDOWS", True)
        windows.start()
        self.addCleanup(windows.stop)
        # Record every pause but still wait, so a real refusal from this PC's virus scanner during
        # the integration tests is retried exactly as it would be outside the tests.
        sleeper = mock.patch.object(WIZ, "_sleep", side_effect=time.sleep)
        self.pause = sleeper.start()
        self.addCleanup(sleeper.stop)

    def failing_then(self, failures: list[BaseException], result: object = "done"):
        calls: list[int] = []

        def action() -> object:
            calls.append(1)
            if failures:
                raise failures.pop(0)
            return result

        action.calls = calls
        return action

    def test_winerror_5_and_32_are_retried_until_the_action_succeeds(self):
        action = self.failing_then([win_error(5), win_error(32), win_error(5)])
        self.assertEqual(WIZ.retry_transient(action), "done")
        self.assertEqual(len(action.calls), 4)
        delays = [c.args[0] for c in self.pause.call_args_list]
        self.assertEqual(delays, [WIZ.RETRY_FIRST_DELAY, WIZ.RETRY_FIRST_DELAY * 2, WIZ.RETRY_FIRST_DELAY * 4])

    def test_non_transient_errors_are_raised_at_once_without_a_pause(self):
        other_winerror = win_error(1224)  # ERROR_USER_MAPPED_FILE: not a passing condition
        no_winerror = PermissionError(13, "Permission denied")
        cases = {
            "disk full": OSError(28, "No space left on device"),
            "missing": FileNotFoundError(2, "No such file or directory"),
            "other winerror": other_winerror,
            "no winerror": no_winerror,
            "not an OS error": ValueError("bad"),
        }
        for label, error in cases.items():
            with self.subTest(label):
                self.pause.reset_mock()
                action = self.failing_then([error])
                with self.assertRaises(type(error)) as caught:
                    WIZ.retry_transient(action)
                self.assertIs(caught.exception, error)
                self.assertEqual(len(action.calls), 1)
                self.assertEqual(self.pause.call_count, 0)

    def test_transient_codes_are_not_retried_off_windows(self):
        with mock.patch.object(WIZ, "_ON_WINDOWS", False):
            action = self.failing_then([win_error(32)])
            with self.assertRaises(PermissionError):
                WIZ.retry_transient(action)
        self.assertEqual((len(action.calls), self.pause.call_count), (1, 0))

    def test_retries_are_bounded(self):
        action = self.failing_then([win_error(32) for _ in range(50)])
        with self.assertRaises(PermissionError) as caught:
            WIZ.retry_transient(action)
        self.assertEqual(caught.exception.winerror, 32)
        self.assertEqual(len(action.calls), WIZ.RETRY_ATTEMPTS)
        delays = [c.args[0] for c in self.pause.call_args_list]
        self.assertEqual(len(delays), WIZ.RETRY_ATTEMPTS - 1)
        self.assertTrue(all(d <= WIZ.RETRY_MAX_DELAY for d in delays), delays)
        self.assertLess(sum(delays), 1.0)

    def flaky_replace(self, target: Path, errors: list[int]):
        real = os.replace
        hits: list[str] = []

        def replace(src, dst):
            if Path(dst) == target and errors:
                hits.append(str(dst))
                raise win_error(errors.pop(0))
            return real(src, dst)

        replace.hits = hits
        return replace

    def test_setup_recovers_when_a_seat_config_is_briefly_held(self):
        box = Sandbox(self)
        original = json.dumps({"theme": "dark", "mcpServers": {"other": {"command": "node"}}})
        raw = box.write(box.config("gemini"), original)
        replace = self.flaky_replace(box.config("gemini"), [5, 32])
        with mock.patch("os.replace", side_effect=replace):
            code, report = box.setup("--providers", "gemini")
        self.assertEqual(code, 0, report)
        self.assertEqual(len(replace.hits), 2)
        self.assertGreaterEqual(self.pause.call_count, 2)
        merged = box.load("gemini")
        self.assertEqual(merged["theme"], "dark")
        self.assertEqual(set(merged["mcpServers"]), {"other", *HELEN_NAMES})
        self.assertEqual(Path(report["seats"][0]["backup"]).read_bytes(), raw)
        self.assertFalse([p for p in box.tree() if p.endswith(".helen-tmp")])

    def test_rollback_completes_when_restores_are_briefly_refused(self):
        box = Sandbox(self)
        claude_raw = box.write(box.config("claude"), json.dumps({"mcpServers": {"other": {"command": "node"}}}))
        gemini_raw = box.write(box.config("gemini"), json.dumps({"theme": "dark"}))
        before = box.tree()
        real_write = WIZ.atomic_write
        written: list[Path] = []

        def flaky_write(path, data):
            if Path(path) == box.config("gemini"):
                raise OSError(28, "No space left on device")
            written.append(Path(path))
            return real_write(path, data)

        real_replace, real_unlink = os.replace, os.unlink
        refused: list[str] = []

        def replace(src, dst):  # the restore (second write) of the claude config is refused twice
            if (Path(dst) == box.config("claude") and written.count(box.config("claude")) == 2
                    and refused.count("replace") < 2):
                refused.append("replace")
                raise win_error(32)
            return real_replace(src, dst)

        def unlink(path, *args, **kwargs):  # removing the new state file is refused once
            if Path(path).name == "helen-config.json" and "unlink" not in refused:
                refused.append("unlink")
                raise win_error(5)
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(WIZ, "atomic_write", side_effect=flaky_write), \
                mock.patch("os.replace", side_effect=replace), mock.patch("os.unlink", side_effect=unlink):
            code, report = box.setup("--providers", "claude,gemini")
        self.assertEqual((code, report["error"]["code"]), (1, "io"), report)
        self.assertIn("every change from this run was rolled back", report["error"]["message"])
        self.assertNotIn("incomplete", report["error"]["message"])
        self.assertEqual(sorted(refused), ["replace", "replace", "unlink"])
        self.assertEqual(box.config("claude").read_bytes(), claude_raw)
        self.assertEqual(box.config("gemini").read_bytes(), gemini_raw)
        self.assertFalse(box.state_dir.exists())
        self.assertTrue(all(".bak-" in p for p in box.tree() - before), box.tree() - before)

    def test_org_pack_folder_swap_survives_a_brief_refusal(self):
        box = Sandbox(self)
        data = make_zip({"org-pack.json": b"{}", "skills/readme.md": b"# Skills\n"})
        path = box.base / "packs" / "org.zip"
        box.write(path, data)
        real = os.replace
        refused: list[str] = []

        def replace(src, dst):
            if Path(src).name.startswith(".staging-") and not refused:
                refused.append(str(dst))
                raise win_error(5)
            return real(src, dst)

        with mock.patch("os.replace", side_effect=replace):
            code, report = box.setup("--org-pack", path, "--org-pack-sha256", sha256(data), "--providers", "none")
        self.assertEqual(code, 0, report)
        self.assertEqual(len(refused), 1)
        folder = Path(report["orgPack"]["path"])
        self.assertEqual((folder / "skills" / "readme.md").read_bytes(), b"# Skills\n")
        self.assertFalse([p for p in folder.parent.iterdir() if p.name.startswith(".")])


# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------

class SecretHygieneTests(unittest.TestCase):
    def test_no_credentials_are_written_anywhere(self):
        box = Sandbox(self)
        fakes = {
            "ANTHROPIC_API_KEY": "".join(["sk", "-ant-", "api03-"]) + "Zq8" * 12,
            "OPENAI_API_KEY": "".join(["sk", "-proj-"]) + "Xw4" * 12,
            "GEMINI_API_KEY": "".join(["AI", "za"]) + "Gm7" * 11 + "xx",
            "GITHUB_TOKEN": "".join(["gh", "p_"]) + "Tk9" * 12,
        }
        box.env.update(fakes)
        for pid in ("claude", "codex", "gemini"):
            box.add_cli(pid)
        pack = json.dumps({"serverUrl": "https://helen.example.com"}).encode("utf-8")
        pack_path = box.base / "packs" / "org.json"
        box.write(pack_path, pack)
        code, report = box.setup("--mode", "server", "--org-pack", pack_path, "--org-pack-sha256", sha256(pack),
                                 "--providers", "all")
        self.assertEqual(code, 0, report)
        written = [p for p in box.install_root.rglob("*") if p.is_file()]
        written += [box.config(pid) for pid in ("claude", "codex", "gemini")]
        self.assertGreaterEqual(len(written), 7)
        for path in written:
            text = path.read_text(encoding="utf-8")
            for value in fakes.values():
                self.assertNotIn(value, text, path)
            secrets = [f for f in SCAN.scan_text(path.name, text) if f.rule == "secret"]
            self.assertEqual(secrets, [], path)
        report_text = json.dumps(report)
        for value in fakes.values():
            self.assertNotIn(value, report_text)
        credential_key = re.compile(r"key|token|secret|passw|auth|cred", re.IGNORECASE)
        for pid, key in (("claude", "mcpServers"), ("codex", "mcp_servers"), ("gemini", "mcpServers")):
            for name in HELEN_NAMES:
                entry = box.load(pid)[key][name]
                self.assertLessEqual(set(entry["env"]), ALLOWED_ENTRY_ENV)
                self.assertFalse([k for k in (*entry, *entry["env"]) if credential_key.search(k)])


# ---------------------------------------------------------------------------
# Guided prompts and command line
# ---------------------------------------------------------------------------

class InteractiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox(self)

    def test_guided_server_setup(self):
        self.box.add_cli("claude")
        ask = scripted("", "2", "https://helen.example.com", "", "", "y")
        code, report = self.box.run(ask=ask)
        self.assertEqual(code, 0, report)
        self.assertEqual(len(ask.prompts), 6)
        self.assertEqual((report["mode"], report["serverUrl"]), ("server", "https://helen.example.com"))
        self.assertEqual([s["provider"] for s in report["seats"]], ["claude"])

    def test_enter_keeps_the_server_url_given_on_the_command_line(self):
        preset = "https://preset.example.com"
        ask = scripted("", "2", "", "", "none", "y")
        code, report = self.box.run("--server-url", preset, ask=ask)
        self.assertEqual(code, 0, report)
        self.assertEqual((report["mode"], report["serverUrl"]), ("server", preset))
        self.assertIn(f"[{preset}]", ask.prompts[2])
        ask = scripted("", "2", "https://typed.example.com", "", "none", "y")
        code, report = self.box.run("--server-url", preset, ask=ask)
        self.assertEqual((code, report["serverUrl"]), (0, "https://typed.example.com"), report)

    def test_local_only_sets_a_command_line_server_url_aside(self):
        code, report = self.box.run("--server-url", "https://preset.example.com",
                                    ask=scripted("", "1", "", "none", "y"))
        self.assertEqual(code, 0, report)
        self.assertEqual((report["mode"], report["serverUrl"]), ("local-only", None))

    def test_guided_setup_offers_the_pinned_org_pack(self):
        data = make_zip({"org-pack.json": b'{"name": "Example Org"}'})
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        manifest["orgPack"] = {"required": True, "sourceUrl": "https://packs.example.com/org.zip",
                               "sha256": sha256(data)}
        self.box.write(self.box.install_root / "manifest.json", json.dumps(manifest))
        opener = FakeOpener(data)
        ask = scripted("", "1", "", "none", "y")
        code, report = self.box.run(ask=ask, opener=opener)
        self.assertEqual(code, 0, report)
        self.assertEqual(len(ask.prompts), 5)  # no digest prompt: manifest.json pins it
        self.assertIn("[https://packs.example.com/org.zip]", ask.prompts[2])
        self.assertEqual(opener.requested, ["https://packs.example.com/org.zip"])
        self.assertEqual(report["orgPack"]["sha256"], sha256(data))

    def test_guided_setup_can_be_cancelled(self):
        before = self.box.tree()
        code, report = self.box.run(ask=scripted("", "1", "", "none", "n"))
        self.assertEqual((code, report["error"]["code"]), (2, "cancelled"))
        self.assertEqual(self.box.tree(), before)

    def test_invalid_answers_are_retried_then_refused(self):
        code, report = self.box.run(ask=scripted("", "2", "http://helen.example.com", "ftp://x", "http://y"))
        self.assertEqual((code, report["error"]["code"]), (2, "refused"))
        self.assertIn("too many invalid answers", report["error"]["message"])

    def test_closed_input_is_a_usage_error(self):
        code, report = self.box.run(ask=scripted())
        self.assertEqual((code, report["error"]["code"]), (1, "usage"))
        self.assertIn("--non-interactive", report["error"]["message"])


class CommandLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox(self)
        self.env = dict(self.box.env)
        for key in ("SYSTEMROOT", "WINDIR"):
            if key in os.environ:
                self.env[key] = os.environ[key]

    def test_runs_as_an_isolated_script(self):
        proc = support.run_python(WIZARD_PY, "--non-interactive", "--json", "--providers", "none", env=self.env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])
        self.assertTrue((self.box.state_dir / "helen-config.json").is_file())

    def test_exit_codes_match_the_module_manager_convention(self):
        # 1: usage error (argparse and the wizard's own usage checks)
        for args in (("--providers", "claude,bogus"), ("--mode", "cloud"), ("--no-such-flag",)):
            with self.subTest(args=args):
                proc = support.run_python(WIZARD_PY, *args, env=self.env)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        proc = support.run_python(WIZARD_PY, "--non-interactive", "--json", "--install-root", "relative-folder",
                                  env=self.env)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["error"]["code"], "usage")
        # 2: refused before anything was written
        proc = support.run_python(WIZARD_PY, "--non-interactive", "--json", "--providers", "none", "--mode", "server",
                                  "--server-url", "http://helen.example.com", env=self.env)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["error"]["code"], "insecure-url")
        self.assertFalse(self.box.install_root.exists())
        self.assertEqual((WIZ.EXIT_OK, WIZ.EXIT_ERROR, WIZ.EXIT_REFUSED),
                         (MM.EXIT_OK, MM.EXIT_ERROR, MM.EXIT_REFUSED))

    def test_prompts_need_a_terminal(self):
        proc = support.run_python(WIZARD_PY, "--json", env=self.env, input_text="")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["error"]["code"], "usage")
        self.assertIn("--non-interactive", report["error"]["message"])
        self.assertFalse(self.box.install_root.exists())


STUB_WIZARD = """import json, os, sys
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ran.flag"), "w").close()
print(json.dumps({"argv": sys.argv[1:], "isolated": sys.flags.isolated}))
sys.exit(7)
"""


class CmdLauncherTests(unittest.TestCase):
    """Run-First-Run-Wizard.cmd for real through cmd.exe, in a folder whose name has a space."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="helen-cmd-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "Helen Suite Test"
        self.wizard_dir = self.root / "wizard"
        self.wizard_dir.mkdir(parents=True)
        self.launcher = self.wizard_dir / CMD_FILE.name
        self.launcher.write_bytes(CMD_FILE.read_bytes())
        (self.wizard_dir / "first_run_wizard.py").write_text(STUB_WIZARD, encoding="utf-8")
        self.flag = self.wizard_dir / "ran.flag"
        # The base installation (not a virtual environment's redirector) holds a self-contained python.exe.
        self.python_home = Path(sys.base_prefix).resolve()
        # A real python is on PATH, so a fallback to it would be visible.
        self.env = {"PATH": os.pathsep.join([str(self.python_home),
                                             str(Path(os.environ.get("SYSTEMROOT", BS)) / "System32")])}
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
            if key in os.environ:
                self.env[key] = os.environ[key]

    def bundle_runtime(self) -> None:
        """runtime\\python\\python.exe: a junction to the base installation running the tests."""
        make_link(self.root / "runtime" / "python", self.python_home)
        self.assertTrue((self.root / "runtime" / "python" / "python.exe").is_file())

    def run_cmd(self, *args: str) -> subprocess.CompletedProcess:
        inner = subprocess.list2cmdline([str(self.launcher), *args])
        return subprocess.run(f'cmd.exe /d /s /c "{inner}"', env=self.env, capture_output=True, text=True,
                              timeout=120, check=False)

    def test_launcher_behaviour(self):
        if os.name != "nt":
            # cmd.exe exists only on Windows; elsewhere hold the launcher to the same contract by text.
            self.assertIn('if not exist "%HELEN_PYTHON%" goto :no_python', CMD_FILE.read_text(encoding="ascii"))
            self.assertNotIn("goto :fallback", CMD_FILE.read_text(encoding="ascii"))
            return

        # 1. The bundled runtime is missing: exit 1, a clear message, and no other python is run.
        proc = self.run_cmd("--json")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("bundled Python runtime is missing", proc.stderr)
        self.assertIn("No other Python is used", proc.stderr)
        self.assertFalse(self.flag.exists())

        # 2. With the runtime: isolated mode, the install root derived from the launcher's folder,
        #    caller arguments passed through intact, and the wizard's exit code returned.
        self.bundle_runtime()
        proc = self.run_cmd("--json", "two words")
        self.assertEqual(proc.returncode, 7, proc.stdout + proc.stderr)
        seen = json.loads(proc.stdout)
        self.assertEqual(seen["isolated"], 1)
        self.assertEqual(seen["argv"], ["--install-root", str(self.root), "--json", "two words"])

        # 3. An explicit --install-root from the caller comes last, so it wins.
        other = str(self.root.parent / "Other Root")
        proc = self.run_cmd("--install-root", other)
        argv = json.loads(proc.stdout)["argv"]
        self.assertEqual(argv, ["--install-root", str(self.root), "--install-root", other])
        self.assertEqual(WIZ.build_parser().parse_args(argv).install_root, other)

        # 4. The wizard file is missing: exit 1 without starting python.
        (self.wizard_dir / "first_run_wizard.py").unlink()
        self.flag.unlink()
        proc = self.run_cmd()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("first_run_wizard.py is missing", proc.stderr)
        self.assertFalse(self.flag.exists())


# ---------------------------------------------------------------------------
# Static checks: helen-suite.iss and Run-First-Run-Wizard.cmd
# ---------------------------------------------------------------------------

def iss_sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        match = re.fullmatch(r"\[([A-Za-z]+)\]", line)
        if match:
            current = match.group(1).lower()
            sections.setdefault(current, [])
        elif current:
            sections[current].append(line)
    return sections


def iss_params(line: str) -> dict[str, str]:
    """Parse `Key: "value"; Key: value` (Inno doubles quotes inside quoted values)."""
    params = {}
    for match in re.finditer(r'\s*([A-Za-z]+):\s*("(?:[^"]|"")*"|[^;]*)\s*(?:;|$)', line):
        value = match.group(2).strip()
        if value.startswith('"'):
            value = value[1:-1].replace('""', '"')
        params[match.group(1)] = value
    return params


class StaticInstallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.iss = ISS_FILE.read_text(encoding="utf-8")
        cls.cmd = CMD_FILE.read_text(encoding="utf-8")
        cls.sections = iss_sections(cls.iss)
        cls.setup_keys = dict(line.split("=", 1) for line in cls.sections["setup"]
                              if "=" in line and not line.startswith("#"))
        cls.components = {p["Name"]: p for p in map(iss_params, cls.sections["components"])}
        cls.files = [iss_params(line) for line in cls.sections["files"] if not line.startswith("#")]
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def file_for(self, dest: str) -> dict:
        matches = [f for f in self.files if f["DestDir"] == dest]
        self.assertEqual(len(matches), 1, dest)
        return matches[0]

    def test_required_sections_exist(self):
        for name in ("setup", "languages", "types", "components", "tasks", "dirs", "files", "icons", "run",
                     "uninstallrun", "uninstalldelete", "code"):
            self.assertIn(name, self.sections)

    def test_setup_is_per_user_under_localappdata(self):
        keys = self.setup_keys
        self.assertEqual(keys["DefaultDirName"], win("{localappdata}", "Helen"))
        self.assertEqual(keys["PrivilegesRequired"], "lowest")
        self.assertEqual(keys["OutputBaseFilename"], "Helen-Suite-Setup")
        self.assertTrue(keys["UninstallFilesDir"].startswith("{app}"))
        self.assertNotRegex(keys["AppId"], r"[{}]|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}")
        self.assertEqual(self.manifest["runtime"]["windowsInstallRoot"], win("%LOCALAPPDATA%", "Helen"))
        # No /ALLUSERS or command-line override to an administrator install.
        self.assertNotIn("PrivilegesRequiredOverridesAllowed", keys)
        self.assertNotIn("PrivilegesRequiredOverridesAllowed", self.iss)

    def test_license_is_shown_and_is_mit(self):
        license_file = self.setup_keys["LicenseFile"]
        self.assertEqual(license_file, win("..", "..", "LICENSE"))
        path = (ISS_FILE.parent / license_file.replace(BS, "/")).resolve()
        self.assertEqual(path, support.REPO_ROOT / "LICENSE")
        text = path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License"))
        self.assertIn("Permission is hereby granted, free of charge", text)
        self.assertIn('THE SOFTWARE IS PROVIDED "AS IS"', text)

    def test_wave1_core_components_are_fixed_and_have_payloads(self):
        core = self.components["core"]
        self.assertIn("fixed", core["Flags"].split())
        for name in ("desktop_launcher", "operating_layer", "mnemonic_vault", "gut_layer", "first_run_wizard",
                     "module_manager", "python_runtime"):
            with self.subTest(name):
                component = self.components[win("core", name)]
                self.assertIn("fixed", component["Flags"].split())
                self.assertEqual(set(component["Types"].split()), {"core", "custom"})
        runtime = self.file_for(win("{app}", "runtime", "python"))
        self.assertEqual(runtime["Components"], win("core", "python_runtime"))
        self.assertTrue(runtime["Source"].endswith(win("runtime", "python", "*")))
        self.assertEqual(self.file_for(win("{app}", "ui"))["Components"], win("core", "desktop_launcher"))
        for folder, component in (("launcher", "desktop_launcher"), ("operating-layer", "operating_layer"),
                                  ("mnemonic-vault", "mnemonic_vault"), ("gut-layer", "gut_layer")):
            self.assertEqual(self.file_for(win("{app}", folder))["Components"], win("core", component))
        wizard_files = {f["Source"]: f["Components"] for f in self.files if f["DestDir"] == win("{app}", "wizard")}
        self.assertEqual(wizard_files, {"first_run_wizard.py": win("core", "first_run_wizard"),
                                        "Run-First-Run-Wizard.cmd": win("core", "first_run_wizard"),
                                        "module_manager.py": win("core", "module_manager")})
        self.assertIn(win("%~dp0..", "runtime", "python", "python.exe"), self.cmd)
        for folder, script in WIZ.MCP_ENTRYPOINTS.values():
            self.file_for(win("{app}", folder))
            self.assertEqual(script, "mcp_server.py")

    def test_wave2_modules_match_manifest_and_start_unticked(self):
        modules = self.manifest["wave2OptionalModules"]
        self.assertEqual([m["id"] for m in modules],
                         ["3d-engine", "2d-engine", "cad-bridge", "expense-reporter", "task-driver"])
        listed = {name for name in self.components if name.startswith("modules" + BS)}
        self.assertEqual(len(listed), len(modules))
        self.assertNotIn("Types", self.components["modules"])
        for module in modules:
            with self.subTest(module["id"]):
                self.assertFalse(module["defaultSelected"])
                entry = self.file_for(win("{app}", "modules", module["id"]))
                self.assertTrue(entry["Source"].endswith(win("modules", module["id"], "*")))
                component = self.components[entry["Components"]]
                self.assertIn(entry["Components"], listed)
                flags = component["Flags"].split()
                self.assertIn("checkablealone", flags)
                self.assertNotIn("fixed", flags)
                self.assertNotIn("Types", component)
                self.assertIn(f"({module['id']})", component["Description"])

    def test_module_manager_is_packaged_with_the_manifest_it_reads(self):
        entry = [f for f in self.files if f["Source"] == "module_manager.py"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["DestDir"], win("{app}", "wizard"))
        self.assertIn("ignoreversion", entry[0]["Flags"].split())
        # module_manager.py defaults to <install root>\manifest.json, so the installer must place it there.
        manifest = [f for f in self.files if f["Source"] == "{#ManifestFile}"]
        self.assertEqual(len(manifest), 1)
        self.assertEqual((manifest[0]["DestDir"], manifest[0]["DestName"]), ("{app}", MM.MANIFEST_FILENAME))
        self.assertIn("wizard", MM.CORE_FOLDERS)
        # The {app}\wizard folder is removed on uninstall, which covers module_manager.py too.
        names = {iss_params(line)["Name"] for line in self.sections["uninstalldelete"]}
        self.assertIn(win("{app}", "wizard"), names)
        # CI may point ManifestFile at the release manifest; the repository manifest stays the default.
        self.assertRegex(self.iss, r'#ifndef ManifestFile\r?\n\s*#define ManifestFile "[^"]+"\r?\n#endif')

    def test_post_install_checkbox_runs_the_wizard(self):
        runs = [iss_params(line) for line in self.sections["run"]]
        wizard = [r for r in runs if r["Filename"] == win("{app}", "wizard", "Run-First-Run-Wizard.cmd")]
        self.assertEqual(len(wizard), 1)
        flags = wizard[0]["Flags"].split()
        self.assertIn("postinstall", flags)
        self.assertIn("skipifsilent", flags)
        self.assertNotIn("unchecked", flags)
        self.assertTrue(wizard[0]["Description"])
        args = self.parse(WIZ.build_parser(), wizard[0]["Parameters"])
        self.assertEqual(args.install_root, self.APP)
        self.assertTrue(args.pause_on_exit)

    APP = str(Path(tempfile.gettempdir()) / "Helen App")

    def parse(self, parser, parameters: str, script: str | None = None):
        """Parse an Inno Parameters value the way the program would see it, with {app} filled in."""
        quoted = re.findall(r'"([^"]*)"|(\S+)', parameters)
        argv = [(a or b).replace("{app}", self.APP) for a, b in quoted]
        if script is not None:
            self.assertEqual(argv[:3], ["-I", "-B", self.APP + BS + script])
            argv = argv[3:]
        return parser.parse_args(argv)

    def test_start_menu_shortcut_passes_the_install_root(self):
        icons = [iss_params(line) for line in self.sections["icons"]]
        wizard = [i for i in icons if i["Filename"] == win("{app}", "wizard", "Run-First-Run-Wizard.cmd")]
        self.assertEqual(len(wizard), 1)
        args = self.parse(WIZ.build_parser(), wizard[0]["Parameters"])
        self.assertEqual(args.install_root, self.APP)

    def test_bundled_modules_are_registered_with_the_module_manager(self):
        runs = [iss_params(line) for line in self.sections["run"]]
        python = win("{app}", "runtime", "python", "python.exe")
        register = [r for r in runs if r["Filename"] == python]
        modules = self.manifest["wave2OptionalModules"]
        self.assertEqual(len(register), len(modules))
        wizard_index = next(i for i, r in enumerate(runs) if r["Filename"].endswith("Run-First-Run-Wizard.cmd"))
        self.assertTrue(all(runs.index(r) < wizard_index for r in register))
        for module, run in zip(modules, register):
            with self.subTest(module["id"]):
                args = self.parse(MM.build_parser(), run["Parameters"], script=win("wizard", "module_manager.py"))
                self.assertEqual((args.command, args.module, args.install_root),
                                 ("register-bundled", module["id"], self.APP))
                self.assertEqual(run["Components"], self.file_for(win("{app}", "modules", module["id"]))["Components"])
                flags = run["Flags"].split()
                self.assertIn("waituntilterminated", flags)
                self.assertIn("runhidden", flags)
                self.assertNotIn("postinstall", flags)
                self.assertNotIn("shellexec", flags)

    def test_every_program_the_installer_runs_is_one_it_installs(self):
        """[Run], [UninstallRun] and [Icons] may start only files that [Files] installs, and the
        bundled runtime must be one build_release.py requires in the staged payload."""
        installed = set()
        for entry in self.files:
            source = entry["Source"]
            if source.endswith(BS + "*"):
                installed.add(entry["DestDir"] + BS)  # a staged folder: anything below it
            else:
                installed.add(entry["DestDir"] + BS + entry.get("DestName", source.rsplit(BS, 1)[-1]))
        launched = []
        for section in ("run", "uninstallrun", "icons"):
            for line in self.sections[section]:
                params = iss_params(line)
                if params["Filename"].startswith("{app}"):
                    launched.append(params["Filename"])
                for script in re.findall(r'""(\{app\}[^"]+\.py)""', line):
                    launched.append(script)
        self.assertTrue(launched)
        for path in launched:
            with self.subTest(path):
                self.assertTrue(path in installed or any(path.startswith(d) for d in installed if d.endswith(BS)),
                                path)
        self.assertIn("runtime/python/python.exe", support.build_release().REQUIRED_STAGE_FILES)

    def test_uninstall_removes_runtime_and_keeps_user_data_unless_confirmed(self):
        entries = [iss_params(line) for line in self.sections["uninstalldelete"]]
        names = {e["Name"] for e in entries}
        state = win("{app}", "State")
        self.assertFalse([n for n in names if n.startswith(state)])
        for folder in ("runtime", "launcher", "ui", "operating-layer", "mnemonic-vault", "gut-layer", "wizard",
                       "modules", "logs", "cache"):
            self.assertIn(win("{app}", folder), names)
        # Nothing is deleted recursively by name: user files in logs, cache or modules are not swept.
        self.assertEqual({e["Type"] for e in entries}, {"dirifempty"})
        self.assertNotIn("filesandordirs", self.iss)
        dirs = {p["Name"]: p for p in map(iss_params, self.sections["dirs"])}
        self.assertIn("uninsneveruninstall", dirs[state]["Flags"].split())
        code = "\n".join(self.sections["code"])
        for token in ("usUninstall", "usPostUninstall", "UninstallSilent", "MB_DEFBUTTON2", "IDYES",
                      "/PURGEUSERDATA", "DelTree", "{app}" + BS + "State", "'.helen-owned'", "IsReparsePoint",
                      "ssInstall", "ssPostInstall", "FolderForeign"):
            self.assertIn(token, code)
        for folder in ("runtime", "launcher", "ui", "operating-layer", "mnemonic-vault", "gut-layer", "wizard",
                       "logs", "cache"):
            self.assertIn(f"'{folder}'", code)
        self.assertNotIn("'modules'", code)
        self.assertNotIn("'State'", code)

    def test_uninstall_runs_unwire_and_module_cleanup_before_removing_files(self):
        runs = [iss_params(line) for line in self.sections["uninstallrun"]]
        self.assertEqual(len(runs), 2)
        unwire, remove_all = runs
        self.assertEqual(unwire["Filename"], win("{app}", "wizard", "Run-First-Run-Wizard.cmd"))
        args = self.parse(WIZ.build_parser(), unwire["Parameters"])
        self.assertTrue(args.unwire and args.non_interactive)
        self.assertEqual(args.install_root, self.APP)
        self.assertEqual(remove_all["Filename"], win("{app}", "runtime", "python", "python.exe"))
        args = self.parse(MM.build_parser(), remove_all["Parameters"], script=win("wizard", "module_manager.py"))
        self.assertEqual((args.command, args.install_root, args.module), ("remove-all", self.APP, None))
        self.assertEqual(len({r["RunOnceId"] for r in runs}), 2)
        for run in runs:
            flags = run["Flags"].split()
            self.assertIn("waituntilterminated", flags)
            self.assertIn("runhidden", flags)
            self.assertNotIn("nowait", flags)

    def test_local_sources_exist(self):
        define = re.search(r'#define ManifestFile "([^"]+)"', self.iss)
        self.assertIsNotNone(define)
        for entry in self.files:
            source = entry["Source"]
            if source.startswith("{#StageDir}"):
                continue
            source = source.replace("{#ManifestFile}", define.group(1))
            with self.subTest(source):
                self.assertTrue((ISS_FILE.parent / source.replace(BS, "/")).resolve().is_file())

    def test_cmd_launcher_shape(self):
        raw = CMD_FILE.read_bytes()
        raw.decode("ascii")
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), "the .cmd file must use CRLF line endings")
        lines = [line.strip() for line in self.cmd.splitlines()]
        self.assertEqual(lines[0].lower(), "@echo off")
        self.assertTrue(any(line.lower().startswith("setlocal") for line in lines))
        self.assertIn('set "HELEN_WIZARD=%~dp0first_run_wizard.py"', lines)
        self.assertIn('set "HELEN_PYTHON=' + win("%~dp0..", "runtime", "python", "python.exe") + '"', lines)
        self.assertIn('for %%I in ("%~dp0..") do set "HELEN_ROOT=%%~fI"', lines)
        self.assertIn('"%HELEN_PYTHON%" -I -B "%HELEN_WIZARD%" --install-root "%HELEN_ROOT%" %*', lines)
        # Only the bundled runtime: no fallback to whatever python is on PATH.
        code_lines = [line.lower() for line in lines if line and not line.lower().startswith("rem ")]
        self.assertFalse([line for line in code_lines if re.match(r"(python|py|where)\b", line)], code_lines)
        self.assertEqual(sum(" -i -b " in line for line in code_lines), 1)
        self.assertIn("endlocal & exit /b %ERRORLEVEL%", lines)
        targets = set(re.findall(r"goto\s+:(\w+)", self.cmd, re.IGNORECASE))
        labels = set(re.findall(r"^:(\w+)", self.cmd, re.MULTILINE))
        self.assertTrue(targets and targets <= labels, (targets, labels))

    def test_iss_uses_crlf(self):
        raw = ISS_FILE.read_bytes()
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))

    def test_no_banned_shell_and_no_private_strings(self):
        for path in support.WINDOWS_DIR.rglob("*"):
            if path.is_file():
                self.assertNotIn(path.suffix.lower(), SCAN.BANNED_SHELL_SUFFIXES, path)
        for path in (ISS_FILE, CMD_FILE, WIZARD_PY):
            with self.subTest(path.name):
                text = path.read_text(encoding="utf-8")
                lowered = text.lower()
                for token in (HOST, SHORT_HOST, EXT):
                    self.assertNotIn(token, lowered)
                rel = path.relative_to(support.REPO_ROOT).as_posix()
                self.assertEqual(SCAN.scan_text(rel, text), [])


if __name__ == "__main__":
    unittest.main()
