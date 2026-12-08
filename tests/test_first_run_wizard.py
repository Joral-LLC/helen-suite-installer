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
ALLOWED_ENTRY_ENV = {"HELEN_HOME", "HELEN_STATE_DIR", "HELEN_MODE", "HELEN_SERVER_URL"}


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

    def test_sha256_must_be_exact_lower_case_hex(self):
        data = b"{}"
        path = self.pack_file("org.json", data)
        good = sha256(data)
        for bad in (good.upper(), good[:-1], good + "0", "g" * 64, " " + good, ""):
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

    def test_redirect_away_from_https_is_refused(self):
        handler = WIZ._HttpsOnlyRedirects()
        request = urllib.request.Request("https://packs.example.com/org.zip")
        with self.assertRaises(WIZ.OrgPackError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://packs.example.com/org.zip")
        moved = handler.redirect_request(request, None, 302, "Found", {}, "https://cdn.example.com/org.zip")
        self.assertEqual(moved.full_url, "https://cdn.example.com/org.zip")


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

    def test_uninstall_removes_runtime_and_keeps_user_data_unless_confirmed(self):
        names = {iss_params(line)["Name"] for line in self.sections["uninstalldelete"]}
        state = win("{app}", "State")
        self.assertFalse([n for n in names if n.startswith(state)])
        for folder in ("runtime", "launcher", "ui", "operating-layer", "mnemonic-vault", "gut-layer", "wizard",
                       "modules", "logs", "cache"):
            self.assertIn(win("{app}", folder), names)
        dirs = {p["Name"]: p for p in map(iss_params, self.sections["dirs"])}
        self.assertIn("uninsneveruninstall", dirs[state]["Flags"].split())
        code = "\n".join(self.sections["code"])
        for token in ("usUninstall", "usPostUninstall", "UninstallSilent", "MB_DEFBUTTON2", "IDYES",
                      "/PURGEUSERDATA", "DelTree", "{app}" + BS + "State"):
            self.assertIn(token, code)
        unwire = [iss_params(line) for line in self.sections["uninstallrun"]]
        self.assertEqual(len(unwire), 1)
        self.assertEqual(unwire[0]["Filename"], win("{app}", "wizard", "Run-First-Run-Wizard.cmd"))
        self.assertTrue(unwire[0]["RunOnceId"])
        params = unwire[0]["Parameters"].replace('"{app}"', "APP").split()
        args = WIZ.build_parser().parse_args([p if p != "APP" else str(Path(tempfile.gettempdir())) for p in params])
        self.assertTrue(args.unwire and args.non_interactive)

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
        self.assertIn('"%HELEN_PYTHON%" -I -B "%HELEN_WIZARD%" %*', lines)
        self.assertIn('python -I -B "%HELEN_WIZARD%" %*', lines)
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
