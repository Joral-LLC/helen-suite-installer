"""Tests for installer/windows/helen_suite_launcher.py (versioned seeding and the stable,
pointer-following entry point) and for how helen-suite.iss and portable_installer.py wire it.

Synthetic only: payloads are tiny Python scripts written here, the catalog is placeholder bytes
(its signature is checked through a stand-in trust module), and nothing outside a temporary
folder is touched."""
from __future__ import annotations

import ast
import json
import os
import re
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import support

L = support.load_module("helen_suite_launcher", support.WINDOWS_DIR / "helen_suite_launcher.py")
ISS = support.WINDOWS_DIR / "helen-suite.iss"
PORTABLE = support.WINDOWS_DIR / "portable_installer.py"
PYTHON = Path(sys.executable)
# Built from fragments so the repository privacy scan never matches this test's own source.
BANNED_HOST_RE = re.compile("(?i)" + "power" + "shell|" + "pw" + "sh")

ENTRY = """import json, sys
VERSION = {version!r}
if sys.argv[1:] == ["--health"]:
    print(json.dumps({{"version": {reported!r}}}))
    sys.exit({health_rc})
sys.exit({launch_rc})
"""


def make_payload(folder: Path, version: str, *, launch_rc: int = 0, reported: str | None = None,
                 health_rc: int = 0, catalog: bytes | None = None) -> Path:
    (folder / "app").mkdir(parents=True, exist_ok=True)
    (folder / "app" / "main.py").write_text(
        ENTRY.format(version=version, reported=reported or version, health_rc=health_rc, launch_rc=launch_rc),
        encoding="utf-8")
    (folder / "app" / "data.txt").write_text(f"payload {version}\n", encoding="utf-8")
    (folder / L.CATALOG_NAME).write_bytes(catalog or f"synthetic catalog {version}".encode("ascii"))
    L.make_descriptor(folder, version, "app/main.py", health_args=["--health"])
    return folder


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "Suite"

    def payload(self, version: str, **kw) -> Path:
        return make_payload(self.tmp / f"payload-{version}-{len(list(self.tmp.iterdir()))}", version, **kw)

    def pointer(self) -> dict:
        return json.loads((self.root / "State" / "updater" / "current.json").read_text(encoding="utf-8"))


class VersionTests(unittest.TestCase):
    def test_canonical_numeric_versions_only(self):
        self.assertEqual(L.canonical_version("1.20.3"), (1, 20, 3))
        self.assertEqual(L.canonical_version("0.0.0"), (0, 0, 0))
        for bad in ("1.2", "1.2.3.4", "01.2.3", "1.2.03", "v1.2.3", " 1.2.3", "1.2.3 ", 123, None, "1.2.3-"):
            with self.subTest(bad=bad):
                with self.assertRaises(L.Refused):
                    L.canonical_version(bad)

    def test_pre_release_tag_is_refused_with_an_explanation(self):
        with self.assertRaises(L.Refused) as caught:
            L.canonical_version("0.1.0-alpha.1")
        self.assertEqual(caught.exception.code, "version_invalid")
        self.assertIn("pre-release", str(caught.exception))
        self.assertEqual(L.main(["check-version", "0.1.0-alpha.1"]), L.EXIT_REFUSED)
        self.assertEqual(L.main(["check-version", "0.1.0"]), L.EXIT_OK)

    def test_versions_compare_numerically(self):
        self.assertGreater(L.canonical_version("1.10.0"), L.canonical_version("1.9.9"))


class DescriptorTests(TempCase):
    def test_descriptor_is_closed_and_inventories_every_file(self):
        folder = self.payload("1.0.0")
        doc = json.loads((folder / L.DESCRIPTOR_NAME).read_text(encoding="utf-8"))
        self.assertEqual(doc["schema"], "helen.suite.descriptor/1")
        self.assertEqual(sorted(i["path"] for i in doc["inventory"]), ["app/data.txt", "app/main.py"])
        for label, mutate in (("extra key", lambda d: d.update(extra=1)),
                              ("wrong schema", lambda d: d.update(schema="helen.suite.descriptor/2")),
                              ("pre-release version", lambda d: d.update(version="1.0.0-rc.1")),
                              ("entry outside inventory", lambda d: d.update(entry_point="app/other.py")),
                              ("traversal", lambda d: d["inventory"][0].update(path="../evil.py")),
                              ("reserved name", lambda d: d["inventory"][0].update(path="app/con.txt")),
                              ("descriptor listed", lambda d: d["inventory"][0].update(path="descriptor.json")),
                              ("uppercase digest", lambda d: d["inventory"][0].update(sha256="A" * 64))):
            with self.subTest(label):
                bad = json.loads(json.dumps(doc))
                mutate(bad)
                with self.assertRaises(L.Refused):
                    L.parse_descriptor(bad)

    def test_strict_json_rejects_duplicates_bom_and_floats(self):
        target = self.tmp / "x.json"
        for raw in (b'{"a":1,"a":2}', b'\xef\xbb\xbf{"a":1}', b'{"a":1.5}', b'{"a":NaN}', b'[1]', b'{"a":1} x'):
            with self.subTest(raw=raw):
                target.write_bytes(raw)
                with self.assertRaises(L.Refused):
                    L.read_strict_json(target, "x.json")

    def test_payload_must_match_its_inventory_exactly(self):
        for label, damage in (
                ("changed file", lambda f: (f / "app" / "data.txt").write_text("tampered\n", encoding="utf-8")),
                ("extra file", lambda f: (f / "app" / "extra.py").write_text("x = 1\n", encoding="utf-8")),
                ("missing file", lambda f: (f / "app" / "data.txt").unlink()),
                ("missing catalog", lambda f: (f / L.CATALOG_NAME).unlink())):
            with self.subTest(label):
                folder = self.payload("1.0.0")
                damage(folder)
                with self.assertRaises(L.Refused):
                    L.verify_payload(folder)


class SeedTests(TempCase):
    def test_seed_installs_the_version_and_writes_the_pointer(self):
        payload = self.payload("1.0.0")
        report = L.seed(self.root, payload)
        self.assertEqual((report["status"], report["installed"]), ("seeded", "installed"))
        catalog_sha = L.sha256_file(payload / L.CATALOG_NAME)
        self.assertEqual(self.pointer(), {"version": "1.0.0", "catalog_sha256": catalog_sha})
        raw = (self.root / "State" / "updater" / "current.json").read_bytes()
        self.assertEqual(raw, b'{"version":"1.0.0","catalog_sha256":"' + catalog_sha.encode() + b'"}\n')
        self.assertTrue((self.root / "versions" / "1.0.0" / "app" / "main.py").is_file())
        L.verify_payload(self.root / "versions" / "1.0.0", expected_version="1.0.0",
                         expected_catalog_sha256=catalog_sha)
        leftovers = [p.name for p in (self.root / "State" / "updater").iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])
        self.assertEqual(list((self.root / ".staging").iterdir()), [])

    def test_repair_with_the_same_payload_changes_nothing(self):
        payload = self.payload("1.0.0")
        L.seed(self.root, payload)
        report = L.seed(self.root, payload)
        self.assertEqual((report["status"], report["installed"]), ("unchanged", "reused"))

    def test_reinstall_keeps_a_valid_newer_pointer(self):
        L.seed(self.root, self.payload("1.0.0"))
        L.seed(self.root, self.payload("2.0.0"))  # stands in for the updater moving forward
        before = self.pointer()
        report = L.seed(self.root, self.payload("1.0.0"))
        self.assertEqual(report["status"], "preserved_newer")
        self.assertEqual(self.pointer(), before)
        self.assertEqual(before["version"], "2.0.0")

    def test_newer_pointer_to_a_damaged_version_is_replaced(self):
        L.seed(self.root, self.payload("2.0.0"))
        (self.root / "versions" / "2.0.0" / "app" / "data.txt").write_text("damaged\n", encoding="utf-8")
        report = L.seed(self.root, self.payload("1.0.0"))
        self.assertEqual(report["status"], "seeded")
        self.assertEqual(self.pointer()["version"], "1.0.0")

    def test_damaged_pointer_is_repaired(self):
        updater = self.root / "State" / "updater"
        updater.mkdir(parents=True)
        (updater / "current.json").write_text('{"version":"9.9.9"}', encoding="utf-8")
        L.seed(self.root, self.payload("1.0.0"))
        self.assertEqual(self.pointer()["version"], "1.0.0")

    def test_installed_version_is_never_overwritten_with_other_bytes(self):
        L.seed(self.root, self.payload("1.0.0"))
        other = self.payload("1.0.0", launch_rc=7)
        with self.assertRaises(L.Refused) as caught:
            L.seed(self.root, other)
        self.assertEqual(caught.exception.code, "version_conflict")
        self.assertEqual(L.main(["seed", "--install-root", str(self.root), "--payload", str(other)]),
                         L.EXIT_REFUSED)

    def test_tampered_payload_is_refused_before_anything_is_installed(self):
        payload = self.payload("1.0.0")
        (payload / "app" / "main.py").write_text("print('evil')\n", encoding="utf-8")
        with self.assertRaises(L.Refused):
            L.seed(self.root, payload)
        self.assertFalse((self.root / "versions").exists())
        self.assertFalse((self.root / "State" / "updater" / "current.json").exists())

    def test_missing_payload_reports_and_writes_nothing(self):
        report = L.seed(self.root, self.tmp / "nowhere")
        self.assertEqual(report["status"], "no_payload")
        self.assertFalse((self.root / "State").exists())

    def test_signed_seed_checks_the_catalog_before_parsing_the_descriptor(self):
        payload = self.payload("1.0.0")
        (payload / L.DESCRIPTOR_NAME).write_bytes(b"not json at all")
        calls = []

        def refuse(catalog, root, pins, now=None, descriptor=None):
            calls.append((Path(catalog).name, descriptor, tuple(pins)))
            return SimpleNamespace(accepted=False, code="signer_expired", message="expired leaf")

        trust = SimpleNamespace(verify_catalog_bundle=refuse)
        with self.assertRaises(L.Refused) as caught:
            L.seed(self.root, payload, publisher_pins=["a" * 64], trust=trust)
        self.assertEqual(caught.exception.code, "signature_signer_expired")
        self.assertEqual(calls, [(L.CATALOG_NAME, L.DESCRIPTOR_NAME, ("a" * 64,))])
        self.assertFalse((self.root / "versions").exists())

    def test_signed_seed_accepts_a_trusted_catalog(self):
        trust = SimpleNamespace(verify_catalog_bundle=lambda *a, **k: SimpleNamespace(accepted=True))
        report = L.seed(self.root, self.payload("1.0.0"), publisher_pins=["a" * 64], trust=trust)
        self.assertEqual(report["status"], "seeded")

    def test_seed_does_not_need_updater_enrollment(self):
        with mock.patch.dict(os.environ, {"PROGRAMDATA": str(self.tmp / "no-programdata")}):
            report = L.seed(self.root, self.payload("1.0.0"))
        self.assertEqual(report["status"], "seeded")
        self.assertFalse((self.tmp / "no-programdata").exists())


class StableEntryTests(TempCase):
    def test_launch_follows_the_pointer_on_every_start(self):
        L.seed(self.root, self.payload("1.0.0", launch_rc=10))
        self.assertEqual(L.launch(self.root, python=PYTHON), 10)
        L.seed(self.root, self.payload("2.0.0", launch_rc=20))
        self.assertEqual(L.launch(self.root, python=PYTHON), 20)
        L.write_pointer_atomic(L.Layout(self.root), L.Pointer("1.0.0", self.pointer_for("1.0.0")))
        self.assertEqual(L.launch(self.root, python=PYTHON), 10)  # a rollback is followed too

    def pointer_for(self, version: str) -> str:
        return L.sha256_file(self.root / "versions" / version / L.CATALOG_NAME)

    def test_launch_refuses_a_pointer_whose_version_does_not_verify(self):
        L.seed(self.root, self.payload("1.0.0"))
        (self.root / "versions" / "1.0.0" / "app" / "main.py").write_text("print('swapped')\n", encoding="utf-8")
        with self.assertRaises(L.Refused) as caught:
            L.launch(self.root, python=PYTHON)
        self.assertEqual(caught.exception.code, "inventory_mismatch")

    def test_launch_refuses_a_pointer_to_a_missing_version(self):
        L.write_pointer_atomic(L.Layout(self.root), L.Pointer("3.0.0", "a" * 64))
        with self.assertRaises(L.Refused) as caught:
            L.launch(self.root, python=PYTHON)
        self.assertEqual(caught.exception.code, "version_missing")

    def test_pointer_is_closed(self):
        for doc in ({"version": "1.0.0"}, {"version": "1.0.0", "catalog_sha256": "A" * 64},
                    {"version": "1.0.0-beta", "catalog_sha256": "a" * 64},
                    {"version": "1.0.0", "catalog_sha256": "a" * 64, "extra": True}):
            with self.subTest(doc=doc):
                with self.assertRaises(L.Refused):
                    L.parse_pointer(doc)

    def test_without_a_pointer_the_base_entry_is_used(self):
        base = self.root / "launcher" / "start.py"
        base.parent.mkdir(parents=True)
        base.write_text("import sys\nsys.exit(5)\n", encoding="utf-8")
        self.assertEqual(L.launch(self.root, base_entry="launcher/start.py", python=PYTHON), 5)
        with self.assertRaises(L.LauncherError):
            L.launch(self.root, python=PYTHON)
        with self.assertRaises(L.Refused):
            L.launch(self.root, base_entry="..\\launcher\\start.py", python=PYTHON)

    def test_bundled_runtime_is_required(self):
        L.seed(self.root, self.payload("1.0.0"))
        with self.assertRaises(L.LauncherError) as caught:
            L.launch(self.root)  # no runtime\python\python.exe under the install root; no PATH python
        self.assertEqual(caught.exception.code, "runtime_missing")

    def test_health_runs_through_the_pointer_and_checks_the_reported_version(self):
        L.seed(self.root, self.payload("1.0.0"))
        report = L.health(self.root, python=PYTHON)
        self.assertTrue(report["healthy"], report)
        self.assertEqual((report["version"], report["via"]), ("1.0.0", "stable-launcher"))
        L.seed(self.root, self.payload("2.0.0", reported="1.0.0"))
        report = L.health(self.root, python=PYTHON)
        self.assertFalse(report["healthy"])
        self.assertEqual(report["version"], "2.0.0")
        L.seed(self.root, self.payload("3.0.0", health_rc=4))
        self.assertEqual(L.health(self.root, python=PYTHON)["reason"], "exit_4")

    def test_health_flag_is_an_alias_for_the_health_command(self):
        seen = []

        def fake_health(root, **kw):
            seen.append(Path(root))
            return {"healthy": True, "version": "1.0.0"}

        with mock.patch.object(L, "health", fake_health):
            self.assertEqual(L.main(["--health", "--install-root", str(self.root)]), L.EXIT_OK)
            self.assertEqual(L.main(["health", "--install-root", str(self.root)]), L.EXIT_OK)
        self.assertEqual(seen, [self.root, self.root])

    @unittest.skipUnless(os.name == "nt", "Windows junctions")
    def test_junction_in_the_install_path_is_refused(self):
        import _winapi
        real = self.tmp / "real"
        real.mkdir()
        _winapi.CreateJunction(str(real), str(self.root))
        self.addCleanup(lambda: os.path.lexists(self.root) and os.rmdir(self.root))
        with self.assertRaises(L.Refused) as caught:
            L.seed(self.root, self.payload("1.0.0"))
        self.assertEqual(caught.exception.code, "link_refused")


SUITE_CMD = support.WINDOWS_DIR / "Helen-Suite.cmd"


class HelenSuiteCmdContractTests(TempCase):
    """W1 side of the W2 contract: Helen-Suite.cmd [ARGS] in the Suite root runs
    launcher/helen_suite_launcher.py, which follows current.json on every launch."""

    def install_layout(self) -> Path:
        launcher = self.root / "launcher" / "helen_suite_launcher.py"
        launcher.parent.mkdir(parents=True, exist_ok=True)
        launcher.write_bytes((support.WINDOWS_DIR / "helen_suite_launcher.py").read_bytes())
        (self.root / "Helen-Suite.cmd").write_bytes(SUITE_CMD.read_bytes())
        return launcher

    def test_installed_root_needs_the_launcher_folder_next_to_helen_suite_cmd(self):
        launcher = self.install_layout()
        self.assertEqual(L.installed_root(launcher), self.root)
        (self.root / "Helen-Suite.cmd").unlink()
        self.assertIsNone(L.installed_root(launcher))
        self.assertIsNone(L.installed_root(support.WINDOWS_DIR / "helen_suite_launcher.py"))

    def test_installed_launcher_finds_helen_trust_for_signed_seeding(self):
        launcher = self.install_layout()
        installed = support.load_module("helen_suite_launcher_installed_copy", launcher)
        self.assertIsNone(installed._trust_path())
        for where in ("wizard", ""):  # setup: {app}\wizard; portable: the install root
            with self.subTest(where=where or "root"):
                trust = self.root / where / "helen_trust.py" if where else self.root / "helen_trust.py"
                trust.parent.mkdir(parents=True, exist_ok=True)
                trust.write_text("# synthetic\n", encoding="utf-8")
                self.assertEqual(installed._trust_path(), trust.resolve())
                trust.unlink()

    def test_pass_through_follows_the_pointer_on_every_launch_and_returns_the_exit_code(self):
        L.seed(self.root, self.payload("1.0.0", launch_rc=11))
        self.assertEqual(L.stable_entry(["--open", "x"], root=self.root, python=PYTHON), 11)
        L.seed(self.root, self.payload("1.1.0", launch_rc=12))
        self.assertEqual(L.stable_entry([], root=self.root, python=PYTHON), 12)
        layout = L.Layout(self.root)
        L.write_pointer_atomic(layout, L.Pointer("1.0.0", L.sha256_file(layout.versions / "1.0.0" / L.CATALOG_NAME)))
        self.assertEqual(L.stable_entry([], root=self.root, python=PYTHON), 11)  # rollback followed at once

    def test_health_flag_alone_reports_the_active_version_for_the_updater(self):
        L.seed(self.root, self.payload("2.3.4"))
        out = self.capture(lambda: L.stable_entry(["--health"], root=self.root, python=PYTHON))
        self.assertEqual(out[0], L.EXIT_OK)
        last = json.loads(out[1].strip().splitlines()[-1])
        self.assertEqual((last["version"], last["healthy"], last["via"]), ("2.3.4", True, "stable-launcher"))
        L.seed(self.root, self.payload("2.4.0", reported="2.3.4"))  # stale entry reports the old version
        self.assertEqual(self.capture(lambda: L.stable_entry(["--health"], root=self.root, python=PYTHON))[0],
                         L.EXIT_UNHEALTHY)

    def test_launcher_failures_exit_70_with_one_json_line(self):
        for setup in ("no_pointer", "bad_version"):
            with self.subTest(setup):
                root = self.tmp / setup
                if setup == "bad_version":
                    L.write_pointer_atomic(L.Layout(root), L.Pointer("9.9.9", "b" * 64))
                else:
                    root.mkdir()
                err = self.capture(lambda: L.stable_entry([], root=root, python=PYTHON), stream="stderr")
                self.assertEqual(err[0], L.LAUNCHER_FAILURE)
                doc = json.loads(err[1].strip())
                self.assertEqual(doc["launcher"], "helen-suite")
                self.assertIn(doc["error"], ("not_installed", "version_missing"))

    def test_double_dash_passes_a_command_word_to_the_application(self):
        L.seed(self.root, self.payload("1.0.0", launch_rc=0))
        calls = []
        with mock.patch.object(L.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or SimpleNamespace(returncode=0)):
            L.stable_entry(["--", "seed"], root=self.root, python=PYTHON)
        self.assertEqual(calls[0][-1], "seed")
        self.assertTrue(calls[0][-2].endswith("main.py"))

    def test_main_dispatches_non_commands_to_the_stable_entry(self):
        seen = []
        with mock.patch.object(L, "stable_entry", lambda argv: seen.append(list(argv)) or 0):
            L.main([])
            L.main(["--health"])
            L.main(["--file", "a.xlsx"])
        self.assertEqual(seen, [[], ["--health"], ["--file", "a.xlsx"]])
        # Not installed (this source-tree copy has no Helen-Suite.cmd next to a launcher folder): exit 70.
        self.assertEqual(self.capture(lambda: L.main(["--whatever"]), stream="stderr")[0], L.LAUNCHER_FAILURE)

    def test_cmd_matches_the_w2_contract(self):
        raw = SUITE_CMD.read_bytes()
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), "Helen-Suite.cmd must use CRLF only")
        text = raw.decode("ascii")
        self.assertNotRegex(text, BANNED_HOST_RE)
        for token in ('set "SUITE_DIR=%~dp0"', 'set "PYTHON_EXE=%SUITE_DIR%runtime\\python\\python.exe"',
                      "exit /b 70", '"%PYTHON_EXE%" -I -B "%SUITE_DIR%launcher\\helen_suite_launcher.py" %*',
                      "exit /b %ERRORLEVEL%"):
            self.assertIn(token, text)
        self.assertNotRegex(text, r"(?im)^\s*python(\.exe)?\s")  # no PATH python fallback

    @unittest.skipUnless(os.name == "nt", "runs the real Helen-Suite.cmd through cmd.exe")
    def test_real_cmd_end_to_end_with_a_junctioned_runtime(self):
        import _winapi
        import subprocess
        self.install_layout()
        L.seed(self.root, self.payload("4.5.6", launch_rc=23))
        runtime = self.root / "runtime" / "python"
        runtime.parent.mkdir(parents=True)
        # Stand-in for the bundled runtime: a junction to this interpreter's own folder (test only).
        _winapi.CreateJunction(str(Path(sys._base_executable).parent), str(runtime))
        self.addCleanup(lambda: os.path.lexists(runtime) and os.rmdir(runtime))
        cmd = str(self.root / "Helen-Suite.cmd")
        health = subprocess.run([cmd, "--health"], capture_output=True, timeout=60, cwd=str(self.tmp))
        self.assertEqual(health.returncode, 0, health.stderr)
        self.assertEqual(json.loads(health.stdout.decode().strip().splitlines()[-1])["version"], "4.5.6")
        self.assertEqual(subprocess.run([cmd, "--open"], capture_output=True, timeout=60).returncode, 23)
        os.rmdir(runtime)
        missing = subprocess.run([cmd], capture_output=True, timeout=60)
        self.assertEqual(missing.returncode, 70)
        self.assertIn(b"bundled runtime missing", missing.stderr)

    def capture(self, fn, stream: str = "stdout") -> tuple[int, str]:
        import contextlib
        import io
        buf = io.StringIO()
        redirect = contextlib.redirect_stdout if stream == "stdout" else contextlib.redirect_stderr
        with redirect(buf):
            rc = fn()
        return rc, buf.getvalue()


class PlatformFloorTests(TempCase):
    @unittest.skipUnless(os.name == "nt", "Windows build and volume checks")
    def test_build_below_1709_is_unsupported_for_updates(self):
        real = sys.getwindowsversion()
        old = SimpleNamespace(build=16298, major=real.major, minor=real.minor)
        with mock.patch.object(L.sys, "getwindowsversion", return_value=old):
            report = L.updater_platform(self.tmp)
        self.assertFalse(report["supported"])
        self.assertEqual(report["reason"], "windows_build_16298_below_16299")

    @unittest.skipUnless(os.name == "nt", "Windows build and volume checks")
    def test_this_host_reports_build_and_file_system(self):
        report = L.updater_platform(self.tmp / "not" / "yet" / "created")
        if report["supported"]:
            self.assertGreaterEqual(report["build"], L.MIN_UPDATER_BUILD)
        else:
            self.assertRegex(report["reason"], r"^(filesystem_.*_not_ntfs|volume_unreadable)$")

    def test_floor_is_windows_10_1709(self):
        self.assertEqual(L.MIN_UPDATER_BUILD, 16299)


# ---------------------------------------------------------------------------
# helen-suite.iss wiring (static checks; ISCC compiles it in CI)
# ---------------------------------------------------------------------------

def _iss_sections() -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in ISS.read_text(encoding="utf-8-sig").splitlines():
        stripped = line.strip()
        match = re.fullmatch(r"\[([A-Za-z]+)\]", stripped)
        if match:
            current = match.group(1).lower()
            sections.setdefault(current, [])
        elif current and stripped and not stripped.startswith(";"):
            sections[current].append(line)
    return sections


def _params(line: str) -> dict[str, str]:
    out = {}
    for match in re.finditer(r'\s*([A-Za-z]+):\s*("(?:[^"]|"")*"|[^;]*)\s*(?:;|$)', line):
        value = match.group(2).strip()
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1].replace('""', '"')
        out[match.group(1)] = value
    return out


class InnoWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = ISS.read_text(encoding="utf-8-sig")
        cls.sections = _iss_sections()
        cls.setup = dict(line.split("=", 1) for line in cls.sections["setup"] if "=" in line)
        cls.code = "\n".join(cls.sections["code"])

    def test_standard_user_install_under_localappdata(self):
        self.assertEqual(self.setup["PrivilegesRequired"], "lowest")
        self.assertEqual(self.setup["DefaultDirName"], r"{localappdata}\Helen\Suite")
        self.assertNotIn("PrivilegesRequiredOverridesAllowed", self.setup)

    def test_min_version_is_windows_10_1709(self):
        self.assertEqual(self.setup["MinVersion"], f"10.0.{L.MIN_UPDATER_BUILD}")

    def test_helen_shortcuts_start_the_stable_launcher(self):
        icons = [_params(line) for line in self.sections["icons"]]
        helen = [i for i in icons if i["Name"].endswith("\\Helen")]
        self.assertEqual(len(helen), 2)  # Start Menu and desktop
        for icon in helen:
            with self.subTest(icon["Name"]):
                self.assertEqual(icon["Filename"], r"{app}\runtime\python\pythonw.exe")
                argv = shlex.split(icon["Parameters"], posix=True)
                self.assertEqual(argv[:3], ["-I", "-B", r"{app}\launcher\helen_suite_launcher.py"])
                args = L.build_parser().parse_args([a.replace("{#LauncherExe}", "HelenLauncher.exe")
                                                    for a in argv[3:]])
                self.assertEqual((args.command, args.install_root), ("launch", "{app}"))
                L.safe_relative(args.base_entry)
                self.assertTrue(args.base_entry.startswith("launcher/"))
        self.assertFalse([i for i in icons if i["Filename"].endswith("{#LauncherExe}")])

    def test_launcher_and_payload_are_installed(self):
        files = [_params(line) for line in self.sections["files"]]
        launcher = [f for f in files if f["Source"] == "helen_suite_launcher.py"]
        self.assertEqual(len(launcher), 1)
        self.assertEqual(launcher[0]["DestDir"], r"{app}\launcher")
        self.assertEqual(launcher[0]["Components"], r"core\desktop_launcher")
        cmd = [f for f in files if f["Source"] == "Helen-Suite.cmd"]
        self.assertEqual(len(cmd), 1)
        self.assertEqual((cmd[0]["DestDir"], cmd[0]["Components"]), ("{app}", r"core\desktop_launcher"))
        # Signed seeding loads helen_trust.py from {app}\wizard, next to the launcher folder.
        trust = [f for f in files if f["Source"] == "helen_trust.py"]
        self.assertEqual([f["DestDir"] for f in trust], [r"{app}\wizard"])
        payload = [f for f in files if f["Source"] == r"{#StageDir}\suite-payload\*"]
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["DestDir"], r"{app}\suite-payload")

    def test_seed_runs_after_the_copy_and_before_ownership_markers(self):
        seed = self.code[self.code.index("procedure SeedSuiteVersion"):self.code.index("procedure WriteSuiteMarker")]
        for token in ("runtime\\python\\python.exe", "-I -B", "launcher\\helen_suite_launcher.py",
                      "seed --install-root", "--payload", "suite-payload", "PublisherPinArgs()",
                      "ewWaitUntilTerminated", "SW_HIDE", "SuppressibleMsgBox"):
            self.assertIn(token, seed)
        post = self.code[self.code.index("else if (CurStep = ssPostInstall)"):
                         self.code.index("procedure UnmarkModuleFolders")]
        self.assertLess(post.index("SeedSuiteVersion();"), post.index("SaveStringToFile(Dir + '\\' + OwnerMarker"))
        self.assertIn("#ifdef PublisherPin", self.code)

    def test_versions_and_staging_are_owned_folders(self):
        count = int(re.search(r"OwnedFolderCount = (\d+);", self.code).group(1))
        body = self.code[self.code.index("function OwnedFolder"):self.code.index("function ModuleId")]
        entries = re.findall(r"(\d+): Result := '([^']+)';", body)
        self.assertEqual([int(i) for i, _ in entries], list(range(count)))
        names = [n for _, n in entries]
        for name in ("versions", ".staging", "suite-payload"):
            self.assertIn(name, names)
        self.assertNotIn("State", names)
        removed = {_params(line)["Name"] for line in self.sections["uninstalldelete"]}
        for name in ("versions", ".staging", "suite-payload"):
            self.assertIn("{app}\\" + name, removed)

    def test_setup_never_writes_machine_updater_enrollment(self):
        live = "\n".join(line for section in self.sections.values() for line in section)
        self.assertNotIn("{commonappdata}", live)
        self.assertNotIn("updater-enrollment", live)
        self.assertNotRegex(live, r"(?i)programdata")
        self.assertNotRegex(self.text, BANNED_HOST_RE)


class PortableWiringTests(unittest.TestCase):
    def test_portable_code_never_names_machine_enrollment(self):
        tree = ast.parse(PORTABLE.read_text(encoding="utf-8"))
        docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                      if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body
                      and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
        strings = [n.value for n in ast.walk(tree)
                   if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings]
        self.assertFalse([s for s in strings if "updater-enrollment" in s or "programdata" in s.lower()])

    def test_launcher_names_no_banned_shell_host(self):
        for path in (support.WINDOWS_DIR / "helen_suite_launcher.py", PORTABLE,
                     support.WINDOWS_DIR / "loopback_relay.py", support.WINDOWS_DIR / "helen_trust.py"):
            with self.subTest(path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), BANNED_HOST_RE)


if __name__ == "__main__":
    unittest.main()
