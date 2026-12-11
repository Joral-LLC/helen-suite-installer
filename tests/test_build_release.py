"""Tests for installer/windows/build_release.py and .github/workflows/release.yml.

Standard library only; every build runs in a TemporaryDirectory. Fixtures that look like leaks
(private key headers, drive prefixes, the banned scripting host) are assembled at runtime from
fragments, so the repository-wide leak scan also covers this file.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import support

BR = support.build_release()
MM = support.module_manager()
WIZ = support.wizard()
SCAN = support.scanner()
SCRIPT = support.WINDOWS_DIR / "build_release.py"
VALIDATOR_SCRIPT = support.TOOLS_DIR / "validate_manifest.py"
ISS = support.WINDOWS_DIR / "helen-suite.iss"
WIZARD_CMD = support.WINDOWS_DIR / "Run-First-Run-Wizard.cmd"
MANIFEST = support.REPO_ROOT / "manifest.json"
EXAMPLE = support.REPO_ROOT / "manifest.example.json"
WORKFLOW_REL = ".github/workflows/release.yml"
TERM = "".join(["zebra", "finch"])  # synthetic private term; never a real one

DASHES = "-" * 5
KEY_WORDS = "PRIV" + "ATE KEY"
PEM_HEADER = DASHES + "BEGIN OPENSSH " + KEY_WORDS + DASHES
DRIVE = "".join(["C", ":"])
HOST_WORD = "".join(["p", "o", "wer", "s", "hell"])
SHORT_HOST = "".join(["p", "w", "sh"])
HOST_EXT = "".join([".", "p", "s1"])
DEFAULT_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
TAG_PUSH = "github.event_name == 'push' && github.ref_type == 'tag' && startsWith(github.ref, 'refs/tags/v')"


def manifest_doc() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


MODULE_IDS = [item["id"] for item in manifest_doc()["wave2OptionalModules"]]
LAYOUT = BR.load_layout(ISS, MODULE_IDS)
RELEASE = manifest_doc()["version"]


def pinned_manifest() -> dict:
    """The repository manifest with every placeholder except the module digests filled in. The
    embedded Python digest is the tree digest of the runtime write_payload stages."""
    doc = manifest_doc()
    for component in doc["wave1Core"]["components"]:
        component["pinnedCommit"] = hashlib.sha1(component["id"].encode("utf-8")).hexdigest()
    doc["runtime"]["embeddedPython"] = {"version": "3.14.6", "sha256": runtime_sha256()}
    return doc


def release_pins(**overrides: object) -> dict:
    """A pins file for every Wave 1 component of manifest.example.json, pinning the runtime that
    write_payload stages."""
    components = json.loads(EXAMPLE.read_text(encoding="utf-8"))["wave1Core"]["components"]
    doc = {
        "schema": BR.PINS_SCHEMA,
        "version": RELEASE,
        "embeddedPython": {"version": "3.14.6", "sha256": runtime_sha256()},
        "pinnedCommits": {c["id"]: hashlib.sha1(c["id"].encode("utf-8")).hexdigest() for c in components},
    }
    doc.update(overrides)
    return doc


_RUNTIME_SHA256: list[str] = []


def runtime_sha256() -> str:
    """BR.runtime_tree_digest of the runtime/python folder write_payload writes (computed once)."""
    if not _RUNTIME_SHA256:
        with tempfile.TemporaryDirectory() as tmp:
            payload = write_payload(Path(tmp) / "payload")
            _RUNTIME_SHA256.append(BR.runtime_tree_digest(payload / "runtime" / "python"))
    return _RUNTIME_SHA256[0]


X64_CODE = bytes.fromhex("4883ec28b8000000004883c428c3")  # sub rsp,40; mov eax,0; add rsp,40; ret


def pe_image(*, machine: int = 0x8664, characteristics: int = 0x0022, magic: int = 0x20B, subsystem: int = 3,
             sections: int = 1, raw_size: int = 0x200, raw_pointer: int = 0x400, total: int = 2048,
             signature: bytes = b"PE\0\0", e_lfanew: int = 0x80, section_flags: int = 0x60000020,
             code: bytes = X64_CODE, size_of_headers: int = 0x400) -> bytes:
    """A minimal Windows PE image (DOS header, PE signature, COFF and optional headers, sections).

    Each section is a .text code section (section_flags) whose raw data starts with code. The image
    is always exactly total bytes. When e_lfanew leaves no room for the headers and the section
    table, only the DOS pointer is written, the way a damaged or truncated file looks."""
    data = bytearray(total)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    optional_size = 240 if magic == 0x20B else 224
    optional = e_lfanew + 24
    if optional + optional_size + 40 * sections > total:
        return bytes(data)
    data[e_lfanew:e_lfanew + 4] = signature
    struct.pack_into("<HHIIIHH", data, e_lfanew + 4, machine, sections, 0, 0, 0, optional_size, characteristics)
    struct.pack_into("<H", data, optional, magic)
    struct.pack_into("<I", data, optional + 60, size_of_headers)
    struct.pack_into("<H", data, optional + 68, subsystem)
    for index in range(sections):
        base = optional + optional_size + 40 * index
        data[base:base + 8] = b".text\0\0\0"
        struct.pack_into("<II", data, base + 16, raw_size, raw_pointer)
        struct.pack_into("<I", data, base + 36, section_flags)
    if sections and raw_size and raw_pointer + len(code) <= total:
        data[raw_pointer:raw_pointer + len(code)] = code
    return bytes(data)


def write_json(path: Path, doc: dict) -> Path:
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


def put(root: Path, rel: str, data: bytes | str) -> Path:
    target = root.joinpath(*rel.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    target.write_bytes(data)
    return target


def write_payload(root: Path) -> Path:
    """A non-smoke payload in the stage layout helen-suite.iss installs; programs are real PE images."""
    for rel in LAYOUT.required_files:
        put(root, rel, pe_image() if rel.endswith(".exe") else f"payload file {rel}\n")
    put(root, "ui/index.html", "<!doctype html>\n")
    put(root, "ui/assets/app.js", "console.log(1);\n")
    put(root, "operating-layer/skills/README.txt", "skills shelf\n")
    for module_id in MODULE_IDS:
        put(root, f"modules/{module_id}/module.json", json.dumps({"id": module_id}) + "\n")
        put(root, f"modules/{module_id}/lib/helper.py", "VALUE = 1\n")
        put(root, f"modules/{module_id}/scripts/run.sh", "#!/bin/sh\nexit 0\n")
    root.joinpath("modules", MODULE_IDS[0], "data").mkdir()
    return root


def write_server(root: Path) -> Path:
    put(root, "README.md", "# server\n")
    put(root, "docker-compose.yml", "services: {}\n")
    put(root, "install-helen-server.sh", "#!/bin/sh\nset -eu\n")
    put(root, ".env.example", "HELEN_PORT=8080\n")
    return root


def zip_folder(folder: Path, archive: Path, extra: dict[str, bytes] | None = None) -> str:
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            rel = path.relative_to(folder).as_posix()
            if path.is_dir():
                zf.writestr(rel + "/", b"")
            else:
                zf.write(path, rel)
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return hashlib.sha256(archive.read_bytes()).hexdigest()


def make_dir_link(target: Path, link: Path) -> None:
    """A Windows junction (needs no privilege) or a POSIX symbolic link."""
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def remove_link(link: Path) -> None:
    if not os.path.lexists(link):
        return
    if os.name == "nt":
        os.rmdir(link)
    else:
        os.unlink(link)


def run_main(*argv: object, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = BR.main([str(a) for a in argv], env=env if env is not None else {})
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def run_json(*argv: object, env: dict[str, str] | None = None) -> tuple[int, dict]:
    code, stdout, stderr = run_main(*argv, "--json", env=env)
    try:
        return code, json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"no JSON report (exit {code}): {stdout}{stderr}") from exc


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def payload(self, name: str = "payload") -> Path:
        return write_payload(self.tmp / name)

    def build(self, payload: Path, out: Path, *extra: object, manifest: Path | None = None,
              server: Path | None = None, env: dict[str, str] | None = None) -> tuple[int, dict]:
        args: list[object] = ["build", "--input", payload, "--out", out, *extra]
        if manifest is not None:
            args += ["--manifest", manifest]
        if server is not None:
            args += ["--server-dir", server]
        return run_json(*args, env=env)

    def built_dist(self) -> Path:
        code, report = self.build(self.payload(), self.tmp / "out")
        self.assertEqual(code, 0, report)
        return Path(report["distDir"])

    def assert_refused(self, code: int, report: dict, error_code: str) -> None:
        self.assertEqual(code, BR.EXIT_REFUSED, report)
        self.assertFalse(report["ok"])
        self.assertEqual(report["error"]["code"], error_code, report["error"]["message"])

    def assert_out_clean(self, out: Path) -> None:
        self.assertTrue(not out.exists() or not any(out.iterdir()), f"{out} was left with files")


# ---------------------------------------------------------------------------
# helen-suite.iss layout parity
# ---------------------------------------------------------------------------

class LayoutParityTests(TempCase):
    CORE_FOLDERS = ["runtime/python", "launcher", "ui", "operating-layer", "mnemonic-vault", "gut-layer",
                    "suite-payload"]

    def iss_text(self) -> str:
        return ISS.read_text(encoding="utf-8-sig")

    def iss_copy(self, text: str) -> Path:
        folder = self.tmp / "iss"
        folder.mkdir(exist_ok=True)
        for name in LAYOUT.local_files:
            shutil.copy2(support.WINDOWS_DIR / name, folder / name)
        target = folder / "helen-suite.iss"
        target.write_text(text, encoding="utf-8")
        return target

    def test_stage_folders_match_iss_and_manifest_modules(self):
        self.assertEqual(list(LAYOUT.stage_dirs), self.CORE_FOLDERS + [f"modules/{m}" for m in MODULE_IDS])
        self.assertEqual(list(LAYOUT.module_ids), MODULE_IDS)

    def test_every_payload_folder_is_removed_on_uninstall(self):
        section = self.iss_text().split("[UninstallDelete]", 1)[1].split("[Code]", 1)[0]
        removed = set(re.findall(r'Name: "\{app\}\\([^"\\]+)"', section))
        for folder in LAYOUT.stage_dirs:
            top = folder.split("/", 1)[0]
            staged = BR.STAGED_ELSEWHERE.get(folder)
            if staged is not None:  # staged copy: its installer-owned top folder is removed instead
                top = staged[len("{app}\\"):].split("\\", 1)[0]
            self.assertIn(top, removed, folder)

    def test_suite_payload_is_staged_only_and_never_kept_flat(self):
        """Elder Ruling 3: no permanent {app}\\suite-payload beside versions\\<version>."""
        text = self.iss_text()
        self.assertNotIn('DestDir: "{app}\\suite-payload"', text)
        self.assertNotIn('Name: "{app}\\suite-payload"', text)
        line = next(ln for ln in text.splitlines() if ln.startswith('Source: "{#StageDir}\\suite-payload\\*"')
                    and "{app}" in ln)
        self.assertIn('DestDir: "{app}\\.staging\\setup-payload"', line)
        self.assertIn("deleteafterinstall", line)
        code = text.split("[Code]", 1)[1]
        self.assertIn("DeleteInstallerFolder(ExpandConstant('{app}\\') + SetupPayloadDir)", code)
        self.assertNotIn("9: Result := 'suite-payload'", code)

    def test_staged_payload_without_deleteafterinstall_is_refused(self):
        line = next(ln for ln in self.iss_text().splitlines()
                    if ln.startswith("Source:") and "{app}\\.staging\\setup-payload" in ln)
        text = self.iss_text().replace(line, line.replace(" deleteafterinstall", ""))
        with self.assertRaisesRegex(BR.LayoutError, "deleteafterinstall"):
            BR.load_layout(self.iss_copy(text), MODULE_IDS)
        flat = self.iss_text().replace('DestDir: "{app}\\.staging\\setup-payload"', 'DestDir: "{app}\\suite-payload"')
        with self.assertRaisesRegex(BR.LayoutError, "staged only"):
            BR.load_layout(self.iss_copy(flat), MODULE_IDS)

    def test_pre_install_check_copies_are_dontcopy_and_mirror_the_stage(self):
        lines = [ln for ln in self.iss_text().splitlines() if BR.VERIFY_DEST_PREFIX in ln and ln.startswith("Source:")]
        self.assertEqual(len(lines), 4)
        for ln in lines:
            self.assertIn("dontcopy", ln)
            self.assertNotIn("Components:", ln)
        line = lines[0]
        text = self.iss_text().replace(line, line.replace("dontcopy ", ""))
        with self.assertRaisesRegex(BR.LayoutError, "dontcopy"):
            BR.load_layout(self.iss_copy(text), MODULE_IDS)

    def test_release_builds_require_a_publisher_pin(self):
        """Elder Ruling 4: a release compile refuses without /DPublisherPin; CI passes both."""
        text = self.iss_text()
        self.assertRegex(text, r"#ifdef ReleaseBuild\s+#ifndef PublisherPin\s+#error")
        self.assertIn("' --release --publisher-pin {#PublisherPin}'", text)
        workflow = support.WORKFLOW_FILE.read_text(encoding="utf-8")
        iscc_release = [ln for ln in workflow.splitlines() if "helen-suite.iss" in ln and "/DReleaseBuild" in ln]
        self.assertEqual(len(iscc_release), 2)  # unsigned draft and signed compile
        for ln in iscc_release:
            self.assertIn("/DPublisherPin=", ln)
        self.assertIn("HELEN_SUITE_PUBLISHER_PIN", workflow)
        self.assertNotIn("grep -Eqx '[0-9a-f]{64}'", workflow)  # line-oriented: passes a multi-line value
        self.assertIn(r"re.fullmatch(r'\A[0-9a-f]{64}\Z'", self.publisher_pin_check())

    def publisher_pin_check(self) -> str:
        """The Python program the 'Check suite publisher pin' step runs with python -I -B -c."""
        workflow = support.WORKFLOW_FILE.read_text(encoding="utf-8")
        step = workflow[workflow.index("- name: Check suite publisher pin"):]
        step = step[:step.index("\n      - name:")]
        self.assertIn("PUBLISHER_PIN: ${{ vars.HELEN_SUITE_PUBLISHER_PIN }}", step)
        programs = re.findall(r'python -I -B -c "([^"]*)"', step)
        self.assertEqual(len(programs), 1, step)
        # Inside bash double quotes only $, `, " and \ followed by one of those (or a newline) are
        # special; the program uses none, so bash hands it to Python unchanged.
        self.assertIsNone(re.search(r'[$`]|\\[$`"\\\n]', programs[0]), programs[0])
        return programs[0]

    def test_publisher_pin_check_validates_the_whole_string(self):
        """Item 4a: a multi-line pin holding one valid 64-hex line is refused, as is any newline."""
        program = self.publisher_pin_check()
        good = "0123456789abcdef" * 4

        def accepted(pin: str) -> bool:
            env = {k: v for k, v in os.environ.items() if k != "PUBLISHER_PIN"}
            env["PUBLISHER_PIN"] = pin
            proc = subprocess.run([sys.executable, "-I", "-B", "-c", program], env=env, capture_output=True,
                                  timeout=60, check=False)
            self.assertIn(proc.returncode, (0, 1), proc.stderr)
            return proc.returncode == 0

        self.assertTrue(accepted(good))
        for label, pin in (("multi-line, one valid line first", good + "\nnot-a-pin"),
                           ("multi-line, one valid line last", "junk\n" + good),
                           ("two valid lines", good + "\n" + good), ("trailing newline", good + "\n"),
                           ("trailing CRLF", good + "\r\n"), ("leading newline", "\n" + good),
                           ("uppercase", good.upper()), ("63 hex", good[:-1]), ("65 hex", good + "0"),
                           ("spaces", f" {good} "), ("empty", ""), ("non-ASCII digit", good[:-1] + "١")):
            with self.subTest(label):
                self.assertFalse(accepted(pin))

    def test_required_files_cover_runtime_launcher_and_mcp_entrypoints(self):
        required = set(LAYOUT.required_files)
        self.assertIn("runtime/python/python.exe", required)
        # The shortcuts start the stable launcher with the windowless runtime, and setup seeds the
        # versioned payload from its descriptor and signed catalog.
        self.assertIn("runtime/python/pythonw.exe", required)
        self.assertIn(r"runtime\python\pythonw.exe", self.iss_text())
        self.assertIn("suite-payload/descriptor.json", required)
        self.assertIn("suite-payload/helen-suite.cat", required)
        self.assertIn("runtime\\python\\python.exe", WIZARD_CMD.read_text(encoding="utf-8"))
        launcher = re.search(r'#define LauncherExe "([^"]+)"', self.iss_text()).group(1)
        self.assertEqual(LAYOUT.launcher_exe, launcher)
        self.assertIn(f"launcher/{launcher}", required)
        for name, (folder, script) in WIZ.MCP_ENTRYPOINTS.items():
            self.assertIn(f"{folder}/{script}", required, name)
        for rel in required:
            self.assertIsNotNone(LAYOUT.owner(rel), rel)

    def test_packaged_local_files_exist(self):
        self.assertEqual(list(LAYOUT.local_files), ["first_run_wizard.py", "Run-First-Run-Wizard.cmd",
                                                    "helen_entitlements.py", "loopback_relay.py", "helen_trust.py",
                                                    "helen_suite_launcher.py", "module_manager.py",
                                                    "Helen-Suite.cmd"])
        for name in LAYOUT.local_files:
            self.assertTrue((support.WINDOWS_DIR / name).is_file(), name)

    def test_layout_command_reports_layout(self):
        code, report = run_json("layout")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["layout"]["stageDirs"], list(LAYOUT.stage_dirs))
        self.assertEqual(report["releaseVersion"], RELEASE)

    def test_iss_copy_loads_like_the_original(self):
        layout = BR.load_layout(self.iss_copy(self.iss_text()), MODULE_IDS)
        self.assertEqual(layout.stage_dirs, LAYOUT.stage_dirs)

    def test_iss_missing_a_module_is_refused(self):
        lines = [ln for ln in self.iss_text().splitlines() if "modules\\task-driver\\*" not in ln]
        with self.assertRaisesRegex(BR.LayoutError, "must match"):
            BR.load_layout(self.iss_copy("\n".join(lines)), MODULE_IDS)

    def test_iss_module_order_must_match_manifest(self):
        with self.assertRaises(BR.LayoutError):
            BR.load_layout(self.iss_copy(self.iss_text()), list(reversed(MODULE_IDS)))

    def test_iss_dest_must_mirror_stage_folder(self):
        text = self.iss_text().replace('DestDir: "{app}\\ui"', 'DestDir: "{app}\\web"')
        with self.assertRaisesRegex(BR.LayoutError, "mirror the install layout"):
            BR.load_layout(self.iss_copy(text), MODULE_IDS)

    def test_iss_payload_entry_needs_recursesubdirs(self):
        line = next(ln for ln in self.iss_text().splitlines() if "{#StageDir}\\ui\\*" in ln)
        text = self.iss_text().replace(line, line.replace(" recursesubdirs", ""))
        with self.assertRaisesRegex(BR.LayoutError, "recursesubdirs"):
            BR.load_layout(self.iss_copy(text), MODULE_IDS)

    def test_iss_local_file_must_exist(self):
        target = self.iss_copy(self.iss_text())
        (target.parent / "module_manager.py").unlink()
        with self.assertRaisesRegex(BR.LayoutError, "module_manager.py"):
            BR.load_layout(target, MODULE_IDS)

    def test_manifest_module_missing_from_iss_is_refused(self):
        doc = manifest_doc()
        doc["wave2OptionalModules"].append({"id": "extra-module", "name": "Extra", "defaultSelected": False,
                                            "sha256": "REPLACE_IN_CI"})
        code, report = run_json("layout", "--manifest", write_json(self.tmp / "m.json", doc))
        self.assert_refused(code, report, "layout")


# ---------------------------------------------------------------------------
# Payload checks and the output folder
# ---------------------------------------------------------------------------

class PayloadCheckTests(TempCase):
    def test_complete_payload_builds(self):
        code, report = self.build(self.payload(), self.tmp / "out")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["payload"], "folder")
        stage = Path(report["stageDir"])
        for rel in LAYOUT.required_files:
            self.assertTrue(stage.joinpath(*rel.split("/")).is_file(), rel)

    def test_missing_required_file_is_refused(self):
        payload = self.payload()
        put(payload, "gut-layer/README.txt", "keeps the folder non-empty\n")
        (payload / "gut-layer" / "mcp_server.py").unlink()
        out = self.tmp / "out"
        code, report = self.build(payload, out)
        self.assert_refused(code, report, "layout")
        self.assertIn("gut-layer/mcp_server.py", report["error"]["message"])
        self.assertFalse(out.exists())

    def test_file_outside_layout_is_refused(self):
        payload = self.payload()
        put(payload, "extras/notes.txt", "x\n")
        code, report = self.build(payload, self.tmp / "out")
        self.assert_refused(code, report, "layout")

    def test_private_material_anywhere_in_any_stage_folder_is_refused(self):
        """Elder Ruling 4: *.hope, org-pack, org-pack.* and entitlements.json at any depth."""
        cases = ["launcher/deep/nested/team.hope", "modules/3d-engine/x/ANY-NAME.HOPE", "suite-payload/app/a.hope",
                 "ui/org-pack/readme.txt", "operating-layer/a/b/Org-Pack.zip", "gut-layer/entitlements.json",
                 "mnemonic-vault/q/Entitlements.JSON", "stray.hope", "org-pack.json"]
        for rel in cases:
            with self.subTest(rel=rel):
                payload = self.payload(f"p-{len(list(self.tmp.iterdir()))}")
                put(payload, rel, "private\n")
                out = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
                code, report = self.build(payload, out)
                self.assert_refused(code, report, "unsafe-input")
                self.assertIn("private organization material", report["error"]["message"])
                self.assert_out_clean(out)
        for name in ("a.hope", "ORG-PACK", "org-pack.tar.gz", "entitlements.json", "x.Hope "):
            self.assertTrue(BR.is_private_material(name), name)
        for name in ("hope.txt", "my-org-pack", "entitlements.json.example", "hopeful.py"):
            self.assertFalse(BR.is_private_material(name), name)

    def test_private_material_inside_a_transient_folder_is_refused(self):
        """Item 4c: transient folders are pruned from the stage, but only after the private
        material scan has looked inside them; a hidden *.hope or entitlements.json fails the build."""
        cases = ["launcher/__pycache__/team.hope", "modules/3d-engine/__pycache__/entitlements.json",
                 "ui/.git/objects/Entitlements.JSON", "suite-payload/app/.pytest_cache/v/org-pack.zip",
                 "gut-layer/.vscode/deep/er/x.HOPE", "__pycache__/org-pack/readme.txt"]
        for rel in cases:
            with self.subTest(rel=rel):
                payload = self.payload(f"p-{len(list(self.tmp.iterdir()))}")
                put(payload, rel, "private\n")
                out = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
                code, report = self.build(payload, out)
                self.assert_refused(code, report, "unsafe-input")
                self.assertIn("private organization material", report["error"]["message"])
                self.assert_out_clean(out)
        payload = self.payload("both")
        put(payload, "launcher/__pycache__/team.hope", "private\n")
        put(payload, "launcher/__pycache__/entitlements.json", "{}\n")
        with self.assertRaisesRegex(BR.UnsafeInputError, "private organization material"):
            BR.collect_tree(payload, "payload")
        # The same transient folder without private material is still dropped quietly.
        shutil.rmtree(payload / "launcher" / "__pycache__")
        put(payload, "launcher/__pycache__/cache.pyc", "x")
        code, report = self.build(payload, self.tmp / "out-clean")
        self.assertEqual(code, 0, report)

    def test_manifest_naming_a_private_org_pack_is_refused(self):
        doc = manifest_doc()
        doc["orgPack"] = {"required": True, "sourceUrl": None, "sha256": "a" * 64}
        code, report = self.build(self.payload(), self.tmp / "out", manifest=write_json(self.tmp / "m.json", doc))
        self.assertNotEqual(code, 0, report)
        self.assertIn("$.orgPack", report["error"]["message"])

    def test_empty_stage_folder_is_refused(self):
        payload = self.payload()
        shutil.rmtree(payload / "operating-layer")
        (payload / "operating-layer").mkdir()
        code, report = self.build(payload, self.tmp / "out")
        self.assert_refused(code, report, "layout")
        self.assertIn("operating-layer", report["error"]["message"])

    def test_existing_empty_out_is_used_and_left_empty_on_refusal(self):
        payload = self.payload()
        put(payload, "stray.txt", "x\n")
        out = self.tmp / "out"
        out.mkdir()
        code, report = self.build(payload, out)
        self.assert_refused(code, report, "layout")
        self.assertTrue(out.is_dir())
        self.assert_out_clean(out)

    def test_non_empty_out_is_refused(self):
        out = self.tmp / "out"
        put(out, "old.txt", "stale\n")
        code, report = self.build(self.payload(), out)
        self.assert_refused(code, report, "unsafe-target")
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["old.txt"])

    def test_out_inside_input_is_a_usage_error(self):
        payload = self.payload()
        code, report = self.build(payload, payload / "launcher" / "out")
        self.assertEqual(code, BR.EXIT_ERROR, report)
        self.assertEqual(report["error"]["code"], "usage")

    def test_missing_input_folder_is_an_io_error(self):
        code, report = self.build(self.tmp / "nope", self.tmp / "out")
        self.assertEqual(code, BR.EXIT_ERROR, report)
        self.assertEqual(report["error"]["code"], "io")

    def test_check_relpath_accepts_and_normalises(self):
        self.assertEqual(BR.check_relpath("a/b/c.txt", "t"), "a/b/c.txt")
        self.assertEqual(BR.check_relpath("a\\b\\c.txt", "t"), "a/b/c.txt")
        self.assertEqual(BR.check_relpath("dir/", "t"), "dir")

    def test_check_relpath_refuses_unsafe_names(self):
        bad = ["", "../x", "a/../../x", "a\\..\\x", "/abs", "\\abs", DRIVE + "/x", DRIVE + "x", "a//b", "./a",
               "con", "CON.txt", "nul.json", "com1", "lpt9.log", "aux/x", "name.", "name ", "a<b", "a|b", "a?b",
               "a*b", 'a"b', "a\x01b", "a\x00b"]
        for name in bad:
            with self.subTest(name=name), self.assertRaises(BR.UnsafeInputError):
                BR.check_relpath(name, "t")


# ---------------------------------------------------------------------------
# Secret, transient and link exclusion
# ---------------------------------------------------------------------------

SECRET_NAMES = [".env", ".env.production", ".ENV.Local", "settings.env", "id_ed25519", "id_rsa", "signing.pfx",
                "client.p12", "server.key", "credentials.json", ".netrc", ".npmrc", ".pypirc", ".git-credentials",
                "vault.kdbx", "putty.ppk"]
TRANSIENT_NAMES = ["Thumbs.db", ".DS_Store", "desktop.ini", "cache.pyc", "notes.tmp", "run.log", "old.bak",
                   "edit.swp", "draft~"]
TRANSIENT_DIRS = ["__pycache__", ".git", ".pytest_cache", ".vscode", ".idea"]


def private_key_headers() -> list[str]:
    kinds = ["", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "]
    headers = [DASHES + "BEGIN " + kind + KEY_WORDS + DASHES for kind in kinds]
    headers.append(DASHES + "BEGIN PGP " + KEY_WORDS + " BLOCK" + DASHES)
    return headers


class ExclusionTests(TempCase):
    def test_classify_table(self):
        for name in SECRET_NAMES:
            self.assertEqual(BR.classify(name, False), "secret", name)
        for name in TRANSIENT_NAMES:
            self.assertEqual(BR.classify(name, False), "transient", name)
        for name in TRANSIENT_DIRS:
            self.assertEqual(BR.classify(name, True), "transient", name)
        for name in [".env.example", "environment.py", "env.txt", "README.md", "certificate.pem.pub", "keys.txt"]:
            self.assertIsNone(BR.classify(name, False), name)

    def test_secret_and_transient_files_never_reach_stage_or_archives(self):
        payload = self.payload()
        module_dir = f"modules/{MODULE_IDS[0]}"
        for folder in ("launcher", module_dir):
            for name in SECRET_NAMES + TRANSIENT_NAMES:
                put(payload, f"{folder}/{name}", "do not ship\n")
            for name in TRANSIENT_DIRS:
                put(payload, f"{folder}/{name}/inner.txt", "do not ship\n")
            put(payload, f"{folder}/.env.example", "HELEN_PORT=8080\n")
        code, report = self.build(payload, self.tmp / "out")
        self.assertEqual(code, 0, report)

        shipped = {p.relative_to(report["stageDir"]).as_posix() for p in Path(report["stageDir"]).rglob("*")}
        with zipfile.ZipFile(Path(report["distDir"]) / BR.MODULE_ARCHIVE.format(id=MODULE_IDS[0],
                                                                                 version=RELEASE)) as zf:
            zipped = {f"{module_dir}/{n.rstrip('/')}" for n in zf.namelist()}
        for folder in ("launcher", module_dir):
            for name in SECRET_NAMES + TRANSIENT_NAMES + TRANSIENT_DIRS:
                self.assertNotIn(f"{folder}/{name}", shipped)
            self.assertIn(f"{folder}/.env.example", shipped)
        for name in SECRET_NAMES + TRANSIENT_NAMES + TRANSIENT_DIRS:
            self.assertNotIn(f"{module_dir}/{name}", zipped)
        self.assertIn(f"{module_dir}/.env.example", zipped)

        # The report names each left-out file only by its reason and the SHA-256 of its path.
        for item in report["stage"]["excluded"] + report["server"]["excluded"]:
            self.assertEqual(sorted(item), ["pathSha256", "reason"], item)
        reasons = {item["pathSha256"]: item["reason"] for item in report["stage"]["excluded"]}
        for name in SECRET_NAMES:
            self.assertEqual(reasons[BR.path_digest(f"launcher/{name}")], "secret")
        self.assertEqual(reasons[BR.path_digest("launcher/__pycache__/")], "transient")
        self.assertNotIn(BR.path_digest("launcher/.env.example"), reasons)
        self.assertEqual(report["stage"]["excludedCounts"]["secret"], 2 * len(SECRET_NAMES))

    def test_server_bundle_excludes_secrets_and_keeps_env_template(self):
        server = write_server(self.tmp / "server")
        for name in SECRET_NAMES + TRANSIENT_NAMES:
            put(server, name, "do not ship\n")
        put(server, "__pycache__/x.pyc", "x")
        code, report = self.build(self.payload(), self.tmp / "out", server=server)
        self.assertEqual(code, 0, report)
        prefix = BR.SERVER_PREFIX.format(version=RELEASE)
        with tarfile.open(Path(report["distDir"]) / BR.SERVER_ARCHIVE.format(version=RELEASE)) as tar:
            names = tar.getnames()
            modes = {m.name: m.mode for m in tar.getmembers()}
        self.assertEqual(sorted(names), [prefix, f"{prefix}/.env.example", f"{prefix}/README.md",
                                         f"{prefix}/docker-compose.yml", f"{prefix}/install-helen-server.sh"])
        self.assertEqual(modes[f"{prefix}/install-helen-server.sh"], 0o755)
        self.assertEqual(modes[f"{prefix}/README.md"], 0o644)
        excluded = {item["pathSha256"] for item in report["server"]["excluded"] if item["reason"] == "secret"}
        self.assertEqual(excluded, {BR.path_digest(name) for name in SECRET_NAMES})
        self.assertEqual(report["warnings"], [])

    def test_secret_file_names_never_reach_the_console_the_report_or_an_error(self):
        payload = self.payload()
        server = write_server(self.tmp / "server")
        # Names that would themselves leak (a customer and a host in the file name).
        names = [f".env.{TERM}-prod", f"{TERM}-signing.pfx", "id_rsa", f"deploy-{TERM}.key"]
        for name in names:
            put(payload, f"launcher/{name}", "do not ship\n")
            put(server, name, "do not ship\n")
        put(payload, f"launcher/{TERM}-cache.tmp", "litter\n")
        out = self.tmp / "out"
        code, stdout, stderr = run_main("build", "--input", payload, "--out", out, "--server-dir", server)
        self.assertEqual(code, 0, stderr)
        self.assertIn(f"left out {2 * len(names)} secret-looking file(s)", stdout)
        report_text = (out / BR.REPORT_NAME).read_text(encoding="utf-8")
        code, json_stdout, json_stderr = run_main("build", "--input", payload, "--out", self.tmp / "out-json",
                                                  "--server-dir", server, "--json")
        self.assertEqual(code, 0, json_stderr)
        for text in (stdout, stderr, report_text, json_stdout, json_stderr):
            self.assertNotIn(TERM, text)
            self.assertNotIn("id_rsa", text)
            for name in names:
                self.assertNotIn(name, text)
        report = json.loads(report_text)
        self.assertEqual(report["server"]["excludedCounts"], {"secret": len(names)})
        self.assertEqual(report["stage"]["excludedCounts"], {"secret": len(names), "transient": 1})
        self.assertIn(BR.path_digest(f"launcher/{TERM}-signing.pfx"),
                      {e["pathSha256"] for e in report["stage"]["excluded"]})

    def test_private_key_content_in_payload_is_refused(self):
        for header in private_key_headers():
            with self.subTest(header=header[:20]):
                payload = write_payload(self.tmp / f"p{len(list(self.tmp.iterdir()))}")
                put(payload, "launcher/notes.txt", "notes\n" + header + "\nAAAA\n")
                out = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
                code, report = self.build(payload, out)
                self.assert_refused(code, report, "secret")
                self.assertIn(BR.path_digest("launcher/notes.txt"), report["error"]["message"])
                self.assertNotIn("notes.txt", report["error"]["message"])
                self.assertFalse(out.exists())

    def test_private_key_content_in_server_bundle_is_refused(self):
        server = write_server(self.tmp / "server")
        put(server, "config/tls.txt", PEM_HEADER + "\n")
        out = self.tmp / "out"
        code, report = self.build(self.payload(), out, server=server)
        self.assert_refused(code, report, "secret")
        self.assertFalse(out.exists())

    def test_server_without_its_env_template_is_refused(self):
        self.assertEqual(BR.SERVER_REQUIRED_FILES, ("docker-compose.yml", "install-helen-server.sh", ".env.example"))
        server = write_server(self.tmp / "server")
        (server / ".env.example").unlink()
        out = self.tmp / "out"
        code, report = self.build(self.payload(), out, server=server)
        self.assert_refused(code, report, "layout")
        self.assertIn(".env.example", report["error"]["message"])
        self.assertFalse(out.exists())
        self.assertTrue((support.REPO_ROOT / "server" / ".env.example").is_file())

    def test_a_folder_that_cannot_be_listed_stops_the_build(self):
        """os.walk skips a folder it cannot list unless onerror raises; the build must fail closed
        instead of shipping a release with that folder's files silently missing."""
        payload = self.payload()
        blocked = payload / "ui" / "assets"
        real_scandir = os.scandir

        def scandir(path="."):
            if Path(os.fsdecode(path)) == blocked:
                raise PermissionError(13, "Permission denied", os.fsdecode(path))
            return real_scandir(path)

        out = self.tmp / "out"
        with mock.patch.object(BR.os, "scandir", side_effect=scandir):
            with self.assertRaises(BR.IOFailure) as caught:
                BR.collect_tree(payload, "payload")
            code, report = self.build(payload, out)
        self.assertIn("cannot list a payload folder", str(caught.exception))
        self.assertIn(str(blocked), str(caught.exception))
        self.assertIsInstance(caught.exception.__cause__, PermissionError)
        self.assertEqual(code, BR.EXIT_ERROR, report)
        self.assertEqual(report["error"]["code"], "io")
        self.assertIn("cannot list", report["error"]["message"])
        self.assertFalse(out.exists())
        # Without the blocked folder the same payload builds.
        code, report = self.build(payload, self.tmp / "out-ok")
        self.assertEqual(code, 0, report)

    def test_public_pem_blocks_are_allowed(self):
        path = put(self.tmp, "cert.txt", DASHES + "BEGIN CERTIFICATE" + DASHES + "\n" +
                   DASHES + "BEGIN PUBLIC KEY" + DASHES + "\n")
        self.assertFalse(BR.holds_private_key(path))
        cut = put(self.tmp, "cut.txt", DASHES + "BEGIN " + KEY_WORDS[:-1] + DASHES + "\n")
        self.assertFalse(BR.holds_private_key(cut))

    def test_private_key_found_across_every_chunk_boundary(self):
        header = PEM_HEADER.encode("ascii")
        for chunk in (7, 16, 31, 64):
            with mock.patch.object(BR, "CHUNK_BYTES", chunk):
                for offset in range(0, 2 * chunk + 1):
                    path = put(self.tmp, "k.bin", b"x" * offset + header + b"\n")
                    with self.subTest(chunk=chunk, offset=offset):
                        self.assertTrue(BR.holds_private_key(path))

    def test_private_key_found_across_the_real_chunk_boundary(self):
        header = PEM_HEADER.encode("ascii")
        for back in (1, len(header) // 2, len(header) - 1):
            path = put(self.tmp, "big.bin", b"\0" * (BR.CHUNK_BYTES - back) + header + b"\0" * 32)
            with self.subTest(back=back):
                self.assertTrue(BR.holds_private_key(path))
        self.assertGreaterEqual(BR._PRIVATE_KEY_OVERLAP, len(private_key_headers()[-1]))

    def test_secret_named_file_is_dropped_before_its_content_is_read(self):
        payload = self.payload()
        put(payload, "launcher/.env", PEM_HEADER + "\n")
        code, report = self.build(payload, self.tmp / "out")
        self.assertEqual(code, 0, report)
        self.assertFalse((Path(report["stageDir"]) / "launcher" / ".env").exists())

    def test_linked_folder_inside_payload_is_refused(self):
        payload = self.payload()
        outside = self.tmp / "outside"
        put(outside, "leak.txt", "outside the payload\n")
        link = payload / "launcher" / "linked"
        make_dir_link(outside, link)
        self.addCleanup(remove_link, link)
        out = self.tmp / "out"
        code, report = self.build(payload, out)
        self.assert_refused(code, report, "unsafe-input")
        self.assertIn("link or junction", report["error"]["message"])
        self.assertFalse(out.exists())

    def test_linked_payload_root_is_refused(self):
        real = self.payload("real")
        link = self.tmp / "payload-link"
        make_dir_link(real, link)
        self.addCleanup(remove_link, link)
        code, report = self.build(link, self.tmp / "out")
        self.assert_refused(code, report, "unsafe-input")

    def test_linked_out_folder_is_refused(self):
        target = self.tmp / "elsewhere"
        target.mkdir()
        link = self.tmp / "out-link"
        make_dir_link(target, link)
        self.addCleanup(remove_link, link)
        code, report = self.build(self.payload(), link)
        self.assert_refused(code, report, "unsafe-target")
        self.assertEqual(list(target.iterdir()), [])

    def test_linked_file_inside_payload_is_refused(self):
        payload = self.payload()
        link = payload / "launcher" / "linked.txt"
        try:
            os.symlink(payload / "launcher" / "mcp_server.py", link)
            patch = contextlib.nullcontext()
        except OSError:  # Windows without the symlink privilege: report the file as a link instead
            put(payload, "launcher/linked.txt", "x\n")
            real_is_link = BR._is_link
            patch = mock.patch.object(BR, "_is_link", side_effect=lambda p: Path(p).name == "linked.txt"
                                      or real_is_link(p))
        with patch:
            code, report = self.build(payload, self.tmp / "out")
        self.assert_refused(code, report, "unsafe-input")
        self.assertIn("linked.txt", report["error"]["message"])

    def test_a_linked_file_or_folder_with_a_secret_looking_name_is_refused_by_hash(self):
        # The link check runs before the name is classified, so its refusal must redact the name.
        for name, rel in ((f"{TERM}-signing.pfx", "launcher/{}"), (f".env.{TERM}", "launcher/{}"),
                          (f".env.{TERM}", "ui/{}/inner.txt"), ("id_rsa", "launcher/{}")):
            with self.subTest(name=name):
                payload = write_payload(self.tmp / f"p{len(list(self.tmp.iterdir()))}")
                put(payload, rel.format(name), "x\n")
                real_is_link = BR._is_link
                patch = mock.patch.object(BR, "_is_link", side_effect=lambda p, n=name: Path(p).name == n
                                          or real_is_link(p))
                for extra in ((), ("--json",)):
                    out = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
                    with patch:
                        code, stdout, stderr = run_main("build", "--input", payload, "--out", out, *extra)
                    self.assertEqual(code, BR.EXIT_REFUSED, stdout + stderr)
                    self.assertIn("is a link", stdout + stderr)
                    self.assertIn("path SHA-256", stdout + stderr)
                    for text in (stdout, stderr):
                        self.assertNotIn(TERM, text)
                        self.assertNotIn(name, text)
                    self.assertFalse(out.exists())

    def test_shown_name_hashes_only_secret_looking_names(self):
        self.assertEqual(BR.shown_name("launcher/readme.txt"), "'launcher/readme.txt'")
        for name in ("launcher/id_rsa", "a/.env.prod", "x.pfx", "deploy.key ", "id_ed25519:stream", "a\\b.p12"):
            with self.subTest(name=name):
                shown = BR.shown_name(name)
                self.assertNotIn(name, shown)
                self.assertIn(BR.path_digest(name.replace("\\", "/")), shown)

    def test_is_link_sees_symlinks_and_reparse_points(self):
        fake_link = os.stat_result((stat.S_IFLNK | 0o777,) + (0,) * 9)
        with mock.patch.object(BR.os, "lstat", return_value=fake_link):
            self.assertTrue(BR._is_link(self.tmp / "anything"))
        self.assertFalse(BR._is_link(put(self.tmp, "plain.txt", "x")))
        self.assertFalse(BR._is_link(self.tmp / "missing"))
        target = self.tmp / "t"
        target.mkdir()
        link = self.tmp / "j"
        make_dir_link(target, link)
        self.addCleanup(remove_link, link)
        self.assertTrue(BR._is_link(link))


# ---------------------------------------------------------------------------
# --input-archive: digest first, then zip-slip checks
# ---------------------------------------------------------------------------

class InputArchiveTests(TempCase):
    def archive_build(self, archive: Path, digest: str, out: Path, *extra: object) -> tuple[int, dict]:
        return run_json("build", "--input-archive", archive, "--input-sha256", digest, "--out", out, *extra)

    def test_archive_build_matches_folder_build_byte_for_byte(self):
        payload = self.payload()
        archive = self.tmp / "payload.zip"
        digest = zip_folder(payload, archive)
        code, from_zip = self.archive_build(archive, digest, self.tmp / "out-zip")
        self.assertEqual(code, 0, from_zip)
        self.assertEqual(from_zip["payload"], "archive")
        code, from_dir = self.build(payload, self.tmp / "out-dir")
        self.assertEqual(code, 0, from_dir)
        zip_dist, dir_dist = Path(from_zip["distDir"]), Path(from_dir["distDir"])
        self.assertEqual(sorted(p.name for p in zip_dist.iterdir()), sorted(p.name for p in dir_dist.iterdir()))
        for path in zip_dist.iterdir():
            self.assertEqual(path.read_bytes(), (dir_dist / path.name).read_bytes(), path.name)

    def test_wrong_digest_is_refused_before_unpacking(self):
        archive = self.tmp / "payload.zip"
        zip_folder(self.payload(), archive)
        out = self.tmp / "out"
        code, report = self.archive_build(archive, hashlib.sha256(b"other").hexdigest(), out)
        self.assert_refused(code, report, "checksum")
        self.assertFalse(out.exists())

    def test_malformed_and_filler_digests_are_refused(self):
        archive = self.tmp / "payload.zip"
        zip_folder(self.payload(), archive)
        for digest in ("abc", "0" * 64, hashlib.sha256(b"").hexdigest(), "G" * 64):
            with self.subTest(digest=digest):
                code, report = self.archive_build(archive, digest, self.tmp / "out")
                self.assert_refused(code, report, "checksum")

    def test_zip_slip_and_unsafe_entries_are_refused(self):
        payload = self.payload()
        cases = {
            "parent": "../evil.txt",
            "nested parent": "launcher/../../evil.txt",
            "backslash parent": "launcher\\..\\..\\evil.txt",
            "absolute": "/evil.txt",
            "drive": DRIVE + "/evil.txt",
            "reserved": "launcher/con.txt",
        }
        for label, name in cases.items():
            with self.subTest(case=label):
                archive = self.tmp / f"slip-{len(list(self.tmp.iterdir()))}.zip"
                digest = zip_folder(payload, archive, {name: b"escaped\n"})
                out = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
                code, report = self.archive_build(archive, digest, out)
                self.assert_refused(code, report, "unsafe-input")
                self.assertFalse(out.exists())
        self.assertEqual(list(self.tmp.rglob("evil.txt")), [])

    def test_symlink_entry_is_refused(self):
        payload = self.payload()
        archive = self.tmp / "link.zip"
        zip_folder(payload, archive)
        with zipfile.ZipFile(archive, "a") as zf:
            info = zipfile.ZipInfo("launcher/link")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "../../outside")
        code, report = self.archive_build(archive, sha256(archive), self.tmp / "out")
        self.assert_refused(code, report, "unsafe-input")
        self.assertIn("symbolic link", report["error"]["message"])

    def test_case_duplicate_entries_are_refused(self):
        archive = self.tmp / "dup.zip"
        digest = zip_folder(self.payload(), archive, {"launcher/Readme.txt": b"a", "launcher/README.TXT": b"b"})
        code, report = self.archive_build(archive, digest, self.tmp / "out")
        self.assert_refused(code, report, "unsafe-input")

    def test_refusals_never_name_a_secret_looking_entry(self):
        # The build stops on each archive, but the refusal must name the entry only by its hash.
        secret = f"launcher/{TERM}-deploy.pfx"
        payload = self.payload()
        dup = self.tmp / "dup-secret.zip"
        zip_folder(payload, dup, {secret: b"a", secret.upper(): b"b"})
        enc = self.tmp / "enc-secret.zip"
        zip_folder(payload, enc)
        with zipfile.ZipFile(enc, "a") as zf:
            zf.writestr(secret, b"ciphertext stand-in")
        # zipfile cannot write an encrypted entry, so set the flag bit in its central directory record.
        data = bytearray(enc.read_bytes())
        record = data.index(b"PK\x01\x02")
        while bytes(data[record + 46:record + 46 + len(secret)]) != secret.encode():
            record = data.index(b"PK\x01\x02", record + 4)
        data[record + 8] |= 0x1
        enc.write_bytes(bytes(data))
        with zipfile.ZipFile(enc) as zf:
            self.assertTrue(zf.getinfo(secret).flag_bits & 0x1)
        link = self.tmp / "link-secret.zip"
        zip_folder(payload, link)
        with zipfile.ZipFile(link, "a") as zf:
            info = zipfile.ZipInfo(f"launcher/{TERM}.key")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "../../outside")
        reserved = self.tmp / "reserved-secret.zip"
        zip_folder(payload, reserved, {f"launcher/.env.{TERM} ": b"x"})
        cases = {"duplicate": (dup, "duplicate entry"), "encrypted": (enc, "is encrypted"),
                 "symlink": (link, "symbolic link"), "reserved name": (reserved, "reserved Windows name")}
        for label, (archive, fragment) in cases.items():
            for extra in ((), ("--json",)):
                with self.subTest(case=label, json=bool(extra)):
                    out = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
                    code, stdout, stderr = run_main("build", "--input-archive", archive, "--input-sha256",
                                                    sha256(archive), "--out", out, *extra)
                    self.assertEqual(code, BR.EXIT_REFUSED, stdout + stderr)
                    self.assertIn(fragment, stdout + stderr)
                    self.assertIn("path SHA-256", stdout + stderr)
                    for text in (stdout, stderr):
                        self.assertNotIn(TERM, text.lower())
                        self.assertNotIn("id_rsa", text.lower())
                    self.assertFalse(out.exists())

    def test_file_and_folder_with_one_name_are_refused(self):
        archive = self.tmp / "clash.zip"
        digest = zip_folder(self.payload(), archive, {"launcher/x": b"a", "launcher/x/y.txt": b"b"})
        code, report = self.archive_build(archive, digest, self.tmp / "out")
        self.assert_refused(code, report, "unsafe-input")

    def test_option_combinations_are_usage_errors(self):
        archive = self.tmp / "payload.zip"
        digest = zip_folder(self.payload(), archive)
        code, report = run_json("build", "--input-archive", archive, "--out", self.tmp / "o1")
        self.assertEqual((code, report["error"]["code"]), (BR.EXIT_ERROR, "usage"))
        code, report = run_json("build", "--input", self.tmp / "payload", "--input-archive", archive,
                                "--input-sha256", digest, "--out", self.tmp / "o2")
        self.assertEqual((code, report["error"]["code"]), (BR.EXIT_ERROR, "usage"))
        code, report = run_json("build", "--input-archive", self.tmp / "missing.zip", "--input-sha256", digest,
                                "--out", self.tmp / "o3")
        self.assertEqual((code, report["error"]["code"]), (BR.EXIT_ERROR, "io"))


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------

class DeterminismTests(TempCase):
    def test_two_builds_are_byte_identical_despite_different_mtimes(self):
        first = self.payload("a")
        second = self.tmp / "b"
        shutil.copytree(first, second)
        server_a = write_server(self.tmp / "server-a")
        server_b = self.tmp / "server-b"
        shutil.copytree(server_a, server_b)
        stamp = time.time()
        for index, path in enumerate(sorted(list(second.rglob("*")) + list(server_b.rglob("*")))):
            os.utime(path, (stamp - 86400 * (index + 3), stamp - 86400 * (index + 3)))
        code, one = self.build(first, self.tmp / "out-1", server=server_a)
        self.assertEqual(code, 0, one)
        code, two = self.build(second, self.tmp / "out-2", server=server_b)
        self.assertEqual(code, 0, two)
        dist_one, dist_two = Path(one["distDir"]), Path(two["distDir"])
        names = sorted(p.name for p in dist_one.iterdir())
        self.assertEqual(names, sorted(p.name for p in dist_two.iterdir()))
        expected = sorted([BR.MODULE_ARCHIVE.format(id=m, version=RELEASE) for m in MODULE_IDS]
                          + [BR.SERVER_ARCHIVE.format(version=RELEASE), BR.MANIFEST_NAME, BR.SUMS_NAME])
        self.assertEqual(names, expected)
        for name in names:
            self.assertEqual((dist_one / name).read_bytes(), (dist_two / name).read_bytes(), name)

    def test_module_zip_entries_are_normalised(self):
        dist = self.built_dist()
        for module_id in MODULE_IDS:
            with zipfile.ZipFile(dist / BR.MODULE_ARCHIVE.format(id=module_id, version=RELEASE)) as zf:
                infos = zf.infolist()
                self.assertEqual(zf.comment, b"")
            names = [i.filename for i in infos]
            self.assertEqual(names, sorted(names), module_id)
            self.assertIn("module.json", names)
            self.assertIn("scripts/run.sh", names)
            for info in infos:
                with self.subTest(module=module_id, entry=info.filename):
                    self.assertEqual(info.date_time, DEFAULT_ZIP_TIME)
                    self.assertEqual(info.create_system, 3)
                    self.assertEqual(info.extra, b"")
                    mode = info.external_attr >> 16
                    if info.filename.endswith("/"):
                        self.assertEqual(mode, stat.S_IFDIR | 0o755)
                    elif info.filename.endswith(".sh"):
                        self.assertEqual(mode, stat.S_IFREG | 0o755)
                        self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
                    else:
                        self.assertEqual(mode, stat.S_IFREG | 0o644)
                        self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(dist / BR.MODULE_ARCHIVE.format(id=MODULE_IDS[0], version=RELEASE)) as zf:
            self.assertIn("data/", zf.namelist())

    def test_server_tarball_members_and_gzip_header_are_normalised(self):
        dist = self.built_dist()
        path = dist / BR.SERVER_ARCHIVE.format(version=RELEASE)
        raw = path.read_bytes()
        self.assertEqual(raw[:3], b"\x1f\x8b\x08")
        self.assertEqual(raw[3] & 0x08, 0, "gzip header must not hold a file name")
        self.assertEqual(struct.unpack("<I", raw[4:8])[0], BR.DEFAULT_SOURCE_DATE_EPOCH)
        prefix = BR.SERVER_PREFIX.format(version=RELEASE)
        with tarfile.open(path, "r:gz") as tar:
            members = tar.getmembers()
        names = [m.name for m in members]
        self.assertEqual(names, sorted(names))
        self.assertEqual(names[0], prefix)
        for member in members:
            with self.subTest(member=member.name):
                self.assertTrue(member.name == prefix or member.name.startswith(prefix + "/"))
                self.assertEqual(member.mtime, BR.DEFAULT_SOURCE_DATE_EPOCH)
                self.assertEqual((member.uid, member.gid, member.uname, member.gname), (0, 0, "", ""))
                self.assertTrue(member.isreg() or member.isdir())
                self.assertEqual(member.mode, 0o755 if member.isdir() or member.name.endswith(".sh") else 0o644)

    def test_server_tarball_extracts_safely(self):
        dist = self.built_dist()
        dest = self.tmp / "unpacked"
        with tarfile.open(dist / BR.SERVER_ARCHIVE.format(version=RELEASE), "r:gz") as tar:
            tar.extractall(dest, filter="data")
        self.assertTrue((dest / BR.SERVER_PREFIX.format(version=RELEASE) / "README.md").is_file())

    def test_source_date_epoch_sets_every_timestamp(self):
        epoch = 1700000000
        code, report = self.build(self.payload(), self.tmp / "out", env={"SOURCE_DATE_EPOCH": str(epoch)})
        self.assertEqual(code, 0, report)
        self.assertEqual(report["sourceDateEpoch"], epoch)
        dist = Path(report["distDir"])
        with zipfile.ZipFile(dist / BR.MODULE_ARCHIVE.format(id=MODULE_IDS[0], version=RELEASE)) as zf:
            self.assertEqual({i.date_time for i in zf.infolist()}, {time.gmtime(epoch)[:6]})
        with tarfile.open(dist / BR.SERVER_ARCHIVE.format(version=RELEASE), "r:gz") as tar:
            self.assertEqual({m.mtime for m in tar.getmembers()}, {epoch})
        code, flag = self.build(self.tmp / "payload", self.tmp / "out-flag", "--source-date-epoch", epoch)
        self.assertEqual(code, 0, flag)
        for path in dist.iterdir():
            self.assertEqual(path.read_bytes(), (Path(flag["distDir"]) / path.name).read_bytes(), path.name)

    def test_bad_source_date_epoch_is_a_usage_error(self):
        payload = self.payload()
        for env, extra in (({"SOURCE_DATE_EPOCH": "soon"}, ()), ({}, ("--source-date-epoch", "-5")),
                           ({}, ("--source-date-epoch", str(BR.MAX_SOURCE_DATE_EPOCH + 1)))):
            with self.subTest(env=env, extra=extra):
                code, report = self.build(payload, self.tmp / "out", *extra, env=env)
                self.assertEqual((code, report["error"]["code"]), (BR.EXIT_ERROR, "usage"))
        self.assertFalse((self.tmp / "out").exists())

    def test_bad_source_date_epoch_does_not_affect_verify(self):
        dist = self.built_dist()
        code, report = run_json("verify", "--dist", dist, env={"SOURCE_DATE_EPOCH": "soon"})
        self.assertEqual(code, 0, report)

    def test_module_archives_pass_the_module_manager(self):
        dist = self.built_dist()
        catalog = MM.load_catalog(dist / BR.MANIFEST_NAME)
        self.assertEqual(list(catalog.modules), MODULE_IDS)
        for module_id in MODULE_IDS:
            path = dist / BR.MODULE_ARCHIVE.format(id=module_id, version=RELEASE)
            spec = catalog.modules[module_id]
            self.assertEqual(spec.digest_note, "pinned")
            self.assertEqual(spec.sha256, sha256(path))
            MM.verify_archive(path, spec.sha256)
            plan = MM.inspect_archive(path)
            self.assertEqual(plan.files, 3)


# ---------------------------------------------------------------------------
# dist/manifest.json and the --release gate
# ---------------------------------------------------------------------------

class ManifestAndReleaseTests(TempCase):
    def smoke_payload(self, name: str = "smoke") -> Path:
        dest = self.tmp / name
        code, report = run_json("smoke-payload", "--dest", dest)
        self.assertEqual(code, 0, report)
        return dest

    def test_dist_manifest_holds_archive_digests_and_nothing_else_changes(self):
        dist = self.built_dist()
        built = json.loads((dist / BR.MANIFEST_NAME).read_text(encoding="utf-8"))
        original = manifest_doc()
        for item, source in zip(built["wave2OptionalModules"], original["wave2OptionalModules"]):
            self.assertEqual(item["sha256"], sha256(dist / BR.MODULE_ARCHIVE.format(id=item["id"], version=RELEASE)))
            source["sha256"] = item["sha256"]
        self.assertEqual(built, original)
        self.assertEqual((dist / BR.MANIFEST_NAME).read_bytes(), BR.manifest_bytes(built))
        proc = support.run_python(VALIDATOR_SCRIPT, dist / BR.MANIFEST_NAME, env=support.clean_env())
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_default_build_reports_remaining_placeholders(self):
        code, report = self.build(self.payload(), self.tmp / "out")
        self.assertEqual(code, 0, report)
        placeholders = report["manifest"]["placeholders"]
        self.assertTrue(placeholders)
        self.assertFalse([p for p in placeholders if "wave2OptionalModules" in p], placeholders)

    def test_release_refuses_a_manifest_with_placeholders(self):
        out = self.tmp / "out"
        code, report = self.build(self.payload(), out, "--release", manifest=EXAMPLE)
        self.assert_refused(code, report, "manifest")
        self.assertIn("--strict-release", report["error"]["message"])
        self.assertIn("--pins-file", report["error"]["message"])
        self.assertFalse(out.exists())

    def test_release_build_passes_strict_validation(self):
        manifest = write_json(self.tmp / "manifest.json", pinned_manifest())
        code, report = self.build(self.payload(), self.tmp / "out", "--release", "--expect-version", RELEASE,
                                  manifest=manifest)
        self.assertEqual(code, 0, report)
        self.assertTrue(report["release"])
        self.assertEqual(report["manifest"]["placeholders"], [])
        proc = support.run_python(VALIDATOR_SCRIPT, "--strict-release", report["manifest"]["path"],
                                  env=support.clean_env())
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_release_refuses_the_smoke_payload(self):
        manifest = write_json(self.tmp / "manifest.json", pinned_manifest())
        out = self.tmp / "out"
        code, report = self.build(self.smoke_payload(), out, "--release", manifest=manifest)
        self.assert_refused(code, report, "smoke-payload")
        self.assertIn(BR.SMOKE_MARKER, report["error"]["message"])
        self.assertFalse(out.exists())

    def test_release_refuses_stand_ins_even_without_the_marker(self):
        manifest = write_json(self.tmp / "manifest.json", pinned_manifest())
        smoke = self.smoke_payload()
        (smoke / BR.SMOKE_MARKER).unlink()
        code, report = self.build(smoke, self.tmp / "out", "--release", manifest=manifest)
        self.assert_refused(code, report, "smoke-payload")
        self.assertIn("runtime/python/python.exe", report["error"]["message"])

    def test_release_refuses_an_empty_required_file(self):
        manifest = write_json(self.tmp / "manifest.json", pinned_manifest())
        payload = self.payload()
        (payload / "runtime" / "python" / "python.exe").write_bytes(b"")
        code, report = self.build(payload, self.tmp / "out", "--release", manifest=manifest)
        self.assert_refused(code, report, "smoke-payload")

    def test_smoke_payload_builds_without_release_and_says_so(self):
        code, report = self.build(self.smoke_payload(), self.tmp / "out")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["payload"], "smoke")
        self.assertTrue(any("smoke-test payload" in w for w in report["warnings"]))
        self.assertFalse((Path(report["stageDir"]) / BR.SMOKE_MARKER).exists())

    def test_smoke_payload_command_writes_every_required_file(self):
        smoke = self.smoke_payload()
        self.assertTrue((smoke / BR.SMOKE_MARKER).is_file())
        for rel in LAYOUT.required_files:
            text = smoke.joinpath(*rel.split("/")).read_text(encoding="utf-8")
            self.assertIn(BR.SMOKE_STANDIN_TAG, text)
        for folder in LAYOUT.stage_dirs:
            self.assertTrue(any(smoke.joinpath(*folder.split("/")).iterdir()), folder)
        code, report = run_json("smoke-payload", "--dest", smoke)
        self.assert_refused(code, report, "unsafe-target")

    def test_expect_version_mismatch_is_refused(self):
        code, report = self.build(self.payload(), self.tmp / "out", "--expect-version", "9.9.9")
        self.assert_refused(code, report, "manifest")

    def test_pinned_module_digest_must_match_the_built_archive(self):
        payload = self.payload()
        code, first = self.build(payload, self.tmp / "out-1")
        self.assertEqual(code, 0, first)
        digests = {m["id"]: m["sha256"] for m in first["modules"]}
        doc = manifest_doc()
        for item in doc["wave2OptionalModules"]:
            item["sha256"] = digests[item["id"]]
        code, report = self.build(payload, self.tmp / "out-2", manifest=write_json(self.tmp / "good.json", doc))
        self.assertEqual(code, 0, report)
        doc["wave2OptionalModules"][0]["sha256"] = hashlib.sha256(b"something else").hexdigest()
        out = self.tmp / "out-3"
        code, report = self.build(payload, out, manifest=write_json(self.tmp / "bad.json", doc))
        self.assert_refused(code, report, "manifest")
        self.assertFalse(out.exists())

    def test_invalid_manifest_is_refused(self):
        doc = manifest_doc()
        doc["wave2OptionalModules"][0]["id"] = "Bad Id"
        code, report = self.build(self.payload(), self.tmp / "out", manifest=write_json(self.tmp / "m.json", doc))
        self.assert_refused(code, report, "manifest")


# ---------------------------------------------------------------------------
# --vendor-baseline: hash-bound exemptions for the stock embedded runtime
# ---------------------------------------------------------------------------

STOCK_DRIVE = "D" + ":" + "\\" + "a" + "\\" + "1" + "\\" + "b" + "\\" + "bin"
STOCK_UUID = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
STOCK_DLL = b"MZ\x00\x01" + STOCK_DRIVE.encode("ascii") + b"\x00\x00" + STOCK_UUID.encode("ascii") + b"\x00\x02"


class VendorBaselineBuildTests(TempCase):
    def stock_payload(self) -> tuple[Path, str]:
        payload = self.payload()
        put(payload, "runtime/python/stock.dll", STOCK_DLL)
        return payload, BR.runtime_tree_digest(payload / "runtime" / "python")

    def baseline(self, allowed: list[str] | None = None, name: str = "baseline.json") -> Path:
        doc = {"schema": SCAN.VENDOR_BASELINE_SCHEMA, "vendor": "Example Vendor", "version": "3.14.6",
               "sourceUrl": "https://downloads.example.org/python-3.14.6-embed-amd64.zip",
               "sourceSha256": hashlib.sha256(b"source archive").hexdigest(), "root": "runtime/python",
               "files": {"stock.dll": {"sha256": hashlib.sha256(STOCK_DLL).hexdigest(),
                                       "allowedRules": allowed if allowed is not None
                                       else ["dev-drive-path", "private-uuid"]}}}
        return write_json(self.tmp / name, doc)

    def manifest(self, runtime: str, baseline_sha256: str | None, name: str = "manifest.json") -> Path:
        doc = pinned_manifest()
        doc["runtime"]["embeddedPython"] = {"version": "3.14.6", "sha256": runtime}
        if baseline_sha256 is not None:
            doc["runtime"]["embeddedPython"]["baselineSha256"] = baseline_sha256
        return write_json(self.tmp / name, doc)

    def test_stock_runtime_without_a_baseline_is_refused(self):
        payload, runtime = self.stock_payload()
        code, report = self.build(payload, self.tmp / "out", manifest=self.manifest(runtime, None))
        self.assert_refused(code, report, "privacy-leak")

    def test_pinned_matching_baseline_builds_with_audited_downgrades(self):
        payload, runtime = self.stock_payload()
        baseline = self.baseline()
        manifest = self.manifest(runtime, sha256(baseline))
        code, report = self.build(payload, self.tmp / "out", "--vendor-baseline", baseline, manifest=manifest)
        self.assertEqual(code, 0, report)
        vendor = report["privacyScan"]["vendorBaseline"]
        self.assertTrue(vendor["pinned"])
        self.assertEqual(vendor["baselineSha256"], sha256(baseline))
        self.assertEqual((vendor["files_matched"], vendor["files_mismatched"]), (1, 0))
        self.assertEqual(set(vendor["downgraded"]), {"dev-drive-path", "private-uuid"})
        self.assertEqual(vendor["downgraded_total"], sum(vendor["downgraded"].values()))
        built = json.loads((Path(report["distDir"]) / BR.MANIFEST_NAME).read_text(encoding="utf-8"))
        self.assertEqual(built["runtime"]["embeddedPython"]["baselineSha256"], sha256(baseline))
        code, stdout, _ = run_main("build", "--input", payload, "--out", self.tmp / "out-text", "--vendor-baseline",
                                   baseline, "--manifest", manifest)
        self.assertEqual(code, 0, stdout)
        self.assertIn("vendor_baseline_downgraded", stdout)

    def test_baseline_pin_mismatch_fails_closed(self):
        payload, runtime = self.stock_payload()
        baseline = self.baseline()
        wrong = hashlib.sha256(b"another baseline").hexdigest()
        out = self.tmp / "out"
        code, report = self.build(payload, out, "--vendor-baseline", baseline, manifest=self.manifest(runtime, wrong))
        self.assert_refused(code, report, "pins")
        self.assertIn("baselineSha256", report["error"]["message"])
        self.assert_out_clean(out)

    def test_baseline_is_used_only_after_the_runtime_pin_matches(self):
        payload, _ = self.stock_payload()
        baseline = self.baseline()
        # The runtime digest is still a placeholder: the baseline is never applied.
        code, report = self.build(payload, self.tmp / "out-placeholder", "--vendor-baseline", baseline,
                                  manifest=self.manifest("REPLACE_IN_CI", sha256(baseline)))
        self.assert_refused(code, report, "pins")
        self.assertIn("embeddedPython.sha256", report["error"]["message"])
        # A runtime pin that does not match the staged runtime is refused before any scan.
        other = hashlib.sha256(b"other runtime").hexdigest()
        code, report = self.build(payload, self.tmp / "out-other", "--vendor-baseline", baseline,
                                  manifest=self.manifest(other, sha256(baseline), "m2.json"))
        self.assert_refused(code, report, "pins")
        self.assertIn("tree hashes", report["error"]["message"])

    def test_baseline_cannot_exempt_rules_it_does_not_list(self):
        payload, runtime = self.stock_payload()
        baseline = self.baseline(["dev-drive-path"])
        code, report = self.build(payload, self.tmp / "out", "--vendor-baseline", baseline,
                                  manifest=self.manifest(runtime, sha256(baseline)))
        self.assert_refused(code, report, "privacy-leak")
        self.assertIn("private-uuid", report["error"]["message"])

    def test_invalid_baseline_is_refused(self):
        payload, runtime = self.stock_payload()
        for label, allowed in (("denylist", ["denylist"]), ("unscannable", ["unscannable"]),
                               ("banned-shell-file", ["banned-shell-file"])):
            with self.subTest(label):
                baseline = self.baseline(allowed, f"{label}.json")
                code, report = self.build(payload, self.tmp / f"out-{label}", "--vendor-baseline", baseline,
                                          manifest=self.manifest(runtime, sha256(baseline), f"{label}-m.json"))
                self.assert_refused(code, report, "vendor-baseline")
        code, report = self.build(payload, self.tmp / "out-missing", "--vendor-baseline", self.tmp / "none.json",
                                  manifest=self.manifest(runtime, None, "none-m.json"))
        self.assertEqual(code, BR.EXIT_ERROR, report)

    def test_release_refuses_an_unpinned_baseline(self):
        payload, runtime = self.stock_payload()
        code, report = self.build(payload, self.tmp / "out", "--release", "--vendor-baseline", self.baseline(),
                                  manifest=self.manifest(runtime, None))
        self.assert_refused(code, report, "pins")

    def test_pins_file_carries_the_baseline_pin(self):
        payload, runtime = self.stock_payload()
        baseline = self.baseline()
        python = {"version": "3.14.6", "sha256": runtime, "baselineSha256": sha256(baseline)}
        pins = write_json(self.tmp / "pins.json", release_pins(embeddedPython=python))
        code, report = self.build(payload, self.tmp / "out", "--pins-file", pins, "--vendor-baseline", baseline,
                                  manifest=EXAMPLE)
        self.assertEqual(code, 0, report)
        self.assertTrue(report["privacyScan"]["vendorBaseline"]["pinned"])
        wrong = dict(python, baselineSha256=hashlib.sha256(b"x").hexdigest())
        pins = write_json(self.tmp / "pins-wrong.json", release_pins(embeddedPython=wrong))
        code, report = self.build(payload, self.tmp / "out-wrong", "--pins-file", pins, "--vendor-baseline", baseline,
                                  manifest=EXAMPLE)
        self.assert_refused(code, report, "pins")
        bad = write_json(self.tmp / "pins-bad.json", release_pins(embeddedPython=dict(python, baselineSha256="xyz")))
        code, report = self.build(payload, self.tmp / "out-bad", "--pins-file", bad, manifest=EXAMPLE)
        self.assert_refused(code, report, "pins")

    def test_vendor_baseline_is_a_build_option_only(self):
        code, _, err = run_main("layout", "--vendor-baseline", self.baseline())
        self.assertEqual(code, BR.EXIT_ERROR, err)


# ---------------------------------------------------------------------------
# --pins-file: the authoritative values a v* tag build writes into dist/manifest.json
# ---------------------------------------------------------------------------

class ReleasePinsTests(TempCase):
    def pins(self, doc: dict | None = None, name: str = "pins.json") -> Path:
        return write_json(self.tmp / name, doc if doc is not None else release_pins())

    def test_tag_build_injects_pins_and_module_digests_then_passes_strict(self):
        pins_path = self.pins()
        example_before = EXAMPLE.read_bytes()
        code, report = self.build(self.payload(), self.tmp / "out", "--release", "--expect-version", RELEASE,
                                  "--pins-file", pins_path, manifest=EXAMPLE)
        self.assertEqual(code, 0, report)
        self.assertEqual(report["manifest"]["placeholders"], [])
        self.assertEqual(report["manifest"]["pins"], {"sha256": sha256(pins_path)})
        built = json.loads(Path(report["manifest"]["path"]).read_text(encoding="utf-8"))
        pins = release_pins()
        self.assertEqual({c["id"]: c["pinnedCommit"] for c in built["wave1Core"]["components"]},
                         pins["pinnedCommits"])
        self.assertEqual(built["runtime"]["embeddedPython"], pins["embeddedPython"])
        # The release manifest keeps the Suite subfolder default, clear of a standalone Launcher install.
        self.assertEqual(built["runtime"]["windowsInstallRoot"], "%LOCALAPPDATA%\\Helen\\Suite")
        for item, module in zip(built["wave2OptionalModules"], report["modules"]):
            self.assertEqual(item["sha256"], module["sha256"])
        proc = support.run_python(VALIDATOR_SCRIPT, "--strict-release", report["manifest"]["path"],
                                  env=support.clean_env())
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(report["runtime"], {"treeSha256": pins["embeddedPython"]["sha256"]})
        self.assertEqual(EXAMPLE.read_bytes(), example_before)  # the build never writes its input manifest

    def test_pinned_python_digest_must_be_the_staged_runtime(self):
        """The pins file alone is not trusted: its embeddedPython.sha256 must be the tree digest of the
        runtime/python folder this payload actually stages."""
        payload = self.payload()
        self.assertEqual(BR.runtime_tree_digest(payload / "runtime" / "python"), runtime_sha256())
        wrong = release_pins(embeddedPython={"version": "3.14.6", "sha256": hashlib.sha256(b"other").hexdigest()})
        for label, extra in (("release", ("--release",)), ("default", ())):
            with self.subTest(label):
                out = self.tmp / f"out-{label}"
                code, report = self.build(payload, out, *extra, "--pins-file", self.pins(wrong, f"{label}.json"),
                                          manifest=EXAMPLE)
                self.assert_refused(code, report, "pins")
                self.assertIn("staged runtime/python tree", report["error"]["message"])
                self.assertFalse(out.exists())
        # A runtime file swapped after the pins were cut is caught the same way.
        put(payload, "runtime/python/python314._pth", "python314.zip\n.\n")
        code, report = self.build(payload, self.tmp / "out-swapped", "--release", "--pins-file", self.pins(),
                                  manifest=EXAMPLE)
        self.assert_refused(code, report, "pins")
        # A manifest that pins the digest itself (no pins file) is held to the same rule.
        doc = pinned_manifest()
        doc["runtime"]["embeddedPython"]["sha256"] = hashlib.sha256(b"other").hexdigest()
        code, report = self.build(self.payload("p2"), self.tmp / "out-manifest", "--release",
                                  manifest=write_json(self.tmp / "m.json", doc))
        self.assert_refused(code, report, "pins")

    def test_default_build_with_pins_leaves_no_placeholder(self):
        code, report = self.build(self.payload(), self.tmp / "out", "--pins-file", self.pins(), manifest=EXAMPLE)
        self.assertEqual(code, 0, report)
        self.assertEqual(report["manifest"]["placeholders"], [])

    def test_malformed_pins_files_are_refused(self):
        good = release_pins()
        commits = dict(good["pinnedCommits"])
        first = next(iter(commits))
        cases = {
            "wrong schema": release_pins(schema="helen.installer.release-pins/0"),
            "unknown key": dict(good, extra=True),
            "missing key": {k: v for k, v in good.items() if k != "embeddedPython"},
            "short commit": release_pins(pinnedCommits=dict(commits, **{first: commits[first][:7]})),
            "filler commit": release_pins(pinnedCommits=dict(commits, **{first: "0" * 40})),
            "upper-case commit": release_pins(pinnedCommits=dict(commits, **{first: commits[first].upper()})),
            "python range": release_pins(embeddedPython={"version": "3.14.x", "sha256": "ab" * 32}),
            "python placeholder digest": release_pins(embeddedPython={"version": "3.14.6", "sha256": "REPLACE_IN_CI"}),
            "python filler digest": release_pins(embeddedPython={"version": "3.14.6", "sha256": "0" * 64}),
            "python extra key": release_pins(embeddedPython={"version": "3.14.6", "sha256": "ab" * 32, "x": 1}),
            "no commits": release_pins(pinnedCommits={}),
            "empty version": release_pins(version=""),
        }
        for label, doc in cases.items():
            with self.subTest(label):
                out = self.tmp / ("out-" + label.replace(" ", "-"))
                code, report = self.build(self.payload("p-" + label.replace(" ", "-")), out, "--pins-file",
                                          self.pins(doc, label.replace(" ", "-") + ".json"), manifest=EXAMPLE)
                self.assert_refused(code, report, "pins")
                self.assertFalse(out.exists())

    def test_non_strict_json_and_oversize_pins_are_refused(self):
        dupes = self.tmp / "dupes.json"
        dupes.write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")
        with self.assertRaises(BR.PinsError):
            BR.load_pins(dupes)
        big = self.tmp / "big.json"
        big.write_text(" " * (BR.MAX_PINS_BYTES + 1), encoding="utf-8")
        with self.assertRaises(BR.PinsError):
            BR.load_pins(big)
        code, report = self.build(self.payload(), self.tmp / "out", "--pins-file", self.tmp / "missing.json",
                                  manifest=EXAMPLE)
        self.assertEqual(code, BR.EXIT_ERROR, report)
        self.assertEqual(report["error"]["code"], "io")

    def test_pins_must_agree_with_the_manifest(self):
        example = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        pins = BR.load_pins(self.pins())
        commits = release_pins()["pinnedCommits"]
        first = next(iter(commits))
        wrong_version = BR.load_pins(self.pins(release_pins(version="9.9.9"), "v.json"))
        missing = BR.load_pins(self.pins(release_pins(pinnedCommits={k: v for k, v in commits.items() if k != first}),
                                         "m.json"))
        extra = BR.load_pins(self.pins(release_pins(pinnedCommits=dict(commits, **{"extra-part": "ab" * 20})), "e.json"))
        other_python = BR.load_pins(self.pins(release_pins(embeddedPython={"version": "3.13.1", "sha256": "cd" * 32}),
                                              "py.json"))
        pinned_other = copy.deepcopy(example)
        pinned_other["wave1Core"]["components"][0]["pinnedCommit"] = "ef" * 20
        exact_python = copy.deepcopy(example)
        exact_python["runtime"]["embeddedPython"]["version"] = "3.14.5"
        other_digest = copy.deepcopy(example)
        other_digest["runtime"]["embeddedPython"]["sha256"] = "cd" * 32
        cases = {
            "release version": (example, wrong_version, "release"),
            "missing component": (example, missing, "missing"),
            "unknown component": (example, extra, "extra-part"),
            "python outside the 3.14.x range": (example, other_python, "3.14.x"),
            "manifest pins another commit": (pinned_other, pins, "refused"),
            "manifest pins another exact python": (exact_python, pins, "3.14.5"),
            "manifest pins another python digest": (other_digest, pins, "sha256"),
        }
        for label, (doc, pin, fragment) in cases.items():
            with self.subTest(label):
                with self.assertRaises(BR.PinsError) as caught:
                    BR.apply_pins(doc, pin)
                self.assertIn(fragment, str(caught.exception))

    def test_short_manifest_commit_is_completed_by_a_matching_pin(self):
        example = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        pins = BR.load_pins(self.pins())
        first = example["wave1Core"]["components"][0]
        first["pinnedCommit"] = pins.commits[first["id"]][:7]
        applied = BR.apply_pins(example, pins)
        self.assertEqual(applied["wave1Core"]["components"][0]["pinnedCommit"], pins.commits[first["id"]])
        self.assertEqual(first["pinnedCommit"], pins.commits[first["id"]][:7])  # the input is not changed

    def test_pins_options_belong_to_build_only(self):
        for flag, value in (("--pins-file", self.pins()), ("--denylist", self.tmp / "x.txt")):
            with self.subTest(flag):
                code, _, stderr = run_main("verify", "--dist", self.tmp, flag, value)
                self.assertEqual(code, BR.EXIT_ERROR)
                self.assertIn(flag, stderr)
        code, _, stderr = run_main("layout", "--require-denylist")
        self.assertEqual(code, BR.EXIT_ERROR)
        self.assertIn("--require-denylist", stderr)


# ---------------------------------------------------------------------------
# --release: required programs are real Windows PE executables
# ---------------------------------------------------------------------------

class ExecutableCheckTests(TempCase):
    def check(self, data: bytes) -> dict:
        # A new file per call: rewriting one .exe path at once can collide with a real-time scanner
        # that still holds the previous image open (seen on Windows as EINVAL or access denied).
        self.programs = getattr(self, "programs", 0) + 1
        path = self.tmp / f"program-{self.programs}.exe"
        path.write_bytes(data)
        return BR.check_pe_executable(path, "program.exe")

    def test_valid_images_pass(self):
        self.assertEqual(self.check(pe_image()), {"machine": "x64", "subsystem": "windows-console", "bytes": 2048})
        self.assertEqual(self.check(pe_image(subsystem=2))["subsystem"], "windows-gui")
        self.assertEqual(self.check(pe_image(magic=0x10B))["machine"], "x64")
        # Code and execute flags together, with any other flags beside them.
        self.assertEqual(self.check(pe_image(section_flags=0xE0000020))["machine"], "x64")
        # A section that starts exactly where SizeOfHeaders ends is past the headers.
        self.assertEqual(self.check(pe_image(raw_pointer=0x400, size_of_headers=0x400))["machine"], "x64")

    def test_only_x64_programs_pass_because_setup_installs_only_on_x64(self):
        iss = ISS.read_text(encoding="utf-8-sig").splitlines()
        self.assertIn("ArchitecturesAllowed=x64compatible", iss)
        self.assertEqual(BR.PE_REQUIRED_MACHINE, 0x8664)
        for machine, name in ((0xAA64, "arm64"), (0x014C, "x86")):
            with self.subTest(name):
                with self.assertRaises(BR.ExecutableError) as caught:
                    self.check(pe_image(machine=machine, magic=0x10B if name == "x86" else 0x20B))
                self.assertIn(f"built for {name}", str(caught.exception))
                self.assertIn("x64compatible", str(caught.exception))

    def test_a_program_needs_a_code_section_with_real_code(self):
        cases = {
            "data section only": pe_image(section_flags=0x40000040),
            "code section of zero bytes": pe_image(code=b""),
            "code section past the data": pe_image(sections=2, raw_size=0x10, raw_pointer=0x7F0, code=b""),
        }
        for label, data in cases.items():
            with self.subTest(label):
                with self.assertRaises(BR.ExecutableError) as caught:
                    self.check(data)
                self.assertIn("code section", str(caught.exception))
        # A real code byte deep inside a long section still counts.
        late = bytearray(pe_image(raw_size=0x400, code=b"", total=4096))
        late[0x400 + 0x3FF] = 0xC3
        self.assertEqual(self.check(bytes(late))["machine"], "x64")

    def test_a_code_section_needs_both_flags_and_must_lie_past_the_headers(self):
        # Header bytes are never all zero (MZ, PE signature), so a section laid over them would
        # pass the non-zero test on its own. Each case must be refused.
        cases = {
            "execute flag only": pe_image(section_flags=0x20000000),
            "code flag only": pe_image(section_flags=0x00000020),
            "section over the DOS and PE headers": pe_image(raw_pointer=0, raw_size=0x200, code=b""),
            "section inside SizeOfHeaders": pe_image(raw_pointer=0x200, size_of_headers=0x400),
            "section over the section table, SizeOfHeaders zero": pe_image(raw_pointer=0x180, raw_size=0x40,
                                                                           size_of_headers=0, code=b""),
        }
        for label, data in cases.items():
            with self.subTest(label):
                with self.assertRaises(BR.ExecutableError) as caught:
                    self.check(data)
                self.assertIn("code section", str(caught.exception))
        # The same section past SizeOfHeaders passes, so only the position was refused above.
        self.assertEqual(self.check(pe_image(raw_pointer=0x600, size_of_headers=0x400))["machine"], "x64")

    def test_release_refuses_an_arm64_runtime(self):
        manifest = write_json(self.tmp / "manifest.json", pinned_manifest())
        payload = self.payload()
        put(payload, "runtime/python/python.exe", pe_image(machine=0xAA64))
        code, report = self.build(payload, self.tmp / "out", "--release", manifest=manifest)
        self.assert_refused(code, report, "executable")
        self.assertIn("arm64", report["error"]["message"])

    def test_stubs_and_non_programs_are_refused(self):
        image = pe_image()
        cases = {
            "text stand-in": (b"rem a launcher\r\n" * 100, "no MZ"),
            "MZ only": (b"MZ" + b"\0" * 62, "no PE header"),
            "PE offset past the end": (pe_image(e_lfanew=4000), "no PE header"),
            "PE header cut off by the end": (pe_image(e_lfanew=2040), "no PE header"),
            "MZ without PE signature": (pe_image(signature=b"XX\0\0"), "no PE signature"),
            "DLL": (pe_image(characteristics=0x2022), "DLL"),
            "object file": (pe_image(characteristics=0x0020), "not an executable image"),
            "unknown machine": (pe_image(machine=0x1234), "machine"),
            "ARM64 machine": (pe_image(machine=0xAA64), "x64"),
            "ROM optional header": (pe_image(magic=0x107), "neither PE32"),
            "native subsystem": (pe_image(subsystem=1), "subsystem"),
            "no sections": (pe_image(sections=0), "section table"),
            "no section data": (pe_image(raw_size=0), "stub"),
            "section past the end": (pe_image(raw_pointer=0x700), "past the end"),
            "too small": (pe_image(total=600, raw_pointer=0x200, raw_size=0x40), "stub"),
            "cut short": (image[:600], "past the end"),
            "truncated optional header": (image[:0x80 + 24 + 100], "truncated"),
        }
        for label, (data, fragment) in cases.items():
            with self.subTest(label):
                with self.assertRaises(BR.ExecutableError) as caught:
                    self.check(data)
                self.assertIn(fragment, str(caught.exception))

    def test_release_refuses_a_stub_launcher(self):
        manifest = write_json(self.tmp / "manifest.json", pinned_manifest())
        payload = self.payload()
        launcher = next(rel for rel in LAYOUT.required_files if rel.endswith(LAYOUT.launcher_exe))
        put(payload, launcher, b"MZ" + b"\0" * 2000)
        out = self.tmp / "out"
        code, report = self.build(payload, out, "--release", manifest=manifest)
        self.assert_refused(code, report, "executable")
        self.assertIn(launcher, report["error"]["message"])
        self.assertFalse(out.exists())

    def test_release_reports_each_checked_program(self):
        manifest = write_json(self.tmp / "manifest.json", pinned_manifest())
        code, report = self.build(self.payload(), self.tmp / "out", "--release", manifest=manifest)
        self.assertEqual(code, 0, report)
        programs = [rel for rel in LAYOUT.required_files if rel.endswith(".exe")]
        self.assertIn(f"launcher/{LAYOUT.launcher_exe}", programs)
        self.assertEqual(sorted(report["executables"]), sorted(programs))

    def test_default_build_does_not_require_programs(self):
        payload = self.payload()
        for rel in LAYOUT.required_files:
            if rel.endswith(".exe"):
                put(payload, rel, "not a program yet\n")
        code, report = self.build(payload, self.tmp / "out")
        self.assertEqual(code, 0, report)
        self.assertEqual(report["executables"], {})


# ---------------------------------------------------------------------------
# Privacy scan of the staged payload and server bundle
# ---------------------------------------------------------------------------

class PrivacyScanTests(TempCase):
    LEAK_IP = ".".join(["10", "20", "30", "40"])

    def assert_privacy_refused(self, code: int, report: dict, out: Path, *hidden: str) -> str:
        self.assert_refused(code, report, "privacy-leak")
        self.assertFalse(out.exists())
        message = report["error"]["message"]
        for text in hidden:
            self.assertNotIn(text.lower(), message.lower())
        self.assertEqual([p.name for p in out.parent.iterdir() if BR.WORK_INFIX in p.name or
                          p.name.endswith(BR.LOCK_SUFFIX)], [])
        return message

    def test_clean_build_reports_the_scan(self):
        code, report = self.build(self.payload(), self.tmp / "out")
        self.assertEqual(code, 0, report)
        scan = report["privacyScan"]
        stage_files = sum(1 for p in Path(report["stageDir"]).rglob("*") if p.is_file())
        self.assertGreaterEqual(scan["files"], stage_files + 4)  # the payload plus the server bundle
        self.assertEqual(scan["denylistEntries"], 0)

    def test_leak_in_a_payload_config_is_refused(self):
        payload = self.payload()
        put(payload, "ui/config.json", json.dumps({"api": "http://" + self.LEAK_IP + ":8080/"}) + "\n")
        out = self.tmp / "out"
        code, report = self.build(payload, out)
        message = self.assert_privacy_refused(code, report, out, self.LEAK_IP)
        self.assertIn("payload/ui/config.json", message)
        self.assertIn("[private-ip]", message)

    def test_leak_in_the_server_env_template_is_refused(self):
        server = write_server(self.tmp / "server")
        secret = "a8F3k2L9" + "q0Z7x6C5v4B1"
        (server / ".env.example").write_text("HELEN_API_TOKEN=" + secret + "\n", encoding="utf-8")
        out = self.tmp / "out"
        code, report = self.build(self.payload(), out, server=server)
        message = self.assert_privacy_refused(code, report, out, secret)
        self.assertIn("server/.env.example", message)
        self.assertIn("[secret]", message)

    def test_utf16_leak_inside_a_binary_is_refused(self):
        payload = self.payload()
        wide = (DRIVE + "\\" + "dev" + "\\" + "helen").encode("utf-16-le")
        put(payload, f"modules/{MODULE_IDS[0]}/lib/native.dll", pe_image()[:1024] + wide + b"\0" * 64)
        out = self.tmp / "out"
        code, report = self.build(payload, out)
        message = self.assert_privacy_refused(code, report, out, "dev\\helen")
        self.assertIn("[dev-drive-path]", message)

    def test_folders_a_repository_scan_skips_are_scanned_in_the_payload(self):
        payload = self.payload()
        put(payload, "ui/vendor/__pycache__/notes.txt", "ip " + self.LEAK_IP + "\n")
        out = self.tmp / "out"
        code, report = self.build(payload, out)
        if code == 0:  # the transient-folder filter dropped it before staging, which is also safe
            self.assertFalse(any("__pycache__" in p.as_posix() for p in Path(report["stageDir"]).rglob("*")))
        else:
            self.assert_privacy_refused(code, report, out, self.LEAK_IP)

    def test_denylist_terms_from_the_environment_and_files(self):
        payload = self.payload()
        put(payload, "ui/about.txt", "Built for " + TERM.title() + " Labs\n")
        out = self.tmp / "out"
        code, report = self.build(payload, out, env={BR.scanner().DENYLIST_ENV: TERM})
        self.assert_privacy_refused(code, report, out, TERM)
        listed = write_json(self.tmp / "list.json", {})  # placeholder path, replaced below
        listed.write_text(TERM + "\n", encoding="utf-8")
        code, report = self.build(payload, out, "--denylist", listed)
        self.assert_privacy_refused(code, report, out, TERM)
        code, report = self.build(payload, out)
        self.assertEqual(code, 0, report)

    def test_leaking_file_names_are_redacted_in_the_refusal(self):
        payload = self.payload()
        put(payload, f"ui/{TERM}-notes.txt", "fine\n")
        out = self.tmp / "out"
        code, report = self.build(payload, out, env={BR.scanner().DENYLIST_ENV: TERM})
        message = self.assert_privacy_refused(code, report, out, TERM)
        self.assertIn("[redacted-", message)

    def test_require_denylist_fails_closed(self):
        out = self.tmp / "out"
        payload = self.payload()
        for label, env in (("no source", {}), ("empty secret", {BR.scanner().DENYLIST_ENV: ""}),
                           ("comment-only secret", {BR.scanner().DENYLIST_ENV: "# none\n"})):
            with self.subTest(label):
                code, report = self.build(payload, out, "--require-denylist", env=env)
                self.assert_privacy_refused(code, report, out)
                self.assertIn("denylist", report["error"]["message"])
        code, report = self.build(payload, out, "--require-denylist", env={BR.scanner().DENYLIST_ENV: TERM})
        self.assertEqual(code, 0, report)
        self.assertEqual(report["privacyScan"]["denylistEntries"], 1)

    def test_manifest_with_a_leak_is_refused_before_it_is_written(self):
        doc = manifest_doc()
        doc["wave1Core"]["components"][0]["name"] = "Launcher by " + TERM
        out = self.tmp / "out"
        code, report = self.build(self.payload(), out, manifest=write_json(self.tmp / "m.json", doc),
                                  env={BR.scanner().DENYLIST_ENV: TERM})
        message = self.assert_privacy_refused(code, report, out, TERM)
        self.assertIn(BR.MANIFEST_NAME, message)


# ---------------------------------------------------------------------------
# Module manager limits, the build lock and private staging
# ---------------------------------------------------------------------------

class LimitsLockAndStagingTests(TempCase):
    def test_archive_limits_match_the_module_manager(self):
        limits = BR.module_limits()
        self.assertEqual((limits.archive_bytes, limits.unpacked_bytes, limits.entries),
                         (MM.MAX_ARCHIVE_BYTES, MM.MAX_UNPACKED_BYTES, MM.MAX_ENTRIES))
        self.assertEqual((limits.archive_bytes, limits.unpacked_bytes, limits.entries),
                         (1024 ** 3, 4 * 1024 ** 3, 20000))
        self.assertEqual(Path(BR.module_manager().__file__).resolve(), (support.WINDOWS_DIR / "module_manager.py").resolve())

    def test_module_archive_over_the_entry_limit_is_refused(self):
        out = self.tmp / "out"
        with mock.patch.object(BR.module_manager(), "MAX_ENTRIES", 2):
            code, report = self.build(self.payload(), out)
        self.assert_refused(code, report, "unsafe-input")
        self.assertIn("entries", report["error"]["message"])
        self.assertFalse(out.exists())

    def test_module_archive_over_the_unpacked_limit_is_refused(self):
        out = self.tmp / "out"
        with mock.patch.object(BR.module_manager(), "MAX_UNPACKED_BYTES", 8):
            code, report = self.build(self.payload(), out)
        self.assert_refused(code, report, "unsafe-input")
        self.assertIn("unpacks to more than 8 bytes", report["error"]["message"])

    def test_held_lock_refuses_a_second_build_and_is_left_alone(self):
        out = self.tmp / "out"
        lock = self.tmp / f".out{BR.LOCK_SUFFIX}"
        lock.write_text("12345\n", encoding="ascii")
        code, report = self.build(self.payload(), out)
        self.assert_refused(code, report, "locked")
        self.assertEqual(lock.read_text(encoding="ascii"), "12345\n")
        self.assertFalse(out.exists())

    def test_no_lock_or_work_folder_is_left_after_success_or_failure(self):
        def leftovers() -> list[str]:
            return sorted(p.name for p in self.tmp.iterdir() if p.name.startswith(".out"))

        code, report = self.build(self.payload(), self.tmp / "out")
        self.assertEqual(code, 0, report)
        self.assertEqual(leftovers(), [])
        self.assertEqual(sorted(p.name for p in (self.tmp / "out").iterdir()),
                         sorted([BR.STAGE_DIRNAME, BR.DIST_DIRNAME, BR.REPORT_NAME]))
        self.assertEqual(Path(report["distDir"]), self.tmp / "out" / BR.DIST_DIRNAME)
        shutil.rmtree(self.tmp / "out")
        code, report = self.build(self.payload("p2"), self.tmp / "out", "--expect-version", "9.9.9")
        self.assertNotEqual(code, 0)
        payload = self.payload("p3")
        put(payload, "ui/leak.txt", "ip " + ".".join(["10", "9", "8", "7"]) + "\n")
        code, report = self.build(payload, self.tmp / "out")
        self.assert_refused(code, report, "privacy-leak")
        self.assertEqual(leftovers(), [])
        self.assertFalse((self.tmp / "out").exists())

    def test_out_that_appears_during_the_build_is_not_overwritten(self):
        out = self.tmp / "out"
        real = BR._build_in

        def build_then_race(*args, **kwargs):
            result = real(*args, **kwargs)
            out.mkdir()
            (out / "other.txt").write_text("someone else\n", encoding="utf-8")
            return result

        with mock.patch.object(BR, "_build_in", build_then_race):
            code, report = self.build(self.payload(), out)
        self.assert_refused(code, report, "unsafe-target")
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["other.txt"])
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir() if p.name.startswith(".out")), [])

    def test_payload_changed_after_the_private_copy_does_not_reach_the_release(self):
        payload = self.payload()
        original = (payload / "ui" / "index.html").read_bytes()
        real = BR.check_payload

        def swap_then_check(root, layout):
            (payload / "ui" / "index.html").write_text("<!-- swapped after copy -->\n", encoding="utf-8")
            put(payload, "ui/late.js", "late\n")
            return real(root, layout)

        with mock.patch.object(BR, "check_payload", swap_then_check):
            code, report = self.build(payload, self.tmp / "out")
        self.assertEqual(code, 0, report)
        stage = Path(report["stageDir"])
        self.assertEqual((stage / "ui" / "index.html").read_bytes(), original)
        self.assertFalse((stage / "ui" / "late.js").exists())

    def test_input_archive_swapped_after_hashing_is_not_unpacked(self):
        source = self.payload()
        archive = self.tmp / "payload.zip"
        digest = zip_folder(source, archive)
        evil = self.tmp / "evil"
        write_payload(evil)
        put(evil, "ui/index.html", "<!-- swapped archive -->\n")
        real = BR.check_zip_stream

        def swap_then_check(handle, size, label, limits=None):
            zip_folder(evil, self.tmp / "evil.zip")
            os.replace(self.tmp / "evil.zip", archive)
            return real(handle, size, label, limits)

        with mock.patch.object(BR, "check_zip_stream", swap_then_check):
            code, report = run_json("build", "--input-archive", archive, "--input-sha256", digest,
                                    "--out", self.tmp / "out")
        self.assertEqual(code, 0, report)
        stage = Path(report["stageDir"])
        self.assertEqual((stage / "ui" / "index.html").read_bytes(), (source / "ui" / "index.html").read_bytes())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir() if p.name.startswith(".out")), [])


# ---------------------------------------------------------------------------
# Transient Windows refusals while publishing (virus scanner or indexer holding a fresh file)
# ---------------------------------------------------------------------------

def win_error(winerror: int) -> PermissionError:
    """A PermissionError shaped like the one Windows raises; works on every platform."""
    exc = PermissionError(13, "Access is denied" if winerror == 5 else "The file is in use by another process")
    exc.winerror = winerror
    return exc


class PublishRetryTests(TempCase):
    NAMES = (BR.STAGE_DIRNAME, BR.DIST_DIRNAME, BR.REPORT_NAME)

    def setUp(self) -> None:
        super().setUp()
        windows = mock.patch.object(BR, "_ON_WINDOWS", True)
        windows.start()
        self.addCleanup(windows.stop)
        # Record every pause but still wait, so a real refusal from this PC's virus scanner is
        # retried exactly as it would be outside the tests.
        sleeper = mock.patch.object(BR, "_sleep", side_effect=time.sleep)
        self.pause = sleeper.start()
        self.addCleanup(sleeper.stop)
        self.work = self.tmp / "work"
        put(self.work, f"{BR.STAGE_DIRNAME}/runtime/python/python.exe", "stage file\n")
        put(self.work, f"{BR.DIST_DIRNAME}/{BR.SUMS_NAME}", "sums file\n")
        put(self.work, BR.REPORT_NAME, "{}\n")
        self.out = self.tmp / "out"
        self.before = self.files(self.work)

    @staticmethod
    def files(root: Path) -> dict[str, bytes]:
        return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}

    @staticmethod
    def flaky_replace(refusals: dict[str, list[BaseException]]) -> tuple[object, list[tuple[str, str]]]:
        """Patch os.replace so each move whose destination is "<folder name>/<name>" in refusals first
        raises the queued errors. The log records every try: "injected", "refused" (a real error,
        such as this PC's virus scanner holding the file) or "moved"."""
        real = os.replace
        log: list[tuple[str, str]] = []

        def replace(src, dst):
            key = f"{Path(dst).parent.name}/{Path(dst).name}"
            queue = refusals.get(key)
            if queue:
                log.append((key, "injected"))
                raise queue.pop(0)
            try:
                result = real(src, dst)
            except OSError:
                log.append((key, "refused"))
                raise
            log.append((key, "moved"))
            return result

        return mock.patch.object(BR.os, "replace", side_effect=replace), log

    @staticmethod
    def expected_pauses(log: list[tuple[str, str]]) -> list[float]:
        """The pauses retry_transient takes for log: a failed try that is followed by another try of the
        same move pauses first, and the pause doubles (up to RETRY_MAX_DELAY) within one move."""
        pauses, delay = [], BR.RETRY_FIRST_DELAY
        for (key, outcome), (next_key, _) in zip(log, log[1:] + [("", "")]):
            if outcome != "moved" and next_key == key:
                pauses.append(delay)
                delay = min(delay * 2, BR.RETRY_MAX_DELAY)
            else:
                delay = BR.RETRY_FIRST_DELAY
        return pauses

    def assert_rolled_back(self) -> None:
        self.assertEqual(self.files(self.work), self.before)
        self.assertEqual(sorted(p.name for p in self.work.iterdir()), sorted(self.NAMES))
        self.assertFalse(self.out.exists())

    def test_retry_policy_matches_the_installer_scripts(self):
        def policy(module):
            return (module.TRANSIENT_WINERRORS, module.RETRY_ATTEMPTS, module.RETRY_FIRST_DELAY, module.RETRY_MAX_DELAY)

        self.assertEqual(policy(BR), ((5, 32), 8, 0.01, 0.25))
        self.assertEqual(policy(BR), policy(MM))
        self.assertEqual(policy(BR), policy(WIZ))

    def test_winerror_5_and_32_on_every_move_are_retried_until_publish_succeeds(self):
        patch, log = self.flaky_replace({
            f"out/{BR.STAGE_DIRNAME}": [win_error(32), win_error(5)],
            f"out/{BR.DIST_DIRNAME}": [win_error(5)],
            f"out/{BR.REPORT_NAME}": [win_error(32)],
        })
        with patch:
            BR._publish(self.work, self.out, self.NAMES)
        self.assertEqual(self.files(self.out), self.before)
        self.assertEqual(list(self.work.iterdir()), [])
        injected = [key for key, outcome in log if outcome == "injected"]
        self.assertEqual(injected, [f"out/{BR.STAGE_DIRNAME}"] * 2 + [f"out/{BR.DIST_DIRNAME}", f"out/{BR.REPORT_NAME}"])
        self.assertEqual([key for key, outcome in log if outcome == "moved"], [f"out/{name}" for name in self.NAMES])
        pauses = [c.args[0] for c in self.pause.call_args_list]
        self.assertEqual(pauses, self.expected_pauses(log))
        self.assertEqual(pauses[:2], [BR.RETRY_FIRST_DELAY, BR.RETRY_FIRST_DELAY * 2])

    def test_other_errors_fail_at_once_without_a_pause_and_roll_back(self):
        for error in (OSError(28, "No space left on device"), PermissionError(13, "Permission denied"),
                      win_error(1224), FileExistsError(17, "File exists"), FileNotFoundError(2, "No such file")):
            with self.subTest(error=repr(error)):
                self.pause.reset_mock()
                patch, log = self.flaky_replace({f"out/{BR.DIST_DIRNAME}": [error]})
                with patch, self.assertRaises(type(error)) as caught:
                    BR._publish(self.work, self.out, self.NAMES)
                self.assertIs(caught.exception, error)
                self.assertEqual([outcome for key, outcome in log if key == f"out/{BR.DIST_DIRNAME}"], ["injected"])
                # Only a real refusal from this PC's virus scanner (logged "refused") may cause a pause.
                self.assertEqual([c.args[0] for c in self.pause.call_args_list], self.expected_pauses(log))
                self.assert_rolled_back()

    def test_retries_are_bounded_and_the_move_back_is_retried_too(self):
        patch, log = self.flaky_replace({
            f"out/{BR.DIST_DIRNAME}": [win_error(32) for _ in range(BR.RETRY_ATTEMPTS)],
            f"work/{BR.STAGE_DIRNAME}": [win_error(5)],
        })
        with patch, self.assertRaises(PermissionError) as caught:
            BR._publish(self.work, self.out, self.NAMES)
        self.assertEqual(caught.exception.winerror, 32)
        injected = [key for key, outcome in log if outcome == "injected"]
        self.assertEqual(injected, [f"out/{BR.DIST_DIRNAME}"] * BR.RETRY_ATTEMPTS + [f"work/{BR.STAGE_DIRNAME}"])
        pauses = [c.args[0] for c in self.pause.call_args_list]
        self.assertEqual(pauses, self.expected_pauses(log))
        self.assertLess(sum(pauses), 1.0)
        self.assert_rolled_back()

    def test_a_move_back_that_fails_keeps_both_copies_and_raises_a_recovery_error(self):
        full = OSError(28, "No space left on device")
        stuck = PermissionError(13, "Permission denied")
        patch, log = self.flaky_replace({f"out/{BR.DIST_DIRNAME}": [full], f"work/{BR.STAGE_DIRNAME}": [stuck]})
        with patch, self.assertRaises(BR.RecoveryError) as caught:
            BR._publish(self.work, self.out, self.NAMES)
        error = caught.exception
        self.assertIs(error.__cause__, full)
        self.assertEqual(error.code, "recovery")
        message = str(error)
        self.assertIn(str(self.out / BR.STAGE_DIRNAME), message)
        self.assertIn("Permission denied", message)
        self.assertIn(f"work folder {self.work} is kept", message)
        # Nothing was deleted: the stage that could not move back is still whole in --out, and the
        # rest is still in the work folder.
        survived = {f"{BR.STAGE_DIRNAME}/{k}": v for k, v in self.files(self.out / BR.STAGE_DIRNAME).items()}
        survived.update(self.files(self.work))
        self.assertEqual(survived, self.before)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [BR.STAGE_DIRNAME])
        self.assertEqual(sorted(p.name for p in self.work.iterdir()), sorted([BR.DIST_DIRNAME, BR.REPORT_NAME]))
        self.assertEqual([key for key, outcome in log if outcome == "injected"],
                         [f"out/{BR.DIST_DIRNAME}", f"work/{BR.STAGE_DIRNAME}"])

    def test_build_keeps_its_work_folder_when_the_rollback_does_not_finish(self):
        def broken_publish(work, out, names):
            raise BR.RecoveryError(f"publishing into --out failed; the work folder {work} is kept as well")

        with mock.patch.object(BR, "_publish", side_effect=broken_publish):
            code, stdout, stderr = run_main("build", "--input", self.payload(), "--out", self.out, "--json")
        report = json.loads(stdout)
        self.assertEqual(code, BR.EXIT_ERROR, report)
        self.assertEqual(report["error"]["code"], "recovery")
        kept = [p for p in self.tmp.iterdir() if p.name.startswith(f".out{BR.WORK_INFIX}")]
        self.assertEqual(len(kept), 1, stderr)
        self.assertTrue((kept[0] / BR.STAGE_DIRNAME).is_dir())
        self.assertTrue((kept[0] / BR.DIST_DIRNAME / BR.SUMS_NAME).is_file())
        self.assertIn(f"the work folder {kept[0]} was kept because the rollback did not finish", stderr)
        self.assertFalse(any(p.name.endswith(".lock") for p in self.tmp.iterdir()), list(self.tmp.iterdir()))

    def test_off_windows_nothing_is_retried(self):
        tries = []

        def always_busy():
            tries.append(1)
            raise win_error(32)

        with mock.patch.object(BR, "_ON_WINDOWS", False), self.assertRaises(PermissionError):
            BR.retry_transient(always_busy)
        self.assertEqual((len(tries), self.pause.call_count), (1, 0))

    def test_build_publishes_through_brief_refusals_of_the_moves_and_the_checksum_file(self):
        patch, log = self.flaky_replace({
            f"{BR.DIST_DIRNAME}/{BR.SUMS_NAME}": [win_error(5)],
            f"out/{BR.DIST_DIRNAME}": [win_error(32), win_error(5)],
        })
        with patch:
            code, report = self.build(self.payload(), self.out)
        self.assertEqual(code, 0, report)
        injected = [key for key, outcome in log if outcome == "injected"]
        self.assertEqual(injected, [f"{BR.DIST_DIRNAME}/{BR.SUMS_NAME}"] + [f"out/{BR.DIST_DIRNAME}"] * 2)
        self.assertEqual([c.args[0] for c in self.pause.call_args_list], self.expected_pauses(log))
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), sorted(self.NAMES))
        code, verified = run_json("verify", "--dist", self.out / BR.DIST_DIRNAME)
        self.assertEqual(code, 0, verified)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir() if p.name.startswith(".out")), [])


# ---------------------------------------------------------------------------
# SHA256SUMS.txt and verify
# ---------------------------------------------------------------------------

class ChecksumsAndVerifyTests(TempCase):
    def verify(self, dist: Path) -> tuple[int, dict]:
        return run_json("verify", "--dist", dist)

    def checksums(self, dist: Path) -> tuple[int, dict]:
        return run_json("checksums", "--dist", dist)

    def assert_verify_refused(self, dist: Path, fragment: str) -> None:
        code, report = self.verify(dist)
        self.assert_refused(code, report, "checksum")
        self.assertIn(fragment, report["error"]["message"])

    def test_sums_are_sorted_complete_and_correct(self):
        dist = self.built_dist()
        raw = (dist / BR.SUMS_NAME).read_bytes()
        self.assertNotIn(b"\r", raw)
        self.assertTrue(raw.endswith(b"\n"))
        lines = raw.decode("ascii").splitlines()
        names = [line.split("  ", 1)[1] for line in lines]
        self.assertEqual(names, sorted(names))
        self.assertEqual(set(names), {p.name for p in dist.iterdir()} - {BR.SUMS_NAME})
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(digest, sha256(dist / name), name)
        code, report = self.verify(dist)
        self.assertEqual(code, 0, report)
        self.assertEqual(report["entries"], len(lines))
        self.assertEqual([m["id"] for m in report["modules"]], MODULE_IDS)

    def test_tampered_artifact_is_detected(self):
        dist = self.built_dist()
        target = dist / BR.MODULE_ARCHIVE.format(id=MODULE_IDS[1], version=RELEASE)
        data = bytearray(target.read_bytes())
        data[len(data) // 2] ^= 0xFF
        target.write_bytes(bytes(data))
        self.assert_verify_refused(dist, f"{target.name} does not match")

    def test_missing_listed_artifact_is_detected(self):
        dist = self.built_dist()
        (dist / BR.SERVER_ARCHIVE.format(version=RELEASE)).unlink()
        self.assert_verify_refused(dist, "is listed in SHA256SUMS.txt but missing")

    def test_unlisted_artifact_is_detected_until_checksums_runs_again(self):
        dist = self.built_dist()
        put(dist, "Helen-Suite-Setup.exe", b"MZ stand-in installer")
        self.assert_verify_refused(dist, "Helen-Suite-Setup.exe is in the dist folder but not in")
        code, report = self.checksums(dist)
        self.assertEqual(code, 0, report)
        names = [line.split("  ", 1)[1] for line in (dist / BR.SUMS_NAME).read_text(encoding="ascii").splitlines()]
        self.assertIn("Helen-Suite-Setup.exe", names)
        self.assertEqual(names, sorted(names))
        code, report = self.verify(dist)
        self.assertEqual(code, 0, report)

    def test_verify_needs_manifest_json_even_when_sums_agree(self):
        dist = self.built_dist()
        (dist / BR.MANIFEST_NAME).unlink()
        self.assertEqual(self.checksums(dist)[0], 0)
        self.assert_verify_refused(dist, "manifest.json is missing from the dist folder")

    def test_verify_refuses_a_plain_file_that_is_not_a_release_asset(self):
        dist = self.built_dist()
        for stray in ("notes.txt", "helen-module-unknown-0.0.0.zip", "Helen-Suite-Setup-old.exe"):
            with self.subTest(stray):
                put(dist, stray, b"not part of this release")
                self.assertEqual(self.checksums(dist)[0], 0)
                self.assert_verify_refused(dist, f"{stray} is not a release file")
                (dist / stray).unlink()
                self.assertEqual(self.checksums(dist)[0], 0)
        self.assertEqual(self.verify(dist)[0], 0)

    def test_dropped_server_bundle_is_detected_even_when_sums_agree(self):
        dist = self.built_dist()
        (dist / BR.SERVER_ARCHIVE.format(version=RELEASE)).unlink()
        self.assertEqual(self.checksums(dist)[0], 0)
        self.assert_verify_refused(dist, "server bundle) is missing")

    def test_dropped_module_archive_is_detected_even_when_sums_agree(self):
        dist = self.built_dist()
        name = BR.MODULE_ARCHIVE.format(id=MODULE_IDS[2], version=RELEASE)
        (dist / name).unlink()
        self.assertEqual(self.checksums(dist)[0], 0)
        self.assert_verify_refused(dist, f"{name} is missing for module")

    def test_manifest_digest_that_disagrees_with_the_archive_is_detected(self):
        dist = self.built_dist()
        doc = json.loads((dist / BR.MANIFEST_NAME).read_text(encoding="utf-8"))
        doc["wave2OptionalModules"][0]["sha256"] = hashlib.sha256(b"swapped").hexdigest()
        (dist / BR.MANIFEST_NAME).write_bytes(BR.manifest_bytes(doc))
        self.assertEqual(self.checksums(dist)[0], 0)
        self.assert_verify_refused(dist, f"manifest.json sha256 for {MODULE_IDS[0]!r} does not match")

    def test_unsorted_and_crlf_sums_are_refused(self):
        dist = self.built_dist()
        sums = dist / BR.SUMS_NAME
        lines = sums.read_text(encoding="ascii").splitlines()
        sums.write_bytes(("\n".join(reversed(lines)) + "\n").encode("ascii"))
        self.assert_verify_refused(dist, "not sorted")
        sums.write_bytes(("\r\n".join(lines) + "\r\n").encode("ascii"))
        self.assert_verify_refused(dist, "LF line endings")
        sums.write_bytes(("\n".join(lines + ["not a checksum line"]) + "\n").encode("ascii"))
        self.assert_verify_refused(dist, "is not '<sha256>  <file name>'")

    def test_missing_sums_file_is_refused(self):
        dist = self.built_dist()
        (dist / BR.SUMS_NAME).unlink()
        self.assert_verify_refused(dist, "SHA256SUMS.txt is missing")

    def test_dist_with_a_subfolder_is_refused(self):
        dist = self.built_dist()
        (dist / "extra").mkdir()
        code, report = self.checksums(dist)
        self.assert_refused(code, report, "unsafe-target")
        code, report = self.verify(dist)
        self.assert_refused(code, report, "unsafe-target")

    def test_missing_dist_is_an_io_error(self):
        for command in ("checksums", "verify"):
            code, report = run_json(command, "--dist", self.tmp / "nope")
            self.assertEqual((code, report["error"]["code"]), (BR.EXIT_ERROR, "io"), command)

    def test_checksums_leaves_no_temporary_file(self):
        dist = self.built_dist()
        self.assertEqual(self.checksums(dist)[0], 0)
        self.assertFalse((dist / (BR.SUMS_NAME + ".tmp")).exists())


# ---------------------------------------------------------------------------
# Refusals name a secret-looking path only by its SHA-256 (stderr and the JSON report)
# ---------------------------------------------------------------------------

REFUSAL_SECRET_NAMES = (f".env.{TERM}", f"{TERM}-signing.pfx")


class RefusalRedactionTests(TempCase):
    def assert_redacted(self, name: str, fragment: str, *argv: object) -> None:
        """Run the command as text and as --json: it is refused, says what was wrong, and never
        shows the secret-looking name (only its path SHA-256)."""
        for extra in ((), ("--json",)):
            with self.subTest(name=name, json=bool(extra)):
                code, stdout, stderr = run_main(*argv, *extra)
                self.assertNotEqual(code, BR.EXIT_OK, stdout + stderr)
                self.assertIn(fragment, stdout + stderr)
                self.assertIn("path SHA-256", stdout + stderr)
                for text in (stdout, stderr):
                    self.assertNotIn(TERM, text)
                    self.assertNotIn(name, text)
                if extra:
                    message = json.loads(stdout)["error"]["message"]
                    self.assertIn("path SHA-256", message)
                    self.assertNotIn(TERM, message)

    def test_a_linked_input_root_with_a_secret_looking_name(self):
        real = self.payload("real")
        for name in REFUSAL_SECRET_NAMES:
            link = self.tmp / name
            make_dir_link(real, link)
            self.addCleanup(remove_link, link)
            self.assert_redacted(name, "is a link or junction", "build", "--input", link,
                                 "--out", self.tmp / f"out-{len(name)}")
            self.assertFalse((self.tmp / f"out-{len(name)}").exists())

    def test_a_link_in_the_dist_folder_with_a_secret_looking_name(self):
        dist = self.built_dist()
        target = self.tmp / "elsewhere"
        target.mkdir()
        for name in REFUSAL_SECRET_NAMES:
            link = dist / name
            make_dir_link(target, link)
            for command in ("checksums", "verify"):
                self.assert_redacted(name, "is not a plain file", command, "--dist", dist)
            remove_link(link)
        self.assertEqual(run_json("verify", "--dist", dist)[0], BR.EXIT_OK)

    def test_a_duplicate_checksum_entry_with_a_secret_looking_name(self):
        dist = self.built_dist()
        sums = dist / BR.SUMS_NAME
        good = sums.read_bytes()
        for name in REFUSAL_SECRET_NAMES:
            line = f"{hashlib.sha256(b'x').hexdigest()}  {name}\n"
            lines = sorted(good.decode("ascii").splitlines(keepends=True) + [line, line])
            sums.write_bytes("".join(lines).encode("ascii"))
            self.assert_redacted(name, "is listed twice", "verify", "--dist", dist)
            self.assert_redacted(name, "but missing", "verify", "--dist", dist)
        sums.write_bytes(good)

    def test_an_unexpected_dist_file_with_a_secret_looking_name(self):
        dist = self.built_dist()
        for name in REFUSAL_SECRET_NAMES:
            stray = put(dist, name, b"not part of this release")
            self.assert_redacted(name, "is in the dist folder but not in", "verify", "--dist", dist)
            self.assertEqual(run_json("checksums", "--dist", dist)[0], BR.EXIT_OK)
            self.assert_redacted(name, "is not a release file", "verify", "--dist", dist)
            stray.write_bytes(b"changed after the checksums")
            self.assert_redacted(name, "does not match its SHA-256", "verify", "--dist", dist)
            stray.unlink()
            self.assertEqual(run_json("checksums", "--dist", dist)[0], BR.EXIT_OK)
        self.assertEqual(run_json("verify", "--dist", dist)[0], BR.EXIT_OK)

    def test_a_payload_folder_outside_the_layout_with_a_secret_looking_name(self):
        for index, name in enumerate((f"{TERM}-signing.pfx", f"id_rsa.{TERM}.key")):
            payload = write_payload(self.tmp / f"p{index}")
            put(payload, f"{name}/inner.txt", "x\n")
            self.assert_redacted(name, "helen-suite.iss installs", "build", "--input", payload,
                                 "--out", self.tmp / f"out{index}")

    def test_shown_path_and_os_reason_redact_only_secret_looking_names(self):
        plain = self.tmp / "dist" / "notes.txt"
        self.assertEqual(BR.shown_path(plain), str(plain))
        secret = self.tmp / f".env.{TERM}" / "file.txt"
        self.assertNotIn(TERM, BR.shown_path(secret))
        self.assertIn(BR.path_digest(str(secret).replace("\\", "/")), BR.shown_path(secret))
        self.assertEqual(BR.os_reason(FileNotFoundError(2, "No such file", str(secret))), "No such file")
        bare = OSError(f"cannot open {secret}")
        bare.filename = str(secret)
        self.assertNotIn(TERM, BR.os_reason(bare))
        self.assertIn("path SHA-256", BR.os_reason(bare))
        other = OSError(f"cannot open {plain}")
        other.filename = str(plain)
        self.assertEqual(BR.os_reason(other), str(other))


# ---------------------------------------------------------------------------
# Command line and exit codes (0 success, 2 refused, 1 usage or I/O error)
# ---------------------------------------------------------------------------

class CommandLineTests(TempCase):
    def cli(self, *args: object):
        return support.run_python(SCRIPT, *args, env=support.clean_env())

    def test_exit_code_constants(self):
        self.assertEqual((BR.EXIT_OK, BR.EXIT_ERROR, BR.EXIT_REFUSED), (0, 1, 2))

    def test_success_is_zero(self):
        proc = self.cli("layout")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("modules/3d-engine", proc.stdout)
        proc = self.cli("--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(BR.VERSION, proc.stdout)

    def test_full_pipeline_through_the_cli(self):
        smoke = self.tmp / "smoke"
        out = self.tmp / "out"
        self.assertEqual(self.cli("smoke-payload", "--dest", smoke).returncode, 0)
        proc = self.cli("build", "--input", smoke, "--out", out)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("smoke payload", proc.stdout)
        put(out / "dist", "Helen-Suite-Setup.exe", b"MZ stand-in installer")
        self.assertEqual(self.cli("checksums", "--dist", out / "dist").returncode, 0)
        proc = self.cli("verify", "--dist", out / "dist")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue((out / BR.REPORT_NAME).is_file())

    def test_refusal_is_two_and_goes_to_stderr(self):
        out = self.tmp / "out"
        put(out, "old.txt", "stale\n")
        proc = self.cli("build", "--input", write_payload(self.tmp / "p"), "--out", out)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("not empty", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_usage_errors_are_one(self):
        cases = [
            (),
            ("deploy",),
            ("build", "--input", self.tmp),
            ("verify",),
            ("checksums",),
            ("smoke-payload",),
            ("verify", "--dist", self.tmp, "--out", self.tmp / "x"),
            ("layout", "--release"),
            ("checksums", "--dist", self.tmp, "--source-date-epoch", "1"),
            ("build", "--input", self.tmp, "--out", self.tmp / "o", "--source-date-epoch", "abc"),
        ]
        for args in cases:
            with self.subTest(args=args):
                proc = self.cli(*args)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_io_error_is_one(self):
        proc = self.cli("verify", "--dist", self.tmp / "missing")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_json_failure_report_shape(self):
        code, report = run_json("verify", "--dist", self.tmp / "missing")
        self.assertEqual(code, 1)
        self.assertEqual(set(report), {"tool", "version", "ok", "action", "error"})
        self.assertEqual((report["tool"], report["ok"], report["action"]), (BR.TOOL, False, "verify"))
        self.assertEqual(set(report["error"]), {"code", "message"})


# ---------------------------------------------------------------------------
# .github/workflows/release.yml
# ---------------------------------------------------------------------------

_JOB_RE = re.compile(r"^ {2}([A-Za-z0-9_-]+):\s*$")
_JOB_KEY_RE = re.compile(r"^ {4}([A-Za-z0-9_-]+):(?: (.*))?$")
_STEP_START_RE = re.compile(r"^ {6}- ([A-Za-z0-9_-]+):(?: (.*))?$")
_STEP_KEY_RE = re.compile(r"^ {8}([A-Za-z0-9_-]+):(?: (.*))?$")


def parse_workflow(text: str) -> dict[str, dict]:
    """Small indentation parser for the layout release.yml uses (2-space YAML)."""
    jobs: dict[str, dict] = {}
    in_jobs = False
    job: dict | None = None
    step: dict | None = None
    key: str | None = None
    for raw in text.splitlines():
        if raw and not raw[0].isspace():
            in_jobs = raw.startswith("jobs:")
            job = step = None
            continue
        if not in_jobs or not raw.strip():
            continue
        if m := _JOB_RE.match(raw):
            job = jobs.setdefault(m.group(1), {"keys": {}, "steps": [], "text": ""})
            step = None
            continue
        if job is None:
            continue
        job["text"] += raw + "\n"
        if m := _JOB_KEY_RE.match(raw):
            job["keys"][m.group(1)] = (m.group(2) or "").strip()
            step = None
            continue
        if m := _STEP_START_RE.match(raw):
            step = {m.group(1): (m.group(2) or "").strip()}
            job["steps"].append(step)
            key = m.group(1)
            continue
        if step is None:
            continue
        if m := _STEP_KEY_RE.match(raw):
            key = m.group(1)
            step[key] = (m.group(2) or "").strip()
        elif key is not None:
            step[key] = (step[key] + "\n" + raw.strip()).strip()
    return jobs


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = support.WORKFLOW_FILE.read_text(encoding="utf-8")
        cls.jobs = parse_workflow(cls.text)
        cls.build_steps = cls.jobs["build"]["steps"]

    def run_steps(self) -> list[tuple[str, dict]]:
        return [(name, step) for name, job in self.jobs.items() for step in job["steps"] if "run" in step]

    def step_index(self, fragment: str) -> int:
        for index, step in enumerate(self.build_steps):
            if fragment in step.get("run", ""):
                return index
        self.fail(f"no build step runs {fragment!r}")

    def test_parser_sees_the_jobs(self):
        self.assertEqual(list(self.jobs), ["checks", "build", "release"])
        self.assertGreaterEqual(len(self.run_steps()), 15)

    def test_leak_scanner_finds_nothing(self):
        findings = SCAN.scan_text(WORKFLOW_REL, self.text)
        self.assertEqual([f.render(True) for f in findings], [])

    def test_every_run_step_names_bash_or_cmd(self):
        for job, step in self.run_steps():
            with self.subTest(job=job, step=step.get("name")):
                self.assertIn(step.get("shell"), ("bash", "cmd"))
        self.assertNotRegex(self.text, r"(?m)^\s*defaults:")

    def test_scanner_would_catch_a_missing_shell(self):
        stripped = re.sub(r"(?m)^ +shell: (?:bash|cmd)\n", "", self.text)
        findings = [f for f in SCAN.scan_text(WORKFLOW_REL, stripped) if f.rule == "ci-default-shell"]
        windows_runs = sum(1 for name, job in self.jobs.items() for step in job["steps"]
                           if "run" in step and "windows" in job["keys"].get("runs-on", ""))
        self.assertEqual(len(findings), windows_runs)
        self.assertGreater(windows_runs, 10)

    def test_no_banned_scripting_host(self):
        lowered = self.text.lower()
        for word in (HOST_WORD, SHORT_HOST, HOST_EXT):
            self.assertNotIn(word, lowered)
        for root, _, files in os.walk(support.REPO_ROOT):
            if ".git" in Path(root).parts:
                continue
            for name in files:
                self.assertFalse(name.lower().endswith(HOST_EXT), os.path.join(root, name))

    def test_triggers_cover_pull_requests_pushes_and_version_tags(self):
        self.assertRegex(self.text, r"(?m)^  pull_request:")
        self.assertRegex(self.text, r'(?m)^    tags: \["v\*"\]')
        self.assertRegex(self.text, r"(?m)^    branches: \[main\]")
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read$")

    def step_named(self, job: str, name: str) -> dict:
        for step in self.jobs[job]["steps"]:
            if step.get("name") == name:
                return step
        self.fail(f"no {job} step is named {name!r}")

    def workflow_env(self) -> dict[str, str]:
        block = re.search(r"(?m)^env:\n((?:  \S.*\n)+)", self.text)
        self.assertIsNotNone(block, "the workflow has no top-level env block")
        return dict(line.strip().split(": ", 1) for line in block.group(1).splitlines())

    @staticmethod
    def branches(run: str) -> tuple[str, str]:
        """(tag branch, other branch) of a run script built as: if RELEASE_BUILD; then ...; else ...; fi."""
        head, _, tail = run.partition('if [ "$RELEASE_BUILD" = "true" ]; then\n')
        tag, _, other = tail.partition("\nelse\n")
        return tag, other.partition("\nfi")[0]

    def test_checks_job_runs_the_three_gates(self):
        runs = "\n".join(step.get("run", "") for step in self.jobs["checks"]["steps"])
        for command in ("python -I -B -m unittest discover -s tests -v", "python -I -B tools/privacy_leak_scan.py",
                        "python -I -B tools/validate_manifest.py manifest.json"):
            self.assertIn(command, runs)
        self.assertIn("windows-latest", self.jobs["checks"]["keys"]["runs-on"])

    def test_release_flag_is_defined_once_for_every_job(self):
        self.assertEqual(self.workflow_env()["RELEASE_BUILD"], "${{ " + TAG_PUSH + " }}")
        for name, job in self.jobs.items():
            self.assertNotIn("RELEASE_BUILD:", job["text"], name)

    def test_no_run_script_holds_an_expression(self):
        for job, step in self.run_steps():
            with self.subTest(job=job, step=step.get("name")):
                self.assertNotIn("${{", step["run"])
        allowed = (r"^ +[A-Z0-9_]+: \$\{\{ (" + re.escape(TAG_PUSH) + r" && )?"
                   r"secrets\.[A-Z0-9_]+( != '' && secrets\.[A-Z0-9_]+ != '')? \}\}$")
        for line in self.text.splitlines():
            if "secrets." in line and not line.lstrip().startswith("#"):
                self.assertRegex(line, allowed)

    def test_repository_leak_scan_requires_the_denylist_on_tags(self):
        step = self.step_named("checks", "Privacy leak scan")
        self.assertEqual(step["shell"], "bash")
        self.assertIn("HELEN_LEAKSCAN_DENYLIST: ${{ secrets.HELEN_LEAKSCAN_DENYLIST }}", step["env"])
        tag, other = self.branches(step["run"])
        self.assertEqual(tag.strip(), "python -I -B tools/privacy_leak_scan.py --require-denylist")
        self.assertEqual(other.strip(), "python -I -B tools/privacy_leak_scan.py")

    def test_staged_payload_is_leak_scanned_before_packing_signing_and_upload(self):
        build = self.step_index("build_release.py build")
        scan = self.step_index("tools/privacy_leak_scan.py --payload build/ci/out/stage")
        compiles = [i for i, s in enumerate(self.build_steps) if '"%ISCC%"' in s.get("run", "")]
        certificate = next(i for i, s in enumerate(self.build_steps) if s.get("name") == "Prepare signing certificate")
        upload = next(i for i, s in enumerate(self.build_steps) if s.get("uses", "").startswith("actions/upload-artifact"))
        self.assertLess(build, scan)
        self.assertLess(scan, min(compiles + [certificate, upload]))
        step = self.build_steps[scan]
        self.assertEqual(step["shell"], "bash")
        self.assertIn("HELEN_LEAKSCAN_DENYLIST: ${{ secrets.HELEN_LEAKSCAN_DENYLIST }}", step["env"])
        run = step["run"]
        self.assertIn('if [ "$RELEASE_BUILD" = "true" ]; then\nrequire="--require-denylist"\nfi', run)
        self.assertIn("python -I -B tools/privacy_leak_scan.py --payload build/ci/out/stage $require", run)
        self.assertIn("python -I -B tools/privacy_leak_scan.py --payload build/ci/out/dist manifest.json $require", run)
        self.assertEqual(SCAN.DENYLIST_ENV, "HELEN_LEAKSCAN_DENYLIST")

    def test_tag_build_uses_the_pins_and_requires_the_denylist(self):
        step = self.build_steps[self.step_index("build_release.py build")]
        self.assertIn("HELEN_LEAKSCAN_DENYLIST: ${{ secrets.HELEN_LEAKSCAN_DENYLIST }}", step["env"])
        tag, other = self.branches(step["run"])
        for flag in ("--release", "--expect-version", "--pins-file \"$pins\"", "--require-denylist",
                     '--input-sha256 "$PAYLOAD_SHA256"'):
            self.assertIn(flag, tag)
        self.assertIn('pins="$(cygpath -w "$temp/helen-release-pins.json")"', tag)
        for flag in ("--release", "--pins-file", "--require-denylist"):
            self.assertNotIn(flag, other)

    def test_release_pins_come_from_a_repository_variable(self):
        step = self.step_named("build", "Write release pins")
        self.assertEqual(step["if"], "env.RELEASE_BUILD == 'true'")
        self.assertEqual(step["shell"], "bash")
        self.assertEqual(step["env"], "RELEASE_PINS: ${{ vars.HELEN_RELEASE_PINS }}")
        run = step["run"].removeprefix("|").lstrip("\n")
        self.assertTrue(run.startswith('if [ -z "$RELEASE_PINS" ]; then\necho "::error::'), run)
        self.assertIn(BR.PINS_SCHEMA, run)
        self.assertIn('pins="$(cygpath -u "$RUNNER_TEMP")/helen-release-pins.json"', run)
        self.assertIn("printf '%s\\n' \"$RELEASE_PINS\" > \"$pins\"", run)
        order = [self.build_steps.index(step), self.step_index("build_release.py build"),
                 self.step_index("--strict-release")]
        self.assertEqual(order, sorted(order))
        self.assertIn("vars.HELEN_RELEASE_PINS", self.text.split("\nname: release")[0])

    def test_optional_vendor_baseline_reaches_the_tag_build_and_the_payload_scan(self):
        step = self.step_named("build", "Write vendor baseline")
        self.assertEqual(step["if"], "env.RELEASE_BUILD == 'true'")
        self.assertEqual(step["shell"], "bash")
        self.assertEqual(step["env"], "VENDOR_BASELINE: ${{ vars.HELEN_VENDOR_BASELINE }}")
        self.assertIn('rm -f "$baseline"', step["run"])
        self.assertIn('if [ -n "$VENDOR_BASELINE" ]; then', step["run"])
        build = self.step_index("build_release.py build")
        self.assertLess(self.build_steps.index(step), build)
        tag, other = self.branches(self.build_steps[build]["run"])
        self.assertIn('--require-denylist "${vendor[@]}"', tag)
        self.assertNotIn("vendor", other)
        scan = self.build_steps[self.step_index("tools/privacy_leak_scan.py --payload build/ci/out/stage")]["run"]
        self.assertIn('vendor=(--vendor-baseline "$(cygpath -w "$baseline")")', scan)
        self.assertIn("--payload build/ci/out/stage $require \"${vendor[@]}\"", scan)
        self.assertNotIn("vendor", scan.split("--payload build/ci/out/dist", 1)[1])
        self.assertIn("vars.HELEN_VENDOR_BASELINE", self.text.split("\nname: release")[0])

    def test_signing_password_reaches_signtool_only_through_env(self):
        holders = [s.get("name") for s in self.build_steps if "HELEN_SIGNING_PFX_PASSWORD }}" in s.get("env", "")]
        self.assertEqual(holders, ["Prepare signing certificate", "Compile and sign installer"])
        self.assertNotIn("%SIGN_PASSWORD%", self.text)
        prepare = self.step_named("build", "Prepare signing certificate")["run"]
        guard = prepare.index('case "$SIGN_PASSWORD" in')
        for pattern in ("*'\"'*", "*$'\\r'*", "*$'\\n'*", "*\\\\)"):
            self.assertIn(pattern, prepare[guard:prepare.index("esac")])
        self.assertLess(guard, prepare.index("base64 --decode"))
        sign = self.step_named("build", "Compile and sign installer")["run"]
        self.assertLess(sign.index("setlocal EnableExtensions EnableDelayedExpansion"), sign.index('"%ISCC%"'))
        self.assertIn("/p $q!SIGN_PASSWORD:$=$$!$q $f", sign)
        self.assertIn('"%ISCC%" /Q ', sign)
        self.assertEqual(sign.count("SIGN_PASSWORD"), 1)

    def test_unsigned_tag_build_is_flagged_in_the_log_and_the_notes(self):
        tag, other = self.branches(self.step_named("build", "Record signing state")["run"])
        self.assertTrue(tag.strip().startswith("echo \"::warning::UNSIGNED release draft"), tag)
        self.assertIn("CONSTRAINTS.md section 4", tag)
        self.assertIn("::notice::Smoke build (not a v* tag push)", other)
        self.assertNotIn("secrets are not set", other)
        self.assertIn('echo "unsigned_reason=$reason" >> "$GITHUB_OUTPUT"', tag)
        record = self.step_named("build", "Record signing state")["run"]
        self.assertIn('reason="HELEN_SIGNING_PFX_BASE64 or HELEN_SIGNING_PFX_PASSWORD is not set"', record)
        self.assertIn('if [ "$SIGNING_CONFIGURED" = "true" ]; then reason="Inno Setup was not available', record)
        self.assertIn("unsigned_reason: ${{ steps.signed.outputs.unsigned_reason }}", self.text)
        notes = self.step_named("release", "Create draft release")
        self.assertIn("UNSIGNED_REASON: ${{ needs.build.outputs.unsigned_reason }}", notes["env"])
        self.assertIn("UNSIGNED BUILD: ${UNSIGNED_REASON:-", notes["run"])
        self.assertIn("Do not publish", notes["run"])
        self.assertIn('if [ "$SIGNED" = "true" ]', notes["run"])

    def test_every_python_call_is_isolated(self):
        for job, step in self.run_steps():
            for match in re.finditer(r"\bpython\b(.{0,6})", step["run"]):
                self.assertTrue(match.group(1).startswith(" -I -B"), f"{job}/{step.get('name')}: {match.group(0)}")

    def test_iscc_runs_through_cmd_with_the_iss_defines(self):
        iss_defines = set(re.findall(r"(?m)^#ifn?def (\w+)", ISS.read_text(encoding="utf-8-sig")))
        compile_steps = [s for s in self.build_steps if '"%ISCC%"' in s.get("run", "")]
        self.assertEqual(len(compile_steps), 2)
        for step in compile_steps:
            with self.subTest(step=step["name"]):
                self.assertEqual(step["shell"], "cmd")
                run = step["run"]
                for define in ("StageDir", "ManifestFile", "AppVersion", "OutputDir"):
                    self.assertIn(f'"/D{define}=', run)
                self.assertIn("installer\\windows\\helen-suite.iss", run)
                self.assertTrue(set(re.findall(r'"/D(\w+)=', run)) <= iss_defines)
        env = self.jobs["build"]["text"]
        self.assertIn("HELEN_STAGE: ${{ github.workspace }}\\build\\ci\\out\\stage", env)
        self.assertIn("HELEN_MANIFEST: ${{ github.workspace }}\\build\\ci\\out\\dist\\manifest.json", env)

    def test_build_uses_build_release_then_checksums_and_verify_after_the_installer(self):
        build = self.step_index("build_release.py build")
        compiles = [i for i, s in enumerate(self.build_steps) if '"%ISCC%"' in s.get("run", "")]
        final = self.step_index("build_release.py checksums --dist build/ci/out/dist")
        run = self.build_steps[final]["run"]
        self.assertLess(build, min(compiles))
        self.assertLess(max(compiles), final)
        self.assertLess(run.index("build_release.py checksums"), run.index("build_release.py verify"))
        self.assertIn("Helen-Suite-Setup.exe", run)
        self.assertIn("smoke-payload --dest build/ci/input", self.text)
        self.assertIn("--release --expect-version", self.text)

    def test_release_tags_get_strict_validation(self):
        step = self.build_steps[self.step_index("--strict-release")]
        self.assertIn('if [ "$RELEASE_BUILD" = "true" ]', step["run"])
        release_runs = "\n".join(s.get("run", "") for s in self.jobs["release"]["steps"])
        self.assertIn("validate_manifest.py --strict-release release/dist/manifest.json", release_runs)
        self.assertIn("build_release.py verify --dist release/dist", release_runs)

    def test_signing_is_optional_and_gated_on_the_secret(self):
        job_text = self.jobs["build"]["text"]
        self.assertIn("SIGNING_CONFIGURED: ${{ " + TAG_PUSH + " && secrets.HELEN_SIGNING_PFX_BASE64 != '' && "
                      "secrets.HELEN_SIGNING_PFX_PASSWORD != '' }}", job_text)
        signed = [s for s in self.build_steps if "secrets.HELEN_SIGNING" in json.dumps(s)]
        self.assertGreaterEqual(len(signed), 2)
        for step in signed:
            self.assertIn("env.RELEASE_BUILD == 'true' && env.SIGNING_CONFIGURED == 'true'", step.get("if", ""),
                          step.get("name"))
        unsigned = next(s for s in self.build_steps if s.get("name") == "Compile installer (unsigned)")
        self.assertIn("(env.RELEASE_BUILD != 'true' || env.SIGNING_CONFIGURED != 'true')", unsigned["if"])
        cleanup = next(s for s in self.build_steps if s.get("name") == "Remove signing certificate")
        self.assertEqual(cleanup["if"], "always() && env.RELEASE_BUILD == 'true' && env.SIGNING_CONFIGURED == 'true'")
        sign = next(s for s in self.build_steps if s.get("name") == "Compile and sign installer")
        self.assertIn('"/DSignToolName=helensign"', sign["run"])
        self.assertIn("verify /pa", sign["run"])

    def test_only_a_v_tag_push_can_reach_the_signing_certificate(self):
        """Branch pushes, pull requests and manual runs never decode the certificate or sign: every
        step that touches the signing secrets, the decoded certificate or signtool checks
        RELEASE_BUILD itself, and RELEASE_BUILD is true only for a push of a refs/tags/v* tag."""
        markers = ("secrets.HELEN_SIGNING", "SIGN_PASSWORD", "PFX_BASE64:", "helen-signing", "/DSignToolName")
        touching = [s for s in self.build_steps if any(m in json.dumps(s) for m in markers)]
        self.assertEqual([s.get("name") for s in touching],
                         ["Prepare signing certificate", "Compile and sign installer", "Remove signing certificate"])
        for step in touching:
            self.assertIn("env.RELEASE_BUILD == 'true'", step.get("if", ""), step.get("name"))
        release_build = self.workflow_env()["RELEASE_BUILD"]
        for clause in ("github.event_name == 'push'", "github.ref_type == 'tag'",
                       "startsWith(github.ref, 'refs/tags/v')"):
            self.assertIn(clause, release_build)
        self.assertNotIn("||", release_build)
        self.assertNotIn("!", release_build)
        # The signing state is reported as signed only on a tag build with the secrets present.
        record = self.step_named("build", "Record signing state")["run"]
        self.assertIn('[ "$RELEASE_BUILD" = "true" ] && [ "$INNO_AVAILABLE" = "true" ] && '
                      '[ "$SIGNING_CONFIGURED" = "true" ]', record)

    def test_build_report_check_rejects_named_left_out_files(self):
        """The CI step before upload runs a one-liner over build-report.json; run that exact code
        against a real report (passes) and a report that names a file (fails)."""
        step = self.step_named("build", "Check the build report names no left-out file")
        self.assertEqual(step["shell"], "bash")
        names = [s.get("name") for s in self.build_steps]
        upload = next(i for i, s in enumerate(self.build_steps) if s.get("uses", "").startswith("actions/upload-artifact"))
        self.assertLess(names.index(step["name"]), upload)
        match = re.search(r'python -I -B -c "(.+)" build/ci/out/build-report\.json', step["run"])
        self.assertIsNotNone(match, step["run"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            check = root / "check_report.py"
            check.write_text(match.group(1) + "\n", encoding="utf-8")
            payload = write_payload(root / "payload")
            put(payload, f"ui/.env.{TERM}", "TOKEN=1\n")
            code, report = run_json("build", "--input", payload, "--out", root / "out")
            self.assertEqual(code, 0, report)
            report_path = root / "out" / "build-report.json"
            self.assertTrue(report_path.is_file())
            proc = support.run_python(check, report_path, env=support.clean_env())
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("0 left-out entries", proc.stdout)
            doc = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(doc["stage"]["excludedCounts"], {"secret": 1})
            doc["stage"]["excluded"][0]["path"] = f"ui/.env.{TERM}"
            leaky = write_json(root / "leaky.json", doc)
            proc = support.run_python(check, leaky, env=support.clean_env())
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("1 left-out entries", proc.stdout)

    def test_release_job_creates_a_draft_with_least_privilege(self):
        release = self.jobs["release"]
        self.assertEqual(release["keys"]["if"], TAG_PUSH)
        self.assertIn("contents: write", release["text"])
        self.assertNotIn("contents: write", self.jobs["build"]["text"] + self.jobs["checks"]["text"])
        create = "\n".join(s.get("run", "") for s in release["steps"])
        self.assertIn("gh release create", create)
        self.assertIn("--draft", create)
        for job in self.jobs.values():
            for step in job["steps"]:
                if step.get("uses", "").startswith("actions/checkout"):
                    self.assertIn("persist-credentials: false", step.get("with", ""))

    def test_downloads_are_https_only_and_digest_checked(self):
        self.assertIn('echo "$INNO_SETUP_SHA256  $setup" | sha256sum --check --strict', self.text)
        self.assertIn('--input-sha256 "$PAYLOAD_SHA256"', self.text)
        for line in self.text.splitlines():
            if "curl " in line:
                self.assertIn("--proto '=https'", line)

    def test_internal_cert_signing_is_gated_cleaned_and_flagged(self):
        prepare = self.step_named("build", "Prepare signing certificate")
        self.assertIn("INTERNAL_CER_BASE64: ${{ vars.HELEN_SIGNING_INTERNAL_CER_BASE64 }}", prepare["env"])
        self.assertIn("internal_cert_thumbprint=", prepare["run"])
        sign = self.step_named("build", "Compile and sign installer")
        self.assertIn("INTERNAL_CER: ${{ steps.cert.outputs.internal_cer }}", sign["env"])
        self.assertIn('certutil.exe -addstore Root "!INTERNAL_CER!"', sign["run"])
        self.assertLess(sign["run"].index("certutil.exe -addstore Root"), sign["run"].index("verify /pa /all"))
        cleanup = self.step_named("build", "Remove signing certificate")
        self.assertIn("INTERNAL_CERT_THUMBPRINT: ${{ steps.cert.outputs.internal_cert_thumbprint }}", cleanup["env"])
        self.assertIn('certutil.exe -delstore Root "$INTERNAL_CERT_THUMBPRINT"', cleanup["run"])
        record = self.step_named("build", "Record signing state")
        self.assertIn("INTERNAL-CERT SIGNED draft", record["run"])
        self.assertIn("internal_cert: ${{ steps.signed.outputs.internal_cert }}", self.jobs["build"]["text"])
        notes = self.step_named("release", "Create draft release")
        self.assertIn("INTERNAL_CERT: ${{ needs.build.outputs.internal_cert }}", notes["env"])
        self.assertIn("INTERNAL-CERT SIGNED", notes["run"])
        self.assertIn("do not publish publicly", notes["run"])


if __name__ == "__main__":
    unittest.main()
