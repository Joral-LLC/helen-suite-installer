"""Tests for installer/windows/build_release.py and .github/workflows/release.yml.

Standard library only; every build runs in a TemporaryDirectory. Fixtures that look like leaks
(private key headers, drive prefixes, the banned scripting host) are assembled at runtime from
fragments, so the repository-wide leak scan also covers this file.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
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
WORKFLOW_REL = ".github/workflows/release.yml"

DASHES = "-" * 5
KEY_WORDS = "PRIV" + "ATE KEY"
PEM_HEADER = DASHES + "BEGIN OPENSSH " + KEY_WORDS + DASHES
DRIVE = "".join(["C", ":"])
HOST_WORD = "".join(["p", "o", "wer", "s", "hell"])
SHORT_HOST = "".join(["p", "w", "sh"])
HOST_EXT = "".join([".", "p", "s1"])
DEFAULT_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


def manifest_doc() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


MODULE_IDS = [item["id"] for item in manifest_doc()["wave2OptionalModules"]]
LAYOUT = BR.load_layout(ISS, MODULE_IDS)
RELEASE = manifest_doc()["version"]


def pinned_manifest() -> dict:
    """The repository manifest with every placeholder except the module digests filled in."""
    doc = manifest_doc()
    for component in doc["wave1Core"]["components"]:
        component["pinnedCommit"] = hashlib.sha1(component["id"].encode("utf-8")).hexdigest()
    doc["runtime"]["embeddedPython"] = {"version": "3.14.6",
                                        "sha256": hashlib.sha256(b"embedded runtime").hexdigest()}
    return doc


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
    """A non-smoke payload in the stage layout helen-suite.iss installs."""
    for rel in LAYOUT.required_files:
        put(root, rel, f"payload file {rel}\n")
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
    CORE_FOLDERS = ["runtime/python", "launcher", "ui", "operating-layer", "mnemonic-vault", "gut-layer"]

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
            self.assertIn(folder.split("/", 1)[0], removed, folder)

    def test_required_files_cover_runtime_launcher_and_mcp_entrypoints(self):
        required = set(LAYOUT.required_files)
        self.assertIn("runtime/python/python.exe", required)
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
                                                    "module_manager.py"])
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

        reasons = {item["path"]: item["reason"] for item in report["stage"]["excluded"]}
        for name in SECRET_NAMES:
            self.assertEqual(reasons[f"launcher/{name}"], "secret")
        self.assertEqual(reasons["launcher/__pycache__/"], "transient")
        self.assertNotIn("launcher/.env.example", reasons)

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
        excluded = {item["path"] for item in report["server"]["excluded"] if item["reason"] == "secret"}
        self.assertEqual(excluded, set(SECRET_NAMES))
        self.assertEqual(report["warnings"], [])

    def test_private_key_content_in_payload_is_refused(self):
        for header in private_key_headers():
            with self.subTest(header=header[:20]):
                payload = write_payload(self.tmp / f"p{len(list(self.tmp.iterdir()))}")
                put(payload, "launcher/notes.txt", "notes\n" + header + "\nAAAA\n")
                out = self.tmp / f"out-{len(list(self.tmp.iterdir()))}"
                code, report = self.build(payload, out)
                self.assert_refused(code, report, "secret")
                self.assertIn("launcher/notes.txt", report["error"]["message"])
                self.assertFalse(out.exists())

    def test_private_key_content_in_server_bundle_is_refused(self):
        server = write_server(self.tmp / "server")
        put(server, "config/tls.txt", PEM_HEADER + "\n")
        out = self.tmp / "out"
        code, report = self.build(self.payload(), out, server=server)
        self.assert_refused(code, report, "secret")
        self.assertFalse(out.exists())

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
        code, report = self.build(self.payload(), out, "--release")
        self.assert_refused(code, report, "manifest")
        self.assertIn("--strict-release", report["error"]["message"])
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

    def test_checks_job_runs_the_three_gates(self):
        runs = [step.get("run", "") for step in self.jobs["checks"]["steps"]]
        for command in ("python -I -B -m unittest discover -s tests -v", "python -I -B tools/privacy_leak_scan.py",
                        "python -I -B tools/validate_manifest.py manifest.json"):
            self.assertIn(command, runs)
        self.assertIn("windows-latest", self.jobs["checks"]["keys"]["runs-on"])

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
        self.assertIn("RELEASE_BUILD: ${{ startsWith(github.ref, 'refs/tags/v') }}", self.jobs["build"]["text"])
        release_runs = "\n".join(s.get("run", "") for s in self.jobs["release"]["steps"])
        self.assertIn("validate_manifest.py --strict-release release/dist/manifest.json", release_runs)
        self.assertIn("build_release.py verify --dist release/dist", release_runs)

    def test_signing_is_optional_and_gated_on_the_secret(self):
        job_text = self.jobs["build"]["text"]
        self.assertIn("SIGNING_CONFIGURED: ${{ secrets.HELEN_SIGNING_PFX_BASE64 != '' && "
                      "secrets.HELEN_SIGNING_PFX_PASSWORD != '' }}", job_text)
        signed = [s for s in self.build_steps if "secrets.HELEN_SIGNING" in json.dumps(s)]
        self.assertGreaterEqual(len(signed), 2)
        for step in signed:
            self.assertIn("env.SIGNING_CONFIGURED == 'true'", step.get("if", ""), step.get("name"))
        unsigned = next(s for s in self.build_steps if s.get("name") == "Compile installer (unsigned)")
        self.assertIn("env.SIGNING_CONFIGURED != 'true'", unsigned["if"])
        cleanup = next(s for s in self.build_steps if s.get("name") == "Remove signing certificate")
        self.assertTrue(cleanup["if"].startswith("always()"))
        sign = next(s for s in self.build_steps if s.get("name") == "Compile and sign installer")
        self.assertIn('"/DSignToolName=helensign"', sign["run"])
        self.assertIn("verify /pa", sign["run"])

    def test_release_job_creates_a_draft_with_least_privilege(self):
        release = self.jobs["release"]
        self.assertEqual(release["keys"]["if"], "startsWith(github.ref, 'refs/tags/v')")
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


if __name__ == "__main__":
    unittest.main()
