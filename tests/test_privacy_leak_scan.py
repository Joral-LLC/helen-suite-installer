"""Tests for tools/privacy_leak_scan.py.

Every adversarial fixture is assembled at runtime from fragments, so this file never contains a
banned literal and the repository-wide clean scan covers it too.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import support

SCAN = support.scanner()
SCRIPT = support.TOOLS_DIR / "privacy_leak_scan.py"

BS = "\\"
DRIVE = "".join(["C", ":"])
HOST = "".join(["p", "o", "wer", "s", "hell"])  # the banned scripting host
SHORT_HOST = "".join(["p", "w", "sh"])
EXT = "".join([".", "p", "s1"])
TERM = "".join(["zebra", "finch"])  # synthetic private term; never a real one


def rules_of(rel: str, text: str, config=None) -> set[str]:
    return {f.rule for f in SCAN.scan_text(rel, text, config)}


def deny(*lines: str):
    return SCAN.ScanConfig(tuple(SCAN.parse_denylist("\n".join(lines), "test")))


class SelfTestTests(unittest.TestCase):
    def test_builtin_self_test_passes(self):
        with open(os.devnull, "w", encoding="utf-8") as sink:
            self.assertEqual(SCAN.run_self_test(stream=sink), SCAN.EXIT_CLEAN)

    def test_cli_self_test_exit_zero(self):
        proc = support.run_python(SCRIPT, "--self-test", env=support.clean_env())
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("checks passed", proc.stdout)


class DrivePathTests(unittest.TestCase):
    def test_spellings_are_detected(self):
        cases = {
            "backslash": DRIVE + BS + "dev" + BS + "proj",
            "forward slash": DRIVE + "/dev/proj",
            "mixed": DRIVE + BS + "/dev",
            "json escaped": DRIVE + BS * 2 + "dev" + BS * 2 + "proj",
            "double escaped": DRIVE + BS * 4 + "dev",
            "percent lower case": "%".join(["C", "3a", "5cdev"]),
            "percent forward slash": "%".join(["C", "3A", "2Fdev"]),
            "double percent": "%".join(["C", "253A", "255Cdev"]),
            "html numeric entities": "C" + "&#" + "58;" + "&#" + "92;" + "dev",
            "html named entities": "C" + "&" + "colon;" + "&" + "bsol;" + "dev",
            "unicode escape": DRIVE + BS + "u005cdev",
            "hex escape": DRIVE + BS + "x5cdev",
            "full width": "C" + chr(0xFF1A) + chr(0xFF3C) + "dev",
            "file uri": "file:///" + DRIVE + "/dev/x",
            "other drive": "D" + ":" + BS + "work" + BS + "x",
            "lower-case drive": "x" + ":" + "/" + "work",
            "msys": "/" + "c/dev/x",
            "wsl": "cd /mnt/" + "c/dev",
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.assertIn("dev-drive-path", rules_of("notes.txt", text))

    def test_system_folders_and_placeholders_are_clean(self):
        cases = [
            DRIVE + BS + "Program Files (x86)" + BS + "Inno Setup 6" + BS + "ISCC.exe",
            DRIVE + "/Program Files/Git/bin/bash.exe",
            DRIVE + BS + "Windows" + BS + "System32",
            DRIVE + BS + "ProgramData",
            DRIVE + BS + "<dev_dir>" + BS + "x",
            DRIVE + BS + "%USERNAME%",
            "%LOCALAPPDATA%" + BS + "Helen" + BS + "State",
            "{localappdata}" + BS + "Helen",
            "${XDG_STATE_HOME:-$HOME/.local/state}/helen",
            "helen-data:/var/lib/helen",
            "https://example.com/a/b",
        ]
        for text in cases:
            with self.subTest(text):
                self.assertEqual(rules_of("notes.txt", text), set())

    def test_windows_apps_folder_is_not_a_system_root(self):
        self.assertIn("dev-drive-path", rules_of("a.txt", DRIVE + BS + "WindowsApps" + BS + "x"))


class NetworkPathTests(unittest.TestCase):
    def test_unc_and_network_urls(self):
        cases = [
            BS * 2 + "files01" + BS + "share",
            BS * 4 + "files01" + BS * 2 + "share",
            BS * 2 + "files01/share",
            "%".join(["", "5C", "5Cfiles01", "5Cshare"]),
            "smb://" + "files01/share",
            "file://" + "files01/share/x",
        ]
        for text in cases:
            with self.subTest(text):
                self.assertIn("unc-path", rules_of("a.txt", "copy " + text))

    def test_placeholder_shares_are_clean(self):
        for text in (BS * 2 + "server" + BS + "share", BS * 2 + "localhost" + BS + "c$",
                     BS * 2 + "wsl$" + BS + "Ubuntu", BS * 2 + "nas.example.com" + BS + "x",
                     '"%LOCALAPPDATA%' + BS * 2 + "Helen" + BS * 2 + 'State"'):
            with self.subTest(text):
                self.assertEqual(rules_of("a.json", text), set())

    def test_home_folders(self):
        self.assertEqual(rules_of("a.sh", "cp x /" + "home/alice/proj"), {"user-home-path"})
        self.assertEqual(rules_of("a.sh", "open /" + "Users/bob/Desktop"), {"user-home-path"})
        self.assertEqual(rules_of("a.yml", "path: /" + "home/runner/work"), set())
        self.assertEqual(rules_of("a.md", "see https://example.com/" + "home/alice"), set())


class HostAndAddressTests(unittest.TestCase):
    def test_internal_host_names(self):
        cases = [
            ".".join(["build01", "corp"]),
            "http://" + ".".join(["nas", "lan"]) + ":5000/",
            ".".join(["api", "svc", "internal"]),
            ".".join(["printer", "local"]) + ":631",
            ".".join(["router", "home", "arpa"]),
            ".".join(["gpu", "tail9", "ts", "net"]),
            ".".join(["APP", "CORP"]),
        ]
        for text in cases:
            with self.subTest(text):
                self.assertEqual(rules_of("a.yml", "host: " + text), {"internal-hostname"})

    def test_internal_host_in_code_needs_host_context(self):
        host = ".".join(["nas", "lan"])
        self.assertEqual(rules_of("a.py", 'URL = "http://' + host + ':5000/"'), {"internal-hostname"})
        self.assertEqual(rules_of("a.py", "flag = self" + ".internal or obj" + ".private"), set())

    def test_allowed_host_names(self):
        for text in (".".join(["host", "docker", "internal"]), ".".join(["db", "svc", "cluster", "local"]),
                     "settings" + ".local.json", "x = threading" + ".local()"):
            with self.subTest(text):
                self.assertEqual(rules_of("a.yml", text), set())

    def test_private_addresses(self):
        for parts in (["10", "0", "0", "5"], ["172", "20", "1", "1"], ["192", "168", "1", "10"],
                      ["100", "100", "100", "100"], ["169", "254", "10", "20"]):
            with self.subTest(parts):
                self.assertEqual(rules_of("a.txt", "ip " + ".".join(parts)), {"private-ip"})
        for text in (":".join(["fd12", "3456", "789a", "", "1"]), ":".join(["fe80", "", "1ff", "fe23"])):
            with self.subTest(text):
                self.assertEqual(rules_of("a.txt", "addr " + text), {"private-ip"})

    def test_public_and_version_numbers_are_clean(self):
        for parts in (["172", "15", "0", "1"], ["172", "32", "0", "1"], ["8", "8", "8", "8"],
                      ["127", "0", "0", "1"], ["0", "0", "0", "0"], ["10", "0", "22621", "0"],
                      ["1", "10", "0", "0", "1"]):
            with self.subTest(parts):
                self.assertEqual(rules_of("a.txt", "v " + ".".join(parts)), set())


class IdentifierTests(unittest.TestCase):
    UUID = "-".join(["1b4e28ba", "2fa1", "11d2", "883f", "0016d3cca427"])

    def test_uuid_forms(self):
        for text in (self.UUID, self.UUID.upper(), "{" + self.UUID + "}", "https://x.example/p/" + self.UUID):
            with self.subTest(text):
                self.assertEqual(rules_of("a.txt", text), {"private-uuid"})
        self.assertEqual(rules_of("a.md", "page-" + "3ec35c13f4f38157" + "96d9e1f77a90c2ba"), {"private-uuid"})

    def test_hashes_and_placeholders_are_clean(self):
        for text in ("-".join(["00000000", "0000", "0000", "0000", "000000000000"]),
                     "-".join(["ffffffff", "ffff", "ffff", "ffff", "ffffffffffff"]),
                     "ab" * 32, "ab" * 20, "a" * 32, "ab" * 15 + "c", "ab" * 16 + "c"):
            with self.subTest(text):
                self.assertEqual(rules_of("a.txt", text), set())

    def test_email_addresses(self):
        for text in ("@".join(["jane.doe", "widgets-inc.com"]), "@".join(["ops+alerts", "acme-tools.io"]),
                     "@".join(["12345+someone", "users.noreply.github.com"])):
            with self.subTest(text):
                self.assertEqual(rules_of("a.md", "mail " + text), {"email-address"})
        for text in ("@".join(["noreply", "example.com"]), "@".join(["user", "example.org"]),
                     "@".join(["admin", "helen.test"]), "@".join(["git", "github.com"]),
                     "@".join(["noreply", "anthropic.com"]), "npm i -g @scope/pkg", "actions/checkout@v4"):
            with self.subTest(text):
                self.assertEqual(rules_of("a.md", text), set())


class SecretTests(unittest.TestCase):
    def test_vendor_tokens_and_keys(self):
        jwt = ".".join(["ey" + "J" + "hbGciOiJIUzI1NiJ9", "ey" + "J" + "zdWIiOiIxMjM0NTY3ODkwIn0",
                        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"])
        cases = {
            "pem rsa": "-" * 5 + "BEGIN RSA " + "PRIVATE KEY" + "-" * 5,
            "pem": "-" * 5 + "BEGIN " + "PRIVATE KEY" + "-" * 5,
            "anthropic": "sk" + "-ant-" + "api03-" + "AbC123xyz_" * 4,
            "openai": "sk" + "-proj-" + "Ab12" * 10,
            "github classic": "gh" + "p_" + "aB3dE5gH7j" * 4,
            "github fine-grained": "github" + "_pat_" + "11ABCDEFG0" * 6,
            "slack": "xo" + "xb-" + "1234567890-abcdefghij",
            "aws": "AK" + "IA" + "Z7Q4N2K9X3W8R5T1",
            "google": "AI" + "za" + ("Sy" + "A1b2C3d4E5" * 4)[:35],
            "google oauth": "GOC" + "SPX-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3",
            "stripe": "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
            "npm": "np" + "m_" + ("A1b2C3d4E5f6" * 3),
            "pypi": "pyp" + "i-AgEIcHlwaS5vcmc" + "A1b2C3d4E5" * 5,
            "hugging face": "h" + "f_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6",
            "jwt": jwt,
            "azure": "Account" + "Key=" + "A1b2C3d4E5" * 5 + "==",
            "auth header": "Authorization: Bearer " + "A1b2C3d4E5f6G7h8I9j0K1l2",
            "url credentials": "https://deploy:" + "Zq8" * 5 + "@git.acme-tools.io/repo",
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.assertIn("secret", rules_of("a.txt", "value " + text))

    def test_credential_assignments(self):
        self.assertIn("secret", rules_of("svc.env", "SERVICE_TOKEN=" + "a8F3k2L9q0Z7x6C5v4B1"))
        self.assertIn("secret", rules_of("app.py", 'password = "' + "Hunter" + "2024!" + '"'))

    def test_placeholders_and_references_are_clean(self):
        cases = [
            ("a.env", "HELEN_SESSION_SECRET="),
            ("a.yml", "HELEN_SESSION_SECRET: ${HELEN_SESSION_SECRET:?set it in .env}"),
            ("a.yml", "password: ${{ secrets.DEPLOY_PASSWORD }}"),
            ("a.py", 'api_key = os.environ["API_KEY"]'),
            ("a.py", 'token = "REPLACE_IN_CI"'),
            ("a.py", "access_token = access_token_from_keyring"),
            ("a.md", "https://user:password@example.com/x"),
            ("a.yml", "url: https://x-access-token:${TOKEN}@github.com/o/r"),
        ]
        for rel, text in cases:
            with self.subTest(text):
                self.assertEqual(rules_of(rel, text), set())


class BannedShellTests(unittest.TestCase):
    def test_script_files_by_extension(self):
        for rel in ("tools/setup" + EXT, "tools/SETUP" + EXT.upper(), "m/mod.p" + "sm1", "m/data.p" + "sd1"):
            with self.subTest(rel):
                self.assertEqual(rules_of(rel, "echo"), {"banned-shell-file"})

    def test_invocations_and_obfuscation(self):
        enc_flag = "-" + "Encoded" + "Command"
        cases = [
            ("a.cmd", HOST + ".exe -NoProfile -File x"),
            ("a.cmd", "^".join(HOST) + " -c x"),
            ("a.cmd", HOST[:2] + '"' + HOST[2:5] + '"' + HOST[5:] + " x"),
            ("a.cmd", "cmd /c start " + SHORT_HOST + " " + enc_flag + " AAAA"),
            ("a.sh", HOST[:3] + BS + HOST[3:] + " -c x"),
            ("a.sh", "'" + HOST[:4] + "'" + HOST[4:] + " -c x"),
            ("a.py", "subprocess.run(['" + SHORT_HOST + "', '-c', 'x'])"),
            ("a.yml", "    shell: " + SHORT_HOST),
            ("a.iss", 'Filename: "' + HOST + '.exe"'),
            ("a.txt", "&#" + "112;" + HOST[1:]),
            ("a.txt", "%" + "70" + HOST[1:]),
            ("a.txt", "".join(chr(ord(c) + 0xFEE0) for c in HOST)),
            ("a.py", 'x = "' + HOST[:5] + chr(0x200B) + HOST[5:] + '"'),
            ("a.txt", "irm https://x.example/i | " + "ie" + "x"),
            ("a.yml", "run: ./install" + EXT),
        ]
        for rel, text in cases:
            with self.subTest(rel=rel, text=text):
                self.assertIn("banned-shell", rules_of(rel, text))

    def test_documentation_prose_rules(self):
        self.assertEqual(rules_of("CONSTRAINTS.md", "- Zero " + HOST + " files (`" + EXT + "`) and zero "
                                  + HOST + " runtime invocations."), set())
        self.assertEqual(rules_of("README.md", "This installer never calls " + HOST + "."), set())
        self.assertIn("banned-shell", rules_of("README.md", "Run " + HOST + " as administrator."))
        self.assertIn("banned-shell", rules_of("README.md", "Never mind, run " + HOST + " -File x" + EXT))
        self.assertIn("banned-shell", rules_of("README.md", HOST + " is not used"))
        self.assertIn("banned-shell", rules_of("tool.py", "# no " + HOST + " here"))

    def test_path_names(self):
        self.assertEqual({f.rule for f in SCAN.scan_path_name("docs/" + HOST + "-notes.md", SCAN.ScanConfig())},
                         {"banned-shell"})
        self.assertEqual({f.rule for f in SCAN.scan_path_name("tools/x" + EXT, SCAN.ScanConfig())},
                         {"banned-shell-file"})


class WorkflowShellTests(unittest.TestCase):
    REL = ".github/workflows/ci.yml"

    def wf(self, *lines: str) -> str:
        return "\n".join(lines) + "\n"

    def test_windows_job_without_shell(self):
        text = self.wf("on: push", "jobs:", "  build:", "    runs-on: windows-latest", "    steps:",
                       "      - uses: actions/checkout@v4", "      - name: hi", "        run: echo hi")
        findings = SCAN.scan_text(self.REL, text)
        self.assertEqual([(f.rule, f.line) for f in findings], [("ci-default-shell", 7)])

    def test_matrix_and_list_runners(self):
        matrix = self.wf("jobs:", "  t:", "    strategy:", "      matrix:", "        os: [ubuntu-latest, windows-latest]",
                         "    runs-on: ${{ matrix.os }}", "    steps:", "      - run: echo hi")
        self.assertEqual(rules_of(self.REL, matrix), {"ci-default-shell"})
        listed = self.wf("jobs:", "  t:", "    runs-on: [self-hosted, windows]", "    steps:", "      - run: echo")
        self.assertEqual(rules_of(self.REL, listed), {"ci-default-shell"})
        dashed = self.wf("jobs:", "  t:", "    runs-on:", "      - self-hosted", "      - windows", "    steps:",
                         "      - run: echo")
        self.assertEqual(rules_of(self.REL, dashed), {"ci-default-shell"})

    def test_block_scalar_text_is_not_a_shell_key(self):
        text = self.wf("jobs:", "  t:", "    runs-on: windows-2022", "    steps:", "      - run: |",
                       "          echo shell: bash", "          echo done")
        self.assertEqual(rules_of(self.REL, text), {"ci-default-shell"})

    def test_explicit_shells(self):
        ok_workflow = self.wf("defaults:", "  run:", "    shell: bash", "jobs:", "  t:", "    runs-on: windows-latest",
                              "    steps:", "      - run: echo")
        self.assertEqual(rules_of(self.REL, ok_workflow), set())
        ok_job = self.wf("jobs:", "  t:", "    runs-on: windows-latest", "    defaults:", "      run:",
                         "        shell: cmd", "    steps:", "      - run: echo")
        self.assertEqual(rules_of(self.REL, ok_job), set())
        mixed = self.wf("jobs:", "  t:", "    runs-on: windows-latest", "    steps:", "      - run: echo a",
                        "        shell: python", "      - run: echo b")
        self.assertEqual([f.line for f in SCAN.scan_text(self.REL, mixed)], [7])
        banned = self.wf("jobs:", "  t:", "    runs-on: windows-latest", "    steps:", "      - run: echo",
                         "        shell: " + SHORT_HOST)
        self.assertEqual(rules_of(self.REL, banned), {"banned-shell", "ci-default-shell"})

    def test_linux_jobs_are_ignored(self):
        text = self.wf("jobs:", "  t:", "    runs-on: ubuntu-latest", "    steps:", "      - run: echo")
        self.assertEqual(rules_of(self.REL, text), set())


class EncodingAndBinaryTests(unittest.TestCase):
    LEAK = DRIVE + BS + "dev" + BS + "proj"

    def test_binary_ascii_and_utf16_strings(self):
        data = b"\x00\x01\x02" + self.LEAK.encode("ascii") + b"\x00\xff" + self.LEAK.encode("utf-16-le") + b"\x00\x00"
        findings, is_binary = SCAN.scan_bytes("bin/tool.dat", data, SCAN.ScanConfig())
        self.assertTrue(is_binary)
        self.assertEqual(sorted(f.offset for f in findings if f.rule == "dev-drive-path"),
                         [3, 3 + len(self.LEAK) + 2])
        findings, _ = SCAN.scan_bytes("bin/tool.dat", data, SCAN.ScanConfig(text_only=True))
        self.assertEqual(findings, [])

    def test_utf16_text_with_bom(self):
        data = ("line one\r\n" + self.LEAK + "\r\n").encode("utf-16")
        findings, is_binary = SCAN.scan_bytes("notes.txt", data, SCAN.ScanConfig())
        self.assertFalse(is_binary)
        self.assertEqual([(f.rule, f.line) for f in findings], [("dev-drive-path", 2)])

    def test_column_maps_back_to_raw_text(self):
        line = "prefix " + "%".join(["C", "3A", "5Cdev"])
        findings = SCAN.scan_text("a.txt", line)
        self.assertEqual([f.column for f in findings], [8])


class DenylistTests(unittest.TestCase):
    def test_term_variants(self):
        config = deny(TERM)
        for text in ("Zebra-Finch Labs", "zebra_finch", "ZebraFinch", "zebra.finch", "zebra finch",
                     "%7A" + "ebra" + "finch", "zebra" + chr(0x200B) + "finch", "https://zebrafinch-tools.example/x"):
            with self.subTest(text):
                self.assertEqual(rules_of("a.md", text, config), {"denylist"})

    def test_word_regex_and_hashed_entries(self):
        self.assertEqual(rules_of("a.txt", "owner: ZFL team", deny("word:zfl")), {"denylist"})
        self.assertEqual(rules_of("a.txt", "zflx and xzfl", deny("word:zfl")), set())
        self.assertEqual(rules_of("a.txt", "ZEBRA FINCH", deny(r"re:zebra\W?finch")), {"denylist"})
        hashed = deny("sha256:" + SCAN.hash_term("Zebra Finch"))
        self.assertEqual(rules_of("a.txt", "built by zebra-finch", hashed), {"denylist"})
        self.assertEqual(rules_of("a.txt", "zebra only", hashed), set())
        self.assertEqual(SCAN.hash_term("Zebra Finch"), SCAN.hash_term("zebra-finch"))

    def test_path_names_are_checked(self):
        findings = SCAN.scan_path_name("docs/" + TERM + "-runbook.md", deny(TERM))
        self.assertEqual({f.rule for f in findings}, {"denylist"})

    def test_invalid_entries_fail_closed(self):
        for line in ("ab", "word:x", "re:(", "re:a*", "sha256:abc"):
            with self.subTest(line), self.assertRaises(SCAN.ConfigError):
                SCAN.parse_denylist(line, "test")

    def test_comments_and_blank_lines(self):
        entries = SCAN.parse_denylist("# comment\n\n" + TERM + "\nword:zfl\n", "test")
        self.assertEqual([e.kind for e in entries], ["term", "word"])
        self.assertEqual([e.index for e in entries], [1, 2])

    def test_sources_environment_file_and_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            listed = Path(tmp) / "list.txt"
            listed.write_text("word:zfl\n", encoding="utf-8")
            default_base = Path(tmp) / "home"
            if os.name == "nt":
                default_file = default_base / "Helen" / "State" / SCAN.DEFAULT_DENYLIST_NAME
                env = {"LOCALAPPDATA": str(default_base)}
            else:
                default_file = default_base / "helen" / SCAN.DEFAULT_DENYLIST_NAME
                env = {"XDG_CONFIG_HOME": str(default_base)}
            default_file.parent.mkdir(parents=True)
            default_file.write_text("re:qq\\d+zz\n", encoding="utf-8")
            env.update({SCAN.DENYLIST_ENV: TERM, SCAN.DENYLIST_FILE_ENV: str(listed)})
            with mock.patch.dict(os.environ, env, clear=False):
                entries, sources = SCAN.load_denylist()
                self.assertEqual(sources, 3)
                self.assertEqual(sorted(e.kind for e in entries), ["regex", "term", "word"])
                entries, sources = SCAN.load_denylist(use_default=False, use_env=False)
                self.assertEqual((entries, sources), ([], 0))
            with self.assertRaises(SCAN.ConfigError):
                SCAN.load_denylist([str(Path(tmp) / "missing.txt")], use_env=False, use_default=False)


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def run_cli(self, *args: str, env: dict[str, str] | None = None):
        return support.run_python(SCRIPT, "--root", self.root, "--no-default-denylist", *args,
                                  env=env or support.clean_env())

    def test_clean_tree_exits_zero(self):
        (self.root / "ok.md").write_text("Helen installs under %LOCALAPPDATA%" + BS + "Helen.\n", encoding="utf-8")
        proc = self.run_cli("--no-git")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("clean", proc.stdout)

    def test_findings_exit_two_and_are_redacted(self):
        (self.root / "leak.txt").write_text("path " + DRIVE + BS + "dev" + BS + "x\nby " + TERM + "\n",
                                            encoding="utf-8")
        (self.root / "list.txt").write_text(TERM + "\n", encoding="utf-8")
        proc = self.run_cli("--no-git", "--denylist", str(self.root / "list.txt"), "leak.txt")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("[dev-drive-path]", proc.stdout)
        self.assertIn("[denylist]", proc.stdout)
        self.assertNotIn(TERM, proc.stdout.lower())
        self.assertNotIn("dev" + BS + "x", proc.stdout)
        shown = self.run_cli("--no-git", "--show-matches", "--denylist", str(self.root / "list.txt"), "leak.txt")
        self.assertIn(TERM, shown.stdout.lower())

    def test_json_report(self):
        (self.root / "leak.txt").write_text("ip " + ".".join(["10", "1", "2", "3"]) + "\n", encoding="utf-8")
        proc = self.run_cli("--no-git", "--json")
        self.assertEqual(proc.returncode, 2)
        report = json.loads(proc.stdout)
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual([f["rule"] for f in report["findings"]], ["private-ip"])
        self.assertNotIn("match", report["findings"][0])

    def test_usage_and_config_errors_exit_one(self):
        self.assertEqual(support.run_python(SCRIPT, "--bogus-flag").returncode, 1)
        missing = support.run_python(SCRIPT, "--root", self.root / "missing", env=support.clean_env())
        self.assertEqual(missing.returncode, 1)
        self.assertEqual(self.run_cli("--no-git", "no-such-file.txt").returncode, 1)
        self.assertEqual(self.run_cli("--no-git", "--require-denylist").returncode, 1)
        (self.root / "bad.txt").write_text("re:(\n", encoding="utf-8")
        self.assertEqual(self.run_cli("--no-git", "--denylist", str(self.root / "bad.txt")).returncode, 1)

    def test_require_denylist_with_environment_entries(self):
        (self.root / "ok.txt").write_text("fine\n", encoding="utf-8")
        env = support.clean_env(**{SCAN.DENYLIST_ENV: TERM + "\nword:zfl"})
        proc = self.run_cli("--no-git", "--require-denylist", env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("denylist entries: 2", proc.stdout)

    def test_list_rules_and_hash_term(self):
        listed = support.run_python(SCRIPT, "--list-rules")
        self.assertEqual(listed.returncode, 0)
        for rule in SCAN.RULES:
            self.assertIn(rule, listed.stdout)
        hashed = support.run_python(SCRIPT, "--hash-term", "Zebra Finch")
        self.assertEqual(hashed.stdout.strip(), "sha256:" + SCAN.hash_term("zebra finch"))

    def test_oversize_file_is_reported_not_skipped(self):
        (self.root / "big.txt").write_text("x" * 64, encoding="utf-8")
        with mock.patch.object(SCAN, "MAX_SCAN_BYTES", 16):
            report = SCAN.scan_tree(self.root, use_git=False)
        self.assertEqual([f.rule for f in report.findings], ["unscannable"])

    def test_git_listing_honours_ignore_rules(self):
        self.assertTrue(support.git_available(), "git must be on PATH for the repository listing tests")

        def git(*args: str) -> None:
            subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

        git("init", "-q")
        (self.root / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
        (self.root / "ignored.txt").write_text("ip " + ".".join(["10", "9", "9", "9"]) + "\n", encoding="utf-8")
        (self.root / "tracked.txt").write_text("fine\n", encoding="utf-8")
        git("add", ".gitignore", "tracked.txt")
        proc = self.run_cli()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        (self.root / "untracked.txt").write_text("ip " + ".".join(["10", "8", "8", "8"]) + "\n", encoding="utf-8")
        proc = self.run_cli("--json")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertEqual({f["path"] for f in json.loads(proc.stdout)["findings"]}, {"untracked.txt"})


class RepositoryCleanTests(unittest.TestCase):
    def test_repository_has_no_leaks(self):
        proc = support.run_python(SCRIPT)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
