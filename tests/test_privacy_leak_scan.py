"""Tests for tools/privacy_leak_scan.py.

Every adversarial fixture is assembled at runtime from fragments, so this file never contains a
banned literal and the repository-wide clean scan covers it too.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import lzma
import os
import struct
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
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
    # Clearly synthetic (1111..., 2222, 4333, 8444, 5555...); never a real record id.
    UUID = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])

    def test_uuid_forms(self):
        for text in (self.UUID, self.UUID.upper(), "{" + self.UUID + "}", "https://x.example/p/" + self.UUID):
            with self.subTest(text):
                self.assertEqual(rules_of("a.txt", text), {"private-uuid"})
        self.assertEqual(rules_of("a.md", "page-" + "1111111122224333" + "8444555555555555"), {"private-uuid"})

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

    def test_windows_module_imports_are_not_email_addresses(self):
        # Inno Setup and other Win32 import declarations name 'Function@module.dll'.
        for text in ("external 'GetFileAttributesW@kernel32.dll stdcall';", "MessageBoxW@user32.dll",
                     "Setup@helper.EXE", "Init@driver.sys"):
            with self.subTest(text):
                self.assertEqual(rules_of("setup.iss", text), set())
        for text in ("@".join(["jane.doe", "widgets-inc.dll.com"]), "@".join(["ops", "dll.example-corp.net"])):
            with self.subTest(text):
                self.assertEqual(rules_of("a.md", "mail " + text), {"email-address"})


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

    def test_documented_placeholders_are_clean(self):
        cases = [
            ("a.env", "API_KEY=changeme"),
            ("a.env", "CLIENT_SECRET=<your-client-secret>"),
            ("a.env", "TOKEN=" + "x" * 16),
            ("a.env", "PASSWORD=$HELEN_DB_PASSWORD"),
            ("a.env", "API_KEY=%HELEN_API_KEY%"),
            ("a.env", "API_KEY=${HELEN_API_KEY}"),
            ("a.env", "SECRET=your_secret_here"),
        ]
        for rel, text in cases:
            with self.subTest(text):
                self.assertEqual(rules_of(rel, text), set())

    def test_placeholder_words_do_not_hide_a_real_secret(self):
        """A placeholder word next to real secret material is still a secret: only an exact
        placeholder (vocabulary words, a reference, one repeated character) is let through."""
        cases = [
            ("a.env", "API_TOKEN=" + "test_" + "a8F3k2L9q0Z7x6C5v4B1"),
            ("a.env", "SECRET_KEY=" + "changeme" + "A1b2C3d4E5f6G7h8"),
            ("a.yml", "token: " + "your-token-" + "a8F3k2L9q0Z7x6C5"),
            ("a.py", "password = '" + "dummy" + "Hunter" + "2024!'"),
            ("a.py", 'password = "' + "Password" + "2024!" + '"'),
            ("a.env", "API_TOKEN=" + "example" + "9f8e7d6c5b4a3f2e1d0c"),
            ("a.env", "CLIENT_SECRET=" + "<your-" + "a8F3k2L9q0Z7x6C5>"),
            ("a.env", "API_KEY=" + "REPLACE_ME_" + "a8F3k2L9q0Z7x6C5"),
            ("a.txt", "https://bot:" + "example" + "Q7f2" * 4 + "@git.example.org/x"),
        ]
        for rel, text in cases:
            with self.subTest(text):
                self.assertIn("secret", rules_of(rel, text))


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

    def test_utf16_segments_inside_text_prefixed_files(self):
        """UTF-16 strings are found anywhere in a file: after an ASCII header, in big-endian
        order, and far past the sniffed prefix of an otherwise plain text file."""
        header = b"header line\n"
        late = b"a" * (SCAN.BINARY_SNIFF_BYTES + 100) + b"\n"
        cases = {
            "little-endian after a text header": (header, self.LEAK.encode("utf-16-le"), len(header)),
            "big-endian after a text header": (header, self.LEAK.encode("utf-16-be"), len(header)),
            "little-endian after the sniffed prefix": (late, self.LEAK.encode("utf-16-le"), len(late)),
            "big-endian after the sniffed prefix": (late, self.LEAK.encode("utf-16-be"), len(late)),
            "big-endian in a binary file": (b"\x00\x01\x02\xff", self.LEAK.encode("utf-16-be"), 4),
        }
        for label, (prefix, wide, offset) in cases.items():
            with self.subTest(label):
                findings, _ = SCAN.scan_bytes("notes.txt", prefix + wide + b"\n", SCAN.ScanConfig())
                self.assertEqual([(f.rule, f.offset) for f in findings], [("dev-drive-path", offset)])

    def test_wide_strings_resolve_overlapping_runs(self):
        data = b"\x00" + "abcdefgh".encode("utf-16-le") + b"\x00"
        found = list(SCAN._wide_strings(data))
        self.assertEqual([text for _, text in found], ["abcdefgh"])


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

    def test_sources_read_the_given_environment_only(self):
        with mock.patch.dict(os.environ, {SCAN.DENYLIST_ENV: TERM}, clear=False):
            self.assertEqual(SCAN.load_denylist_sources(use_default=False, environ={}), [])
            sources = SCAN.load_denylist_sources(use_default=False, environ={SCAN.DENYLIST_ENV: "word:zfl"})
        self.assertEqual([(label, [e.kind for e in parsed]) for label, parsed in sources],
                         [("environment", ["word"])])

    def test_require_denylist_fails_closed_on_any_empty_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty-list.txt"
            empty.write_text("", encoding="utf-8")
            comments = Path(tmp) / "comments-list.txt"
            comments.write_text("# only a comment\n\n", encoding="utf-8")
            good = Path(tmp) / "good-list.txt"
            good.write_text(TERM + "\n", encoding="utf-8")
            cases = {
                "no source at all": ([], {}, "no denylist source"),
                "empty secret variable": ([], {SCAN.DENYLIST_ENV: ""}, "environment"),
                "blank secret variable": ([], {SCAN.DENYLIST_ENV: "  \n# x\n"}, "environment"),
                "file variable naming no file": ([], {SCAN.DENYLIST_FILE_ENV: os.pathsep}, "names no file"),
                "empty file": ([str(empty)], {}, "file 1"),
                "comment-only file beside a good one": ([str(good), str(comments)], {}, "file 2"),
                "empty variable beside a good file": ([str(good)], {SCAN.DENYLIST_ENV: ""}, "environment"),
            }
            for label, (files, environ, fragment) in cases.items():
                with self.subTest(label):
                    sources = SCAN.load_denylist_sources(files, use_default=False, environ=environ)
                    with self.assertRaises(SCAN.ConfigError) as caught:
                        SCAN.require_active_sources(sources)
                    message = str(caught.exception)
                    self.assertIn(fragment, message)
                    self.assertNotIn(tmp, message)
            sources = SCAN.load_denylist_sources([str(good)], use_default=False,
                                                 environ={SCAN.DENYLIST_ENV: "word:zfl"})
            SCAN.require_active_sources(sources)
            self.assertEqual([label for label, _ in sources], ["environment", "file 1"])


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

    def test_require_denylist_with_an_empty_secret_exits_one(self):
        (self.root / "ok.txt").write_text("fine\n", encoding="utf-8")
        proc = self.run_cli("--no-git", "--require-denylist", env=support.clean_env(**{SCAN.DENYLIST_ENV: ""}))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("environment", proc.stderr)
        proc = self.run_cli("--no-git", env=support.clean_env(**{SCAN.DENYLIST_ENV: ""}))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)  # without the flag: structural rules only

    def test_leaking_file_names_are_redacted_unless_show_matches(self):
        folder = self.root / ("client-" + TERM)
        folder.mkdir()
        (folder / (TERM + "-notes.txt")).write_text("ip " + ".".join(["10", "1", "2", "3"]) + "\n", encoding="utf-8")
        lists = tempfile.TemporaryDirectory()  # the denylist lives outside the scanned tree
        self.addCleanup(lists.cleanup)
        listed = Path(lists.name) / "list.txt"
        listed.write_text(TERM + "\n", encoding="utf-8")
        args = ("--no-git", "--denylist", str(listed))
        text = self.run_cli(*args)
        self.assertEqual(text.returncode, 2, text.stdout + text.stderr)
        self.assertNotIn(TERM, text.stdout.lower())
        # The folder itself is reported too (a walk scans folder names), so it takes number 1.
        self.assertIn("[redacted-1.1]/:", text.stdout)
        self.assertIn("[redacted-2.1]/[redacted-2.2]", text.stdout)
        self.assertIn("1 folder name(s)", text.stdout)
        self.assertIn("[private-ip]", text.stdout)
        self.assertIn("[denylist]", text.stdout)
        as_json = self.run_cli(*args, "--json")
        self.assertEqual(as_json.returncode, 2, as_json.stdout + as_json.stderr)
        self.assertNotIn(TERM, as_json.stdout.lower())
        findings = json.loads(as_json.stdout)["findings"]
        self.assertTrue(findings)
        self.assertTrue(all(f["path"].startswith("[redacted-") and f.get("path_redacted") for f in findings))
        shown = self.run_cli(*args, "--json", "--show-matches")
        self.assertIn(TERM, shown.stdout.lower())
        self.assertFalse(any(f.get("path_redacted") for f in json.loads(shown.stdout)["findings"]))

    def test_path_display_names(self):
        config = deny(TERM)
        names = SCAN.path_display_names(["docs/" + TERM + "/a.txt", "ok/clean.txt", "x/" + TERM + "-b.md"], config)
        self.assertEqual(names, {"docs/" + TERM + "/a.txt": "docs/[redacted-1.2]/a.txt",
                                 "x/" + TERM + "-b.md": "x/[redacted-2.2]"})
        home = "home/" + "alice" + "/notes.txt"  # a leak that only shows across segments
        self.assertEqual(SCAN.path_display_names(["/" + home], SCAN.ScanConfig()), {"/" + home: "[redacted-1]"})

    def test_empty_listing_is_an_error_not_a_clean_result(self):
        proc = self.run_cli("--no-git")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("no files were scanned", proc.stderr)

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


def run_main(*argv: object) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = SCAN.main([str(a) for a in argv])
    return code, out.getvalue(), err.getvalue()


class FailClosedWalkTests(unittest.TestCase):
    """Nothing the walk cannot read is skipped quietly: it becomes an 'unscannable' finding."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "ok.txt").write_text("fine\n", encoding="utf-8")

    def test_unlistable_folder_fails_closed(self):
        real_walk = os.walk

        def walk(top, onerror=None, followlinks=False):
            for dirpath, dirnames, filenames in real_walk(top, followlinks=followlinks):
                if "locked" in dirnames:
                    dirnames.remove("locked")
                    onerror(PermissionError(13, "Permission denied", os.path.join(dirpath, "locked")))
                yield dirpath, dirnames, filenames

        (self.root / "locked").mkdir()
        (self.root / "locked" / "hidden.txt").write_text("x\n", encoding="utf-8")
        with mock.patch.object(SCAN.os, "walk", walk):
            report = SCAN.scan_tree(self.root, use_git=False)
            code, stdout, _ = run_main("--root", self.root, "--no-git", "--no-default-denylist")
        self.assertEqual([(f.path, f.rule) for f in report.findings], [("locked", "unscannable")])
        self.assertIn("cannot list folder", report.findings[0].detail)
        self.assertEqual(code, SCAN.EXIT_FINDINGS, stdout)
        self.assertIn("[unscannable]", stdout)

    def test_unreadable_file_fails_closed(self):
        (self.root / "secret-store.bin").write_bytes(b"\x00" * 8)
        real_read = Path.read_bytes

        def read_bytes(path):
            if path.name == "secret-store.bin":
                raise PermissionError(13, "Permission denied")
            return real_read(path)

        with mock.patch.object(Path, "read_bytes", read_bytes):
            report = SCAN.scan_tree(self.root, use_git=False)
        self.assertEqual([(f.path, f.rule) for f in report.findings], [("secret-store.bin", "unscannable")])
        self.assertIn("cannot read file", report.findings[0].detail)

    def test_file_that_vanishes_after_listing_fails_closed(self):
        with mock.patch.object(SCAN, "_walk_listing", lambda *a, **k: ["ok.txt", "gone.txt"]):
            report = SCAN.scan_tree(self.root, use_git=False)
        self.assertEqual([(f.path, f.rule) for f in report.findings], [("gone.txt", "unscannable")])

    def test_unscannable_path_is_redacted_too(self):
        name = TERM + "-ledger.bin"
        (self.root / name).write_bytes(b"x" * 64)
        (self.root / "list.txt").write_text(TERM + "\n", encoding="utf-8")
        with mock.patch.object(SCAN, "MAX_SCAN_BYTES", 32):
            code, stdout, _ = run_main("--root", self.root, "--no-git", "--no-default-denylist",
                                       "--denylist", self.root / "list.txt")
        self.assertEqual(code, SCAN.EXIT_FINDINGS)
        self.assertIn("[unscannable]", stdout)
        self.assertNotIn(TERM, stdout.lower())

    def test_folder_link_is_scanned_as_text_and_never_followed(self):
        with tempfile.TemporaryDirectory() as outside:
            target = Path(outside) / "elsewhere"
            target.mkdir()
            (target / "leak.txt").write_text("ip " + ".".join(["10", "4", "4", "4"]) + "\n", encoding="utf-8")
            link = self.root / "linked"
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(str(target), str(link))
            else:
                os.symlink(target, link, target_is_directory=True)
            try:
                report = SCAN.scan_tree(self.root, use_git=False)
            finally:
                os.rmdir(link) if os.name == "nt" else os.unlink(link)
        self.assertEqual(report.files_scanned, 2)
        self.assertFalse([f for f in report.findings if f.path.startswith("linked/")])
        self.assertNotIn("private-ip", {f.rule for f in report.findings})


class StagedIndexTests(unittest.TestCase):
    """--staged scans the blobs in the git index, which may differ from the work tree."""

    def setUp(self):
        self.assertTrue(support.git_available(), "git must be on PATH for the index tests")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")

    def git(self, *args: str) -> None:
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def cli(self, *args: str):
        return support.run_python(SCRIPT, "--root", self.root, "--no-default-denylist", *args,
                                  env=support.clean_env())

    def leak(self, last: str) -> str:
        return "ip " + ".".join(["10", "7", "7", last]) + "\n"

    def test_index_blob_is_scanned_not_the_work_tree(self):
        staged = self.root / "staged.txt"
        staged.write_text(self.leak("1"), encoding="utf-8")
        (self.root / "clean.txt").write_text("fine\n", encoding="utf-8")
        self.git("add", "staged.txt", "clean.txt")
        staged.write_text("fixed in the work tree only\n", encoding="utf-8")
        proc = self.cli("--staged", "--json")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["source"], "index")
        self.assertEqual(report["files_scanned"], 2)
        self.assertEqual([(f["path"], f["rule"]) for f in report["findings"]], [("staged.txt", "private-ip")])
        self.assertEqual(self.cli().returncode, 0)  # the work tree itself is clean

    def test_work_tree_leak_that_is_not_staged_passes_staged(self):
        clean = self.root / "clean.txt"
        clean.write_text("fine\n", encoding="utf-8")
        self.git("add", "clean.txt")
        clean.write_text(self.leak("2"), encoding="utf-8")
        self.assertEqual(self.cli("--staged").returncode, 0)
        self.assertEqual(self.cli().returncode, 2)

    def test_pathspecs_limit_the_index_scan(self):
        (self.root / "a.txt").write_text(self.leak("3"), encoding="utf-8")
        (self.root / "b.txt").write_text("fine\n", encoding="utf-8")
        self.git("add", "a.txt", "b.txt")
        self.assertEqual(self.cli("--staged", "b.txt").returncode, 0)
        self.assertEqual(self.cli("--staged", "a.txt").returncode, 2)
        self.assertEqual(self.cli("--git-index").returncode, 2)

    def test_empty_index_and_bad_combinations_exit_one(self):
        self.assertEqual(self.cli("--staged").returncode, 1)
        (self.root / "b.txt").write_text("fine\n", encoding="utf-8")
        self.git("add", "b.txt")
        self.assertEqual(self.cli("--staged", "--no-git").returncode, 1)
        self.assertEqual(self.cli("--staged", "missing-path.txt").returncode, 1)

    def test_outside_a_git_work_tree_exits_one(self):
        with tempfile.TemporaryDirectory() as plain:
            (Path(plain) / "x.txt").write_text("fine\n", encoding="utf-8")
            proc = support.run_python(SCRIPT, "--root", plain, "--staged", "--no-default-denylist",
                                      env=support.clean_env(GIT_CEILING_DIRECTORIES=str(Path(plain).parent)))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)


class PayloadScanTests(unittest.TestCase):
    """--payload DIR walks every file of an external build folder: no git, nothing skipped."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def cli(self, *args: object):
        return support.run_python(SCRIPT, "--no-default-denylist", *args, env=support.clean_env())

    def test_payload_scan_covers_folders_a_repository_walk_skips(self):
        leak = "ip " + ".".join(["10", "6", "6", "6"]) + "\n"
        for rel in (".git/config", "__pycache__/cache.txt", "bin/ok.txt"):
            target = self.root.joinpath(*rel.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(leak if rel != "bin/ok.txt" else "fine\n", encoding="utf-8")
        proc = self.cli("--payload", self.root, "--json")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["source"], "payload")
        self.assertEqual(report["files_scanned"], 3)
        self.assertEqual({f["path"] for f in report["findings"]}, {".git/config", "__pycache__/cache.txt"})
        walk = SCAN.scan_tree(self.root, use_git=False)
        self.assertEqual(walk.files_scanned, 1)

    def test_clean_payload_exits_zero(self):
        (self.root / "app.dll").write_bytes(b"MZ\x00\x00" + "plain".encode("utf-16-le"))
        proc = self.cli("--payload", self.root)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("clean", proc.stdout)

    def test_payload_option_combinations_and_errors_exit_one(self):
        (self.root / "x.txt").write_text("fine\n", encoding="utf-8")
        for extra in (("--root", self.root), ("--staged",), ("--no-git",)):
            with self.subTest(extra):
                self.assertEqual(self.cli("--payload", self.root, *extra).returncode, 1)
        self.assertEqual(self.cli("--payload", self.root / "x.txt").returncode, 1)
        self.assertEqual(self.cli("--payload", self.root / "missing").returncode, 1)
        empty = self.root / "empty"
        empty.mkdir()
        self.assertEqual(self.cli("--payload", empty).returncode, 1)

    def test_every_folder_name_is_scanned_even_an_empty_one(self):
        payload = self.root / "payload"
        (payload / "logs" / f"{TERM}-share").mkdir(parents=True)
        (payload / "bin").mkdir()
        (payload / "bin" / "ok.txt").write_text("fine\n", encoding="utf-8")
        report = SCAN.scan_tree(payload, config=deny(TERM), payload=True)
        self.assertEqual([(f.path, f.rule) for f in report.findings], [(f"logs/{TERM}-share/", "denylist")])
        self.assertEqual((report.dirs_scanned, report.files_scanned), (3, 1))
        listing = self.root / "list.txt"
        listing.write_text(TERM + "\n", encoding="utf-8")
        proc = self.cli("--payload", payload, "--denylist", listing, "--json")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["dirs_scanned"], 3)
        self.assertEqual([f["rule"] for f in doc["findings"]], ["denylist"])
        self.assertNotIn(TERM, proc.stdout.lower())  # the folder name itself stays redacted
        (payload / "logs" / f"{TERM}-share").rmdir()
        proc = self.cli("--payload", payload, "--denylist", listing)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("2 folder name(s)", proc.stdout)


SEP = SCAN.ARCHIVE_SEPARATOR
ONE_MIB = 1024 * 1024


def leak_line(last: str) -> bytes:
    return ("ip " + ".".join(["10", "5", "5", last]) + "\n").encode("ascii")


def zip_bytes(members: dict[str, bytes | None], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    """A zip whose members are {name: bytes}; a name ending in '/' with None is a folder entry,
    written the way zip tools write one: stored, with no size, no bytes and a zero CRC."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as archive:
        for name, data in members.items():
            if data is None:
                archive.mkdir(name)
            else:
                archive.writestr(name, data)
    return buf.getvalue()


def zip_folder_entry(*, size: int = 0, payload: bytes = b"", crc: int = 0) -> bytes:
    """A zip with one folder entry 'lib/' whose header declares size bytes (file_size), stores
    payload (compress_size) and carries crc, as a crafted archive could, plus one clean file."""
    info = zipfile.ZipInfo("lib/")
    info.external_attr = (0o40755 << 16) | 0x10
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr(info, payload)
        archive.writestr("lib/a.txt", b"fine\n")
    data = bytearray(buf.getvalue())
    for signature, crc_at, size_at in ((b"PK\x03\x04", 14, 22), (b"PK\x01\x02", 16, 24)):
        at = data.find(signature)
        struct.pack_into("<I", data, at + crc_at, crc)
        struct.pack_into("<I", data, at + size_at, size)
    return bytes(data)


def tar_header_checksum(block: bytearray) -> None:
    """Recompute the checksum field of one 512-byte tar header in place."""
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\x00 " % sum(block)


def tar_bytes(members: dict[str, bytes | None], mode: str = "w") -> bytes:
    """A tar (mode 'w') or gzip tar (mode 'w:gz'); None makes a folder entry."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def encrypted_zip() -> bytes:
    """A zip whose only member carries the 'encrypted' flag bit in its local and central headers
    (zipfile cannot write encrypted members, so the bit is set in the finished bytes)."""
    data = bytearray(zip_bytes({"sealed.txt": b"cipher bytes"}, zipfile.ZIP_STORED))
    data[data.find(b"PK\x03\x04") + 6] |= 0x1
    data[data.find(b"PK\x01\x02") + 8] |= 0x1
    return bytes(data)


def special_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        info = tarfile.TarInfo("dev/pipe")
        info.type = tarfile.FIFOTYPE
        archive.addfile(info)
    return buf.getvalue()


class NestedArchiveTests(unittest.TestCase):
    """--payload opens .zip, .whl, .tar, .tar.gz and .tgz files (nested up to three deep) and scans
    every member's name and bytes; anything it cannot open completely and safely fails closed."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, rel: str, data: bytes) -> None:
        target = self.root.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def scan(self, config=None):
        return SCAN.scan_tree(self.root, config=config, payload=True)

    @staticmethod
    def pairs(report) -> set[tuple[str, str]]:
        return {(f.path, f.rule) for f in report.findings}

    def test_leaks_inside_every_archive_kind_are_found(self):
        members = {"lib/": None, "lib/config.txt": leak_line("1"), f"lib/{TERM}-notes.txt": b"fine\n"}
        kinds = {"pkg.zip": zip_bytes(members), "pkg.whl": zip_bytes(members), "pkg.tar": tar_bytes(members),
                 "pkg.tar.gz": tar_bytes(members, "w:gz"), "pkg.tgz": tar_bytes(members, "w:gz")}
        for name, data in kinds.items():
            self.put(f"site/{name}", data)
        report = self.scan(deny(TERM))
        found = self.pairs(report)
        for name in kinds:
            with self.subTest(name):
                self.assertIn((f"site/{name}{SEP}lib/config.txt", "private-ip"), found)
                self.assertIn((f"site/{name}{SEP}lib/{TERM}-notes.txt", "denylist"), found)
        self.assertEqual(report.archive_members, 3 * len(kinds))
        self.assertFalse([f for f in report.findings if f.rule == "unscannable"])
        # A repository walk (not --payload) treats the same files as plain bytes and never opens them.
        self.assertFalse([f for f in SCAN.scan_tree(self.root, use_git=False).findings if SEP in f.path])

    def test_three_levels_of_nesting_are_opened_and_a_fourth_is_refused(self):
        deep = zip_bytes({"deep.txt": leak_line("2")})
        self.put("a.zip", zip_bytes({"b.tar.gz": tar_bytes({"c.zip": deep}, "w:gz")}))
        report = self.scan()
        self.assertIn((f"a.zip{SEP}b.tar.gz{SEP}c.zip{SEP}deep.txt", "private-ip"), self.pairs(report))
        self.assertEqual(report.archive_members, 3)
        too_deep = zip_bytes({"d.zip": zip_bytes({"x.txt": b"fine\n"})})
        (self.root / "a.zip").unlink()
        self.put("e.zip", zip_bytes({"b.tar.gz": tar_bytes({"c.zip": too_deep}, "w:gz")}))
        report = self.scan()
        refused = [f for f in report.findings if f.rule == "unscannable"]
        self.assertEqual([f.path for f in refused], [f"e.zip{SEP}b.tar.gz{SEP}c.zip{SEP}d.zip"])
        self.assertIn("nested more than 3 levels deep", refused[0].detail)

    def test_archives_that_cannot_be_opened_safely_fail_closed(self):
        climb = "/".join(["..", "outside.txt"])
        cases = {
            "encrypted.zip": (encrypted_zip(), "encrypted"),
            "corrupt.zip": (b"PK\x03\x04" + b"\x00" * 64, "cannot be read"),
            "corrupt.whl": (b"not a wheel at all", "cannot be read"),
            "truncated.tar.gz": (tar_bytes({"a.txt": b"x" * 4096}, "w:gz")[:40], "gzip stream is truncated"),
            "traversal.zip": (zip_bytes({climb: b"fine\n"}), "path traversal"),
            "traversal.tar": (tar_bytes({climb: b"fine\n"}), "path traversal"),
            "absolute.tar": (tar_bytes({"/" + "srv/data.txt": b"fine\n"}), "absolute"),
            "drive.zip": (zip_bytes({DRIVE + "/data.txt": b"fine\n"}), "drive prefix"),
            "bomb.zip": (zip_bytes({"zeros.bin": b"\x00" * (2 * ONE_MIB)}), "zip bomb guard"),
            "bomb.tgz": (tar_bytes({"zeros.bin": b"\x00" * (2 * ONE_MIB)}, "w:gz"), "bomb guard"),
            "device.tar": (special_tar(), "special file"),
            "twins.zip": (zip_bytes({"Readme.txt": b"a\n", "README.TXT": b"b\n"}), "share one name"),
        }
        for name, (data, _) in cases.items():
            self.put(name, data)
        report = self.scan()
        refused = {f.path: f.detail for f in report.findings if f.rule == "unscannable"}
        self.assertEqual(sorted(refused), sorted(cases))
        for name, (_, reason) in cases.items():
            with self.subTest(name):
                self.assertIn(reason, refused[name])
                self.assertTrue(refused[name].startswith("nested archive not scanned: "), refused[name])
        code, stdout, _ = run_main("--payload", self.root, "--no-default-denylist")
        self.assertEqual(code, SCAN.EXIT_FINDINGS, stdout)
        self.assertEqual(stdout.count("[unscannable]"), len(cases))

    def test_member_count_and_unpacked_size_budgets_are_enforced(self):
        self.put("many.zip", zip_bytes({f"f{i}.txt": b"fine\n" for i in range(5)}))
        with mock.patch.object(SCAN, "MAX_ARCHIVE_MEMBERS", 3):
            refused = [f for f in self.scan().findings if f.rule == "unscannable"]
        self.assertEqual([f.path for f in refused], ["many.zip"])
        self.assertIn("more than 3 archive members", refused[0].detail)
        # The member budget is shared by every nesting level of one payload file.
        (self.root / "many.zip").unlink()
        self.put("outer.zip", zip_bytes({"a.txt": b"fine\n", "inner.zip": zip_bytes({"b.txt": b"x\n", "c.txt": b"y\n"})}))
        with mock.patch.object(SCAN, "MAX_ARCHIVE_MEMBERS", 3):
            refused = [f.path for f in self.scan().findings if f.rule == "unscannable"]
        self.assertEqual(refused, [f"outer.zip{SEP}inner.zip"])
        (self.root / "outer.zip").unlink()
        self.put("big.zip", zip_bytes({"a.txt": b"a" * 600, "b.txt": b"b" * 600}))
        with mock.patch.object(SCAN, "MAX_ARCHIVE_UNPACKED", 1000):
            refused = [f for f in self.scan().findings if f.rule == "unscannable"]
        self.assertEqual([f.path for f in refused], ["big.zip"])
        self.assertIn("unpack to more than 1000 bytes", refused[0].detail)
        with mock.patch.object(SCAN, "MAX_SCAN_BYTES", 500):
            refused = [f for f in self.scan().findings if f.rule == "unscannable"]
        self.assertEqual([f.path for f in refused], ["big.zip"])
        self.assertIn("above the 500-byte limit", refused[0].detail)

    def test_clean_nested_archives_pass_and_are_counted(self):
        self.put("app.zip", zip_bytes({"lib/": None, "lib/a.txt": b"fine\n",
                                       "inner.tar.gz": tar_bytes({"b.txt": b"ok\n"}, "w:gz")}))
        (self.root / "data" / "cache").mkdir(parents=True)
        proc = support.run_python(SCRIPT, "--no-default-denylist", "--payload", self.root, "--json",
                                  env=support.clean_env())
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual((doc["files_scanned"], doc["dirs_scanned"], doc["archive_members"]), (1, 2, 4))
        self.assertEqual(doc["findings"], [])
        proc = support.run_python(SCRIPT, "--no-default-denylist", "--payload", self.root, env=support.clean_env())
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("2 folder name(s), 4 archive member(s)", proc.stdout)


class ArchiveIntegrityTests(unittest.TestCase):
    """Crafted zip folder entries, damaged tar streams, oversized extended headers and corrupt
    compressed streams are each reported as unscannable (exit 2), never scanned in part."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def refused(self, name: str, data: bytes) -> str:
        """Scan one payload file and return the detail of its single unscannable finding."""
        for old in self.root.iterdir():
            old.unlink()
        (self.root / name).write_bytes(data)
        report = SCAN.scan_tree(self.root, payload=True)
        rows = [f for f in report.findings if f.rule == "unscannable"]
        self.assertEqual([f.path for f in rows], [name], report.findings)
        code, stdout, _ = run_main("--payload", self.root, "--no-default-denylist")
        self.assertEqual(code, SCAN.EXIT_FINDINGS, stdout)
        self.assertIn("[unscannable]", stdout)
        return rows[0].detail

    def assert_clean(self, name: str, data: bytes) -> None:
        for old in self.root.iterdir():
            old.unlink()
        (self.root / name).write_bytes(data)
        report = SCAN.scan_tree(self.root, payload=True)
        self.assertEqual(report.findings, [])

    def test_a_zip_folder_entry_must_carry_nothing(self):
        self.assert_clean("clean.zip", zip_folder_entry())
        cases = {
            "declared size": zip_folder_entry(size=5),
            "stored bytes": zip_folder_entry(payload=b"hidden body"),
            "stored bytes declared empty": zip_folder_entry(payload=b"hidden body", size=0),
            "bad CRC": zip_folder_entry(crc=0x1234ABCD),
        }
        for label, data in cases.items():
            with self.subTest(label):
                self.assertIn("folder entry", self.refused("crafted.zip", data))

    @staticmethod
    def two_member_tar() -> bytes:
        return tar_bytes({"a.txt": b"first\n", "b.txt": leak_line("9")})

    def test_a_tar_without_its_end_marker_or_with_a_corrupt_header_fails_closed(self):
        whole = self.two_member_tar()
        self.assert_clean("ok.tar", tar_bytes({"a.txt": b"first\n"}))
        end = 4 * 512  # two headers and two one-block bodies, then the end-of-archive marker
        corrupt_second = bytearray(whole)
        corrupt_second[2 * 512 + 10] ^= 0x20  # one bit of the second header's name, checksum unchanged
        cases = {
            "no end-of-archive marker": (whole[:end], "end-of-archive marker"),
            "half an end marker": (whole[:end + 512], "end-of-archive marker"),
            "truncated trailing header": (whole[:end] + whole[2 * 512:2 * 512 + 300], "512-byte blocks"),
            "corrupt second header": (bytes(corrupt_second), "checksum does not match"),
            "member body cut short": (whole[:3 * 512], "runs past the end of the stream"),
            "data after the end marker": (whole + b"tail" + bytes(508), "after its end-of-archive marker"),
        }
        for label, (data, reason) in cases.items():
            with self.subTest(label):
                self.assertIn(reason, self.refused("damaged.tar", data))

    def test_a_tar_member_whose_body_runs_past_the_stream_is_refused(self):
        block = bytearray(self.two_member_tar()[:512])
        block[124:136] = b"%011o\x00" % (64 * 1024)
        tar_header_checksum(block)
        self.assertIn("runs past the end", self.refused("long.tar", bytes(block) + bytes(1024)))

    def test_oversized_pax_headers_are_refused_before_tarfile_parses_them(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as archive:
            info = tarfile.TarInfo("a.txt")
            info.pax_headers = {"comment": "x" * 4000}
            info.size = 3
            archive.addfile(info, io.BytesIO(b"ok\n"))
        data = buf.getvalue()
        self.assert_clean("pax.tar", data)
        with mock.patch.object(SCAN, "MAX_TAR_EXTENDED_HEADER", 1024), \
                mock.patch.object(SCAN.tarfile.TarInfo, "_proc_pax", side_effect=AssertionError("parsed")):
            self.assertIn("extended header is", self.refused("pax.tar", data))
        with mock.patch.object(SCAN, "MAX_TAR_EXTENDED_TOTAL", 2048):
            self.assertIn("extended headers exceed", self.refused("pax.tar", data))
        with mock.patch.object(SCAN, "MAX_TAR_HEADERS", 1):
            self.assertIn("more than 1 tar headers", self.refused("pax.tar", data))

    def test_corrupt_compressed_streams_fail_closed(self):
        gz = bytearray(tar_bytes({"a.txt": os.urandom(4096)}, "w:gz"))
        gz[len(gz) // 2] ^= 0xFF
        xz_tar = lzma.compress(tar_bytes({"a.txt": os.urandom(4096)}), format=lzma.FORMAT_XZ)
        bad_xz = bytearray(xz_tar)
        bad_xz[len(bad_xz) // 2] ^= 0xFF
        cases = {
            "corrupt.tgz": (bytes(gz), "cannot be read"),
            "truncated-xz.tar": (xz_tar[: len(xz_tar) // 2], "xz stream is truncated"),
            "corrupt-xz.tar": (bytes(bad_xz), "LZMAError"),
            "trailing.tgz": (tar_bytes({"a.txt": b"x\n"}, "w:gz") + b"not gzip", "cannot be read"),
        }
        for name, (data, reason) in cases.items():
            with self.subTest(name):
                self.assertIn(reason, self.refused(name, data))
        self.assert_clean("ok.tar", xz_tar)  # an intact xz-compressed tar named .tar is read

    def test_memory_errors_while_unpacking_are_unscannable(self):
        with mock.patch.object(SCAN, "_check_tar_stream", side_effect=MemoryError()):
            self.assertIn("MemoryError", self.refused("big.tar", tar_bytes({"a.txt": b"x\n"})))
        with mock.patch.object(SCAN.zipfile.ZipFile, "infolist", side_effect=MemoryError()):
            self.assertIn("MemoryError", self.refused("big.zip", zip_bytes({"a.txt": b"x\n"})))


def zip_folder_with_local_header(*, hidden: bytes = b"", local_crc: int | None = None,
                                 local_size: int | None = None, local_flags: int = 0) -> bytes:
    """A zip with a folder entry 'lib/' whose central directory record is clean (no size, no
    bytes, zero CRC) while its local header may say otherwise: hidden bytes stored behind it,
    a CRC, a size or the data-descriptor flag. ZipFile.open() reads only the central sizes."""
    info = zipfile.ZipInfo("lib/")
    info.external_attr = (0o40755 << 16) | 0x10
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr(info, hidden)
        archive.writestr("lib/a.txt", b"fine\n")
    data = bytearray(buf.getvalue())
    struct.pack_into("<III", data, data.find(b"PK\x01\x02") + 16, 0, 0, 0)  # central CRC and sizes
    local = data.find(b"PK\x03\x04")
    if local_crc is not None:
        struct.pack_into("<I", data, local + 14, local_crc)
    if local_size is not None:
        struct.pack_into("<I", data, local + 22, local_size)
    data[local + 6] |= local_flags
    return bytes(data)


def tar_header(name: str, size: int, kind: bytes = tarfile.REGTYPE) -> bytes:
    """One ustar header block for name with the given size and type flag."""
    info = tarfile.TarInfo(name)
    info.size = size
    block = bytearray(info.tobuf(tarfile.USTAR_FORMAT))
    block[156:157] = kind
    tar_header_checksum(block)
    return bytes(block)


def tar_block(data: bytes) -> bytes:
    return data + bytes(-len(data) % 512)


def pax_tar(pax_headers: dict[str, str], *, solaris: bool = False, global_headers: dict[str, str] | None = None,
            uname: str = "", mode: str = "w") -> bytes:
    """A pax-format tar with one file carrying pax_headers (its 'x' header turned into a Solaris
    'X' header when solaris is set) and an optional global 'g' header in front."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT, pax_headers=global_headers or {}) as tar:
        info = tarfile.TarInfo("notes.txt")
        info.pax_headers = pax_headers
        info.uname = uname
        info.size = 3
        tar.addfile(info, io.BytesIO(b"ok\n"))
    data = bytearray(buf.getvalue())
    if solaris:
        for pos in range(0, len(data), 512):
            if data[pos + 156:pos + 157] == b"x" and data[pos:pos + 512] != bytes(512):
                block = data[pos:pos + 512]
                block[156:157] = b"X"
                tar_header_checksum(block)
                data[pos:pos + 512] = block
                break
        else:
            raise AssertionError("no pax header to turn into a Solaris one")
    raw = bytes(data)
    if mode == "w:gz":
        gz = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(raw)) as source, tarfile.open(fileobj=gz, mode="w:gz",
                                                                           format=tarfile.PAX_FORMAT) as target:
            for member in source:
                target.addfile(member, source.extractfile(member) if member.isreg() else None)
        return gz.getvalue()
    return raw


class ArchiveHeaderTests(unittest.TestCase):
    """Zip folder entries are checked in their own local header, Solaris 'X' pax headers are
    charged and read like 'x', an old-style folder entry may not carry a body, every tar member
    must sit where the header walk found it, and tar header metadata is scanned for leaks."""

    setUp = ArchiveIntegrityTests.setUp
    refused = ArchiveIntegrityTests.refused
    assert_clean = ArchiveIntegrityTests.assert_clean

    def test_a_zip_folder_entry_is_checked_in_its_own_local_header(self):
        self.assert_clean("clean.zip", zip_folder_with_local_header())
        cases = {
            "hidden body behind a clean central record": (zip_folder_with_local_header(hidden=leak_line("7")),
                                                          "local header declares a size"),
            "local CRC only": (zip_folder_with_local_header(local_crc=0x1234ABCD), "local header declares"),
            "local size only": (zip_folder_with_local_header(local_size=7), "local header declares"),
            "data descriptor": (zip_folder_with_local_header(local_flags=0x08), "data descriptor"),
        }
        for label, (data, reason) in cases.items():
            with self.subTest(label):
                self.assertIn(reason, self.refused("forged.zip", data))
        # ZipFile.open() alone sees nothing wrong with the hidden body.
        with zipfile.ZipFile(io.BytesIO(cases["hidden body behind a clean central record"][0])) as archive:
            with archive.open("lib/") as handle:
                self.assertEqual(handle.read(), b"")

    def test_a_folder_local_header_outside_the_archive_is_refused(self):
        data = zip_folder_with_local_header()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            info = archive.getinfo("lib/")
        info.header_offset = len(data) - 4
        with self.assertRaises(SCAN._ArchiveRefused) as caught:
            SCAN._check_zip_folder_header(data, info)
        self.assertIn("outside the archive", str(caught.exception))
        info.header_offset = data.find(b"PK\x03\x04", 1)
        with self.assertRaises(SCAN._ArchiveRefused):
            SCAN._check_zip_folder_header(data[:info.header_offset + 31], info)

    def test_solaris_pax_headers_are_charged_and_read_like_pax_headers(self):
        data = pax_tar({"comment": "x" * 4000}, solaris=True)
        self.assertIn(b"X", data[156:157] + data[512 + 156:512 + 157])
        self.assert_clean("solaris.tar", data)
        with mock.patch.object(SCAN, "MAX_TAR_EXTENDED_HEADER", 1024), \
                mock.patch.object(SCAN.tarfile.TarInfo, "_proc_pax", side_effect=AssertionError("parsed")):
            self.assertIn("extended header is", self.refused("solaris.tar", data))
        with mock.patch.object(SCAN, "MAX_TAR_EXTENDED_TOTAL", 2048):
            self.assertIn("extended headers exceed", self.refused("solaris.tar", data))
        # A Solaris header's size record moves the next header exactly as a pax one does.
        sized = pax_tar({"comment": "y" * 100, "size": "3"}, solaris=True)
        self.assert_clean("sized.tar", sized)
        entries = SCAN._check_tar_stream(sized)
        with tarfile.open(fileobj=io.BytesIO(sized)) as tar:
            self.assertEqual([(m.offset, m.offset_data, m.size) for m in tar],
                             [(e.offset, e.offset_data, e.size) for e in entries])

    def test_size_zero_solaris_headers_are_accounted_or_refused(self):
        member = tar_header("a.txt", 3) + tar_block(b"ok\n")
        empty_x = tar_header("PaxHeaders/a.txt", 0, b"X")
        end = bytes(1024)
        self.assert_clean("empty-x.tar", empty_x + member + end)
        [entry] = SCAN._check_tar_stream(empty_x + member + end)
        self.assertEqual((entry.offset, entry.offset_data, entry.size), (0, 1024, 3))
        self.assertIn("not followed by a member", self.refused("dangling.tar", member + empty_x + end))
        with mock.patch.object(SCAN, "MAX_TAR_HEADERS", 2):
            self.assertIn("more than 2 tar headers", self.refused("many.tar", empty_x * 2 + member + end))

    def test_an_old_style_folder_entry_may_not_carry_a_body(self):
        hidden = tar_header("smuggled.txt", 5) + tar_block(leak_line("3"))
        v7 = tar_header("hidden/", len(hidden), b"\x00")
        data = v7 + hidden + tar_header("b.txt", 3) + tar_block(b"ok\n") + bytes(1024)
        self.assertIn("old-style tar folder entry declares a body", self.refused("v7.tar", data))
        self.assert_clean("v7-empty.tar", tar_header("empty/", 0, b"\x00") + bytes(1024))

    def test_every_tar_member_must_sit_where_the_header_walk_found_it(self):
        # tarfile reads the old-style folder entry as a folder and parses its 'body' as the next
        # header, whose size then swallows the member the walk sees: two members on each side.
        visible = tar_header("visible.txt", 3) + tar_block(b"ok\n")
        smuggled = tar_header("smuggled.txt", 512 + len(visible))
        data = tar_header("hidden/", 1024, b"\x00") + smuggled + bytes(512) + visible + bytes(1024)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            self.assertEqual(len(tar.getmembers()), 2)
        self.assertIn("old-style tar folder entry declares a body", self.refused("shifted.tar", data))
        with mock.patch.object(SCAN, "_TAR_V7_REGULAR", b"\xff"):  # without the old-style folder check
            self.assertEqual(len(SCAN._check_tar_stream(data)), 2)  # equal counts: only the offsets differ
            self.assertIn("is not where the header walk found it", self.refused("shifted.tar", data))

    def test_leaks_in_pax_records_and_owner_names_are_found(self):
        ip = ".".join(["10", "5", "5", "8"])
        cases = {
            "comment.tar.gz": pax_tar({"comment": f"deploy host {ip}"}, mode="w:gz"),
            "xattr.tgz": pax_tar({"SCHILY.xattr.user.note": f"ip {ip}"}, mode="w:gz"),
            "solaris.tar": pax_tar({"comment": f"deploy host {ip}"}, solaris=True),
            "global.tar.gz": pax_tar({}, global_headers={"comment": f"build box {ip}"}, mode="w:gz"),
            "owner.tar": pax_tar({}, uname=f"svc-{TERM}"),
        }
        config = deny(TERM)
        for name, data in cases.items():
            with self.subTest(name):
                for old in self.root.iterdir():
                    old.unlink()
                (self.root / name).write_bytes(data)
                report = SCAN.scan_tree(self.root, config=config, payload=True)
                rules = {(f.path, f.rule) for f in report.findings}
                where = f"{name}{SEP}notes.txt{SCAN.TAR_METADATA_SUFFIX}"
                expected = "denylist" if name == "owner.tar" else "private-ip"
                self.assertIn((where, expected), rules, report.findings)
                self.assertNotIn("unscannable", {f.rule for f in report.findings})
                # The raw record and tarfile's decoded copy hold the same value: reported once.
                self.assertEqual(sum(1 for f in report.findings if f.path == where and f.rule == expected), 1)
        self.assert_clean("clean-pax.tar", pax_tar({"comment": "release notes"}))

    def test_many_short_pax_records_are_parsed_in_one_pass(self):
        record = b"8 a=bcd\n"
        body = record * 100_000 + b"12 size=345\n" + bytes(100)

        class Sliced(bytes):
            taken = 0

            def __getitem__(self, key):
                piece = bytes.__getitem__(self, key)
                if isinstance(key, slice):
                    Sliced.taken += len(piece)
                return piece

        self.assertEqual(SCAN._pax_size(Sliced(body)), 345)
        self.assertLess(Sliced.taken, 4 * len(body))
        for bad in (b"8x a=bcd\n", b"+8 a=bc\n", b"0000000000000000000000008 a=b\n", b"8 abcdef\n"):
            with self.subTest(bad=bad), self.assertRaises(SCAN._ArchiveRefused):
                SCAN._pax_size(bad)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _stock_zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buffer.getvalue()


# Stock-runtime stand-ins: the kinds of strings an official Windows Python build carries (a build
# drive path, GUIDs, a maintainer address, sample private addresses), assembled from fragments.
STOCK_DRIVE = "D" + ":" + BS + "a" + BS + "1" + BS + "b" + BS + "bin" + BS + "amd64"
STOCK_UUID = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
STOCK_MAIL = "@".join(["maintainer", ".".join(["widgets-inc", "com"])])
STOCK_IP = ".".join(["192", "168", "0", "1"])
STOCK_DLL = (b"MZ\x00\x01" + STOCK_DRIVE.encode("ascii") + b"\x00\x00" + STOCK_UUID.encode("ascii")
             + b"\x00\x00" + STOCK_MAIL.encode("ascii") + b"\x00\x02")
STOCK_LIB = _stock_zip({"lib/site.py": ("HOST = '" + STOCK_IP + "'\nROOT = r'" + STOCK_DRIVE + "'\n").encode("ascii")})
ROOT = "runtime/python"


class VendorBaselineTests(unittest.TestCase):
    """--vendor-baseline: hash-bound, per-file, per-rule exemptions for stock vendor files."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for name in (SCAN.DENYLIST_ENV, SCAN.DENYLIST_FILE_ENV):
            os.environ.pop(name, None)
        self.payload = self.tmp / "payload"
        self.put(f"{ROOT}/stock.dll", STOCK_DLL)
        self.put(f"{ROOT}/python314.zip", STOCK_LIB)
        self.put(f"{ROOT}/python314._pth", b"python314.zip\n.\n")
        self.put("app/readme.txt", b"Helen app\n")

    def put(self, rel: str, data: bytes) -> Path:
        target = self.payload.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def baseline_doc(self, **overrides: object) -> dict:
        doc = {
            "schema": SCAN.VENDOR_BASELINE_SCHEMA, "vendor": "Example Vendor", "version": "3.14.6",
            "sourceUrl": "https://downloads.example.org/python-3.14.6-embed-amd64.zip",
            "sourceSha256": _sha256(b"source archive"), "root": ROOT,
            "files": {
                "stock.dll": {"sha256": _sha256(STOCK_DLL),
                              "allowedRules": ["dev-drive-path", "email-address", "private-uuid"]},
                "python314.zip": {"sha256": _sha256(STOCK_LIB), "allowedRules": ["dev-drive-path", "private-ip"]},
            },
        }
        doc.update(overrides)
        return doc

    def write_baseline(self, doc: dict | None = None, name: str = "baseline.json") -> Path:
        path = self.tmp / name
        path.write_text(json.dumps(doc if doc is not None else self.baseline_doc()), encoding="utf-8")
        return path

    def scan(self, *extra: object) -> tuple[int, dict]:
        code, out, err = run_main("--payload", self.payload, "--no-default-denylist", "--json", *extra)
        return code, (json.loads(out) if out.strip() else {"stderr": err})

    def test_stock_runtime_without_a_baseline_fails(self):
        code, report = self.scan()
        self.assertEqual(code, 2)
        self.assertTrue({"dev-drive-path", "private-uuid", "email-address", "private-ip"}
                        <= {f["rule"] for f in report["findings"]})
        self.assertIsNone(report["vendor_baseline"])

    def test_hash_matched_stock_files_exit_zero_with_audited_counts(self):
        baseline = self.write_baseline()
        code, report = self.scan("--vendor-baseline", baseline)
        self.assertEqual(code, 0, report)
        self.assertEqual(report["findings"], [])
        summary = report["vendor_baseline"]
        self.assertEqual((summary["files_listed"], summary["files_matched"], summary["files_mismatched"]), (2, 2, 0))
        self.assertEqual(summary["baselineSha256"], _sha256(baseline.read_bytes()))
        downgraded = report["vendor_baseline_downgraded"]
        self.assertEqual(set(downgraded), {"dev-drive-path", "private-uuid", "email-address", "private-ip"})
        self.assertEqual(summary["downgraded_total"], sum(downgraded.values()))
        # Nested members of the hash-matched python314.zip are downgraded too.
        self.assertGreaterEqual(downgraded["private-ip"], 1)
        code, text, _ = run_main("--payload", self.payload, "--no-default-denylist", "--vendor-baseline", baseline)
        self.assertEqual(code, 0, text)
        self.assertIn("vendor_baseline_downgraded", text)
        self.assertIn("2 of 2 listed file(s) hash-matched", text)

    def test_one_byte_edit_refuses_with_zero_downgrades_for_that_file(self):
        baseline = self.write_baseline()
        self.put(f"{ROOT}/stock.dll", STOCK_DLL[:-1] + b"\x03")
        code, report = self.scan("--vendor-baseline", baseline)
        self.assertEqual(code, 2)
        stock = [f for f in report["findings"] if f["path"] == f"{ROOT}/stock.dll"]
        self.assertIn("vendor-baseline-mismatch", {f["rule"] for f in stock})
        self.assertTrue({"dev-drive-path", "private-uuid", "email-address"} <= {f["rule"] for f in stock})
        self.assertEqual(report["vendor_baseline"]["files_mismatched"], 1)

    def test_edited_nested_stock_archive_refuses(self):
        baseline = self.write_baseline()
        self.put(f"{ROOT}/python314.zip", _stock_zip({"lib/site.py": ("HOST = '" + STOCK_IP + "'\n").encode("ascii"),
                                                      "lib/extra.py": b"X = 1\n"}))
        code, report = self.scan("--vendor-baseline", baseline)
        self.assertEqual(code, 2)
        rules = {f["rule"] for f in report["findings"]}
        self.assertTrue({"vendor-baseline-mismatch", "private-ip"} <= rules, rules)

    def test_unlisted_extra_file_under_root_is_scanned_in_full(self):
        baseline = self.write_baseline()
        self.put(f"{ROOT}/Lib/site-packages/injected.py", ("SHARE = r'" + STOCK_DRIVE + "'\n").encode("ascii"))
        self.put(f"{ROOT}/python314._pth", ("python314.zip\n" + STOCK_DRIVE + "\n").encode("ascii"))
        code, report = self.scan("--vendor-baseline", baseline)
        self.assertEqual(code, 2)
        paths = {f["path"] for f in report["findings"]}
        self.assertEqual(paths, {f"{ROOT}/Lib/site-packages/injected.py", f"{ROOT}/python314._pth"})

    def test_real_folder_ending_in_bang_never_inherits_an_archive_exemption(self):
        # A real folder named "python314.zip!" makes an unlisted file's path read exactly like a
        # member of the hash-matched python314.zip. It must be scanned in full on its own bytes.
        baseline = self.write_baseline()
        forged = f"{ROOT}/python314.zip!/lib/site.py"
        self.put(forged, ("HOST = '" + STOCK_IP + "'\nROOT = r'" + STOCK_DRIVE + "'\n").encode("ascii"))
        code, report = self.scan("--vendor-baseline", baseline)
        self.assertEqual(code, 2, report)
        forged_rules = {f["rule"] for f in report["findings"] if f["path"] == forged}
        self.assertTrue({"private-ip", "dev-drive-path"} <= forged_rules, report["findings"])
        self.assertEqual({f["path"] for f in report["findings"]}, {forged})
        self.assertEqual(report["vendor_baseline"]["files_matched"], 2)

    def test_a_listed_name_outside_root_gets_no_exemption(self):
        baseline = self.write_baseline()
        self.put("other/stock.dll", STOCK_DLL)
        code, report = self.scan("--vendor-baseline", baseline)
        self.assertEqual(code, 2)
        self.assertEqual({f["path"] for f in report["findings"]}, {"other/stock.dll"})

    def test_denylist_term_in_hash_matched_stock_file_still_refuses(self):
        stock = STOCK_DLL + b"\x00built by Zebra Finch Labs\x00"
        self.put(f"{ROOT}/stock.dll", stock)
        doc = self.baseline_doc()
        doc["files"]["stock.dll"]["sha256"] = _sha256(stock)
        baseline = self.write_baseline(doc)
        denylist = self.tmp / "deny.txt"
        denylist.write_text(TERM + "\n", encoding="utf-8")
        code, report = self.scan("--vendor-baseline", baseline, "--denylist", denylist)
        self.assertEqual(code, 2)
        self.assertEqual({f["rule"] for f in report["findings"]}, {"denylist"})
        self.assertEqual(report["vendor_baseline"]["files_matched"], 2)

    def test_invalid_baselines_exit_one(self):
        good = self.baseline_doc()

        def with_rules(rules: object) -> dict:
            doc = json.loads(json.dumps(good))
            doc["files"]["stock.dll"]["allowedRules"] = rules
            return doc

        def with_files(files: dict) -> dict:
            return dict(good, files=files)

        entry = good["files"]["stock.dll"]
        cases = {
            "denylist allowed": with_rules(["denylist"]),
            "unscannable allowed": with_rules(["unscannable"]),
            "banned-shell-file allowed": with_rules(["banned-shell-file"]),
            "mismatch rule allowed": with_rules(["vendor-baseline-mismatch"]),
            "unknown rule": with_rules(["no-such-rule"]),
            "rules not a list": with_rules(["dev-drive-path"][0]),
            "root traversal": dict(good, root="../runtime"),
            "root absolute": dict(good, root="/runtime/python"),
            "root drive": dict(good, root=DRIVE + "/runtime"),
            "root backslash": dict(good, root="runtime" + BS + "python"),
            "root empty": dict(good, root=""),
            "root dot segment": dict(good, root="runtime/./python"),
            "files traversal": with_files({"../../app/readme.txt": entry}),
            "files absolute": with_files({"/stock.dll": entry}),
            "files wildcard": with_files({"*": entry}),
            "files case clash": with_files({"stock.dll": entry, "STOCK.DLL": entry}),
            "bad file hash": with_files({"stock.dll": dict(entry, sha256="ab" * 31)}),
            "upper-case file hash": with_files({"stock.dll": dict(entry, sha256=entry["sha256"].upper())}),
            "bad source hash": dict(good, sourceSha256="0" * 64),
            "http source": dict(good, sourceUrl="http://downloads.example.org/python.zip"),
            "credentialed source": dict(good, sourceUrl="https://u:p@downloads.example.org/python.zip"),
            "wrong schema": dict(good, schema="helen.vendor-baseline/0"),
            "unknown key": dict(good, skip=["runtime/python"]),
            "extra file key": with_files({"stock.dll": dict(entry, skip=True)}),
        }
        for field_name in SCAN.VENDOR_BASELINE_KEYS:
            cases[f"missing {field_name}"] = {k: v for k, v in good.items() if k != field_name}
        for label, doc in cases.items():
            with self.subTest(label):
                code, out, err = run_main("--payload", self.payload, "--no-default-denylist", "--vendor-baseline",
                                          self.write_baseline(doc, "bad.json"))
                self.assertEqual(code, 1, out + err)
                self.assertIn("vendor baseline", err)
        raw = {"not json": b"{", "duplicate key": b'{"schema": "a", "schema": "b"}', "nan": b'{"x": NaN}',
               "not utf-8": b"\xff\xfe{"}
        for label, data in raw.items():
            with self.subTest(label):
                path = self.tmp / "raw.json"
                path.write_bytes(data)
                code, _, err = run_main("--payload", self.payload, "--no-default-denylist", "--vendor-baseline", path)
                self.assertEqual(code, 1, err)
        code, _, err = run_main("--payload", self.payload, "--no-default-denylist", "--vendor-baseline",
                                self.tmp / "missing.json")
        self.assertEqual(code, 1, err)

    def test_vendor_baseline_needs_a_payload_scan(self):
        code, _, err = run_main("--root", self.payload, "--no-git", "--no-default-denylist", "--vendor-baseline",
                                self.write_baseline())
        self.assertEqual(code, 1, err)
        with self.assertRaises(SCAN.ConfigError):
            SCAN.scan_tree(self.payload, use_git=False, vendor_baseline=SCAN.load_vendor_baseline(self.write_baseline()))


class GenerateVendorBaselineTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for name in (SCAN.DENYLIST_ENV, SCAN.DENYLIST_FILE_ENV):
            os.environ.pop(name, None)
        self.members = {"stock.dll": STOCK_DLL, "python314.zip": STOCK_LIB, "python314._pth": b"python314.zip\n.\n"}
        self.source = self.tmp / "python-embed.zip"
        self.source.write_bytes(_stock_zip(self.members))
        self.out = self.tmp / "baseline.json"

    def generate(self, sha: str, source: Path | None = None, *extra: str) -> tuple[int, str, str]:
        return run_main("--generate-vendor-baseline", self.out, "--source-archive", source or self.source,
                        "--source-sha256", sha, "--source-url", "https://downloads.example.org/python-embed.zip",
                        "--vendor", "Example Vendor", "--vendor-version", "3.14.6", "--root", ROOT,
                        "--no-default-denylist", *extra)

    def test_existing_output_is_refused_without_force(self):
        original = b'{"keep": "these exact bytes"}\n'
        self.out.write_bytes(original)
        code, out, err = self.generate(_sha256(self.source.read_bytes()))
        self.assertEqual(code, 1, out + err)
        self.assertIn("vendor baseline already exists", err)
        self.assertIn("--force", err)
        self.assertEqual(self.out.read_bytes(), original)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["baseline.json", "python-embed.zip"])

    def test_existing_output_is_replaced_with_force(self):
        self.out.write_bytes(b'{"stale": true}\n')
        code, out, err = self.generate(_sha256(self.source.read_bytes()), None, "--force")
        self.assertEqual(code, 0, out + err)
        doc = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(doc["schema"], SCAN.VENDOR_BASELINE_SCHEMA)
        self.assertEqual(doc["sourceSha256"], _sha256(self.source.read_bytes()))
        self.assertNotIn("stale", doc)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["baseline.json", "python-embed.zip"])
        code, _, err = run_main("--force", "--no-default-denylist", "--payload", self.tmp)
        self.assertEqual(code, 1, err)
        self.assertIn("--force goes with --generate-vendor-baseline", err)

    def test_wrong_source_sha256_is_refused_before_unpacking(self):
        with mock.patch.object(SCAN, "_zip_members", side_effect=AssertionError("unpacked")):
            code, out, err = self.generate(_sha256(b"something else"))
        self.assertEqual(code, 1, out + err)
        self.assertIn("refusing to unpack", err)
        self.assertFalse(self.out.exists())

    def test_generated_baseline_makes_the_unpacked_runtime_scan_clean(self):
        code, out, err = self.generate(_sha256(self.source.read_bytes()).upper())
        self.assertEqual(code, 0, out + err)
        doc = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(doc["schema"], SCAN.VENDOR_BASELINE_SCHEMA)
        self.assertEqual(doc["sourceSha256"], _sha256(self.source.read_bytes()))
        self.assertEqual(set(doc["files"]), {"stock.dll", "python314.zip"})  # the clean _pth is left out
        self.assertNotIn("denylist", {r for entry in doc["files"].values() for r in entry["allowedRules"]})
        payload = self.tmp / "payload"
        for name, data in self.members.items():
            target = payload.joinpath(*ROOT.split("/"), name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        code, out, err = run_main("--payload", payload, "--no-default-denylist", "--json")
        self.assertEqual(code, 2, err)
        code, out, err = run_main("--payload", payload, "--no-default-denylist", "--json", "--vendor-baseline", self.out)
        self.assertEqual(code, 0, out + err)
        self.assertGreater(json.loads(out)["vendor_baseline"]["downgraded_total"], 0)

    def test_hard_fail_rules_in_the_source_refuse_generation(self):
        cases = {
            "banned script file": {"tools/setup" + EXT: b"echo 1\n"},
            "denylist term": {"stock.dll": b"built by Zebra Finch Labs\n"},
            "unscannable nested archive": {"python314.zip": b"PK\x03\x04 not really a zip"},
        }
        denylist = self.tmp / "deny.txt"
        denylist.write_text(TERM + "\n", encoding="utf-8")
        for label, members in cases.items():
            with self.subTest(label):
                source = self.tmp / "bad.zip"
                source.write_bytes(_stock_zip(members))
                code, out, err = run_main(
                    "--generate-vendor-baseline", self.out, "--source-archive", source,
                    "--source-sha256", _sha256(source.read_bytes()), "--source-url", "https://downloads.example.org/x.zip",
                    "--vendor", "Example Vendor", "--vendor-version", "3.14.6", "--root", ROOT,
                    "--no-default-denylist", "--denylist", denylist)
                self.assertEqual(code, 2, out + err)
                self.assertIn("no baseline written", out)
                self.assertFalse(self.out.exists())

    def test_generator_input_checks(self):
        sha = _sha256(self.source.read_bytes())
        base = ["--generate-vendor-baseline", self.out, "--source-archive", self.source, "--source-sha256", sha,
                "--vendor", "Example Vendor", "--vendor-version", "3.14.6", "--no-default-denylist"]
        bad = {
            "http url": [*base, "--source-url", "http://downloads.example.org/x.zip", "--root", ROOT],
            "traversal root": [*base, "--source-url", "https://downloads.example.org/x.zip", "--root", "../python"],
            "missing root": [*base, "--source-url", "https://downloads.example.org/x.zip"],
            "with payload": [*base, "--source-url", "https://downloads.example.org/x.zip", "--root", ROOT,
                             "--payload", self.tmp],
        }
        for label, argv in bad.items():
            with self.subTest(label):
                code, out, err = run_main(*argv)
                self.assertEqual(code, 1, out + err)
                self.assertFalse(self.out.exists())
        code, _, err = run_main("--payload", self.tmp, "--source-url", "https://downloads.example.org/x.zip")
        self.assertEqual(code, 1, err)


class RepositoryCleanTests(unittest.TestCase):
    def test_repository_has_no_leaks(self):
        proc = support.run_python(SCRIPT)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
