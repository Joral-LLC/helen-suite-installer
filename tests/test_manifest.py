"""Tests for manifest.json, manifest.example.json and tools/validate_manifest.py.

Path, URL and hash fixtures are assembled at runtime from fragments, so this file holds no
machine-specific literal and the repository-wide privacy scan stays clean.
"""
from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import support

VALIDATOR = support.manifest_validator()
WIZARD = support.wizard()
SCRIPT = support.TOOLS_DIR / "validate_manifest.py"
MANIFEST = support.REPO_ROOT / "manifest.json"
EXAMPLE = support.REPO_ROOT / "manifest.example.json"

BS = "\\"
DRIVE = "".join(["C", ":"])
OTHER_DRIVE = "".join(["D", ":"])
ENV_ROOT = "%LOCALAPPDATA%"
CORE_IDS = ("desktop-launcher", "operating-layer", "mnemonic-vault", "gut-layer")
MODULE_COUNT = 5
# Every value CI pins at release time. manifest.example.json holds all of them as placeholders;
# the tracked manifest.json may hold any subset (none once a release commit pins them).
PLACEHOLDER_PATHS = frozenset(
    {f"$.wave1Core.components[{i}].pinnedCommit" for i in range(len(CORE_IDS))}
    | {"$.runtime.embeddedPython.version", "$.runtime.embeddedPython.sha256"}
    | {f"$.wave2OptionalModules[{i}].sha256" for i in range(MODULE_COUNT)}
)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fake_commit(label: str) -> str:
    """Deterministic 40-character lower-case hex value shaped like a commit id."""
    return hashlib.sha256(("commit:" + label).encode("utf-8")).hexdigest()[:40]


def fake_digest(label: str) -> str:
    return hashlib.sha256(("artifact:" + label).encode("utf-8")).hexdigest()


def release_ready() -> dict:
    """manifest.example.json with every placeholder replaced by a real-shaped value."""
    data = load(EXAMPLE)
    for component in data["wave1Core"]["components"]:
        component["pinnedCommit"] = fake_commit(component["id"])
    data["runtime"]["embeddedPython"] = {"version": "3.14.2", "sha256": fake_digest("python")}
    for module in data["wave2OptionalModules"]:
        module["sha256"] = fake_digest(module["id"])
    return data


def result_of(data, strict: bool = False):
    return VALIDATOR.validate(data, strict_release=strict)


def issue_paths(data, strict: bool = False) -> set[str]:
    return {issue.path for issue in result_of(data, strict).issues}


def messages_at(data, path: str, strict: bool = False) -> list[str]:
    return [issue.message for issue in result_of(data, strict).issues if issue.path == path]


def drop_component(data: dict, component_id: str) -> dict:
    data["wave1Core"]["components"] = [c for c in data["wave1Core"]["components"] if c["id"] != component_id]
    return data


class ShippedManifestTests(unittest.TestCase):
    def test_repository_manifest_is_valid(self):
        """Default mode only: a v* tag commit may pin real values, and the tag build injects the
        rest from the release pins file, so the count of placeholders here is not fixed."""
        result = result_of(load(MANIFEST))
        self.assertEqual(result.issues, [])
        self.assertLessEqual(set(result.placeholders), PLACEHOLDER_PATHS)

    def test_example_manifest_is_valid_and_holds_every_placeholder(self):
        result = result_of(load(EXAMPLE))
        self.assertEqual(result.issues, [])
        self.assertEqual(len(result.placeholders), 4 + 2 + MODULE_COUNT)
        self.assertEqual(set(result.placeholders), PLACEHOLDER_PATHS)

    def test_manifest_follows_example_structure(self):
        manifest, example = load(MANIFEST), load(EXAMPLE)
        self.assertEqual(manifest["schema"], VALIDATOR.SCHEMA_ID)
        self.assertEqual(list(manifest), list(example))
        self.assertEqual([c["id"] for c in manifest["wave1Core"]["components"]],
                         [c["id"] for c in example["wave1Core"]["components"]])
        self.assertEqual([m["id"] for m in manifest["wave2OptionalModules"]],
                         [m["id"] for m in example["wave2OptionalModules"]])
        self.assertEqual(manifest["wave3Server"], example["wave3Server"])
        self.assertEqual(manifest["orgPack"], example["orgPack"])
        self.assertIs(manifest["wave1Core"]["aiSeatWizard"]["bundleVendorBinaries"], False)


class StrictReleaseTests(unittest.TestCase):
    def test_placeholders_are_rejected(self):
        result = result_of(load(EXAMPLE), strict=True)
        self.assertEqual({issue.path for issue in result.issues}, set(PLACEHOLDER_PATHS))
        self.assertTrue(all("--strict-release" in issue.message for issue in result.issues))
        self.assertEqual(result.placeholders, [])

    def test_repository_manifest_strict_issues_are_only_placeholders(self):
        """Whatever manifest.json still leaves to CI, strict mode names only pinnable values."""
        result = result_of(load(MANIFEST), strict=True)
        self.assertLessEqual({issue.path for issue in result.issues}, PLACEHOLDER_PATHS)
        self.assertTrue(all("--strict-release" in issue.message for issue in result.issues))

    def test_example_without_module_digests_fails_strict_release(self):
        data = load(EXAMPLE)
        for module in data["wave2OptionalModules"]:
            del module["sha256"]
        paths = issue_paths(data, strict=True)
        self.assertIn("$.wave1Core.components[2].pinnedCommit", paths)
        self.assertIn("$.runtime.embeddedPython.sha256", paths)
        for i in range(MODULE_COUNT):  # no digest at all for the module archives
            self.assertIn(f"$.wave2OptionalModules[{i}]", paths)

    def test_real_hashes_pass(self):
        data = release_ready()
        self.assertEqual(result_of(data, strict=True).issues, [])
        self.assertEqual(result_of(data).placeholders, [])

    def test_short_commit_passes_default_but_not_strict(self):
        data = release_ready()
        data["wave1Core"]["components"][0]["pinnedCommit"] = fake_commit("short")[:7]
        self.assertEqual(result_of(data).issues, [])
        self.assertEqual(issue_paths(data, strict=True), {"$.wave1Core.components[0].pinnedCommit"})

    def test_missing_module_digest_fails_only_strict(self):
        data = release_ready()
        del data["wave2OptionalModules"][3]["sha256"]
        self.assertEqual(result_of(data).issues, [])
        self.assertEqual(issue_paths(data, strict=True), {"$.wave2OptionalModules[3]"})

    def test_filler_and_empty_hashes_are_rejected_in_both_modes(self):
        cases = [
            ("$.wave1Core.components[1].pinnedCommit", lambda d: d["wave1Core"]["components"][1]
             .__setitem__("pinnedCommit", "0" * 40)),
            ("$.runtime.embeddedPython.sha256", lambda d: d["runtime"]["embeddedPython"]
             .__setitem__("sha256", hashlib.sha256(b"").hexdigest())),
            ("$.wave2OptionalModules[0].sha256", lambda d: d["wave2OptionalModules"][0].__setitem__("sha256", "f" * 64)),
        ]
        for path, mutate in cases:
            for strict in (False, True):
                with self.subTest(path=path, strict=strict):
                    data = release_ready()
                    mutate(data)
                    self.assertEqual(issue_paths(data, strict), {path})


class PinnedCommitTests(unittest.TestCase):
    PATH = "$.wave1Core.components[0].pinnedCommit"

    def with_commit(self, value) -> dict:
        data = load(MANIFEST)
        data["wave1Core"]["components"][0]["pinnedCommit"] = value
        return data

    def test_valid_forms(self):
        for value in (fake_commit("a")[:7], fake_commit("b")[:12], fake_commit("c"), VALIDATOR.COMMIT_PLACEHOLDER):
            with self.subTest(value):
                self.assertEqual(result_of(self.with_commit(value)).issues, [])

    def test_invalid_forms(self):
        cases = ["main", "v1.2.3", fake_commit("d")[:6], fake_commit("e") + "a", fake_commit("f").upper(),
                 "g" * 7, "", "REPLACE_IN_CI", "replace_with_commit_sha", 1234567, None]
        for value in cases:
            with self.subTest(value):
                self.assertEqual(issue_paths(self.with_commit(value)), {self.PATH})


class SeatWizardTests(unittest.TestCase):
    PATH = "$.wave1Core.aiSeatWizard"

    def wizard(self, **changes) -> dict:
        data = load(MANIFEST)
        data["wave1Core"]["aiSeatWizard"].update(changes)
        return data

    def test_bundling_vendor_binaries_is_rejected(self):
        data = self.wizard(bundleVendorBinaries=True)
        messages = messages_at(data, self.PATH + ".bundleVendorBinaries")
        self.assertEqual(len(messages), 1)
        self.assertIn("never bundled", messages[0])
        self.assertEqual(issue_paths(data, strict=True) - issue_paths(load(MANIFEST), strict=True),
                         {self.PATH + ".bundleVendorBinaries"})

    def test_non_boolean_flag_fails_closed(self):
        for value in ("false", 0, None, [], "no"):
            with self.subTest(value):
                self.assertEqual(issue_paths(self.wizard(bundleVendorBinaries=value)), {self.PATH + ".bundleVendorBinaries"})

    def test_missing_flag_is_rejected(self):
        data = load(MANIFEST)
        del data["wave1Core"]["aiSeatWizard"]["bundleVendorBinaries"]
        self.assertEqual(issue_paths(data), {self.PATH})

    def test_required_providers(self):
        for missing in ("claude", "codex", "gemini"):
            with self.subTest(missing):
                providers = [p for p in ("claude", "codex", "gemini") if p != missing]
                messages = messages_at(self.wizard(providers=providers), self.PATH + ".providers")
                self.assertEqual(len(messages), 1)
                self.assertIn(repr(missing), messages[0])

    def test_provider_list_shape(self):
        self.assertEqual(issue_paths(self.wizard(providers="claude,codex,gemini")), {self.PATH + ".providers"})
        self.assertEqual(issue_paths(self.wizard(providers=["claude", "codex", "gemini", "claude"])),
                         {self.PATH + ".providers[3]"})
        self.assertEqual(issue_paths(self.wizard(providers=["claude", "codex", "gemini", "Bad Name"])),
                         {self.PATH + ".providers[3]"})
        self.assertEqual(result_of(self.wizard(providers=["claude", "codex", "gemini", "local-llm"])).issues, [])


class CoreComponentTests(unittest.TestCase):
    PATH = "$.wave1Core.components"

    def test_each_required_component_must_be_present(self):
        for component_id in CORE_IDS:
            with self.subTest(component_id):
                data = drop_component(load(MANIFEST), component_id)
                messages = messages_at(data, self.PATH)
                self.assertEqual(len(messages), 1)
                self.assertIn(repr(component_id), messages[0])

    def test_missing_vault_and_gut_layer_both_reported(self):
        data = drop_component(drop_component(load(MANIFEST), "mnemonic-vault"), "gut-layer")
        messages = " ".join(messages_at(data, self.PATH))
        self.assertIn("'mnemonic-vault'", messages)
        self.assertIn("'gut-layer'", messages)

    def test_core_must_be_required(self):
        for value in (False, 1, "true", None):
            with self.subTest(value):
                data = load(MANIFEST)
                data["wave1Core"]["required"] = value
                self.assertEqual(issue_paths(data), {"$.wave1Core.required"})

    def test_duplicate_and_malformed_components(self):
        data = load(MANIFEST)
        data["wave1Core"]["components"].append(copy.deepcopy(data["wave1Core"]["components"][0]))
        self.assertEqual(issue_paths(data), {self.PATH + "[4].id"})
        data = load(MANIFEST)
        data["wave1Core"]["components"][1]["checksum"] = fake_digest("x")
        self.assertEqual(issue_paths(data), {self.PATH + "[1].checksum"})
        data = load(MANIFEST)
        data["wave1Core"]["components"][2]["name"] = "  "
        self.assertEqual(issue_paths(data), {self.PATH + "[2].name"})
        data = load(MANIFEST)
        data["wave1Core"]["components"] = {"id": "gut-layer"}
        self.assertEqual(issue_paths(data), {self.PATH})


class OptionalModuleTests(unittest.TestCase):
    PATH = "$.wave2OptionalModules"

    def test_duplicate_ids_are_rejected(self):
        data = load(MANIFEST)
        data["wave2OptionalModules"][4]["id"] = data["wave2OptionalModules"][1]["id"]
        self.assertEqual(issue_paths(data), {self.PATH + "[4].id"})

    def test_duplicate_names_are_rejected_case_insensitively(self):
        data = load(MANIFEST)
        data["wave2OptionalModules"][2]["name"] = data["wave2OptionalModules"][0]["name"].upper()
        self.assertEqual(issue_paths(data), {self.PATH + "[2].name"})

    def test_module_id_must_not_shadow_core(self):
        data = load(MANIFEST)
        data["wave2OptionalModules"][0]["id"] = "gut-layer"
        self.assertEqual(issue_paths(data), {self.PATH + "[0].id"})

    def test_list_must_be_non_empty_array(self):
        for value in ([], {}, None):
            with self.subTest(value):
                data = load(MANIFEST)
                data["wave2OptionalModules"] = value
                self.assertEqual(issue_paths(data), {self.PATH})

    def test_field_types_and_digest_format(self):
        cases = [
            ("defaultSelected", "yes"),
            ("defaultSelected", 1),
            ("sha256", fake_digest("m")[:63]),
            ("sha256", fake_digest("m").upper()),
            ("sha256", "not-a-digest"),
            ("sha256", None),
            ("id", "3D Engine"),
            ("name", ""),
            ("version", "1.0.0"),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                data = load(MANIFEST)
                data["wave2OptionalModules"][1][key] = value
                self.assertEqual(issue_paths(data), {f"{self.PATH}[1].{key}"})

    def test_missing_required_field(self):
        data = load(MANIFEST)
        del data["wave2OptionalModules"][0]["defaultSelected"]
        self.assertEqual(issue_paths(data), {self.PATH + "[0]"})


class ServerProfileTests(unittest.TestCase):
    PATH = "$.wave3Server.profiles"

    def profiles(self, **changes) -> dict:
        data = load(MANIFEST)
        data["wave3Server"]["profiles"].update(changes)
        return data

    def test_required_profiles(self):
        for name in ("core", "gpu"):
            with self.subTest(name):
                data = load(MANIFEST)
                del data["wave3Server"]["profiles"][name]
                messages = messages_at(data, self.PATH)
                self.assertEqual(len(messages), 1)
                self.assertIn(repr(name), messages[0])

    def test_component_lists(self):
        self.assertEqual(issue_paths(self.profiles(core=[])), {self.PATH + ".core"})
        self.assertEqual(issue_paths(self.profiles(gpu="render-daemon")), {self.PATH + ".gpu"})
        self.assertEqual(issue_paths(self.profiles(gpu=["ollama-router", 7])), {self.PATH + ".gpu[1]"})
        self.assertEqual(issue_paths(self.profiles(core=["web-portal", "web-portal"])), {self.PATH + ".core[1]"})
        self.assertEqual(issue_paths(self.profiles(core=["Web Portal"])), {self.PATH + ".core[0]"})

    def test_extra_profiles(self):
        self.assertEqual(result_of(self.profiles(edge=["update-feed"])).issues, [])
        self.assertEqual(issue_paths(self.profiles(**{"Edge Nodes": ["update-feed"]})), {self.PATH + '["Edge Nodes"]'})


class OrgPackTests(unittest.TestCase):
    PATH = "$.orgPack"
    HTTPS = "https://" + "packs.example.com/org-pack.zip"

    def org_pack(self, **values) -> dict:
        data = load(MANIFEST)
        data["orgPack"].update(values)
        return data

    def test_valid_sources(self):
        digest = fake_digest("org-pack")
        cases = [
            {"sourceUrl": None, "sha256": None},
            {"sourceUrl": self.HTTPS, "sha256": digest},
            {"sourceUrl": "HTTPS://" + "packs.example.com:8443/p.zip", "sha256": digest},
            {"sourceUrl": None, "sha256": digest, "required": True},
        ]
        for values in cases:
            with self.subTest(values):
                self.assertEqual(result_of(self.org_pack(**values)).issues, [])
                self.assertEqual(result_of(self.org_pack(**values), strict=True).issues,
                                 result_of(load(MANIFEST), strict=True).issues)

    def test_insecure_or_unknown_schemes_are_rejected(self):
        digest = fake_digest("org-pack")
        for url in ("http://" + "packs.example.com/org-pack.zip", "ftp://" + "packs.example.com/org-pack.zip",
                    "packs.example.com/org-pack.zip", "javascript:alert(1)", "https:" + "/packs.example.com/x.zip",
                    "https://", "", " " + self.HTTPS, "https://" + "packs.example.com:99999/x.zip"):
            with self.subTest(url):
                self.assertEqual(issue_paths(self.org_pack(sourceUrl=url, sha256=digest)), {self.PATH + ".sourceUrl"})
        for scheme in ("http", "ftp", "file"):
            with self.subTest(scheme=scheme):
                data = self.org_pack(sourceUrl=scheme + "://" + "packs.example.com/org-pack.zip", sha256=digest)
                self.assertEqual(messages_at(data, self.PATH + ".sourceUrl"),
                                 [f"scheme {scheme!r} is not allowed; use an https:// URL (a local Org Pack is "
                                  "passed to the First-Run Wizard with --org-pack FILE instead)"])

    def test_local_file_urls_are_rejected_like_the_wizard_does(self):
        """The First-Run Wizard downloads https only, so the manifest may not name a file:// pack
        (local drive, localhost or a UNC share) that the wizard would refuse at install time."""
        digest = fake_digest("org-pack")
        for url in ("file:///" + DRIVE + "/ProgramData/Helen/org-pack.zip",
                    "file://" + "localhost/opt/helen/org-pack.zip",
                    "FILE:///" + "opt/helen/org-pack.zip"):
            with self.subTest(url):
                data = self.org_pack(sourceUrl=url, sha256=digest)
                self.assertEqual(issue_paths(data), {self.PATH + ".sourceUrl"})
                with self.assertRaises(WIZARD.OrgPackError):
                    WIZARD.read_org_pack_source(url, opener=self.no_download)

    @staticmethod
    def no_download(*_args, **_kwargs):
        raise AssertionError("the wizard must refuse the URL before any download")

    def test_url_requires_a_real_digest(self):
        for digest in (None, "REPLACE_IN_CI", fake_digest("x")[:63], fake_digest("x").upper(), "0" * 64, 42):
            with self.subTest(digest):
                self.assertEqual(issue_paths(self.org_pack(sourceUrl=self.HTTPS, sha256=digest)), {self.PATH + ".sha256"})

    def test_missing_digest_key_with_url(self):
        data = self.org_pack(sourceUrl=self.HTTPS)
        del data["orgPack"]["sha256"]
        self.assertEqual(issue_paths(data), {self.PATH})

    def test_url_credentials_and_remote_files_are_rejected(self):
        digest = fake_digest("org-pack")
        user_info = "deploy" + ":" + "hunter" + "2" + "@"
        for url in ("https://" + user_info + "packs.example.com/x.zip",
                    "file://" + "fileserver01/share/org-pack.zip",
                    "file:" + "/opt/helen/org-pack.zip",
                    "file:///" + DRIVE + "/" + "Users/alice/Downloads/org-pack.zip",
                    "file:///" + DRIVE + "/ProgramData/../" + "Users/alice/org-pack.zip",
                    "file:///" + DRIVE + "/%55" + "sers/alice/org-pack.zip",
                    "file:///" + "home/alice/org-pack.zip",
                    "file:///"):
            with self.subTest(url):
                self.assertEqual(issue_paths(self.org_pack(sourceUrl=url, sha256=digest)), {self.PATH + ".sourceUrl"})

    def test_required_flag(self):
        self.assertEqual(issue_paths(self.org_pack(required="false")), {self.PATH + ".required"})
        self.assertEqual(issue_paths(self.org_pack(required=True)), {self.PATH + ".sha256"})

    def test_source_url_type(self):
        self.assertEqual(issue_paths(self.org_pack(sourceUrl=["https://" + "packs.example.com"],
                                                   sha256=fake_digest("p"))), {self.PATH + ".sourceUrl"})


class HardcodedPathTests(unittest.TestCase):
    PATH = "$.runtime.windowsInstallRoot"

    def with_root(self, value) -> dict:
        data = load(MANIFEST)
        data["runtime"]["windowsInstallRoot"] = value
        return data

    def test_clean_environment_variable_roots(self):
        for value in (ENV_ROOT + BS + "Helen", "%LocalAppData%" + BS + "Helen" + BS + "Suite", "%APPDATA%/Helen",
                      "%PROGRAMDATA%" + BS + "Helen" + BS, "%ProgramFiles%" + BS + "Helen Suite"):
            with self.subTest(value):
                self.assertEqual(result_of(self.with_root(value)).issues, [])

    def test_shipped_manifests_default_to_the_suite_subfolder(self):
        """%LOCALAPPDATA%\\Helen itself may already hold a standalone Helen Launcher install in its
        Launcher folder, so the shipped default is the Suite subfolder below it."""
        expected = ENV_ROOT + BS + "Helen" + BS + "Suite"
        for path in (MANIFEST, EXAMPLE):
            with self.subTest(path.name):
                self.assertEqual(load(path)["runtime"]["windowsInstallRoot"], expected)
        self.assertEqual(VALIDATOR.DEFAULT_INSTALL_ROOT, expected)

    def test_developer_paths_are_rejected(self):
        cases = {
            "profile folder": DRIVE + BS + "Users" + BS + "alice" + BS + "AppData" + BS + "Local" + BS + "Helen",
            "forward slashes": DRIVE + "/" + "Users/alice/Helen",
            "other drive": OTHER_DRIVE + BS + "Helen",
            "unc share": BS * 2 + "files01" + BS + "helen",
            "posix home": "/" + "home/alice/helen",
            "mac home": "/" + "Users/alice/helen",
            "tilde": "~" + "/helen",
            "variable then drive": ENV_ROOT + BS + DRIVE + BS + "Helen",
        }
        for label, value in cases.items():
            with self.subTest(label):
                messages = messages_at(self.with_root(value), self.PATH)
                self.assertEqual(len(messages), 1)
                self.assertIn("%LOCALAPPDATA%", messages[0])

    def test_unknown_or_unsafe_roots_are_rejected(self):
        for value in ("%HELEN_HOME%" + BS + "Helen", "%USERPROFILE%" + BS + "Helen", ENV_ROOT, ENV_ROOT + BS,
                      ENV_ROOT + BS + ".." + BS + "Helen", ENV_ROOT + BS + "Helen" + BS + "." + BS + "x",
                      ENV_ROOT + BS + "He|len", ENV_ROOT + BS + "Helen.", ENV_ROOT + BS + BS + "Helen",
                      "Helen", "", "%LOCALAPPDATA" + BS + "Helen", ENV_ROOT + BS + "%USERNAME%", None, 5):
            with self.subTest(value):
                self.assertEqual(issue_paths(self.with_root(value)), {self.PATH})

    def test_paths_anywhere_else_are_rejected(self):
        data = load(MANIFEST)
        data["wave2OptionalModules"][0]["name"] = "Adapter from " + OTHER_DRIVE + BS + "src" + BS + "adapter"
        data["wave1Core"]["components"][1]["name"] = "Shelf (" + "/" + "home/alice/shelf)"
        self.assertEqual(issue_paths(data), {"$.wave2OptionalModules[0].name", "$.wave1Core.components[1].name"})


class SchemaStructureTests(unittest.TestCase):
    def test_schema_id(self):
        for value in ("helen.installer.manifest/2", "", None):
            with self.subTest(value):
                data = load(MANIFEST)
                data["schema"] = value
                self.assertEqual(issue_paths(data), {"$.schema"})

    def test_unknown_keys_are_rejected(self):
        data = load(MANIFEST)
        data["extras"] = {}
        data["runtime"]["linuxRoot"] = "/opt/helen"
        data["orgPack"]["token"] = "x"
        self.assertEqual(issue_paths(data), {"$.extras", "$.runtime.linuxRoot", "$.orgPack.token"})

    def test_missing_sections(self):
        for key in VALIDATOR.TOP_KEYS:
            with self.subTest(key):
                data = load(MANIFEST)
                del data[key]
                self.assertEqual(issue_paths(data), {"$"})

    def test_version_and_channel(self):
        for value in ("1.0", "v1.0.0", "01.0.0", "1.0.0 ", 1):
            with self.subTest(version=value):
                data = load(MANIFEST)
                data["version"] = value
                self.assertEqual(issue_paths(data), {"$.version"})
        data = load(MANIFEST)
        data["version"] = "2.3.4-rc.1+build.7"
        self.assertEqual(result_of(data).issues, [])
        data["channel"] = "nightly"
        self.assertEqual(issue_paths(data), {"$.channel"})

    def test_embedded_python_version(self):
        for value in ("3.14", "2.7.18", "3.14.X", "3.14.x.1", "latest"):
            with self.subTest(value):
                data = load(MANIFEST)
                data["runtime"]["embeddedPython"]["version"] = value
                self.assertEqual(issue_paths(data), {"$.runtime.embeddedPython.version"})

    def test_embedded_python_baseline_sha256_is_optional_and_checked(self):
        data = load(MANIFEST)
        self.assertNotIn("baselineSha256", data["runtime"]["embeddedPython"])
        self.assertEqual(result_of(data).issues, [])
        ready = release_ready()
        self.assertEqual(result_of(ready, strict=True).issues, [])
        ready["runtime"]["embeddedPython"]["baselineSha256"] = fake_digest("vendor-baseline")
        self.assertEqual(result_of(ready, strict=True).issues, [])
        path = "$.runtime.embeddedPython.baselineSha256"
        ready["runtime"]["embeddedPython"]["baselineSha256"] = "REPLACE_IN_CI"
        self.assertEqual(result_of(ready).issues, [])
        self.assertEqual(result_of(ready).placeholders, [path])
        self.assertEqual(issue_paths(ready, strict=True), {path})
        for bad in ("ab" * 31, fake_digest("x").upper(), "0" * 64, hashlib.sha256(b"").hexdigest(), 64, None):
            with self.subTest(bad=bad):
                ready["runtime"]["embeddedPython"]["baselineSha256"] = bad
                self.assertEqual(issue_paths(ready), {path})
                self.assertEqual(issue_paths(ready, strict=True), {path})
        ready["runtime"]["embeddedPython"]["baselineSha256"] = fake_digest("vendor-baseline")
        ready["runtime"]["embeddedPython"]["baselineSha"] = fake_digest("typo")
        self.assertEqual(issue_paths(ready), {"$.runtime.embeddedPython.baselineSha"})

    def test_invisible_characters_are_rejected(self):
        data = load(MANIFEST)
        data["wave2OptionalModules"][0]["name"] = "3D Render" + chr(0x200B) + " Client Adapter"
        self.assertEqual(issue_paths(data), {"$.wave2OptionalModules[0].name"})

    def test_top_level_must_be_object(self):
        for value in ([], "manifest", None, 1):
            with self.subTest(value):
                self.assertEqual(issue_paths(value), {"$"})


class ParseTests(unittest.TestCase):
    def assert_format_error(self, data: bytes, fragment: str) -> None:
        with self.assertRaises(VALIDATOR.ManifestFormatError) as ctx:
            VALIDATOR.parse_manifest(data)
        self.assertIn(fragment, str(ctx.exception))

    def test_strict_json_parsing(self):
        self.assert_format_error(b'{"orgPack": 1, "orgPack": 2}', "duplicate key 'orgPack'")
        self.assert_format_error(b'{"version": NaN}', "non-finite")
        self.assert_format_error(b'{"version": Infinity}', "non-finite")
        self.assert_format_error(b'{"version": "0.1.0",}', "invalid JSON at line 1")
        self.assert_format_error(b"\xef\xbb\xbf{}", "invalid JSON")
        self.assert_format_error(b'{"name": "\xff"}', "not UTF-8")
        self.assert_format_error(b"[" * 100000 + b"]" * 100000, "too deep")

    def test_round_trip_of_shipped_manifest(self):
        self.assertEqual(VALIDATOR.parse_manifest(MANIFEST.read_bytes()), load(MANIFEST))


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name: str, content) -> Path:
        path = self.root / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
        return path

    def run_cli(self, *args):
        return support.run_python(SCRIPT, *args, env=support.clean_env())

    def test_valid_manifests_exit_zero(self):
        for args in ((MANIFEST,), (EXAMPLE,), ()):
            with self.subTest(args):
                proc = self.run_cli(*args)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("OK", proc.stdout)
        proc = self.run_cli(EXAMPLE)
        self.assertIn("placeholder", proc.stdout)

    def test_strict_release_exit_codes(self):
        proc = self.run_cli("--strict-release", EXAMPLE)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("$.wave1Core.components[0].pinnedCommit", proc.stdout)
        self.assertIn("FAIL", proc.stdout)
        proc = self.run_cli("--strict-release", self.write("release.json", release_ready()))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("placeholder", proc.stdout)

    def test_invalid_manifest_exits_two(self):
        data = load(MANIFEST)
        data["wave1Core"]["aiSeatWizard"]["bundleVendorBinaries"] = True
        proc = self.run_cli(self.write("bundled.json", data))
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("$.wave1Core.aiSeatWizard.bundleVendorBinaries", proc.stdout)

    def test_malformed_json_exits_two(self):
        for name, content in (("broken.json", b'{"schema": '), ("dupe.json", b'{"a": 1, "a": 1}')):
            with self.subTest(name):
                proc = self.run_cli(self.write(name, content))
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("$:", proc.stdout)

    def test_usage_and_io_errors_exit_one(self):
        cases = [
            ("--bogus-flag",),
            (self.root / "missing.json",),
            (self.root,),
            (MANIFEST, EXAMPLE),
        ]
        for args in cases:
            with self.subTest(args):
                proc = self.run_cli(*args)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertEqual(proc.stdout, "")


if __name__ == "__main__":
    unittest.main()
