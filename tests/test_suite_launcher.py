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
if sys.argv[1:] == ["--smoke"]:
    print(json.dumps({{"version": {smoke_reported!r}}}))
    sys.exit({smoke_rc})
sys.exit({launch_rc})
"""


def make_payload(folder: Path, version: str, *, launch_rc: int = 0, reported: str | None = None,
                 health_rc: int = 0, catalog: bytes | None = None, smoke_rc: int = 0,
                 smoke_reported: str | None = None, smoke_args: tuple[str, ...] = ("--smoke",),
                 health_args: tuple[str, ...] = ("--health",)) -> Path:
    (folder / "app").mkdir(parents=True, exist_ok=True)
    (folder / "app" / "main.py").write_text(
        ENTRY.format(version=version, reported=reported or version, health_rc=health_rc, launch_rc=launch_rc,
                     smoke_rc=smoke_rc, smoke_reported=smoke_reported or version),
        encoding="utf-8")
    (folder / "app" / "data.txt").write_text(f"payload {version}\n", encoding="utf-8")
    (folder / L.CATALOG_NAME).write_bytes(catalog or f"synthetic catalog {version}".encode("ascii"))
    L.make_descriptor(folder, version, "app/main.py", smoke_args=smoke_args, health_args=health_args)
    return folder


def accept_all(*a, **k):
    return SimpleNamespace(accepted=True)


TRUST_OK = SimpleNamespace(verify_catalog_bundle=accept_all)


def win_error(code: int) -> OSError:
    """A synthetic Windows OSError carrying ``winerror`` (set by hand off Windows)."""
    exc = OSError(None, f"synthetic WinError {code}", None, code)
    if getattr(exc, "winerror", None) != code:
        exc.winerror = code
    return exc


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

    def test_smoke_and_health_args_are_non_empty_distinct_string_lists(self):
        """Elder Ruling 1: descriptor validator for smoke_args and health_args."""
        base = json.loads((self.payload("1.0.0") / L.DESCRIPTOR_NAME).read_text(encoding="utf-8"))
        self.assertEqual((base["smoke_args"], base["health_args"]), (["--smoke"], ["--health"]))
        L.parse_descriptor(base, release=True)
        bad = [([], ["--health"]), (["--smoke"], []), ([""], ["--health"]), (["--smoke"], [""]),
               (["--x"], ["--x"]), ("--smoke", ["--health"]), ([1], ["--health"]), (None, ["--health"])]
        for smoke, health in bad:
            with self.subTest(smoke=smoke, health=health):
                with self.assertRaises(L.Refused):
                    L.parse_descriptor({**base, "smoke_args": smoke, "health_args": health})
        local = {**base, "smoke_args": ["--self-test"], "health_args": ["--health", "--quick"]}
        L.parse_descriptor(local)  # a local build may choose its own distinct lists
        with self.assertRaisesRegex(L.Refused, "release descriptor"):
            L.parse_descriptor(local, release=True)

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

    def test_missing_payload_fails_closed_and_writes_nothing(self):
        """Elder Ruling 2: no_payload is a refusal (exit 2), never a quiet success."""
        with self.assertRaises(L.Refused) as caught:
            L.seed(self.root, self.tmp / "nowhere")
        self.assertEqual(caught.exception.code, "no_payload")
        self.assertFalse((self.root / "State").exists())
        rc = L.main(["seed", "--install-root", str(self.root), "--payload", str(self.tmp / "nowhere")])
        self.assertEqual(rc, L.EXIT_REFUSED)

    def test_release_seed_without_a_pin_is_refused(self):
        with self.assertRaises(L.Refused) as caught:
            L.seed(self.root, self.payload("1.0.0"), release=True)
        self.assertEqual(caught.exception.code, "pin_required")
        self.assertFalse((self.root / "versions").exists())
        with self.assertRaises(L.Refused):
            L.verify_signed_payload(self.payload("1.0.1"), [], trust=TRUST_OK)

    def test_signed_seed_requires_the_release_argument_lists(self):
        payload = self.payload("1.0.0", smoke_args=("--self-test",), health_args=("--health",))
        self.assertEqual(L.seed(self.tmp / "local", payload)["status"], "seeded")  # local hash-only build is fine
        with self.assertRaises(L.Refused) as caught:
            L.seed(self.root, payload, publisher_pins=["a" * 64], trust=TRUST_OK)
        self.assertEqual(caught.exception.code, "descriptor_invalid")
        self.assertFalse((self.root / "versions").exists())

    def current(self, root: Path | None = None) -> Path:
        return (root or self.root) / "State" / "updater" / "current.json"

    def test_failed_pointer_write_fails_the_seed(self):
        """Item 2: a failed first write leaves no current.json and removes the folder this seed promoted."""
        payload = self.payload("1.0.0")
        with mock.patch.object(L, "write_pointer_atomic", side_effect=OSError("disk full (synthetic)")):
            with self.assertRaises(OSError):
                L.seed(self.root, payload)
        self.assertFalse(self.current().exists())
        self.assertFalse((self.root / "versions" / "1.0.0").exists())
        self.assertEqual(list((self.root / ".staging").iterdir()), [])
        cli = self.tmp / "cli"
        with mock.patch.object(L, "write_pointer_atomic", side_effect=OSError("disk full (synthetic)")):
            self.assertEqual(L.main(["seed", "--install-root", str(cli), "--payload", str(payload)]), L.EXIT_ERROR)
        self.assertFalse(self.current(cli).exists())
        self.assertFalse((cli / "versions" / "1.0.0").exists())

    def test_failed_repair_restores_the_prior_pointer_and_removes_only_the_new_folder(self):
        """Item 2: a repair whose pointer write or read-back fails puts current.json back byte for
        byte and removes the version folder it promoted; folders that existed before stay."""
        L.seed(self.root, self.payload("1.0.0"))
        prior = self.current().read_bytes()

        def half_write_then_fail(layout, pointer):
            layout.current.write_bytes(b'{"version":"2.0.0"')  # torn write, then the disk gives up
            raise OSError("disk full (synthetic)")

        def write_wrong_pointer(layout, pointer):
            L._replace_current_bytes(layout, b'{"version":"9.9.9","catalog_sha256":"' + b"c" * 64 + b'"}\n')

        for label, fake, error in (("write fails", half_write_then_fail, OSError),
                                   ("read-back differs", write_wrong_pointer, L.LauncherError)):
            with self.subTest(label):
                with mock.patch.object(L, "write_pointer_atomic", fake):
                    with self.assertRaises(error):
                        L.seed(self.root, self.payload("2.0.0"))
                self.assertEqual(self.current().read_bytes(), prior)
                self.assertFalse((self.root / "versions" / "2.0.0").exists())
                self.assertTrue((self.root / "versions" / "1.0.0" / "app" / "main.py").is_file())
                self.assertEqual(sorted(p.name for p in (self.root / "versions").iterdir()), ["1.0.0"])
                self.assertEqual(list((self.root / ".staging").iterdir()), [])
        self.assertEqual(L.health(self.root, python=PYTHON)["version"], "1.0.0")

    def test_failed_repair_never_deletes_a_folder_that_existed_before(self):
        """Item 2: a reused versions\\<version> is not this seed's to remove; a damaged pointer
        that could not be repaired is put back as it was."""
        payload = self.payload("1.0.0")
        L.seed(self.root, payload)
        damaged = b'{"version":"9.9.9"}'
        self.current().write_bytes(damaged)
        with mock.patch.object(L, "write_pointer_atomic", side_effect=OSError("disk full (synthetic)")):
            with self.assertRaises(OSError):
                L.seed(self.root, payload)
        self.assertEqual(self.current().read_bytes(), damaged)
        L.verify_payload(self.root / "versions" / "1.0.0", expected_version="1.0.0")

    def test_pointer_that_cannot_be_put_back_keeps_the_folder_it_names(self):
        L.seed(self.root, self.payload("1.0.0"))
        for label, failure in (("io", OSError("still full (synthetic)")),
                               ("refused", L.Refused("link_refused", "synthetic"))):
            with self.subTest(label):
                version = "2.0.0" if label == "io" else "2.0.1"
                with mock.patch.object(L, "write_pointer_atomic", side_effect=OSError("disk full (synthetic)")), \
                        mock.patch.object(L, "_restore_pointer", side_effect=failure):
                    with self.assertRaises(L.LauncherError) as caught:
                        L.seed(self.root, self.payload(version))
                self.assertEqual(caught.exception.code, "rollback_failed")
                self.assertTrue((self.root / "versions" / version).is_dir())

    def test_promoted_folder_that_cannot_be_removed_fails_closed(self):
        """Item 2: a rollback that cannot move or delete the folder it promoted raises
        rollback_failed instead of reporting a clean refusal."""
        L.seed(self.root, self.payload("1.0.0"))
        prior = self.current().read_bytes()
        target = self.root / "versions" / "2.0.0"
        real_rename, real_rmtree = L._rename_retrying, L.shutil.rmtree

        def rename(src, dst):
            if Path(dst).name.startswith("rollback-"):
                raise win_error(5)
            return real_rename(src, dst)

        def rmtree(path, *args, **kwargs):
            if Path(path) == target:
                kwargs["onexc"](os.rmdir, path, win_error(32))  # a scanner holds a file in it
                return None
            return real_rmtree(path, *args, **kwargs)

        with mock.patch.object(L, "write_pointer_atomic", side_effect=OSError("disk full (synthetic)")), \
                mock.patch.object(L, "_rename_retrying", rename), mock.patch.object(L.shutil, "rmtree", rmtree):
            with self.assertRaises(L.LauncherError) as caught:
                L.seed(self.root, self.payload("2.0.0"))
        self.assertEqual(caught.exception.code, "rollback_failed")
        self.assertIn("could not be removed", str(caught.exception))
        self.assertTrue(target.is_dir())
        self.assertEqual(self.current().read_bytes(), prior)  # the pointer was still put back

    def lock_promotion(self, failures: int):
        """os.rename refuses moving a staged seed copy with WinError 5 for the first ``failures``
        tries; the pauses are recorded instead of slept."""
        real = os.rename
        tries: list[str] = []
        delays: list[float] = []

        def rename(src, dst, *a, **k):
            if Path(src).name.startswith("seed-"):
                tries.append(Path(src).name)
                if len(tries) <= failures:
                    raise win_error(5)
            return real(src, dst, *a, **k)

        patches = (mock.patch.object(L.os, "rename", rename), mock.patch.object(L.time, "sleep", delays.append))
        return patches, tries, delays

    def test_transient_lock_on_promotion_is_retried(self):
        """Item 2: a scanner briefly holding the staged copy (WinError 5) does not fail the seed."""
        (p1, p2), tries, delays = self.lock_promotion(failures=2)
        with p1, p2:
            report = L.seed(self.root, self.payload("1.0.0"))
        self.assertEqual((report["status"], report["installed"]), ("seeded", "installed"))
        self.assertEqual(len(tries), 3)
        self.assertEqual(delays, [0.1, 0.2])
        self.assertEqual(self.pointer()["version"], "1.0.0")
        self.assertEqual(list((self.root / ".staging").iterdir()), [])

    def test_persistent_lock_on_promotion_is_file_locked(self):
        """Item 2: still locked after 100, 200 and 400 ms: file_locked, nothing promoted, current.json
        untouched, staging cleaned."""
        L.seed(self.root, self.payload("1.0.0"))
        prior = self.current().read_bytes()
        (p1, p2), tries, delays = self.lock_promotion(failures=99)
        with p1, p2:
            with self.assertRaises(L.LauncherError) as caught:
                L.seed(self.root, self.payload("2.0.0"))
        self.assertEqual(caught.exception.code, "file_locked")
        self.assertEqual(len(tries), 4)
        self.assertEqual(delays, [0.1, 0.2, 0.4])
        self.assertFalse((self.root / "versions" / "2.0.0").exists())
        self.assertEqual(self.current().read_bytes(), prior)
        self.assertEqual(list((self.root / ".staging").iterdir()), [])

    def test_other_rename_errors_are_not_retried(self):
        delays: list[float] = []
        with mock.patch.object(L.os, "rename", side_effect=win_error(3)), \
                mock.patch.object(L.time, "sleep", delays.append):
            with self.assertRaises(OSError) as caught:
                L._rename_retrying(self.tmp / "a", self.tmp / "b")
        self.assertNotIsInstance(caught.exception, L.LauncherError)
        self.assertEqual(delays, [])

    def test_seed_reports_the_pointer_fixed_under_the_lock(self):
        """Item 2: once the lock is released, current.json is never read again, so an I/O error
        there cannot report a failure after activation was committed."""
        released: list[bool] = []
        reads = {"locked": 0, "after": 0}
        real_exit, real_read = L.InstallLock.__exit__, L.read_pointer

        def exit_lock(lock, *exc):
            released.append(True)
            return real_exit(lock, *exc)

        def read(layout):
            if released:
                reads["after"] += 1
                raise OSError("volume gone (synthetic)")
            reads["locked"] += 1
            return real_read(layout)

        def seed_with_both_faults(version: str) -> dict:
            """Both post-lock faults armed for this one seed: read_pointer fails once the lock is
            released, and updater_platform raises."""
            released.clear()
            platform = mock.Mock(side_effect=OSError("volume gone (synthetic)"))
            with mock.patch.object(L, "updater_platform", platform):
                report = L.seed(self.root, self.payload(version))
            self.assertEqual(released, [True])
            self.assertEqual(platform.call_count, 1)
            return report

        def settled(version: str) -> dict:
            return {"version": version,
                    "catalog_sha256": L.sha256_file(self.root / "versions" / version / L.CATALOG_NAME)}

        with mock.patch.object(L.InstallLock, "__exit__", exit_lock), mock.patch.object(L, "read_pointer", read):
            cases = [("seeded", seed_with_both_faults("1.0.0"), "1.0.0"),
                     ("seeded", seed_with_both_faults("2.0.0"), "2.0.0"),
                     ("preserved_newer", seed_with_both_faults("1.0.0"), "2.0.0"),
                     ("unchanged", seed_with_both_faults("2.0.0"), "2.0.0")]
        for status, report, active in cases:
            with self.subTest(status=status, active=active):
                self.assertEqual(report["status"], status)
                self.assertEqual(report["active"], settled(active))
                self.assertEqual(report["platform"], {"supported": False, "reason": "volume_unreadable"})
        self.assertEqual(reads["after"], 0)  # current.json is never read once the lock is released
        self.assertGreater(reads["locked"], 0)
        self.assertEqual(self.pointer(), settled("2.0.0"))

    def test_staging_cleanup_failure_is_added_to_the_primary_error(self):
        """A lasting lock on promotion (file_locked) whose staged copy also cannot be deleted keeps
        file_locked and names the cleanup failure in its message; nothing is promoted."""
        L.seed(self.root, self.payload("1.0.0"))
        prior = self.current().read_bytes()
        real_rmtree = L.shutil.rmtree
        refused: list[str] = []

        def rmtree(path, *args, **kwargs):
            if Path(path).name.startswith("seed-") and not kwargs.get("ignore_errors"):
                refused.append(Path(path).name)
                raise PermissionError(13, "Access is denied (synthetic)", str(path))
            return real_rmtree(path, *args, **kwargs)

        (p1, p2), tries, _ = self.lock_promotion(failures=99)
        with p1, p2, mock.patch.object(L.shutil, "rmtree", rmtree):
            with self.assertRaises(L.LauncherError) as caught:
                L.seed(self.root, self.payload("2.0.0"))
        self.assertEqual(caught.exception.code, "file_locked")
        self.assertEqual(len(tries), 4)
        self.assertEqual(len(refused), 1)
        message = str(caught.exception)
        self.assertIn("still locked after 3 retries", message)
        self.assertIn(f"; staging cleanup failed ({refused[0]}): ", message)
        self.assertIn("Access is denied (synthetic)", message)
        self.assertEqual(self.current().read_bytes(), prior)
        self.assertFalse((self.root / "versions" / "2.0.0").exists())
        self.assertTrue((self.root / ".staging" / refused[0]).is_dir())  # the leftover is reported, not hidden

    def test_staging_cleanup_failure_without_a_primary_error_is_its_own_refusal(self):
        """With no error in flight, a staged copy that cannot be deleted is staging_cleanup_failed;
        the version it promoted is removed again and current.json is untouched."""
        L.seed(self.root, self.payload("1.0.0"))
        prior = self.current().read_bytes()
        real_rmtree, real_rename = L.shutil.rmtree, L._rename_retrying

        def copy_instead(src, dst):  # promotion that leaves the staged copy behind; other moves are real
            if not Path(src).name.startswith("seed-"):
                return real_rename(src, dst)
            L.shutil.copytree(src, dst)
            return None

        def rmtree(path, *args, **kwargs):
            if Path(path).name.startswith("seed-"):
                raise PermissionError(13, "Access is denied (synthetic)", str(path))
            return real_rmtree(path, *args, **kwargs)

        with mock.patch.object(L, "_rename_retrying", copy_instead), mock.patch.object(L.shutil, "rmtree", rmtree):
            with self.assertRaises(L.LauncherError) as caught:
                L.seed(self.root, self.payload("2.0.0"))
        self.assertEqual(caught.exception.code, "staging_cleanup_failed")
        self.assertIn("staging cleanup failed (seed-", str(caught.exception))
        self.assertEqual(self.current().read_bytes(), prior)
        self.assertFalse((self.root / "versions" / "2.0.0").exists())

    def test_staging_cleanup_note_on_other_primary_errors(self):
        staged = self.tmp / "seed-x"
        staged.mkdir()
        failing = mock.patch.object(L.shutil, "rmtree", side_effect=PermissionError(13, "denied (synthetic)"))
        with failing:
            refused = L.Refused("smoke_failed", "candidate failed")
            L._remove_staged(staged, refused)
            io = OSError(28, "No space left (synthetic)")
            L._remove_staged(staged, io)
            other = KeyboardInterrupt()
            L._remove_staged(staged, other)
        self.assertEqual(refused.code, "smoke_failed")
        self.assertIsInstance(refused, L.Refused)
        self.assertEqual(str(refused), "candidate failed; staging cleanup failed (seed-x): [Errno 13] denied (synthetic)")
        self.assertIn("; staging cleanup failed (seed-x)", str(io))
        self.assertEqual(io.errno, 28)
        self.assertEqual(other.__notes__, ["staging cleanup failed (seed-x): [Errno 13] denied (synthetic)"])

    def tamper_after_smoke(self, tamper):
        """run_smoke that passes for real, then lets tamper(folder) change the smoked folder: the
        window between the smoke run and activation."""
        real = L.run_smoke

        def smoke_then_tamper(folder, descriptor, **kw):
            report = real(folder, descriptor, **kw)
            tamper(Path(folder))
            return report

        return mock.patch.object(L, "run_smoke", smoke_then_tamper)

    def test_descriptor_changed_after_smoke_is_never_activated(self):
        """Item 4b: same inventory and catalog, different health_args written after the smoke run.
        The last check compares the whole descriptor, so current.json is not touched."""
        def rewrite_descriptor(folder):
            doc = json.loads((folder / L.DESCRIPTOR_NAME).read_text(encoding="utf-8"))
            doc["health_args"] = ["--health", "--deep"]
            (folder / L.DESCRIPTOR_NAME).write_text(json.dumps(doc), encoding="utf-8")

        L.seed(self.root, self.payload("1.0.0"))
        prior = self.current().read_bytes()
        with self.tamper_after_smoke(rewrite_descriptor):
            with self.assertRaises(L.Refused) as caught:
                L.seed(self.root, self.payload("2.0.0"), smoke=True, python=PYTHON)
        self.assertEqual(caught.exception.code, "activation_refused")
        self.assertEqual(self.current().read_bytes(), prior)
        self.assertFalse((self.root / "versions" / "2.0.0").exists())

    def test_signed_seed_checks_signer_and_membership_again_before_activation(self):
        """Item 4b: a signed seed re-runs the catalog signer and membership check on the promoted
        versions\\<version> tree. A stand-in trust module accepts only the bytes it first saw."""
        seen: dict[str, tuple[str, str]] = {}
        roots: list[Path] = []

        def membership(catalog, root, pins, now=None, descriptor=None):
            roots.append(Path(root))
            got = (L.sha256_file(Path(catalog)), L.sha256_file(Path(root) / descriptor))
            first = seen.setdefault("first", got)
            return SimpleNamespace(accepted=got == first, code="not_in_catalog", message="member changed")

        trust = SimpleNamespace(verify_catalog_bundle=membership)
        report = L.seed(self.root, self.payload("1.0.0"), publisher_pins=["a" * 64], trust=trust)
        self.assertEqual(report["status"], "seeded")
        self.assertIn(self.root / "versions" / "1.0.0", roots)  # the promoted tree itself was checked
        prior = self.current().read_bytes()

        target = self.root / "versions" / "2.0.0"
        for label, tamper in (
                ("descriptor", lambda f: (f / L.DESCRIPTOR_NAME).write_bytes(
                    (f / L.DESCRIPTOR_NAME).read_bytes().replace(b'"--health"', b'"--health-x"'))),
                ("catalog", lambda f: (f / L.CATALOG_NAME).write_bytes(b"re-signed elsewhere"))):
            with self.subTest(label):
                seen.clear()
                roots.clear()
                real_read = L.read_pointer
                done: list[bool] = []

                def tamper_once_promoted(layout, tamper=tamper):
                    # The first pointer read happens after promotion, before the last check.
                    if not done and target.is_dir():
                        done.append(True)
                        tamper(target)
                    return real_read(layout)

                with mock.patch.object(L, "read_pointer", tamper_once_promoted):
                    with self.assertRaises(L.Refused) as caught:
                        L.seed(self.root, self.payload("2.0.0"), publisher_pins=["a" * 64], trust=trust)
                self.assertEqual(done, [True])
                self.assertEqual(caught.exception.code, "activation_refused")
                self.assertIn(target, roots)
                self.assertEqual(self.current().read_bytes(), prior)
                self.assertFalse(target.exists())

    def test_reused_tree_changed_after_smoke_is_never_activated(self):
        """Item 4b: a reused versions\\<version> is checked again after its smoke run as well."""
        payload = self.payload("1.0.0")
        L.seed(self.root, payload)
        L.write_pointer_atomic(L.Layout(self.root), L.Pointer("1.0.0", "d" * 64))  # needs repair
        prior = self.current().read_bytes()

        def swap_entry(folder):
            doc = json.loads((folder / L.DESCRIPTOR_NAME).read_text(encoding="utf-8"))
            doc["smoke_args"] = ["--smoke", "--other"]
            (folder / L.DESCRIPTOR_NAME).write_text(json.dumps(doc), encoding="utf-8")

        with self.tamper_after_smoke(swap_entry):
            with self.assertRaises(L.Refused) as caught:
                L.seed(self.root, payload, smoke=True, python=PYTHON)
        self.assertEqual(caught.exception.code, "activation_refused")
        self.assertEqual(self.current().read_bytes(), prior)
        self.assertTrue((self.root / "versions" / "1.0.0").is_dir())  # existed before: never deleted

    def test_smoke_runs_on_the_staged_candidate_before_activation(self):
        report = L.seed(self.root, self.payload("1.0.0"), smoke=True, python=PYTHON)
        self.assertEqual(report["smoke"], {"passed": True, "version": "1.0.0", "args": ["--smoke"]})
        for kw in ({"smoke_rc": 3}, {"smoke_reported": "0.9.9"}):
            with self.subTest(kw=kw):
                with self.assertRaises(L.Refused) as caught:
                    L.seed(self.root, self.payload("2.0.0", **kw), smoke=True, python=PYTHON)
                self.assertEqual(caught.exception.code, "smoke_failed")
                self.assertFalse((self.root / "versions" / "2.0.0").exists())
                self.assertEqual(self.pointer()["version"], "1.0.0")  # the active version is untouched
                self.assertEqual(list((self.root / ".staging").iterdir()), [])

    def test_reused_tree_must_match_the_whole_descriptor(self):
        """Elder Ruling 4: same files and catalog, different smoke/health args, is not the same tree."""
        L.seed(self.root, self.payload("1.0.0"))
        changed = self.payload("1.0.0", health_args=("--health", "--deep"))
        with self.assertRaises(L.Refused) as caught:
            L.seed(self.root, changed)
        self.assertEqual(caught.exception.code, "version_conflict")
        self.assertEqual(L.seed(self.root, self.payload("1.0.0"))["installed"], "reused")

    def test_reused_tree_is_signer_checked_for_a_signed_seed(self):
        L.seed(self.root, self.payload("1.0.0"))
        calls = []

        def only_candidate(catalog, root, pins, now=None, descriptor=None):
            calls.append(Path(root).parent.name)
            return SimpleNamespace(accepted=Path(root).parent.name != "versions", code="untrusted_root", message="x")

        trust = SimpleNamespace(verify_catalog_bundle=only_candidate)
        with self.assertRaises(L.Refused) as caught:
            L.seed(self.root, self.payload("1.0.0"), publisher_pins=["a" * 64], trust=trust)
        self.assertEqual(caught.exception.code, "version_conflict")
        self.assertIn("versions", calls)

    def test_preserved_newer_pointer_is_signer_checked_before_it_is_kept(self):
        L.seed(self.root, self.payload("2.0.0"))
        newer_dir = self.root / "versions" / "2.0.0"

        def refuse_newer(catalog, root, pins, now=None, descriptor=None):
            return SimpleNamespace(accepted=Path(root) != newer_dir, code="untrusted_root", message="x")

        report = L.seed(self.root, self.payload("1.0.0"), publisher_pins=["a" * 64],
                        trust=SimpleNamespace(verify_catalog_bundle=refuse_newer))
        self.assertEqual(report["status"], "seeded")  # an unverifiable newer pointer is not kept
        self.assertEqual(self.pointer()["version"], "1.0.0")
        L.write_pointer_atomic(L.Layout(self.root), L.Pointer("2.0.0", L.sha256_file(newer_dir / L.CATALOG_NAME)))
        report = L.seed(self.root, self.payload("1.0.0"), publisher_pins=["a" * 64], trust=TRUST_OK)
        self.assertEqual(report["status"], "preserved_newer")

    def test_verify_checks_a_candidate_without_installing_it(self):
        payload = self.payload("1.2.3")
        report = L.verify_candidate(payload, smoke=True, python=PYTHON)
        self.assertEqual((report["status"], report["version"], report["smoke"]["passed"]), ("verified", "1.2.3", True))
        self.assertFalse(self.root.exists())
        with self.assertRaises(L.Refused):
            L.verify_candidate(self.payload("1.2.4", smoke_rc=1), smoke=True, python=PYTHON)
        with self.assertRaises(L.Refused) as caught:
            L.verify_candidate(payload, release=True)
        self.assertEqual(caught.exception.code, "pin_required")
        self.assertEqual(L.main(["verify", "--payload", str(self.tmp / "nowhere")]), L.EXIT_REFUSED)
        self.assertEqual(L.main(["verify", "--payload", str(payload), "--smoke", "--python", str(PYTHON)]), L.EXIT_OK)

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

    def test_smoke_flag_alone_smoke_checks_the_active_version(self):
        L.seed(self.root, self.payload("2.3.4"))
        rc, out = self.capture(lambda: L.stable_entry(["--smoke"], root=self.root, python=PYTHON))
        self.assertEqual(rc, L.EXIT_OK)
        self.assertEqual(json.loads(out.strip().splitlines()[-1])["version"], "2.3.4")
        L.seed(self.root, self.payload("2.4.0", smoke_rc=5))
        self.assertEqual(self.capture(lambda: L.stable_entry(["--smoke"], root=self.root, python=PYTHON))[0],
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

    @unittest.skipUnless(os.name == "nt", "runs the installed Helen-Suite.cmd through cmd.exe")
    def test_setup_layout_seed_health_and_shortcut_launch_through_installed_entry_points(self):
        """Elder Ruling 1, Setup side: the {app} layout helen-suite.iss produces. The seed command is
        the one SeedSuiteVersion runs, then the installed Helen-Suite.cmd --health / --smoke and the
        Start Menu shortcut's launch command all go through launcher\\helen_suite_launcher.py."""
        import _winapi
        import subprocess
        self.install_layout()
        wizard = self.root / "wizard"
        wizard.mkdir()
        (wizard / "helen_trust.py").write_bytes((support.WINDOWS_DIR / "helen_trust.py").read_bytes())
        staged = self.root / ".staging" / "setup-payload"
        staged.parent.mkdir(parents=True)
        make_payload(staged, "5.6.7", launch_rc=31)
        runtime = self.root / "runtime" / "python"
        runtime.parent.mkdir(parents=True)
        _winapi.CreateJunction(str(Path(sys._base_executable).parent), str(runtime))  # test-only runtime
        self.addCleanup(lambda: os.path.lexists(runtime) and os.rmdir(runtime))
        python = str(runtime / "python.exe")
        launcher = str(self.root / "launcher" / "helen_suite_launcher.py")
        seed = subprocess.run([python, "-I", "-B", launcher, "seed", "--install-root", str(self.root),
                               "--payload", str(staged), "--smoke"], capture_output=True, timeout=60)
        self.assertEqual(seed.returncode, 0, seed.stderr)
        self.assertEqual(json.loads(seed.stdout)["smoke"]["passed"], True)
        self.assertEqual(self.pointer()["version"], "5.6.7")
        cmd = str(self.root / "Helen-Suite.cmd")
        health = subprocess.run([cmd, "--health"], capture_output=True, timeout=60)
        self.assertEqual(health.returncode, 0, health.stderr)
        self.assertEqual(json.loads(health.stdout.decode().strip().splitlines()[-1])["version"], "5.6.7")
        self.assertEqual(subprocess.run([cmd, "--smoke"], capture_output=True, timeout=60).returncode, 0)
        # Normal launch through the installed Helen-Suite.cmd: pass-through to the active entry point.
        normal = subprocess.run([cmd, "--open"], capture_output=True, timeout=60, cwd=str(self.tmp))
        self.assertEqual(normal.returncode, 31, normal.stderr)
        icon = next(_params(line) for line in _iss_sections()["icons"] if _params(line)["Name"].endswith("\\Helen"))
        argv = [a.replace("{app}", str(self.root)).replace("{#LauncherExe}", "HelenLauncher.exe")
                for a in shlex.split(icon["Parameters"], posix=True)]
        launch = subprocess.run([python, *argv], capture_output=True, timeout=60, cwd=str(self.root))
        self.assertEqual(launch.returncode, 31, launch.stderr)
        # A second, broken candidate fails seed non-zero and leaves 5.6.7 active (fail closed).
        broken = self.tmp / "broken"
        make_payload(broken, "5.7.0", smoke_rc=9)
        failed = subprocess.run([python, "-I", "-B", launcher, "seed", "--install-root", str(self.root),
                                 "--payload", str(broken), "--smoke"], capture_output=True, timeout=60)
        self.assertEqual(failed.returncode, L.EXIT_REFUSED, failed.stderr)
        self.assertEqual(self.pointer()["version"], "5.6.7")
        self.assertFalse((self.root / "versions" / "5.7.0").exists())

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
        launcher = [f for f in files if f["Source"] == "helen_suite_launcher.py" and f["DestDir"].startswith("{app}")]
        self.assertEqual(len(launcher), 1)
        self.assertEqual(launcher[0]["DestDir"], r"{app}\launcher")
        self.assertEqual(launcher[0]["Components"], r"core\desktop_launcher")
        cmd = [f for f in files if f["Source"] == "Helen-Suite.cmd"]
        self.assertEqual(len(cmd), 1)
        self.assertEqual((cmd[0]["DestDir"], cmd[0]["Components"]), ("{app}", r"core\desktop_launcher"))
        # Signed seeding loads helen_trust.py from {app}\wizard, next to the launcher folder.
        trust = [f for f in files if f["Source"] == "helen_trust.py" and f["DestDir"].startswith("{app}")]
        self.assertEqual([f["DestDir"] for f in trust], [r"{app}\wizard"])
        payload = [f for f in files if f["Source"] == r"{#StageDir}\suite-payload\*"]
        installed = [f for f in payload if f["DestDir"].startswith("{app}")]
        self.assertEqual(len(installed), 1)
        # Elder Ruling 3: staged only in an installer-owned folder on the install volume, then deleted.
        self.assertEqual(installed[0]["DestDir"], r"{app}\.staging\setup-payload")
        self.assertIn("deleteafterinstall", installed[0]["Flags"].split())
        self.assertNotIn(r"{app}\suite-payload", [f["DestDir"] for f in files])

    def test_seed_runs_after_every_file_and_aborts_setup_on_failure(self):
        """Elder Rulings 1 and 2: Helen-Suite.cmd is the last file; its AfterInstall seeds with
        --smoke and raises on any non-zero exit (no suppressible warning)."""
        files = [_params(line) for line in self.sections["files"]]
        self.assertEqual(files[-1]["Source"], "Helen-Suite.cmd")
        self.assertEqual(files[-1]["AfterInstall"], "SeedSuiteVersion")
        self.assertFalse([f for f in files[:-1] if "AfterInstall" in f])
        seed = self.code[self.code.index("procedure SeedSuiteVersion"):self.code.index("function GetCustomSetupExitCode")]
        for token in ("runtime\\python\\python.exe", "-I -B", "launcher\\helen_suite_launcher.py",
                      "seed --install-root", "--payload", "SetupPayloadDir", "--smoke", "PublisherPinArgs()",
                      "ewWaitUntilTerminated", "SW_HIDE", "RaiseException", "SeedFailed := True"):
            self.assertIn(token, seed)
        self.assertNotIn("SuppressibleMsgBox", self.code)
        self.assertIn("SetupPayloadDir = '.staging\\setup-payload';", self.code)
        self.assertIn("Result := SeedFailedExitCode;", self.code)
        post = self.code[self.code.index("else if (CurStep = ssPostInstall)"):
                         self.code.index("procedure UnmarkModuleFolders")]
        self.assertNotIn("SeedSuiteVersion();", post)
        self.assertLess(post.index("DeleteInstallerFolder(ExpandConstant('{app}\\') + SetupPayloadDir)"),
                        post.index("SaveStringToFile(Dir + '\\' + OwnerMarker"))
        self.assertIn("#ifdef PublisherPin", self.code)

    def test_candidate_is_verified_and_smoked_before_any_file_is_copied(self):
        """Elder Ruling 2: PrepareToInstall refuses (exit 7, silent too) before Setup commits."""
        prep = self.code[self.code.index("function PrepareToInstall"):self.code.index("function InitializeUninstall")]
        self.assertIn("Result := VerifyCandidatePayload();", prep)
        verify = self.code[self.code.index("function VerifyCandidatePayload"):self.code.index("function PrepareToInstall")]
        for token in ("{tmp}\\helen-verify\\runtime\\python\\*", "{tmp}\\helen-verify\\suite-payload\\*",
                      "{tmp}\\helen-verify\\launcher\\*", "verify --payload", "--smoke --python", "PublisherPinArgs()",
                      "ewWaitUntilTerminated", "Exit;"):
            self.assertIn(token, verify)
        dontcopy = [_params(line) for line in self.sections["files"] if "{tmp}\\helen-verify" in line]
        self.assertEqual(sorted(f["Source"] for f in dontcopy),
                         sorted([r"{#StageDir}\runtime\python\*", r"{#StageDir}\suite-payload\*",
                                 "helen_suite_launcher.py", "helen_trust.py"]))
        for entry in dontcopy:
            self.assertIn("dontcopy", entry["Flags"].split())
        pins = self.code[self.code.index("function PublisherPinArgs"):self.code.index("function ExtractVerifyFiles")]
        self.assertIn("' --release --publisher-pin {#PublisherPin}'", pins)

    def test_versions_and_staging_are_owned_folders(self):
        count = int(re.search(r"OwnedFolderCount = (\d+);", self.code).group(1))
        body = self.code[self.code.index("function OwnedFolder"):self.code.index("function ModuleId")]
        entries = re.findall(r"(\d+): Result := '([^']+)';", body)
        self.assertEqual([int(i) for i, _ in entries], list(range(count)))
        names = [n for _, n in entries]
        for name in ("versions", ".staging"):
            self.assertIn(name, names)
        self.assertNotIn("suite-payload", names)  # no permanent flat copy exists any more
        self.assertNotIn("State", names)
        removed = {_params(line)["Name"] for line in self.sections["uninstalldelete"]}
        for name in ("versions", ".staging"):
            self.assertIn("{app}\\" + name, removed)
        self.assertNotIn("{app}\\suite-payload", removed)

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
