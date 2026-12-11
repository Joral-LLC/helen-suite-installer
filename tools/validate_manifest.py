#!/usr/bin/env python3
"""Release manifest validator for the Helen Suite Installer.

Standard library only. Run it in isolated mode from anywhere:

    python -I -B tools/validate_manifest.py                          # this repository's manifest.json
    python -I -B tools/validate_manifest.py PATH                     # another manifest file
    python -I -B tools/validate_manifest.py --strict-release PATH    # release gate: no placeholders
    python -I -B tools/validate_manifest.py --public PATH            # public build: no private Org Pack

Schema ``helen.installer.manifest/1`` (see manifest.example.json). Every check fails closed:
unknown keys, duplicate JSON keys, wrong types, non-finite numbers, invisible characters and
machine-specific paths are all errors.

Default mode accepts the documented placeholders: ``REPLACE_WITH_COMMIT_SHA`` for pinned commits,
``REPLACE_IN_CI`` for SHA-256 digests and a ``3.N.x`` embedded Python version. ``--strict-release``
rejects every placeholder: pinned commits must be full 40-character SHA-1 ids, every SHA-256 field
must hold a real digest, every Wave 2 module archive must carry one, and the embedded Python version
must be exact. ``runtime.embeddedPython.baselineSha256`` is optional: the SHA-256 of the
``helen.vendor-baseline/1`` file the release scan may use for the stock runtime (a real digest, or
``REPLACE_IN_CI``, which ``--strict-release`` rejects).

Exit codes: 0 valid, 2 validation errors (including malformed JSON), 1 usage or I/O error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Sequence
from urllib.parse import urlsplit

TOOL = "validate-manifest"
SCHEMA_ID = "helen.installer.manifest/1"
EXIT_VALID = 0
EXIT_ERROR = 1
EXIT_INVALID = 2

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = REPO_ROOT / "manifest.json"
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_ID_LENGTH = 64

COMMIT_PLACEHOLDER = "REPLACE_WITH_COMMIT_SHA"
DIGEST_PLACEHOLDER = "REPLACE_IN_CI"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

REQUIRED_CORE_IDS = ("desktop-launcher", "operating-layer", "mnemonic-vault", "gut-layer")
REQUIRED_PROVIDERS = ("claude", "codex", "gemini")
REQUIRED_PROFILES = ("core", "gpu")
CHANNELS = ("alpha", "beta", "stable")
INSTALL_ROOT_VARIABLES = ("LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "PROGRAMFILES")
DEFAULT_INSTALL_ROOT = "%LOCALAPPDATA%\\Helen\\Suite"

TOP_KEYS = ("schema", "version", "channel", "runtime", "wave1Core", "wave2OptionalModules", "wave3Server", "orgPack")
RUNTIME_KEYS = ("windowsInstallRoot", "embeddedPython")
PYTHON_KEYS = ("version", "sha256")
# SHA-256 of the helen.vendor-baseline/1 file the release scan may use for the stock runtime.
PYTHON_OPTIONAL_KEYS = ("baselineSha256",)
CORE_KEYS = ("required", "components", "aiSeatWizard")
COMPONENT_KEYS = ("id", "name", "pinnedCommit")
WIZARD_KEYS = ("providers", "bundleVendorBinaries")
MODULE_KEYS = ("id", "name", "defaultSelected")
MODULE_OPTIONAL_KEYS = ("sha256",)
SERVER_KEYS = ("profiles",)
ORG_PACK_KEYS = ("required", "sourceUrl", "sha256")
# A public manifest never names or requires a private Org Pack (G4 public/private split).
PUBLIC_ORG_PACK = {"required": False, "sourceUrl": None, "sha256": None}

INSTALL_ROOT_PATH = "$.runtime.windowsInstallRoot"
ORG_PACK_URL_PATH = "$.orgPack.sourceUrl"

_ID_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_PLAIN_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_SEMVER_RE = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_PYTHON_VERSION_RE = re.compile(r"3\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*|x)")
_COMMIT_RE = re.compile(r"[0-9a-f]{7,40}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_ANY_HEX_RE = re.compile(r"[0-9A-Fa-f]+")

# Machine-specific path shapes. A clean manifest names folders only through environment variables.
_DRIVE_PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]")
_UNC_PATH_RE = re.compile(r"(?:^|[\s\"'=(,;])(?:\\\\|//)[^\\/\s]+[\\/]")
_HOME_PATH_RE = re.compile(r"(?:^|[\s\"'=(,;])(?:[\\/](?:home|Users)[\\/][^\\/\s]+|~[A-Za-z0-9_.-]*[\\/])")
_INSTALL_ROOT_RE = re.compile(r"%(?P<var>[A-Za-z_][A-Za-z0-9_]*)%(?P<rest>(?:[\\/][^\\/%]+)*)[\\/]?")
_BAD_SEGMENT_CHARS = frozenset('<>:"|?*')


class ManifestReadError(Exception):
    """The manifest file could not be read: exit 1."""


class ManifestFormatError(Exception):
    """The manifest bytes are not one well-formed JSON document: exit 2."""


@dataclass(frozen=True)
class Issue:
    path: str
    message: str

    def render(self) -> str:
        return f"{self.path}: {self.message}"


@dataclass
class Result:
    issues: list[Issue] = field(default_factory=list)
    placeholders: list[str] = field(default_factory=list)  # JSON paths still holding a placeholder

    @property
    def ok(self) -> bool:
        return not self.issues


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ManifestFormatError(f"duplicate key {key!r} in one JSON object")
        obj[key] = value
    return obj


def _reject_constant(name: str) -> Any:
    raise ManifestFormatError(f"non-finite number {name} is not valid JSON")


def parse_manifest(data: bytes) -> Any:
    """Decode manifest bytes. Raises ManifestFormatError for anything but one strict JSON document."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestFormatError(f"manifest is {len(data)} bytes, above the {MAX_MANIFEST_BYTES}-byte limit")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestFormatError(f"manifest is not UTF-8 (byte {exc.start})") from exc
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ManifestFormatError(f"invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}") from exc
    except RecursionError as exc:
        raise ManifestFormatError("JSON nesting is too deep") from exc


def load_manifest(path: Path) -> Any:
    if path.is_dir():
        raise ManifestReadError("is a folder, not a manifest file")
    try:
        size = path.stat().st_size
        if size > MAX_MANIFEST_BYTES:
            raise ManifestFormatError(f"manifest is {size} bytes, above the {MAX_MANIFEST_BYTES}-byte limit")
        data = path.read_bytes()
    except OSError as exc:
        raise ManifestReadError(f"cannot read manifest: {exc.strerror or exc}") from exc
    return parse_manifest(data)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _child(path: str, key: str) -> str:
    return f"{path}.{key}" if _PLAIN_KEY_RE.fullmatch(key) else f"{path}[{json.dumps(key)}]"


def _walk_strings(value: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _walk_strings(item, _child(path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_strings(item, f"{path}[{index}]")


def hardcoded_path_reason(text: str) -> str | None:
    """Why ``text`` holds a machine-specific path, or None when it holds none."""
    if _DRIVE_PATH_RE.search(text):
        return "hard-coded drive-letter path"
    if _UNC_PATH_RE.search(text):
        return "UNC network share path"
    if _HOME_PATH_RE.search(text):
        return "personal home-folder path"
    return None


def _has_hidden_characters(text: str) -> bool:
    return any(unicodedata.category(ch).startswith("C") for ch in text)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

class _Checker:
    def __init__(self, strict_release: bool, public: bool = False) -> None:
        self.strict = strict_release
        self.public = public
        self.result = Result()

    # -- primitives ----------------------------------------------------------

    def error(self, path: str, message: str) -> None:
        self.result.issues.append(Issue(path, message))

    def placeholder(self, path: str, needed: str) -> None:
        if self.strict:
            self.error(path, f"placeholder is not allowed with --strict-release; set {needed}")
        else:
            self.result.placeholders.append(path)

    def expect(self, value: Any, kind: str, path: str) -> bool:
        actual = _type_name(value)
        if actual != kind:
            self.error(path, f"expected {kind}, got {actual}")
            return False
        return True

    def keys(self, obj: dict[str, Any], path: str, required: Sequence[str], optional: Sequence[str] = ()) -> None:
        for key in required:
            if key not in obj:
                self.error(path, f"missing required key {key!r}")
        allowed = set(required) | set(optional)
        for key in obj:
            if key not in allowed:
                self.error(_child(path, key), f"unknown key (not part of {SCHEMA_ID})")

    def text(self, value: Any, path: str) -> str | None:
        if not self.expect(value, "string", path):
            return None
        if not value.strip():
            self.error(path, "must not be empty")
            return None
        if value != value.strip():
            self.error(path, "must not start or end with whitespace")
            return None
        if _has_hidden_characters(value):
            self.error(path, "contains control or invisible characters")
            return None
        return value

    def identifier(self, value: Any, path: str) -> str | None:
        text = self.text(value, path)
        if text is None:
            return None
        if len(text) > MAX_ID_LENGTH or not _ID_RE.fullmatch(text):
            self.error(path, f"must be a lower-case id such as 'gut-layer' (a-z, 0-9 and inner hyphens, "
                             f"at most {MAX_ID_LENGTH} characters)")
            return None
        return text

    def boolean(self, value: Any, path: str) -> bool | None:
        return value if self.expect(value, "boolean", path) else None

    def commit(self, value: Any, path: str) -> None:
        if not self.expect(value, "string", path):
            return
        if value == COMMIT_PLACEHOLDER:
            self.placeholder(path, "the full 40-character commit SHA")
            return
        if not _COMMIT_RE.fullmatch(value):
            if 7 <= len(value) <= 40 and _ANY_HEX_RE.fullmatch(value):
                self.error(path, "commit SHA must be lower-case hex")
            else:
                self.error(path, f"must be a 7-40 character lower-case hex commit SHA or {COMMIT_PLACEHOLDER}")
            return
        if len(value) == 40 and len(set(value)) == 1:
            self.error(path, "commit SHA is a filler value, not a real commit")
        elif self.strict and len(value) != 40:
            self.error(path, f"--strict-release needs the full 40-character commit SHA, got {len(value)} characters")

    def digest(self, value: Any, path: str, *, allow_placeholder: bool = True) -> None:
        if not self.expect(value, "string", path):
            return
        if value == DIGEST_PLACEHOLDER and allow_placeholder:
            self.placeholder(path, "the 64-character SHA-256 digest")
            return
        if not _SHA256_RE.fullmatch(value):
            if len(value) == 64 and _ANY_HEX_RE.fullmatch(value):
                self.error(path, "SHA-256 digest must be lower-case hex")
            else:
                extra = f" or {DIGEST_PLACEHOLDER}" if allow_placeholder else ""
                self.error(path, f"must be a 64-character lower-case hex SHA-256 digest{extra}")
            return
        if value == EMPTY_SHA256:
            self.error(path, "is the SHA-256 of empty input; hash the real artifact")
        elif len(set(value)) == 1:
            self.error(path, "is a filler value, not a real SHA-256 digest")

    # -- sections ------------------------------------------------------------

    def manifest(self, data: Any) -> None:
        if not self.expect(data, "object", "$"):
            return
        self.keys(data, "$", TOP_KEYS)
        if "schema" in data and self.expect(data["schema"], "string", "$.schema") and data["schema"] != SCHEMA_ID:
            self.error("$.schema", f"must be {SCHEMA_ID!r}")
        if "version" in data:
            version = self.text(data["version"], "$.version")
            if version is not None and not _SEMVER_RE.fullmatch(version):
                self.error("$.version", "must be a semantic version such as 1.2.3")
        if "channel" in data:
            channel = self.text(data["channel"], "$.channel")
            if channel is not None and channel not in CHANNELS:
                self.error("$.channel", "must be one of " + ", ".join(CHANNELS))
        if "runtime" in data:
            self.runtime(data["runtime"], "$.runtime")
        core_ids: set[str] = set()
        if "wave1Core" in data:
            core_ids = self.wave1(data["wave1Core"], "$.wave1Core")
        if "wave2OptionalModules" in data:
            self.wave2(data["wave2OptionalModules"], "$.wave2OptionalModules", core_ids)
        if "wave3Server" in data:
            self.wave3(data["wave3Server"], "$.wave3Server")
        if "orgPack" in data:
            self.org_pack(data["orgPack"], "$.orgPack")
        if self.public:
            block = data.get("orgPack")
            if not isinstance(block, dict) or set(block) != set(PUBLIC_ORG_PACK) or any(
                    type(block[key]) is not type(value) or block[key] != value
                    for key, value in PUBLIC_ORG_PACK.items()):
                self.error("$.orgPack", 'a public manifest must hold exactly {"required": false, "sourceUrl": null, '
                                        '"sha256": null}; a private Org Pack is delivered outside the public build')
        for path, value in _walk_strings(data):
            if path in (INSTALL_ROOT_PATH, ORG_PACK_URL_PATH):
                continue  # checked by their own rules
            reason = hardcoded_path_reason(value)
            if reason is not None:
                self.error(path, f"{reason}; the public manifest must not name a machine-specific location")

    def runtime(self, value: Any, path: str) -> None:
        if not self.expect(value, "object", path):
            return
        self.keys(value, path, RUNTIME_KEYS)
        if "windowsInstallRoot" in value:
            self.install_root(value["windowsInstallRoot"], path + ".windowsInstallRoot")
        if "embeddedPython" in value:
            self.embedded_python(value["embeddedPython"], path + ".embeddedPython")

    def install_root(self, value: Any, path: str) -> None:
        text = self.text(value, path)
        if text is None:
            return
        reason = hardcoded_path_reason(text)
        if reason is not None:
            self.error(path, f"{reason}; use an environment-variable root such as {DEFAULT_INSTALL_ROOT}")
            return
        m = _INSTALL_ROOT_RE.fullmatch(text)
        if m is None:
            self.error(path, f"must be an environment-variable root plus sub-folders, such as {DEFAULT_INSTALL_ROOT}")
            return
        if m.group("var").upper() not in INSTALL_ROOT_VARIABLES:
            allowed = ", ".join(f"%{name}%" for name in INSTALL_ROOT_VARIABLES)
            self.error(path, f"root variable %{m.group('var')}% is not allowed; use one of {allowed}")
            return
        segments = [s for s in re.split(r"[\\/]", m.group("rest")) if s]
        if not segments:
            self.error(path, "must name a sub-folder under the root variable, because uninstall removes the "
                             "install root")
        elif any(s.strip() in (".", "..") for s in segments):
            self.error(path, "must not contain '.' or '..' folder segments")
        elif any(s != s.strip() or s.endswith(".") or _BAD_SEGMENT_CHARS.intersection(s) for s in segments):
            self.error(path, "folder names must be valid Windows names (no <>:\"|?*, no trailing space or dot)")

    def embedded_python(self, value: Any, path: str) -> None:
        if not self.expect(value, "object", path):
            return
        self.keys(value, path, PYTHON_KEYS, PYTHON_OPTIONAL_KEYS)
        if "version" in value:
            version = self.text(value["version"], path + ".version")
            if version is not None:
                m = _PYTHON_VERSION_RE.fullmatch(version)
                if m is None:
                    self.error(path + ".version", "must be a Python 3 version such as 3.14.2 (3.14.x before release)")
                elif m.group("patch") == "x":
                    self.placeholder(path + ".version", "the exact embedded Python version (3.N.P)")
        if "sha256" in value:
            self.digest(value["sha256"], path + ".sha256")
        if "baselineSha256" in value:
            self.digest(value["baselineSha256"], path + ".baselineSha256")

    def wave1(self, value: Any, path: str) -> set[str]:
        if not self.expect(value, "object", path):
            return set()
        self.keys(value, path, CORE_KEYS)
        if "required" in value and self.boolean(value["required"], path + ".required") is False:
            self.error(path + ".required", "must be true; Wave 1 core is always installed")
        core_ids: set[str] = set()
        if "components" in value:
            core_ids = self.components(value["components"], path + ".components")
        if "aiSeatWizard" in value:
            self.seat_wizard(value["aiSeatWizard"], path + ".aiSeatWizard")
        return core_ids

    def components(self, value: Any, path: str) -> set[str]:
        if not self.expect(value, "array", path):
            return set()
        seen: dict[str, int] = {}
        for index, item in enumerate(value):
            item_path = f"{path}[{index}]"
            if not self.expect(item, "object", item_path):
                continue
            self.keys(item, item_path, COMPONENT_KEYS)
            component_id = self.identifier(item["id"], item_path + ".id") if "id" in item else None
            if "name" in item:
                self.text(item["name"], item_path + ".name")
            if "pinnedCommit" in item:
                self.commit(item["pinnedCommit"], item_path + ".pinnedCommit")
            if component_id is None:
                continue
            if component_id in seen:
                self.error(item_path + ".id", f"duplicate component id {component_id!r} (also at index "
                                              f"{seen[component_id]})")
            else:
                seen[component_id] = index
        for required_id in REQUIRED_CORE_IDS:
            if required_id not in seen:
                self.error(path, f"missing required Wave 1 component {required_id!r}")
        return set(seen)

    def seat_wizard(self, value: Any, path: str) -> None:
        if not self.expect(value, "object", path):
            return
        self.keys(value, path, WIZARD_KEYS)
        if "providers" in value and self.expect(value["providers"], "array", path + ".providers"):
            providers_path = path + ".providers"
            seen: set[str] = set()
            for index, item in enumerate(value["providers"]):
                provider = self.identifier(item, f"{providers_path}[{index}]")
                if provider is None:
                    continue
                if provider in seen:
                    self.error(f"{providers_path}[{index}]", f"duplicate provider {provider!r}")
                seen.add(provider)
            missing = [p for p in REQUIRED_PROVIDERS if p not in seen]
            if missing:
                self.error(providers_path, "must include " + ", ".join(repr(p) for p in missing))
        if "bundleVendorBinaries" in value:
            flag = value["bundleVendorBinaries"]
            flag_path = path + ".bundleVendorBinaries"
            if flag is True:
                self.error(flag_path, "must be false: vendor AI CLI binaries are never bundled "
                                      "(CONSTRAINTS.md section 3)")
            elif flag is not False:
                self.error(flag_path, f"must be the boolean false, got {_type_name(flag)}")

    def wave2(self, value: Any, path: str, core_ids: set[str]) -> None:
        if not self.expect(value, "array", path):
            return
        if not value:
            self.error(path, "must list at least one optional module")
        ids: dict[str, int] = {}
        names: dict[str, int] = {}
        for index, item in enumerate(value):
            item_path = f"{path}[{index}]"
            if not self.expect(item, "object", item_path):
                continue
            self.keys(item, item_path, MODULE_KEYS, MODULE_OPTIONAL_KEYS)
            module_id = self.identifier(item["id"], item_path + ".id") if "id" in item else None
            name = self.text(item["name"], item_path + ".name") if "name" in item else None
            if "defaultSelected" in item:
                self.boolean(item["defaultSelected"], item_path + ".defaultSelected")
            if "sha256" in item:
                self.digest(item["sha256"], item_path + ".sha256")
            elif self.strict:
                self.error(item_path, "--strict-release needs a sha256 digest for every optional module archive")
            if module_id is not None:
                if module_id in ids:
                    self.error(item_path + ".id", f"duplicate module id {module_id!r} (also at index "
                                                  f"{ids[module_id]})")
                elif module_id in core_ids:
                    self.error(item_path + ".id", f"module id {module_id!r} collides with a Wave 1 core component")
                else:
                    ids[module_id] = index
            if name is not None:
                folded = name.casefold()
                if folded in names:
                    self.error(item_path + ".name", f"duplicate module name {name!r} (also at index {names[folded]})")
                else:
                    names[folded] = index

    def wave3(self, value: Any, path: str) -> None:
        if not self.expect(value, "object", path):
            return
        self.keys(value, path, SERVER_KEYS)
        if "profiles" not in value:
            return
        profiles_path = path + ".profiles"
        profiles = value["profiles"]
        if not self.expect(profiles, "object", profiles_path):
            return
        for required_profile in REQUIRED_PROFILES:
            if required_profile not in profiles:
                self.error(profiles_path, f"missing required profile {required_profile!r}")
        for name, components in profiles.items():
            profile_path = _child(profiles_path, name)
            if len(name) > MAX_ID_LENGTH or not _ID_RE.fullmatch(name):
                self.error(profile_path, "profile name must be a lower-case id such as 'core'")
            if not self.expect(components, "array", profile_path):
                continue
            if not components:
                self.error(profile_path, "must list at least one server component")
            seen: set[str] = set()
            for index, item in enumerate(components):
                component = self.identifier(item, f"{profile_path}[{index}]")
                if component is None:
                    continue
                if component in seen:
                    self.error(f"{profile_path}[{index}]", f"duplicate server component {component!r}")
                seen.add(component)

    def org_pack(self, value: Any, path: str) -> None:
        if not self.expect(value, "object", path):
            return
        self.keys(value, path, ORG_PACK_KEYS)
        required = self.boolean(value["required"], path + ".required") if "required" in value else None
        url = value.get("sourceUrl")
        digest = value.get("sha256")
        url_set = url is not None and self.expect(url, "string", path + ".sourceUrl")
        if url_set:
            self.source_url(url, path + ".sourceUrl")
        if digest is not None:
            self.digest(digest, path + ".sha256", allow_placeholder=False)
        elif "sha256" in value:
            if url_set:
                self.error(path + ".sha256", "an Org Pack sourceUrl needs a 64-character SHA-256 digest to verify it")
            elif required is True:
                self.error(path + ".sha256", "a required Org Pack needs a 64-character SHA-256 digest to verify it")

    def source_url(self, url: str, path: str) -> None:
        """The same contract the First-Run Wizard enforces for --org-pack URLs: https only, a host
        name, no user name or password, a valid port. A local Org Pack is never named in the public
        manifest; it is passed to the wizard as a file path (--org-pack FILE --org-pack-sha256 HEX)."""
        if not url or any(ch.isspace() for ch in url) or _has_hidden_characters(url):
            self.error(path, "must be a non-empty URL without spaces or control characters")
            return
        try:
            parts = urlsplit(url)
            _ = parts.port  # raises ValueError for a malformed port
        except ValueError:
            self.error(path, "is not a valid URL")
            return
        scheme = parts.scheme.lower()
        if scheme != "https":
            shown = parts.scheme or "(none)"
            self.error(path, f"scheme {shown!r} is not allowed; use an https:// URL (a local Org Pack is passed to "
                             f"the First-Run Wizard with --org-pack FILE instead)")
            return
        if not url.lower().startswith("https://") or not parts.hostname:
            self.error(path, "https URL needs a host name (https://host/path)")
        elif "@" in parts.netloc:
            self.error(path, "must not embed credentials in the URL (CONSTRAINTS.md section 3)")


def validate(data: Any, *, strict_release: bool = False, public: bool = False) -> Result:
    """Validate a parsed manifest. ``strict_release`` turns every placeholder into an error;
    ``public`` requires the orgPack block of a public build (no private pack named or required)."""
    checker = _Checker(strict_release, public)
    checker.manifest(data)
    return checker.result


def validate_file(path: Path, *, strict_release: bool = False, public: bool = False) -> Result:
    return validate(load_manifest(path), strict_release=strict_release, public=public)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # argparse would exit 2, which means "invalid manifest" here
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_ERROR)


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="validate_manifest",
                     description=f"Validate a {SCHEMA_ID} release manifest (exit 0 valid, 2 invalid, 1 error).")
    parser.add_argument("manifest", nargs="?", help="Manifest file (default: manifest.json in this repository).")
    parser.add_argument("--strict-release", action="store_true",
                        help="Release gate: reject every placeholder and require real commit SHAs and digests.")
    parser.add_argument("--public", action="store_true",
                        help="Public build: orgPack must be exactly {required: false, sourceUrl: null, sha256: null}. "
                             "Implied when no manifest path is given (this public repository's manifest.json).")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _utf8_stdio()
    args = build_parser().parse_args(argv)
    path = Path(args.manifest) if args.manifest else DEFAULT_MANIFEST
    label = args.manifest or "manifest.json"
    public = args.public or not args.manifest
    mode = ("strict-release" if args.strict_release else "default") + (", public" if public else "")
    try:
        result = validate_file(path, strict_release=args.strict_release, public=public)
    except ManifestReadError as exc:
        print(f"{TOOL}: error: {label}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except ManifestFormatError as exc:
        print(f"{label}: $: {exc}")
        print(f"{TOOL}: FAIL {label}: 1 error ({mode} mode)")
        return EXIT_INVALID
    if result.issues:
        for issue in result.issues:
            print(f"{label}: {issue.render()}")
        print(f"{TOOL}: FAIL {label}: {len(result.issues)} error(s) ({mode} mode)")
        return EXIT_INVALID
    note = ""
    if result.placeholders:
        note = f"; {len(result.placeholders)} placeholder value(s) remain, which --strict-release rejects"
    print(f"{TOOL}: OK {label} ({mode} mode){note}")
    return EXIT_VALID


if __name__ == "__main__":
    sys.exit(main())
