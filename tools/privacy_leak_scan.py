#!/usr/bin/env python3
"""Public privacy leak scanner for the Helen Suite Installer repository.

Standard library only. Run it in isolated mode from anywhere:

    python -I -B tools/privacy_leak_scan.py                 # scan this repository
    python -I -B tools/privacy_leak_scan.py --root DIR      # scan another tree
    python -I -B tools/privacy_leak_scan.py --staged        # scan the git index (what the next commit holds)
    python -I -B tools/privacy_leak_scan.py --payload DIR   # scan every file under DIR (release payloads)
    python -I -B tools/privacy_leak_scan.py --self-test     # adversarial self-test
    python -I -B tools/privacy_leak_scan.py --payload DIR --vendor-baseline FILE   # hash-bound stock exemptions
    python -I -B tools/privacy_leak_scan.py --generate-vendor-baseline OUT --source-archive ZIP \
        --source-sha256 HEX --source-url URL --vendor NAME --vendor-version VER --root runtime/python

``--vendor-baseline`` (schema ``helen.vendor-baseline/1``) exempts stock vendor files, never a
folder: a file under the baseline root is exempted only when it is listed and its bytes hash to the
pinned SHA-256, and then only from the rules listed for it (members of a matched archive included).
Each downgrade is counted in the report. An unlisted file is scanned in full; a listed file whose
digest differs is a ``vendor-baseline-mismatch`` finding; ``denylist``, ``banned-shell-file`` and
``unscannable`` are never exempted. ``--generate-vendor-baseline`` checks the source zip's SHA-256
before it opens the zip, then scans every member the same way.

Every tracked file and every untracked file that git does not ignore is scanned, and so is each
file path. Outside a git work tree the scanner walks the directory instead. ``--staged`` (alias
``--git-index``) reads every blob recorded in the git index instead of the work-tree bytes.
``--payload`` walks a folder with no git and no skipped folder names, for build outputs and
extracted release payloads. A folder walk (``--payload`` or ``--no-git``) also scans every folder
name, empty folders included. ``--payload`` also opens every nested ``.zip``, ``.whl``, ``.tar``,
``.tar.gz`` and ``.tgz`` file and scans each member's name and bytes the same way (reported as
``archive.zip!/member``), within fixed bounds: nesting depth, member count, total unpacked bytes,
per-member size and compression ratio. An archive that is corrupt, encrypted, uses an unsupported
method, names a member that climbs out of the archive, or exceeds a bound is reported as
``unscannable`` instead of being skipped.

The scan fails closed: a folder or file that cannot be read, a non-regular file, a file above the
size limit and a scan that finds no files at all are errors, never a silent skip. Strings are also
pulled out of UTF-16LE and UTF-16BE segments embedded anywhere in a file, including text files.

Rules (``--list-rules`` prints them):
  denylist           private organisation terms supplied from OUTSIDE the repository
  dev-drive-path     Windows drive paths outside the standard system folders, plus WSL and
                     MSYS spellings of the same paths
  unc-path           UNC shares and smb/cifs/nfs/afp/file URLs that name a server
  user-home-path     POSIX home folders that name a person
  internal-hostname  host names under internal-only suffixes
  private-ip         RFC 1918, carrier-grade NAT, link-local and unique-local addresses
  private-uuid       UUID/GUID values and 32-hex compact identifiers
  email-address      personal or organisation e-mail addresses
  secret             private keys, vendor tokens, URL credentials, credential assignments
  banned-shell       references to the scripting host banned by CONSTRAINTS.md section 1,
                     except negative prose rules in documentation
  banned-shell-file  script, module or manifest files of that host
  ci-default-shell   GitHub Actions Windows jobs that would fall back to the runner default shell
  unscannable        files that could not be read (the scan fails closed)

Encoded spellings are decoded before matching: percent-encoding (repeated), backslash-u and
backslash-x escapes, HTML entities, full-width and zero-width characters, cmd caret and quote
escaping, and shell quoting.

The private denylist never lives in this repository. Entries come from ``--denylist FILE``,
the ``HELEN_LEAKSCAN_DENYLIST`` variable (one entry per line, for CI secrets), the
``HELEN_LEAKSCAN_DENYLIST_FILE`` variable (path list), or the per-user default file. Entry forms:
``term`` (case-insensitive, separator-insensitive), ``word:term`` (whole words only),
``re:pattern`` and ``sha256:<hex>`` (hash of the term lower-cased with non-alphanumerics removed;
``--hash-term`` prints one). ``--require-denylist`` fails unless every supplied source (the
variables above, each file, the default file) yields at least one rule, so an empty CI secret is
an error. Matches are redacted in the output by default so public CI logs never repeat a leak, and
so are the parts of a reported file path that leak; pass ``--show-matches`` on a private machine
to see them.

Credential placeholders are recognised only in documented forms: an environment or template
reference (``$NAME``, ``%NAME%``), a run of one repeated character, or a value made only of
placeholder words such as ``REPLACE_IN_CI`` or ``<your-api-key>``. A real value that merely
contains such a word is still reported.

Exit codes: 0 clean, 2 findings, 1 usage, configuration or runtime error.
"""
from __future__ import annotations

import argparse
import bz2
import codecs
import hashlib
import html
import io
import json
import lzma
import math
import os
import re
import secrets
import stat
import struct
import subprocess
import sys
import tarfile
import unicodedata
import urllib.parse
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable, Iterator, Mapping, Sequence

TOOL = "privacy-leak-scan"
VERSION = "1.1.0"
EXIT_CLEAN = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

MAX_SCAN_BYTES = 16 * 1024 * 1024
BINARY_SNIFF_BYTES = 8192
MIN_STRING_RUN = 6
DECODE_ROUNDS = 4
# Folders a repository walk leaves out. A --payload walk leaves out nothing.
WALK_SKIP_DIRS = frozenset({".git", "__pycache__"})
# Nested archives inside a --payload walk. Every member is read into memory, so each bound caps
# memory and time; exceeding any of them makes the archive "unscannable" (fail closed).
ARCHIVE_SUFFIXES = (".tar.gz", ".tgz", ".tar", ".zip", ".whl")
MAX_ARCHIVE_DEPTH = 3  # an archive inside an archive inside an archive
MAX_ARCHIVE_MEMBERS = 20000  # per top-level file, across every nesting level
MAX_ARCHIVE_UNPACKED = 512 * 1024 * 1024  # per top-level file, across every nesting level
MAX_COMPRESSION_RATIO = 200  # unpacked : packed, checked once a member or archive unpacks past 1 MiB
RATIO_FLOOR = 1024 * 1024
# A tar stream is checked block by block before tarfile parses it, so these caps hold before any
# extended header (pax or GNU long name) is read into memory.
TAR_BLOCK = 512
MAX_TAR_HEADERS = 2 * MAX_ARCHIVE_MEMBERS + 2  # a member and its extended header, per member
MAX_TAR_EXTENDED_HEADER = 1024 * 1024  # one pax or GNU long-name header body
MAX_TAR_EXTENDED_TOTAL = 16 * 1024 * 1024  # every extended header body in one tar stream
ARCHIVE_SEPARATOR = "!/"
TAR_METADATA_SUFFIX = " (tar header)"  # where a finding in a member's pax records or owner names is reported
DENYLIST_ENV = "HELEN_LEAKSCAN_DENYLIST"
DENYLIST_FILE_ENV = "HELEN_LEAKSCAN_DENYLIST_FILE"
DEFAULT_DENYLIST_NAME = "leakscan-denylist.txt"
REPO_ROOT = Path(__file__).resolve().parents[1]

RULES: dict[str, str] = {
    "denylist": "private organisation term from the external denylist",
    "dev-drive-path": "hard-coded developer drive path (Windows, WSL or MSYS spelling)",
    "unc-path": "UNC share or network file URL naming a server",
    "user-home-path": "POSIX home folder naming a person",
    "internal-hostname": "host name under an internal-only suffix",
    "private-ip": "private, carrier-grade NAT, link-local or unique-local IP address",
    "private-uuid": "UUID/GUID or 32-hex compact identifier",
    "email-address": "personal or organisation e-mail address",
    "secret": "private key, vendor token, URL credential or credential assignment",
    "banned-shell": "reference to the scripting host banned by CONSTRAINTS.md section 1",
    "banned-shell-file": "script/module file of the scripting host banned by CONSTRAINTS.md section 1",
    "ci-default-shell": "Windows CI step without an explicit allowed shell",
    "unscannable": "file could not be scanned",
    "vendor-baseline-mismatch": "file listed in the vendor baseline does not match its pinned SHA-256",
}

DOC_SUFFIXES = frozenset({".md", ".markdown", ".txt", ".rst", ".adoc"})
# In program source an internal-suffix name only counts in a host context (quote, URL, port...),
# so plain attribute access on an object is not reported.
CODE_SUFFIXES = frozenset({".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".cs", ".java", ".kt",
                           ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".rb", ".php", ".pas", ".iss"})
CMD_SUFFIXES = frozenset({".cmd", ".bat"})
SHELL_SUFFIXES = frozenset({".sh", ".bash", ".yml", ".yaml"})
CONFIG_SUFFIXES = frozenset({".env", ".ini", ".cfg", ".conf", ".properties", ".toml", ".yml", ".yaml",
                             ".json", ".example", ".service"})
# Built from fragments so the scanner never matches its own source.
BANNED_SHELL_SUFFIXES = frozenset(
    ["." + "p" + tail for tail in ("s1", "sm1", "sd1", "s1xml", "ssc", "src", "sc1")] + [".cdxml"]
)
ALLOWED_CI_SHELLS = frozenset({"bash", "sh", "cmd", "python"})


class ConfigError(Exception):
    """Bad denylist or arguments: exit 1."""


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    column: int
    rule: str
    detail: str
    match: str
    offset: int | None = None  # byte offset for strings pulled out of binary files
    # Relative path of the physical file whose bytes produced this finding (a payload walk sets
    # it). It is carried apart from path, which may be an archive display label (rel!/member), so
    # a real folder whose name ends in "!" can never pass for an archive member.
    owner: str | None = field(default=None, compare=False)

    @property
    def fingerprint(self) -> str:
        digest = hashlib.sha256()
        digest.update(self.rule.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(self.match.encode("utf-8", "surrogatepass"))
        return digest.hexdigest()[:12]

    def location(self, path: str | None = None) -> str:
        shown = self.path if path is None else path
        if self.offset is not None:
            return f"{shown}:@{self.offset}"
        return f"{shown}:{self.line}:{self.column}"

    def render(self, show_match: bool, path: str | None = None) -> str:
        """One report line. ``path`` replaces the file path (a redacted form) when given."""
        text = (f"{self.location(path)}: [{self.rule}] {self.detail} "
                f"(match {self.fingerprint}, {len(self.match)} chars)")
        if show_match:
            text += f" -> {self.match!r}"
        return text

    def as_dict(self, show_match: bool, path: str | None = None) -> dict:
        data = {"path": self.path if path is None else path, "line": self.line, "column": self.column,
                "rule": self.rule, "detail": self.detail, "fingerprint": self.fingerprint, "length": len(self.match)}
        if path is not None and path != self.path:
            data["path_redacted"] = True
        if self.offset is not None:
            data["offset"] = self.offset
        if show_match:
            data["match"] = self.match
        return data


@dataclass(frozen=True)
class DenyEntry:
    index: int
    kind: str  # term | word | regex | sha256
    source: str
    pattern: re.Pattern[str] | None = None
    squeezed: str | None = None
    digest: str | None = None


@dataclass(frozen=True)
class ScanConfig:
    denylist: tuple[DenyEntry, ...] = ()
    text_only: bool = False


@dataclass
class ScanReport:
    root: str
    files_scanned: int = 0
    binary_files: int = 0
    dirs_scanned: int = 0
    archive_members: int = 0
    findings: list[Finding] = field(default_factory=list)
    source: str = "worktree"  # worktree | walk | index | payload
    # SHA-256 of the exact bytes scanned for each regular file of a --payload walk (links and
    # unreadable files are absent, so they can never match a vendor baseline).
    file_digests: dict[str, str] = field(default_factory=dict)
    vendor: "VendorBaselineResult | None" = None


# ---------------------------------------------------------------------------
# Views: every line is matched in its raw form and in decoded/normalised forms.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _View:
    text: str
    origin: tuple[int, ...] | None = None  # origin[i] = 0-based column of text[i] in the raw line

    def column(self, index: int) -> int:
        if self.origin is None:
            return index
        if not self.origin:
            return 0
        return self.origin[min(max(index, 0), len(self.origin) - 1)]


_ESCAPE_RE = re.compile(
    r"%(?P<pct>[0-9A-Fa-f]{2})"
    r"|\\u\{?(?P<u4>[0-9A-Fa-f]{4})\}?"
    r"|\\x(?P<x2>[0-9A-Fa-f]{2})"
    r"|&#(?P<dec>[0-9]{1,7});?"
    r"|&#[xX](?P<hex>[0-9A-Fa-f]{1,6});?"
    r"|&(?P<name>[A-Za-z][A-Za-z0-9]{1,9});"
)


def _decode_escape(m: re.Match[str]) -> str | None:
    if m.group("pct") is not None:
        value = int(m.group("pct"), 16)
        return chr(value) if value < 0x80 else None
    if m.group("x2") is not None:
        value = int(m.group("x2"), 16)
        return chr(value) if value < 0x80 else None
    raw = m.group("u4") or m.group("hex")
    if raw is not None:
        value = int(raw, 16)
    elif m.group("dec") is not None:
        value = int(m.group("dec"))
    else:
        entity = "&" + m.group("name") + ";"
        decoded = html.unescape(entity)
        return decoded if decoded != entity and len(decoded) == 1 else None
    if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
        return None
    return chr(value)


def _decode_once(text: str, origin: list[int]) -> tuple[str, list[int], bool]:
    out: list[str] = []
    out_origin: list[int] = []
    pos = 0
    changed = False
    for m in _ESCAPE_RE.finditer(text):
        decoded = _decode_escape(m)
        if decoded is None:
            continue
        out.append(text[pos:m.start()])
        out_origin.extend(origin[pos:m.start()])
        out.append(decoded)
        out_origin.extend([origin[m.start()]] * len(decoded))
        pos = m.end()
        changed = True
    out.append(text[pos:])
    out_origin.extend(origin[pos:])
    return "".join(out), out_origin, changed


_ZERO_WIDTH = frozenset("​‌‍⁠﻿­᠎")


def _normalize_unicode(text: str, origin: Sequence[int]) -> tuple[str, list[int]]:
    out: list[str] = []
    out_origin: list[int] = []
    for i, ch in enumerate(text):
        if ch in _ZERO_WIDTH:
            continue
        norm = unicodedata.normalize("NFKC", ch) if ord(ch) > 0x7F else ch
        out.append(norm)
        out_origin.extend([origin[i]] * len(norm))
    return "".join(out), out_origin


def _build_views(line: str) -> list[_View]:
    views = [_View(line)]
    text = line
    origin: list[int] = list(range(len(line)))
    if not line.isascii():
        text, origin = _normalize_unicode(line, origin)
        if text != line:
            views.append(_View(text, tuple(origin)))
    if "%" in text or "\\" in text or "&" in text:
        changed_any = False
        for _ in range(DECODE_ROUNDS):
            text, origin, changed = _decode_once(text, origin)
            if not changed:
                break
            changed_any = True
        if changed_any:
            if not text.isascii():
                text, origin = _normalize_unicode(text, origin)
            views.append(_View(text, tuple(origin)))
    return views


def _shell_view(view: _View, suffix: str) -> _View | None:
    """Remove the quoting a command interpreter strips before it runs a word."""
    if suffix in CMD_SUFFIXES:
        drop = '^"'
    elif suffix in SHELL_SUFFIXES:
        drop = "\"'\\"
    else:
        return None
    if not any(ch in view.text for ch in drop):
        return None
    chars: list[str] = []
    origin: list[int] = []
    for i, ch in enumerate(view.text):
        if ch in drop:
            continue
        chars.append(ch)
        origin.append(view.column(i))
    return _View("".join(chars), tuple(origin))


def _squeeze_view(view: _View) -> _View:
    chars: list[str] = []
    origin: list[int] = []
    for i, ch in enumerate(view.text):
        if ch.isalnum():
            low = ch.lower()
            chars.append(low)
            origin.extend([view.column(i)] * len(low))
    return _View("".join(chars), tuple(origin))


def _squeeze(text: str) -> str:
    return "".join(ch.lower() for ch in text if ch.isalnum())


# ---------------------------------------------------------------------------
# Rule patterns. Banned words are written with character classes (``p[o]wer``) or assembled
# at runtime so that this file and its tests never contain them literally.
# ---------------------------------------------------------------------------

_DRIVE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<drive>[A-Za-z]):(?P<sep>[\\/]{1,4})(?P<rest>[^\\/\s\"'<>|:*?`]+)"
)
_SYSTEM_ROOTS = ("program files (x86)", "program files", "programdata", "windows")
_ROOT_FOLLOWERS = frozenset("\\/\"' \t;,)]")

# Starts only where a path can start: line start, whitespace, quote, '=', '(', '[', ',', '<', '>',
# backtick, ';' or '|'. Prevents '%VAR%\\Helen\\State' style text from looking like a share.
_PATH_START = r"(?<![^\s\"'=(\[,<>`;|])"
_UNC_RE = re.compile(
    _PATH_START + r"(?:\\{2}|\\{4})(?P<host>[A-Za-z0-9][A-Za-z0-9.$_-]{0,62})[\\/]{1,2}"
    r"(?P<share>[A-Za-z0-9$_.-][^\\/\s\"'<>|]*)"
)
_NET_URL_RE = re.compile(
    r"\b(?P<scheme>smb|cifs|nfs|afp|file)://(?P<host>[A-Za-z0-9][A-Za-z0-9.-]{0,252})(?=[/:\\])",
    re.IGNORECASE,
)
_HOME_RE = re.compile(r"(?<![\w.~/$%{}-])/(?P<base>home|Users)/(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)")
_WSL_RE = re.compile(r"(?<![\w.~/$%{}-])/mnt/(?P<drive>[A-Za-z])/(?P<rest>[A-Za-z0-9_][^/\s\"'<>|]*)")
_MSYS_RE = re.compile(r"(?<![^\s\"'=(\[,:<>`;|])/(?P<drive>[A-Za-z])/(?P<rest>[A-Za-z0-9_][^/\s\"'<>|]*)")
_GENERIC_HOME_NAMES = frozenset({"runner", "user", "username", "ubuntu", "debian", "vagrant", "linuxbrew",
                                 "node", "nonroot", "shared"})

_PLACEHOLDER_HOSTS = frozenset({"localhost", "127.0.0.1", "wsl$", "wsl.localhost", "server", "host", "hostname",
                                "computer", "computername", "example", "share"})
_PLACEHOLDER_DOMAINS = ("example.com", "example.org", "example.net")
_PLACEHOLDER_TLDS = (".example", ".test", ".invalid", ".localhost")

_INTERNAL_SUFFIXES = ("internal", "intranet", "intra", "corp", "lan", "local", "localdomain", "private", "priv",
                      "home.arpa", "ts.net")
_INTERNAL_HOST_RE = re.compile(
    r"(?<![\w.-])(?P<host>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:"
    + "|".join(re.escape(s) for s in _INTERNAL_SUFFIXES)
    + r"))(?![\w-]|\.[A-Za-z0-9]|\s*\()",
    re.IGNORECASE,
)
_ALLOWED_INTERNAL_HOSTS = frozenset({"host.docker.internal", "gateway.docker.internal", "cluster.local"})

_IPV4_RE = re.compile(r"(?<![\w.])(?P<a>\d{1,3})\.(?P<b>\d{1,3})\.(?P<c>\d{1,3})\.(?P<d>\d{1,3})(?![\w]|\.\d)")
_IPV6_PRIVATE_RE = re.compile(
    r"(?<![\w:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{0,4}(?![\w:])",
    re.IGNORECASE,
)

_UUID_RE = re.compile(
    r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])"
)
_HEX32_RE = re.compile(r"(?<![0-9A-Za-z_])[0-9A-Fa-f]{32}(?![0-9A-Za-z_])")
_PLACEHOLDER_UUIDS = frozenset({"00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"})

_EMAIL_RE = re.compile(
    r"(?<![\w.%+-])(?P<local>[A-Za-z0-9][A-Za-z0-9._%+-]{0,63})@"
    r"(?P<domain>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![\w-]|\.[A-Za-z0-9])"
)
_ALLOWED_EMAIL_LOCALS = frozenset({"noreply", "no-reply", "donotreply", "do-not-reply", "git"})
# Windows module names are not mail domains: Inno Setup and other Win32 import declarations write
# 'GetFileAttributesW@kernel32.dll'. None of these suffixes is a top-level domain.
_MODULE_SUFFIXES = frozenset({"dll", "exe", "sys", "ocx", "drv", "cpl"})

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key block", re.compile(r"-{5}BEGIN[ A-Z0-9]{0,24}PRIVATE KE[Y](?: BLOCK)?-{5}")),
    ("Anthropic API key", re.compile(r"\bs[k]-ant-[a-z]{2,10}\d{0,3}-[A-Za-z0-9_\-]{16,}")),
    ("OpenAI API key", re.compile(r"\bs[k]-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{16,}"
                                  r"|\bs[k]-[A-Za-z0-9]{20}T3Blbk[F]J[A-Za-z0-9]{20}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pa[t]_[A-Za-z0-9_]{40,}")),
    ("GitLab token", re.compile(r"\bglpa[t]-[A-Za-z0-9_\-]{20,}")),
    ("Slack token", re.compile(r"\bxo[x][abposr]-[A-Za-z0-9-]{10,}")),
    ("Slack webhook", re.compile(r"hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{12,}")),
    ("AWS access key id", re.compile(r"\b(?:AKI[A]|ASI[A]|ABI[A]|ACC[A])[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIz[a][0-9A-Za-z_\-]{35}\b")),
    ("Google OAuth client secret", re.compile(r"\bGOCSP[X]-[A-Za-z0-9_\-]{20,}")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_liv[e]_[0-9A-Za-z]{16,}")),
    ("npm token", re.compile(r"\bnp[m]_[A-Za-z0-9]{36}\b")),
    ("PyPI token", re.compile(r"\bpyp[i]-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{40,}")),
    ("Hugging Face token", re.compile(r"\bh[f]_[A-Za-z0-9]{30,}\b")),
    ("JSON web token", re.compile(r"\bey[J][A-Za-z0-9_\-]{8,}\.ey[J][A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("Azure storage account key", re.compile(r"AccountKe[y]=[A-Za-z0-9+/]{40,}={0,2}")),
    ("authorization header", re.compile(
        r"(?i)\bauthorizatio[n]\s*[:=]\s*[\"']?(?:bearer|basic|token)\s+[A-Za-z0-9._~+/\-]{20,}=*")),
)
_URL_CRED_RE = re.compile(
    r"\b(?P<scheme>[a-z][a-z0-9+.-]{1,15})://(?P<user>[^/\s:@\"'<>]{1,128}):(?P<pw>[^/\s@\"'<>]{1,256})@"
    r"(?P<host>[A-Za-z0-9.-]+)",
    re.IGNORECASE,
)
_PASSWORD_KEYS = r"(?:password|passwd|passphrase|pwd)"
_TOKEN_KEYS = (r"(?:secret|secret[_-]?key|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token"
               r"|refresh[_-]?token|private[_-]?key|bearer[_-]?token|token)")
_CRED_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?P<key>[A-Za-z0-9_.-]*(?:" + _PASSWORD_KEYS + "|" + _TOKEN_KEYS + r"))[\"']?"
    r"\s*(?::=|=>|:|=)\s*(?P<q>[\"']?)(?P<value>[^\s\"'`,;#(){}\[\]]{8,})(?P=q)"
)
_PASSWORD_KEY_RE = re.compile(_PASSWORD_KEYS + r"$", re.IGNORECASE)
# A credential value counts as a placeholder only when it is a reference to something else
# ($NAME, ${NAME}, %NAME%), one repeated character (********, xxxxxxxx), or made only of the
# words below with at least one signal word (REPLACE_IN_CI, <your-api-key>, changeme). A value
# with any other word or any digit, such as test_a8F3k2L9 or Password2024, is not a placeholder.
_PLACEHOLDER_REFERENCE_RE = re.compile(
    r"\$[A-Za-z_][A-Za-z0-9_]*|\$\{[^{}]*\}|\$\{\{[^{}]*\}\}|%[A-Za-z_][A-Za-z0-9_]*%"
)
_PLACEHOLDER_SIGNAL_WORDS = frozenset({
    "example", "changeme", "change", "replace", "replaceme", "placeholder", "dummy", "sample", "fake", "redacted",
    "your", "here", "todo", "tbd", "none", "null", "nil", "secret", "password", "passwd", "passphrase", "pwd",
    "token", "key", "apikey", "set", "insert", "enter", "fill",
})
_PLACEHOLDER_FILLER_WORDS = frozenset({
    "in", "ci", "with", "me", "the", "a", "an", "my", "this", "to", "be", "by", "at", "of", "for", "goes", "put",
    "value", "api", "access", "auth", "client", "private", "bearer", "commit", "sha", "digest", "user", "username",
    "name", "id", "test", "it", "env", "var", "variable", "from", "later",
})
_PLACEHOLDER_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")

_PS_TOKEN_RE = re.compile(
    r"p[o]wer[s]hell|\bp[w]sh\b|\.p[s](?:1xml|1|m1|d1|c1|sc|rc)\b|\bInvoke-Expressio[n]\b"
    r"|\bSet-ExecutionPolic[y]\b|-ExecutionPolic[y]\b|-EncodedComman[d]\b|\|\s*ie[x]\b|\bStart-Proces[s]\b",
    re.IGNORECASE,
)
_NEGATION_RE = re.compile(
    r"\b(?:no|zero|never|not|without|nor|forbid(?:s|den)?|ban(?:s|ned)?|prohibit(?:s|ed)?|disallow(?:s|ed)?"
    r"|reject(?:s|ed)?|block(?:s|ed)?|avoid(?:s|ed)?|exclud(?:e|es|ed))\b|n't\b",
    re.IGNORECASE,
)
_PS_EXEC_RE = re.compile(
    r"(?i)\s-(?:command|c|file|f|encodedcommand|ec|executionpolicy|ep|noprofile|nop|noninteractive|windowstyle)\b"
    r"|\bie[x]\b|\binvoke-expressio[n]\b|\bstart-proces[s]\b|&\s*[\"']?[^\s\"']+\.p[s]1\b|\.[\\/][^\s\"']+\.p[s]1\b"
)

_WORD_RE = re.compile(r"[A-Za-z0-9]+")
_WORKFLOW_PATH_RE = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$")
_WF_KEY_RE = re.compile(
    r"^(?P<indent> *)(?P<dash>-\s+)?(?P<key>[A-Za-z0-9_.\-]+|\"[^\"]+\"|'[^']+')\s*:(?:\s+(?P<value>.*))?$"
)
_WF_DASH_RE = re.compile(r"^(?P<indent> *)-\s+(?P<value>.*)$")


def _is_placeholder_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h in _PLACEHOLDER_HOSTS or h in _PLACEHOLDER_DOMAINS:
        return True
    if any(h.endswith("." + d) for d in _PLACEHOLDER_DOMAINS):
        return True
    return h.endswith(_PLACEHOLDER_TLDS)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def _is_placeholder_secret(value: str) -> bool:
    """True only for the documented placeholder forms; see _PLACEHOLDER_REFERENCE_RE."""
    if not value:
        return True
    if _PLACEHOLDER_REFERENCE_RE.fullmatch(value) or len(set(value)) == 1:
        return True
    tokens = [t.lower() for t in _PLACEHOLDER_TOKEN_RE.findall(value)]
    if not tokens or any(t.isdigit() for t in tokens):
        return False
    words = [t for t in tokens if not set(t) <= {"x"}]  # XXXX-XXXX masks count as filler
    if any(w not in _PLACEHOLDER_SIGNAL_WORDS and w not in _PLACEHOLDER_FILLER_WORDS for w in words):
        return False
    letters = sum(len(t) for t in tokens)
    if letters < sum(ch.isalnum() for ch in value):
        return False  # some letter or digit fell outside the word tokens
    return any(w in _PLACEHOLDER_SIGNAL_WORDS for w in words) or len(words) < len(tokens)


# ---------------------------------------------------------------------------
# Rule checks
# ---------------------------------------------------------------------------

class _Collector:
    def __init__(self, path: str, line: int, offset: int | None = None) -> None:
        self.path = path
        self.line = line
        self.offset = offset
        self.hits: dict[tuple[str, int], Finding] = {}

    def add(self, rule: str, view: _View, start: int, end: int, detail: str) -> None:
        column = view.column(start) + 1
        key = (rule, column)
        if key not in self.hits:
            self.hits[key] = Finding(self.path, self.line, column, rule, detail, view.text[start:end], self.offset)

    def has_rule(self, rule: str) -> bool:
        return any(key[0] == rule for key in self.hits)


def _check_paths(view: _View, out: _Collector) -> None:
    text = view.text
    for m in _DRIVE_PATH_RE.finditer(text):
        rest = m.group("rest")
        if rest[0] in "%${":
            continue
        tail = text[m.start("rest"):].lower()
        if any(tail.startswith(root) and (len(tail) == len(root) or tail[len(root)] in _ROOT_FOLLOWERS)
               for root in _SYSTEM_ROOTS):
            continue
        out.add("dev-drive-path", view, m.start(), m.end(),
                f"Windows drive path on {m.group('drive').upper()}: outside the standard system folders")
    for m in _WSL_RE.finditer(text):
        out.add("dev-drive-path", view, m.start(), m.end(), "WSL drive-mount path")
    for m in _MSYS_RE.finditer(text):
        out.add("dev-drive-path", view, m.start(), m.end(), "MSYS drive path")
    for m in _UNC_RE.finditer(text):
        if not _is_placeholder_host(m.group("host")):
            out.add("unc-path", view, m.start(), m.end(), "UNC share names a server")
    for m in _NET_URL_RE.finditer(text):
        if not _is_placeholder_host(m.group("host")):
            out.add("unc-path", view, m.start(), m.end(), f"{m.group('scheme').lower()} URL names a server")
    for m in _HOME_RE.finditer(text):
        if m.group("name").lower() not in _GENERIC_HOME_NAMES:
            out.add("user-home-path", view, m.start(), m.end(), "home folder names a person")


def _in_host_context(text: str, start: int, end: int) -> bool:
    before = text[max(0, start - 3):start]
    after = text[end:end + 2]
    return (before.endswith(("://", "@", "\\", "/", "\"", "'", "`", "=")) or before.endswith(": ")
            or bool(re.match(r":\d|/", after)))


def _check_hosts(view: _View, out: _Collector, code: bool = False) -> None:
    text = view.text
    for m in _INTERNAL_HOST_RE.finditer(text):
        host = m.group("host").lower()
        if host in _ALLOWED_INTERNAL_HOSTS or host.endswith(".svc.cluster.local"):
            continue
        if code and not _in_host_context(text, m.start(), m.end()):
            continue
        out.add("internal-hostname", view, m.start(), m.end(), "host name under an internal-only suffix")
    for m in _IPV4_RE.finditer(text):
        a, b, c, d = (int(m.group(g)) for g in "abcd")
        if max(a, b, c, d) > 255:
            continue
        if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 100 and 64 <= b <= 127) \
                or (a == 169 and b == 254):
            out.add("private-ip", view, m.start(), m.end(), "private IPv4 address")
    for m in _IPV6_PRIVATE_RE.finditer(text):
        out.add("private-ip", view, m.start(), m.end(), "unique-local or link-local IPv6 address")


def _check_ids(view: _View, out: _Collector) -> None:
    text = view.text
    for m in _UUID_RE.finditer(text):
        if m.group(0).lower() not in _PLACEHOLDER_UUIDS:
            out.add("private-uuid", view, m.start(), m.end(), "UUID/GUID value")
    for m in _HEX32_RE.finditer(text):
        if len(set(m.group(0).lower())) > 1:
            out.add("private-uuid", view, m.start(), m.end(), "32-hex compact identifier")
    for m in _EMAIL_RE.finditer(text):
        if m.group("local").lower() in _ALLOWED_EMAIL_LOCALS or _is_placeholder_host(m.group("domain")):
            continue
        if m.group("domain").rsplit(".", 1)[-1].lower() in _MODULE_SUFFIXES:
            continue
        out.add("email-address", view, m.start(), m.end(), "e-mail address")


def _check_secrets(view: _View, out: _Collector, suffix: str, config_file: bool) -> None:
    text = view.text
    for name, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            out.add("secret", view, m.start(), m.end(), name)
    for m in _URL_CRED_RE.finditer(text):
        if not _is_placeholder_secret(m.group("pw")):
            out.add("secret", view, m.start(), m.end(), "credentials embedded in a URL")
    for m in _CRED_ASSIGN_RE.finditer(text):
        value = m.group("value")
        quoted = bool(m.group("q"))
        if not (quoted or config_file) or _is_placeholder_secret(value):
            continue
        if _PASSWORD_KEY_RE.search(m.group("key")):
            suspicious = len(value) >= 8
        else:
            suspicious = (len(value) >= 16 and _shannon_entropy(value) >= 3.0
                          and any(ch.isdigit() for ch in value) and any(ch.isalpha() for ch in value))
        if suspicious:
            out.add("secret", view, m.start(), m.end(), "hard-coded credential assignment")


def _is_negative_prose(text: str, start: int) -> bool:
    if _PS_EXEC_RE.search(text):
        return False
    return any(n.start() < start for n in _NEGATION_RE.finditer(text))


def _check_shell_tokens(view: _View, out: _Collector, doc: bool) -> None:
    for m in _PS_TOKEN_RE.finditer(view.text):
        if doc and _is_negative_prose(view.text, m.start()):
            continue
        out.add("banned-shell", view, m.start(), m.end(),
                "reference to the scripting host banned by CONSTRAINTS.md section 1")


def _token_ngrams(text: str, max_words: int = 4) -> Iterator[tuple[int, int, str]]:
    words = [(m.start(), m.end(), m.group(0).lower()) for m in _WORD_RE.finditer(text)]
    for i in range(len(words)):
        joined = ""
        for j in range(i, min(i + max_words, len(words))):
            joined += words[j][2]
            yield words[i][0], words[j][1], joined


def _check_denylist(view: _View, out: _Collector, entries: Sequence[DenyEntry]) -> None:
    digests: dict[str, DenyEntry] = {}
    for entry in entries:
        if entry.kind == "sha256" and entry.digest:
            digests[entry.digest] = entry
        elif entry.pattern is not None:
            for m in entry.pattern.finditer(view.text):
                if m.end() > m.start():
                    out.add("denylist", view, m.start(), m.end(), f"denylist entry #{entry.index} ({entry.source})")
    if digests:
        for start, end, candidate in _token_ngrams(view.text):
            hit = digests.get(hashlib.sha256(candidate.encode("utf-8")).hexdigest())
            if hit is not None:
                out.add("denylist", view, start, end, f"denylist entry #{hit.index} ({hit.source})")


def _check_denylist_squeezed(view: _View, out: _Collector, entries: Sequence[DenyEntry]) -> None:
    targets = [e for e in entries if e.kind == "term" and e.squeezed]
    if not targets:
        return
    squeezed = _squeeze_view(view)
    for entry in targets:
        start = squeezed.text.find(entry.squeezed or "")
        while start != -1:
            end = start + len(entry.squeezed or "")
            out.add("denylist", squeezed, start, end, f"denylist entry #{entry.index} ({entry.source})")
            start = squeezed.text.find(entry.squeezed or "", start + 1)


def _suffix_of(rel: str) -> str:
    name = PurePosixPath(rel).name.lower()
    if name.startswith(".env"):
        return ".env"
    return PurePosixPath(name).suffix


def _scan_line(rel: str, lineno: int, line: str, config: ScanConfig, *, offset: int | None = None) -> list[Finding]:
    suffix = _suffix_of(rel)
    doc = suffix in DOC_SUFFIXES and offset is None
    config_file = suffix in CONFIG_SUFFIXES
    out = _Collector(rel, lineno, offset)
    views = _build_views(line)
    code = suffix in CODE_SUFFIXES and offset is None
    for view in views:
        _check_paths(view, out)
        _check_hosts(view, out, code)
        _check_ids(view, out)
        _check_secrets(view, out, suffix, config_file)
        _check_shell_tokens(view, out, doc)
        _check_denylist(view, out, config.denylist)
    shell = _shell_view(views[-1], suffix)
    if shell is not None:
        _check_shell_tokens(shell, out, doc=False)
        _check_denylist(shell, out, config.denylist)
    _check_denylist_squeezed(views[-1], out, config.denylist)
    return list(out.hits.values())


def scan_path_name(rel: str, config: ScanConfig) -> list[Finding]:
    """Check the repository-relative path itself (line 0)."""
    out = _Collector(rel, 0)
    if PurePosixPath(rel).suffix.lower() in BANNED_SHELL_SUFFIXES:
        out.add("banned-shell-file", _View(rel), 0, len(rel), "script/module file of the banned scripting host")
    views = _build_views(rel)
    for view in views:
        _check_paths(view, out)
        _check_hosts(view, out)
        _check_ids(view, out)
        if not out.has_rule("banned-shell-file"):
            _check_shell_tokens(view, out, doc=False)
        _check_denylist(view, out, config.denylist)
    _check_denylist_squeezed(views[-1], out, config.denylist)
    return list(out.hits.values())


# ---------------------------------------------------------------------------
# GitHub Actions: Windows runners default to the banned host when a step has no shell.
# ---------------------------------------------------------------------------

def _shell_allowed(value: str | None) -> bool:
    if not value:
        return False
    first = value.strip().strip("\"'").split()
    return bool(first) and first[0].lower() in ALLOWED_CI_SHELLS


def _workflow_findings(rel: str, text: str) -> list[Finding]:
    if not _WORKFLOW_PATH_RE.match(rel):
        return []
    lines = re.split(r"\r\n|\r|\n", text)
    stack: list[tuple[int, str]] = []
    block_indent: int | None = None
    workflow_shell: str | None = None
    jobs: dict[str, dict] = {}
    current_step: dict | None = None
    windows_mentioned = bool(re.search(r"windows", text, re.IGNORECASE))

    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None
        m = _WF_KEY_RE.match(raw)
        if m is None:
            dm = _WF_DASH_RE.match(raw)
            if dm is not None:
                while stack and stack[-1][0] >= indent:
                    stack.pop()
                path = [k for _, k in stack]
                if len(path) == 3 and path[0] == "jobs" and path[2] == "runs-on":
                    jobs.setdefault(path[1], {"runs_on": "", "shell": None, "steps": []})["runs_on"] += " " + dm.group("value")
            continue
        dash = m.group("dash")
        key_indent = indent + (len(dash) if dash else 0)
        key = m.group("key").strip("\"'")
        value = re.sub(r"\s+#.*$", "", (m.group("value") or "").strip())
        if dash:
            while stack and stack[-1][0] >= indent:
                stack.pop()
            parent = [k for _, k in stack]
            stack.append((indent, "-"))
            if len(parent) == 3 and parent[0] == "jobs" and parent[2] == "steps":
                current_step = {"line": lineno, "run": False, "shell": None}
                jobs.setdefault(parent[1], {"runs_on": "", "shell": None, "steps": []})["steps"].append(current_step)
        while stack and stack[-1][0] >= key_indent:
            stack.pop()
        stack.append((key_indent, key))
        path = [k for _, k in stack]
        if value[:1] in ("|", ">"):
            block_indent = key_indent
        if path == ["defaults", "run", "shell"]:
            workflow_shell = value
        elif len(path) >= 2 and path[0] == "jobs":
            job = jobs.setdefault(path[1], {"runs_on": "", "shell": None, "steps": []})
            if path[2:] == ["runs-on"]:
                job["runs_on"] += " " + value
            elif path[2:] == ["defaults", "run", "shell"]:
                job["shell"] = value
            elif len(path) == 5 and path[2] == "steps" and path[3] == "-" and current_step is not None:
                if key == "run":
                    current_step["run"] = True
                elif key == "shell":
                    current_step["shell"] = value

    if _shell_allowed(workflow_shell):
        return []
    findings: list[Finding] = []
    for name, job in jobs.items():
        runs_on = job["runs_on"].lower()
        windows = "windows" in runs_on or ("${{" in runs_on and windows_mentioned)
        if not windows or _shell_allowed(job["shell"]):
            continue
        for step in job["steps"]:
            if step["run"] and not _shell_allowed(step["shell"]):
                findings.append(Finding(rel, step["line"], 1, "ci-default-shell",
                                        f"step in Windows job '{name}' has no explicit bash/cmd/python shell",
                                        f"jobs.{name}.steps"))
    return findings


# ---------------------------------------------------------------------------
# File handling
# ---------------------------------------------------------------------------

_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_STRING_RUN)
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_STRING_RUN)
_UTF16BE_RUN_RE = re.compile(rb"(?:\x00[\x20-\x7e]){%d,}" % MIN_STRING_RUN)


def _decode_text(data: bytes) -> tuple[str | None, bool]:
    """Return (text, wide). text is None when the bytes look binary; wide is True when the whole
    file was decoded as UTF-16 or UTF-32, so its wide strings are already in the text."""
    if data.startswith(codecs.BOM_UTF8):
        return data[len(codecs.BOM_UTF8):].decode("utf-8", errors="replace"), False
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return data.decode("utf-32", errors="replace"), True
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace"), True
    sample = data[:BINARY_SNIFF_BYTES]
    if b"\x00" in sample:
        odd = sample[1::2]
        even = sample[0::2]
        if len(sample) >= 8 and odd.count(0) >= 0.95 * len(odd) and even.count(0) == 0:
            return data.decode("utf-16-le", errors="replace"), True
        return None, False
    return data.decode("utf-8", errors="replace"), False


def _wide_strings(data: bytes) -> Iterator[tuple[int, str]]:
    """UTF-16LE and UTF-16BE runs anywhere in the bytes. ASCII text read as 16-bit units matches
    both byte orders one byte apart, so of two overlapping runs only the longer one is kept."""
    if b"\x00" not in data:
        return
    runs = [(m.start(), m.end(), "utf-16-le") for m in _UTF16LE_RUN_RE.finditer(data)]
    runs += [(m.start(), m.end(), "utf-16-be") for m in _UTF16BE_RUN_RE.finditer(data)]
    runs.sort(key=lambda r: (-(r[1] - r[0]), r[0], r[2]))
    kept: list[tuple[int, int, str]] = []
    for start, end, codec in runs:
        if all(end <= k_start or start >= k_end for k_start, k_end, _ in kept):
            kept.append((start, end, codec))
    for start, end, codec in sorted(kept):
        yield start, data[start:end].decode(codec)


def _binary_strings(data: bytes) -> Iterator[tuple[int, str]]:
    for m in _ASCII_RUN_RE.finditer(data):
        yield m.start(), m.group(0).decode("ascii")
    yield from _wide_strings(data)


def scan_bytes(rel: str, data: bytes, config: ScanConfig) -> tuple[list[Finding], bool]:
    """Scan one file's bytes. Returns (findings, is_binary)."""
    findings, is_binary = _scan_content(rel, data, config)
    return scan_path_name(rel, config) + findings, is_binary


def _scan_content(rel: str, data: bytes, config: ScanConfig) -> tuple[list[Finding], bool]:
    """scan_bytes without the path check: the bytes of the file reported as rel."""
    findings: list[Finding] = []
    text, wide = _decode_text(data)
    if text is None:
        if not config.text_only:
            for offset, chunk in _binary_strings(data):
                findings.extend(_scan_line(rel, 0, chunk, config, offset=offset))
        return findings, True
    for lineno, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):
        findings.extend(_scan_line(rel, lineno, line, config))
    findings.extend(_workflow_findings(rel, text))
    if not wide:
        # A text file can still carry UTF-16 segments (a text header in front of a wide-string
        # blob, or NUL bytes after the sniffed prefix). Their characters are NUL-separated in the
        # decoded lines, so they are scanned again as wide strings.
        for offset, chunk in _wide_strings(data):
            findings.extend(_scan_line(rel, 0, chunk, config, offset=offset))
    return findings, False


def scan_text(rel: str, text: str, config: ScanConfig | None = None) -> list[Finding]:
    findings, _ = scan_bytes(rel, text.encode("utf-8"), config or ScanConfig())
    return findings


# ---------------------------------------------------------------------------
# Nested archives in a --payload walk (zip, wheel, tar, tar.gz, tgz)
# ---------------------------------------------------------------------------

class _ArchiveRefused(Exception):
    """A nested archive cannot be scanned completely and safely; reported as unscannable."""


@dataclass
class _ArchiveBudget:
    members: int = 0
    unpacked: int = 0

    def take(self, size: int) -> None:
        self.members += 1
        if self.members > MAX_ARCHIVE_MEMBERS:
            raise _ArchiveRefused(f"more than {MAX_ARCHIVE_MEMBERS} archive members in one payload file")
        if size > MAX_SCAN_BYTES:
            raise _ArchiveRefused(f"a member unpacks to {size} bytes, above the {MAX_SCAN_BYTES}-byte limit")
        self.unpacked += size
        if self.unpacked > MAX_ARCHIVE_UNPACKED:
            raise _ArchiveRefused(f"archives in one payload file unpack to more than {MAX_ARCHIVE_UNPACKED} bytes")


def is_archive_name(rel: str) -> bool:
    return rel.lower().endswith(ARCHIVE_SUFFIXES)


def _ratio_exceeded(unpacked: int, packed: int) -> bool:
    return unpacked > RATIO_FLOOR and unpacked > MAX_COMPRESSION_RATIO * max(packed, 1)


def _member_name(raw: str) -> str:
    """A member name normalised for reporting: forward slashes, no empty or '.' segments. A name
    that is absolute, carries a drive or UNC prefix or climbs out with '..' is refused."""
    name = raw.replace("\\", "/")
    if "\x00" in name or name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise _ArchiveRefused("a member name is absolute or carries a drive prefix")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise _ArchiveRefused("a member name climbs out of the archive (path traversal)")
    if not parts:
        raise _ArchiveRefused("a member has an empty name")
    return "/".join(parts)


# One archive member: (name, is_dir, body, metadata). metadata is header text that is not part of
# the body (tar pax records, owner names) and is scanned with the text rules as well.
_Member = tuple[str, bool, bytes, bytes]

_ZIP_LOCAL_HEADER = struct.Struct("<4sHHHHHIIIHH")
_ZIP_LOCAL_SIGNATURE = b"PK\x03\x04"


def _check_zip_folder_header(data: bytes, info: zipfile.ZipInfo) -> None:
    """Read the local file header of a folder entry straight from the archive bytes. ZipFile.open()
    trusts the central directory's sizes, so a local header that declares stored bytes, defers
    its sizes to a data descriptor or disagrees with the central directory could hide a body the
    scan never reads. Any of those is refused."""
    start = info.header_offset
    header = data[start:start + _ZIP_LOCAL_HEADER.size] if start >= 0 else b""
    if len(header) != _ZIP_LOCAL_HEADER.size:
        raise _ArchiveRefused("a folder entry's local header lies outside the archive")
    signature, _, flags, _, _, _, crc, packed, unpacked, name_len, extra_len = _ZIP_LOCAL_HEADER.unpack(header)
    if signature != _ZIP_LOCAL_SIGNATURE:
        raise _ArchiveRefused("a folder entry's local header is missing or corrupt")
    if start + _ZIP_LOCAL_HEADER.size + name_len + extra_len > len(data):
        raise _ArchiveRefused("a folder entry's local header runs past the end of the archive")
    if flags & 0x08:
        raise _ArchiveRefused("a folder entry's local header defers its sizes to a data descriptor")
    if crc or packed or unpacked:
        raise _ArchiveRefused("a folder entry's local header declares a size, stored bytes or a CRC")
    if (crc, packed, unpacked) != (info.CRC, info.compress_size, info.file_size):
        raise _ArchiveRefused("a folder entry's local header disagrees with the central directory")


def _zip_members(data: bytes, budget: _ArchiveBudget) -> Iterator[_Member]:
    """(name, is_dir, bytes, b"") for every member, read with the declared sizes as hard limits."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                name = _member_name(info.filename)
                if info.flag_bits & 0x1:
                    raise _ArchiveRefused("a member is encrypted")
                if info.is_dir():
                    # A folder entry carries nothing: no declared size, no stored bytes, the CRC of
                    # empty data, in the central directory and in its own local header. Anything
                    # else could hide a body the scan would never read.
                    if info.file_size or info.compress_size or info.CRC or info.flag_bits & 0x08:
                        raise _ArchiveRefused("a folder entry declares a size, stored bytes or a CRC")
                    _check_zip_folder_header(data, info)
                    budget.take(0)
                    with archive.open(info) as handle:
                        if handle.read(1):
                            raise _ArchiveRefused("a folder entry carries data")
                    yield name, True, b"", b""
                    continue
                budget.take(info.file_size)
                if _ratio_exceeded(info.file_size, info.compress_size):
                    raise _ArchiveRefused("a member's compression ratio is above "
                                          f"{MAX_COMPRESSION_RATIO}:1 (zip bomb guard)")
                with archive.open(info) as handle:
                    body = handle.read(info.file_size + 1)
                if len(body) != info.file_size:
                    raise _ArchiveRefused("a member unpacks to a size other than the one it declares")
                yield name, False, body, b""
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, EOFError, zlib.error,
            lzma.LZMAError, MemoryError, ValueError, OSError) as exc:
        raise _ArchiveRefused(f"zip archive cannot be read ({type(exc).__name__})") from exc


def _tar_stream(data: bytes) -> bytes:
    """The plain tar bytes of data (uncompressed, gzip, bzip2 or xz), decompressed with a hard cap
    (the compression-ratio guard, at most MAX_ARCHIVE_UNPACKED). Every compressed stream must end
    cleanly; a truncated, corrupt or oversized one is refused."""
    cap = min(MAX_ARCHIVE_UNPACKED, max(RATIO_FLOOR, MAX_COMPRESSION_RATIO * len(data)))
    if data[:2] == b"\x1f\x8b":
        kind = "gzip"
    elif data[:3] == b"BZh":
        kind = "bzip2"
    elif data[:6] == b"\xfd7zXZ\x00":
        kind = "xz"
    else:
        return data
    out = bytearray()
    rest = data
    while rest:  # concatenated streams are allowed; trailing bytes that are not one are refused
        if kind == "gzip":
            gz = zlib.decompressobj(16 + zlib.MAX_WBITS)
            while not gz.eof:
                piece = gz.decompress(rest, cap + 1 - len(out))
                out += piece
                if len(out) > cap:
                    raise _ArchiveRefused(f"the compressed tar stream unpacks past {cap} bytes (bomb guard)")
                rest = gz.unconsumed_tail
                if not gz.eof and not rest and not piece:
                    raise _ArchiveRefused("the gzip stream is truncated")
            rest = gz.unused_data
            continue
        dec = bz2.BZ2Decompressor() if kind == "bzip2" else lzma.LZMADecompressor(lzma.FORMAT_XZ)
        piece = dec.decompress(rest, cap + 1 - len(out))
        while True:
            out += piece
            if len(out) > cap:
                raise _ArchiveRefused(f"the compressed tar stream unpacks past {cap} bytes (bomb guard)")
            if dec.eof:
                break
            if dec.needs_input:
                raise _ArchiveRefused(f"the {kind} stream is truncated")
            piece = dec.decompress(b"", cap + 1 - len(out))
        rest = dec.unused_data
    return bytes(out)


def _tar_number(field: bytes) -> int:
    """A tar header number field: NUL or space terminated octal, or GNU base-256."""
    if field[:1] and field[0] & 0x80:
        value = int.from_bytes(field[1:], "big")
        return -value if field[0] & 0x40 else value
    text = field.split(b"\0", 1)[0].strip()
    if not text:
        return 0
    try:
        return int(text, 8)
    except ValueError:
        raise _ArchiveRefused("a tar header holds a corrupt number field") from None


_PAX_LENGTH_DIGITS = 20  # a record length is a short decimal number; a longer run is refused


def _pax_size(body: bytes) -> int | None:
    """The 'size' record of a pax extended header body, or None. Malformed records are refused.
    One pass with an integer cursor: the body is never sliced from the cursor to its end, so many
    short records cost linear time."""
    size = None
    pos = 0
    end = len(body.rstrip(b"\0"))  # trailing NUL padding ends the records
    while pos < end:
        space = body.find(b" ", pos, min(end, pos + _PAX_LENGTH_DIGITS + 1))
        if space < 0:
            raise _ArchiveRefused("a pax header record is malformed")
        digits = body[pos:space]
        if not digits.isdigit():  # plain ASCII digits only, as tarfile reads them
            raise _ArchiveRefused("a pax header record is malformed")
        length = int(digits)
        record = body[pos:pos + length]
        if length <= space - pos + 1 or len(record) != length or not record.endswith(b"\n"):
            raise _ArchiveRefused("a pax header record is malformed")
        key, sep, value = record[space - pos + 1:-1].partition(b"=")
        if not sep:
            raise _ArchiveRefused("a pax header record is malformed")
        if key == b"size":
            try:
                size = int(value)
            except ValueError:
                raise _ArchiveRefused("a pax header has a corrupt size record") from None
            if size < 0:
                raise _ArchiveRefused("a pax header has a corrupt size record")
        pos += length
    return size


_TAR_ZERO_BLOCK = bytes(TAR_BLOCK)
# pax local, Solaris pax local (tarfile reads 'X' as 'x'), pax global, GNU long name, GNU long link
_TAR_PAX = (b"x", b"X", b"g")
_TAR_EXTENDED = (*_TAR_PAX, b"L", b"K")
_TAR_NO_BODY = (b"1", b"2", b"3", b"4", b"5", b"6")  # links, devices, folders and pipes
_TAR_V7_REGULAR = b"\x00"  # an old V7 header; tarfile reads one whose name ends in '/' as a folder


@dataclass(frozen=True)
class _TarEntry:
    """One member as the pre-walk sees it: where its first header starts (an extended header in
    front of it included), where its data starts, its size after any pax 'size' record, and the
    raw pax bodies in front of it."""
    offset: int
    offset_data: int
    size: int
    pax: bytes


def _check_tar_stream(raw: bytes) -> list[_TarEntry]:
    """Walk every 512-byte header of a plain tar stream before tarfile parses it, and return every
    member's offsets and size. Each header checksum must match, each body must lie inside the
    stream, extended headers (pax 'x', 'g' and Solaris 'X', GNU 'L' and 'K') must stay within
    MAX_TAR_EXTENDED_HEADER and MAX_TAR_EXTENDED_TOTAL, an extended header must be followed by a
    member, and the stream must end with the two-block end-of-archive marker followed only by zero
    bytes. tarfile alone stops quietly at a corrupt header after the first, which would end a scan
    early; the caller compares every member tarfile reads with this list."""
    if len(raw) % TAR_BLOCK:
        raise _ArchiveRefused("the tar stream is not a whole number of 512-byte blocks (truncated)")
    pos = headers = extended_total = 0
    entries: list[_TarEntry] = []
    pending_size: int | None = None
    in_chain = False  # an extended header was read and its member has not come yet
    chain_start: int | None = None  # tarfile dates a member from its first 'x', 'X', 'L' or 'K' header
    pax: list[bytes] = []
    while True:
        block = raw[pos:pos + TAR_BLOCK]
        if len(block) < TAR_BLOCK:
            raise _ArchiveRefused("the tar stream ends without its end-of-archive marker (truncated)")
        if block == _TAR_ZERO_BLOCK:
            if raw[pos + TAR_BLOCK:pos + 2 * TAR_BLOCK] != _TAR_ZERO_BLOCK:
                raise _ArchiveRefused("the tar end-of-archive marker is incomplete or followed by a header")
            if raw[pos + 2 * TAR_BLOCK:].strip(b"\0"):
                raise _ArchiveRefused("the tar stream holds data after its end-of-archive marker")
            if in_chain:
                raise _ArchiveRefused("a tar extended header is not followed by a member")
            return entries
        headers += 1
        if headers > MAX_TAR_HEADERS:
            raise _ArchiveRefused(f"more than {MAX_TAR_HEADERS} tar headers in one archive")
        stored = _tar_number(block[148:156])
        unsigned = sum(block[:148]) + 8 * 32 + sum(block[156:])
        if stored != unsigned and stored != unsigned - 256 * sum(b > 127 for b in block[:148] + block[156:]):
            raise _ArchiveRefused("a tar header checksum does not match (corrupt header)")
        kind = block[156:157]
        size = _tar_number(block[124:136])
        if size < 0:
            raise _ArchiveRefused("a tar header declares a negative size")
        if kind == b"S":
            raise _ArchiveRefused("a tar member is a GNU sparse file, which is not scanned")
        if kind in _TAR_EXTENDED:
            if size > MAX_TAR_EXTENDED_HEADER:
                raise _ArchiveRefused(f"a tar extended header is {size} bytes, above the "
                                      f"{MAX_TAR_EXTENDED_HEADER}-byte limit")
            extended_total += size
            if extended_total > MAX_TAR_EXTENDED_TOTAL:
                raise _ArchiveRefused(f"tar extended headers exceed {MAX_TAR_EXTENDED_TOTAL} bytes in one archive")
            body = raw[pos + TAR_BLOCK:pos + TAR_BLOCK + size]
            if len(body) != size:
                raise _ArchiveRefused("a tar extended header runs past the end of the stream (truncated)")
            in_chain = True
            if chain_start is None and kind != b"g":
                chain_start = pos
            if kind in _TAR_PAX:
                pax.append(body)
                override = _pax_size(body)
                if kind == b"g" and override is not None:
                    raise _ArchiveRefused("a global pax header sets a size for every member")
                if override is not None:
                    pending_size = override
            body_size = size
        else:
            if pending_size is not None:
                size, pending_size = pending_size, None
            if kind == _TAR_V7_REGULAR and block[:100].split(b"\0", 1)[0].endswith(b"/") and size:
                # tarfile reads this header as a folder and never skips its body, so the body
                # would be parsed as further headers the walk below never sees.
                raise _ArchiveRefused("an old-style tar folder entry declares a body")
            entries.append(_TarEntry(pos if chain_start is None else chain_start, pos + TAR_BLOCK, size,
                                     b"\n".join(pax)))
            if len(entries) > MAX_ARCHIVE_MEMBERS:
                raise _ArchiveRefused(f"more than {MAX_ARCHIVE_MEMBERS} archive members in one payload file")
            in_chain, chain_start, pax = False, None, []
            body_size = 0 if kind in _TAR_NO_BODY else size
        pos += TAR_BLOCK + -(-body_size // TAR_BLOCK) * TAR_BLOCK
        if pos > len(raw):
            raise _ArchiveRefused("a tar member's data runs past the end of the stream (truncated)")


def _tar_metadata(entry: _TarEntry, member: tarfile.TarInfo) -> bytes:
    """The header text of one tar member that is not its name or body: the raw pax records in
    front of it, its pax keys and values as tarfile decoded them, its owner and group names, and
    a link target (a link's target is already scanned as its body)."""
    parts = [entry.pax]
    parts.extend(f"{key}={value}".encode("utf-8", "surrogateescape") for key, value in member.pax_headers.items())
    parts.extend(value.encode("utf-8", "surrogateescape") for value in (member.uname, member.gname) if value)
    if member.linkname and not (member.issym() or member.islnk()):
        parts.append(member.linkname.encode("utf-8", "surrogateescape"))
    return b"\n".join(part for part in parts if part)


def _tar_members(data: bytes, budget: _ArchiveBudget) -> Iterator[_Member]:
    unpacked = 0
    seen_members = 0
    try:
        raw = _tar_stream(data)
        expected = _check_tar_stream(raw)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                seen_members += 1
                # Every member must be exactly the one the pre-walk found at that place: a member
                # tarfile reads from somewhere else (inside another member's body) is refused.
                if seen_members > len(expected):
                    raise _ArchiveRefused(f"tarfile read more members than the {len(expected)} in the stream")
                entry = expected[seen_members - 1]
                if (member.offset, member.offset_data, member.size) != (entry.offset, entry.offset_data, entry.size):
                    raise _ArchiveRefused(f"tar member {seen_members} is not where the header walk found it")
                name = _member_name(member.name)
                metadata = _tar_metadata(entry, member)
                if member.isdir():
                    budget.take(0)
                    yield name, True, b"", metadata
                    continue
                if member.issym() or member.islnk():
                    budget.take(len(member.linkname))
                    yield name, False, member.linkname.encode("utf-8", "surrogateescape"), metadata
                    continue
                if not member.isreg():
                    raise _ArchiveRefused("a member is a device, pipe or other special file")
                budget.take(member.size)
                unpacked += member.size
                if _ratio_exceeded(unpacked, len(data)):
                    raise _ArchiveRefused(f"the archive's compression ratio is above {MAX_COMPRESSION_RATIO}:1 "
                                          "(bomb guard)")
                handle = archive.extractfile(member)
                if handle is None:
                    raise _ArchiveRefused("a member cannot be read")
                with handle:
                    body = handle.read(member.size + 1)
                if len(body) != member.size:
                    raise _ArchiveRefused("a member unpacks to a size other than the one it declares")
                yield name, False, body, metadata
        if seen_members != len(expected):
            raise _ArchiveRefused(f"tarfile read {seen_members} of the {len(expected)} members in the stream")
    except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError, MemoryError, ValueError, OSError) as exc:
        raise _ArchiveRefused(f"tar archive cannot be read ({type(exc).__name__})") from exc


def _metadata_findings(label: str, metadata: bytes, config: ScanConfig) -> list[Finding]:
    """Text-rule findings in one member's header metadata, each distinct match once (the raw pax
    records and tarfile's decoded copy of them hold the same values)."""
    content, _ = _scan_content(label, metadata, config)
    unique: dict[tuple[str, str], Finding] = {}
    for finding in content:
        unique.setdefault((finding.rule, finding.match), finding)
    return list(unique.values())


def _relabel(findings: Iterable[Finding], path: str) -> list[Finding]:
    return [Finding(path, f.line, f.column, f.rule, f.detail, f.match, f.offset, f.owner) for f in findings]


def _owned(findings: Iterable[Finding], owner: str) -> list[Finding]:
    """The findings tagged with the physical file that produced them."""
    return [Finding(f.path, f.line, f.column, f.rule, f.detail, f.match, f.offset, owner) for f in findings]


def scan_archive(rel: str, data: bytes, config: ScanConfig, report: ScanReport,
                 budget: _ArchiveBudget | None = None, depth: int = 1) -> list[Finding]:
    """Findings for every member of the archive whose bytes are data, reported as rel!/member.
    Nested archives are opened up to MAX_ARCHIVE_DEPTH. Any problem ends the scan of this
    archive with one 'unscannable' finding on rel; nothing is skipped silently."""
    budget = budget or _ArchiveBudget()
    if depth > MAX_ARCHIVE_DEPTH:
        return [Finding(rel, 0, 0, "unscannable", f"archive nested more than {MAX_ARCHIVE_DEPTH} levels deep", rel)]
    lowered = rel.lower()
    reader = _zip_members if lowered.endswith((".zip", ".whl")) else _tar_members
    findings: list[Finding] = []
    seen: set[str] = set()
    try:
        for name, is_dir, body, metadata in reader(data, budget):
            path = f"{rel}{ARCHIVE_SEPARATOR}{name}" + ("/" if is_dir else "")
            key = unicodedata.normalize("NFC", name).casefold()
            if key in seen and not is_dir:
                raise _ArchiveRefused("two members share one name")
            seen.add(key)
            report.archive_members += 1
            findings.extend(_relabel(scan_path_name(name, config), path))
            if metadata:
                findings.extend(_metadata_findings(f"{path}{TAR_METADATA_SUFFIX}", metadata, config))
            if is_dir:
                continue
            content, is_binary = _scan_content(path, body, config)
            findings.extend(content)
            report.binary_files += int(is_binary)
            if is_archive_name(name):
                findings.extend(scan_archive(path, body, config, report, budget, depth + 1))
    except _ArchiveRefused as exc:
        findings.append(Finding(rel, 0, 0, "unscannable", f"nested archive not scanned: {exc}", rel))
    return findings


def _git_listing(root: Path) -> list[str] | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "-z", "--cached", "--others",
             "--exclude-standard"],
            capture_output=True, check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    names = proc.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    return sorted({n for n in names if n})


def _is_link(path: Path | str) -> bool:
    """Symbolic link or Windows junction: scanned as its target text, never followed."""
    isjunction = getattr(os.path, "isjunction", None)
    return os.path.islink(path) or bool(isjunction and isjunction(path))


def _os_reason(exc: OSError) -> str:
    """The reason only (never the path, which the report already shows in redacted form)."""
    return exc.strerror or type(exc).__name__


def _rel_to(full: Path, root: Path) -> str:
    try:
        return full.relative_to(root).as_posix()
    except ValueError:
        return full.as_posix()


def _walk_listing(base: Path, root: Path, problems: list[tuple[str, str]],
                  skip_dirs: frozenset[str] = WALK_SKIP_DIRS, dirs: list[str] | None = None) -> list[str]:
    """Files under base, relative to root. Links and junctions to folders are listed as entries
    (their target text is scanned) and never followed. A folder that cannot be listed is recorded
    in problems so the scan fails closed instead of skipping it. When dirs is given, every folder
    walked (empty ones too) is added to it, so its name is scanned as well."""
    found: list[str] = []

    def on_error(exc: OSError) -> None:
        where = Path(exc.filename) if exc.filename else base
        problems.append((_rel_to(where, root), f"cannot list folder: {_os_reason(exc)}"))

    for dirpath, dirnames, filenames in os.walk(base, onerror=on_error, followlinks=False):
        keep: list[str] = []
        for name in sorted(dirnames):
            full = Path(dirpath) / name
            if _is_link(full):
                found.append(_rel_to(full, root))
            elif name not in skip_dirs:
                keep.append(name)
                if dirs is not None:
                    dirs.append(_rel_to(full, root))
        dirnames[:] = keep
        for name in sorted(filenames):
            found.append(_rel_to(Path(dirpath) / name, root))
    return found


def _resolve_targets(root: Path, paths: Sequence[str], use_git: bool, problems: list[tuple[str, str]],
                     skip_dirs: frozenset[str] = WALK_SKIP_DIRS,
                     dirs: list[str] | None = None) -> tuple[list[str], bool]:
    """Returns (relative paths, from_git). Paths git lists may be missing from the work tree
    (deleted but still in the index); every other listed path must exist when it is read. A
    folder walk adds the folders it walked to dirs."""
    if not paths:
        listing = _git_listing(root) if use_git else None
        if listing is not None:
            return listing, True
        return _walk_listing(root, root, problems, skip_dirs, dirs=dirs), False
    targets: list[str] = []
    for raw in paths:
        p = Path(raw)
        full = p if p.is_absolute() else root / p
        if full.is_dir() and not _is_link(full):
            if dirs is not None and full != root:
                dirs.append(_rel_to(full, root))
            targets.extend(_walk_listing(full, root, problems, skip_dirs, dirs=dirs))
        elif os.path.lexists(full):
            targets.append(_rel_to(full, root))
        else:
            raise ConfigError(f"path does not exist: {raw}")
    return sorted(set(targets)), False


def _unscannable(rel: str, detail: str, config: ScanConfig) -> list[Finding]:
    return scan_path_name(rel, config) + [Finding(rel, 0, 0, "unscannable", detail, rel)]


def _finish(report: ScanReport) -> ScanReport:
    report.findings.sort(key=lambda f: (f.path.lower(), f.line, f.column, f.rule))
    return report


def scan_tree(root: Path, paths: Sequence[str] = (), *, use_git: bool = True,
              config: ScanConfig | None = None, payload: bool = False,
              vendor_baseline: "VendorBaseline | None" = None) -> ScanReport:
    """Scan work-tree bytes. payload=True walks every file under root (no git, no skipped folders)
    and opens nested archives (scan_archive). A folder walk scans every folder name too.
    vendor_baseline (payload walks only) downgrades the allowed findings of hash-matched stock
    files; see apply_vendor_baseline."""
    if vendor_baseline is not None and not payload:
        raise ConfigError("a vendor baseline applies only to a --payload scan")
    config = config or ScanConfig()
    report = ScanReport(root=str(root), source="payload" if payload else "worktree")
    problems: list[tuple[str, str]] = []
    dirs: list[str] = []
    targets, from_git = _resolve_targets(root, paths, use_git and not payload, problems,
                                         frozenset() if payload else WALK_SKIP_DIRS, dirs=dirs)
    if not from_git and report.source == "worktree":
        report.source = "walk"
    for rel, detail in problems:
        report.findings.extend(_unscannable(rel, detail, config))
    for rel in sorted(set(dirs)):
        report.dirs_scanned += 1
        report.findings.extend(_relabel(scan_path_name(rel, config), rel + "/"))
    for rel in targets:
        full = Path(rel) if Path(rel).is_absolute() else root / rel
        if not os.path.lexists(full):
            if from_git:
                continue  # deleted in the work tree but still in the index
            report.findings.extend(_unscannable(rel, "file disappeared while the scan ran", config))
            continue
        report.files_scanned += 1
        try:
            if _is_link(full):
                findings, is_binary = scan_bytes(rel, os.readlink(full).encode("utf-8", "surrogateescape"), config)
            else:
                info = os.stat(full)
                if not stat.S_ISREG(info.st_mode):
                    report.findings.extend(_unscannable(rel, "not a regular file", config))
                    continue
                if info.st_size > MAX_SCAN_BYTES:
                    report.findings.extend(_unscannable(
                        rel, f"file is {info.st_size} bytes, above the {MAX_SCAN_BYTES}-byte limit", config))
                    continue
                data = full.read_bytes()
                if payload:
                    report.file_digests[rel] = hashlib.sha256(data).hexdigest()
                findings, is_binary = scan_bytes(rel, data, config)
                if payload and is_archive_name(rel):
                    findings.extend(scan_archive(rel, data, config, report))
        except OSError as exc:
            report.findings.extend(_unscannable(rel, f"cannot read file: {_os_reason(exc)}", config))
            continue
        report.binary_files += int(is_binary)
        report.findings.extend(_owned(findings, rel))
    if vendor_baseline is not None:
        apply_vendor_baseline(report, vendor_baseline)
    return _finish(report)


# ---------------------------------------------------------------------------
# Git index (--staged): the exact blobs the next commit will hold
# ---------------------------------------------------------------------------

_GITLINK_MODE = "160000"


def _git_bytes(root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run(["git", "-C", str(root), *args], input=stdin, capture_output=True, check=False)
    except OSError as exc:
        raise ConfigError(f"cannot run git: {_os_reason(exc)}") from exc
    if proc.returncode != 0:
        raise ConfigError(f"git {args[0]} failed with exit code {proc.returncode}; --staged needs a git work tree")
    return proc.stdout


def _index_entries(root: Path, pathspecs: Sequence[str]) -> list[tuple[str, str, str]]:
    """(mode, object id, path) for every index entry, every merge stage included."""
    out = _git_bytes(root, "ls-files", "--stage", "-z", "--", *pathspecs)
    entries: list[tuple[str, str, str]] = []
    for record in out.split(b"\0"):
        if not record:
            continue
        meta, sep, raw_path = record.partition(b"\t")
        fields = meta.decode("ascii", "replace").split(" ")
        if not sep or len(fields) != 3:
            raise ConfigError("git ls-files --stage printed a record this scanner cannot read")
        entries.append((fields[0], fields[1], raw_path.decode("utf-8", "surrogateescape")))
    return sorted(set(entries), key=lambda e: (e[2], e[1]))


def _index_blobs(root: Path, oids: Iterable[str]) -> tuple[dict[str, tuple[str, int]], dict[str, bytes]]:
    """Object types and sizes for every id, and the bytes of each blob within MAX_SCAN_BYTES."""
    unique = sorted(set(oids))
    if not unique:
        return {}, {}
    listing = _git_bytes(root, "cat-file", "--batch-check", stdin=("\n".join(unique) + "\n").encode("ascii"))
    kinds: dict[str, tuple[str, int]] = {}
    for line in listing.decode("ascii", "replace").splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2].isdigit():
            kinds[fields[0]] = (fields[1], int(fields[2]))
    wanted = [oid for oid in unique if kinds.get(oid, ("", 0))[0] == "blob" and kinds[oid][1] <= MAX_SCAN_BYTES]
    blobs: dict[str, bytes] = {}
    if wanted:
        raw = _git_bytes(root, "cat-file", "--batch", stdin=("\n".join(wanted) + "\n").encode("ascii"))
        pos = 0
        for oid in wanted:
            eol = raw.find(b"\n", pos)
            header = raw[pos:eol].decode("ascii", "replace").split() if eol != -1 else []
            if len(header) != 3 or header[0] != oid or not header[2].isdigit():
                raise ConfigError("git cat-file --batch printed a record this scanner cannot read")
            size = int(header[2])
            start = eol + 1
            blobs[oid] = raw[start:start + size]
            if len(blobs[oid]) != size or raw[start + size:start + size + 1] != b"\n":
                raise ConfigError("git cat-file --batch returned a truncated blob")
            pos = start + size + 1
    return kinds, blobs


def scan_index(root: Path, pathspecs: Sequence[str] = (), *, config: ScanConfig | None = None) -> ScanReport:
    """Scan every blob in the git index (what the next commit will hold), not the work tree."""
    config = config or ScanConfig()
    report = ScanReport(root=str(root), source="index")
    entries = _index_entries(root, pathspecs)
    if not entries:
        raise ConfigError("the git index holds no entries to scan" + (" under the given paths" if pathspecs else ""))
    kinds, blobs = _index_blobs(root, [oid for mode, oid, _ in entries if mode != _GITLINK_MODE])
    for mode, oid, rel in entries:
        report.files_scanned += 1
        if mode == _GITLINK_MODE:
            report.findings.extend(scan_path_name(rel, config))  # a submodule commit holds no bytes here
            continue
        kind, size = kinds.get(oid, ("missing", 0))
        if kind != "blob":
            report.findings.extend(_unscannable(rel, f"index object is {kind}, not a readable blob", config))
            continue
        if size > MAX_SCAN_BYTES:
            report.findings.extend(_unscannable(
                rel, f"index blob is {size} bytes, above the {MAX_SCAN_BYTES}-byte limit", config))
            continue
        findings, is_binary = scan_bytes(rel, blobs[oid], config)
        report.binary_files += int(is_binary)
        report.findings.extend(findings)
    return _finish(report)


# ---------------------------------------------------------------------------
# Redacting file paths in the report
# ---------------------------------------------------------------------------

def path_display_names(paths: Iterable[str], config: ScanConfig) -> dict[str, str]:
    """Map each path whose own name leaks to a redacted form. A leaking path segment becomes
    [redacted-N]; when the leak spans segments (a home folder, a drive path) or survives the
    segment pass, the whole path becomes [redacted-N]. Clean paths are not in the result."""
    shown: dict[str, str] = {}
    number = 0
    for rel in sorted(set(paths)):
        if not scan_path_name(rel, config):
            continue
        number += 1
        segments = [f"[redacted-{number}.{i}]" if seg and scan_path_name(seg, config) else seg
                    for i, seg in enumerate(rel.split("/"), 1)]
        candidate = "/".join(segments)
        if candidate == rel or scan_path_name(candidate, config):
            candidate = f"[redacted-{number}]"
        shown[rel] = candidate
    return shown


# ---------------------------------------------------------------------------
# Denylist loading
# ---------------------------------------------------------------------------

DENY_KINDS = ("term", "word", "re", "sha256")


def hash_term(term: str) -> str:
    squeezed = _squeeze(term)
    if not squeezed:
        raise ConfigError("term has no letters or digits")
    return hashlib.sha256(squeezed.encode("utf-8")).hexdigest()


def _term_pattern(value: str, whole_word: bool) -> re.Pattern[str]:
    tokens = _WORD_RE.findall(value)
    body = r"[\s._-]*".join(re.escape(t) for t in tokens)
    if whole_word:
        body = r"(?<![A-Za-z0-9])" + body + r"(?![A-Za-z0-9])"
    return re.compile(body, re.IGNORECASE)


def parse_denylist(text: str, source: str, start_index: int = 1) -> list[DenyEntry]:
    entries: list[DenyEntry] = []
    index = start_index
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        prefix, sep, rest = line.partition(":")
        kind, value = (prefix.lower(), rest.strip()) if sep and prefix.lower() in DENY_KINDS else ("term", line)
        where = f"{source} line {lineno}"
        if kind in ("term", "word"):
            squeezed = _squeeze(value)
            if len(squeezed) < 3:
                raise ConfigError(f"{where}: denylist term needs at least 3 letters or digits")
            entries.append(DenyEntry(index, "term" if kind == "term" else "word", source,
                                     pattern=_term_pattern(value, whole_word=(kind == "word")),
                                     squeezed=squeezed if kind == "term" and len(squeezed) >= 4 else None))
        elif kind == "re":
            try:
                pattern = re.compile(value, re.IGNORECASE)
            except re.error as exc:
                raise ConfigError(f"{where}: invalid regular expression: {exc}") from exc
            if pattern.search(""):
                raise ConfigError(f"{where}: regular expression matches the empty string")
            entries.append(DenyEntry(index, "regex", source, pattern=pattern))
        else:
            digest = value.lower()
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ConfigError(f"{where}: sha256 entry needs 64 hexadecimal characters")
            entries.append(DenyEntry(index, "sha256", source, digest=digest))
        index += 1
    return entries


def default_denylist_path() -> Path | None:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        return Path(base) / "Helen" / "State" / DEFAULT_DENYLIST_NAME if base else None
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "helen" / DEFAULT_DENYLIST_NAME


def load_denylist_sources(files: Sequence[str] = (), *, use_env: bool = True, use_default: bool = True,
                          environ: Mapping[str, str] | None = None) -> list[tuple[str, list[DenyEntry]]]:
    """Entries per supplied source, in order: the inline variable (when it is set at all, even
    to an empty value), the file-list variable (when set), each --denylist file, the default
    file. Labels never contain a path or an entry, so they are safe in public logs."""
    sources: list[tuple[str, str]] = []
    file_list: list[tuple[str, str]] = []
    env = os.environ if environ is None else environ
    if use_env:
        if DENYLIST_ENV in env:
            sources.append(("environment", env[DENYLIST_ENV]))
        if DENYLIST_FILE_ENV in env:
            env_files = [p for p in env[DENYLIST_FILE_ENV].split(os.pathsep) if p.strip()]
            if not env_files:
                sources.append((f"{DENYLIST_FILE_ENV} (names no file)", ""))
            file_list.extend(("file", p) for p in env_files)
    file_list.extend(("file", p) for p in files)
    if use_default:
        default = default_denylist_path()
        if default is not None and default.is_file():
            file_list.append(("default file", str(default)))
    for number, (kind, name) in enumerate(file_list, 1):
        label = f"{kind} {number}" if kind == "file" else kind
        try:
            sources.append((label, Path(name).read_text(encoding="utf-8-sig")))
        except OSError as exc:
            raise ConfigError(f"cannot read denylist {label}: {_os_reason(exc)}") from exc
        except UnicodeDecodeError as exc:
            raise ConfigError(f"denylist {label} is not UTF-8") from exc
    result: list[tuple[str, list[DenyEntry]]] = []
    count = 0
    for label, text in sources:
        parsed = parse_denylist(text, label, start_index=count + 1)
        count += len(parsed)
        result.append((label, parsed))
    return result


def load_denylist(files: Sequence[str] = (), *, use_env: bool = True,
                  use_default: bool = True) -> tuple[list[DenyEntry], int]:
    """Collect entries from every configured source. Returns (entries, number_of_sources)."""
    sources = load_denylist_sources(files, use_env=use_env, use_default=use_default)
    return [entry for _, parsed in sources for entry in parsed], len(sources)


def require_active_sources(sources: Sequence[tuple[str, Sequence[DenyEntry]]]) -> None:
    """--require-denylist: at least one source, and every supplied source yields a rule. An empty
    CI secret or a file holding only comments is an error, never a quiet structural-only scan."""
    if not sources:
        raise ConfigError("--require-denylist was given but no denylist source was supplied")
    empty = [label for label, parsed in sources if not parsed]
    if empty:
        raise ConfigError("--require-denylist: these denylist sources yielded no active rules: " + ", ".join(empty))


# ---------------------------------------------------------------------------
# Vendor baseline (helen.vendor-baseline/1): hash-bound exemptions for stock vendor files
# ---------------------------------------------------------------------------
#
# A stock vendor runtime (the official embeddable Python, for example) carries build paths,
# GUIDs, CRT symbol names and sample addresses that the structural rules report. A baseline lists
# each stock file by its path under one root folder and its SHA-256, with the rules its findings
# may be downgraded from. A payload file is exempted only when it sits under that root, is listed,
# and its scanned bytes hash to the pinned digest; then only the listed rules are downgraded, and
# each downgrade is counted in the report. There is no folder-wide skip: an unlisted file under
# the root is scanned in full, a listed file whose digest differs is a finding of its own
# (vendor-baseline-mismatch) with nothing exempted, and the rules in VENDOR_HARD_FAIL_RULES are
# never exempted, so a private denylist term inside a hash-matched stock file still fails.

VENDOR_BASELINE_SCHEMA = "helen.vendor-baseline/1"
VENDOR_BASELINE_KEYS = ("schema", "vendor", "version", "sourceUrl", "sourceSha256", "root", "files")
VENDOR_BASELINE_OPTIONAL_KEYS = ("generator",)
VENDOR_FILE_KEYS = ("sha256", "allowedRules")
VENDOR_HARD_FAIL_RULES = frozenset({"denylist", "banned-shell-file", "unscannable", "vendor-baseline-mismatch"})
MAX_VENDOR_BASELINE_BYTES = 4 * 1024 * 1024
MAX_SOURCE_ARCHIVE_BYTES = 256 * 1024 * 1024
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_BASELINE_PATH_BAD_CHARS = frozenset("\\:*?[]\x00")


@dataclass(frozen=True)
class VendorFile:
    sha256: str
    allowed_rules: frozenset[str]


@dataclass(frozen=True)
class VendorBaseline:
    vendor: str
    version: str
    source_url: str
    source_sha256: str
    root: str
    files: Mapping[str, VendorFile]
    sha256: str  # of the baseline file bytes, for the report


@dataclass
class VendorBaselineResult:
    baseline: VendorBaseline
    matched: list[str] = field(default_factory=list)
    mismatched: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    downgraded: dict[str, int] = field(default_factory=dict)

    @property
    def downgraded_total(self) -> int:
        return sum(self.downgraded.values())

    def as_dict(self) -> dict:
        b = self.baseline
        return {"schema": VENDOR_BASELINE_SCHEMA, "vendor": b.vendor, "version": b.version, "root": b.root,
                "sourceSha256": b.source_sha256, "baselineSha256": b.sha256, "files_listed": len(b.files),
                "files_matched": len(self.matched), "files_mismatched": len(self.mismatched),
                "files_missing": len(self.missing), "downgraded_total": self.downgraded_total}


def _baseline_error(message: str) -> ConfigError:
    return ConfigError(f"vendor baseline: {message}")


def _baseline_relpath(value: object, where: str) -> str:
    """A relative, normalized POSIX path: no drive, no leading slash, no backslash or wildcard, no
    empty, '.' or '..' segment. The message names where, never the value (it may leak)."""
    if not isinstance(value, str) or not value:
        raise _baseline_error(f"{where} must be a non-empty relative path")
    if value.startswith("/") or _BASELINE_PATH_BAD_CHARS.intersection(value):
        raise _baseline_error(f"{where} must be a relative POSIX path (no drive, leading slash, backslash "
                              "or wildcard)")
    if any(part in ("", ".", "..") for part in value.split("/")):
        raise _baseline_error(f"{where} must be a normalized path (no empty, '.' or '..' segments)")
    return value


def _baseline_hex64(value: object, where: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value) or len(set(value)) == 1:
        raise _baseline_error(f"{where} must be a 64-character lower-case hex SHA-256 digest")
    return value


def _baseline_text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip() or any(ord(ch) < 0x20 for ch in value):
        raise _baseline_error(f"{where} must be a non-empty single-line string")
    return value


def _baseline_https_url(value: object, where: str) -> str:
    text = _baseline_text(value, where)
    parts = urllib.parse.urlsplit(text)
    if not text.startswith("https://") or not parts.hostname or "@" in parts.netloc or any(ch.isspace() for ch in text):
        raise _baseline_error(f"{where} must be an https:// URL with a host and no credentials")
    return text


def _baseline_keys(obj: object, where: str, required: Sequence[str], optional: Sequence[str] = ()) -> dict:
    if not isinstance(obj, dict):
        raise _baseline_error(f"{where} must be a JSON object")
    missing = [k for k in required if k not in obj]
    unknown = sorted(k for k in obj if k not in required and k not in optional)
    if missing or unknown:
        raise _baseline_error(f"{where} needs the keys {', '.join(required)}"
                              + (f"; missing {', '.join(missing)}" if missing else "")
                              + (f"; {len(unknown)} unknown key(s)" if unknown else ""))
    return obj


def _strict_json(data: bytes, what: str) -> object:
    def pairs(items: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for key, value in items:
            if key in out:
                raise _baseline_error(f"{what} repeats a JSON key")
            out[key] = value
        return out

    def constant(name: str) -> object:
        raise _baseline_error(f"{what} holds the non-standard JSON constant {name}")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except UnicodeDecodeError as exc:
        raise _baseline_error(f"{what} is not UTF-8") from exc
    except ValueError as exc:
        raise _baseline_error(f"{what} is not valid JSON ({exc.__class__.__name__})") from exc


def parse_vendor_baseline(data: bytes) -> VendorBaseline:
    """Check a helen.vendor-baseline/1 document. Anything but a fully valid baseline is a
    ConfigError (exit 1): the scan never runs with a baseline it could not check."""
    if len(data) > MAX_VENDOR_BASELINE_BYTES:
        raise _baseline_error(f"file is {len(data)} bytes, above the {MAX_VENDOR_BASELINE_BYTES}-byte limit")
    doc = _baseline_keys(_strict_json(data, "file"), "the top level", VENDOR_BASELINE_KEYS,
                         VENDOR_BASELINE_OPTIONAL_KEYS)
    if doc["schema"] != VENDOR_BASELINE_SCHEMA:
        raise _baseline_error(f"schema must be {VENDOR_BASELINE_SCHEMA!r}")
    vendor = _baseline_text(doc["vendor"], "vendor")
    version = _baseline_text(doc["version"], "version")
    source_url = _baseline_https_url(doc["sourceUrl"], "sourceUrl")
    source_sha256 = _baseline_hex64(doc["sourceSha256"], "sourceSha256")
    root = _baseline_relpath(doc["root"], "root")
    if "generator" in doc:
        _baseline_text(doc["generator"], "generator")
    raw_files = doc["files"]
    if not isinstance(raw_files, dict):
        raise _baseline_error("files must map each relative path under root to its sha256 and allowedRules")
    files: dict[str, VendorFile] = {}
    folded: set[str] = set()
    for number, (rel, entry) in enumerate(sorted(raw_files.items()), 1):
        where = f"files entry #{number}"
        _baseline_relpath(rel, f"{where} path")
        key = unicodedata.normalize("NFC", rel).casefold()
        if key in folded:
            raise _baseline_error(f"{where} path differs from another entry only by case")
        folded.add(key)
        entry = _baseline_keys(entry, where, VENDOR_FILE_KEYS)
        digest = _baseline_hex64(entry["sha256"], f"{where} sha256")
        rules = entry["allowedRules"]
        if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
            raise _baseline_error(f"{where} allowedRules must be a list of rule ids")
        for rule in rules:
            if rule in VENDOR_HARD_FAIL_RULES:
                raise _baseline_error(f"{where} allowedRules names {rule!r}, which a baseline can never exempt "
                                      f"({', '.join(sorted(VENDOR_HARD_FAIL_RULES))} always fail)")
            if rule not in RULES:
                raise _baseline_error(f"{where} allowedRules names an unknown rule")
        if len(set(rules)) != len(rules):
            raise _baseline_error(f"{where} allowedRules lists a rule twice")
        files[rel] = VendorFile(digest, frozenset(rules))
    return VendorBaseline(vendor, version, source_url, source_sha256, root, files,
                          hashlib.sha256(data).hexdigest())


def load_vendor_baseline(path: Path | str) -> VendorBaseline:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_VENDOR_BASELINE_BYTES + 1)
    except OSError as exc:
        raise _baseline_error(f"cannot read the file: {_os_reason(exc)}") from exc
    return parse_vendor_baseline(data)


def apply_vendor_baseline(report: ScanReport, baseline: VendorBaseline) -> VendorBaselineResult:
    """Downgrade the allowed findings of hash-matched stock files (nested archive members of a
    matched archive included) and add a vendor-baseline-mismatch finding for every listed file
    whose scanned bytes do not hash to the pinned digest. Needs the digests a payload walk records."""
    result = VendorBaselineResult(baseline)
    exempt: dict[str, VendorFile] = {}
    root = Path(report.root)
    for sub, entry in sorted(baseline.files.items()):
        rel = f"{baseline.root}/{sub}"
        digest = report.file_digests.get(rel)
        if digest is not None and digest == entry.sha256:
            exempt[rel] = entry
            result.matched.append(rel)
        elif digest is not None or os.path.lexists(root.joinpath(*rel.split("/"))):
            # Edited, replaced, a link, or not read: nothing in it is exempted.
            result.mismatched.append(rel)
            report.findings.append(Finding(rel, 0, 0, "vendor-baseline-mismatch",
                                           "listed in the vendor baseline, but its SHA-256 differs from the pinned "
                                           "digest; nothing in it is exempted", rel))
        else:
            result.missing.append(rel)
    kept: list[Finding] = []
    for finding in report.findings:
        # The owning physical file is carried apart from the display path; it is never recovered
        # by splitting the label at "!/", which a real folder name ending in "!" could forge.
        entry = exempt.get(finding.owner) if finding.owner is not None else None
        if entry is not None and finding.rule in entry.allowed_rules and finding.rule not in VENDOR_HARD_FAIL_RULES:
            result.downgraded[finding.rule] = result.downgraded.get(finding.rule, 0) + 1
        else:
            kept.append(finding)
    report.findings = kept
    report.vendor = result
    return result


def _check_source_inputs(source_sha256: str, source_url: str, vendor: str, version: str, root: str) -> str:
    expected = source_sha256.strip().lower()
    _baseline_hex64(expected, "--source-sha256")
    _baseline_https_url(source_url, "--source-url")
    _baseline_text(vendor, "--vendor")
    _baseline_text(version, "--vendor-version")
    _baseline_relpath(root, "--root")
    return expected


def generate_vendor_baseline(archive: Path, *, source_sha256: str, source_url: str, vendor: str, version: str,
                             root: str, config: ScanConfig) -> tuple[dict | None, list[Finding]]:
    """Build a baseline from the official source zip. The zip's SHA-256 is checked against
    source_sha256 before anything in it is opened; members are unpacked in memory within the
    nested-archive bounds and scanned exactly as a --payload walk scans them under root. Returns
    (baseline document, []) or (None, hard-fail findings) when a member hits a rule a baseline can
    never exempt. Members with no finding are left out, so they and any later edit to them get a
    full scan."""
    expected = _check_source_inputs(source_sha256, source_url, vendor, version, root)
    try:
        size = os.stat(archive).st_size
        if size > MAX_SOURCE_ARCHIVE_BYTES:
            raise ConfigError(f"source archive is {size} bytes, above the {MAX_SOURCE_ARCHIVE_BYTES}-byte limit")
        data = Path(archive).read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read the source archive: {_os_reason(exc)}") from exc
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise ConfigError(f"source archive SHA-256 is {actual}, not the expected --source-sha256 {expected}; "
                          "refusing to unpack it")
    report = ScanReport(root=root, source="payload")
    files: dict[str, dict] = {}
    hard: list[Finding] = []
    seen: set[str] = set()
    try:
        for name, is_dir, body, _ in _zip_members(data, _ArchiveBudget()):
            if is_dir:
                continue
            key = unicodedata.normalize("NFC", name).casefold()
            if key in seen:
                raise _ArchiveRefused("two members share one name")
            seen.add(key)
            label = f"{root}/{name}"
            findings, _ = scan_bytes(label, body, config)
            if is_archive_name(name):
                findings.extend(scan_archive(label, body, config, report))
            hard.extend(f for f in findings if f.rule in VENDOR_HARD_FAIL_RULES)
            rules = sorted({f.rule for f in findings} - VENDOR_HARD_FAIL_RULES)
            if rules:
                files[name] = {"sha256": hashlib.sha256(body).hexdigest(), "allowedRules": rules}
    except _ArchiveRefused as exc:
        raise ConfigError(f"source archive cannot be unpacked safely: {exc}") from exc
    if hard:
        return None, hard
    doc = {"schema": VENDOR_BASELINE_SCHEMA, "vendor": vendor, "version": version, "sourceUrl": source_url,
           "sourceSha256": expected, "root": root, "generator": f"{TOOL} {VERSION}", "files": files}
    parse_vendor_baseline(vendor_baseline_bytes(doc))  # the written file must load back
    return doc, []


def vendor_baseline_bytes(doc: Mapping[str, object]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=False) + "\n").encode("utf-8")


def _write_new_file(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    """Write through a temporary file beside path, then move it into place, so a half-written
    baseline never exists under the final name. Without overwrite an existing path (file, folder
    or symlink, even a dangling one) is refused, both up front and atomically at the final move."""
    exists = ConfigError(f"vendor baseline already exists: {path} (pass --force to overwrite)")
    if not overwrite and os.path.lexists(path):
        raise exists
    folder = path.parent if str(path.parent) else Path(".")
    temp = folder / f".{path.name}.{secrets.token_hex(6)}.tmp"
    try:
        with open(temp, "xb") as handle:
            handle.write(data)
        if overwrite:
            os.replace(temp, path)
        elif os.name == "nt":
            os.rename(temp, path)  # Windows rename refuses an existing destination.
        else:
            os.link(temp, path)  # POSIX link refuses an existing destination; rename would not.
            os.unlink(temp)
    except FileExistsError as exc:
        if os.path.lexists(temp):
            os.unlink(temp)
        raise exists from exc
    except OSError as exc:
        if os.path.lexists(temp):
            os.unlink(temp)
        raise ConfigError(f"cannot write the vendor baseline: {_os_reason(exc)}") from exc


# ---------------------------------------------------------------------------
# Self-test: adversarial fixtures assembled at runtime (no banned literal in this file).
# ---------------------------------------------------------------------------

def self_test_cases() -> list[tuple[str, str, str, frozenset[str]]]:
    """(label, relative path, content, expected rules). An empty rule set means "must be clean"."""
    bs = "\\"
    drive = "".join(["C", ":"])
    host_word = "p" + "o" + "wer" + "s" + "hell"
    ext = "." + "p" + "s1"
    corp_host = ".".join(["build01", "corp"])
    # Clearly synthetic identifiers (1111..., 2222, 4333, 8444, 5555...); never a real record id.
    uuid_value = "-".join(["11111111", "2222", "4333", "8444", "555555555555"])
    hex32 = uuid_value.replace("-", "")
    email = "@".join(["jane.doe", ".".join(["widgets-inc", "com"])])
    rules = frozenset
    return [
        ("drive path with backslashes", "notes.txt", drive + bs + "dev" + bs + "proj", rules({"dev-drive-path"})),
        ("drive path with forward slashes", "notes.txt", drive + "/dev/proj", rules({"dev-drive-path"})),
        ("drive path, JSON escaped", "a.json", '{"p": "' + drive + bs * 2 + "dev" + bs * 2 + 'x"}',
         rules({"dev-drive-path"})),
        ("drive path, percent-encoded", "a.txt", "%".join(["C", "3A", "5Cdev", "5Cproj"]), rules({"dev-drive-path"})),
        ("drive path, double percent-encoded", "a.txt", "%".join(["C", "253A", "255Cdev"]), rules({"dev-drive-path"})),
        ("drive path, unicode escapes", "a.js", "C:" + bs + "u005cdev" + bs + "u005cx", rules({"dev-drive-path"})),
        ("drive path, full-width", "a.txt", "C" + chr(0xFF1A) + chr(0xFF3C) + "dev" + chr(0xFF3C) + "x",
         rules({"dev-drive-path"})),
        ("file URI with drive", "a.txt", "file:///" + drive + "/dev/x", rules({"dev-drive-path"})),
        ("MSYS drive path", "a.sh", "cd /" + "c/dev/x", rules({"dev-drive-path"})),
        ("WSL drive mount", "a.sh", "cd /mnt/" + "d/work", rules({"dev-drive-path"})),
        ("UNC share", "a.cmd", "copy x " + bs * 2 + "buildbox" + bs + "drop", rules({"unc-path"})),
        ("UNC share escaped", "a.py", 'p = "' + bs * 4 + "buildbox" + bs * 2 + 'drop"', rules({"unc-path"})),
        ("SMB URL", "a.txt", "smb://" + "nas01/share", rules({"unc-path"})),
        ("home folder", "a.sh", "cp x /" + "home/alice/proj", rules({"user-home-path"})),
        ("internal host", "a.yml", "url: http://" + corp_host + ":8080/x", rules({"internal-hostname"})),
        ("tailnet host", "a.txt", "ssh " + ".".join(["gpu1", "tail1234", "ts", "net"]), rules({"internal-hostname"})),
        ("private IPv4", "a.txt", "host " + ".".join(["192", "168", "4", "20"]), rules({"private-ip"})),
        ("CGNAT IPv4", "a.txt", "peer " + ".".join(["100", "101", "7", "9"]), rules({"private-ip"})),
        ("UUID", "a.json", '{"id": "' + uuid_value + '"}', rules({"private-uuid"})),
        ("compact 32-hex id", "a.md", "page-" + hex32, rules({"private-uuid"})),
        ("e-mail address", "a.md", "contact " + email, rules({"email-address"})),
        ("private key block", "k.txt", "-" * 5 + "BEGIN OPENSSH " + "PRIVATE KEY" + "-" * 5, rules({"secret"})),
        ("GitHub token", "a.env", "X=" + "gh" + "p_" + "A1b2C3d4" * 5, rules({"secret"})),
        ("Anthropic key", "a.py", 'k = "' + "sk" + "-ant-" + "api03-" + "Zx9" * 12 + '"', rules({"secret"})),
        ("AWS key id", "a.ini", "id = " + "AKI" + "A" + "Q3EGRIBH7SNX2KWD", rules({"secret"})),
        ("URL credentials", "a.txt", "https://bot:" + "Q7f2" * 4 + "@git.example.org/x", rules({"secret"})),
        ("credential assignment", "a.env", "API_TOKEN=" + "a8F3k2L9q0Z7x6C5v4B1", rules({"secret"})),
        ("secret beside a placeholder word", "a.env", "API_TOKEN=" + "test_" + "a8F3k2L9q0Z7x6C5v4B1",
         rules({"secret"})),
        ("password containing a placeholder word", "a.py", 'password = "' + "Password" + "2024!" + '"',
         rules({"secret"})),
        ("URL password beside a placeholder word", "a.txt", "https://bot:" + "example" + "Q7f2" * 4
         + "@git.example.org/x", rules({"secret"})),
        ("clean: documented placeholders", "a.env", "\n".join(["API_TOKEN=" + "REPLACE" + "_IN_CI",
                                                               "PASSWORD=" + "change" + "me",
                                                               "CLIENT_SECRET=<your-client-secret>",
                                                               "AUTH_TOKEN=" + "x" * 16,
                                                               "SECRET_KEY=$HELEN_SECRET_KEY"]), rules()),
        ("script file", "tools/setup" + ext, "echo hi", rules({"banned-shell-file"})),
        ("scripting host in cmd", "a.cmd", host_word + " -NoProfile -Command x", rules({"banned-shell"})),
        ("caret obfuscation", "a.cmd", "^".join(host_word) + " -c x", rules({"banned-shell"})),
        ("quote obfuscation", "a.cmd", host_word[:3] + '"' + host_word[3:7] + '"' + host_word[7:] + " x",
         rules({"banned-shell"})),
        ("shell quoting", "a.sh", host_word[:2] + "''" + host_word[2:] + " -c x", rules({"banned-shell"})),
        ("zero-width split", "a.py", 'x = "' + host_word[:4] + "​" + host_word[4:] + '"', rules({"banned-shell"})),
        ("script reference", "a.yml", "run: ./install" + ext, rules({"banned-shell"})),
        ("doc mention without negation", "a.md", "Run " + host_word + " as admin.", rules({"banned-shell"})),
        ("doc negation with execution", "a.md", "Never run " + host_word + " -File x" + ext + " here.",
         rules({"banned-shell"})),
        ("clean: negative prose rule", "a.md", "Zero " + host_word + " files (`" + ext + "`) anywhere.", rules()),
        ("clean: env-var install root", "a.json", '{"root": "%LOCALAPPDATA%' + bs * 2 + "Helen" + bs * 2 + 'State"}',
         rules()),
        ("clean: system folder", "a.txt", drive + bs + "Program Files (x86)" + bs + "Inno Setup 6", rules()),
        ("clean: placeholders", "a.md", "Use https://example.com, " + "@".join(["noreply", "example.com"])
         + ", 127.0.0.1 and " + "-".join(["00000000", "0000", "0000", "0000", "000000000000"]), rules()),
        ("clean: dotted file names", "a.py", "x = threading.local()  # settings.local.json", rules()),
        ("clean: docker host alias", "a.yml", "extra_hosts: [" + ".".join(["host", "docker", "internal"]) + "]",
         rules()),
        ("clean: XDG state", "a.md", "${XDG_STATE_HOME:-$HOME/.local/state}/helen", rules()),
        ("clean: CI runner home", "a.yml", "path: /" + "home/runner/work", rules()),
        ("clean: SHA-256 digest", "a.txt", "f" * 31 + "e" + "0" * 32, rules()),
    ]


def run_self_test(stream=None) -> int:
    stream = stream or sys.stdout
    failures: list[str] = []
    cases = self_test_cases()
    for label, rel, content, expected in cases:
        got = {f.rule for f in scan_text(rel, content)}
        if got != set(expected):
            failures.append(f"{label}: expected {sorted(expected) or 'clean'}, got {sorted(got) or 'clean'}")
    term = "zebra" + "finch"
    deny_cases = [
        ("denylist plain term", "term", term, "a.md", "Built by Zebra-Finch Labs"),
        ("denylist squeezed term", "term", "zebra finch", "a.md", "zebra_finch-internal"),
        ("denylist percent-encoded", "term", term, "a.txt", "https://x.example/" + "%7A%65%62%72%61finch"),
        ("denylist word entry", "word", "zfl", "a.txt", "owner: ZFL team"),
        ("denylist regex entry", "re", r"zebra\W?finch", "a.txt", "ZEBRA FINCH"),
        ("denylist hashed entry", "sha256", hash_term("Zebra Finch"), "a.txt", "by zebra finch"),
    ]
    for label, kind, value, rel, content in deny_cases:
        entries = tuple(parse_denylist(f"{kind}:{value}", "self-test"))
        got = {f.rule for f in scan_text(rel, content, ScanConfig(entries))}
        if got != {"denylist"}:
            failures.append(f"{label}: expected ['denylist'], got {sorted(got) or 'clean'}")
    word_entries = tuple(parse_denylist("word:zfl", "self-test"))
    if scan_text("a.txt", "zflx and xzfl", ScanConfig(word_entries)):
        failures.append("denylist word entry: matched inside a longer word")
    workflow = "\n".join([
        "on: push", "jobs:", "  build:", "    runs-on: windows-latest", "    steps:",
        "      - uses: actions/checkout@v4", "      - run: echo hi",
    ])
    if {f.rule for f in scan_text(".github/workflows/ci.yml", workflow)} != {"ci-default-shell"}:
        failures.append("workflow without shell: expected ci-default-shell")
    fixed = workflow.replace("jobs:", "defaults:\n  run:\n    shell: bash\njobs:")
    if scan_text(".github/workflows/ci.yml", fixed):
        failures.append("workflow with bash default: expected clean")
    leak = "C" + ":" + "\\" + "dev" + "\\" + "proj"
    wide_cases = [
        ("UTF-16LE inside a text file", b"header: plain text\n" + leak.encode("utf-16-le") + b"\n"),
        ("UTF-16BE inside a text file", b"header: plain text\n" + leak.encode("utf-16-be") + b"\n"),
        ("UTF-16BE inside a binary file", b"\x00\x01\x02" + leak.encode("utf-16-be") + b"\xff\x00"),
        ("UTF-16LE after the sniffed prefix", b"a" * (BINARY_SNIFF_BYTES + 5) + leak.encode("utf-16-le")),
    ]
    for label, data in wide_cases:
        found, _ = scan_bytes("blob.dat", data, ScanConfig())
        if "dev-drive-path" not in {f.rule for f in found}:
            failures.append(f"{label}: expected dev-drive-path")
    total = len(cases) + len(deny_cases) + 3 + len(wide_cases)
    for line in failures:
        print(f"FAIL {line}", file=stream)
    print(f"self-test: {total - len(failures)}/{total} checks passed", file=stream)
    return EXIT_CLEAN if not failures else EXIT_ERROR


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # argparse would exit 2, which means "findings" here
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
    parser = _Parser(prog="privacy_leak_scan", description="Public privacy leak scanner (exit 0 clean, 2 findings).")
    parser.add_argument("paths", nargs="*",
                        help="Files or folders to scan (default: the whole tree). With --staged: git pathspecs.")
    parser.add_argument("--root", default=None, help="Tree to scan (default: this repository).")
    parser.add_argument("--no-git", action="store_true", help="Walk the folder instead of asking git for files.")
    parser.add_argument("--staged", "--git-index", dest="staged", action="store_true",
                        help="Scan the blobs in the git index (what the next commit holds), not the work tree.")
    parser.add_argument("--payload", metavar="DIR",
                        help="Scan every file under DIR: no git, no skipped folders (build outputs, release "
                             "payloads). Cannot be combined with --root, --staged or --no-git.")
    parser.add_argument("--denylist", action="append", default=[], metavar="FILE",
                        help="Private denylist file kept outside the repository (repeatable).")
    parser.add_argument("--no-default-denylist", action="store_true",
                        help="Ignore the per-user default denylist file.")
    parser.add_argument("--require-denylist", action="store_true",
                        help="Fail (exit 1) unless every supplied denylist source yields at least one rule.")
    parser.add_argument("--text-only", action="store_true", help="Skip strings inside binary files.")
    parser.add_argument("--show-matches", action="store_true",
                        help="Print matched text. Never use this in public CI logs.")
    parser.add_argument("--json", action="store_true", help="Print a JSON report.")
    parser.add_argument("--vendor-baseline", metavar="FILE",
                        help=f"With --payload: a {VENDOR_BASELINE_SCHEMA} file. Findings of the allowed rules in "
                             "stock files whose SHA-256 matches the pinned digest are downgraded and counted; "
                             "any other file is scanned in full.")
    parser.add_argument("--generate-vendor-baseline", metavar="OUT_FILE",
                        help=f"Write a {VENDOR_BASELINE_SCHEMA} file for --source-archive (needs --source-sha256, "
                             "--source-url, --vendor, --vendor-version and --root, which here names the payload "
                             "folder the archive unpacks into, such as runtime/python).")
    parser.add_argument("--source-archive", metavar="ZIP", help="With --generate-vendor-baseline: the official zip.")
    parser.add_argument("--source-sha256", metavar="HEX", help="Expected SHA-256 of --source-archive.")
    parser.add_argument("--source-url", metavar="URL", help="https URL the source archive was downloaded from.")
    parser.add_argument("--vendor", metavar="NAME", help="Vendor name recorded in the baseline.")
    parser.add_argument("--vendor-version", metavar="VER", help="Vendor version recorded in the baseline.")
    parser.add_argument("--force", action="store_true",
                        help="Allow --generate-vendor-baseline to overwrite an existing output file.")
    parser.add_argument("--self-test", action="store_true", help="Run the built-in adversarial self-test.")
    parser.add_argument("--hash-term", metavar="TERM", help="Print the sha256: denylist entry for TERM and exit.")
    parser.add_argument("--list-rules", action="store_true", help="Print rule ids and exit.")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return parser


_GENERATOR_OPTIONS = ("source_archive", "source_sha256", "source_url", "vendor", "vendor_version")


def _vendor_summary(result: VendorBaselineResult) -> str:
    b = result.baseline
    rules = ", ".join(f"{rule}={count}" for rule, count in sorted(result.downgraded.items())) or "none"
    return (f"{TOOL}: vendor baseline {b.vendor} {b.version} (baseline sha256 {b.sha256}): "
            f"{len(result.matched)} of {len(b.files)} listed file(s) hash-matched, {len(result.mismatched)} "
            f"mismatched, {len(result.missing)} absent; vendor_baseline_downgraded {result.downgraded_total} "
            f"finding(s): {rules}")


def _generate_main(args: argparse.Namespace) -> int:
    """--generate-vendor-baseline: exit 0 written, 2 a member hits a rule no baseline may exempt
    (nothing written), 1 usage, checksum or I/O error."""
    try:
        missing = [f"--{name.replace('_', '-')}" for name in (*_GENERATOR_OPTIONS, "root")
                   if getattr(args, name) is None]
        if missing:
            raise ConfigError(f"--generate-vendor-baseline needs {', '.join(missing)}")
        if args.paths or args.payload is not None or args.staged or args.no_git or args.vendor_baseline is not None:
            raise ConfigError("--generate-vendor-baseline cannot be combined with paths, --payload, --staged, "
                              "--no-git or --vendor-baseline")
        sources = load_denylist_sources(args.denylist, use_default=not args.no_default_denylist)
        if args.require_denylist:
            require_active_sources(sources)
        config = ScanConfig(tuple(entry for _, parsed in sources for entry in parsed), text_only=args.text_only)
        doc, hard = generate_vendor_baseline(Path(args.source_archive), source_sha256=args.source_sha256,
                                             source_url=args.source_url, vendor=args.vendor,
                                             version=args.vendor_version, root=args.root, config=config)
        if doc is None:
            shown = {} if args.show_matches else path_display_names((f.path for f in hard), config)
            for finding in hard:
                print(finding.render(args.show_matches, shown.get(finding.path)))
            print(f"{TOOL}: refused: {len(hard)} finding(s) in the source archive hit rules a vendor baseline can "
                  f"never exempt ({', '.join(sorted(VENDOR_HARD_FAIL_RULES))}); no baseline written")
            return EXIT_FINDINGS
        data = vendor_baseline_bytes(doc)
        _write_new_file(Path(args.generate_vendor_baseline), data, overwrite=args.force)
    except ConfigError as exc:
        print(f"{TOOL}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    listed = doc["files"]
    print(f"{TOOL}: wrote {VENDOR_BASELINE_SCHEMA} baseline (sha256 {hashlib.sha256(data).hexdigest()}) listing "
          f"{len(listed)} stock file(s) under {doc['root']}")
    return EXIT_CLEAN


def main(argv: Sequence[str] | None = None) -> int:
    _utf8_stdio()
    args = build_parser().parse_args(argv)
    if args.list_rules:
        for rule, text in RULES.items():
            print(f"{rule:18} {text}")
        return EXIT_CLEAN
    if args.hash_term is not None:
        try:
            print("sha256:" + hash_term(args.hash_term))
        except ConfigError as exc:
            print(f"{TOOL}: error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        return EXIT_CLEAN
    if args.self_test:
        return run_self_test()
    if args.generate_vendor_baseline is not None:
        return _generate_main(args)
    try:
        generator_only = [name for name in _GENERATOR_OPTIONS if getattr(args, name) is not None]
        if generator_only:
            raise ConfigError(f"--{generator_only[0].replace('_', '-')} goes with --generate-vendor-baseline")
        if args.force:
            raise ConfigError("--force goes with --generate-vendor-baseline")
        if args.payload is not None and (args.root is not None or args.staged or args.no_git):
            raise ConfigError("--payload cannot be combined with --root, --staged or --no-git")
        if args.staged and args.no_git:
            raise ConfigError("--staged reads the git index; it cannot be combined with --no-git")
        if args.vendor_baseline is not None and args.payload is None:
            raise ConfigError("--vendor-baseline applies only to a --payload scan")
        baseline = load_vendor_baseline(args.vendor_baseline) if args.vendor_baseline is not None else None
        sources = load_denylist_sources(args.denylist, use_default=not args.no_default_denylist)
        if args.require_denylist:
            require_active_sources(sources)
        entries = [entry for _, parsed in sources for entry in parsed]
        raw_root = args.payload if args.payload is not None else (args.root or str(REPO_ROOT))
        root = Path(raw_root).resolve()
        if not root.is_dir():
            raise ConfigError("payload is not a folder" if args.payload is not None else "root is not a folder")
        config = ScanConfig(tuple(entries), text_only=args.text_only)
        if args.staged:
            report = scan_index(root, args.paths, config=config)
        else:
            report = scan_tree(root, args.paths, use_git=not args.no_git, config=config,
                               payload=args.payload is not None, vendor_baseline=baseline)
        if report.files_scanned == 0 and not report.findings:
            raise ConfigError("no files were scanned; refusing to report a clean result for an empty listing "
                              "(for an ignored build folder use --payload DIR)")
    except ConfigError as exc:
        print(f"{TOOL}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    code = EXIT_FINDINGS if report.findings else EXIT_CLEAN
    shown = {} if args.show_matches else path_display_names((f.path for f in report.findings), config)
    if args.json:
        print(json.dumps({
            "tool": TOOL, "version": VERSION, "source": report.source, "files_scanned": report.files_scanned,
            "binary_files": report.binary_files, "dirs_scanned": report.dirs_scanned,
            "archive_members": report.archive_members,
            "denylist_entries": len(entries), "denylist_sources": len(sources),
            "vendor_baseline": report.vendor.as_dict() if report.vendor is not None else None,
            "vendor_baseline_downgraded": dict(sorted(report.vendor.downgraded.items())) if report.vendor else {},
            "findings": [f.as_dict(args.show_matches, shown.get(f.path)) for f in report.findings],
            "exit_code": code,
        }, indent=2, ensure_ascii=False))
        return code
    for finding in report.findings:
        print(finding.render(args.show_matches, shown.get(finding.path)))
    if report.vendor is not None:
        print(_vendor_summary(report.vendor))
    deny = f"denylist entries: {len(entries)}" if entries else "denylist entries: 0 (structural rules only)"
    files = {f.path for f in report.findings}
    what = f"scanned {report.files_scanned} {'index blob' if report.source == 'index' else 'file'}(s)"
    if report.dirs_scanned:
        what += f", {report.dirs_scanned} folder name(s)"
    if report.archive_members:
        what += f", {report.archive_members} archive member(s)"
    if report.findings:
        print(f"{TOOL}: {len(report.findings)} finding(s) in {len(files)} file(s); {what} "
              f"({report.binary_files} binary); {deny}")
    else:
        print(f"{TOOL}: clean; {what} ({report.binary_files} binary); {deny}")
    return code


if __name__ == "__main__":
    sys.exit(main())
