#!/usr/bin/env python3
"""Public privacy leak scanner for the Helen Suite Installer repository.

Standard library only. Run it in isolated mode from anywhere:

    python -I -B tools/privacy_leak_scan.py                 # scan this repository
    python -I -B tools/privacy_leak_scan.py --root DIR      # scan another tree
    python -I -B tools/privacy_leak_scan.py --self-test     # adversarial self-test

Every tracked file and every untracked file that git does not ignore is scanned, and so is each
file path. Outside a git work tree the scanner walks the directory instead.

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
``--hash-term`` prints one). Matches are redacted in the output by default so public CI logs never
repeat a leak; pass ``--show-matches`` on a private machine to see them.

Exit codes: 0 clean, 2 findings, 1 usage, configuration or runtime error.
"""
from __future__ import annotations

import argparse
import codecs
import hashlib
import html
import json
import math
import os
import re
import subprocess
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable, Iterator, Sequence

TOOL = "privacy-leak-scan"
VERSION = "1.0.0"
EXIT_CLEAN = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

MAX_SCAN_BYTES = 16 * 1024 * 1024
BINARY_SNIFF_BYTES = 8192
DECODE_ROUNDS = 4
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

    @property
    def fingerprint(self) -> str:
        digest = hashlib.sha256()
        digest.update(self.rule.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(self.match.encode("utf-8", "surrogatepass"))
        return digest.hexdigest()[:12]

    def location(self) -> str:
        if self.offset is not None:
            return f"{self.path}:@{self.offset}"
        return f"{self.path}:{self.line}:{self.column}"

    def render(self, show_match: bool) -> str:
        text = f"{self.location()}: [{self.rule}] {self.detail} (match {self.fingerprint}, {len(self.match)} chars)"
        if show_match:
            text += f" -> {self.match!r}"
        return text

    def as_dict(self, show_match: bool) -> dict:
        data = {"path": self.path, "line": self.line, "column": self.column, "rule": self.rule,
                "detail": self.detail, "fingerprint": self.fingerprint, "length": len(self.match)}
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
    findings: list[Finding] = field(default_factory=list)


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
_PLACEHOLDER_WORDS = ("example", "changeme", "change_me", "change-me", "replace", "placeholder", "dummy", "sample",
                      "fake", "test", "redacted", "xxxx", "****", "your", "none", "null", "secret_here",
                      "password", "passwd", "token")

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
    low = value.lower()
    if low[:1] in ("$", "%", "{", "<", "@", "*"):
        return True
    return any(word in low for word in _PLACEHOLDER_WORDS)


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

_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{6,}")
_UTF16_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")


def _decode_text(data: bytes) -> str | None:
    """Return text, or None when the bytes look binary."""
    if data.startswith(codecs.BOM_UTF8):
        return data[len(codecs.BOM_UTF8):].decode("utf-8", errors="replace")
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return data.decode("utf-32", errors="replace")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    sample = data[:BINARY_SNIFF_BYTES]
    if b"\x00" in sample:
        odd = sample[1::2]
        even = sample[0::2]
        if len(sample) >= 8 and odd.count(0) >= 0.95 * len(odd) and even.count(0) == 0:
            return data.decode("utf-16-le", errors="replace")
        return None
    return data.decode("utf-8", errors="replace")


def _binary_strings(data: bytes) -> Iterator[tuple[int, str]]:
    for m in _ASCII_RUN_RE.finditer(data):
        yield m.start(), m.group(0).decode("ascii")
    for m in _UTF16_RUN_RE.finditer(data):
        yield m.start(), m.group(0).decode("utf-16-le")


def scan_bytes(rel: str, data: bytes, config: ScanConfig) -> tuple[list[Finding], bool]:
    """Scan one file's bytes. Returns (findings, is_binary)."""
    findings = scan_path_name(rel, config)
    text = _decode_text(data)
    if text is None:
        if not config.text_only:
            for offset, chunk in _binary_strings(data):
                findings.extend(_scan_line(rel, 0, chunk, config, offset=offset))
        return findings, True
    for lineno, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):
        findings.extend(_scan_line(rel, lineno, line, config))
    findings.extend(_workflow_findings(rel, text))
    return findings, False


def scan_text(rel: str, text: str, config: ScanConfig | None = None) -> list[Finding]:
    findings, _ = scan_bytes(rel, text.encode("utf-8"), config or ScanConfig())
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


def _walk_listing(base: Path, root: Path) -> list[str]:
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__"))
        for name in sorted(filenames):
            full = Path(dirpath) / name
            try:
                found.append(full.relative_to(root).as_posix())
            except ValueError:
                found.append(full.as_posix())
    return found


def _resolve_targets(root: Path, paths: Sequence[str], use_git: bool) -> list[str]:
    if not paths:
        listing = _git_listing(root) if use_git else None
        return listing if listing is not None else _walk_listing(root, root)
    targets: list[str] = []
    for raw in paths:
        p = Path(raw)
        full = p if p.is_absolute() else root / p
        if full.is_dir():
            targets.extend(_walk_listing(full, root))
        elif os.path.lexists(full):
            try:
                targets.append(full.relative_to(root).as_posix())
            except ValueError:
                targets.append(full.as_posix())
        else:
            raise ConfigError(f"path does not exist: {raw}")
    return sorted(set(targets))


def scan_tree(root: Path, paths: Sequence[str] = (), *, use_git: bool = True,
              config: ScanConfig | None = None) -> ScanReport:
    config = config or ScanConfig()
    report = ScanReport(root=str(root))
    for rel in _resolve_targets(root, paths, use_git):
        full = Path(rel) if Path(rel).is_absolute() else root / rel
        if not os.path.lexists(full):
            continue  # deleted in the work tree but still in the index
        report.files_scanned += 1
        try:
            if os.path.islink(full):
                findings, is_binary = scan_bytes(rel, os.readlink(full).encode("utf-8", "surrogateescape"), config)
            else:
                size = full.stat().st_size
                if size > MAX_SCAN_BYTES:
                    report.findings.extend(scan_path_name(rel, config))
                    report.findings.append(Finding(rel, 0, 0, "unscannable",
                                                   f"file is {size} bytes, above the {MAX_SCAN_BYTES}-byte limit", rel))
                    continue
                findings, is_binary = scan_bytes(rel, full.read_bytes(), config)
        except OSError as exc:
            report.findings.append(Finding(rel, 0, 0, "unscannable", f"cannot read file: {exc.strerror or exc}", rel))
            continue
        report.binary_files += int(is_binary)
        report.findings.extend(findings)
    report.findings.sort(key=lambda f: (f.path.lower(), f.line, f.column, f.rule))
    return report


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


def load_denylist(files: Sequence[str] = (), *, use_env: bool = True,
                  use_default: bool = True) -> tuple[list[DenyEntry], int]:
    """Collect entries from every configured source. Returns (entries, number_of_sources)."""
    sources: list[tuple[str, str]] = []
    if use_env:
        inline = os.environ.get(DENYLIST_ENV, "")
        if inline.strip():
            sources.append(("environment", inline))
        env_files = [p for p in os.environ.get(DENYLIST_FILE_ENV, "").split(os.pathsep) if p.strip()]
    else:
        env_files = []
    file_list = [*env_files, *files]
    if use_default:
        default = default_denylist_path()
        if default is not None and default.is_file():
            file_list.append(str(default))
    for number, name in enumerate(file_list, 1):
        try:
            sources.append((f"file {number}", Path(name).read_text(encoding="utf-8-sig")))
        except OSError as exc:
            raise ConfigError(f"cannot read denylist file {number}: {exc.strerror or exc}") from exc
        except UnicodeDecodeError as exc:
            raise ConfigError(f"denylist file {number} is not UTF-8") from exc
    entries: list[DenyEntry] = []
    for label, text in sources:
        entries.extend(parse_denylist(text, label, start_index=len(entries) + 1))
    return entries, len(sources)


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
    uuid_value = "-".join(["1b4e28ba", "2fa1", "11d2", "883f", "0016d3cca427"])
    hex32 = "".join(["3ec35c13", "f4f38157", "96d9e1f7", "7a90c2ba"])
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
    total = len(cases) + len(deny_cases) + 3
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
    parser.add_argument("paths", nargs="*", help="Files or folders to scan (default: the whole tree).")
    parser.add_argument("--root", default=str(REPO_ROOT), help="Tree to scan (default: this repository).")
    parser.add_argument("--no-git", action="store_true", help="Walk the folder instead of asking git for files.")
    parser.add_argument("--denylist", action="append", default=[], metavar="FILE",
                        help="Private denylist file kept outside the repository (repeatable).")
    parser.add_argument("--no-default-denylist", action="store_true",
                        help="Ignore the per-user default denylist file.")
    parser.add_argument("--require-denylist", action="store_true",
                        help="Fail (exit 1) when no denylist entries were loaded.")
    parser.add_argument("--text-only", action="store_true", help="Skip strings inside binary files.")
    parser.add_argument("--show-matches", action="store_true",
                        help="Print matched text. Never use this in public CI logs.")
    parser.add_argument("--json", action="store_true", help="Print a JSON report.")
    parser.add_argument("--self-test", action="store_true", help="Run the built-in adversarial self-test.")
    parser.add_argument("--hash-term", metavar="TERM", help="Print the sha256: denylist entry for TERM and exit.")
    parser.add_argument("--list-rules", action="store_true", help="Print rule ids and exit.")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return parser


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
    try:
        entries, sources = load_denylist(args.denylist, use_default=not args.no_default_denylist)
        if args.require_denylist and not entries:
            raise ConfigError("--require-denylist was given but no denylist entries were loaded")
        root = Path(args.root).resolve()
        if not root.is_dir():
            raise ConfigError(f"root is not a folder: {args.root}")
        config = ScanConfig(tuple(entries), text_only=args.text_only)
        report = scan_tree(root, args.paths, use_git=not args.no_git, config=config)
    except ConfigError as exc:
        print(f"{TOOL}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    code = EXIT_FINDINGS if report.findings else EXIT_CLEAN
    if args.json:
        print(json.dumps({
            "tool": TOOL, "version": VERSION, "files_scanned": report.files_scanned,
            "binary_files": report.binary_files, "denylist_entries": len(entries), "denylist_sources": sources,
            "findings": [f.as_dict(args.show_matches) for f in report.findings], "exit_code": code,
        }, indent=2, ensure_ascii=False))
        return code
    for finding in report.findings:
        print(finding.render(args.show_matches))
    deny = f"denylist entries: {len(entries)}" if entries else "denylist entries: 0 (structural rules only)"
    files = {f.path for f in report.findings}
    if report.findings:
        print(f"{TOOL}: {len(report.findings)} finding(s) in {len(files)} file(s); scanned {report.files_scanned} "
              f"file(s) ({report.binary_files} binary); {deny}")
    else:
        print(f"{TOOL}: clean; scanned {report.files_scanned} file(s) ({report.binary_files} binary); {deny}")
    return code


if __name__ == "__main__":
    sys.exit(main())
