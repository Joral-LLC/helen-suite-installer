#!/usr/bin/env python3
"""Helen Suite signature acceptance: Windows catalog and Authenticode, fail closed.

Standard library only; Windows trust APIs (``WinVerifyTrust``, ``CryptCATAdmin*``) through
``ctypes``. A file or payload is accepted only when all of these hold:

1. ``WinVerifyTrust`` (``WINTRUST_ACTION_GENERIC_VERIFY_V2``) reports success with revocation
   checked for the whole chain. An offline or failed revocation check is inconclusive and refused.
2. The signing leaf certificate carries the code-signing EKU (1.3.6.1.5.5.7.3.3).
3. The SHA-256 of the leaf's SubjectPublicKeyInfo is one of the caller's publisher pins.
4. Independently of any timestamp, ``NotBefore <= now < NotAfter`` in UTC for the leaf. A valid
   timestamp never admits an expired signing certificate (reason ``signer_expired``).

For a payload folder, every regular file (the descriptor ``manifest.json`` included) must be a
member of the signed catalog, and a link, junction or other reparse point anywhere refuses it.

Command line (exit 0 accepted, 2 refused, 1 usage error)::

    python -I -B helen_trust.py verify-file --file Helen-Suite-Setup.exe --publisher-pin HEX [--json]
    python -I -B helen_trust.py verify-catalog --catalog payload.cat --root DIR --publisher-pin HEX [--json]
"""
from __future__ import annotations

import argparse
import calendar
import hashlib
import json
import os
import re
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

TOOL = "helen-trust"
VERSION = "0.1.0"
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_REFUSED = 2

DESCRIPTOR_NAME = "manifest.json"
CODE_SIGNING_EKU = bytes.fromhex("2b06010505070303")  # 1.3.6.1.5.5.7.3.3
_EKU_EXTENSION = bytes.fromhex("551d25")  # 2.5.29.37
_PIN_RE = re.compile(r"[0-9a-f]{64}")
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
MAX_CERT_BYTES = 64 * 1024

# WinVerifyTrust results that map to a stable refusal reason. Anything else is "untrusted".
_STATUS_CODES = {
    0x800B0100: "not_signed",          # TRUST_E_NOSIGNATURE
    0x800B0003: "not_signed",          # TRUST_E_SUBJECT_FORM_UNKNOWN
    0x800B0001: "not_signed",          # TRUST_E_PROVIDER_UNKNOWN
    0x80096010: "bad_digest",          # TRUST_E_BAD_DIGEST
    0x800B0101: "signer_expired",      # CERT_E_EXPIRED
    0x800B010C: "revoked",             # CERT_E_REVOKED
    0x800B010E: "revocation_inconclusive",  # CERT_E_REVOCATION_FAILURE
    0x80092013: "revocation_inconclusive",  # CRYPT_E_REVOCATION_OFFLINE
    0x80092012: "revocation_inconclusive",  # CRYPT_E_NO_REVOCATION_CHECK
    0x800B0109: "untrusted_chain",     # CERT_E_UNTRUSTEDROOT
    0x800B010A: "untrusted_chain",     # CERT_E_CHAINING
    0x800B0111: "untrusted_chain",     # TRUST_E_EXPLICIT_DISTRUST
    0x800B0110: "eku_missing",         # CERT_E_WRONG_USAGE
}


class TrustError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class TrustVerdict:
    accepted: bool
    code: str
    message: str
    publisher_pin: str | None = None
    not_after: int | None = None
    files: int = 0

    def as_report(self) -> dict[str, Any]:
        report: dict[str, Any] = {"accepted": self.accepted, "code": self.code, "message": self.message}
        if self.accepted:
            report.update({"publisherPin": self.publisher_pin, "files": self.files,
                           "signerNotAfter": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.not_after or 0))})
        return report


def refused(code: str, message: str) -> TrustVerdict:
    return TrustVerdict(False, code, message)


# ---------------------------------------------------------------------------
# X.509 leaf certificate (DER) fields the policy needs
# ---------------------------------------------------------------------------

def _tlv(data: bytes, pos: int) -> tuple[int, int, int]:
    if pos + 2 > len(data):
        raise TrustError("signer_unreadable", "certificate DER is truncated")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise TrustError("signer_unreadable", "certificate DER length is invalid")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise TrustError("signer_unreadable", "certificate DER runs past its end")
    return tag, pos, pos + length


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """(tag, value start, value end, element start) for each element inside a constructed value."""
    out = []
    pos = start
    while pos < end:
        tag, vs, ve = _tlv(data, pos)
        if ve > end:
            raise TrustError("signer_unreadable", "certificate DER element overruns its parent")
        out.append((tag, vs, ve, pos))
        pos = ve
    return out


def _parse_time(tag: int, raw: bytes) -> int:
    text = raw.decode("ascii", errors="strict")
    if tag == 0x17 and re.fullmatch(r"\d{12}Z", text):
        year = int(text[:2])
        year += 2000 if year < 50 else 1900
        rest = text[2:]
    elif tag == 0x18 and re.fullmatch(r"\d{14}Z", text):
        year = int(text[:4])
        rest = text[4:]
    else:
        raise TrustError("signer_unreadable", "certificate validity time is not UTCTime or GeneralizedTime in UTC")
    month, day, hour, minute, second = (int(rest[i:i + 2]) for i in range(0, 10, 2))
    seconds = calendar.timegm((year, month, day, hour, minute, second, 0, 1, 0))
    if time.gmtime(seconds)[:6] != (year, month, day, hour, minute, second):
        raise TrustError("signer_unreadable", "certificate validity time is not a real instant")
    return seconds


@dataclass(frozen=True)
class LeafCertificate:
    not_before: int
    not_after: int
    spki_sha256: str
    ekus: tuple[bytes, ...] | None  # None when the certificate has no EKU extension


def parse_leaf_certificate(der: bytes) -> LeafCertificate:
    if not isinstance(der, (bytes, bytearray)) or not der or len(der) > MAX_CERT_BYTES:
        raise TrustError("signer_unreadable", "signer certificate is missing or too large")
    der = bytes(der)
    tag, start, end = _tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise TrustError("signer_unreadable", "signer certificate is not one DER SEQUENCE")
    cert = _children(der, start, end)
    if len(cert) != 3 or cert[0][0] != 0x30:
        raise TrustError("signer_unreadable", "signer certificate has no TBSCertificate")
    tbs = _children(der, cert[0][1], cert[0][2])
    index = 1 if tbs and tbs[0][0] == 0xA0 else 0
    if len(tbs) < index + 6:
        raise TrustError("signer_unreadable", "TBSCertificate is incomplete")
    validity = tbs[index + 3]
    spki = tbs[index + 5]
    if validity[0] != 0x30 or spki[0] != 0x30:
        raise TrustError("signer_unreadable", "TBSCertificate validity or key is malformed")
    times = _children(der, validity[1], validity[2])
    if len(times) != 2:
        raise TrustError("signer_unreadable", "certificate validity must hold two times")
    not_before = _parse_time(times[0][0], der[times[0][1]:times[0][2]])
    not_after = _parse_time(times[1][0], der[times[1][1]:times[1][2]])
    spki_sha = hashlib.sha256(der[spki[3]:spki[2]]).hexdigest()
    ekus: tuple[bytes, ...] | None = None
    for tag, vs, ve, _ in tbs[index + 6:]:
        if tag != 0xA3:
            continue
        ext_seq = _children(der, vs, ve)
        if len(ext_seq) != 1 or ext_seq[0][0] != 0x30:
            raise TrustError("signer_unreadable", "certificate extensions are malformed")
        for etag, evs, eve, _ in _children(der, ext_seq[0][1], ext_seq[0][2]):
            fields = _children(der, evs, eve)
            if etag != 0x30 or not fields or fields[0][0] != 0x06:
                raise TrustError("signer_unreadable", "certificate extension is malformed")
            if der[fields[0][1]:fields[0][2]] != _EKU_EXTENSION:
                continue
            if ekus is not None:
                raise TrustError("signer_unreadable", "certificate has two EKU extensions")
            octet = fields[-1]
            if octet[0] != 0x04:
                raise TrustError("signer_unreadable", "EKU extension value is not an OCTET STRING")
            inner_tag, ivs, ive = _tlv(der, octet[1])
            if inner_tag != 0x30 or ive != octet[2]:
                raise TrustError("signer_unreadable", "EKU extension is not a SEQUENCE of OIDs")
            oids = _children(der, ivs, ive)
            if any(t != 0x06 for t, *_ in oids):
                raise TrustError("signer_unreadable", "EKU extension holds a non-OID value")
            ekus = tuple(der[s:e] for _, s, e, _ in oids)
    return LeafCertificate(not_before, not_after, spki_sha, ekus)


# ---------------------------------------------------------------------------
# Policy (pure; the Windows layer feeds it)
# ---------------------------------------------------------------------------

def normalize_pins(pins: Iterable[str]) -> frozenset[str]:
    out = set()
    for pin in pins:
        if not isinstance(pin, str) or not _PIN_RE.fullmatch(pin.lower()):
            raise TrustError("usage", "a publisher pin is the 64-hex SHA-256 of the signer's SubjectPublicKeyInfo")
        out.add(pin.lower())
    if not out:
        raise TrustError("usage", "at least one publisher pin is required")
    return frozenset(out)


def evaluate_signer(status: int, leaf_der: bytes | None, pins: frozenset[str], now: int) -> TrustVerdict:
    """Apply the acceptance policy to one WinVerifyTrust result and its signing leaf."""
    status &= 0xFFFFFFFF
    if status != 0:
        code = _STATUS_CODES.get(status, "untrusted")
        return refused(code, f"Windows trust verification failed (0x{status:08X}, {code})")
    try:
        leaf = parse_leaf_certificate(leaf_der or b"")
    except TrustError as exc:
        return refused(exc.code, str(exc))
    if now < leaf.not_before:
        return refused("signer_not_yet_valid", "the signing certificate is not valid yet (UTC)")
    if now >= leaf.not_after:
        return refused("signer_expired", "the signing certificate has expired (UTC); a timestamp does not admit it")
    if leaf.ekus is None or CODE_SIGNING_EKU not in leaf.ekus:
        return refused("eku_missing", "the signing certificate is not issued for code signing")
    if leaf.spki_sha256 not in pins:
        return refused("publisher_mismatch", "the signing certificate is not a pinned publisher")
    return TrustVerdict(True, "accepted", "signature accepted", publisher_pin=leaf.spki_sha256,
                        not_after=leaf.not_after, files=1)


# ---------------------------------------------------------------------------
# Windows trust layer
# ---------------------------------------------------------------------------

TrustResult = tuple[int, bytes | None]


class TrustProvider:
    """Base provider: no Windows trust APIs, so everything is refused."""

    def verify_file(self, path: Path) -> TrustResult:
        raise TrustError("trust_unavailable", "Windows trust verification is not available on this system")

    def verify_catalog_member(self, catalog: Path, member: Path) -> TrustResult:
        raise TrustError("trust_unavailable", "Windows trust verification is not available on this system")


if os.name == "nt":
    class _GUID(ctypes.Structure):
        _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort), ("Data3", ctypes.c_ushort),
                    ("Data4", ctypes.c_ubyte * 8)]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2, written in numeric form.
    _ACTION_VERIFY_V2 = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2,
                                                                               0x95, 0xEE))

    class _FileInfo(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR), ("hFile", wintypes.HANDLE),
                    ("pgKnownSubject", ctypes.c_void_p)]

    class _CatalogInfo(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("dwCatalogVersion", wintypes.DWORD),
                    ("pcwszCatalogFilePath", wintypes.LPCWSTR), ("pcwszMemberTag", wintypes.LPCWSTR),
                    ("pcwszMemberFilePath", wintypes.LPCWSTR), ("hMemberFile", wintypes.HANDLE),
                    ("pbCalculatedFileHash", ctypes.c_void_p), ("cbCalculatedFileHash", wintypes.DWORD),
                    ("pcCatalogContext", ctypes.c_void_p), ("hCatAdmin", wintypes.HANDLE)]

    class _WinTrustData(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pInfo", ctypes.c_void_p), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    class _ProviderCert(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pCert", ctypes.c_void_p)]

    class _CertContext(ctypes.Structure):
        _fields_ = [("dwCertEncodingType", wintypes.DWORD), ("pbCertEncoded", ctypes.c_void_p),
                    ("cbCertEncoded", wintypes.DWORD), ("pCertInfo", ctypes.c_void_p),
                    ("hCertStore", ctypes.c_void_p)]

    _WTD_UI_NONE = 2
    _WTD_REVOKE_WHOLECHAIN = 1
    _WTD_CHOICE_FILE = 1
    _WTD_CHOICE_CATALOG = 2
    _WTD_STATEACTION_VERIFY = 1
    _WTD_STATEACTION_CLOSE = 2
    _WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x80
    _WTD_LIFETIME_SIGNING_FLAG = 0x800
    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    def _wintrust() -> Any:
        lib = ctypes.WinDLL("wintrust", use_last_error=True)
        lib.WinVerifyTrust.argtypes = [wintypes.HANDLE, ctypes.POINTER(_GUID), ctypes.c_void_p]
        lib.WinVerifyTrust.restype = wintypes.LONG
        lib.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
        lib.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
        lib.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL,
                                                       wintypes.DWORD]
        lib.WTHelperGetProvSignerFromChain.restype = ctypes.c_void_p
        lib.WTHelperGetProvCertFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        lib.WTHelperGetProvCertFromChain.restype = ctypes.c_void_p
        lib.CryptCATAdminAcquireContext2.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p,
                                                     wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD]
        lib.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
        lib.CryptCATAdminCalcHashFromFileHandle2.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
                                                             ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                                             wintypes.DWORD]
        lib.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
        lib.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        lib.CryptCATAdminReleaseContext.restype = wintypes.BOOL
        return lib

    def _kernel32() -> Any:
        lib = ctypes.WinDLL("kernel32", use_last_error=True)
        lib.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        lib.CreateFileW.restype = wintypes.HANDLE
        lib.CloseHandle.argtypes = [wintypes.HANDLE]
        lib.CloseHandle.restype = wintypes.BOOL
        return lib


class WindowsTrustProvider(TrustProvider):
    def _run(self, union_choice: int, info: Any) -> TrustResult:
        lib = _wintrust()
        data = _WinTrustData()
        data.cbStruct = ctypes.sizeof(_WinTrustData)
        data.dwUIChoice = _WTD_UI_NONE
        data.fdwRevocationChecks = _WTD_REVOKE_WHOLECHAIN
        data.dwUnionChoice = union_choice
        data.pInfo = ctypes.cast(ctypes.pointer(info), ctypes.c_void_p)
        data.dwStateAction = _WTD_STATEACTION_VERIFY
        data.dwProvFlags = _WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | _WTD_LIFETIME_SIGNING_FLAG
        action = _GUID(_ACTION_VERIFY_V2.Data1, _ACTION_VERIFY_V2.Data2, _ACTION_VERIFY_V2.Data3,
                       _ACTION_VERIFY_V2.Data4)
        status = lib.WinVerifyTrust(_INVALID_HANDLE, ctypes.byref(action), ctypes.byref(data))
        leaf: bytes | None = None
        try:
            if data.hWVTStateData:
                prov = lib.WTHelperProvDataFromStateData(data.hWVTStateData)
                signer = lib.WTHelperGetProvSignerFromChain(prov, 0, False, 0) if prov else None
                cert = lib.WTHelperGetProvCertFromChain(signer, 0) if signer else None
                if cert:
                    context_ptr = _ProviderCert.from_address(cert).pCert
                    if context_ptr:
                        context = _CertContext.from_address(context_ptr)
                        if context.pbCertEncoded and 0 < context.cbCertEncoded <= MAX_CERT_BYTES:
                            leaf = ctypes.string_at(context.pbCertEncoded, context.cbCertEncoded)
        finally:
            data.dwStateAction = _WTD_STATEACTION_CLOSE
            lib.WinVerifyTrust(_INVALID_HANDLE, ctypes.byref(action), ctypes.byref(data))
        return int(status), leaf

    def verify_file(self, path: Path) -> TrustResult:
        if os.name != "nt":
            return super().verify_file(path)
        info = _FileInfo()
        info.cbStruct = ctypes.sizeof(_FileInfo)
        info.pcwszFilePath = str(path)
        return self._run(_WTD_CHOICE_FILE, info)

    def verify_catalog_member(self, catalog: Path, member: Path) -> TrustResult:
        if os.name != "nt":
            return super().verify_catalog_member(catalog, member)
        lib, kernel32 = _wintrust(), _kernel32()
        admin = wintypes.HANDLE()
        if not lib.CryptCATAdminAcquireContext2(ctypes.byref(admin), None, "SHA256", None, 0):
            raise TrustError("trust_unavailable", "CryptCATAdminAcquireContext2 failed")
        handle = kernel32.CreateFileW(str(member), 0x80000000, 0x1, None, 3, 0x80, None)
        if not handle or handle == _INVALID_HANDLE:
            lib.CryptCATAdminReleaseContext(admin, 0)
            raise TrustError("payload_unreadable", f"cannot open payload file {member.name}")
        try:
            size = wintypes.DWORD(0)
            lib.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ctypes.byref(size), None, 0)
            if not 0 < size.value <= 64:
                raise TrustError("payload_unreadable", f"cannot hash payload file {member.name}")
            digest = (ctypes.c_ubyte * size.value)()
            if not lib.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ctypes.byref(size), digest, 0):
                raise TrustError("payload_unreadable", f"cannot hash payload file {member.name}")
            tag = bytes(digest).hex().upper()
            info = _CatalogInfo()
            info.cbStruct = ctypes.sizeof(_CatalogInfo)
            info.pcwszCatalogFilePath = str(catalog)
            info.pcwszMemberTag = tag
            info.pcwszMemberFilePath = str(member)
            info.hMemberFile = handle
            info.pbCalculatedFileHash = ctypes.cast(digest, ctypes.c_void_p)
            info.cbCalculatedFileHash = size.value
            info.hCatAdmin = admin
            return self._run(_WTD_CHOICE_CATALOG, info)
        finally:
            kernel32.CloseHandle(handle)
            lib.CryptCATAdminReleaseContext(admin, 0)


def default_provider() -> TrustProvider:
    return WindowsTrustProvider() if os.name == "nt" else TrustProvider()


# ---------------------------------------------------------------------------
# Acceptance entry points
# ---------------------------------------------------------------------------

def _is_link(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE_POINT)


def _check_no_links(path: Path) -> None:
    current = Path(os.path.abspath(str(path)))
    for part in (current, *current.parents):
        if os.path.lexists(part) and _is_link(part):
            raise TrustError("link_refused", f"a link, junction or reparse point is on the way to {path.name}")


def _now(now: int | None) -> int:
    value = int(time.time()) if now is None else int(now)
    if value < 1735689600:  # 2025-01-01: an unset clock cannot judge certificate validity
        raise TrustError("clock_unavailable", "the system clock is unset or implausible")
    return value


def verify_authenticode(path: Path, pins: Iterable[str], *, now: int | None = None,
                        provider: TrustProvider | None = None) -> TrustVerdict:
    """Accept one Authenticode-signed file (the setup .exe)."""
    try:
        pinset = normalize_pins(pins)
        target = Path(os.path.abspath(str(path)))
        _check_no_links(target)
        if not target.is_file():
            raise TrustError("payload_unreadable", f"{target.name} is not a regular file")
        status, leaf = (provider or default_provider()).verify_file(target)
        return evaluate_signer(status, leaf, pinset, _now(now))
    except TrustError as exc:
        return refused(exc.code, str(exc))
    except Exception as exc:  # fail closed
        return refused("internal_error", f"signature check failed unexpectedly ({type(exc).__name__})")


def _payload_files(root: Path, catalog: Path) -> list[Path]:
    files: list[Path] = []
    catalog_key = os.path.normcase(os.path.abspath(str(catalog)))
    for current, dirs, names in os.walk(root, followlinks=False):
        for name in list(dirs):
            if _is_link(Path(current) / name):
                raise TrustError("link_refused", f"payload folder holds a link or junction: {name}")
        for name in names:
            full = Path(current) / name
            if _is_link(full):
                raise TrustError("link_refused", f"payload holds a link or reparse point: {name}")
            if os.path.normcase(os.path.abspath(str(full))) == catalog_key:
                continue
            if not stat.S_ISREG(os.lstat(full).st_mode):
                raise TrustError("payload_unreadable", f"payload entry is not a regular file: {name}")
            files.append(full)
    return sorted(files)


def verify_catalog_bundle(catalog: Path, root: Path, pins: Iterable[str], *, now: int | None = None,
                          provider: TrustProvider | None = None,
                          descriptor: str = DESCRIPTOR_NAME) -> TrustVerdict:
    """Accept a payload folder only when every file is a member of the signed catalog."""
    try:
        pinset = normalize_pins(pins)
        root = Path(os.path.abspath(str(root)))
        catalog = Path(os.path.abspath(str(catalog)))
        _check_no_links(root)
        _check_no_links(catalog)
        if not root.is_dir() or not catalog.is_file():
            raise TrustError("payload_unreadable", "the payload folder or the catalog file is missing")
        files = _payload_files(root, catalog)
        if not (root / descriptor).is_file():
            raise TrustError("descriptor_missing", f"the payload has no descriptor {descriptor}")
        trust = provider or default_provider()
        moment = _now(now)
        first: TrustVerdict | None = None
        for member in files:
            status, leaf = trust.verify_catalog_member(catalog, member)
            verdict = evaluate_signer(status, leaf, pinset, moment)
            if not verdict.accepted:
                rel = member.relative_to(root).as_posix()
                return refused(verdict.code, f"{rel}: {verdict.message}")
            if first is not None and verdict.publisher_pin != first.publisher_pin:
                return refused("publisher_mismatch", "payload files are signed by different publishers")
            first = first or verdict
        assert first is not None  # files holds at least the descriptor
        return TrustVerdict(True, "accepted", "catalog accepted", publisher_pin=first.publisher_pin,
                            not_after=first.not_after, files=len(files))
    except TrustError as exc:
        return refused(exc.code, str(exc))
    except Exception as exc:  # fail closed
        return refused("internal_error", f"catalog check failed unexpectedly ({type(exc).__name__})")


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_ERROR)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog=TOOL, description="Helen signature acceptance (exit 0 accepted, 2 refused, 1 usage).")
    sub = parser.add_subparsers(dest="command", required=True)
    one = sub.add_parser("verify-file", help="Accept one Authenticode-signed file.")
    one.add_argument("--file", required=True)
    cat = sub.add_parser("verify-catalog", help="Accept a payload folder against its signed catalog.")
    cat.add_argument("--catalog", required=True)
    cat.add_argument("--root", required=True)
    cat.add_argument("--descriptor", default=DESCRIPTOR_NAME)
    for p in (one, cat):
        p.add_argument("--publisher-pin", action="append", required=True, metavar="HEX",
                       help="SHA-256 of the signer's SubjectPublicKeyInfo; repeat for several.")
        p.add_argument("--json", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None, *, provider: TrustProvider | None = None,
         now: Callable[[], int] | None = None) -> int:
    args = build_parser().parse_args(argv)
    moment = now() if now is not None else None
    if args.command == "verify-file":
        verdict = verify_authenticode(Path(args.file), args.publisher_pin, now=moment, provider=provider)
    else:
        verdict = verify_catalog_bundle(Path(args.catalog), Path(args.root), args.publisher_pin, now=moment,
                                        provider=provider, descriptor=args.descriptor)
    if args.json:
        print(json.dumps(verdict.as_report(), indent=2))
    else:
        print(f"[Helen] {'ACCEPTED' if verdict.accepted else 'REFUSED (' + verdict.code + ')'}: {verdict.message}",
              file=sys.stdout if verdict.accepted else sys.stderr)
    if verdict.accepted:
        return EXIT_OK
    return EXIT_ERROR if verdict.code == "usage" else EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
