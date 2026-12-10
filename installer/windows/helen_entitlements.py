#!/usr/bin/env python3
"""Helen Suite private-access permission boundary (``helen.entitlements/1``).

Decides, fail closed, whether the Windows user running this process may use private
organization access (capability ``org-access``). Standard library only; on Windows the RSA
signature is checked by CNG (``BCryptVerifySignature``) through ``ctypes``. Every path that is not
a complete, verified grant for the current user is a denial: there is no stale cache, no fallback
from a failed remote check to the static pilot list, and no exception that leaks out as "allowed".

Wire format (closed: unknown fields, duplicate keys at any depth, invalid UTF-8, byte order marks,
data after the JSON value and documents over 64 KiB are refused)::

    Envelope = {"kid": <SHA-256 hex of the signer's DER SubjectPublicKeyInfo>,
                "payload": <base64url, no padding, of the exact Claims bytes>,
                "signature": <base64url, no padding, of a 384-byte RSA signature>}
    Claims   = {"schema": "helen.entitlements/1", "audience": "helen-suite-g4",
                "mode": "remote" | "g5a-static",
                "issued_at": "YYYY-MM-DDTHH:MM:SSZ", "expires_at": "YYYY-MM-DDTHH:MM:SSZ",
                "nonce": <base64url of 32 bytes> | null,
                "grants": [{"subject": <canonical SID>, "capabilities": ["org-access"]}, ...]}

The signature is RSA-3072 (exponent 65537) PKCS#1 v1.5 with SHA-256 over
``b"helen.entitlements/1\\x00" + payload_bytes``.

Trust roots come only from the machine enrollment (``helen.entitlements-enrollment/1``), read from
``HKLM\\SOFTWARE\\Policies\\Helen\\Suite`` value ``EntitlementsEnrollment`` (REG_SZ JSON). That key
is writable by administrators only, so neither a user nor an Org Pack can nominate a signer.
The enrollment selects exactly one mode:

- ``remote``: HTTPS GET to the enrolled endpoint (TLS chain and host name verified, no redirects,
  5 second total deadline, fresh 32-byte ``X-Helen-Nonce`` that the signed claims must echo,
  HTTP 200, exactly one grant, maximum lifetime 15 minutes).
- ``g5a-static``: the ``entitlements.json`` carried in an Org Pack whose SHA-256 and signer kid the
  enrollment pins; ``nonce`` must be null, the grants must be exactly the two enrolled user SIDs,
  each with ``["org-access"]``, and the maximum lifetime is 24 hours.

Every user SID (grant subjects, enrolled subjects and the requesting ``TokenUser``) must be a
canonical account SID with exactly five sub-authorities (``S-1-5-21-a-b-c-rid`` or the Entra ID
form ``S-1-12-1-a-b-c-d``); well-known and service SIDs never match. In ``remote`` mode every
nonce comes from a single-use ledger: it is issued once, must be echoed exactly, and is consumed by
the first authorization that presents it.

Encrypted Org Pack (``helen.orgpack.enc/1``, file suffix ``.hope``), read by ``open_hope``::

    "HOPE1\\0" | header length (4 bytes, big-endian) | header (strict JSON) | ciphertext | GCM tag (16)
    header = {"schema": "helen.orgpack.enc/1", "alg": "RSA-OAEP-256+A256GCM",
              "recipient_kid": <hex64>, "wrapped_key": <b64url, 384 bytes>, "nonce": <b64url, 12 bytes>}

The whole file's SHA-256 is checked against the trusted pin before a single byte is parsed. The
AES-256 key is unwrapped with RSA-OAEP-SHA-256 inside the per-user Microsoft Software Key Storage
Provider by the enrolled user's own key, which must be non-exportable and decrypt-only (checked on
every open). AES-256-GCM authenticates the magic, length and header as AAD. The plaintext is a ZIP
holding exactly ``entitlements.json`` and ``org-pack.json`` (``helen.orgpack/1``); its SHA-256 is
what the machine enrollment pins.

Command line (exit 0 allowed, 2 denied, 1 usage error)::

    python -I -B helen_entitlements.py check [--pack ORG_PACK.zip --pack-sha256 HEX] [--json]
    python -I -B helen_entitlements.py check --pack ORG_PACK.hope --pack-sha256 HEX --key-name NAME [--json]
"""
from __future__ import annotations

import argparse
import base64
import calendar
import hashlib
import hmac
import http.client
import io
import json
import math
import os
import re
import secrets
import socket
import ssl
import stat
import struct
import sys
import threading
import time
import zipfile
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

TOOL = "helen-entitlements"
VERSION = "0.1.0"
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_DENIED = 2

SCHEMA = "helen.entitlements/1"
ENROLLMENT_SCHEMA = "helen.entitlements-enrollment/1"
AUDIENCE = "helen-suite-g4"
SIGNING_DOMAIN = SCHEMA.encode("ascii") + b"\x00"
MAX_DOCUMENT_BYTES = 64 * 1024
RSA_MODULUS_BITS = 3072
RSA_SIGNATURE_BYTES = 384
RSA_EXPONENT = 65537
NONCE_BYTES = 32
CAPABILITY_ORG_ACCESS = "org-access"
KNOWN_CAPABILITIES = frozenset({CAPABILITY_ORG_ACCESS})
MODE_REMOTE = "remote"
MODE_STATIC = "g5a-static"
MODES = (MODE_REMOTE, MODE_STATIC)
MAX_LIFETIME_SECONDS = {MODE_REMOTE: 15 * 60, MODE_STATIC: 24 * 60 * 60}
STATIC_SUBJECT_COUNT = 2
REMOTE_DEADLINE_SECONDS = 5.0
ENTITLEMENTS_FILENAME = "entitlements.json"
NONCE_HEADER = "X-Helen-Nonce"
ENROLLMENT_REG_PATH = "SOFTWARE\\Policies\\Helen\\Suite"
ENROLLMENT_REG_VALUE = "EntitlementsEnrollment"
MAX_PACK_BYTES = 64 * 1024 * 1024
# A wall clock before this instant cannot be right for a G4 build; treat it as unavailable.
MIN_PLAUSIBLE_EPOCH = 1735689600  # 2025-01-01T00:00:00Z
CLOCK_ROLLBACK_TOLERANCE_SECONDS = 2.0
USER_SID_SUBAUTHORITIES = 5
MAX_ISSUED_NONCES = 1024

# Encrypted Org Pack (helen.orgpack.enc/1), byte-compatible with the StagingControl builder.
ORGPACK_SCHEMA = "helen.orgpack/1"
HOPE_SCHEMA = "helen.orgpack.enc/1"
HOPE_ALG = "RSA-OAEP-256+A256GCM"
HOPE_MAGIC = b"HOPE1\x00"
HOPE_SUFFIX = ".hope"
MAX_HOPE_HEADER = 4096
MAX_HOPE_PLAINTEXT = 256 * 1024
MAX_HOPE_BYTES = MAX_HOPE_PLAINTEXT + MAX_HOPE_HEADER + 64
HOPE_CEK_BYTES = 32
HOPE_IV_BYTES = 12
HOPE_TAG_BYTES = 16
ORGPACK_MANIFEST = "org-pack.json"
ORGPACK_MEMBERS = (ENTITLEMENTS_FILENAME, ORGPACK_MANIFEST)  # sorted
MAX_ORGPACK_MEMBER_BYTES = 64 * 1024
# NCRYPT_EXPORT_POLICY_PROPERTY must be 0; NCRYPT_KEY_USAGE_PROPERTY must be exactly ALLOW_DECRYPT.
NCRYPT_ALLOW_DECRYPT_FLAG = 0x1

_ENVELOPE_KEYS = frozenset({"kid", "payload", "signature"})
_CLAIM_KEYS = frozenset({"schema", "audience", "mode", "issued_at", "expires_at", "nonce", "grants"})
_GRANT_KEYS = frozenset({"subject", "capabilities"})
_ENROLLMENT_KEYS = frozenset({"schema", "audience", "mode", "keys"})
_ENROLLMENT_KEY_KEYS = frozenset({"kid", "purpose", "spki"})
_REMOTE_BLOCK_KEYS = frozenset({"endpoint"})
_STATIC_BLOCK_KEYS = frozenset({"signerKid", "packSha256", "subjects"})

_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")
_TIMESTAMP_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z")
# Canonical SID text: revision 1, an identifier authority, 1 to 15 sub-authorities, decimal
# numbers without leading zeros. The Windows round trip below is the final word.
_SID_RE = re.compile(r"S-1-(0|[1-9][0-9]{0,14})(-(0|[1-9][0-9]{0,9})){1,15}")
# A user account SID: the domain/local form S-1-5-21-a-b-c-rid or the Entra ID form S-1-12-1-a-b-c-d,
# five sub-authorities in both.
_USER_SID_RE = re.compile(r"S-1-(5-21|12-1)(-(0|[1-9][0-9]{0,9})){4}")
_ORG_ID_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_HOPE_HEADER_KEYS = frozenset({"schema", "alg", "recipient_kid", "wrapped_key", "nonce"})
_ORGPACK_KEYS = frozenset({"schema", "org_id", "mode", "entitlements", "signer_kid", "created_at"})
_ORGPACK_ENTITLEMENT_KEYS = frozenset({"file", "sha256"})
_CAPABILITY_RE = re.compile(r"[a-z][a-z0-9-]{0,63}")
_RSA_OID = bytes.fromhex("2a864886f70d010101")  # 1.2.840.113549.1.1.1 rsaEncryption
_BOMS = (b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")


# ---------------------------------------------------------------------------
# Errors and decisions
# ---------------------------------------------------------------------------

class EntitlementError(Exception):
    """A denial. ``code`` is a stable machine-readable reason."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Decision:
    """The outcome of one authorization. ``allowed`` is False unless every check passed."""

    allowed: bool
    code: str
    message: str
    mode: str | None = None
    subject: str | None = None
    kid: str | None = None
    issued_at: int | None = None
    expires_at: int | None = None
    clock: "TrustedClock | None" = field(default=None, repr=False, compare=False)

    def recheck(self, clock: "TrustedClock | None" = None) -> "Decision":
        """Re-evaluate the time window right before a protected operation."""
        if not self.allowed:
            return self
        check_clock = clock or self.clock
        try:
            if check_clock is None or self.issued_at is None or self.expires_at is None:
                raise EntitlementError("internal_error", "authorization has no clock or time window")
            now = check_clock.now()
            _check_window(self.issued_at, self.expires_at, now)
        except EntitlementError as exc:
            return deny(exc.code, str(exc))
        return self

    def as_report(self) -> dict[str, Any]:
        report: dict[str, Any] = {"allowed": self.allowed, "code": self.code, "message": self.message}
        if self.allowed:
            report.update({"mode": self.mode, "kid": self.kid, "issuedAt": _format_timestamp(self.issued_at),
                           "expiresAt": _format_timestamp(self.expires_at)})
        return report


def deny(code: str, message: str) -> Decision:
    return Decision(False, code, message)


# ---------------------------------------------------------------------------
# Strict JSON, base64url, timestamps
# ---------------------------------------------------------------------------

def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _reject_number(text: str) -> Any:
    raise ValueError(f"numbers are not part of this format ({text!r})")


def _check_strings(value: Any) -> None:
    """Refuse lone surrogates (valid JSON escapes that are not valid Unicode text)."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            item.encode("utf-8")
        elif isinstance(item, dict):
            for key, sub in item.items():
                key.encode("utf-8")
                stack.append(sub)
        elif isinstance(item, list):
            stack.extend(item)


def strict_json_object(data: Any, label: str, code: str, *, allow_final_newline: bool = False) -> dict[str, Any]:
    """Parse exactly one JSON object from bytes, refusing everything the closed format forbids."""
    if not isinstance(data, (bytes, bytearray)):
        raise EntitlementError(code, f"{label} must be bytes")
    raw = bytes(data)
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise EntitlementError(code, f"{label} is larger than {MAX_DOCUMENT_BYTES} bytes")
    if raw.startswith(_BOMS):
        raise EntitlementError(code, f"{label} starts with a byte order mark")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise EntitlementError(code, f"{label} is not valid UTF-8 ({exc.reason})") from exc
    if allow_final_newline:
        if text.endswith("\r\n"):
            text = text[:-2]
        elif text.endswith("\n"):
            text = text[:-1]
    decoder = json.JSONDecoder(object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_number,
                               parse_float=_reject_number, parse_int=_reject_number)
    try:
        value, end = decoder.raw_decode(text, 0)
        _check_strings(value)
    except (ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise EntitlementError(code, f"{label} is not strict JSON ({exc})") from exc
    if end != len(text):
        raise EntitlementError(code, f"{label} has data after the JSON value")
    if not isinstance(value, dict):
        raise EntitlementError(code, f"{label} must be a JSON object")
    return value


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(value: Any, label: str, code: str) -> bytes:
    """Decode canonical unpadded base64url; any other spelling of the same bytes is refused."""
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value) or len(value) % 4 == 1:
        raise EntitlementError(code, f"{label} must be unpadded base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64url_encode(raw) != value:
        raise EntitlementError(code, f"{label} is not canonical base64url")
    return raw


def parse_timestamp(value: Any, label: str, code: str = "claims_invalid") -> int:
    """``YYYY-MM-DDTHH:MM:SSZ`` in UTC to whole seconds since the epoch."""
    if not isinstance(value, str):
        raise EntitlementError(code, f"{label} must be a UTC timestamp string")
    match = _TIMESTAMP_RE.fullmatch(value)
    if not match:
        raise EntitlementError(code, f"{label} must look like YYYY-MM-DDTHH:MM:SSZ")
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    try:
        parsed = time.struct_time((year, month, day, hour, minute, second, 0, 1, 0))
        seconds = calendar.timegm(parsed)
        if time.gmtime(seconds)[:6] != (year, month, day, hour, minute, second):
            raise ValueError("not a real calendar instant")
    except (ValueError, OverflowError) as exc:
        raise EntitlementError(code, f"{label} is not a valid UTC instant") from exc
    return seconds


def _format_timestamp(seconds: int | None) -> str | None:
    if seconds is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def _exact_keys(obj: Mapping[str, Any], keys: frozenset[str], label: str, code: str) -> None:
    present = set(obj)
    unknown = sorted(present - keys)
    missing = sorted(keys - present)
    if unknown:
        raise EntitlementError(code, f"{label} has unknown field(s) {unknown}")
    if missing:
        raise EntitlementError(code, f"{label} is missing field(s) {missing}")


def _hex64(value: Any, label: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise EntitlementError(code, f"{label} must be 64 lower-case hexadecimal characters")
    return value


# ---------------------------------------------------------------------------
# RSA public keys (strict DER SubjectPublicKeyInfo)
# ---------------------------------------------------------------------------

def _der_read(data: bytes, pos: int, code: str) -> tuple[int, int, int]:
    """Read one DER TLV at pos: (tag, value start, value end). Definite, minimal lengths only."""
    if pos + 2 > len(data):
        raise EntitlementError(code, "DER data is truncated")
    tag = data[pos]
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise EntitlementError(code, "DER length is indefinite or too long")
        length = int.from_bytes(data[pos:pos + count], "big")
        if data[pos] == 0 or length < 0x80:
            raise EntitlementError(code, "DER length is not minimally encoded")
        pos += count
    end = pos + length
    if end > len(data):
        raise EntitlementError(code, "DER value runs past the end of the data")
    return tag, pos, end


def _der_positive_integer(data: bytes, start: int, end: int, code: str) -> int:
    body = data[start:end]
    if not body or body[0] & 0x80:
        raise EntitlementError(code, "DER INTEGER is empty or negative")
    if len(body) > 1 and body[0] == 0 and not body[1] & 0x80:
        raise EntitlementError(code, "DER INTEGER is not minimally encoded")
    return int.from_bytes(body, "big")


def parse_rsa_spki(der: bytes, code: str = "key_invalid") -> tuple[int, int]:
    """Return (modulus, exponent) of an rsaEncryption SubjectPublicKeyInfo, RSA-3072 / 65537 only."""
    tag, start, end = _der_read(der, 0, code)
    if tag != 0x30 or end != len(der):
        raise EntitlementError(code, "SubjectPublicKeyInfo must be exactly one DER SEQUENCE")
    tag, alg_start, alg_end = _der_read(der, start, code)
    if tag != 0x30:
        raise EntitlementError(code, "SubjectPublicKeyInfo has no AlgorithmIdentifier")
    tag, oid_start, oid_end = _der_read(der, alg_start, code)
    if tag != 0x06 or der[oid_start:oid_end] != _RSA_OID:
        raise EntitlementError(code, "public key algorithm is not rsaEncryption")
    tag, null_start, null_end = _der_read(der, oid_end, code)
    if tag != 0x05 or null_start != null_end or null_end != alg_end:
        raise EntitlementError(code, "rsaEncryption parameters must be exactly NULL")
    tag, bits_start, bits_end = _der_read(der, alg_end, code)
    if tag != 0x03 or bits_end != end or bits_start >= bits_end or der[bits_start] != 0:
        raise EntitlementError(code, "subjectPublicKey must be a BIT STRING with no unused bits")
    key = der[bits_start + 1:bits_end]
    tag, seq_start, seq_end = _der_read(key, 0, code)
    if tag != 0x30 or seq_end != len(key):
        raise EntitlementError(code, "RSAPublicKey must be exactly one DER SEQUENCE")
    tag, n_start, n_end = _der_read(key, seq_start, code)
    if tag != 0x02:
        raise EntitlementError(code, "RSAPublicKey modulus is not an INTEGER")
    modulus = _der_positive_integer(key, n_start, n_end, code)
    tag, e_start, e_end = _der_read(key, n_end, code)
    if tag != 0x02 or e_end != seq_end:
        raise EntitlementError(code, "RSAPublicKey exponent is not the last INTEGER")
    exponent = _der_positive_integer(key, e_start, e_end, code)
    if modulus.bit_length() != RSA_MODULUS_BITS:
        raise EntitlementError(code, f"RSA modulus must be {RSA_MODULUS_BITS} bits, not {modulus.bit_length()}")
    if exponent != RSA_EXPONENT:
        raise EntitlementError(code, f"RSA public exponent must be {RSA_EXPONENT}")
    return modulus, exponent


def _der_encode(tag: int, body: bytes) -> bytes:
    length = len(body)
    if length < 0x80:
        return bytes([tag, length]) + body
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def encode_rsa_spki(modulus: int, exponent: int) -> bytes:
    """DER SubjectPublicKeyInfo (rsaEncryption, NULL parameters) for an RSA public key."""
    def integer(value: int) -> bytes:
        return _der_encode(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))
    algorithm = _der_encode(0x30, _der_encode(0x06, _RSA_OID) + _der_encode(0x05, b""))
    key = _der_encode(0x30, integer(modulus) + integer(exponent))
    return _der_encode(0x30, algorithm + _der_encode(0x03, b"\x00" + key))


@dataclass(frozen=True)
class PinnedKey:
    kid: str
    purpose: str
    modulus: int
    exponent: int


# ---------------------------------------------------------------------------
# Platform: Windows identity, SID conversion, CNG and the machine enrollment
# ---------------------------------------------------------------------------

class Platform:
    """Everything that touches the operating system. The base class denies everything."""

    def current_user_sid(self) -> bytes:
        raise EntitlementError("identity_unavailable", "Windows token identity is not available on this system")

    def sid_to_bytes(self, sid: str) -> bytes:
        raise EntitlementError("identity_unavailable", "Windows SID conversion is not available on this system")

    def sid_to_string(self, sid: bytes) -> str:
        raise EntitlementError("identity_unavailable", "Windows SID conversion is not available on this system")

    def read_enrollment(self) -> bytes | None:
        return None

    def rsa_verify(self, modulus: int, exponent: int, digest: bytes, signature: bytes) -> bool:
        raise EntitlementError("crypto_unavailable", "Windows CNG is not available on this system")

    def open_recipient_key(self, key_name: str) -> "RecipientKey":
        raise EntitlementError("crypto_unavailable", "the Windows key storage provider is not available")

    def aes_gcm_decrypt(self, key: bytes, iv: bytes, ciphertext: bytes, aad: bytes, tag: bytes) -> bytes:
        raise EntitlementError("crypto_unavailable", "Windows CNG is not available on this system")


class RecipientKey:
    """A per-user private key held by a key storage provider. Private bytes never leave it.
    The base class denies everything, like ``Platform``: a key with no provider behind it can
    neither report its policy nor decrypt, so ``open_hope`` refuses it."""

    def public_spki(self) -> bytes:
        raise EntitlementError("crypto_unavailable", "the Org Pack key has no key storage provider")

    def export_policy(self) -> int:
        raise EntitlementError("key_policy", "the Org Pack key's export policy cannot be read")

    def key_usage(self) -> int:
        raise EntitlementError("key_policy", "the Org Pack key's usage cannot be read")

    def decrypt_oaep_sha256(self, data: bytes) -> bytes:
        raise EntitlementError("crypto_unavailable", "the Org Pack key has no key storage provider")

    def close(self) -> None:
        return None


if os.name == "nt":
    _NTSTATUS = ctypes.c_long
    _STATUS_INVALID_SIGNATURE = 0xC000A000
    _BCRYPT_RSAPUBLIC_MAGIC = 0x31415352
    _BCRYPT_PAD_PKCS1 = 0x2
    _TOKEN_QUERY = 0x0008
    _TOKEN_USER_CLASS = 1
    _ERROR_NO_TOKEN = 1008
    _ERROR_INSUFFICIENT_BUFFER = 122

    class _PaddingInfo(ctypes.Structure):
        _fields_ = [("pszAlgId", wintypes.LPCWSTR)]

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    _STATUS_AUTH_TAG_MISMATCH = 0xC000A002
    _BCRYPT_PAD_OAEP = 0x4
    _NCRYPT_SILENT_FLAG = 0x40
    _MS_SOFTWARE_KSP = "Microsoft Software Key Storage Provider"
    _NHANDLE = ctypes.c_size_t  # NCRYPT_HANDLE is ULONG_PTR

    class _OaepPaddingInfo(ctypes.Structure):
        _fields_ = [("pszAlgId", wintypes.LPCWSTR), ("pbLabel", ctypes.c_void_p), ("cbLabel", wintypes.ULONG)]

    class _AuthCipherInfo(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.ULONG), ("dwInfoVersion", wintypes.ULONG),
                    ("pbNonce", ctypes.c_void_p), ("cbNonce", wintypes.ULONG),
                    ("pbAuthData", ctypes.c_void_p), ("cbAuthData", wintypes.ULONG),
                    ("pbTag", ctypes.c_void_p), ("cbTag", wintypes.ULONG),
                    ("pbMacContext", ctypes.c_void_p), ("cbMacContext", wintypes.ULONG),
                    ("cbAAD", wintypes.ULONG), ("cbData", ctypes.c_ulonglong), ("dwFlags", wintypes.ULONG)]

    def _ncrypt() -> Any:
        lib = ctypes.WinDLL("ncrypt")
        p_handle = ctypes.POINTER(_NHANDLE)
        p_ulong = ctypes.POINTER(wintypes.ULONG)
        lib.NCryptOpenStorageProvider.argtypes = [p_handle, wintypes.LPCWSTR, wintypes.ULONG]
        lib.NCryptOpenStorageProvider.restype = ctypes.c_long
        lib.NCryptOpenKey.argtypes = [_NHANDLE, p_handle, wintypes.LPCWSTR, wintypes.ULONG, wintypes.ULONG]
        lib.NCryptOpenKey.restype = ctypes.c_long
        lib.NCryptGetProperty.argtypes = [_NHANDLE, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG, p_ulong,
                                          wintypes.ULONG]
        lib.NCryptGetProperty.restype = ctypes.c_long
        lib.NCryptExportKey.argtypes = [_NHANDLE, _NHANDLE, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                        wintypes.ULONG, p_ulong, wintypes.ULONG]
        lib.NCryptExportKey.restype = ctypes.c_long
        lib.NCryptDecrypt.argtypes = [_NHANDLE, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p,
                                      wintypes.ULONG, p_ulong, wintypes.ULONG]
        lib.NCryptDecrypt.restype = ctypes.c_long
        lib.NCryptFreeObject.argtypes = [_NHANDLE]
        lib.NCryptFreeObject.restype = ctypes.c_long
        return lib

    def _bcrypt() -> Any:
        lib = ctypes.WinDLL("bcrypt")
        lib.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(ctypes.c_void_p), wintypes.LPCWSTR,
                                                    wintypes.LPCWSTR, wintypes.ULONG]
        lib.BCryptOpenAlgorithmProvider.restype = _NTSTATUS
        lib.BCryptImportKeyPair.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.LPCWSTR,
                                            ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, wintypes.ULONG,
                                            wintypes.ULONG]
        lib.BCryptImportKeyPair.restype = _NTSTATUS
        lib.BCryptVerifySignature.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, wintypes.ULONG,
                                              ctypes.c_char_p, wintypes.ULONG, wintypes.ULONG]
        lib.BCryptVerifySignature.restype = _NTSTATUS
        lib.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
        lib.BCryptDestroyKey.restype = _NTSTATUS
        lib.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, wintypes.ULONG]
        lib.BCryptCloseAlgorithmProvider.restype = _NTSTATUS
        lib.BCryptSetProperty.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG,
                                          wintypes.ULONG]
        lib.BCryptSetProperty.restype = _NTSTATUS
        lib.BCryptGenerateSymmetricKey.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
                                                   wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG]
        lib.BCryptGenerateSymmetricKey.restype = _NTSTATUS
        for name in ("BCryptEncrypt", "BCryptDecrypt"):
            fn = getattr(lib, name)
            fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p,
                           wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
                           wintypes.ULONG]
            fn.restype = _NTSTATUS
        return lib

    def _buf(data: bytes) -> Any:
        return ctypes.create_string_buffer(bytes(data), len(data)) if data else None

    def _aes_gcm(encrypt: bool, key: bytes, iv: bytes, data: bytes, aad: bytes, tag: bytes) -> tuple[bytes, bytes]:
        if len(key) != HOPE_CEK_BYTES or len(iv) != HOPE_IV_BYTES or len(tag) != HOPE_TAG_BYTES:
            raise EntitlementError("hope_invalid", "AES-256-GCM needs a 32-byte key, 12-byte nonce and 16-byte tag")
        lib = _bcrypt()
        alg = ctypes.c_void_p()
        handle = ctypes.c_void_p()
        status = lib.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "AES", None, 0)
        if status != 0:
            raise EntitlementError("crypto_unavailable", f"cannot open AES (0x{status & 0xFFFFFFFF:08X})")
        try:
            mode = ctypes.create_unicode_buffer("ChainingModeGCM")
            status = lib.BCryptSetProperty(alg, "ChainingMode", mode, ctypes.sizeof(mode), 0)
            if status == 0:
                key_buf = _buf(key)
                status = lib.BCryptGenerateSymmetricKey(alg, ctypes.byref(handle), None, 0, key_buf, len(key), 0)
            if status != 0:
                raise EntitlementError("crypto_unavailable", f"cannot set up AES-GCM (0x{status & 0xFFFFFFFF:08X})")
            iv_buf, aad_buf = _buf(iv), _buf(aad)
            tag_buf = ctypes.create_string_buffer(bytes(tag), HOPE_TAG_BYTES)
            info = _AuthCipherInfo()
            info.cbSize = ctypes.sizeof(info)
            info.dwInfoVersion = 1
            info.pbNonce = ctypes.cast(iv_buf, ctypes.c_void_p)
            info.cbNonce = len(iv)
            info.pbAuthData = ctypes.cast(aad_buf, ctypes.c_void_p) if aad_buf is not None else None
            info.cbAuthData = len(aad)
            info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
            info.cbTag = HOPE_TAG_BYTES
            data_buf = _buf(data)
            out = ctypes.create_string_buffer(max(len(data), 1))
            size = wintypes.ULONG(0)
            fn = lib.BCryptEncrypt if encrypt else lib.BCryptDecrypt
            status = fn(handle, data_buf, len(data), ctypes.byref(info), None, 0, out if data else None, len(data),
                        ctypes.byref(size), 0)
            if not encrypt and status & 0xFFFFFFFF == _STATUS_AUTH_TAG_MISMATCH:
                raise EntitlementError("hope_tag_mismatch", "the Org Pack does not authenticate (AES-GCM tag); "
                                                            "it was altered or is not for this key")
            if status != 0 or size.value != len(data):
                raise EntitlementError("crypto_unavailable", f"AES-GCM failed (0x{status & 0xFFFFFFFF:08X})")
            return out.raw[:size.value], tag_buf.raw[:HOPE_TAG_BYTES]
        finally:
            if handle.value:
                lib.BCryptDestroyKey(handle)
            lib.BCryptCloseAlgorithmProvider(alg, 0)

    def aes_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        """AES-256-GCM encryption (used to build synthetic test packs; the reader only decrypts)."""
        return _aes_gcm(True, key, iv, plaintext, aad, bytes(HOPE_TAG_BYTES))

    class _NCryptRecipientKey(RecipientKey):
        def __init__(self, provider: int, key: int) -> None:
            self._provider = provider
            self._key = key

        def _dword(self, name: str) -> int:
            value = wintypes.ULONG(0)
            got = wintypes.ULONG(0)
            status = _ncrypt().NCryptGetProperty(self._key, name, ctypes.byref(value), ctypes.sizeof(value),
                                                 ctypes.byref(got), _NCRYPT_SILENT_FLAG)
            if status != 0 or got.value != ctypes.sizeof(value):
                raise EntitlementError("key_policy", f"cannot read the recipient key's {name} property")
            return int(value.value)

        def export_policy(self) -> int:
            return self._dword("Export Policy")

        def key_usage(self) -> int:
            return self._dword("Key Usage")

        def public_spki(self) -> bytes:
            lib = _ncrypt()
            size = wintypes.ULONG(0)
            status = lib.NCryptExportKey(self._key, 0, "RSAPUBLICBLOB", None, None, 0, ctypes.byref(size), 0)
            if status != 0 or not 24 < size.value <= 4096:
                raise EntitlementError("key_invalid", "cannot read the recipient public key")
            buffer = ctypes.create_string_buffer(size.value)
            status = lib.NCryptExportKey(self._key, 0, "RSAPUBLICBLOB", None, buffer, size.value,
                                         ctypes.byref(size), 0)
            if status != 0:
                raise EntitlementError("key_invalid", "cannot read the recipient public key")
            blob = buffer.raw[:size.value]
            magic, _bits, cb_exp, cb_mod, _p1, _p2 = struct.unpack_from("<6I", blob)
            if magic != _BCRYPT_RSAPUBLIC_MAGIC or len(blob) != 24 + cb_exp + cb_mod:
                raise EntitlementError("key_invalid", "the recipient public key blob is malformed")
            exponent = int.from_bytes(blob[24:24 + cb_exp], "big")
            modulus = int.from_bytes(blob[24 + cb_exp:], "big")
            return encode_rsa_spki(modulus, exponent)

        def decrypt_oaep_sha256(self, data: bytes) -> bytes:
            padding = _OaepPaddingInfo("SHA256", None, 0)
            out = ctypes.create_string_buffer(RSA_SIGNATURE_BYTES)
            size = wintypes.ULONG(0)
            status = _ncrypt().NCryptDecrypt(self._key, _buf(data), len(data), ctypes.byref(padding), out,
                                             RSA_SIGNATURE_BYTES, ctypes.byref(size),
                                             _BCRYPT_PAD_OAEP | _NCRYPT_SILENT_FLAG)
            if status != 0:
                raise EntitlementError("hope_unwrap_failed", f"the Org Pack key does not unwrap with the enrolled "
                                                             f"key (0x{status & 0xFFFFFFFF:08X})")
            return out.raw[:size.value]

        def close(self) -> None:
            lib = _ncrypt()
            if self._key:
                lib.NCryptFreeObject(self._key)
                self._key = 0
            if self._provider:
                lib.NCryptFreeObject(self._provider)
                self._provider = 0

    def _advapi() -> Any:
        lib = ctypes.WinDLL("advapi32", use_last_error=True)
        lib.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        lib.OpenProcessToken.restype = wintypes.BOOL
        lib.OpenThreadToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL,
                                        ctypes.POINTER(wintypes.HANDLE)]
        lib.OpenThreadToken.restype = wintypes.BOOL
        lib.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.POINTER(wintypes.DWORD)]
        lib.GetTokenInformation.restype = wintypes.BOOL
        lib.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        lib.ConvertStringSidToSidW.restype = wintypes.BOOL
        lib.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        lib.ConvertSidToStringSidW.restype = wintypes.BOOL
        lib.GetLengthSid.argtypes = [ctypes.c_void_p]
        lib.GetLengthSid.restype = wintypes.DWORD
        lib.IsValidSid.argtypes = [ctypes.c_void_p]
        lib.IsValidSid.restype = wintypes.BOOL
        return lib

    def _kernel32() -> Any:
        lib = ctypes.WinDLL("kernel32", use_last_error=True)
        lib.GetCurrentProcess.restype = wintypes.HANDLE
        lib.GetCurrentThread.restype = wintypes.HANDLE
        lib.CloseHandle.argtypes = [wintypes.HANDLE]
        lib.CloseHandle.restype = wintypes.BOOL
        lib.LocalFree.argtypes = [ctypes.c_void_p]
        lib.LocalFree.restype = ctypes.c_void_p
        return lib


class WindowsPlatform(Platform):
    """The production platform: process or thread token, Win32 SID conversion, CNG, HKLM policy."""

    def current_user_sid(self) -> bytes:
        if os.name != "nt":
            return super().current_user_sid()
        advapi, kernel32 = _advapi(), _kernel32()
        token = wintypes.HANDLE()
        # The requesting token: an impersonation token on this thread if there is one, otherwise
        # the process token.
        if not advapi.OpenThreadToken(kernel32.GetCurrentThread(), _TOKEN_QUERY, True, ctypes.byref(token)):
            if ctypes.get_last_error() != _ERROR_NO_TOKEN:
                raise EntitlementError("identity_unavailable", "cannot open the thread token")
            if not advapi.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
                raise EntitlementError("identity_unavailable", "cannot open the process token")
        try:
            needed = wintypes.DWORD(0)
            advapi.GetTokenInformation(token, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
            if ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER or not 0 < needed.value <= 4096:
                raise EntitlementError("identity_unavailable", "cannot size the TokenUser information")
            buffer = ctypes.create_string_buffer(needed.value)
            if not advapi.GetTokenInformation(token, _TOKEN_USER_CLASS, buffer, needed, ctypes.byref(needed)):
                raise EntitlementError("identity_unavailable", "cannot read TokenUser from the token")
            entry = _SidAndAttributes.from_buffer(buffer)
            if not entry.Sid or not advapi.IsValidSid(entry.Sid):
                raise EntitlementError("identity_unavailable", "the token user SID is not valid")
            length = advapi.GetLengthSid(entry.Sid)
            return ctypes.string_at(entry.Sid, length)
        finally:
            kernel32.CloseHandle(token)

    def sid_to_bytes(self, sid: str) -> bytes:
        if os.name != "nt":
            return super().sid_to_bytes(sid)
        advapi, kernel32 = _advapi(), _kernel32()
        pointer = ctypes.c_void_p()
        if not advapi.ConvertStringSidToSidW(sid, ctypes.byref(pointer)) or not pointer.value:
            raise EntitlementError("claims_invalid", f"{sid!r} is not a Windows SID")
        try:
            if not advapi.IsValidSid(pointer):
                raise EntitlementError("claims_invalid", f"{sid!r} is not a valid Windows SID")
            return ctypes.string_at(pointer, advapi.GetLengthSid(pointer))
        finally:
            kernel32.LocalFree(pointer)

    def sid_to_string(self, sid: bytes) -> str:
        if os.name != "nt":
            return super().sid_to_string(sid)
        advapi, kernel32 = _advapi(), _kernel32()
        buffer = ctypes.create_string_buffer(bytes(sid), len(sid))
        if not advapi.IsValidSid(buffer) or advapi.GetLengthSid(buffer) != len(sid):
            raise EntitlementError("identity_unavailable", "binary SID is not valid")
        text = wintypes.LPWSTR()
        if not advapi.ConvertSidToStringSidW(buffer, ctypes.byref(text)) or not text.value:
            raise EntitlementError("identity_unavailable", "cannot convert a binary SID to text")
        try:
            return str(text.value)
        finally:
            kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))

    def read_enrollment(self) -> bytes | None:
        if os.name != "nt":
            return None
        import winreg

        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ENROLLMENT_REG_PATH, 0, access) as key:
                value, kind = winreg.QueryValueEx(key, ENROLLMENT_REG_VALUE)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise EntitlementError("enrollment_invalid", f"cannot read the machine enrollment ({exc})") from exc
        if kind != winreg.REG_SZ or not isinstance(value, str):
            raise EntitlementError("enrollment_invalid", "the machine enrollment must be a REG_SZ JSON string")
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EntitlementError("enrollment_invalid", "the machine enrollment is not valid Unicode") from exc

    def rsa_verify(self, modulus: int, exponent: int, digest: bytes, signature: bytes) -> bool:
        if os.name != "nt":
            return super().rsa_verify(modulus, exponent, digest, signature)
        # RFC 8017 RSAVP1: a signature representative outside [0, n) is simply invalid. CNG reports
        # it as STATUS_INVALID_PARAMETER rather than STATUS_INVALID_SIGNATURE, so a signature made
        # by another key would otherwise surface as "crypto_unavailable" whenever its value
        # happened to exceed this modulus.
        if len(signature) != RSA_SIGNATURE_BYTES or int.from_bytes(signature, "big") >= modulus:
            return False
        n_bytes = modulus.to_bytes(RSA_SIGNATURE_BYTES, "big")
        e_bytes = exponent.to_bytes((exponent.bit_length() + 7) // 8, "big")
        header = b"".join(value.to_bytes(4, "little") for value in (
            _BCRYPT_RSAPUBLIC_MAGIC, RSA_MODULUS_BITS, len(e_bytes), len(n_bytes), 0, 0))
        blob = header + e_bytes + n_bytes
        lib = _bcrypt()
        alg = ctypes.c_void_p()
        key = ctypes.c_void_p()
        status = lib.BCryptOpenAlgorithmProvider(ctypes.byref(alg), "RSA", None, 0)
        if status != 0:
            raise EntitlementError("crypto_unavailable", f"BCryptOpenAlgorithmProvider failed (0x{status & 0xFFFFFFFF:08X})")
        try:
            status = lib.BCryptImportKeyPair(alg, None, "RSAPUBLICBLOB", ctypes.byref(key), blob, len(blob), 0)
            if status != 0:
                raise EntitlementError("key_invalid", f"BCryptImportKeyPair failed (0x{status & 0xFFFFFFFF:08X})")
            try:
                padding = _PaddingInfo("SHA256")
                status = lib.BCryptVerifySignature(key, ctypes.byref(padding), digest, len(digest), signature,
                                                   len(signature), _BCRYPT_PAD_PKCS1)
            finally:
                lib.BCryptDestroyKey(key)
        finally:
            lib.BCryptCloseAlgorithmProvider(alg, 0)
        if status == 0:
            return True
        if status & 0xFFFFFFFF == _STATUS_INVALID_SIGNATURE:
            return False
        raise EntitlementError("crypto_unavailable", f"BCryptVerifySignature failed (0x{status & 0xFFFFFFFF:08X})")

    def open_recipient_key(self, key_name: str) -> RecipientKey:
        """Open the enrolled user's own persisted key in the per-user Microsoft Software KSP."""
        if os.name != "nt":
            return super().open_recipient_key(key_name)
        if not isinstance(key_name, str) or not key_name or len(key_name) > 256 or "\x00" in key_name:
            raise EntitlementError("key_missing", "the Org Pack recipient key name is missing or invalid")
        lib = _ncrypt()
        provider = _NHANDLE(0)
        status = lib.NCryptOpenStorageProvider(ctypes.byref(provider), _MS_SOFTWARE_KSP, 0)
        if status != 0:
            raise EntitlementError("crypto_unavailable", f"cannot open the Software KSP (0x{status & 0xFFFFFFFF:08X})")
        key = _NHANDLE(0)
        # dwLegacyKeySpec 0 and no NCRYPT_MACHINE_KEY_FLAG: the current user's own key store only.
        status = lib.NCryptOpenKey(provider, ctypes.byref(key), key_name, 0, _NCRYPT_SILENT_FLAG)
        if status != 0:
            lib.NCryptFreeObject(provider)
            raise EntitlementError("key_missing", f"this Windows user has no Org Pack key named {key_name!r} "
                                                  f"(0x{status & 0xFFFFFFFF:08X})")
        return _NCryptRecipientKey(provider.value, key.value)

    def aes_gcm_decrypt(self, key: bytes, iv: bytes, ciphertext: bytes, aad: bytes, tag: bytes) -> bytes:
        if os.name != "nt":
            return super().aes_gcm_decrypt(key, iv, ciphertext, aad, tag)
        plaintext, _ = _aes_gcm(False, key, iv, ciphertext, aad, tag)
        return plaintext


def default_platform() -> Platform:
    return WindowsPlatform() if os.name == "nt" else Platform()


# ---------------------------------------------------------------------------
# Clock
# ---------------------------------------------------------------------------

class TrustedClock:
    """UTC wall clock that refuses an implausible time and a rollback seen during this process.

    The wall clock is compared with the monotonic clock on every read; if wall time moved back
    against monotonic time by more than the tolerance, the clock was rolled back and every check
    that uses it denies."""

    def __init__(self, wall: Callable[[], float] = time.time, monotonic: Callable[[], float] = time.monotonic,
                 tolerance: float = CLOCK_ROLLBACK_TOLERANCE_SECONDS) -> None:
        self._wall = wall
        self._monotonic = monotonic
        self._tolerance = tolerance
        self._origin: tuple[float, float] | None = None
        self._last_wall: float | None = None

    def now(self) -> int:
        try:
            wall = float(self._wall())
            mono = float(self._monotonic())
        except (OSError, ValueError, TypeError, OverflowError) as exc:
            raise EntitlementError("clock_unavailable", f"the system clock cannot be read ({exc})") from exc
        if not (math.isfinite(wall) and math.isfinite(mono)) or wall < MIN_PLAUSIBLE_EPOCH:
            raise EntitlementError("clock_unavailable", "the system clock is unset or implausible")
        if self._origin is None:
            self._origin = (wall, mono)
        else:
            wall0, mono0 = self._origin
            if self._last_wall is not None and wall + self._tolerance < self._last_wall:
                raise EntitlementError("clock_rollback", "the system clock moved backwards")
            if (wall - wall0) + self._tolerance < (mono - mono0):
                raise EntitlementError("clock_rollback", "the system clock moved backwards against monotonic time")
        self._last_wall = wall if self._last_wall is None else max(self._last_wall, wall)
        return int(math.floor(wall))


def _check_window(issued_at: int, expires_at: int, now: int) -> None:
    if now < issued_at:
        raise EntitlementError("not_yet_valid", "the entitlements are not valid yet")
    if now >= expires_at:
        raise EntitlementError("expired", "the entitlements have expired")


# ---------------------------------------------------------------------------
# Enrollment
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Enrollment:
    mode: str
    keys: dict[str, PinnedKey]
    endpoint: str | None = None
    signer_kid: str | None = None
    pack_sha256: str | None = None
    subjects: tuple[str, ...] = ()


def canonical_sid(value: Any, platform: Platform, label: str, code: str) -> tuple[str, bytes]:
    """Return (text, binary) for a SID whose text survives the Windows round trip unchanged."""
    if not isinstance(value, str) or not _SID_RE.fullmatch(value):
        raise EntitlementError(code, f"{label} is not a canonical Windows SID string")
    if not _USER_SID_RE.fullmatch(value):
        raise EntitlementError(code, f"{label} is not a user account SID with exactly "
                                     f"{USER_SID_SUBAUTHORITIES} sub-authorities")
    binary = platform.sid_to_bytes(value)
    back = platform.sid_to_string(binary)
    if back != value:
        raise EntitlementError(code, f"{label} is not in canonical form (Windows writes it as {back!r})")
    if len(binary) < 2 or binary[1] != USER_SID_SUBAUTHORITIES:
        raise EntitlementError(code, f"{label} does not have {USER_SID_SUBAUTHORITIES} sub-authorities")
    return value, binary


def token_user_sid(platform: Platform) -> bytes:
    """The requesting token's user SID, required to be a canonical five-sub-authority account SID."""
    binary = platform.current_user_sid()
    text = platform.sid_to_string(binary)
    _, again = canonical_sid(text, platform, "the Windows token user", "identity_unavailable")
    if not hmac.compare_digest(again, binary):
        raise EntitlementError("identity_unavailable", "the token user SID does not round-trip")
    return binary


def validate_endpoint(value: Any, code: str = "enrollment_invalid") -> str:
    if not isinstance(value, str) or not value or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F
                                                       for ch in value):
        raise EntitlementError(code, "the enrolled endpoint must be a URL without spaces")
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise EntitlementError(code, f"the enrolled endpoint is not a valid URL ({exc})") from exc
    if parts.scheme != "https" or not host or "@" in parts.netloc or parts.query or parts.fragment:
        raise EntitlementError(code, "the enrolled endpoint must be https://host[:port]/path with no user name, "
                                     "query or fragment")
    if port == 0:
        raise EntitlementError(code, "the enrolled endpoint has an invalid port")
    return value


def parse_enrollment(raw: bytes, platform: Platform) -> Enrollment:
    code = "enrollment_invalid"
    doc = strict_json_object(raw, "machine enrollment", code)
    mode = doc.get("mode")
    if mode not in MODES:
        raise EntitlementError(code, "machine enrollment mode must be 'remote' or 'g5a-static'")
    block_key = "remote" if mode == MODE_REMOTE else "g5aStatic"
    _exact_keys(doc, _ENROLLMENT_KEYS | {block_key}, "machine enrollment", code)
    if doc["schema"] != ENROLLMENT_SCHEMA:
        raise EntitlementError(code, f"machine enrollment schema must be {ENROLLMENT_SCHEMA!r}")
    if doc["audience"] != AUDIENCE:
        raise EntitlementError(code, f"machine enrollment audience must be {AUDIENCE!r}")
    key_list = doc["keys"]
    if not isinstance(key_list, list) or not key_list:
        raise EntitlementError(code, "machine enrollment keys must be a non-empty list")
    keys: dict[str, PinnedKey] = {}
    for index, entry in enumerate(key_list):
        label = f"machine enrollment keys[{index}]"
        if not isinstance(entry, dict):
            raise EntitlementError(code, f"{label} must be an object")
        _exact_keys(entry, _ENROLLMENT_KEY_KEYS, label, code)
        kid = _hex64(entry["kid"], label + ".kid", code)
        if entry["purpose"] != mode:
            raise EntitlementError(code, f"{label}.purpose must be {mode!r}; a key serves one purpose only")
        spki = b64url_decode(entry["spki"], label + ".spki", code)
        if hashlib.sha256(spki).hexdigest() != kid:
            raise EntitlementError(code, f"{label}.kid is not the SHA-256 of its spki")
        if kid in keys:
            raise EntitlementError(code, f"{label}.kid is enrolled twice")
        modulus, exponent = parse_rsa_spki(spki, code)
        keys[kid] = PinnedKey(kid, mode, modulus, exponent)
    block = doc[block_key]
    if not isinstance(block, dict):
        raise EntitlementError(code, f"machine enrollment {block_key} must be an object")
    if mode == MODE_REMOTE:
        _exact_keys(block, _REMOTE_BLOCK_KEYS, "machine enrollment remote", code)
        return Enrollment(mode, keys, endpoint=validate_endpoint(block["endpoint"], code))
    _exact_keys(block, _STATIC_BLOCK_KEYS, "machine enrollment g5aStatic", code)
    signer = _hex64(block["signerKid"], "g5aStatic.signerKid", code)
    if signer not in keys:
        raise EntitlementError(code, "g5aStatic.signerKid is not one of the enrolled keys")
    pack_sha = _hex64(block["packSha256"], "g5aStatic.packSha256", code)
    subjects = block["subjects"]
    if not isinstance(subjects, list) or len(subjects) != STATIC_SUBJECT_COUNT:
        raise EntitlementError(code, f"g5aStatic.subjects must list exactly {STATIC_SUBJECT_COUNT} user SIDs")
    texts = [canonical_sid(sid, platform, f"g5aStatic.subjects[{i}]", code)[0] for i, sid in enumerate(subjects)]
    if len(set(texts)) != len(texts) or texts != sorted(texts):
        raise EntitlementError(code, "g5aStatic.subjects must be distinct and sorted")
    return Enrollment(mode, keys, signer_kid=signer, pack_sha256=pack_sha, subjects=tuple(texts))


def load_enrollment(platform: Platform) -> Enrollment:
    raw = platform.read_enrollment()
    if raw is None:
        raise EntitlementError("enrollment_missing", "this machine has no Helen entitlements enrollment; private "
                                                     "access is denied")
    return parse_enrollment(raw, platform)


def enrollment_present(platform: Platform | None = None) -> bool:
    """True when the machine has an enrollment value (valid or not). Errors count as present, so a
    damaged enrollment still forces the gate (which then denies)."""
    try:
        return (platform or default_platform()).read_enrollment() is not None
    except EntitlementError:
        return True


# ---------------------------------------------------------------------------
# Envelope and claims
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Envelope:
    kid: str
    payload: bytes
    signature: bytes


@dataclass(frozen=True)
class Grant:
    subject: str
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class Claims:
    mode: str
    issued_at: int
    expires_at: int
    nonce: str | None
    grants: tuple[Grant, ...]


def parse_envelope(raw: bytes) -> Envelope:
    code = "envelope_invalid"
    doc = strict_json_object(raw, "entitlements envelope", code, allow_final_newline=True)
    _exact_keys(doc, _ENVELOPE_KEYS, "entitlements envelope", code)
    kid = _hex64(doc["kid"], "envelope kid", code)
    payload = b64url_decode(doc["payload"], "envelope payload", code)
    signature = b64url_decode(doc["signature"], "envelope signature", code)
    if len(signature) != RSA_SIGNATURE_BYTES:
        raise EntitlementError(code, f"envelope signature must be exactly {RSA_SIGNATURE_BYTES} bytes")
    if len(payload) > MAX_DOCUMENT_BYTES:
        raise EntitlementError(code, "envelope payload is too large")
    return Envelope(kid, payload, signature)


def parse_claims(payload: bytes) -> Claims:
    code = "claims_invalid"
    doc = strict_json_object(payload, "entitlements claims", code)
    _exact_keys(doc, _CLAIM_KEYS, "entitlements claims", code)
    if doc["schema"] != SCHEMA:
        raise EntitlementError(code, f"claims schema must be {SCHEMA!r}")
    if doc["audience"] != AUDIENCE:
        raise EntitlementError(code, f"claims audience must be {AUDIENCE!r}")
    mode = doc["mode"]
    if mode not in MODES:
        raise EntitlementError(code, "claims mode must be 'remote' or 'g5a-static'")
    issued = parse_timestamp(doc["issued_at"], "issued_at", code)
    expires = parse_timestamp(doc["expires_at"], "expires_at", code)
    if expires <= issued:
        raise EntitlementError(code, "expires_at must be after issued_at")
    if expires - issued > MAX_LIFETIME_SECONDS[mode]:
        raise EntitlementError("lifetime_exceeded", f"{mode} entitlements may live at most "
                                                    f"{MAX_LIFETIME_SECONDS[mode]} seconds")
    nonce = doc["nonce"]
    if nonce is not None:
        if len(b64url_decode(nonce, "nonce", code)) != NONCE_BYTES:
            raise EntitlementError(code, f"nonce must encode exactly {NONCE_BYTES} bytes")
    grants_raw = doc["grants"]
    if not isinstance(grants_raw, list) or not grants_raw:
        raise EntitlementError(code, "grants must be a non-empty list")
    grants: list[Grant] = []
    for index, entry in enumerate(grants_raw):
        label = f"grants[{index}]"
        if not isinstance(entry, dict):
            raise EntitlementError(code, f"{label} must be an object")
        _exact_keys(entry, _GRANT_KEYS, label, code)
        subject = entry["subject"]
        if not isinstance(subject, str) or not _SID_RE.fullmatch(subject):
            raise EntitlementError(code, f"{label}.subject is not a canonical Windows SID string")
        if not _USER_SID_RE.fullmatch(subject):
            raise EntitlementError(code, f"{label}.subject is not a user account SID with exactly "
                                         f"{USER_SID_SUBAUTHORITIES} sub-authorities")
        caps = entry["capabilities"]
        if not isinstance(caps, list) or not caps:
            raise EntitlementError(code, f"{label}.capabilities must be a non-empty list")
        for cap in caps:
            if not isinstance(cap, str) or not _CAPABILITY_RE.fullmatch(cap):
                raise EntitlementError(code, f"{label}.capabilities holds an invalid capability")
            if cap not in KNOWN_CAPABILITIES:
                raise EntitlementError(code, f"{label}.capabilities holds unknown capability {cap!r}")
        if caps != sorted(set(caps)):
            raise EntitlementError(code, f"{label}.capabilities must be sorted and distinct")
        grants.append(Grant(subject, tuple(caps)))
    subjects = [g.subject for g in grants]
    # Strictly ascending in plain code-point (ASCII) order: sorted, and no subject twice.
    if any(a >= b for a, b in zip(subjects, subjects[1:])):
        raise EntitlementError(code, "grants must be sorted by subject with no subject twice")
    return Claims(mode, issued, expires, nonce, tuple(grants))


# ---------------------------------------------------------------------------
# Signature
# ---------------------------------------------------------------------------

def verify_envelope_signature(envelope: Envelope, key: PinnedKey, platform: Platform) -> None:
    if not hmac.compare_digest(envelope.kid, key.kid):
        raise EntitlementError("kid_not_enrolled", "the envelope kid is not the enrolled key")
    digest = hashlib.sha256(SIGNING_DOMAIN + envelope.payload).digest()
    if not platform.rsa_verify(key.modulus, key.exponent, digest, envelope.signature):
        raise EntitlementError("signature_invalid", "the entitlements signature does not verify")


# ---------------------------------------------------------------------------
# Remote fetch (read-only HTTPS GET)
# ---------------------------------------------------------------------------

def tls_context() -> ssl.SSLContext:
    """System trust store, host name checking and certificate verification, TLS 1.2 or newer."""
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


ConnectionFactory = Callable[[str, int | None, float, ssl.SSLContext], Any]


def _https_connection(host: str, port: int | None, timeout: float, context: ssl.SSLContext) -> Any:
    return http.client.HTTPSConnection(host, port, timeout=timeout, context=context)


def fetch_remote(endpoint: str, nonce: str, *, deadline: float = REMOTE_DEADLINE_SECONDS,
                 connection_factory: ConnectionFactory | None = None,
                 monotonic: Callable[[], float] = time.monotonic) -> bytes:
    """GET the enrolled endpoint once. No redirects, no retries, no cache; 200 or deny."""
    code = "remote_unavailable"
    validate_endpoint(endpoint, code)
    parts = urlsplit(endpoint)
    target = parts.path or "/"
    factory = connection_factory or _https_connection
    end = monotonic() + deadline

    def remaining() -> float:
        left = end - monotonic()
        if left <= 0:
            raise EntitlementError(code, f"the entitlements endpoint did not answer within {deadline} seconds")
        return left

    connection = None
    try:
        connection = factory(parts.hostname or "", parts.port, remaining(), tls_context())
        connection.request("GET", target, headers={
            NONCE_HEADER: nonce, "Accept": "application/json", "Cache-Control": "no-store",
            "User-Agent": f"{TOOL}/{VERSION}"})
        sock = getattr(connection, "sock", None)
        if sock is not None:
            sock.settimeout(remaining())
        response = connection.getresponse()
        if response.status != 200:
            kind = "redirect" if 300 <= response.status < 400 else "status"
            raise EntitlementError(code, f"the entitlements endpoint answered HTTP {response.status} ({kind}); "
                                         "only 200 is accepted and redirects are never followed")
        length = response.getheader("Content-Length")
        if length is not None and (not length.isdigit() or int(length) > MAX_DOCUMENT_BYTES):
            raise EntitlementError(code, "the entitlements response is too large or has a bad Content-Length")
        chunks: list[bytes] = []
        total = 0
        while True:
            if sock is not None:
                sock.settimeout(remaining())
            else:
                remaining()
            chunk = response.read(min(16384, MAX_DOCUMENT_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            chunks.append(chunk)
            if total > MAX_DOCUMENT_BYTES:
                raise EntitlementError(code, "the entitlements response is larger than 64 KiB")
        remaining()
        return b"".join(chunks)
    except EntitlementError:
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError, socket.timeout) as exc:
        raise EntitlementError(code, f"the entitlements endpoint could not be read ({type(exc).__name__}: {exc})") from exc
    finally:
        if connection is not None:
            try:
                connection.close()
            except (OSError, http.client.HTTPException):
                pass


Fetcher = Callable[[str, str], bytes]


class NonceLedger:
    """Single-use remote nonces: each is issued once, and the first authorization that presents
    it consumes it. A nonce that was never issued, or was already consumed, is refused."""

    def __init__(self, limit: int = MAX_ISSUED_NONCES) -> None:
        self._lock = threading.Lock()
        self._open: dict[str, None] = {}
        self._limit = limit

    def issue(self) -> str:
        nonce = b64url_encode(secrets.token_bytes(NONCE_BYTES))
        with self._lock:
            while len(self._open) >= self._limit:
                self._open.pop(next(iter(self._open)))  # the oldest outstanding nonce expires
            self._open[nonce] = None
        return nonce

    def consume(self, nonce: str | None) -> None:
        if not isinstance(nonce, str):
            raise EntitlementError("nonce_mismatch", "remote entitlements need the nonce this client issued")
        with self._lock:
            for issued in list(self._open):
                if hmac.compare_digest(issued, nonce):
                    del self._open[issued]
                    return
        raise EntitlementError("nonce_replayed", "this nonce was never issued here or was already used once")


DEFAULT_NONCES = NonceLedger()


def issue_nonce() -> str:
    """A fresh single-use nonce to send to the issuer of remote entitlements (X-Helen-Nonce)."""
    return DEFAULT_NONCES.issue()


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------

def _authorize(enrollment: Enrollment, platform: Platform, clock: TrustedClock, *, pack_sha256: str | None,
               pack_entitlements: bytes | None, fetch: Fetcher, expected_nonce: str | None = None,
               nonces: NonceLedger | None = None) -> Decision:
    token_sid = token_user_sid(platform)
    ledger = nonces or DEFAULT_NONCES
    nonce: str | None = None
    if enrollment.mode == MODE_STATIC:
        if expected_nonce is not None:
            raise EntitlementError("claims_invalid", "g5a-static entitlements take no nonce")
        if pack_sha256 is None or not hmac.compare_digest(str(pack_sha256).lower(), enrollment.pack_sha256 or ""):
            raise EntitlementError("pack_mismatch", "the Org Pack is not the one this machine's enrollment pins")
        if pack_entitlements is None:
            raise EntitlementError("envelope_missing", f"the pinned Org Pack carries no {ENTITLEMENTS_FILENAME}")
        raw = pack_entitlements
    elif expected_nonce is not None:
        # Remote claims delivered inside an Org Pack: they must echo a nonce this client issued
        # (issue_nonce) and are consumed once below.
        if pack_entitlements is None:
            raise EntitlementError("envelope_missing", f"the Org Pack carries no {ENTITLEMENTS_FILENAME}")
        nonce = expected_nonce
        raw = pack_entitlements
    else:
        # A live check. Entitlements carried in a pack are never a fallback for the remote endpoint.
        nonce = ledger.issue()
        raw = fetch(enrollment.endpoint or "", nonce)
    envelope = parse_envelope(raw)
    if enrollment.mode == MODE_STATIC and not hmac.compare_digest(envelope.kid, enrollment.signer_kid or ""):
        raise EntitlementError("kid_not_enrolled", "the static entitlements are not signed by the pinned signer")
    key = enrollment.keys.get(envelope.kid)
    if key is None:
        raise EntitlementError("kid_not_enrolled", "the entitlements are signed by a key this machine does not trust")
    verify_envelope_signature(envelope, key, platform)
    claims = parse_claims(envelope.payload)
    if claims.mode != enrollment.mode:
        raise EntitlementError("mode_mismatch", f"the entitlements are for mode {claims.mode!r}, the machine is "
                                                f"enrolled for {enrollment.mode!r}")
    now = clock.now()
    _check_window(claims.issued_at, claims.expires_at, now)
    if enrollment.mode == MODE_REMOTE:
        if claims.nonce is None or nonce is None or not hmac.compare_digest(claims.nonce, nonce):
            raise EntitlementError("nonce_mismatch", "the remote entitlements do not echo this request's nonce")
        if len(claims.grants) != 1:
            raise EntitlementError("grant_mismatch", "remote entitlements must hold exactly one grant")
        ledger.consume(nonce)  # single use: a replay of these claims is refused
    else:
        if claims.nonce is not None:
            raise EntitlementError("claims_invalid", "g5a-static entitlements must have nonce null")
        if tuple(g.subject for g in claims.grants) != enrollment.subjects:
            raise EntitlementError("allowlist_mismatch", "the static grants are not exactly the enrolled user SIDs")
        if any(g.capabilities != (CAPABILITY_ORG_ACCESS,) for g in claims.grants):
            raise EntitlementError("allowlist_mismatch", "every static grant must be exactly ['org-access']")
    matched: Grant | None = None
    for grant in claims.grants:
        _, binary = canonical_sid(grant.subject, platform, "grant subject", "claims_invalid")
        if hmac.compare_digest(binary, token_sid):
            matched = grant
    if matched is None:
        raise EntitlementError("subject_not_granted", "the current Windows user has no grant")
    if CAPABILITY_ORG_ACCESS not in matched.capabilities:
        raise EntitlementError("subject_not_granted", "the current Windows user lacks org-access")
    return Decision(True, "allowed", "private access granted", mode=claims.mode, subject=matched.subject,
                    kid=envelope.kid, issued_at=claims.issued_at, expires_at=claims.expires_at, clock=clock)


def authorize_private_access(*, pack_sha256: str | None = None, pack_entitlements: bytes | None = None,
                             platform: Platform | None = None, clock: TrustedClock | None = None,
                             fetch: Fetcher | None = None, expected_nonce: str | None = None,
                             nonces: NonceLedger | None = None) -> Decision:
    """Authorize ``org-access`` for the current Windows user. Never raises; any failure denies.

    ``pack_sha256`` is the SHA-256 of the plaintext Org Pack ZIP (for a ``.hope`` file, the digest
    of the decrypted ZIP, not of the ciphertext)."""
    try:
        plat = platform or default_platform()
        enrollment = load_enrollment(plat)
        return _authorize(enrollment, plat, clock or TrustedClock(), pack_sha256=pack_sha256,
                          pack_entitlements=pack_entitlements, fetch=fetch or fetch_remote,
                          expected_nonce=expected_nonce, nonces=nonces)
    except EntitlementError as exc:
        return deny(exc.code, str(exc))
    except Exception as exc:  # fail closed on anything unforeseen
        return deny("internal_error", f"authorization failed unexpectedly ({type(exc).__name__})")


def pack_entitlements_from_zip(data: bytes) -> bytes | None:
    """Return ``entitlements.json`` from the root of an Org Pack zip, or None when it has none.
    The caller has already checked the zip's SHA-256."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            found = [info for info in archive.infolist()
                     if info.filename.replace("\\", "/").casefold() == ENTITLEMENTS_FILENAME]
            if not found:
                return None
            if len(found) > 1:
                raise EntitlementError("envelope_invalid", f"the Org Pack holds {ENTITLEMENTS_FILENAME} twice")
            info = found[0]
            if info.flag_bits & 0x1 or info.is_dir() or info.file_size > MAX_DOCUMENT_BYTES:
                raise EntitlementError("envelope_invalid", f"the Org Pack {ENTITLEMENTS_FILENAME} is unreadable or "
                                                           "too large")
            with archive.open(info) as handle:
                raw = handle.read(MAX_DOCUMENT_BYTES + 1)
    except EntitlementError:
        raise
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, EOFError) as exc:
        raise EntitlementError("envelope_invalid", f"the Org Pack zip cannot be read ({exc})") from exc
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise EntitlementError("envelope_invalid", f"the Org Pack {ENTITLEMENTS_FILENAME} is too large")
    return raw


# ---------------------------------------------------------------------------
# Encrypted Org Pack reader (helen.orgpack.enc/1, ".hope")
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HopePack:
    """A decrypted, structurally verified Org Pack. Authorization is still the caller's next step."""

    ciphertext_sha256: str
    plaintext: bytes
    plaintext_sha256: str
    recipient_kid: str
    org_id: str
    mode: str
    signer_kid: str
    entitlements: bytes
    manifest: bytes


def is_hope(data: bytes) -> bool:
    return isinstance(data, (bytes, bytearray)) and bytes(data[:len(HOPE_MAGIC)]) == HOPE_MAGIC


def _check_pack_member(info: zipfile.ZipInfo) -> None:
    name = info.filename
    if (not name or "/" in name or "\\" in name or ":" in name or name.startswith(".") or info.is_dir()
            or name not in ORGPACK_MEMBERS):
        raise EntitlementError("orgpack_invalid", f"the Org Pack holds an unexpected member {name!r}")
    if info.flag_bits & 0x1:
        raise EntitlementError("orgpack_invalid", "the Org Pack holds an encrypted ZIP member")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise EntitlementError("orgpack_invalid", "the Org Pack uses an unsupported ZIP compression")
    if stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG) or info.external_attr & (0x10 | 0x400):
        raise EntitlementError("orgpack_invalid", "the Org Pack holds a link, folder or special member")
    if info.file_size > MAX_ORGPACK_MEMBER_BYTES or info.compress_size > MAX_ORGPACK_MEMBER_BYTES:
        raise EntitlementError("orgpack_invalid", "an Org Pack member is too large")


def read_orgpack_members(plaintext: bytes) -> dict[str, bytes]:
    """Exactly entitlements.json and org-pack.json, each bounded, CRC-checked and fully read."""
    if len(plaintext) > MAX_HOPE_PLAINTEXT or not plaintext.startswith(b"PK\x03\x04"):
        raise EntitlementError("orgpack_invalid", "the decrypted Org Pack is not a bounded ZIP")
    try:
        with zipfile.ZipFile(io.BytesIO(plaintext)) as archive:
            infos = archive.infolist()
            if len(infos) != len(ORGPACK_MEMBERS):
                raise EntitlementError("orgpack_invalid", "the Org Pack must hold exactly entitlements.json and "
                                                          "org-pack.json")
            folded = [info.filename.casefold() for info in infos]
            if len(set(folded)) != len(folded):
                raise EntitlementError("orgpack_invalid", "the Org Pack holds two members with one name")
            for info in infos:
                _check_pack_member(info)
            if sorted(info.filename for info in infos) != list(ORGPACK_MEMBERS):
                raise EntitlementError("orgpack_invalid", "the Org Pack members are not the expected pair")
            members: dict[str, bytes] = {}
            for info in infos:
                with archive.open(info) as handle:
                    data = handle.read(MAX_ORGPACK_MEMBER_BYTES + 1)
                if len(data) != info.file_size or len(data) > MAX_ORGPACK_MEMBER_BYTES:
                    raise EntitlementError("orgpack_invalid", f"Org Pack member {info.filename} has the wrong size")
                members[info.filename] = data
    except EntitlementError:
        raise
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, EOFError, NotImplementedError) as exc:
        raise EntitlementError("orgpack_invalid", f"the decrypted Org Pack ZIP is corrupt ({type(exc).__name__})") \
            from exc
    return members


def parse_orgpack_manifest(raw: bytes, entitlements: bytes) -> tuple[str, str, str]:
    """Validate org-pack.json (helen.orgpack/1) against the envelope; return (org_id, mode, signer_kid)."""
    code = "orgpack_invalid"
    doc = strict_json_object(raw, ORGPACK_MANIFEST, code)
    _exact_keys(doc, _ORGPACK_KEYS, ORGPACK_MANIFEST, code)
    if doc["schema"] != ORGPACK_SCHEMA:
        raise EntitlementError(code, f"{ORGPACK_MANIFEST} schema must be {ORGPACK_SCHEMA!r}")
    if not isinstance(doc["org_id"], str) or not _ORG_ID_RE.fullmatch(doc["org_id"]):
        raise EntitlementError(code, f"{ORGPACK_MANIFEST} org_id is invalid")
    if doc["mode"] not in MODES:
        raise EntitlementError(code, f"{ORGPACK_MANIFEST} mode must be 'remote' or 'g5a-static'")
    parse_timestamp(doc["created_at"], "created_at", code)
    block = doc["entitlements"]
    if not isinstance(block, dict):
        raise EntitlementError(code, f"{ORGPACK_MANIFEST} entitlements must be an object")
    _exact_keys(block, _ORGPACK_ENTITLEMENT_KEYS, f"{ORGPACK_MANIFEST} entitlements", code)
    if block["file"] != ENTITLEMENTS_FILENAME:
        raise EntitlementError(code, f"{ORGPACK_MANIFEST} must point at {ENTITLEMENTS_FILENAME}")
    digest = _hex64(block["sha256"], "entitlements.sha256", code)
    if not hmac.compare_digest(hashlib.sha256(entitlements).hexdigest(), digest):
        raise EntitlementError(code, f"{ENTITLEMENTS_FILENAME} does not match the digest in {ORGPACK_MANIFEST}")
    signer = _hex64(doc["signer_kid"], "signer_kid", code)
    if not hmac.compare_digest(parse_envelope(entitlements).kid, signer):
        raise EntitlementError(code, f"{ORGPACK_MANIFEST} signer_kid is not the envelope kid")
    return doc["org_id"], doc["mode"], signer


def parse_hope_header(blob: bytes) -> tuple[bytes, dict[str, Any], bytes, bytes]:
    """Split a .hope file: (AAD prefix, header, wrapped key, GCM nonce). Nothing is decrypted."""
    code = "hope_invalid"
    if not is_hope(blob) or len(blob) < len(HOPE_MAGIC) + 4:
        raise EntitlementError(code, "the Org Pack does not start with HOPE1\\0")
    (length,) = struct.unpack_from(">I", blob, len(HOPE_MAGIC))
    start = len(HOPE_MAGIC) + 4
    if length == 0 or length > MAX_HOPE_HEADER or len(blob) < start + length + HOPE_TAG_BYTES:
        raise EntitlementError(code, "the Org Pack header length is invalid")
    header = strict_json_object(blob[start:start + length], "Org Pack header", code)
    _exact_keys(header, _HOPE_HEADER_KEYS, "Org Pack header", code)
    if header["schema"] != HOPE_SCHEMA or header["alg"] != HOPE_ALG:
        raise EntitlementError(code, f"the Org Pack header must be {HOPE_SCHEMA} with {HOPE_ALG}")
    _hex64(header["recipient_kid"], "recipient_kid", code)
    wrapped = b64url_decode(header["wrapped_key"], "wrapped_key", code)
    iv = b64url_decode(header["nonce"], "nonce", code)
    if len(wrapped) != RSA_SIGNATURE_BYTES or len(iv) != HOPE_IV_BYTES:
        raise EntitlementError(code, "the Org Pack wrapped key or nonce has the wrong length")
    return blob[:start + length], header, wrapped, iv


def open_hope(blob: bytes, *, expected_sha256: str, key_name: str, platform: Platform | None = None) -> HopePack:
    """Verify and decrypt a .hope Org Pack. Raises EntitlementError on any defect."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_HOPE_BYTES:
        raise EntitlementError("hope_invalid", f"the Org Pack is missing or larger than {MAX_HOPE_BYTES} bytes")
    blob = bytes(blob)
    pin = _hex64(str(expected_sha256 or "").lower(), "the trusted Org Pack SHA-256", "pack_mismatch")
    actual = hashlib.sha256(blob).hexdigest()
    if not hmac.compare_digest(actual, pin):
        raise EntitlementError("pack_mismatch", "the Org Pack SHA-256 does not match its pin; refused before parsing")
    prefix, header, wrapped, iv = parse_hope_header(blob)
    plat = platform or default_platform()
    key = plat.open_recipient_key(key_name)
    try:
        # Checked on every open: a key that could be exported, or that also signs, is refused.
        if key.export_policy() != 0:
            raise EntitlementError("key_policy", "the Org Pack key is exportable; only a non-exportable key is used")
        if key.key_usage() != NCRYPT_ALLOW_DECRYPT_FLAG:
            raise EntitlementError("key_policy", "the Org Pack key must be a decrypt-only key")
        spki = key.public_spki()
        parse_rsa_spki(spki, "key_invalid")
        if not hmac.compare_digest(hashlib.sha256(spki).hexdigest(), header["recipient_kid"]):
            raise EntitlementError("recipient_kid_mismatch", "the Org Pack was encrypted for a different key")
        cek = key.decrypt_oaep_sha256(wrapped)
    finally:
        key.close()
    if len(cek) != HOPE_CEK_BYTES:
        raise EntitlementError("hope_unwrap_failed", "the unwrapped Org Pack key is not 32 bytes")
    plaintext = plat.aes_gcm_decrypt(cek, iv, blob[len(prefix):-HOPE_TAG_BYTES], prefix, blob[-HOPE_TAG_BYTES:])
    members = read_orgpack_members(plaintext)
    org_id, mode, signer = parse_orgpack_manifest(members[ORGPACK_MANIFEST], members[ENTITLEMENTS_FILENAME])
    return HopePack(actual, plaintext, hashlib.sha256(plaintext).hexdigest(), header["recipient_kid"], org_id, mode,
                    signer, members[ENTITLEMENTS_FILENAME], members[ORGPACK_MANIFEST])


def authorize_hope(blob: bytes, *, expected_sha256: str, key_name: str, platform: Platform | None = None,
                   clock: TrustedClock | None = None, expected_nonce: str | None = None,
                   nonces: NonceLedger | None = None) -> tuple[Decision, HopePack | None]:
    """open_hope followed by authorization of the current user. Never raises; any failure denies."""
    try:
        plat = platform or default_platform()
        pack = open_hope(blob, expected_sha256=expected_sha256, key_name=key_name, platform=plat)
        enrollment = load_enrollment(plat)
        if pack.mode != enrollment.mode:
            raise EntitlementError("mode_mismatch", "the Org Pack mode is not the mode this machine is enrolled for")
        decision = _authorize(enrollment, plat, clock or TrustedClock(), pack_sha256=pack.plaintext_sha256,
                              pack_entitlements=pack.entitlements, fetch=fetch_remote,
                              expected_nonce=expected_nonce, nonces=nonces)
        return decision, pack
    except EntitlementError as exc:
        return deny(exc.code, str(exc)), None
    except Exception as exc:  # fail closed
        return deny("internal_error", f"Org Pack check failed unexpectedly ({type(exc).__name__})"), None


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # argparse would exit 2, which means "denied" here
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_ERROR)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog=TOOL, description="Helen private-access check (exit 0 allowed, 2 denied, 1 usage error).")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="Check org-access for the current Windows user.")
    check.add_argument("--pack", metavar="ZIP", help="Org Pack zip that carries entitlements.json (g5a-static).")
    check.add_argument("--pack-sha256", metavar="HEX", help="Expected SHA-256 of --pack, checked before it is read.")
    check.add_argument("--key-name", metavar="NAME",
                       help="This user's Org Pack key in the Software KSP (needed for a .hope pack).")
    check.add_argument("--json", action="store_true", help="Print a JSON report.")
    return parser


def _read_bounded(path: str, limit: int) -> bytes:
    """Size is checked before the bytes are loaded, and the read itself is capped."""
    try:
        if os.path.getsize(path) > limit:
            raise EntitlementError("pack_mismatch", "the Org Pack is too large")
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        raise EntitlementError("pack_mismatch", f"cannot read the Org Pack ({exc.strerror or exc})") from exc
    if len(data) > limit:
        raise EntitlementError("pack_mismatch", "the Org Pack is too large")
    return data


def _read_pack(path: str, expected: str) -> tuple[str, bytes | None]:
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise EntitlementError("pack_mismatch", "--pack-sha256 must be 64 hexadecimal characters")
    try:
        if os.path.getsize(path) > MAX_PACK_BYTES:
            raise EntitlementError("pack_mismatch", "the Org Pack is too large")
        with open(path, "rb") as handle:
            data = handle.read(MAX_PACK_BYTES + 1)
    except OSError as exc:
        raise EntitlementError("pack_mismatch", f"cannot read the Org Pack ({exc.strerror or exc})") from exc
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected.lower()):
        raise EntitlementError("pack_mismatch", "the Org Pack SHA-256 does not match; refused before reading it")
    return actual, pack_entitlements_from_zip(data)


def main(argv: Sequence[str] | None = None, *, platform: Platform | None = None,
         clock: TrustedClock | None = None, fetch: Fetcher | None = None) -> int:
    args = build_parser().parse_args(argv)
    if (args.pack is None) != (args.pack_sha256 is None):
        print(f"{TOOL}: --pack and --pack-sha256 go together", file=sys.stderr)
        return EXIT_ERROR
    is_hope_pack = args.pack is not None and args.pack.lower().endswith(HOPE_SUFFIX)
    if is_hope_pack != (args.key_name is not None):
        print(f"{TOOL}: --key-name goes with a {HOPE_SUFFIX} pack, and only with one", file=sys.stderr)
        return EXIT_ERROR
    try:
        pack_sha, entitlements = (None, None)
        if is_hope_pack:
            blob = _read_bounded(args.pack, MAX_HOPE_BYTES)
            decision, _ = authorize_hope(blob, expected_sha256=args.pack_sha256, key_name=args.key_name,
                                         platform=platform, clock=clock)
        else:
            if args.pack is not None:
                pack_sha, entitlements = _read_pack(args.pack, args.pack_sha256)
            decision = authorize_private_access(pack_sha256=pack_sha, pack_entitlements=entitlements,
                                                platform=platform, clock=clock, fetch=fetch)
    except EntitlementError as exc:
        decision = deny(exc.code, str(exc))
    if args.json:
        print(json.dumps(decision.as_report(), indent=2))
    else:
        verdict = "ALLOWED" if decision.allowed else f"DENIED ({decision.code})"
        print(f"[Helen] private access {verdict}: {decision.message}",
              file=sys.stdout if decision.allowed else sys.stderr)
    return EXIT_OK if decision.allowed else EXIT_DENIED


if __name__ == "__main__":
    raise SystemExit(main())
