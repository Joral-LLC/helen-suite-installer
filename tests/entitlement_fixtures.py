"""Synthetic fixtures for the helen.entitlements/1 tests. Standard library only.

Every key is generated at test time (nothing secret is stored in the repository), every SID is a
made-up example in the S-1-5-21 domain form, and every host is under example.test."""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass

SID_ALICE = "S-1-5-21-1000000001-2000000002-3000000003-1001"
SID_BOB = "S-1-5-21-1000000001-2000000002-3000000003-1002"
SID_MALLORY = "S-1-5-21-1000000001-2000000002-3000000003-1066"
ENDPOINT = "https://entitlements.example.test/v1/org-access"

_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _probable_prime(n: int, rounds: int = 32) -> bool:
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int, e: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if candidate % e != 1 and _probable_prime(candidate):
            return candidate


# --- minimal DER encoder ----------------------------------------------------

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def der_int(value: int) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return der(0x02, body)


def der_seq(*items: bytes) -> bytes:
    return der(0x30, b"".join(items))


def der_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        out.extend(reversed(chunk))
    return der(0x06, bytes(out))


def rsa_spki(n: int, e: int, *, oid: str = "1.2.840.113549.1.1.1", null_params: bool = True) -> bytes:
    alg = der_seq(der_oid(oid), der(0x05, b"")) if null_params else der_seq(der_oid(oid))
    return der_seq(alg, der(0x03, b"\x00" + der_seq(der_int(n), der_int(e))))


@dataclass
class SyntheticKey:
    n: int
    e: int
    d: int

    @property
    def spki(self) -> bytes:
        return rsa_spki(self.n, self.e)

    @property
    def kid(self) -> str:
        return hashlib.sha256(self.spki).hexdigest()

    def sign(self, message: bytes) -> bytes:
        k = (self.n.bit_length() + 7) // 8
        t = _SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(k, "big")


def generate_key(bits: int = 3072, e: int = 65537) -> SyntheticKey:
    while True:
        p = _prime(bits // 2, e)
        q = _prime(bits - bits // 2, e)
        n = p * q
        if p != q and n.bit_length() == bits:
            return SyntheticKey(n, e, pow(e, -1, (p - 1) * (q - 1)))


_KEY_CACHE: dict[str, SyntheticKey] = {}


def key(name: str) -> SyntheticKey:
    """One generated key per name per test process."""
    if name not in _KEY_CACHE:
        _KEY_CACHE[name] = generate_key()
    return _KEY_CACHE[name]


# --- documents --------------------------------------------------------------

def b64url(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def stamp(seconds: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(seconds)))


def claims(mode: str, *, now: float, grants: list[tuple[str, list[str]]], nonce: str | None = None,
           ttl: int | None = None, issued_offset: int = -60, **override: object) -> dict:
    ttl = ttl if ttl is not None else (600 if mode == "remote" else 3600)
    issued = int(now) + issued_offset
    doc = {"schema": "helen.entitlements/1", "audience": "helen-suite-g4", "mode": mode,
           "issued_at": stamp(issued), "expires_at": stamp(issued + ttl), "nonce": nonce,
           "grants": [{"subject": s, "capabilities": caps} for s, caps in grants]}
    doc.update(override)
    return doc


def encode_claims(doc: dict) -> bytes:
    return json.dumps(doc, separators=(",", ":")).encode("utf-8")


def envelope(signer: SyntheticKey, payload: bytes, *, kid: str | None = None, signature: bytes | None = None) -> bytes:
    sig = signature if signature is not None else signer.sign(b"helen.entitlements/1\x00" + payload)
    return json.dumps({"kid": kid or signer.kid, "payload": b64url(payload), "signature": b64url(sig)}).encode("utf-8")


def enrollment_remote(*keys: SyntheticKey, endpoint: str = ENDPOINT) -> bytes:
    return json.dumps({"schema": "helen.entitlements-enrollment/1", "audience": "helen-suite-g4", "mode": "remote",
                       "keys": [{"kid": k.kid, "purpose": "remote", "spki": b64url(k.spki)} for k in keys],
                       "remote": {"endpoint": endpoint}}).encode("utf-8")


def enrollment_static(signer: SyntheticKey, pack_sha256: str, subjects: list[str] | None = None) -> bytes:
    return json.dumps({"schema": "helen.entitlements-enrollment/1", "audience": "helen-suite-g4",
                       "mode": "g5a-static",
                       "keys": [{"kid": signer.kid, "purpose": "g5a-static", "spki": b64url(signer.spki)}],
                       "g5aStatic": {"signerKid": signer.kid, "packSha256": pack_sha256,
                                     "subjects": subjects if subjects is not None else sorted([SID_ALICE, SID_BOB])}
                       }).encode("utf-8")


class FixedClock:
    """A TrustedClock stand-in for tests that never rolls back."""

    def __init__(self, now: float) -> None:
        self.value = now

    def now(self) -> int:
        return int(self.value)
