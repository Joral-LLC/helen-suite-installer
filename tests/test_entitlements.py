"""Tests for installer/windows/helen_entitlements.py and the First-Run Wizard private-access gate.

All keys are generated at test time, all SIDs are synthetic S-1-5-21 examples and all hosts are
under example.test. On Windows the signature is checked by the real CNG path and SIDs go through
the real Win32 conversion; elsewhere the test platform uses small pure-Python stand-ins, and the
production platform is shown to deny."""
from __future__ import annotations

import contextlib
import functools
import hashlib
import io
import json
import os
import socket
import ssl
import threading
import time
import unittest
import zipfile
from pathlib import Path

import entitlement_fixtures as F
import support
from test_first_run_wizard import Sandbox

E = support.load_module("helen_entitlements", support.WINDOWS_DIR / "helen_entitlements.py")
WIZ = support.wizard()
ON_WINDOWS = os.name == "nt"

NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
PACK_SHA = hashlib.sha256(b"synthetic org pack").hexdigest()
ORG = ["org-access"]
STATIC_GRANTS = [(F.SID_ALICE, ORG), (F.SID_BOB, ORG)]
_MISSING = object()


def _py_sid_bytes(text: str) -> bytes:
    parts = text.split("-")
    subs = [int(x) for x in parts[3:]]
    return bytes([1, len(subs)]) + int(parts[2]).to_bytes(6, "big") + b"".join(s.to_bytes(4, "little") for s in subs)


def _py_sid_text(raw: bytes) -> str:
    subs = [int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "little") for i in range(raw[1])]
    return "S-1-" + str(int.from_bytes(raw[2:8], "big")) + "".join(f"-{s}" for s in subs)


class FakePlatform(E.WindowsPlatform):
    """Real Windows SID conversion and CNG where available; a chosen user and enrollment."""

    def __init__(self, user: str = F.SID_ALICE, enrollment: bytes | None = None) -> None:
        self.user = user
        self.enrollment = enrollment
        self.verify_calls = 0

    def read_enrollment(self) -> bytes | None:
        return self.enrollment

    def current_user_sid(self) -> bytes:
        return self.sid_to_bytes(self.user)

    def sid_to_bytes(self, sid: str) -> bytes:
        return super().sid_to_bytes(sid) if ON_WINDOWS else _py_sid_bytes(sid)

    def sid_to_string(self, sid: bytes) -> str:
        return super().sid_to_string(sid) if ON_WINDOWS else _py_sid_text(sid)

    def rsa_verify(self, modulus: int, exponent: int, digest: bytes, signature: bytes) -> bool:
        self.verify_calls += 1
        if ON_WINDOWS:
            return super().rsa_verify(modulus, exponent, digest, signature)
        em = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(384, "big")
        t = bytes.fromhex("3031300d060960864801650304020105000420") + digest
        return em == b"\x00\x01" + b"\xff" * (384 - len(t) - 3) + b"\x00" + t


def signer() -> F.SyntheticKey:
    return F.key("static-signer")


def static_envelope(key: F.SyntheticKey | None = None, grants=STATIC_GRANTS, now: int = NOW, **kw) -> bytes:
    return F.envelope(key or signer(), F.encode_claims(F.claims("g5a-static", now=now, grants=grants, **kw)))


def static_decision(envelope: bytes | None, *, user: str = F.SID_ALICE, enrollment: bytes | None | object = _MISSING,
                    pack_sha: str | None = PACK_SHA, now: int = NOW):
    if enrollment is _MISSING:
        enrollment = F.enrollment_static(signer(), PACK_SHA)
    platform = FakePlatform(user, enrollment)
    return E.authorize_private_access(pack_sha256=pack_sha, pack_entitlements=envelope, platform=platform,
                                      clock=F.FixedClock(now))


class StaticModeTests(unittest.TestCase):
    def test_both_enrolled_users_are_allowed(self):
        for user in (F.SID_ALICE, F.SID_BOB):
            with self.subTest(user=user):
                decision = static_decision(static_envelope(), user=user)
                self.assertTrue(decision.allowed, decision)
                self.assertEqual((decision.mode, decision.subject, decision.kid), ("g5a-static", user, signer().kid))

    def test_a_user_outside_the_allowlist_is_denied(self):
        decision = static_decision(static_envelope(), user=F.SID_MALLORY)
        self.assertEqual((decision.allowed, decision.code), (False, "subject_not_granted"))

    def test_missing_enrollment_denies(self):
        decision = static_decision(static_envelope(), enrollment=None)
        self.assertEqual((decision.allowed, decision.code), (False, "enrollment_missing"))

    def test_pack_digest_must_match_the_enrollment(self):
        for pack_sha in (None, hashlib.sha256(b"other").hexdigest(), "", "x"):
            with self.subTest(pack_sha=pack_sha):
                decision = static_decision(static_envelope(), pack_sha=pack_sha)
                self.assertEqual((decision.allowed, decision.code), (False, "pack_mismatch"))

    def test_pack_digest_is_compared_without_case(self):
        self.assertTrue(static_decision(static_envelope(), pack_sha=PACK_SHA.upper()).allowed)

    def test_a_pinned_pack_without_entitlements_is_denied(self):
        self.assertEqual(static_decision(None).code, "envelope_missing")

    def test_grants_must_be_exactly_the_two_enrolled_sids(self):
        cases = {
            "one user": [(F.SID_ALICE, ORG)],
            "a third user": [(F.SID_ALICE, ORG), (F.SID_BOB, ORG), (F.SID_MALLORY, ORG)],
            "swapped user": [(F.SID_ALICE, ORG), (F.SID_MALLORY, ORG)],
        }
        for name, grants in cases.items():
            with self.subTest(name):
                self.assertEqual(static_decision(static_envelope(grants=grants)).code, "allowlist_mismatch")

    def test_static_nonce_must_be_null(self):
        envelope = static_envelope(nonce=F.b64url(b"n" * 32))
        self.assertEqual(static_decision(envelope).code, "claims_invalid")

    def test_static_lifetime_is_at_most_24_hours(self):
        self.assertTrue(static_decision(static_envelope(ttl=24 * 3600)).allowed)
        self.assertEqual(static_decision(static_envelope(ttl=24 * 3600 + 1)).code, "lifetime_exceeded")

    def test_signer_must_be_the_pinned_kid(self):
        other = F.key("other-signer")
        decision = static_decision(static_envelope(other))
        self.assertEqual(decision.code, "kid_not_enrolled")

    def test_an_envelope_naming_the_pinned_kid_but_signed_by_another_key_fails(self):
        other = F.key("other-signer")
        payload = F.encode_claims(F.claims("g5a-static", now=NOW, grants=STATIC_GRANTS))
        forged = F.envelope(other, payload, kid=signer().kid)
        self.assertEqual(static_decision(forged).code, "signature_invalid")

    def test_claims_for_remote_mode_are_refused_on_a_static_enrollment(self):
        payload = F.encode_claims(F.claims("remote", now=NOW, grants=[(F.SID_ALICE, ORG)], nonce=F.b64url(b"n" * 32)))
        self.assertEqual(static_decision(F.envelope(signer(), payload)).code, "mode_mismatch")


class SignatureTests(unittest.TestCase):
    def payload(self) -> bytes:
        return F.encode_claims(F.claims("g5a-static", now=NOW, grants=STATIC_GRANTS))

    def test_tampered_signature_and_payload_are_refused(self):
        payload = self.payload()
        sig = bytearray(signer().sign(b"helen.entitlements/1\x00" + payload))
        sig[100] ^= 0x01
        self.assertEqual(static_decision(F.envelope(signer(), payload, signature=bytes(sig))).code, "signature_invalid")
        good = signer().sign(b"helen.entitlements/1\x00" + payload)
        altered = payload.replace(b"helen-suite-g4", b"helen-suite-g5")
        self.assertEqual(static_decision(F.envelope(signer(), altered, signature=good)).code, "signature_invalid")

    def test_signature_without_the_domain_prefix_is_refused(self):
        payload = self.payload()
        bare = signer().sign(payload)
        self.assertEqual(static_decision(F.envelope(signer(), payload, signature=bare)).code, "signature_invalid")

    def test_signature_must_be_384_bytes(self):
        payload = self.payload()
        for size in (383, 385, 256):
            with self.subTest(size=size):
                env = F.envelope(signer(), payload, signature=b"\x01" * size)
                self.assertEqual(static_decision(env).code, "envelope_invalid")

    def test_production_platform_uses_cng_on_windows_and_denies_elsewhere(self):
        key = signer()
        n, e = E.parse_rsa_spki(key.spki)
        digest = hashlib.sha256(b"helen.entitlements/1\x00x").digest()
        sig = key.sign(b"helen.entitlements/1\x00x")
        platform = E.default_platform()
        if ON_WINDOWS:
            self.assertIsInstance(platform, E.WindowsPlatform)
            self.assertTrue(platform.rsa_verify(n, e, digest, sig))
            self.assertFalse(platform.rsa_verify(n, e, digest, bytes([sig[0] ^ 1]) + sig[1:]))
            self.assertFalse(platform.rsa_verify(n, e, hashlib.sha256(b"y").digest(), sig))
            # A signature value at or above the modulus (what another key's signature often is) is
            # an invalid signature, not a CNG failure. Before the range check this was flaky.
            for value in (n, n + 1, (1 << 3072) - 1):
                with self.subTest(value=hex(value)[:10]):
                    self.assertFalse(platform.rsa_verify(n, e, digest, value.to_bytes(384, "big")))
        else:
            with self.assertRaises(E.EntitlementError) as ctx:
                platform.rsa_verify(n, e, digest, sig)
            self.assertEqual(ctx.exception.code, "crypto_unavailable")


class EnvelopeFormatTests(unittest.TestCase):
    def doc(self) -> dict:
        return json.loads(static_envelope())

    def code_for(self, raw: bytes) -> str:
        return static_decision(raw).code

    def test_closed_envelope_shape(self):
        doc = self.doc()
        cases = {
            "unknown field": {**doc, "alg": "RS256"},
            "missing kid": {k: v for k, v in doc.items() if k != "kid"},
            "upper-case kid": {**doc, "kid": doc["kid"].upper()},
            "short kid": {**doc, "kid": doc["kid"][:63]},
            "padded payload": {**doc, "payload": doc["payload"] + "=" * (-len(doc["payload"]) % 4 or 4)},
            "standard base64 alphabet": {**doc, "signature": doc["signature"].replace("-", "+").replace("_", "/")
                                         if ("-" in doc["signature"] or "_" in doc["signature"]) else doc["signature"] + "+"},
            "payload not a string": {**doc, "payload": ["x"]},
            "empty payload": {**doc, "payload": ""},
        }
        for name, value in cases.items():
            with self.subTest(name):
                self.assertEqual(self.code_for(json.dumps(value).encode()), "envelope_invalid")

    def test_non_canonical_base64url_is_refused(self):
        with self.assertRaises(E.EntitlementError):
            E.b64url_decode("QR", "x", "envelope_invalid")  # trailing bits set: not canonical
        self.assertEqual(E.b64url_decode("QQ", "x", "c"), b"A")

    def test_bytes_level_refusals(self):
        raw = static_envelope()
        cases = {
            "utf-8 bom": b"\xef\xbb\xbf" + raw,
            "utf-16 bom": b"\xff\xfe" + raw,
            "trailing data": raw + b"{}",
            "trailing text": raw + b" x",
            "two trailing newlines": raw + b"\n\n",
            "leading space": b" " + raw,
            "invalid utf-8": raw[:-1] + b"\xff}",
            "duplicate key": raw[:-1] + b', "kid": "' + json.loads(raw)["kid"].encode() + b'"}',
            "not an object": b"[" + raw + b"]",
            "over 64 KiB": raw[:-1] + b', "x": "' + b"a" * (64 * 1024) + b'"}',
            "NaN constant": raw[:-1] + b', "x": NaN}',
            "number": raw[:-1] + b', "x": 1}',
            "lone surrogate": raw[:-1] + b', "x": "\\ud800"}',
        }
        for name, value in cases.items():
            with self.subTest(name):
                self.assertEqual(self.code_for(value), "envelope_invalid")

    def test_one_final_newline_is_accepted(self):
        self.assertTrue(static_decision(static_envelope() + b"\n").allowed)
        self.assertTrue(static_decision(static_envelope() + b"\r\n").allowed)


class ClaimsTests(unittest.TestCase):
    def code(self, doc: dict | bytes) -> str:
        payload = doc if isinstance(doc, bytes) else F.encode_claims(doc)
        return static_decision(F.envelope(signer(), payload)).code

    def base(self, **kw) -> dict:
        return F.claims("g5a-static", now=NOW, grants=STATIC_GRANTS, **kw)

    def test_closed_claims_shape(self):
        doc = self.base()
        cases = {
            "unknown field": {**doc, "issuer": "x"},
            "missing nonce": {k: v for k, v in doc.items() if k != "nonce"},
            "wrong schema": {**doc, "schema": "helen.entitlements/2"},
            "wrong audience": {**doc, "audience": "helen-suite-g5"},
            "unknown mode": {**doc, "mode": "offline"},
            "timestamp with offset": {**doc, "issued_at": doc["issued_at"].replace("Z", "+00:00")},
            "timestamp with fraction": {**doc, "issued_at": doc["issued_at"][:-1] + ".5Z"},
            "lower-case z": {**doc, "issued_at": doc["issued_at"][:-1] + "z"},
            "impossible date": {**doc, "issued_at": "2027-02-30T00:00:00Z"},
            "expires before issued": {**doc, "expires_at": doc["issued_at"]},
            "grants not a list": {**doc, "grants": {}},
            "empty grants": {**doc, "grants": []},
        }
        for name, value in cases.items():
            with self.subTest(name):
                self.assertEqual(self.code(value), "claims_invalid")

    def test_grant_rules(self):
        cases = {
            "unsorted subjects": [(F.SID_BOB, ORG), (F.SID_ALICE, ORG)],
            "duplicate subject": [(F.SID_ALICE, ORG), (F.SID_ALICE, ORG)],
            "unknown capability": [(F.SID_ALICE, ["org-access", "root"]), (F.SID_BOB, ORG)],
            "empty capabilities": [(F.SID_ALICE, []), (F.SID_BOB, ORG)],
            "duplicate capability": [(F.SID_ALICE, ["org-access", "org-access"]), (F.SID_BOB, ORG)],
            "non-canonical sid": [("S-1-5-21-01-2-3-1001", ORG), (F.SID_BOB, ORG)],
            "lower-case sid": [("s" + F.SID_ALICE[1:], ORG), (F.SID_BOB, ORG)],
            "user name instead of sid": [("alice", ORG), (F.SID_BOB, ORG)],
        }
        for name, grants in cases.items():
            with self.subTest(name):
                self.assertEqual(self.code(self.base() | {
                    "grants": [{"subject": s, "capabilities": c} for s, c in grants]}), "claims_invalid")

    def test_grant_with_extra_field_and_nested_duplicate_key(self):
        doc = self.base()
        doc["grants"][0]["email"] = "x"
        self.assertEqual(self.code(doc), "claims_invalid")
        raw = F.encode_claims(self.base()).replace(b'"capabilities"', b'"capabilities":["org-access"],"capabilities"', 1)
        self.assertEqual(self.code(raw), "claims_invalid")


class TimeTests(unittest.TestCase):
    def test_window_edges(self):
        env = static_envelope(issued_offset=0, ttl=600)
        self.assertTrue(static_decision(env, now=NOW).allowed)  # issued_at == now
        self.assertEqual(static_decision(env, now=NOW - 1).code, "not_yet_valid")
        self.assertTrue(static_decision(env, now=NOW + 599).allowed)
        self.assertEqual(static_decision(env, now=NOW + 600).code, "expired")  # now == expires_at

    def test_recheck_denies_after_expiry(self):
        clock = F.FixedClock(NOW)
        platform = FakePlatform(F.SID_ALICE, F.enrollment_static(signer(), PACK_SHA))
        decision = E.authorize_private_access(pack_sha256=PACK_SHA, pack_entitlements=static_envelope(issued_offset=0,
                                              ttl=600), platform=platform, clock=clock)
        self.assertTrue(decision.allowed)
        clock.value = NOW + 600
        again = decision.recheck()
        self.assertEqual((again.allowed, again.code), (False, "expired"))
        self.assertFalse(again.recheck().allowed)

    def test_unavailable_or_implausible_clock_denies(self):
        def broken() -> float:
            raise OSError("no clock")
        for wall in (broken, lambda: 0.0, lambda: float("nan"), lambda: 1_000_000_000.0):
            with self.subTest(wall=wall):
                clock = E.TrustedClock(wall=wall)
                platform = FakePlatform(F.SID_ALICE, F.enrollment_static(signer(), PACK_SHA))
                decision = E.authorize_private_access(pack_sha256=PACK_SHA, pack_entitlements=static_envelope(),
                                                      platform=platform, clock=clock)
                self.assertEqual(decision.code, "clock_unavailable")

    def test_clock_rollback_denies(self):
        walls = iter([NOW, NOW - 3600])
        monos = iter([100.0, 101.0])
        clock = E.TrustedClock(wall=lambda: next(walls), monotonic=lambda: next(monos))
        self.assertEqual(clock.now(), NOW)
        with self.assertRaises(E.EntitlementError) as ctx:
            clock.now()
        self.assertEqual(ctx.exception.code, "clock_rollback")

    def test_rollback_against_monotonic_time_is_detected(self):
        walls = iter([NOW, NOW + 1, NOW + 2])
        monos = iter([0.0, 1.0, 600.0])  # ten minutes passed but the wall clock moved one second
        clock = E.TrustedClock(wall=lambda: next(walls), monotonic=lambda: next(monos))
        clock.now()
        clock.now()
        with self.assertRaises(E.EntitlementError) as ctx:
            clock.now()
        self.assertEqual(ctx.exception.code, "clock_rollback")

    def test_steady_clock_is_accepted(self):
        state = {"t": float(NOW)}

        def tick() -> float:
            state["t"] += 1
            return state["t"]
        clock = E.TrustedClock(wall=tick, monotonic=lambda: state["t"] - NOW)
        self.assertLess(clock.now(), clock.now())


class EnrollmentTests(unittest.TestCase):
    def code(self, doc: dict | bytes) -> str:
        raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
        return static_decision(static_envelope(), enrollment=raw).code

    def base(self) -> dict:
        return json.loads(F.enrollment_static(signer(), PACK_SHA))

    def test_valid_enrollment_allows(self):
        self.assertTrue(static_decision(static_envelope(), enrollment=json.dumps(self.base()).encode()).allowed)

    def test_closed_enrollment_shape(self):
        doc = self.base()
        fake_spki = F.rsa_spki((1 << 3071) | 1, 3)
        small_spki = F.rsa_spki((1 << 2047) | 1, 65537)
        dsa_spki = F.rsa_spki((1 << 3071) | 1, 65537, oid="1.2.840.10040.4.1")

        def with_key(spki: bytes, **over) -> dict:
            kid = hashlib.sha256(spki).hexdigest()
            key = {"kid": kid, "purpose": "g5a-static", "spki": F.b64url(spki), **over}
            return {**doc, "keys": [key], "g5aStatic": {**doc["g5aStatic"], "signerKid": kid}}
        cases = {
            "unknown field": {**doc, "fallback": "remote"},
            "both mode blocks": {**doc, "remote": {"endpoint": F.ENDPOINT}},
            "wrong block for mode": {**{k: v for k, v in doc.items() if k != "g5aStatic"},
                                     "remote": {"endpoint": F.ENDPOINT}},
            "wrong schema": {**doc, "schema": "helen.entitlements-enrollment/2"},
            "wrong audience": {**doc, "audience": "other"},
            "no keys": {**doc, "keys": []},
            "kid not the key digest": {**doc, "keys": [{**doc["keys"][0], "kid": "0" * 64}]},
            "key for another purpose": {**doc, "keys": [{**doc["keys"][0], "purpose": "remote"}]},
            "exponent 3": with_key(fake_spki),
            "2048-bit key": with_key(small_spki),
            "not rsaEncryption": with_key(dsa_spki),
            "signer not enrolled": {**doc, "g5aStatic": {**doc["g5aStatic"], "signerKid": "1" * 64}},
            "one subject": {**doc, "g5aStatic": {**doc["g5aStatic"], "subjects": [F.SID_ALICE]}},
            "three subjects": {**doc, "g5aStatic": {**doc["g5aStatic"],
                                                    "subjects": [F.SID_ALICE, F.SID_BOB, F.SID_MALLORY]}},
            "same subject twice": {**doc, "g5aStatic": {**doc["g5aStatic"], "subjects": [F.SID_ALICE, F.SID_ALICE]}},
            "unsorted subjects": {**doc, "g5aStatic": {**doc["g5aStatic"], "subjects": [F.SID_BOB, F.SID_ALICE]}},
            "non-canonical subject": {**doc, "g5aStatic": {**doc["g5aStatic"],
                                                           "subjects": ["S-1-5-21-01-2-3-1001", F.SID_BOB]}},
            "upper-case pack digest": {**doc, "g5aStatic": {**doc["g5aStatic"], "packSha256": PACK_SHA.upper()}},
        }
        for name, value in cases.items():
            with self.subTest(name):
                self.assertEqual(self.code(value), "enrollment_invalid")

    def test_damaged_enrollment_bytes(self):
        raw = F.enrollment_static(signer(), PACK_SHA)
        for name, value in {"bom": b"\xef\xbb\xbf" + raw, "trailing": raw + b"x", "truncated": raw[:-1],
                            "duplicate mode": raw[:-1] + b', "mode": "remote"}'}.items():
            with self.subTest(name):
                self.assertEqual(self.code(value), "enrollment_invalid")

    def test_enrollment_present_treats_errors_as_present(self):
        class Broken(E.Platform):
            def read_enrollment(self):
                raise E.EntitlementError("enrollment_invalid", "unreadable")
        self.assertTrue(E.enrollment_present(Broken()))
        self.assertFalse(E.enrollment_present(FakePlatform(enrollment=None)))
        self.assertTrue(E.enrollment_present(FakePlatform(enrollment=b"{}")))

    def test_endpoint_rules(self):
        for url in ("http://entitlements.example.test/x", "https://user@entitlements.example.test/x",
                    "https://entitlements.example.test/x?token=1", "https://entitlements.example.test/x#f",
                    "https:///x", "ftp://entitlements.example.test/x", "https://entitlements.example.test:0/x",
                    " https://entitlements.example.test/x", ""):
            with self.subTest(url):
                with self.assertRaises(E.EntitlementError):
                    E.validate_endpoint(url)
        self.assertEqual(E.validate_endpoint(F.ENDPOINT), F.ENDPOINT)


class RemoteModeTests(unittest.TestCase):
    def fetcher(self, grants=((F.SID_ALICE, ORG),), nonce=_MISSING, key: F.SyntheticKey | None = None, **kw):
        calls: list[tuple[str, str]] = []

        def fetch(endpoint: str, sent: str) -> bytes:
            calls.append((endpoint, sent))
            value = sent if nonce is _MISSING else nonce
            payload = F.encode_claims(F.claims("remote", now=NOW, grants=list(grants), nonce=value, **kw))
            return F.envelope(key or F.key("remote-signer"), payload)
        return fetch, calls

    def decide(self, fetch, *, user=F.SID_ALICE, pack_entitlements: bytes | None = None, enrollment: bytes | None = None):
        platform = FakePlatform(user, enrollment or F.enrollment_remote(F.key("remote-signer")))
        return E.authorize_private_access(platform=platform, clock=F.FixedClock(NOW), fetch=fetch,
                                          pack_entitlements=pack_entitlements, pack_sha256=PACK_SHA)

    def test_granted_user_is_allowed_with_a_fresh_nonce(self):
        fetch, calls = self.fetcher()
        first = self.decide(fetch)
        second = self.decide(fetch)
        self.assertTrue(first.allowed and second.allowed)
        self.assertEqual([c[0] for c in calls], [F.ENDPOINT, F.ENDPOINT])
        self.assertNotEqual(calls[0][1], calls[1][1])
        self.assertEqual(len(E.b64url_decode(calls[0][1], "n", "c")), 32)

    def test_other_user_is_denied(self):
        fetch, _ = self.fetcher()
        self.assertEqual(self.decide(fetch, user=F.SID_BOB).code, "subject_not_granted")

    def test_nonce_must_echo_the_request(self):
        for nonce in (None, F.b64url(b"z" * 32)):
            with self.subTest(nonce=nonce):
                fetch, _ = self.fetcher(nonce=nonce)
                self.assertEqual(self.decide(fetch).code, "nonce_mismatch")

    def test_exactly_one_grant(self):
        fetch, _ = self.fetcher(grants=((F.SID_ALICE, ORG), (F.SID_BOB, ORG)))
        self.assertEqual(self.decide(fetch).code, "grant_mismatch")

    def test_remote_lifetime_is_at_most_15_minutes(self):
        fetch, _ = self.fetcher(ttl=15 * 60)
        self.assertTrue(self.decide(fetch).allowed)
        fetch, _ = self.fetcher(ttl=15 * 60 + 1)
        self.assertEqual(self.decide(fetch).code, "lifetime_exceeded")

    def test_remote_failure_never_falls_back_to_static_entitlements(self):
        def down(endpoint: str, nonce: str) -> bytes:
            raise E.EntitlementError("remote_unavailable", "offline")
        decision = self.decide(down, pack_entitlements=static_envelope())
        self.assertEqual((decision.allowed, decision.code), (False, "remote_unavailable"))

    def test_static_signer_key_is_not_trusted_for_remote(self):
        fetch, _ = self.fetcher(key=signer())
        self.assertEqual(self.decide(fetch).code, "kid_not_enrolled")

    def test_unexpected_errors_fail_closed(self):
        def boom(endpoint: str, nonce: str) -> bytes:
            raise RuntimeError("unexpected")
        self.assertEqual(self.decide(boom).code, "internal_error")

        class Broken(FakePlatform):
            def current_user_sid(self) -> bytes:
                raise KeyError("token")
        decision = E.authorize_private_access(platform=Broken(enrollment=F.enrollment_remote(F.key("remote-signer"))),
                                              clock=F.FixedClock(NOW), fetch=boom)
        self.assertEqual((decision.allowed, decision.code), (False, "internal_error"))


class _FakeResponse:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._body = io.BytesIO(body)
        self._headers = headers or {}

    def getheader(self, name: str):
        return self._headers.get(name)

    def read(self, n: int) -> bytes:
        return self._body.read(n)


class _FakeConnection:
    def __init__(self, response: _FakeResponse) -> None:
        self.response = response
        self.requests: list[tuple[str, str, dict]] = []
        self.sock = None
        self.closed = False

    def request(self, method: str, target: str, headers: dict) -> None:
        self.requests.append((method, target, headers))

    def getresponse(self) -> _FakeResponse:
        return self.response

    def close(self) -> None:
        self.closed = True


class FetchTests(unittest.TestCase):
    def fetch(self, response: _FakeResponse, **kw) -> tuple[bytes, _FakeConnection, list]:
        conn = _FakeConnection(response)
        seen: list = []

        def factory(host, port, timeout, context):
            seen.append((host, port, timeout, context))
            return conn
        return E.fetch_remote(F.ENDPOINT, "bm9uY2U", connection_factory=factory, **kw), conn, seen

    def test_get_with_nonce_and_strict_tls(self):
        body, conn, seen = self.fetch(_FakeResponse(200, b'{"x":1}'))
        self.assertEqual(body, b'{"x":1}')
        method, target, headers = conn.requests[0]
        self.assertEqual((method, target, headers["X-Helen-Nonce"]), ("GET", "/v1/org-access", "bm9uY2U"))
        host, port, timeout, context = seen[0]
        self.assertEqual((host, port), ("entitlements.example.test", None))
        self.assertLessEqual(timeout, 5.0)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertTrue(conn.closed)

    def test_redirects_and_errors_are_refused(self):
        for status in (301, 302, 307, 308, 204, 401, 500):
            with self.subTest(status=status):
                with self.assertRaises(E.EntitlementError) as ctx:
                    self.fetch(_FakeResponse(status, b"{}", {"Location": "https://elsewhere.example.test/"}))
                self.assertEqual(ctx.exception.code, "remote_unavailable")

    def test_oversized_responses_are_refused(self):
        big = b"a" * (64 * 1024 + 1)
        for headers in ({"Content-Length": str(len(big))}, {}, {"Content-Length": "-1"}):
            with self.subTest(headers=headers):
                with self.assertRaises(E.EntitlementError):
                    self.fetch(_FakeResponse(200, big, headers))

    def test_deadline_covers_the_whole_exchange(self):
        ticks = iter([0.0, 0.1, 0.2, 0.3, 9.0, 9.0, 9.0])
        with self.assertRaises(E.EntitlementError) as ctx:
            self.fetch(_FakeResponse(200, b"{}"), monotonic=lambda: next(ticks))
        self.assertEqual(ctx.exception.code, "remote_unavailable")

    def test_plain_http_server_on_an_https_endpoint_fails_tls(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)
        port = server.getsockname()[1]

        def serve() -> None:
            with contextlib.suppress(OSError):
                conn, _ = server.accept()
                with conn:
                    conn.recv(4096)
                    conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        threading.Thread(target=serve, daemon=True).start()
        with self.assertRaises(E.EntitlementError) as ctx:
            E.fetch_remote(f"https://127.0.0.1:{port}/v1", "bm9uY2U", deadline=3.0)
        self.assertEqual(ctx.exception.code, "remote_unavailable")

    def test_a_silent_server_hits_the_deadline(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)
        port = server.getsockname()[1]
        start = time.monotonic()
        with self.assertRaises(E.EntitlementError) as ctx:
            E.fetch_remote(f"https://127.0.0.1:{port}/v1", "bm9uY2U", deadline=0.5)
        self.assertEqual(ctx.exception.code, "remote_unavailable")
        self.assertLess(time.monotonic() - start, 4.0)


class ProductionPlatformTests(unittest.TestCase):
    def test_default_authorization_denies_on_an_unprovisioned_machine(self):
        decision = E.authorize_private_access()
        self.assertFalse(decision.allowed)

    def test_token_user_sid_round_trips_on_windows(self):
        platform = E.default_platform()
        if ON_WINDOWS:
            raw = platform.current_user_sid()
            text = platform.sid_to_string(raw)
            self.assertRegex(text, r"^S-1-\d+(-\d+)+$")
            self.assertEqual(platform.sid_to_bytes(text), raw)
        else:
            with self.assertRaises(E.EntitlementError) as ctx:
                platform.current_user_sid()
            self.assertEqual(ctx.exception.code, "identity_unavailable")

    def test_base_platform_denies_everything(self):
        decision = E.authorize_private_access(platform=E.Platform(), clock=F.FixedClock(NOW))
        self.assertEqual(decision.code, "enrollment_missing")


def make_pack(entitlements: bytes | None, extra: dict[str, bytes] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("org-pack.json", json.dumps({"serverUrl": "https://helen.example.test"}))
        if entitlements is not None:
            archive.writestr("entitlements.json", entitlements)
        for name, data in (extra or {}).items():
            archive.writestr(name, data)
    return buffer.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox(self)

    def run_cli(self, *argv: str, platform=None) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = E.main(list(argv), platform=platform, clock=F.FixedClock(NOW))
        return code, out.getvalue() + err.getvalue()

    def test_check_with_a_pinned_pack(self):
        data = make_pack(static_envelope())
        sha = hashlib.sha256(data).hexdigest()
        pack = self.box.base / "org-pack.zip"
        pack.write_bytes(data)
        platform = FakePlatform(F.SID_ALICE, F.enrollment_static(signer(), sha))
        code, out = self.run_cli("check", "--pack", str(pack), "--pack-sha256", sha, "--json", platform=platform)
        self.assertEqual(code, 0, out)
        self.assertTrue(json.loads(out)["allowed"])
        code, _ = self.run_cli("check", "--pack", str(pack), "--pack-sha256", "0" * 64, platform=platform)
        self.assertEqual(code, 2)
        code, _ = self.run_cli("check", "--pack", str(pack), platform=platform)
        self.assertEqual(code, 1)
        code, _ = self.run_cli("check", platform=FakePlatform(enrollment=None))
        self.assertEqual(code, 2)

    def test_pack_with_two_entitlement_files_is_refused(self):
        data = make_pack(static_envelope(), {"Entitlements.JSON": b"{}"})
        with self.assertRaises(E.EntitlementError):
            E.pack_entitlements_from_zip(data)
        self.assertIsNone(E.pack_entitlements_from_zip(make_pack(None)))


class WizardGateTests(unittest.TestCase):
    """The First-Run Wizard applies a private Org Pack only for an entitled Windows user."""

    def setUp(self) -> None:
        self.box = Sandbox(self)

    def pack(self, entitlements: bytes | None) -> tuple[Path, str]:
        data = make_pack(entitlements)
        path = self.box.base / "packs" / "org-pack.zip"
        self.box.write(path, data)
        return path, hashlib.sha256(data).hexdigest()

    def run_wizard(self, path: Path, sha: str, platform, *extra: str, clock=None) -> tuple[int, dict]:
        access = functools.partial(WIZ.default_private_access, platform=platform, clock=clock or F.FixedClock(NOW))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = WIZ.main(["--json", "--non-interactive", "--providers", "none", "--org-pack", str(path),
                             "--org-pack-sha256", sha, *extra], env=self.box.env, access=access)
        return code, json.loads(out.getvalue())

    def test_private_pack_without_enrollment_is_refused_before_any_write(self):
        path, sha = self.pack(static_envelope())
        before = self.box.tree()
        code, report = self.run_wizard(path, sha, FakePlatform(enrollment=None))
        self.assertEqual((code, report["error"]["code"]), (2, "private-access"))
        self.assertIn("enrollment_missing", report["error"]["message"])
        self.assertEqual(self.box.tree(), before)

    def test_private_pack_is_applied_for_an_enrolled_user(self):
        path, sha = self.pack(static_envelope())
        code, report = self.run_wizard(path, sha, FakePlatform(F.SID_BOB, F.enrollment_static(signer(), sha)))
        self.assertEqual(code, 0, report)
        self.assertTrue(report["privateAccess"]["allowed"])
        self.assertEqual(report["privateAccess"]["mode"], "g5a-static")
        self.assertTrue((self.box.state_dir / "org-pack" / sha[:16] / "org-pack.json").is_file())

    def test_private_pack_is_refused_for_another_user(self):
        path, sha = self.pack(static_envelope())
        before = self.box.tree()
        code, report = self.run_wizard(path, sha, FakePlatform(F.SID_MALLORY, F.enrollment_static(signer(), sha)))
        self.assertEqual((code, report["error"]["code"]), (2, "private-access"))
        self.assertIn("subject_not_granted", report["error"]["message"])
        self.assertEqual(self.box.tree(), before)

    def test_public_pack_on_an_unenrolled_machine_needs_no_entitlement(self):
        path, sha = self.pack(None)
        code, report = self.run_wizard(path, sha, FakePlatform(enrollment=None))
        self.assertEqual(code, 0, report)
        self.assertIsNone(report["privateAccess"])

    def test_every_pack_is_gated_on_an_enrolled_machine(self):
        path, sha = self.pack(None)
        code, report = self.run_wizard(path, sha, FakePlatform(F.SID_ALICE, F.enrollment_static(signer(), PACK_SHA)))
        self.assertEqual((code, report["error"]["code"]), (2, "private-access"))
        self.assertIn("pack_mismatch", report["error"]["message"])

    def test_localhost_test_exception_never_applies_to_a_private_pack(self):
        path, sha = self.pack(static_envelope())
        platform = FakePlatform(F.SID_ALICE, F.enrollment_static(signer(), sha))
        code, report = self.run_wizard(path, sha, platform, "--allow-insecure-local")
        self.assertEqual((code, report["error"]["code"]), (2, "private-access"))
        code, report = self.run_wizard(path, sha, platform, "--mode", "server", "--server-url",
                                       "http://127.0.0.1:8787", "--allow-insecure-local")
        self.assertEqual((code, report["error"]["code"]), (2, "private-access"))

    def test_access_is_rechecked_right_before_the_first_write(self):
        path, sha = self.pack(static_envelope(issued_offset=0, ttl=600))
        platform = FakePlatform(F.SID_ALICE, F.enrollment_static(signer(), sha))

        class Expiring:
            def __init__(self) -> None:
                self.calls = 0

            def now(self) -> int:
                self.calls += 1
                return NOW if self.calls == 1 else NOW + 600
        before = self.box.tree()
        code, report = self.run_wizard(path, sha, platform, clock=Expiring())
        self.assertEqual((code, report["error"]["code"]), (2, "private-access"))
        self.assertIn("expired", report["error"]["message"])
        self.assertEqual({p for p in self.box.tree() if "State" in p}, {p for p in before if "State" in p})

    def test_missing_verifier_refuses_private_packs(self):
        path, sha = self.pack(static_envelope())
        saved = (WIZ.ENTITLEMENTS_MODULE, WIZ._ENTITLEMENTS, E)
        WIZ.ENTITLEMENTS_MODULE = "helen_entitlements_missing.py"
        WIZ._ENTITLEMENTS = None

        def restore() -> None:
            WIZ.ENTITLEMENTS_MODULE, WIZ._ENTITLEMENTS = saved[0], saved[1]
        self.addCleanup(restore)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = WIZ.main(["--json", "--non-interactive", "--providers", "none", "--org-pack", str(path),
                             "--org-pack-sha256", sha], env=self.box.env)
        report = json.loads(out.getvalue())
        self.assertEqual((code, report["error"]["code"]), (2, "private-access"))


if __name__ == "__main__":
    unittest.main()
