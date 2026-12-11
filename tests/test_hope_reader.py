"""Tests for the encrypted Org Pack reader (helen.orgpack.enc/1, ".hope") in helen_entitlements.py.

Synthetic only: keys are generated at test time, SIDs are made-up S-1-5-21 examples and the
endpoint is under example.test. The recipient key stands in for a Software KSP key (RSA-OAEP with
SHA-256 in pure Python); AES-256-GCM goes through the real Windows CNG path, so these tests run on
Windows only.

Order checked by these tests, per the G4a contract: trusted ciphertext SHA-256 before any parsing,
then HOPE1\\0 + 4-byte big-endian header length + strict header, then the key's non-exportable and
decrypt-only policy, recipient kid, RSA-OAEP-SHA-256 unwrap, AES-256-GCM tag over the header as
AAD, the plaintext ZIP members, org-pack.json, the TokenUser SID grant, and the nonce rule
(single-use 32-byte nonce in remote mode, null in g5a-static)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import struct
import unittest
import zipfile

import entitlement_fixtures as F
import support

E = support.load_module("helen_entitlements", support.WINDOWS_DIR / "helen_entitlements.py")
ON_WINDOWS = os.name == "nt"
NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
ORG = ["org-access"]
KEY_NAME = "helen-orgpack-synthetic"


# --- RSA-OAEP with SHA-256 and MGF1-SHA-256 (RFC 8017), for synthetic keys only ---------------

def _mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def oaep_encrypt(key: F.SyntheticKey, message: bytes) -> bytes:
    k = (key.n.bit_length() + 7) // 8
    h_len = 32
    l_hash = hashlib.sha256(b"").digest()
    db = l_hash + b"\x00" * (k - len(message) - 2 * h_len - 2) + b"\x01" + message
    seed = secrets.token_bytes(h_len)
    masked_db = bytes(a ^ b for a, b in zip(db, _mgf1(seed, k - h_len - 1)))
    masked_seed = bytes(a ^ b for a, b in zip(seed, _mgf1(masked_db, h_len)))
    em = b"\x00" + masked_seed + masked_db
    return pow(int.from_bytes(em, "big"), key.e, key.n).to_bytes(k, "big")


def oaep_decrypt(key: F.SyntheticKey, data: bytes) -> bytes:
    k = (key.n.bit_length() + 7) // 8
    h_len = 32
    em = pow(int.from_bytes(data, "big"), key.d, key.n).to_bytes(k, "big")
    masked_seed, masked_db = em[1:1 + h_len], em[1 + h_len:]
    seed = bytes(a ^ b for a, b in zip(masked_seed, _mgf1(masked_db, h_len)))
    db = bytes(a ^ b for a, b in zip(masked_db, _mgf1(seed, k - h_len - 1)))
    if em[0] != 0 or db[:h_len] != hashlib.sha256(b"").digest():
        raise E.EntitlementError("hope_unwrap_failed", "OAEP decoding failed")
    rest = db[h_len:].lstrip(b"\x00")
    if not rest.startswith(b"\x01"):
        raise E.EntitlementError("hope_unwrap_failed", "OAEP decoding failed")
    return rest[1:]


class SyntheticRecipientKey(E.RecipientKey):
    """A stand-in for the enrolled user's Software KSP key."""

    def __init__(self, key: F.SyntheticKey, *, export_policy: int = 0,
                 usage: int = E.NCRYPT_ALLOW_DECRYPT_FLAG) -> None:
        self.key = key
        self._export = export_policy
        self._usage = usage
        self.decrypts = 0
        self.closed = False

    def public_spki(self) -> bytes:
        return self.key.spki

    def export_policy(self) -> int:
        return self._export

    def key_usage(self) -> int:
        return self._usage

    def decrypt_oaep_sha256(self, data: bytes) -> bytes:
        self.decrypts += 1
        return oaep_decrypt(self.key, data)

    def close(self) -> None:
        self.closed = True


class HopePlatform(E.WindowsPlatform):
    """Real Windows SID conversion, CNG signature check and AES-GCM; a chosen user, enrollment and key."""

    def __init__(self, user: str, enrollment: bytes | None, recipient: SyntheticRecipientKey) -> None:
        self.user = user
        self.enrollment = enrollment
        self.recipient = recipient
        self.key_opens = 0

    def read_enrollment(self) -> bytes | None:
        return self.enrollment

    def current_user_sid(self) -> bytes:
        return self.sid_to_bytes(self.user)

    def open_recipient_key(self, key_name: str) -> E.RecipientKey:
        self.key_opens += 1
        return self.recipient


def plaintext_zip(entitlements: bytes, *, mode: str, signer: F.SyntheticKey, extra: dict[str, bytes] | None = None,
                  manifest_override: dict | None = None) -> bytes:
    manifest = {"schema": "helen.orgpack/1", "org_id": "example-org", "mode": mode,
                "entitlements": {"file": "entitlements.json", "sha256": hashlib.sha256(entitlements).hexdigest()},
                "signer_kid": signer.kid, "created_at": F.stamp(NOW - 3600)}
    manifest.update(manifest_override or {})
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted({"entitlements.json": entitlements,
                                  "org-pack.json": json.dumps(manifest).encode("utf-8"), **(extra or {})}.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
    return buffer.getvalue()


def seal(plaintext: bytes, recipient: F.SyntheticKey, *, header_override: dict | None = None,
         cek: bytes | None = None) -> bytes:
    cek = cek or secrets.token_bytes(32)
    iv = secrets.token_bytes(12)
    header = {"schema": "helen.orgpack.enc/1", "alg": "RSA-OAEP-256+A256GCM", "recipient_kid": recipient.kid,
              "wrapped_key": F.b64url(oaep_encrypt(recipient, cek)), "nonce": F.b64url(iv)}
    header.update(header_override or {})
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    prefix = E.HOPE_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
    ciphertext, tag = E.aes_gcm_encrypt(cek, iv, plaintext, prefix)
    return prefix + ciphertext + tag


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(ON_WINDOWS, "AES-256-GCM and SID conversion use Windows CNG and advapi32")
class HopeReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.signer = F.key("static-signer")
        cls.remote_signer = F.key("remote-signer")
        cls.recipient = F.key("hope-recipient")
        cls.other_recipient = F.key("hope-other-recipient")

    # -- builders ---------------------------------------------------------

    def static_pack(self, **zip_kw) -> tuple[bytes, bytes]:
        claims = F.claims("g5a-static", now=NOW, grants=[(F.SID_ALICE, ORG), (F.SID_BOB, ORG)])
        envelope = F.envelope(self.signer, F.encode_claims(claims))
        zipped = plaintext_zip(envelope, mode="g5a-static", signer=self.signer, **zip_kw)
        return zipped, seal(zipped, self.recipient)

    def platform(self, *, user: str = F.SID_ALICE, enrollment: bytes | None = None,
                 recipient: SyntheticRecipientKey | None = None, pack_sha: str | None = None) -> HopePlatform:
        if enrollment is None:
            enrollment = F.enrollment_static(self.signer, pack_sha or "0" * 64)
        return HopePlatform(user, enrollment, recipient or SyntheticRecipientKey(self.recipient))

    def authorize(self, blob: bytes, platform: HopePlatform, *, pin: str | None = None, **kw):
        return E.authorize_hope(blob, expected_sha256=pin or sha(blob), key_name=KEY_NAME, platform=platform,
                                clock=F.FixedClock(NOW), **kw)

    # -- static mode ------------------------------------------------------

    def test_enrolled_user_opens_a_static_pack(self):
        zipped, blob = self.static_pack()
        plat = self.platform(pack_sha=sha(zipped))
        decision, pack = self.authorize(blob, plat)
        self.assertTrue(decision.allowed, decision.message)
        self.assertEqual(decision.mode, "g5a-static")
        self.assertEqual(pack.plaintext, zipped)
        self.assertEqual(pack.ciphertext_sha256, sha(blob))
        self.assertEqual(pack.org_id, "example-org")
        self.assertTrue(plat.recipient.closed)
        self.assertEqual(plat.recipient.decrypts, 1)

    def test_other_windows_user_is_denied(self):
        zipped, blob = self.static_pack()
        decision, _ = self.authorize(blob, self.platform(user=F.SID_MALLORY, pack_sha=sha(zipped)))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "subject_not_granted")

    def test_token_user_must_be_a_five_sub_authority_account_sid(self):
        zipped, blob = self.static_pack()
        decision, _ = self.authorize(blob, self.platform(user="S-1-5-18", pack_sha=sha(zipped)))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "identity_unavailable")

    def test_plaintext_zip_must_match_the_enrolled_pin(self):
        _, blob = self.static_pack()
        decision, _ = self.authorize(blob, self.platform(pack_sha=sha(b"another pack")))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "pack_mismatch")

    def test_static_claims_with_a_nonce_are_refused(self):
        claims = F.claims("g5a-static", now=NOW, grants=[(F.SID_ALICE, ORG), (F.SID_BOB, ORG)],
                          nonce=F.b64url(secrets.token_bytes(32)))
        zipped = plaintext_zip(F.envelope(self.signer, F.encode_claims(claims)), mode="g5a-static",
                               signer=self.signer)
        decision, _ = self.authorize(seal(zipped, self.recipient), self.platform(pack_sha=sha(zipped)))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "claims_invalid")

    # -- ciphertext pin first ----------------------------------------------

    def test_ciphertext_pin_is_checked_before_parsing_or_key_use(self):
        zipped, blob = self.static_pack()
        for label, data in (("good file, wrong pin", blob), ("garbage", b"not a hope file at all")):
            with self.subTest(label):
                plat = self.platform(pack_sha=sha(zipped))
                decision, pack = self.authorize(data, plat, pin=sha(b"trusted pin of something else"))
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.code, "pack_mismatch")
                self.assertIsNone(pack)
                self.assertEqual(plat.key_opens, 0)

    # -- container framing -------------------------------------------------

    def test_magic_and_header_length_are_enforced(self):
        zipped, blob = self.static_pack()
        start = len(E.HOPE_MAGIC)
        cases = {
            "wrong magic": b"HOPE2\x00" + blob[start:],
            "zero header length": blob[:start] + struct.pack(">I", 0) + blob[start + 4:],
            "header past the end": blob[:start] + struct.pack(">I", len(blob)) + blob[start + 4:],
            "oversized header length": blob[:start] + struct.pack(">I", E.MAX_HOPE_HEADER + 1) + blob[start + 4:],
        }
        for label, data in cases.items():
            with self.subTest(label):
                plat = self.platform(pack_sha=sha(zipped))
                decision, _ = self.authorize(data, plat)  # pinned to the damaged bytes themselves
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.code, "hope_invalid")
                self.assertEqual(plat.key_opens, 0)

    def test_header_fields_are_closed(self):
        zipped, _ = self.static_pack()
        for label, override in (("unknown alg", {"alg": "RSA1_5+A128GCM"}),
                                ("short iv", {"nonce": F.b64url(b"123")}),
                                ("extra field", {"zip": "deflate"})):
            with self.subTest(label):
                blob = seal(zipped, self.recipient, header_override=override)
                decision, _ = self.authorize(blob, self.platform(pack_sha=sha(zipped)))
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.code, "hope_invalid")

    # -- key policy and unwrap ---------------------------------------------

    def test_key_must_be_non_exportable_and_decrypt_only_on_every_open(self):
        zipped, blob = self.static_pack()
        for label, recipient in (
                ("exportable", SyntheticRecipientKey(self.recipient, export_policy=0x1)),
                ("decrypt and sign", SyntheticRecipientKey(self.recipient, usage=0x1 | 0x2)),
                ("sign only", SyntheticRecipientKey(self.recipient, usage=0x2))):
            with self.subTest(label):
                plat = self.platform(recipient=recipient, pack_sha=sha(zipped))
                decision, _ = self.authorize(blob, plat)
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.code, "key_policy")
                self.assertEqual(recipient.decrypts, 0)
                self.assertTrue(recipient.closed)

    def test_pack_sealed_for_another_key_is_refused_before_unwrap(self):
        zipped, blob = self.static_pack()
        recipient = SyntheticRecipientKey(self.other_recipient)
        decision, _ = self.authorize(blob, self.platform(recipient=recipient, pack_sha=sha(zipped)))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "recipient_kid_mismatch")
        self.assertEqual(recipient.decrypts, 0)

    # -- AES-256-GCM -------------------------------------------------------

    def test_gcm_tag_covers_ciphertext_and_header(self):
        zipped, blob = self.static_pack()
        header_len = struct.unpack_from(">I", blob, len(E.HOPE_MAGIC))[0]
        body = len(E.HOPE_MAGIC) + 4 + header_len
        flipped_cipher = blob[:body] + bytes([blob[body] ^ 0x01]) + blob[body + 1:]
        flipped_tag = blob[:-1] + bytes([blob[-1] ^ 0x80])
        # Same header fields, other byte order: still strict JSON, but the AAD no longer matches.
        header = json.loads(blob[len(E.HOPE_MAGIC) + 4:body])
        reordered = json.dumps(dict(reversed(list(header.items()))), separators=(",", ":")).encode("utf-8")
        self.assertEqual(len(reordered), header_len)
        swapped_header = blob[:len(E.HOPE_MAGIC) + 4] + reordered + blob[body:]
        for label, data in (("ciphertext", flipped_cipher), ("tag", flipped_tag), ("header", swapped_header)):
            with self.subTest(label):
                decision, _ = self.authorize(data, self.platform(pack_sha=sha(zipped)))
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.code, "hope_tag_mismatch")

    # -- plaintext ZIP and org-pack.json ------------------------------------

    def test_plaintext_must_hold_exactly_the_two_members(self):
        claims = F.claims("g5a-static", now=NOW, grants=[(F.SID_ALICE, ORG), (F.SID_BOB, ORG)])
        envelope = F.envelope(self.signer, F.encode_claims(claims))
        zipped = plaintext_zip(envelope, mode="g5a-static", signer=self.signer, extra={"readme.txt": b"hi"})
        decision, _ = self.authorize(seal(zipped, self.recipient), self.platform(pack_sha=sha(zipped)))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "orgpack_invalid")

    def test_org_pack_json_binds_the_entitlements_digest_and_signer(self):
        claims = F.claims("g5a-static", now=NOW, grants=[(F.SID_ALICE, ORG), (F.SID_BOB, ORG)])
        envelope = F.envelope(self.signer, F.encode_claims(claims))
        for label, override in (
                ("digest", {"entitlements": {"file": "entitlements.json", "sha256": "0" * 64}}),
                ("signer", {"signer_kid": self.remote_signer.kid}),
                ("schema", {"schema": "helen.orgpack/2"})):
            with self.subTest(label):
                zipped = plaintext_zip(envelope, mode="g5a-static", signer=self.signer, manifest_override=override)
                decision, _ = self.authorize(seal(zipped, self.recipient), self.platform(pack_sha=sha(zipped)))
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.code, "orgpack_invalid")

    def test_pack_mode_must_match_the_enrollment(self):
        claims = F.claims("g5a-static", now=NOW, grants=[(F.SID_ALICE, ORG), (F.SID_BOB, ORG)])
        zipped = plaintext_zip(F.envelope(self.signer, F.encode_claims(claims)), mode="remote", signer=self.signer)
        decision, _ = self.authorize(seal(zipped, self.recipient), self.platform(pack_sha=sha(zipped)))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "mode_mismatch")

    # -- remote mode: single-use expected nonce ------------------------------

    def remote_pack(self, nonce: str | None) -> bytes:
        claims = F.claims("remote", now=NOW, grants=[(F.SID_ALICE, ORG)], nonce=nonce)
        envelope = F.envelope(self.remote_signer, F.encode_claims(claims))
        return seal(plaintext_zip(envelope, mode="remote", signer=self.remote_signer), self.recipient)

    def remote_platform(self) -> HopePlatform:
        return self.platform(enrollment=F.enrollment_remote(self.remote_signer))

    def test_remote_pack_needs_the_issued_nonce_and_uses_it_once(self):
        ledger = E.NonceLedger()
        nonce = ledger.issue()
        self.assertEqual(len(E.b64url_decode(nonce, "nonce", "x")), 32)
        blob = self.remote_pack(nonce)
        decision, _ = self.authorize(blob, self.remote_platform(), expected_nonce=nonce, nonces=ledger)
        self.assertTrue(decision.allowed, decision.message)
        self.assertEqual(decision.mode, "remote")
        replay, _ = self.authorize(blob, self.remote_platform(), expected_nonce=nonce, nonces=ledger)
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.code, "nonce_replayed")

    def test_remote_pack_with_another_nonce_is_refused(self):
        ledger = E.NonceLedger()
        issued = ledger.issue()
        blob = self.remote_pack(F.b64url(secrets.token_bytes(32)))
        decision, _ = self.authorize(blob, self.remote_platform(), expected_nonce=issued, nonces=ledger)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "nonce_mismatch")

    def test_wizard_caller_passes_the_issued_nonce_and_it_is_used_once(self):
        """Item 6: the nonce-bound remote .hope path works through first_run_wizard's own
        default_private_access (the caller that opens .hope packs), and a replay is refused."""
        from unittest import mock
        wiz = support.wizard()
        ledger = E.NonceLedger()
        nonce = ledger.issue()
        blob = self.remote_pack(nonce)
        pack = wiz.OrgPack(sha(blob), "hope", "file", blob, None, key_name=KEY_NAME)
        with mock.patch.object(wiz, "load_entitlements_module", return_value=E):
            access = wiz.default_private_access(pack, self.remote_platform(), F.FixedClock(NOW),
                                                expected_nonce=nonce, nonces=ledger)
            self.assertTrue(access.allowed, getattr(access, "message", access))
            self.assertEqual(access.decision.mode, "remote")
            replay = wiz.default_private_access(pack, self.remote_platform(), F.FixedClock(NOW),
                                                expected_nonce=nonce, nonces=ledger)
            self.assertFalse(replay.allowed)
            self.assertEqual(replay.code, "nonce_replayed")
            # Without a challenge the wizard never trusts pack-carried remote claims: it fetches live.
            fetched = []

            def offline(endpoint, issued, **kw):
                fetched.append(issued)
                raise E.EntitlementError("endpoint_unreachable", "synthetic: offline")

            with mock.patch.object(E, "fetch_remote", offline):
                live = wiz.default_private_access(pack, self.remote_platform(), F.FixedClock(NOW), nonces=ledger)
            self.assertFalse(live.allowed)
            self.assertEqual(len(fetched), 1)
            self.assertNotEqual(fetched[0], nonce)

    def test_wizard_caller_refuses_a_nonce_for_a_static_pack(self):
        """Item 6: g5a-static takes a null nonce, also through first_run_wizard's own caller. With
        no challenge the static pack is allowed; passing an issued nonce refuses it."""
        from unittest import mock
        wiz = support.wizard()
        zipped, blob = self.static_pack()
        pack = wiz.OrgPack(sha(blob), "hope", "file", blob, None, key_name=KEY_NAME)
        ledger = E.NonceLedger()
        with mock.patch.object(wiz, "load_entitlements_module", return_value=E):
            plain = wiz.default_private_access(pack, self.platform(pack_sha=sha(zipped)), F.FixedClock(NOW),
                                               nonces=ledger)
            self.assertTrue(plain.allowed, getattr(plain, "message", plain))
            refused = wiz.default_private_access(pack, self.platform(pack_sha=sha(zipped)), F.FixedClock(NOW),
                                                 expected_nonce=ledger.issue(), nonces=ledger)
        self.assertFalse(refused.allowed)
        self.assertEqual(refused.code, "claims_invalid")

    def test_remote_nonce_never_issued_here_is_refused(self):
        ledger = E.NonceLedger()
        forged = F.b64url(secrets.token_bytes(32))
        blob = self.remote_pack(forged)
        decision, _ = self.authorize(blob, self.remote_platform(), expected_nonce=forged, nonces=ledger)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.code, "nonce_replayed")


class HopeFramingWithoutCryptoTests(unittest.TestCase):
    """Framing checks that run before any key or cipher use, on every platform."""

    def test_parse_hope_header_needs_magic_and_bounded_length(self):
        with self.assertRaises(E.EntitlementError) as caught:
            E.parse_hope_header(b"PK\x03\x04" + b"\x00" * 64)
        self.assertEqual(caught.exception.code, "hope_invalid")
        with self.assertRaises(E.EntitlementError):
            E.parse_hope_header(E.HOPE_MAGIC + struct.pack(">I", 10) + b"{}")

    def test_oversized_blob_is_refused_before_hashing(self):
        with self.assertRaises(E.EntitlementError) as caught:
            E.open_hope(b"\x00" * (E.MAX_HOPE_BYTES + 1), expected_sha256="0" * 64, key_name=KEY_NAME,
                        platform=E.Platform())
        self.assertEqual(caught.exception.code, "hope_invalid")

    def test_base_recipient_key_denies_every_operation(self):
        key = E.RecipientKey()
        for call, code in ((key.public_spki, "crypto_unavailable"), (key.export_policy, "key_policy"),
                           (key.key_usage, "key_policy"), (lambda: key.decrypt_oaep_sha256(b"x"), "crypto_unavailable")):
            with self.subTest(code=code):
                with self.assertRaises(E.EntitlementError) as caught:
                    call()
                self.assertEqual(caught.exception.code, code)
        key.close()


if __name__ == "__main__":
    unittest.main()
