"""Tests for installer/windows/helen_trust.py (signature acceptance) and loopback_relay.py.

Synthetic only: certificates are built here from made-up DER, trust results come from a stand-in
provider, and the relay talks to itself on 127.0.0.1 with a random session token."""
from __future__ import annotations

import calendar
import hashlib
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import entitlement_fixtures as F
import support

T = support.load_module("helen_trust", support.WINDOWS_DIR / "helen_trust.py")
R = support.load_module("loopback_relay", support.WINDOWS_DIR / "loopback_relay.py")

NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
SERVER_AUTH = "1.3.6.1.5.5.7.3.1"


# ---------------------------------------------------------------------------
# Synthetic X.509 leaf certificates
# ---------------------------------------------------------------------------

def utc_time(seconds: int) -> bytes:
    return F.der(0x17, time.strftime("%y%m%d%H%M%SZ", time.gmtime(seconds)).encode("ascii"))


def generalized_time(seconds: int) -> bytes:
    return F.der(0x18, time.strftime("%Y%m%d%H%M%SZ", time.gmtime(seconds)).encode("ascii"))


def leaf_cert(*, not_before: int = NOW - 86400, not_after: int = NOW + 86400, ekus: list[str] | None = None,
              spki: bytes | None = None, eku_extension: bool = True, gentime: bool = False) -> bytes:
    stamp = generalized_time if gentime else utc_time
    name = F.der_seq(F.der(0x31, F.der_seq(F.der_oid("2.5.4.3"), F.der(0x0C, b"Synthetic Publisher"))))
    alg = F.der_seq(F.der_oid("1.2.840.113549.1.1.11"), F.der(0x05, b""))
    spki = spki or F.rsa_spki((1 << 2047) | 0x10001, 65537)
    tbs = [F.der(0xA0, F.der_int(2)), F.der_int(4242), alg, name,
           F.der_seq(stamp(not_before), stamp(not_after)), name, spki]
    if eku_extension:
        value = F.der_seq(*(F.der_oid(oid) for oid in (ekus if ekus is not None else [CODE_SIGNING])))
        ext = F.der_seq(F.der_oid("2.5.29.37"), F.der(0x04, value))
        tbs.append(F.der(0xA3, F.der_seq(ext)))
    return F.der_seq(F.der_seq(*tbs), alg, F.der(0x03, b"\x00" + b"\x01" * 32))


DEFAULT_SPKI = F.rsa_spki((1 << 2047) | 0x10001, 65537)
PIN = hashlib.sha256(DEFAULT_SPKI).hexdigest()


class FakeProvider(T.TrustProvider):
    """Answers like WinVerifyTrust: a status and the signing leaf, per member."""

    def __init__(self, status: int = 0, leaf: bytes | None = None, per_member: dict[str, tuple] | None = None):
        self.status = status
        self.leaf = leaf if leaf is not None else leaf_cert()
        self.per_member = per_member or {}
        self.members: list[str] = []

    def verify_file(self, path: Path):
        return self.status, self.leaf

    def verify_catalog_member(self, catalog: Path, member: Path):
        self.members.append(member.name)
        return self.per_member.get(member.name, (self.status, self.leaf))


class LeafCertificateTests(unittest.TestCase):
    def test_validity_ekus_and_key_are_read(self):
        leaf = T.parse_leaf_certificate(leaf_cert(ekus=[SERVER_AUTH, CODE_SIGNING]))
        self.assertEqual(leaf.not_before, NOW - 86400)
        self.assertEqual(leaf.not_after, NOW + 86400)
        self.assertEqual(leaf.spki_sha256, PIN)
        self.assertIn(T.CODE_SIGNING_EKU, leaf.ekus)

    def test_generalized_time_is_read(self):
        leaf = T.parse_leaf_certificate(leaf_cert(not_after=calendar.timegm((2052, 1, 1, 0, 0, 0)), gentime=True))
        self.assertEqual(leaf.not_after, calendar.timegm((2052, 1, 1, 0, 0, 0)))

    def test_malformed_certificates_are_unreadable(self):
        good = leaf_cert()
        for label, data in (("empty", b""), ("truncated", good[:-5]), ("trailing", good + b"\x00"),
                            ("not a sequence", b"\x04\x01\x00")):
            with self.subTest(label):
                with self.assertRaises(T.TrustError) as caught:
                    T.parse_leaf_certificate(data)
                self.assertEqual(caught.exception.code, "signer_unreadable")


class SignerPolicyTests(unittest.TestCase):
    PINS = frozenset({PIN})

    def evaluate(self, leaf: bytes, status: int = 0, now: int = NOW):
        return T.evaluate_signer(status, leaf, self.PINS, now)

    def test_valid_leaf_is_accepted(self):
        verdict = self.evaluate(leaf_cert())
        self.assertTrue(verdict.accepted)
        self.assertEqual(verdict.publisher_pin, PIN)

    def test_leaf_dates_are_enforced_in_utc_at_both_edges(self):
        leaf = leaf_cert(not_before=NOW - 10, not_after=NOW + 10)
        self.assertTrue(self.evaluate(leaf, now=NOW - 10).accepted)           # NotBefore <= now
        self.assertEqual(self.evaluate(leaf, now=NOW - 11).code, "signer_not_yet_valid")
        self.assertTrue(self.evaluate(leaf, now=NOW + 9).accepted)            # now < NotAfter
        self.assertEqual(self.evaluate(leaf, now=NOW + 10).code, "signer_expired")

    def test_expired_leaf_is_refused_even_when_windows_trust_passes(self):
        """A valid timestamp makes WinVerifyTrust succeed; the leaf's own dates still decide."""
        verdict = self.evaluate(leaf_cert(not_before=NOW - 400 * 86400, not_after=NOW - 1), status=0)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.code, "signer_expired")

    def test_code_signing_eku_is_required(self):
        self.assertEqual(self.evaluate(leaf_cert(ekus=[SERVER_AUTH])).code, "eku_missing")
        self.assertEqual(self.evaluate(leaf_cert(eku_extension=False)).code, "eku_missing")

    def test_publisher_pin_is_required(self):
        other = leaf_cert(spki=F.rsa_spki((1 << 2047) | 0x20001, 65537))
        self.assertEqual(self.evaluate(other).code, "publisher_mismatch")

    def test_windows_trust_failures_map_to_stable_codes(self):
        for status, code in ((0x800B0100, "not_signed"), (0x80096010, "bad_digest"), (0x800B010C, "revoked"),
                             (0x800B010E, "revocation_inconclusive"), (0x80092013, "revocation_inconclusive"),
                             (0x80092012, "revocation_inconclusive"), (0x800B0109, "untrusted_chain"),
                             (0x800B0101, "signer_expired"), (0x12345678, "untrusted")):
            with self.subTest(code=code, status=hex(status)):
                verdict = self.evaluate(leaf_cert(), status=status)
                self.assertFalse(verdict.accepted)
                self.assertEqual(verdict.code, code)

    def test_pins_must_be_64_hex(self):
        for pins in ([], ["abc"], ["Z" * 64]):
            with self.subTest(pins=pins):
                with self.assertRaises(T.TrustError):
                    T.normalize_pins(pins)
        self.assertEqual(T.normalize_pins([PIN.upper()]), frozenset({PIN}))


class CatalogBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "payload"
        (self.root / "app").mkdir(parents=True)
        (self.root / "descriptor.json").write_text("{}", encoding="utf-8")
        (self.root / "app" / "main.py").write_text("print(1)\n", encoding="utf-8")
        self.catalog = self.root / "helen-suite.cat"
        self.catalog.write_bytes(b"synthetic catalog")

    def verify(self, provider: FakeProvider, now: int = NOW, pins=(PIN,)):
        return T.verify_catalog_bundle(self.catalog, self.root, pins, now=now, provider=provider,
                                       descriptor="descriptor.json")

    def test_every_payload_file_must_be_a_signed_catalog_member(self):
        provider = FakeProvider()
        verdict = self.verify(provider)
        self.assertTrue(verdict.accepted, verdict.message)
        self.assertEqual(verdict.files, 2)
        self.assertEqual(sorted(provider.members), ["descriptor.json", "main.py"])  # never the catalog itself

    def test_one_file_outside_the_catalog_refuses_the_bundle(self):
        provider = FakeProvider(per_member={"main.py": (0x800B0100, None)})
        verdict = self.verify(provider)
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.code, "not_signed")
        self.assertIn("app/main.py", verdict.message)

    def test_expired_leaf_refuses_the_bundle(self):
        verdict = self.verify(FakeProvider(leaf=leaf_cert(not_before=NOW - 900, not_after=NOW - 1)))
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.code, "signer_expired")

    def test_mixed_publishers_are_refused(self):
        other_spki = F.rsa_spki((1 << 2047) | 0x20001, 65537)
        other = leaf_cert(spki=other_spki)
        provider = FakeProvider(per_member={"main.py": (0, other)})
        verdict = self.verify(provider, pins=(PIN, hashlib.sha256(other_spki).hexdigest()))
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.code, "publisher_mismatch")

    def test_missing_descriptor_and_unset_clock_are_refused(self):
        (self.root / "descriptor.json").unlink()
        self.assertEqual(self.verify(FakeProvider()).code, "descriptor_missing")
        (self.root / "descriptor.json").write_text("{}", encoding="utf-8")
        self.assertEqual(self.verify(FakeProvider(), now=1_000_000_000).code, "clock_unavailable")

    def test_base_provider_refuses_everything(self):
        verdict = T.verify_catalog_bundle(self.catalog, self.root, [PIN], now=NOW, provider=T.TrustProvider(),
                                          descriptor="descriptor.json")
        self.assertFalse(verdict.accepted)
        self.assertEqual(verdict.code, "trust_unavailable")

    def test_authenticode_file_uses_the_same_leaf_policy(self):
        exe = self.root.parent / "Helen-Suite-Setup.exe"
        exe.write_bytes(b"MZ synthetic")
        self.assertTrue(T.verify_authenticode(exe, [PIN], now=NOW, provider=FakeProvider()).accepted)
        expired = FakeProvider(leaf=leaf_cert(not_before=NOW - 900, not_after=NOW - 1))
        self.assertEqual(T.verify_authenticode(exe, [PIN], now=NOW, provider=expired).code, "signer_expired")


# ---------------------------------------------------------------------------
# Loopback relay
# ---------------------------------------------------------------------------

class Decision:
    def __init__(self, allowed: bool = True, code: str = "allowed") -> None:
        self.allowed = allowed
        self.code = code
        self.rechecks = 0
        self.next: "Decision | None" = None

    def recheck(self) -> "Decision":
        self.rechecks += 1
        return self.next or self


class RelayCase(unittest.TestCase):
    max_workers = R.MAX_ACTIVE_WORKERS
    socket_timeout = 2.0
    request_deadline = 4.0

    def setUp(self) -> None:
        self.decision = Decision()
        self.calls: list[R.RelayRequest] = []

        def upstream(request: R.RelayRequest) -> R.RelayResponse:
            self.calls.append(request)
            return R.RelayResponse(200, [("Content-Type", "text/plain")], b"upstream ok")

        self.relay = R.LoopbackRelay(upstream, self.decision, max_workers=self.max_workers,
                                     socket_timeout=self.socket_timeout,
                                     request_deadline=self.request_deadline).serve_in_background()
        self.addCleanup(self.relay.close)
        self.port = self.relay.port
        self.host = f"127.0.0.1:{self.port}"
        self.auth = f"Bearer {self.relay.session_token}"

    def connect(self) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(sock.close)
        return sock

    def raw(self, data: bytes) -> tuple[int, bytes]:
        sock = self.connect()
        sock.sendall(data)
        return self.read_response(sock)

    @staticmethod
    def read_response(sock: socket.socket) -> tuple[int, bytes]:
        chunks = []
        while True:
            try:
                chunk = sock.recv(65536)
            except (ConnectionResetError, ConnectionAbortedError):
                break
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        if not data:
            return 0, b""
        # Every relay answer, the busy 503 included, uses one HTTP version: HTTP/1.0.
        version, code = data.split(b" ", 2)[:2]
        if version != b"HTTP/1.0":
            status_line = data.split(b"\r\n", 1)[0]
            raise AssertionError(f"relay status line is not HTTP/1.0: {status_line!r}")
        status = int(code)
        return status, data.split(b"\r\n\r\n", 1)[-1]

    def request(self, method: str = "GET", target: str = "/v1/status", headers: list[tuple[str, str]] | None = None,
                body: bytes = b"") -> tuple[int, bytes]:
        if headers is None:
            headers = [("Host", self.host), ("Authorization", self.auth)]
        lines = [f"{method} {target} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers]
        if body:
            lines.append(f"Content-Length: {len(body)}")
        return self.raw(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)


class RelayBoundaryTests(RelayCase):
    def test_relay_socket_is_bound_to_127_0_0_1_only(self):
        host, port = self.relay.address
        self.assertEqual((host, port), ("127.0.0.1", self.port))
        for host in ("localhost", "0.0.0.0", "", "::1", "127.0.0.2", "::"):
            with self.subTest(host=host):
                self.assertFalse(R.bind_address_allowed(host))
                with self.assertRaises(R.RelayRefused):
                    R.LoopbackRelay(lambda r: R.RelayResponse(200), Decision(), host=host)

    def test_authenticated_native_request_reaches_upstream(self):
        status, body = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(body, b"upstream ok")
        self.assertEqual(len(self.calls), 1)
        forwarded = {k.lower() for k, _ in self.calls[0].headers}
        self.assertNotIn("authorization", forwarded)
        self.assertNotIn("host", forwarded)

    def test_host_aliases_and_bad_requests_never_reach_upstream(self):
        cases = {
            "localhost alias": ([("Host", f"localhost:{self.port}"), ("Authorization", self.auth)], 421),
            "other loopback": ([("Host", f"127.0.0.2:{self.port}"), ("Authorization", self.auth)], 421),
            "ipv6 loopback": ([("Host", f"[::1]:{self.port}"), ("Authorization", self.auth)], 421),
            "wrong port": ([("Host", "127.0.0.1:1"), ("Authorization", self.auth)], 421),
            "no host": ([("Authorization", self.auth)], 421),
            "duplicate host": ([("Host", self.host), ("Host", self.host), ("Authorization", self.auth)], 400),
            "forwarded host": ([("Host", self.host), ("X-Forwarded-Host", "example.test"),
                                ("Authorization", self.auth)], 400),
            "no token": ([("Host", self.host)], 401),
            "wrong token": ([("Host", self.host), ("Authorization", "Bearer not-the-session-token")], 401),
            "two tokens": ([("Host", self.host), ("Authorization", self.auth), ("Authorization", self.auth)], 400),
            "cross origin": ([("Host", self.host), ("Authorization", self.auth),
                              ("Origin", "http://example.test"), ("Sec-Fetch-Site", "cross-site")], 403),
            "localhost origin": ([("Host", self.host), ("Authorization", self.auth),
                                  ("Origin", f"http://localhost:{self.port}"), ("Sec-Fetch-Site", "same-origin")], 403),
            "same origin, cross site": ([("Host", self.host), ("Authorization", self.auth),
                                         ("Origin", f"http://{self.host}"), ("Sec-Fetch-Site", "same-site")], 403),
            "fetch metadata, no origin": ([("Host", self.host), ("Authorization", self.auth),
                                           ("Sec-Fetch-Site", "same-origin")], 403),
        }
        for label, (headers, expected) in cases.items():
            with self.subTest(label):
                status, _ = self.request(headers=headers)
                self.assertEqual(status, expected)
        self.assertEqual(self.calls, [])
        status, _ = self.raw(f"GET http://{self.host}/v1/status HTTP/1.1\r\nHost: {self.host}\r\n"
                             f"Authorization: {self.auth}\r\n\r\n".encode("ascii"))
        self.assertEqual(status, 400)  # absolute-form target
        self.assertEqual(self.calls, [])

    def test_same_origin_browser_request_is_allowed(self):
        status, _ = self.request(headers=[("Host", self.host), ("Authorization", self.auth),
                                          ("Origin", f"http://{self.host}"), ("Sec-Fetch-Site", "same-origin")])
        self.assertEqual(status, 200)
        self.assertEqual(len(self.calls), 1)

    def test_access_is_rechecked_on_every_request(self):
        self.assertEqual(self.request()[0], 200)
        self.decision.next = Decision(False, "expired")
        status, body = self.request()
        self.assertEqual(status, 403)
        self.assertIn(b"access_expired", body)
        self.assertEqual(len(self.calls), 1)

    def test_denied_access_binds_no_socket(self):
        with self.assertRaises(R.RelayRefused) as caught:
            R.activate_relay(lambda r: R.RelayResponse(200), authorize=lambda: Decision(False, "not_enrolled"))
        self.assertEqual(caught.exception.code, "access_not_enrolled")

        def boom() -> Decision:
            raise RuntimeError("verifier crashed")
        with self.assertRaises(R.RelayRefused) as caught:
            R.activate_relay(lambda r: R.RelayResponse(200), authorize=boom)
        self.assertEqual(caught.exception.code, "access_internal_error")

    def test_body_is_read_only_after_authentication(self):
        """A refused request answers at once; it never waits for a body it will not read."""
        sock = self.connect()
        started = time.monotonic()
        sock.sendall(f"POST /v1/run HTTP/1.1\r\nHost: {self.host}\r\nAuthorization: Bearer wrong\r\n"
                     f"Content-Length: 500000\r\n\r\n".encode("ascii"))
        status, _ = self.read_response(sock)
        self.assertEqual(status, 401)
        self.assertLess(time.monotonic() - started, self.socket_timeout)
        self.assertEqual(self.calls, [])

    def test_authorized_body_is_forwarded(self):
        status, _ = self.request("POST", "/v1/run", body=b'{"x":1}')
        self.assertEqual(status, 200)
        self.assertEqual(self.calls[0].body, b'{"x":1}')
        self.assertEqual(self.relay.body_bytes_read, len(b'{"x":1}'))

    def test_header_reader_takes_no_byte_past_the_blank_line(self):
        """Ruling 5: headers and body arrive in ONE sendall; the reader stops exactly at CRLFCRLF
        and every body byte is still in the socket."""
        server, client = socket.socketpair()
        self.addCleanup(server.close)
        self.addCleanup(client.close)
        head = (f"POST /v1/run HTTP/1.1\r\nHost: {self.host}\r\nAuthorization: Bearer wrong\r\n"
                "Content-Length: 11\r\n\r\n").encode("ascii")
        client.sendall(head + b"SECRET-BODY")
        reader = R._HeaderReader(server, time.monotonic() + 5, 2.0)
        lines = []
        while True:
            line = reader.readline(65537)
            lines.append(line)
            if line in (b"\r\n", b"\n", b""):
                break
        self.assertEqual(b"".join(lines), head)
        self.assertEqual(reader.consumed, len(head))
        server.settimeout(2)
        self.assertEqual(server.recv(64), b"SECRET-BODY")

    def test_refused_body_sent_with_the_headers_is_never_read(self):
        """Ruling 5: unauthorized, cross-origin, wrong-host and oversized requests whose body is in
        the same sendall as the headers are refused without reading one body byte."""
        body = b"B" * 4096
        cases = {
            "unauthorized": ([("Host", self.host), ("Authorization", "Bearer wrong")], len(body), 401),
            "cross origin": ([("Host", self.host), ("Authorization", self.auth), ("Origin", "http://example.test"),
                              ("Sec-Fetch-Site", "cross-site")], len(body), 403),
            "wrong host": ([("Host", f"localhost:{self.port}"), ("Authorization", self.auth)], len(body), 421),
            "oversized": ([("Host", self.host), ("Authorization", self.auth)], R.MAX_BODY_BYTES + 1, 413),
            "oversized, unauthorized": ([("Host", self.host)], R.MAX_BODY_BYTES + 1, 413),
        }
        for label, (headers, length, expected) in cases.items():
            with self.subTest(label):
                lines = ["POST /v1/run HTTP/1.1"] + [f"{k}: {v}" for k, v in headers] + [f"Content-Length: {length}"]
                status, _ = self.raw(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
                self.assertEqual(status, expected)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.relay.body_bytes_read, 0)
        self.decision.next = Decision(False, "revoked")  # access recheck refuses too, body unread
        status, _ = self.request("POST", "/v1/run", body=body)
        self.assertEqual(status, 403)
        self.assertEqual(self.relay.body_bytes_read, 0)

    def test_refusal_takes_zero_bytes_past_the_headers_from_the_socket(self):
        """Item 5: every socket read on the relay's side of a refused connection is counted. Headers
        and body go in ONE sendall; the relay must recv exactly the header block and nothing after
        CRLFCRLF: no body read and no drain after the refusal."""
        body = b"B" * 4096
        cases = {
            "unauthorized": ([("Host", self.host), ("Authorization", "Bearer wrong")], len(body), 401),
            "no bearer": ([("Host", self.host)], len(body), 401),
            "wrong host": ([("Host", f"localhost:{self.port}"), ("Authorization", self.auth)], len(body), 421),
            "cross origin": ([("Host", self.host), ("Authorization", self.auth), ("Origin", "http://example.test"),
                              ("Sec-Fetch-Site", "cross-site")], len(body), 403),
            "oversized": ([("Host", self.host), ("Authorization", self.auth)], R.MAX_BODY_BYTES + 1, 413),
            "access revoked": ([("Host", self.host), ("Authorization", self.auth)], len(body), 403),
        }
        port = self.port
        lock = threading.Lock()
        taken: list[int] = []
        real_recv = socket.socket.recv

        def counting_recv(sock, *args):
            data = real_recv(sock, *args)
            try:
                relay_side = sock.getsockname()[1] == port
            except OSError:
                relay_side = False
            if relay_side:
                with lock:
                    taken.append(len(data))
            return data

        server = self.relay._server
        for label, (headers, length, expected) in cases.items():
            with self.subTest(label):
                if label == "access revoked":
                    self.decision.next = Decision(False, "revoked")
                lines = ["POST /v1/run HTTP/1.1"] + [f"{k}: {v}" for k, v in headers] + [f"Content-Length: {length}"]
                head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
                with lock:
                    taken.clear()
                with mock.patch.object(socket.socket, "recv", counting_recv):
                    status, _ = self.raw(head + body)
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:  # wait until the relay has closed the connection
                        with server._accepted_lock:
                            if not server._accepted:
                                break
                        time.sleep(0.01)
                self.assertEqual(status, expected)
                with server._accepted_lock:
                    self.assertEqual(server._accepted, {})
                with lock:
                    self.assertEqual(sum(taken), len(head), f"{label}: bytes taken past CRLFCRLF")
                    self.assertNotIn(0, taken[:-1])
        self.assertEqual(self.calls, [])
        self.assertEqual(self.relay.body_bytes_read, 0)

    def test_header_block_is_capped(self):
        filler = [(f"X-Fill-{i}", "a" * 600) for i in range(40)]  # about 24 KiB, under 64 header lines
        status, body = self.request(headers=[("Host", self.host), ("Authorization", self.auth), *filler])
        self.assertEqual(status, 431)
        self.assertIn(b"headers_too_large", body)
        self.assertEqual(self.calls, [])

    def test_content_length_must_be_ascii_digits_within_the_cap(self):
        base = [("Host", self.host), ("Authorization", self.auth)]
        for value, code in (("²", "bad_content_length"), ("-1", "bad_content_length"), ("1e3", "bad_content_length"),
                            (str(R.MAX_BODY_BYTES + 1), "body_too_large")):
            with self.subTest(value=value):
                verdict = R.check_request("POST", "/x", base + [("Content-Length", value)], port=self.port,
                                          session_token=self.relay.session_token)
                self.assertFalse(verdict.ok)
                self.assertEqual(verdict.code, code)
        chunked = R.check_request("POST", "/x", base + [("Transfer-Encoding", "chunked")], port=self.port,
                                  session_token=self.relay.session_token)
        self.assertEqual(chunked.code, "transfer_encoding_refused")

    def test_refusal_log_is_bounded(self):
        for _ in range(R.MAX_REFUSAL_LOG * 3):
            self.relay._record_refusal("synthetic")
        self.assertEqual(len(self.relay.refusals), R.MAX_REFUSAL_LOG)
        self.assertGreaterEqual(self.relay.refusal_count, R.MAX_REFUSAL_LOG * 3)

    def test_ipv6_socket_is_not_confined(self):
        if not socket.has_ipv6:
            self.skipTest("no IPv6")
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        self.addCleanup(sock.close)
        self.assertEqual(R.check_socket_confined(sock).code, "not_ipv4")

    def test_limits_are_range_checked(self):
        for kw in ({"max_workers": 0}, {"max_workers": 1000}, {"socket_timeout": 0}, {"request_deadline": 0}):
            with self.subTest(kw=kw):
                with self.assertRaises(R.RelayRefused):
                    R.LoopbackRelay(lambda r: R.RelayResponse(200), Decision(), **kw)


class RelayResourceLimitTests(RelayCase):
    max_workers = 1
    socket_timeout = 0.5
    request_deadline = 1.5

    def test_worker_cap_answers_busy_without_starting_a_thread(self):
        staller = self.connect()
        staller.sendall(b"GET /v1/status HTTP/1.1\r\n")  # never finishes its headers
        time.sleep(0.2)
        threads = threading.active_count()
        status, body = self.raw(b"GET /v1/status HTTP/1.1\r\n\r\n")
        self.assertEqual(status, 503)
        self.assertIn(b"relay_busy", body)
        self.assertLessEqual(threading.active_count(), threads)
        self.assertIn("relay_busy", self.relay.refusals)
        self.assertEqual(self.calls, [])

    def test_stalled_client_is_cut_off_and_frees_its_worker(self):
        staller = self.connect()
        staller.sendall(b"GET /v1/status HTTP/1.1\r\n")
        started = time.monotonic()
        status, _ = self.read_response(staller)  # the relay closes it
        self.assertLess(time.monotonic() - started, self.request_deadline + 2)
        self.assertNotEqual(status, 200)
        time.sleep(0.2)
        self.assertEqual(self.request()[0], 200)  # the single worker is free again

    def test_one_deadline_covers_the_upstream_call_and_the_response(self):
        """Ruling 5: the deadline is not cancelled before the upstream; a late answer is dropped."""
        release = threading.Event()

        def slow(request: R.RelayRequest) -> R.RelayResponse:
            release.wait(self.request_deadline + 1.5)
            return R.RelayResponse(200, [("Content-Type", "text/plain")], b"too late")

        relay = R.LoopbackRelay(slow, Decision(), max_workers=1, socket_timeout=self.socket_timeout,
                                request_deadline=self.request_deadline).serve_in_background()
        self.addCleanup(relay.close)
        self.addCleanup(release.set)
        sock = socket.create_connection(("127.0.0.1", relay.port), timeout=10)
        self.addCleanup(sock.close)
        started = time.monotonic()
        sock.sendall(f"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{relay.port}\r\n"
                     f"Authorization: Bearer {relay.session_token}\r\n\r\n".encode("ascii"))
        status, body = self.read_response(sock)  # the relay shuts the socket at the deadline
        elapsed = time.monotonic() - started
        self.assertNotEqual(status, 200)
        self.assertNotIn(b"too late", body)
        self.assertGreaterEqual(elapsed, self.request_deadline - 0.2)
        self.assertLess(elapsed, self.request_deadline + 1.2)
        self.assertIn("request_timeout", relay.refusals)
        release.set()
        deadline = time.monotonic() + 3
        while "upstream_late" not in relay.refusals and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertIn("upstream_late", relay.refusals)

    def test_deadline_is_counted_from_accept_not_from_the_worker_start(self):
        """Ruling 5: the single deadline starts when the connection is accepted. A worker that
        starts late gets only what is left of it, through the upstream call and the response."""
        release = threading.Event()

        def slow(request: R.RelayRequest) -> R.RelayResponse:
            release.wait(5)
            return R.RelayResponse(200, [("Content-Type", "text/plain")], b"too late")

        relay = R.LoopbackRelay(slow, Decision(), max_workers=1, socket_timeout=self.socket_timeout,
                                request_deadline=self.request_deadline)
        server = relay._server
        original = server.process_request

        def late_worker(request: socket.socket, client_address: object) -> None:
            time.sleep(0.8)  # the worker starts late; the deadline clock started at accept
            original(request, client_address)

        server.process_request = late_worker
        relay.serve_in_background()
        self.addCleanup(relay.close)
        self.addCleanup(release.set)
        started = time.monotonic()
        sock = socket.create_connection(("127.0.0.1", relay.port), timeout=10)
        self.addCleanup(sock.close)
        sock.sendall(f"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{relay.port}\r\n"
                     f"Authorization: Bearer {relay.session_token}\r\n\r\n".encode("ascii"))
        status, body = self.read_response(sock)
        elapsed = time.monotonic() - started
        self.assertNotEqual(status, 200)
        self.assertNotIn(b"too late", body)
        # Counted from the worker start it would end near 0.8 + 1.5 = 2.3 s.
        self.assertGreaterEqual(elapsed, self.request_deadline - 0.2)
        self.assertLess(elapsed, self.request_deadline + 0.45)
        self.assertIn("request_timeout", relay.refusals)

    def test_busy_answer_reads_zero_bytes_from_the_socket(self):
        """Item 5: with every worker busy, a client that sends headers and a 4096-byte body in one
        sendall still gets HTTP/1.0 503 relay_busy, and the relay never calls recv on its socket."""
        staller = self.connect()
        staller.sendall(b"GET /v1/status HTTP/1.1\r\n")  # holds the only worker
        time.sleep(0.2)
        staller_port = staller.getsockname()[1]
        port = self.port
        lock = threading.Lock()
        calls: list[int] = []
        real_recv = socket.socket.recv

        def counting_recv(sock, *args):
            # Counted before the real call returns, so a read that is still waiting is seen too.
            try:
                mine = sock.getsockname()[1] == port and sock.getpeername()[1] != staller_port
            except OSError:
                mine = False
            if mine:
                with lock:
                    calls.append(-1)
            data = real_recv(sock, *args)
            if mine:
                with lock:
                    calls.append(len(data))
            return data

        body = b"B" * 4096
        head = (f"POST /v1/run HTTP/1.1\r\nHost: {self.host}\r\nAuthorization: {self.auth}\r\n"
                f"Content-Length: {len(body)}\r\n\r\n").encode("ascii")
        with mock.patch.object(socket.socket, "recv", counting_recv):  # in place before the busy accept
            busy = self.connect()
            busy.sendall(head + body)
            raw = b""
            while True:
                try:
                    chunk = busy.recv(65536)
                except (ConnectionResetError, ConnectionAbortedError):
                    break
                if not chunk:
                    break
                raw += chunk
            # The busy socket is held open (never read), then closed by the accept loop.
            server = self.relay._server
            deadline = time.monotonic() + R._BUSY_LINGER_SECONDS + 3
            while time.monotonic() < deadline:
                with server._accepted_lock:
                    if not server._lingering:
                        break
                time.sleep(0.05)
        self.assertTrue(raw.startswith(b"HTTP/1.0 503 "), raw)
        self.assertIn(b"relay_busy", raw)
        with server._accepted_lock:
            self.assertEqual(len(server._lingering), 0, "busy socket still open")
        with lock:
            self.assertEqual(calls, [], "recv calls on the busy socket")
        self.assertIn("relay_busy", self.relay.refusals)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.relay.body_bytes_read, 0)

    def test_lingering_busy_sockets_are_capped(self):
        """At most _BUSY_LINGER_MAX busy sockets wait to be closed; past that the oldest closes now."""
        server = self.relay._server
        pairs = [socket.socketpair() for _ in range(R._BUSY_LINGER_MAX + 2)]
        for a, b in pairs:
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            server._close_later(a)
        with server._accepted_lock:
            self.assertEqual(len(server._lingering), R._BUSY_LINGER_MAX)
        self.assertEqual([a.fileno() for a, _ in pairs[:2]], [-1, -1])
        self.assertNotEqual(pairs[2][0].fileno(), -1)
        server._close_lingering(everything=True)
        self.assertTrue(all(a.fileno() == -1 for a, _ in pairs))

    def test_busy_answer_has_an_absolute_deadline(self):
        """Ruling 5: a client trickling bytes into the busy path cannot hold the accept loop."""
        stop = threading.Event()
        self.addCleanup(stop.set)

        def drip(sock: socket.socket, every: float) -> None:
            sock.sendall(b"GET /v1/status HTTP/1.1\r\nX-Slow: ")
            while not stop.is_set():
                try:
                    sock.sendall(b"x")
                except OSError:
                    return
                time.sleep(every)

        staller = self.connect()  # holds the only worker: a byte every 0.2 s, under its 0.5 s read timeout
        threading.Thread(target=drip, args=(staller, 0.2), daemon=True).start()
        time.sleep(0.15)
        trickler = self.connect()  # busy path: a byte every 20 ms, under the 50 ms per-read drain timeout
        threading.Thread(target=drip, args=(trickler, 0.02), daemon=True).start()
        time.sleep(0.25)
        started = time.monotonic()
        status, _ = self.raw(b"GET /v1/status HTTP/1.1\r\n\r\n")  # the accept loop must still answer
        self.assertEqual(status, 503)
        self.assertLess(time.monotonic() - started, 1.0)
        stop.set()

    def test_trickling_client_hits_the_request_deadline(self):
        sock = self.connect()
        started = time.monotonic()
        closed = False
        line = b"GET /v1/status HTTP/1.1\r\nX-Slow: " + b"a" * 200
        for byte in line:
            try:
                sock.sendall(bytes([byte]))
            except OSError:
                closed = True
                break
            time.sleep(0.25)  # each read is under the 0.5 s socket timeout
            if time.monotonic() - started > self.request_deadline + 2:
                break
        if not closed:
            status, _ = self.read_response(sock)
            closed = status != 200
        self.assertTrue(closed)
        self.assertLess(time.monotonic() - started, self.request_deadline + 2.5)
        self.assertIn("request_timeout", self.relay.refusals)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
