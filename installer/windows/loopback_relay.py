#!/usr/bin/env python3
"""Helen Suite private loopback relay, confined to ``127.0.0.1``. Standard library only.

The relay listens on one IPv4 socket bound to exactly ``127.0.0.1`` and forwards an accepted
request to an upstream callable. A request reaches the upstream only when every rule holds:

- The connection's local and peer addresses (``getsockname`` and ``getpeername``) are both
  ``127.0.0.1``. Other loopback addresses (``127.0.0.2``), IPv6 and wildcard binds are refused.
- Exactly one ``Host`` header, equal to ``127.0.0.1:<actual port>``. ``localhost`` and every
  other alias are refused, and so are absolute-form request targets.
- No forwarded-host override (``Forwarded``, ``X-Forwarded-*``, ``X-Original-Host``, ``X-Host``,
  ``X-Original-URL``, ``X-Rewrite-URL``) and no duplicated security header.
- A browser request (one that sends ``Origin`` or any ``Sec-Fetch-*`` header) must send
  ``Origin: http://127.0.0.1:<actual port>`` and ``Sec-Fetch-Site: same-origin``. A native caller
  may omit both.
- ``Authorization: Bearer <session token>`` matches this relay session's random token. Every
  route is protected; there is no unauthenticated route and no localhost exception.
- The private-access decision (``helen_entitlements``) is still valid when the request arrives.

Activation (``activate_relay``) refuses to bind at all unless private access is authorized.

Resource limits, so a stalled or hostile local client cannot wedge the relay:

- At most ``MAX_ACTIVE_WORKERS`` requests are handled at once (a bounded semaphore). A connection
  that arrives while every worker is busy gets ``503 relay_busy``; no thread starts and nothing is
  read from that socket. Sending the answer ends by the connection's accept-time deadline, cut to
  ``_BUSY_SEND_SECONDS`` after accept, so a client that stops reading cannot hold the accept loop.
  Our side is then shut and the socket is closed by the accept loop about ``_BUSY_LINGER_SECONDS``
  later (at most ``_BUSY_LINGER_MAX`` wait), so the close does not reset the 503 away.
- Every accepted socket has a ``SOCKET_TIMEOUT_SECONDS`` read timeout, and one end-to-end deadline,
  ``REQUEST_DEADLINE_SECONDS`` counted from the moment the connection is accepted, covers the
  request line, headers, body, the upstream call and the response write. It is never cancelled or
  restarted before the response is sent: past it the socket is shut down, a late upstream answer is
  dropped and the worker is freed.
- The request line and headers are read from the socket one byte at a time (no read-ahead buffer)
  and capped at ``MAX_HEADER_BYTES``, so not one body byte leaves the socket before the headers are
  checked (bearer token, exact ``Host``, browser ``Origin`` and ``Sec-Fetch-Site``) and the
  private-access decision is rechecked. A refused request's body is never read, even when the
  client sent it in the same packet as the headers: the refusal is written, our side is shut
  (``SHUT_WR``) and the socket is closed without draining, so no byte past the blank line that
  ends the headers is ever taken from the socket.
- Refusals are kept in a bounded ``deque`` (``MAX_REFUSAL_LOG``) plus a running total.
"""
from __future__ import annotations

import hmac
import http.server
import re
import importlib.util
import json
import os
import secrets
import socket
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Protocol

LOOPBACK = "127.0.0.1"
MAX_BODY_BYTES = 1024 * 1024
MAX_HEADER_COUNT = 64
MAX_HEADER_BYTES = 16 * 1024  # request line plus headers
SESSION_TOKEN_BYTES = 32
MAX_ACTIVE_WORKERS = 8
SOCKET_TIMEOUT_SECONDS = 5.0
REQUEST_DEADLINE_SECONDS = 10.0
MAX_REFUSAL_LOG = 256
_CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,9}")
_BUSY_BODY = b'{"error":"relay_busy"}'
_BUSY_RESPONSE = (b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n"
                  b"Connection: close\r\nContent-Length: " + str(len(_BUSY_BODY)).encode("ascii") + b"\r\n\r\n"
                  + _BUSY_BODY)
_BUSY_SEND_SECONDS = 0.05
_BUSY_LINGER_SECONDS = 1.0  # a busy socket stays open (our side shut, never read) this long
_BUSY_LINGER_MAX = 64
FORWARDING_HEADERS = frozenset({
    "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-forwarded-server", "x-forwarded-prefix", "x-original-host", "x-host", "x-original-url",
    "x-rewrite-url", "x-real-ip", "x-http-host-override",
})
SECURITY_HEADERS = frozenset({
    "host", "origin", "authorization", "cookie", "content-length", "transfer-encoding", "referer",
    "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",
})
ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
# Hop-by-hop and relay-only headers never passed to the upstream.
_STRIP_UPSTREAM = frozenset({"host", "authorization", "connection", "keep-alive", "proxy-connection", "te",
                             "trailer", "upgrade", "content-length"})


class RelayRefused(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class AccessDecision(Protocol):
    allowed: bool
    code: str

    def recheck(self) -> "AccessDecision": ...


@dataclass(frozen=True)
class Verdict:
    ok: bool
    status: int = 200
    code: str = "ok"
    browser: bool = False


@dataclass
class RelayRequest:
    method: str
    target: str
    headers: list[tuple[str, str]]
    body: bytes = b""


@dataclass
class RelayResponse:
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""


Upstream = Callable[[RelayRequest], RelayResponse]


def bind_address_allowed(host: str) -> bool:
    """Only the literal ``127.0.0.1`` may be bound; aliases, IPv6 and wildcards may not."""
    return isinstance(host, str) and host == LOOPBACK


def _refuse(status: int, code: str) -> Verdict:
    return Verdict(False, status, code)


def check_socket_confined(sock: socket.socket) -> Verdict:
    """Both ends of an accepted connection must be exactly 127.0.0.1 over IPv4."""
    try:
        if sock.family != socket.AF_INET:
            return _refuse(403, "not_ipv4")
        local = sock.getsockname()
        peer = sock.getpeername()
    except OSError:
        return _refuse(403, "socket_unreadable")
    if local[0] != LOOPBACK:
        return _refuse(403, "local_not_loopback")
    if peer[0] != LOOPBACK:
        return _refuse(403, "peer_not_loopback")
    return Verdict(True)


def check_request(method: str, target: str, headers: Iterable[tuple[str, str]], *, port: int,
                  session_token: str) -> Verdict:
    """Apply the header, origin and authentication rules to one parsed request."""
    if method not in ALLOWED_METHODS:
        return _refuse(405, "method_not_allowed")
    if not target.startswith("/") or target.startswith("//") or any(ord(ch) <= 0x20 or ord(ch) == 0x7F
                                                                     for ch in target):
        return _refuse(400, "bad_request_target")
    items = list(headers)
    if len(items) > MAX_HEADER_COUNT:
        return _refuse(431, "too_many_headers")
    seen: dict[str, list[str]] = {}
    for name, value in items:
        if not name or any(ch in " \t:" or ord(ch) < 0x21 or ord(ch) > 0x7E for ch in name):
            return _refuse(400, "bad_header_name")
        if "\r" in value or "\n" in value or "\x00" in value:
            return _refuse(400, "bad_header_value")
        lower = name.lower()
        if lower in FORWARDING_HEADERS:
            return _refuse(400, "forwarded_host_override")
        seen.setdefault(lower, []).append(value.strip(" \t"))
    for name, values in seen.items():
        if len(values) > 1 and (name in SECURITY_HEADERS or name.startswith("sec-fetch-")):
            return _refuse(400, "duplicate_security_header")
    expected_host = f"{LOOPBACK}:{port}"
    hosts = seen.get("host", [])
    if len(hosts) != 1 or hosts[0] != expected_host:
        return _refuse(421, "host_not_loopback")
    if "transfer-encoding" in seen:
        return _refuse(400, "transfer_encoding_refused")
    lengths = seen.get("content-length", [])
    if lengths and not _CONTENT_LENGTH_RE.fullmatch(lengths[0]):
        return _refuse(400, "bad_content_length")
    if lengths and int(lengths[0]) > MAX_BODY_BYTES:
        return _refuse(413, "body_too_large")
    browser = "origin" in seen or any(name.startswith("sec-fetch-") for name in seen)
    if browser:
        if seen.get("origin", [None])[0] != f"http://{expected_host}":
            return _refuse(403, "cross_origin")
        if seen.get("sec-fetch-site", [None])[0] != "same-origin":
            return _refuse(403, "cross_site")
    auth = seen.get("authorization", [])
    expected = f"Bearer {session_token}".encode("utf-8")
    if len(auth) != 1 or not session_token or not hmac.compare_digest(auth[0].encode("utf-8", "replace"), expected):
        return _refuse(401, "unauthenticated")
    return Verdict(True, browser=browser)


class _RelayServer(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET
    allow_reuse_address = False
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, relay: "LoopbackRelay", port: int, max_workers: int = MAX_ACTIVE_WORKERS) -> None:
        self.relay = relay
        self.slots = threading.BoundedSemaphore(max_workers)
        self._accepted: dict[Any, float] = {}  # accepted socket -> monotonic accept time
        self._accepted_lock = threading.Lock()
        self._lingering: deque[tuple[float, Any]] = deque()  # (close at, busy socket), oldest first
        super().__init__((LOOPBACK, port), _RelayHandler)

    def get_request(self) -> tuple[socket.socket, Any]:
        conn, addr = super().get_request()
        with self._accepted_lock:
            self._accepted[conn] = time.monotonic()  # the one deadline is counted from here
        conn.settimeout(self.relay.socket_timeout)  # a stalled read never blocks a worker forever
        return conn, addr

    def accepted_at(self, request: Any) -> float:
        with self._accepted_lock:
            return self._accepted.get(request, time.monotonic())

    def deadline_at(self, request: Any) -> float:
        """The connection's single end-to-end deadline, fixed when it was accepted."""
        return self.accepted_at(request) + self.relay.request_deadline

    def close_request(self, request: Any) -> None:
        with self._accepted_lock:
            self._accepted.pop(request, None)
        super().close_request(request)

    def process_request(self, request: Any, client_address: Any) -> None:
        """Start a worker only while one of the bounded slots is free; otherwise answer 503."""
        if not self.slots.acquire(blocking=False):
            self.relay._record_refusal("relay_busy")
            # Answer and shut our side, then close: not one byte is read from this socket, headers
            # included. Sending ends by the accept-time deadline, cut to _BUSY_SEND_SECONDS after
            # accept: this runs on the accept thread, so a client that stops reading cannot hold it.
            deadline = min(self.deadline_at(request), self.accepted_at(request) + _BUSY_SEND_SECONDS)
            try:
                # sendall: the timeout bounds the whole call, and never past the deadline.
                request.settimeout(max(0.001, deadline - time.monotonic()))
                request.sendall(_BUSY_RESPONSE)
                request.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            self._close_later(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def _close_later(self, request: Any) -> None:
        """Hold a busy socket (our side already shut) open for ``_BUSY_LINGER_SECONDS`` instead of
        reading from it. Closing a socket with unread input resets the connection, and Windows
        then drops the 503 the client has not read yet; by the time this one is closed the client
        has had the 503 and the end of stream. No thread and no read: the accept loop closes it in
        ``service_actions``. At most ``_BUSY_LINGER_MAX`` sockets wait; past that the oldest closes now."""
        with self._accepted_lock:
            self._accepted.pop(request, None)
            self._lingering.append((time.monotonic() + _BUSY_LINGER_SECONDS, request))
            overflow = [self._lingering.popleft()[1] for _ in range(len(self._lingering) - _BUSY_LINGER_MAX)]
        for sock in overflow:
            self.shutdown_request(sock)

    def _close_lingering(self, everything: bool = False) -> None:
        now = time.monotonic()
        due = []
        with self._accepted_lock:
            while self._lingering and (everything or self._lingering[0][0] <= now):
                due.append(self._lingering.popleft()[1])
        for sock in due:
            self.shutdown_request(sock)

    def service_actions(self) -> None:
        super().service_actions()
        self._close_lingering()

    def server_close(self) -> None:
        super().server_close()
        self._close_lingering(everything=True)

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A client that goes away mid-response is recorded, not printed with a traceback.
        self.relay._record_refusal("connection_error")

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        self.socket.bind(self.server_address)
        host, port = self.socket.getsockname()[:2]
        if host != LOOPBACK or self.socket.family != socket.AF_INET:
            raise RelayRefused("bind_not_loopback", f"relay socket bound to {host}, not {LOOPBACK}")
        # No reverse DNS lookup (HTTPServer.server_bind would call getfqdn).
        self.server_address = (host, port)
        self.server_name = LOOPBACK
        self.server_port = port

    def verify_request(self, request: Any, client_address: Any) -> bool:
        verdict = check_socket_confined(request)
        if not verdict.ok:
            self.relay._record_refusal(verdict.code)
        return verdict.ok


class _HeaderReader:
    """The handler's ``rfile``: reads the request line and headers straight from the socket one
    byte at a time, so nothing past the blank line that ends the headers is taken from the socket
    (no read-ahead buffer can hold body bytes before the checks pass). Every read waits at most
    the per-read timeout and never past the request's single deadline. Past ``MAX_HEADER_BYTES``
    it returns no more data and sets ``overflow``; the handler then refuses with 431."""

    def __init__(self, sock: socket.socket, deadline_at: float, read_timeout: float,
                 limit: int = MAX_HEADER_BYTES, on_deadline: Callable[[], None] | None = None) -> None:
        self._sock = sock
        self._deadline_at = deadline_at
        self._read_timeout = read_timeout
        self._limit = limit
        self._on_deadline = on_deadline
        self.consumed = 0
        self.overflow = False
        self.closed = False

    def _deadline_passed(self) -> TimeoutError:
        if self._on_deadline is not None:
            self._on_deadline()
        return TimeoutError("request deadline passed")

    def _recv(self, count: int) -> bytes:
        """One socket read that waits at most the per-read timeout and never past the deadline."""
        remaining = self._deadline_at - time.monotonic()
        if remaining <= 0:
            raise self._deadline_passed()
        by_deadline = remaining < self._read_timeout
        self._sock.settimeout(min(self._read_timeout, remaining))
        try:
            return self._sock.recv(count)
        except TimeoutError:
            if by_deadline:  # the wait ended at the request deadline, not at the per-read timeout
                raise self._deadline_passed() from None
            raise

    def readline(self, size: int = -1) -> bytes:
        line = bytearray()
        while size < 0 or len(line) < size:
            if self.consumed >= self._limit:
                self.overflow = True
                break
            byte = self._recv(1)
            if not byte:
                break
            self.consumed += 1
            line += byte
            if byte == b"\n":
                break
        return bytes(line)

    def read_exact(self, length: int) -> bytes:
        """The body, only after every check passed: exactly ``length`` bytes or fewer at EOF."""
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = self._recv(min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        self.closed = True


class _RelayHandler(http.server.BaseHTTPRequestHandler):
    server_version = "HelenRelay/1"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # keep request details out of stderr
        return

    def setup(self) -> None:
        super().setup()
        relay: LoopbackRelay = getattr(self.server, "relay")
        # One end-to-end deadline, counted from accept: request line, headers, body, upstream call
        # and response write. It is cancelled only in finish(); a client that trickles bytes under
        # the per-read timeout, a slow upstream or a client that stops reading the response is cut
        # off here.
        self._deadline_at = getattr(self.server, "deadline_at")(self.request)
        self._expired = threading.Event()
        self._expire_lock = threading.Lock()
        self._buffered_rfile = self.rfile  # never read: the byte-exact reader below replaces it
        self.rfile = _HeaderReader(self.connection, self._deadline_at, relay.socket_timeout,
                                   on_deadline=self._expire)
        self._deadline = threading.Timer(max(0.0, self._deadline_at - time.monotonic()), self._expire)
        self._deadline.daemon = True
        self._deadline.start()

    def _expire(self) -> None:
        """Deadline reached (timer or a read that found it passed): recorded once, socket shut."""
        with self._expire_lock:
            if self._expired.is_set():
                return
            self._expired.set()
        getattr(self.server, "relay")._record_refusal("request_timeout")
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _stop_deadline(self) -> None:
        timer = getattr(self, "_deadline", None)
        if timer is not None:
            timer.cancel()

    def finish(self) -> None:
        self._stop_deadline()
        try:
            super().finish()
        except OSError:
            pass
        buffered = getattr(self, "_buffered_rfile", None)
        if buffered is not None:
            buffered.close()

    def _send(self, status: int, body: bytes, headers: list[tuple[str, str]] | None = None) -> None:
        self.send_response(status)
        for name, value in headers or [("Content-Type", "application/json")]:
            if name.lower() not in ("content-length", "connection", "transfer-encoding"):
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _refuse(self, verdict: Verdict) -> None:
        getattr(self.server, "relay")._record_refusal(verdict.code)
        self._send(verdict.status, json.dumps({"error": verdict.code}).encode("utf-8"))
        self._end_after_refusal()

    def _end_after_refusal(self) -> None:
        """After the refusal is written: flush it and end our side (FIN), then let the connection
        close. Nothing more is read from the socket, so not one byte past the blank line that
        ends the headers is ever taken from it. If the client still had unread bytes in flight,
        closing may reset the connection; a client that sent a body it was not allowed to send
        loses at most the refusal, never more."""
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _dispatch(self) -> None:
        relay: LoopbackRelay = getattr(self.server, "relay")
        reader: _HeaderReader = self.rfile
        if reader.overflow:
            self._refuse(_refuse(431, "headers_too_large"))
            return
        confined = check_socket_confined(self.connection)
        if not confined.ok:
            self._refuse(confined)
            return
        headers = list(self.headers.items())
        verdict = check_request(self.command, self.path, headers, port=relay.port, session_token=relay.session_token)
        if not verdict.ok:
            self._refuse(verdict)
            return
        access = relay.recheck_access()
        if not access.allowed:
            self._refuse(_refuse(403, f"access_{access.code}"))
            return
        # Only now, after authentication and the access recheck, is the body read.
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = reader.read_exact(length) if length else b""
        except OSError:
            body = b""
        relay._record_body_read(len(body))
        if len(body) != length:
            self._refuse(_refuse(400, "short_body"))
            return
        # The deadline keeps running through the upstream call and the response write.
        forward = [(n, v) for n, v in headers if n.lower() not in _STRIP_UPSTREAM]
        try:
            response = relay.call_upstream(RelayRequest(self.command, self.path, forward, body))
        except Exception:  # an upstream failure never leaks details to the caller
            self._refuse(_refuse(502, "upstream_error"))
            return
        if self._expired.is_set() or time.monotonic() >= self._deadline_at:
            relay._record_refusal("upstream_late")  # the answer came after the deadline: dropped
            return
        self.connection.settimeout(max(0.001, min(relay.socket_timeout, self._deadline_at - time.monotonic())))
        self._send(response.status, response.body, response.headers)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _dispatch


class LoopbackRelay:
    """A started relay. ``session_token`` is handed only to callers of this session."""

    def __init__(self, upstream: Upstream, decision: AccessDecision, *, port: int = 0, host: str = LOOPBACK,
                 max_workers: int = MAX_ACTIVE_WORKERS, socket_timeout: float = SOCKET_TIMEOUT_SECONDS,
                 request_deadline: float = REQUEST_DEADLINE_SECONDS) -> None:
        if not bind_address_allowed(host):
            raise RelayRefused("bind_not_loopback", f"the relay binds only {LOOPBACK}, never {host!r}")
        if not getattr(decision, "allowed", False):
            raise RelayRefused("access_denied", "private access is denied; the relay was not started")
        self._upstream = upstream
        self._decision = decision
        self._lock = threading.Lock()
        self.session_token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
        if not 1 <= max_workers <= 64 or not 0 < socket_timeout <= 60 or not 0 < request_deadline <= 120:
            raise RelayRefused("bad_limits", "relay worker and timeout limits are out of range")
        self.socket_timeout = float(socket_timeout)
        self.request_deadline = float(request_deadline)
        self.refusals: deque[str] = deque(maxlen=MAX_REFUSAL_LOG)
        self.refusal_count = 0
        self.upstream_calls = 0
        self.body_bytes_read = 0  # body bytes taken from sockets, only ever after every check passed
        self._server = _RelayServer(self, port, max_workers)
        self.port: int = self._server.server_port
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._server.socket.getsockname()[:2]
        return host, port

    def _record_refusal(self, code: str) -> None:
        with self._lock:
            self.refusals.append(code)
            self.refusal_count += 1

    def _record_body_read(self, count: int) -> None:
        with self._lock:
            self.body_bytes_read += count

    def recheck_access(self) -> AccessDecision:
        with self._lock:
            self._decision = self._decision.recheck()
            return self._decision

    def call_upstream(self, request: RelayRequest) -> RelayResponse:
        with self._lock:
            self.upstream_calls += 1
        return self._upstream(request)

    def serve_in_background(self) -> "LoopbackRelay":
        self._thread = threading.Thread(target=self._server.serve_forever, name="helen-relay", daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def __enter__(self) -> "LoopbackRelay":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _default_authorize() -> AccessDecision:
    path = Path(__file__).resolve().with_name("helen_entitlements.py")
    spec = importlib.util.spec_from_file_location("helen_entitlements", path)
    if spec is None or spec.loader is None or not path.is_file():
        raise RelayRefused("verifier_missing", "helen_entitlements.py is missing; private relay stays off")
    module = sys.modules.get("helen_entitlements")
    if module is None or os.path.normcase(str(getattr(module, "__file__", ""))) != os.path.normcase(str(path)):
        module = importlib.util.module_from_spec(spec)
        sys.modules["helen_entitlements"] = module  # dataclasses resolve their module while loading
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop("helen_entitlements", None)
            raise
    return module.authorize_private_access()


def activate_relay(upstream: Upstream, *, authorize: Callable[[], AccessDecision] | None = None,
                   port: int = 0, host: str = LOOPBACK, background: bool = True,
                   max_workers: int = MAX_ACTIVE_WORKERS) -> LoopbackRelay:
    """Start the private relay only for an authorized user; a denial binds no socket."""
    try:
        decision = (authorize or _default_authorize)()
    except RelayRefused:
        raise
    except Exception as exc:  # fail closed
        raise RelayRefused("access_internal_error", f"private access check failed ({type(exc).__name__})") from exc
    if not getattr(decision, "allowed", False):
        raise RelayRefused(f"access_{getattr(decision, 'code', 'denied')}", "private access is denied; the relay "
                                                                            "was not started")
    if not bind_address_allowed(host):
        raise RelayRefused("bind_not_loopback", f"the relay binds only {LOOPBACK}, never {host!r}")
    relay = LoopbackRelay(upstream, decision, port=port, host=host, max_workers=max_workers)
    return relay.serve_in_background() if background else relay
