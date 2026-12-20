"""Follow-up transport fixes after the round-4 verification: V1 (bounded body drain after early replies),
V6 (token-store failure on provider add), V8 (`..` in the socket folder) and the V12 test gaps for U6 (one
in-flight limiter for TCP and the Unix socket) and U21 (nosniff on the raw 408 and 503 replies)."""

from __future__ import annotations

import http.client
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from bouncer import cli
from bouncer.grants_store import GrantStore
from bouncer.oauth import FileTokenStore, OAuthStoreError
from bouncer.server import AdminUnixServer, BouncerHandler, BouncerServer, ProviderConfig, _check_unix_socket_ancestors

from tests.test_r4_net import _GatedUpstream, _post_json, _priv_dir, _recv_all, _UnixConn


def _wait_for(pred, timeout: float = 5.0, step: float = 0.01) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(step)
    return bool(pred())


class _Dripper:
    """A client that sends headers declaring a large body, then keeps sending one byte every `every` seconds
    whatever the server does (it ignores the reply and the end of the reply) until the server's close makes a
    write fail or `stop()` is called. So the server, not the client, decides when its worker is free."""

    def __init__(self, connect, head: bytes, every: float = 0.05) -> None:
        self.sock = connect()
        self.sock.settimeout(0.05)
        self.sock.sendall(head)
        self.buf = b""
        self.reply_at: float | None = None
        self.write_failed = threading.Event()
        self._stop = threading.Event()
        self._t0 = time.monotonic()
        self._every = every
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                chunk = self.sock.recv(65536)
                if chunk:
                    if self.reply_at is None:
                        self.reply_at = time.monotonic() - self._t0
                    self.buf += chunk
            except (TimeoutError, socket.timeout):
                pass
            except OSError:
                pass
            try:
                self.sock.sendall(b"x")
            except OSError:
                self.write_failed.set()
                break
            self._stop.wait(self._every)

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(5)
        try:
            self.sock.close()
        except OSError:
            pass


class _DrainCase(unittest.TestCase):
    max_workers = 16

    def setUp(self) -> None:
        self.tmp = _priv_dir("r5n-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sock_path = self.tmp / "s.sock"
        self.srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[],
            allow_dynamic_providers=False,
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.sock_path,
            max_workers=self.max_workers,
            body_timeout_s=10.0,  # the drain must not depend on the body deadline
        )
        self.port = int(self.srv.server_address[1])
        self.assertNotEqual(self.port, 8090)
        self.srv.start_background()
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close()))
        self.drippers: list[_Dripper] = []
        self.addCleanup(lambda: [d.stop() for d in self.drippers])

    def tcp(self) -> socket.socket:
        return socket.create_connection(("127.0.0.1", self.port), timeout=5)

    def unix(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(str(self.sock_path))
        return s

    def head(self, path: str = "/mcp/not-a-real-grant-token", length: int = 500_000, host: str | None = None) -> bytes:
        return (
            f"POST {path} HTTP/1.1\r\nHost: {host or f'127.0.0.1:{self.port}'}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n{{"
        ).encode()

    def drip(self, connect, head: bytes) -> _Dripper:
        d = _Dripper(connect, head)
        self.drippers.append(d)
        return d

    def health(self) -> int:
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            c.request("GET", "/health", headers={"Host": f"127.0.0.1:{self.port}"})
            return c.getresponse().status
        finally:
            c.close()


class DrainBudgetTests(_DrainCase):
    """V1: a refusal never costs a worker more than a small fixed time, whatever the body deadline."""

    max_workers = 4

    def test_trickled_body_frees_the_worker_within_the_budget(self) -> None:
        # Body deadline 10 s; the client drips a byte every 50 ms (so a per-read timeout would never fire).
        d = self.drip(self.tcp, self.head())
        self.assertTrue(_wait_for(lambda: d.reply_at is not None, 3), "no reply")
        self.assertTrue(d.buf.startswith(b"HTTP/1.1 401"), d.buf[:120])
        t_reply = time.monotonic()
        # The server drops the connection after its fixed budget (0.25 s), so the dripping write fails.
        self.assertTrue(d.write_failed.wait(3.0), "server kept reading the trickled body past its budget")
        self.assertTrue(_wait_for(lambda: self.srv._worker_sem._value == self.max_workers, 2.0))
        self.assertLess(time.monotonic() - t_reply, 3.5)

    def test_reply_is_complete_json_and_sent_before_the_drain(self) -> None:
        with mock.patch("bouncer.server._DRAIN_BUDGET_S", 3.0):
            d = self.drip(self.tcp, self.head())
            # The full JSON error and the end of the reply arrive while the server is still draining.
            self.assertTrue(_wait_for(lambda: b'"Unauthorized' in d.buf or b"Unauthorized" in d.buf, 2.0), d.buf)
            head, _, body = d.buf.partition(b"\r\n\r\n")
            self.assertIn(b"Connection: close", head)
            length = int([ln for ln in head.split(b"\r\n") if ln.lower().startswith(b"content-length:")][0].split(b":")[1])
            self.assertTrue(_wait_for(lambda: len(d.buf.partition(b"\r\n\r\n")[2]) >= length, 2.0))
            payload = json.loads(d.buf.partition(b"\r\n\r\n")[2][:length])
            self.assertEqual(payload["error"]["code"], -32001)
            self.assertEqual(self.srv._drain_slots._value, 3, "the reply should come before the drain ends")


class DrainCapTests(_DrainCase):
    """V1: at most four workers drain at once, across TCP and the Unix socket; the others answer and close."""

    max_workers = 16

    def test_at_most_four_workers_drain_and_health_stays_up(self) -> None:
        with mock.patch("bouncer.server._DRAIN_BUDGET_S", 3.0):
            ds = [self.drip(self.tcp, self.head("/admin/providers")) for _ in range(10)]
            self.assertTrue(_wait_for(lambda: all(d.reply_at is not None for d in ds), 3), "missing replies")
            for d in ds:
                self.assertTrue(d.buf.startswith(b"HTTP/1.1 401"), d.buf[:120])
            # Six connections had no drain slot: the server closed them at once.
            self.assertTrue(_wait_for(lambda: sum(d.write_failed.is_set() for d in ds) >= 6, 2.0))
            self.assertTrue(_wait_for(lambda: self.srv._worker_sem._value == self.max_workers - 4, 2.0))
            self.assertEqual(self.srv._drain_slots._value, 0)
            self.assertEqual(sum(d.write_failed.is_set() for d in ds), 6)
            self.assertEqual(self.health(), 200)
            self.assertGreaterEqual(self.srv._worker_sem._value, self.max_workers - 5)

    def test_sixteen_trickling_unauthenticated_requests_leave_twelve_workers(self) -> None:
        # The verifier's scenario: 16 trickling POST /admin/providers and 16 GET /health with a hostile Host
        # and a declared body, on a 16-worker server.
        with mock.patch("bouncer.server._DRAIN_BUDGET_S", 3.0):
            for path, method, host in (("/admin/providers", "POST", None), ("/health", "GET", "evil.example")):
                head = self.head(path, host=host).replace(b"POST ", f"{method} ".encode(), 1)
                ds = [self.drip(self.tcp, head) for _ in range(16)]
                self.assertTrue(_wait_for(lambda: all(d.reply_at is not None for d in ds), 3))
                self.assertTrue(_wait_for(lambda: self.srv._worker_sem._value >= 12, 2.0))
                for _ in range(3):
                    self.assertGreaterEqual(self.srv._worker_sem._value, 11)  # 12 minus our own /health
                    self.assertEqual(self.health(), 200)
                for d in ds:
                    d.stop()
                self.assertTrue(_wait_for(lambda: self.srv._drain_slots._value == 4, 4.0))

    def test_unix_socket_shares_the_four_drain_slots(self) -> None:
        with mock.patch("bouncer.server._DRAIN_BUDGET_S", 3.0):
            ds = [self.drip(self.tcp, self.head()) for _ in range(4)]
            self.assertTrue(_wait_for(lambda: self.srv._drain_slots._value == 0, 3), "TCP drains did not start")
            u = self.drip(self.unix, self.head())
            self.assertTrue(_wait_for(lambda: u.reply_at is not None, 3))
            self.assertTrue(u.buf.startswith(b"HTTP/1.1 401"), u.buf[:120])
            # No slot left: the Unix worker answers and closes at once instead of draining for 3 s.
            self.assertTrue(u.write_failed.wait(2.0), "Unix socket drained although all four slots were taken")
            unix_srv = self.srv.unix_server
            assert unix_srv is not None
            self.assertTrue(_wait_for(lambda: unix_srv._worker_sem._value == unix_srv._max_workers, 2.0))
            self.assertEqual(sum(d.write_failed.is_set() for d in ds), 0)

    def test_without_a_slot_bytes_already_sent_are_still_read(self) -> None:
        # With all slots taken, a client that sent its whole (refused) body at once still gets a clean end:
        # the bytes already in the socket buffer are read without waiting, so closing does not reset.
        with mock.patch("bouncer.server._DRAIN_BUDGET_S", 3.0):
            ds = [self.drip(self.tcp, self.head()) for _ in range(4)]
            self.assertTrue(_wait_for(lambda: self.srv._drain_slots._value == 0, 3))
            failures = []
            for _ in range(20):
                body = b"y" * 60_000
                s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
                try:
                    s.sendall(
                        f"POST /mcp/not-a-real-grant-token HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                        f"Content-Length: {len(body)}\r\n\r\n".encode()
                        + body
                    )
                    time.sleep(0.02)
                    try:
                        raw = _recv_all(s, timeout=3)
                    except ConnectionResetError:
                        raw = b"<reset>"
                    if not raw.startswith(b"HTTP/1.1 401") or b"Unauthorized" not in raw:
                        failures.append(raw[:40])
                finally:
                    s.close()
            self.assertEqual(failures, [])
            self.assertEqual(self.srv._drain_slots._value, 0)


class EarlyReplyStillDeliveredTests(_DrainCase):
    """U14 kept: a body that arrives after the early reply is still read, so the client's write never breaks."""

    def test_late_body_on_unix_socket_does_not_break_the_pipe(self) -> None:
        s = self.unix()
        self.addCleanup(s.close)
        body = json.dumps({"name": "other", "url": "https://mcp.example.invalid/mcp"}).encode()
        s.sendall(
            b"POST /admin/providers HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
        )
        raw = _recv_all(s, timeout=3)  # answered at once; the end of the reply follows (half-close)
        self.assertTrue(raw.startswith(b"HTTP/1.1 403"), raw[:200])
        self.assertIn(b"dynamic provider management is disabled", raw)
        s.sendall(body)  # within the 0.25 s budget: read by the server, no broken pipe
        s.settimeout(3)
        self.assertEqual(s.recv(1), b"")

    def test_http_client_refusals_never_break_the_pipe_on_tcp_and_unix(self) -> None:
        failures: list[str] = []
        body = json.dumps({"name": "other", "url": "https://mcp.example.invalid/mcp"}).encode()
        for i in range(60):
            if i % 2:
                c: http.client.HTTPConnection = _UnixConn(self.sock_path)
            else:
                c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            try:
                c.request("POST", "/admin/providers", body=body, headers={"Content-Type": "application/json"})
                r = c.getresponse()
                r.read()
                if r.status not in (401, 403):
                    failures.append(f"status {r.status}")
            except Exception as exc:  # noqa: BLE001
                failures.append(type(exc).__name__)
            finally:
                c.close()
        self.assertEqual(failures, [])


class ProviderAddStoreErrorTests(unittest.TestCase):
    """V6: a token-store failure while adding a provider answers a sanitised 500 and logs the detail."""

    def test_oauth_store_error_is_500_without_the_raw_text(self) -> None:
        tmp = _priv_dir("r5n-")
        self.addCleanup(shutil.rmtree, tmp, True)
        cfg = tmp / "bouncer.toml"
        cfg.write_text("[server]\n")
        os.chmod(cfg, 0o600)
        store = FileTokenStore(tmp / "tokens.json")
        log = io.StringIO()
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[],
            config_path=cfg,
            token_store=store,
            grants_store=GrantStore(tmp / "grants.json"),
            socket_path=tmp / "s.sock",
            allow_dynamic_providers=True,
            log_stream=log,
        )
        self.assertNotEqual(int(srv.server_address[1]), 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        secret_detail = "keychain locked at /Users/someone/private/path/tokens.json"
        c = _UnixConn(tmp / "s.sock")
        self.addCleanup(c.close)
        body = json.dumps(
            {"name": "tfail", "url": "https://example.invalid/mcp", "auth": "static", "token": "FAKE-TFAIL-TOKEN-1"}
        ).encode()
        with mock.patch.object(store, "save", side_effect=OAuthStoreError(secret_detail)):
            c.request("POST", "/admin/providers", body=body, headers={"Content-Type": "application/json"})
            r = c.getresponse()
            raw = r.read()
        self.assertEqual(r.status, 500, raw)
        self.assertNotIn(b"private/path", raw)
        self.assertIn(b"OAuthStoreError", raw)
        self.assertIn(b"nothing was added", raw)
        self.assertIn("provider add failed and was rolled back", log.getvalue())
        self.assertIn("private/path", log.getvalue())
        self.assertNotIn("tfail", srv.core._providers)
        self.assertNotIn("tfail", cfg.read_text())


class SocketPathDotDotTests(unittest.TestCase):
    """V8: a socket folder path with `..` is refused, since the kernel follows a link before `..`."""

    def setUp(self) -> None:
        self.root = _priv_dir("r5n-")

        def _cleanup() -> None:
            for d, _, _ in os.walk(self.root):
                os.chmod(d, 0o700)
            shutil.rmtree(self.root, True)

        self.addCleanup(_cleanup)

    def test_link_dotdot_into_world_writable_folder_refused_by_server_and_cli(self) -> None:
        w = self.root
        decoy = w / "decoy" / "deep"
        decoy.mkdir(parents=True)
        os.chmod(w / "decoy", 0o777)
        os.chmod(decoy, 0o777)
        (w / "decoy" / "sub").mkdir(mode=0o700)
        os.symlink(decoy, w / "lnk")
        target = w / "lnk" / ".." / "sub"
        self.assertEqual(os.path.realpath(target), os.path.realpath(w / "decoy" / "sub"))
        with self.assertRaisesRegex(OSError, r"'\.\.' component"):
            _check_unix_socket_ancestors(target)
        with self.assertRaisesRegex(OSError, r"'\.\.' component"):
            AdminUnixServer(target / "s.sock", core=None, display_base_url="http://x")  # type: ignore[arg-type]
        self.assertFalse(os.path.lexists(w / "decoy" / "sub" / "s.sock"))
        # The CLI check refuses even when a socket exists at the kernel path.
        real_dir = w / "own"
        real_dir.mkdir(mode=0o700)
        srv = AdminUnixServer(real_dir / "s.sock", core=None, display_base_url="http://x")  # type: ignore[arg-type]
        self.addCleanup(srv.server_close)
        os.symlink(w / "decoy" / "deep", w / "lnk2")
        os.rename(real_dir / "s.sock", w / "decoy" / "sub" / "s.sock")
        with self.assertRaisesRegex(PermissionError, r"'\.\.' component"):
            cli._verify_unix_socket_path(w / "lnk2" / ".." / "sub" / "s.sock")

    def test_lookalike_of_the_owner_socket_folder_still_passes(self) -> None:
        # Same shape as ~/.local/state/databeets: home 0750, .local 0755, state 0755, databeets 0700.
        home = self.root / "Users" / "dk"
        sockdir = home / ".local" / "state" / "databeets"
        sockdir.mkdir(parents=True)
        for p, m in ((self.root / "Users", 0o755), (home, 0o750), (home / ".local", 0o755),
                     (home / ".local" / "state", 0o755), (sockdir, 0o700)):
            os.chmod(p, m)
        real = os.path.realpath(self.root)
        bases = {real, real.replace("/private/tmp/", "/tmp/", 1)}  # macOS: /tmp is a link to /private/tmp
        for base in bases:
            for hbase in bases:
                with mock.patch.dict(os.environ, {"HOME": str(Path(hbase) / "Users" / "dk")}):
                    sp = Path(base) / "Users" / "dk" / ".local" / "state" / "databeets" / "bouncer.sock"
                    srv = AdminUnixServer(sp, core=None, display_base_url="http://x")  # type: ignore[arg-type]
                    try:
                        cli._verify_unix_socket_path(sp)
                    finally:
                        srv.server_close()
        self.assertEqual(os.stat(home).st_mode & 0o777, 0o750)
        self.assertEqual(os.stat(sockdir).st_mode & 0o777, 0o700)


class SharedInflightLimiterTests(unittest.TestCase):
    """V12/U6: the per-grant in-flight limit covers TCP and the Unix socket together."""

    def test_calls_on_tcp_count_against_the_unix_socket(self) -> None:
        tmp = _priv_dir("r5n-")
        self.addCleanup(shutil.rmtree, tmp, True)
        up = _GatedUpstream()
        self.addCleanup(up.close)
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[ProviderConfig(name="slow", mcp_url=up.url)],
            token_store=FileTokenStore(tmp / "tokens.json"),
            grants_store=GrantStore(tmp / "grants.json"),
            socket_path=tmp / "s.sock",
            upstream_timeout_s=20.0,
            max_workers=16,
            max_inflight_per_grant=2,
        )
        port = int(srv.server_address[1])
        self.assertNotEqual(port, 8090)
        srv.start_background()
        self.addCleanup(lambda: (up.gate.set(), srv.shutdown(), srv.server_close()))
        srv.core.register_credential("local", "slow", access_token="FAKE-UP-r5net", refresh_token="", expires_at=time.time() + 3600)
        g = srv.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live", ttl_seconds=600)
        st, _, raw = _post_json(port, f"/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(st, 200, raw)
        tool = json.loads(raw)["result"]["tools"][0]["name"]
        call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": {}}}
        results: list[Any] = []
        threads = [threading.Thread(target=lambda: results.append(_post_json(port, f"/mcp/{g['token']}", call, timeout=25)))
                   for _ in range(2)]
        for t in threads:
            t.start()
        self.assertTrue(_wait_for(lambda: up.in_flight >= 2, 10))
        c = _UnixConn(tmp / "s.sock", timeout=5)
        self.addCleanup(c.close)
        c.request("POST", f"/mcp/{g['token']}", body=json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}).encode(),
                  headers={"Content-Type": "application/json"})
        r = c.getresponse()
        self.assertEqual(r.status, 429, r.read())
        r.read()
        up.gate.set()
        for t in threads:
            t.join(20)
        self.assertEqual(sorted(x[0] for x in results), [200, 200])


class RawReplyNosniffTests(unittest.TestCase):
    """V12/U21: the raw 408 (header timeout) and raw 503 (pool full, TCP and Unix) replies carry nosniff."""

    def setUp(self) -> None:
        self.tmp = _priv_dir("r5n-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _server(self, **kw: Any) -> BouncerServer:
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[],
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.tmp / "s.sock",
            **kw,
        )
        self.assertNotEqual(int(srv.server_address[1]), 8090)
        # The held connections are closed half-way through their headers at clean-up; their replies then hit
        # a closed socket by design, so keep socketserver's tracebacks out of the test output.
        srv.handle_error = lambda *_a: None  # type: ignore[method-assign]
        assert srv.unix_server is not None
        srv.unix_server.handle_error = lambda *_a: None  # type: ignore[method-assign]
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv

    def _assert_nosniff(self, raw: bytes, status: bytes) -> None:
        head = raw.partition(b"\r\n\r\n")[0]
        self.assertTrue(head.startswith(b"HTTP/1.1 " + status), raw[:200])
        self.assertIn(b"\r\nX-Content-Type-Options: nosniff\r\n", head + b"\r\n")

    def test_raw_408_on_header_timeout(self) -> None:
        with mock.patch.object(BouncerHandler, "_header_read_deadline_s", 0.3):
            srv = self._server()
            s = socket.create_connection(("127.0.0.1", int(srv.server_address[1])), timeout=5)
            self.addCleanup(s.close)
            s.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n")  # headers never finish
            self._assert_nosniff(_recv_all(s, timeout=5), b"408")

    def test_raw_503_when_the_tcp_pool_is_full(self) -> None:
        with mock.patch.object(BouncerHandler, "_header_read_deadline_s", 5.0):
            srv = self._server(max_workers=1)
            port = int(srv.server_address[1])
            hold = socket.create_connection(("127.0.0.1", port), timeout=5)
            self.addCleanup(hold.close)
            hold.sendall(b"GET /health HTTP/1.1\r\n")
            self.assertTrue(_wait_for(lambda: srv._worker_sem._value == 0, 3))
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            self.addCleanup(s.close)
            # The raw 503 is written at accept time; nothing is sent first so its close cannot reset the reply.
            self._assert_nosniff(_recv_all(s, timeout=5), b"503")

    def test_raw_503_when_the_unix_pool_is_full(self) -> None:
        with mock.patch.object(BouncerHandler, "_header_read_deadline_s", 5.0):
            srv = self._server()
            unix_srv = srv.unix_server
            assert unix_srv is not None
            holds = []
            for _ in range(unix_srv._max_workers):
                h = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                h.settimeout(5)
                h.connect(str(self.tmp / "s.sock"))
                h.sendall(b"GET /admin/health HTTP/1.1\r\n")
                holds.append(h)
                self.addCleanup(h.close)
            self.assertTrue(_wait_for(lambda: unix_srv._worker_sem._value == 0, 3))
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(str(self.tmp / "s.sock"))
            self.addCleanup(s.close)
            self._assert_nosniff(_recv_all(s, timeout=5), b"503")


class TlsPoolFullTests(unittest.TestCase):
    """V1 neighbour: with the TLS pool full, a client that never sends a ClientHello must not stop the listener."""

    def test_silent_client_on_full_tls_pool_does_not_block_accept(self) -> None:
        openssl = shutil.which("openssl")
        if openssl is None:
            raise AssertionError("openssl is required for the TLS pool test")
        tmp = _priv_dir("r5t-")
        self.addCleanup(shutil.rmtree, tmp, True)
        cert, key = tmp / "cert.pem", tmp / "key.pem"
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", str(key),
             "-out", str(cert), "-subj", "/CN=127.0.0.1"],
            check=True, capture_output=True, timeout=60,
        )
        srv = BouncerServer(
            "127.0.0.1", 0, providers=[], token_store=FileTokenStore(tmp / "t.json"),
            grants_store=GrantStore(tmp / "g.json"), socket_path=tmp / "s.sock", max_workers=1,
            tls_cert=str(cert), tls_key=str(key),
        )
        port = int(srv.server_address[1])
        self.assertNotEqual(port, 8090)
        srv.handle_error = lambda *_a: None  # type: ignore[method-assign]
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        hold = socket.create_connection(("127.0.0.1", port), timeout=5)  # the only worker waits for its handshake
        self.addCleanup(hold.close)
        self.assertTrue(_wait_for(lambda: srv._worker_sem._value == 0, 3))
        silent = socket.create_connection(("127.0.0.1", port), timeout=5)  # pool full, never sends a ClientHello
        self.addCleanup(silent.close)
        silent.settimeout(3)
        try:
            self.assertEqual(silent.recv(1), b"")  # closed by the server, nothing written
        except ConnectionResetError:
            pass
        hold.close()
        self.assertTrue(_wait_for(lambda: srv._worker_sem._value == 1, 3))
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as s:
            s.settimeout(5)
            s.sendall(f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode())
            self.assertTrue(s.recv(100).startswith(b"HTTP/1.1 200"))


class ExchangeBodyBoundTests(unittest.TestCase):
    """V1 neighbour: the unauthenticated login-code exchange caps its body size and its body wait."""

    def setUp(self) -> None:
        tmp = _priv_dir("r5n-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.srv = BouncerServer(
            "127.0.0.1", 0, providers=[], token_store=FileTokenStore(tmp / "t.json"),
            grants_store=GrantStore(tmp / "g.json"), socket_path=tmp / "s.sock", enable_ui=True,
            max_workers=4, body_timeout_s=10.0,
        )
        self.port = int(self.srv.server_address[1])
        self.assertNotEqual(self.port, 8090)
        self.srv.start_background()
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close()))

    def _head(self, length: int) -> bytes:
        return (
            f"POST /admin/session/exchange HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            f"Origin: http://127.0.0.1:{self.port}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {length}\r\n\r\n"
        ).encode()

    def test_trickled_exchange_body_times_out_well_before_the_body_deadline(self) -> None:
        d = _Dripper(lambda: socket.create_connection(("127.0.0.1", self.port), timeout=5), self._head(4000), every=0.1)
        self.addCleanup(d.stop)
        t0 = time.monotonic()
        self.assertTrue(_wait_for(lambda: d.reply_at is not None, 6.0), "no reply within 6 s (body deadline is 10 s)")
        self.assertTrue(d.buf.startswith(b"HTTP/1.1 408"), d.buf[:120])
        self.assertLess(time.monotonic() - t0, 6.0)
        self.assertTrue(_wait_for(lambda: self.srv._worker_sem._value == 4, 2.0))

    def test_large_exchange_body_refused_and_normal_exchange_works(self) -> None:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(s.close)
        s.sendall(self._head(5000) + b"{" + b" " * 4998 + b"}")
        raw = _recv_all(s, timeout=5)
        self.assertTrue(raw.startswith(b"HTTP/1.1 413"), raw[:120])
        code = self.srv.core.create_ui_login_code(base_url=self.srv.display_base_url)["code"]
        st, _, body = _post_json(self.port, "/admin/session/exchange", {"code": code},
                                 headers={"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(st, 200, body)
        self.assertIn("session_token", json.loads(body))


if __name__ == "__main__":
    unittest.main()
