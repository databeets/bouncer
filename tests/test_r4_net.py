"""Round-4 transport and admin-plane fixes (U6, U11, U14, U16 socket half, U21 header) and missing guard tests."""

from __future__ import annotations

import concurrent.futures
import contextlib
import http.client
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from bouncer.grants_store import GrantStore
from bouncer.oauth import FileTokenStore
from bouncer.config import ProviderEntry
from bouncer.server import BouncerServer, Grant, ProviderConfig


def _priv_dir(prefix: str = "r4n-") -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix, dir="/tmp"))
    os.chmod(d, 0o700)
    return d


class _GatedUpstream:
    """Minimal MCP upstream whose `tools/call` blocks until `gate` is set."""

    def __init__(self) -> None:
        self.gate = threading.Event()
        self.in_flight = 0
        self.max_in_flight = 0
        self._lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                msg = json.loads(self.rfile.read(n) or b"{}")
                meth, rid = msg.get("method"), msg.get("id")
                if meth == "initialize":
                    res: dict[str, Any] = {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "gated", "version": "1"},
                    }
                elif meth == "tools/list":
                    res = {
                        "tools": [
                            {
                                "name": "slow_read",
                                "description": "x",
                                "inputSchema": {"type": "object"},
                                "annotations": {"readOnlyHint": True},
                            }
                        ]
                    }
                elif meth == "tools/call":
                    with outer._lock:
                        outer.in_flight += 1
                        outer.max_in_flight = max(outer.max_in_flight, outer.in_flight)
                    outer.gate.wait(20)
                    with outer._lock:
                        outer.in_flight -= 1
                    res = {"content": [{"type": "text", "text": "ok"}]}
                else:
                    res = {}
                if rid is None:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                raw = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        ThreadingHTTPServer.daemon_threads = True
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/mcp"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def close(self) -> None:
        self.gate.set()
        self.httpd.shutdown()
        self.httpd.server_close()


def _post_json(port: int, path: str, body: Any, *, timeout: float = 15.0, headers: dict[str, str] | None = None):
    assert port != 8090
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        raw = json.dumps(body).encode()
        h = {"Content-Type": "application/json", "Host": f"127.0.0.1:{port}"}
        h.update(headers or {})
        c.request("POST", path, body=raw, headers=h)
        r = c.getresponse()
        data = r.read()
        return r.status, dict(r.getheaders()), data
    finally:
        c.close()


def _get(port: int, path: str, *, timeout: float = 5.0):
    assert port != 8090
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read()
    finally:
        c.close()


class _ServerCase(unittest.TestCase):
    """Starts a real BouncerServer on a random port with every path under a private temp folder."""

    server_kwargs: dict[str, Any] = {}

    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.up = _GatedUpstream()
        self.addCleanup(self.up.close)
        kw = dict(self.server_kwargs)
        self.srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[ProviderConfig(name="slow", mcp_url=self.up.url)],
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.tmp / "s.sock",
            upstream_timeout_s=20.0,
            **kw,
        )
        self.port = int(self.srv.server_address[1])
        self.assertNotEqual(self.port, 8090)
        self.srv.start_background()
        self.addCleanup(self._stop)
        self.srv.core.register_credential(
            "local", "slow", access_token="FAKE-UPSTREAM-TOKEN-r4net", refresh_token="", expires_at=time.time() + 3600
        )

    def _stop(self) -> None:
        self.up.gate.set()
        self.srv.shutdown()
        self.srv.server_close()

    def mint(self) -> dict[str, Any]:
        return self.srv.core.mint_grant(
            owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live", ttl_seconds=600
        )

    def mcp(self, token: str, method: str, params: Any = None, rid: int = 1, timeout: float = 15.0):
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            body["params"] = params
        return _post_json(self.port, f"/mcp/{token}", body, timeout=timeout)


class PerGrantInflightLimitTests(_ServerCase):
    """U6: one grant cannot hold the whole worker pool."""

    server_kwargs = {"max_workers": 24, "max_inflight_per_grant": 3}

    def _wait_upstream(self, n: int, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.up.in_flight >= n:
                return
            time.sleep(0.02)
        self.fail(f"upstream never reached {n} calls in flight (now {self.up.in_flight})")

    def test_flooding_grant_gets_429_while_health_and_other_grant_work(self) -> None:
        a, b = self.mint(), self.mint()
        st, _, raw = self.mcp(a["token"], "tools/list")
        self.assertEqual(st, 200, raw)
        tool = json.loads(raw)["result"]["tools"][0]["name"]
        pool = concurrent.futures.ThreadPoolExecutor(20)
        self.addCleanup(pool.shutdown, wait=False)
        futs = [
            pool.submit(self.mcp, a["token"], "tools/call", {"name": tool, "arguments": {}}, i, 25.0)
            for i in range(20)
        ]
        self._wait_upstream(3)
        # The 17 extra calls are refused quickly with a JSON-RPC shaped 429.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and sum(1 for f in futs if f.done()) < 17:
            time.sleep(0.02)
        done = [f.result() for f in futs if f.done()]
        self.assertEqual(len(done), 17, "extra calls of the flooding grant were not refused promptly")
        for status, headers, body in done:
            self.assertEqual(status, 429)
            self.assertEqual(headers.get("Retry-After"), "1")
            payload = json.loads(body)
            self.assertEqual(payload["jsonrpc"], "2.0")
            self.assertIsNone(payload["id"])
            self.assertEqual(payload["error"]["code"], -32000)
        # While grant A holds its 3 slots, /health and grant B are served.
        self.assertEqual(_get(self.port, "/health")[0], 200)
        st_b, _, raw_b = self.mcp(b["token"], "ping", rid=99, timeout=5)
        self.assertEqual(st_b, 200, raw_b)
        self.assertEqual(self.up.max_in_flight, 3)
        self.up.gate.set()
        statuses = sorted(f.result(timeout=20)[0] for f in futs)
        self.assertEqual(statuses, [200] * 3 + [429] * 17)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self.srv._grant_inflight.in_flight(a["grant_id"]) > 0:
            time.sleep(0.02)
        self.assertEqual(self.srv._grant_inflight.in_flight(a["grant_id"]), 0)

    def test_sequential_calls_at_the_limit_are_not_refused(self) -> None:
        # Three clients each sending calls back to back on fresh connections stay at the limit without 429s.
        a = self.mint()
        self.up.gate.set()
        errors: list[int] = []

        def client(k: int) -> None:
            for i in range(20):
                st = self.mcp(a["token"], "ping", rid=k * 100 + i, timeout=5)[0]
                if st != 200:
                    errors.append(st)

        threads = [threading.Thread(target=client, args=(k,)) for k in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(errors, [])

    def test_slot_released_when_client_disconnects_mid_call(self) -> None:
        self.srv.handle_error = lambda *_a: None  # type: ignore[method-assign]  # the reply write fails by design
        a = self.mint()
        st, _, raw = self.mcp(a["token"], "tools/list")
        self.assertEqual(st, 200, raw)
        tool = json.loads(raw)["result"]["tools"][0]["name"]
        socks = []
        for i in range(3):
            s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            body = json.dumps(
                {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": tool, "arguments": {}}}
            ).encode()
            s.sendall(
                f"POST /mcp/{a['token']} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            socks.append(s)
        self._wait_upstream(3)
        self.assertEqual(self.mcp(a["token"], "ping", rid=50, timeout=5)[0], 429)
        for s in socks:
            s.close()
        self.up.gate.set()
        # The server's reply write fails on the closed sockets; every slot must still come back.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and self.srv._grant_inflight.in_flight(a["grant_id"]) > 0:
            time.sleep(0.02)
        self.assertEqual(self.srv._grant_inflight.in_flight(a["grant_id"]), 0)
        self.assertEqual(self.mcp(a["token"], "ping", rid=51, timeout=5)[0], 200)

    def test_slot_released_when_exception_escapes_handler(self) -> None:
        a = self.mint()
        core = self.srv.core

        def boom(*_a: Any, **_k: Any) -> None:
            raise RuntimeError("injected failure")

        # record_grant_seen fails inside the handler and the error path's audit call fails too, so the
        # exception escapes the request handler entirely.
        self.srv.handle_error = lambda *_a: None  # type: ignore[method-assign]
        saved = (core.record_grant_seen, core._record_audit)
        core.record_grant_seen = boom  # type: ignore[method-assign]
        core._record_audit = boom  # type: ignore[method-assign]
        try:
            for i in range(5):
                try:
                    self.mcp(a["token"], "initialize", {"protocolVersion": "2025-06-18"}, rid=i, timeout=5)
                except (OSError, http.client.HTTPException):
                    pass
        finally:
            core.record_grant_seen, core._record_audit = saved  # type: ignore[method-assign]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self.srv._grant_inflight.in_flight(a["grant_id"]) > 0:
            time.sleep(0.02)
        self.assertEqual(self.srv._grant_inflight.in_flight(a["grant_id"]), 0)
        self.assertEqual(self.mcp(a["token"], "ping", rid=9, timeout=5)[0], 200)



class InflightLimitCliFlagTests(unittest.TestCase):
    def test_serve_flag_parses_and_rejects_non_positive(self) -> None:
        import contextlib
        import io

        from bouncer.cli import build_parser

        args = build_parser().parse_args(["serve", "--max-inflight-per-grant", "3"])
        self.assertEqual(args.max_inflight_per_grant, 3)
        self.assertEqual(build_parser().parse_args(["serve"]).max_inflight_per_grant, 8)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(["serve", "--max-inflight-per-grant", "0"])



class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path: Path | str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = str(path)

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def _unix_req(sock_path: Path | str, method: str, path: str, body: Any = None) -> tuple[int, bytes]:
    c = _UnixConn(sock_path)
    try:
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers = {"Content-Type": "application/json", "Content-Length": str(len(data))}
        c.request(method, path, body=data, headers=headers)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def _recv_all(s: socket.socket, timeout: float = 5.0) -> bytes:
    s.settimeout(timeout)
    out = b""
    while True:
        try:
            chunk = s.recv(65536)
        except (TimeoutError, socket.timeout):
            break
        if not chunk:
            break
        out += chunk
    return out


class EarlyRefusalDrainsBodyTests(unittest.TestCase):
    """U14: early 401/403 replies read the declared body before closing (V1: after the reply is sent)."""

    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sock_path = self.tmp / "s.sock"
        self.srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[],
            allow_dynamic_providers=False,
            socket_path=self.sock_path,
            body_timeout_s=1.0,
        )
        self.srv.start_background()
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close()))

    def _unix_raw(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(str(self.sock_path))
        self.addCleanup(s.close)
        return s

    def test_reply_waits_for_body_sent_after_headers(self) -> None:
        # V1 changed the order: the 403 comes at once, and the body is drained after it (within a budget, here
        # raised so the test does not depend on machine speed). The body sent after the reply must still be
        # accepted: without the drain the server hangs up after the reply and this write fails (broken pipe).
        body = json.dumps({"name": "other", "url": "https://mcp.example.invalid/mcp"}).encode()
        s = self._unix_raw()
        with mock.patch("bouncer.server._DRAIN_BUDGET_S", 5.0):
            s.sendall(
                b"POST /admin/providers HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
            )
            raw = _recv_all(s)  # the server half-closes after the reply, so this returns at once
            head, _, payload = raw.partition(b"\r\n\r\n")
            self.assertTrue(head.startswith(b"HTTP/1.1 403"), raw[:200])
            self.assertIn(b"Connection: close", head)
            self.assertIn(b"dynamic provider management is disabled", payload)
            time.sleep(0.4)
            s.sendall(body)
            s.settimeout(5)
            self.assertEqual(s.recv(1), b"")  # a clean end, not a reset

    def test_tcp_401_waits_for_body(self) -> None:
        port = int(self.srv.server_address[1])
        self.assertNotEqual(port, 8090)
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(s.close)
        with mock.patch("bouncer.server._DRAIN_BUDGET_S", 5.0):
            s.sendall(
                f"POST /mcp/not-a-real-grant-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode()
            )
            # V1: the 401 arrives at once (no wait for the body), then the late body is read and dropped.
            raw = _recv_all(s)
            self.assertTrue(raw.startswith(b"HTTP/1.1 401"), raw[:200])
            self.assertIn(b"Unauthorized", raw)
            time.sleep(0.4)
            s.sendall(body)
            s.settimeout(5)
            try:
                tail = s.recv(1)
            except ConnectionResetError:
                tail = b"<reset>"
            self.assertEqual(tail, b"", "server hung up before the declared body arrived")

    def test_drain_is_bounded_by_body_deadline(self) -> None:
        port = int(self.srv.server_address[1])
        self.assertNotEqual(port, 8090)
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(s.close)
        t0 = time.monotonic()
        s.sendall(
            f"POST /mcp/not-a-real-grant-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            "Content-Length: 5000\r\n\r\n{".encode()
        )
        raw = _recv_all(s, timeout=8)
        elapsed = time.monotonic() - t0
        self.assertTrue(raw.startswith(b"HTTP/1.1 401"), raw[:200])
        self.assertIn(b"Connection: close", raw)
        self.assertLess(elapsed, 6.0)

    def test_oversized_declared_body_is_not_drained(self) -> None:
        s = self._unix_raw()
        s.sendall(b"POST /admin/providers HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\n\r\n")
        s.settimeout(0.8)
        raw = s.recv(65536)
        self.assertTrue(raw.startswith(b"HTTP/1.1 403"), raw[:200])

    def test_http_client_refusals_never_break_the_pipe(self) -> None:
        failures: list[str] = []
        body = {"name": "other", "url": "https://mcp.example.invalid/mcp"}
        for _ in range(60):
            try:
                st, raw = _unix_req(self.sock_path, "POST", "/admin/providers", body)
                if st != 403:
                    failures.append(f"status {st}")
            except Exception as exc:  # noqa: BLE001
                failures.append(type(exc).__name__)
        self.assertEqual(failures, [])


class HalfAppliedProviderChangeTests(unittest.TestCase):
    """U14: a refused bouncer.toml leaves memory untouched on add and remove, and remove answers 400."""

    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = self.tmp / "bouncer.toml"
        self.cfg.write_text("")
        os.chmod(self.cfg, 0o600)
        self.sock_path = self.tmp / "s.sock"
        self.srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[],
            config_path=self.cfg,
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.sock_path,
        )
        self.srv.start_background()
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close()))

    def _listed(self, name: str) -> bool:
        return name in self.srv.core._providers

    def test_add_with_refused_config_registers_nothing(self) -> None:
        os.chmod(self.cfg, 0o666)
        st, raw = _unix_req(
            self.sock_path, "POST", "/admin/providers", {"name": "addme", "url": "https://example.invalid/mcp"}
        )
        self.assertEqual(st, 400, raw)
        self.assertFalse(self._listed("addme"), "provider left live after a refused bouncer.toml")

    def test_remove_with_refused_config_answers_400_and_keeps_provider(self) -> None:
        st, raw = _unix_req(
            self.sock_path, "POST", "/admin/providers", {"name": "keepme", "url": "https://example.invalid/mcp"}
        )
        self.assertEqual(st, 201, raw)
        self.assertTrue(self._listed("keepme"))
        os.chmod(self.cfg, 0o666)
        st, raw = _unix_req(self.sock_path, "DELETE", "/admin/providers/keepme")
        self.assertEqual(st, 400, raw)
        self.assertIn(b"refusing", raw)
        self.assertTrue(self._listed("keepme"), "provider half-removed after a refused bouncer.toml")
        os.chmod(self.cfg, 0o600)
        st, raw = _unix_req(self.sock_path, "DELETE", "/admin/providers/keepme")
        self.assertEqual(st, 200, raw)
        self.assertFalse(self._listed("keepme"))



class _CountingDict(dict):
    """dict that counts full scans (`items()`), to show how often the tool cache is walked."""

    scans = 0

    def items(self):  # type: ignore[override]
        type(self).scans += 1
        return super().items()


class KnownToolsIndexTests(unittest.TestCase):
    """U11: a grants poll must not scan the tool cache per grant and provider, nor build views under the lock."""

    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.srv = BouncerServer("127.0.0.1", 0, providers=[], grants_store=GrantStore(self.tmp / "grants.json"))
        self.addCleanup(self.srv.server_close)
        self.core = self.srv.core
        self.core.add_provider(ProviderEntry(name="big", url="https://big.example.invalid/mcp"), persist=False)
        for i in range(20):
            self.core.add_provider(
                ProviderEntry(name=f"p{i:02d}", url=f"https://p{i}.example.invalid/mcp"), persist=False
            )
        self._set_big_tools([f"tool_{i:04d}" for i in range(300)])
        self.grants = [
            self.core.mint_grant(
                owner="local", workflow="w", lane="l", run_id=f"r{i}", allowed_tools=["*"], mode="readonly",
                ttl_seconds=600,
            )
            for i in range(30)
        ]

    def _set_big_tools(self, names: list[str]) -> None:
        core = self.core
        with core._state_lock:
            key = core._provider_owner_key_locked("local", "big")
            core._provider_tools[(key, "big")] = [
                {"name": n, "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}} for n in names
            ]
            core._rebuild_tool_cache_locked()

    def test_list_grants_scans_tool_cache_at_most_once(self) -> None:
        core = self.core
        with core._state_lock:
            core._tool_cache = _CountingDict(core._tool_cache)
        _CountingDict.scans = 0
        views = core.list_grants()
        self.assertEqual(len(views), 30)
        self.assertLessEqual(_CountingDict.scans, 1, "tool cache scanned once per grant and provider")
        _CountingDict.scans = 0
        core.list_grants()
        self.assertEqual(_CountingDict.scans, 0, "unchanged tool cache re-scanned on the next poll")
        # The per-grant helper used by the overview and grant create/update paths uses the same index.
        with core._state_lock:
            for g in list(core._grants_by_id.values()):
                self.assertEqual(len(core._known_tool_names_for_grant_locked(g)), 300)
        self.assertEqual(_CountingDict.scans, 0, "per-grant known-tools lookup scanned the tool cache")

    def test_list_grants_builds_views_outside_state_lock(self) -> None:
        lock = self.core._state_lock
        held: list[bool] = []
        original = Grant.public_view

        def probing_view(grant: Grant, **kw: Any) -> dict[str, Any]:
            box: list[bool] = []

            def probe() -> None:
                got = lock.acquire(blocking=False)
                if got:
                    lock.release()
                box.append(not got)

            t = threading.Thread(target=probe)
            t.start()
            t.join(5)
            held.append(box[0])
            return original(grant, **kw)

        Grant.public_view = probing_view  # type: ignore[method-assign]
        self.addCleanup(setattr, Grant, "public_view", original)
        self.core.list_grants()
        self.assertEqual(len(held), 30)
        self.assertFalse(any(held), "grant views were built while holding _state_lock")

    def test_known_tools_follow_tool_cache_changes(self) -> None:
        g = self.core.mint_grant(
            owner="local", workflow="w", lane="l", run_id="watch", allowed_tools=["big__newtool"], mode="readonly",
            ttl_seconds=600,
        )

        def warnings() -> list[str]:
            views = {v["grant_id"]: v for v in self.core.list_grants()}
            overview = {v["grant_id"]: v for v in self.core.get_overview()["grants"]}
            self.assertEqual(views[g["grant_id"]]["policy_warnings"], overview[g["grant_id"]]["policy_warnings"])
            return views[g["grant_id"]]["policy_warnings"]

        self.assertTrue(any("matches 0 known tools" in w for w in warnings()))
        self._set_big_tools([f"tool_{i:04d}" for i in range(300)] + ["newtool"])
        self.assertEqual([w for w in warnings() if "matches 0 known tools" in w], [])
        self._set_big_tools(["tool_0000"])
        self.assertTrue(any("matches 0 known tools" in w for w in warnings()))
        with self.core._state_lock:
            names = self.core._known_tool_names_for_grant_locked(self.core._grants_by_id[g["grant_id"]])
        self.assertEqual(names, ["big__tool_0000"])



_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")


def _fill_unix_backlog(path: Path) -> list[socket.socket]:
    """Connect until the listener's backlog is full (connect then fails with ECONNREFUSED)."""
    held: list[socket.socket] = []
    for _ in range(600):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(0.5)
        try:
            c.connect(str(path))
        except OSError:
            c.close()
            return held
        held.append(c)
    for c in held:
        c.close()
    raise AssertionError("backlog never filled")


class SocketOwnershipLockTests(unittest.TestCase):
    """U16: a second instance must not take over a live socket whose listener is not accepting."""

    def setUp(self) -> None:
        self.tmp = _priv_dir("r4s-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sock = self.tmp / "s.sock"

    def _first_instance_process(self) -> subprocess.Popen:
        code = (
            "import sys, time\n"
            f"sys.path.insert(0, {_SRC_DIR!r})\n"
            "from bouncer.server import AdminUnixServer\n"
            f"a = AdminUnixServer({str(self.sock)!r}, core=None, display_base_url='http://127.0.0.1:1')\n"
            "print('ready', flush=True)\n"
            "sys.stdin.read()\n"
        )
        pr = subprocess.Popen(
            [sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        def _reap() -> None:
            pr.kill()
            pr.wait(10)
            pr.stdin.close()
            pr.stdout.close()

        self.addCleanup(_reap)
        self.assertEqual(pr.stdout.readline().strip(), "ready")
        return pr

    def test_second_process_refuses_live_but_stuck_socket(self) -> None:
        from bouncer.server import AdminUnixServer

        pr = self._first_instance_process()
        ino = os.lstat(self.sock).st_ino
        held = _fill_unix_backlog(self.sock)
        self.addCleanup(lambda: [c.close() for c in held])
        t0 = time.monotonic()
        with self.assertRaises(OSError) as ctx:
            AdminUnixServer(self.sock, core=None, display_base_url="http://127.0.0.1:1")
        self.assertIn("owned by another running Bouncer", str(ctx.exception))
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertEqual(os.lstat(self.sock).st_ino, ino, "live socket was unlinked and replaced")
        for c in held:
            c.close()
        # Once the owner is gone (even by SIGKILL) the kernel drops the lock and the stale socket is replaced.
        pr.kill()
        pr.wait(10)
        srv = AdminUnixServer(self.sock, core=None, display_base_url="http://127.0.0.1:1")
        try:
            self.assertNotEqual(os.lstat(self.sock).st_ino, ino)
        finally:
            srv.server_close()

    def test_lock_released_on_close(self) -> None:
        from bouncer.server import AdminUnixServer

        first = AdminUnixServer(self.sock, core=None, display_base_url="http://127.0.0.1:1")
        with self.assertRaises(OSError):
            AdminUnixServer(self.sock, core=None, display_base_url="http://127.0.0.1:1")
        first.server_close()
        second = AdminUnixServer(self.sock, core=None, display_base_url="http://127.0.0.1:1")
        second.server_close()
        self.assertFalse(os.path.lexists(self.sock))


class SocketPathAncestorTests(unittest.TestCase):
    """U16 + T3: socket folder checks in the server and in the CLI."""

    def setUp(self) -> None:
        self.tmp = _priv_dir("r4a-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _admin(self, sock: Path):
        from bouncer.server import AdminUnixServer

        return AdminUnixServer(sock, core=None, display_base_url="http://127.0.0.1:1")

    def test_symlinked_socket_folder_refused(self) -> None:
        real = self.tmp / "real"
        real.mkdir(mode=0o700)
        os.symlink(real, self.tmp / "lnk")
        with self.assertRaises(OSError) as ctx:
            self._admin(self.tmp / "lnk" / "s.sock")
        self.assertIn("symlink", str(ctx.exception).lower())
        self.assertFalse(os.path.lexists(real / "s.sock"))

    def test_grandparent_symlink_refused_by_server_and_cli(self) -> None:
        from bouncer.cli import _verify_unix_socket_path

        real = self.tmp / "real"
        (real / "sub").mkdir(parents=True, mode=0o700)
        os.chmod(real / "sub", 0o700)
        os.symlink(real, self.tmp / "lnk")
        with self.assertRaises(OSError) as ctx:
            self._admin(self.tmp / "lnk" / "sub" / "s.sock")
        self.assertIn("symlinked folder", str(ctx.exception))
        srv = self._admin(real / "sub" / "s.sock")
        self.addCleanup(srv.server_close)
        _verify_unix_socket_path(real / "sub" / "s.sock")
        with self.assertRaises(PermissionError):
            _verify_unix_socket_path(self.tmp / "lnk" / "sub" / "s.sock")

    def test_group_writable_ancestor_refused_by_server_and_cli(self) -> None:
        from bouncer.cli import _verify_unix_socket_path

        a = self.tmp / "a"
        (a / "b").mkdir(parents=True, mode=0o700)
        os.chmod(a / "b", 0o700)
        srv = self._admin(a / "b" / "s.sock")
        self.addCleanup(srv.server_close)
        _verify_unix_socket_path(a / "b" / "s.sock")
        os.chmod(a, 0o770)
        self.addCleanup(os.chmod, a, 0o700)
        with self.assertRaises(PermissionError):
            _verify_unix_socket_path(a / "b" / "s.sock")
        with self.assertRaises(OSError) as ctx:
            self._admin(a / "b" / "t.sock")
        self.assertIn("group- or world-writable", str(ctx.exception))

    def test_walk_checks_home_folder_and_stops_there(self) -> None:
        outer = self.tmp / "outer"
        home = outer / "home"
        (home / "state").mkdir(parents=True, mode=0o700)
        os.chmod(home / "state", 0o700)
        os.chmod(outer, 0o770)  # above the home folder: not checked
        self.addCleanup(os.chmod, outer, 0o700)
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            os.chmod(home, 0o775)
            with self.assertRaises(OSError) as ctx:
                self._admin(home / "state" / "s.sock")
            self.assertIn("home folder", str(ctx.exception))
            os.chmod(home, 0o755)
            srv = self._admin(home / "state" / "s.sock")
            srv.server_close()

    def test_umask_applied_around_bind(self) -> None:
        sock = self.tmp / "s.sock"
        modes: list[int] = []
        real_chmod = os.chmod

        def spy_chmod(path: Any, mode: int, *a: Any, **k: Any) -> None:
            if str(path) == str(sock):
                modes.append(stat.S_IMODE(os.lstat(sock).st_mode))
            real_chmod(path, mode, *a, **k)

        old = os.umask(0)
        try:
            with mock.patch.object(os, "chmod", spy_chmod):
                srv = self._admin(sock)
        finally:
            os.umask(old)
        self.addCleanup(srv.server_close)
        self.assertEqual(len(modes), 1)
        self.assertEqual(modes[0] & 0o077, 0, f"socket was created as {oct(modes[0])} before chmod")
        self.assertEqual(os.umask(old), old, "process umask not restored")


class CliPeerUidTests(unittest.TestCase):
    """T3: the CLI refuses a socket whose peer runs as another uid (uid lookup injected)."""

    def test_peer_uid_mismatch_refused(self) -> None:
        from bouncer import cli
        from bouncer.server import AdminUnixServer

        tmp = _priv_dir("r4p-")
        self.addCleanup(shutil.rmtree, tmp, True)
        srv = AdminUnixServer(tmp / "s.sock", core=None, display_base_url="http://127.0.0.1:1")
        self.addCleanup(srv.server_close)
        conn = cli._UnixHTTPConnection(tmp / "s.sock", timeout=5)
        conn.connect()
        self.assertEqual(cli._get_unix_peer_uid(conn.sock), os.geteuid())
        conn.close()
        with mock.patch.object(cli, "_get_unix_peer_uid", return_value=os.geteuid() + 1):
            conn = cli._UnixHTTPConnection(tmp / "s.sock", timeout=5)
            with self.assertRaises(PermissionError) as ctx:
                conn.connect()
            self.assertIn("peer UID", str(ctx.exception))
            self.assertIsNone(conn.sock)


class ConfigOwnerCheckTests(unittest.TestCase):
    """T4: bouncer.toml owned by another uid is refused (file owner injected through fstat)."""

    def test_config_file_owned_by_other_uid_refused(self) -> None:
        from bouncer.config import load_config

        tmp = _priv_dir("r4c-")
        self.addCleanup(shutil.rmtree, tmp, True)
        cfg = tmp / "bouncer.toml"
        cfg.write_text("")
        os.chmod(cfg, 0o600)
        load_config(cfg)
        target_ino = os.lstat(cfg).st_ino
        real_fstat = os.fstat

        def foreign_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if st.st_ino != target_ino:
                return st
            fields = list(st[:10])
            fields[4] = os.geteuid() + 1  # st_uid
            return os.stat_result(fields)

        with mock.patch.object(os, "fstat", foreign_fstat), self.assertRaises(ValueError) as ctx:
            with mock.patch("sys.stderr"):
                load_config(cfg)
        self.assertIn("must be owned by current user", str(ctx.exception))


class TransportGuardTests(_ServerCase):
    """T15/T26/U16/U21: event streams off the worker pool, deep JSON, duplicate Host, nosniff."""

    server_kwargs = {"max_workers": 2}

    def test_event_streams_do_not_hold_request_workers(self) -> None:
        g = self.mint()
        streams = []
        for _ in range(2):
            s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            self.addCleanup(s.close)
            s.sendall(
                f"GET /mcp/{g['token']} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                "Accept: text/event-stream\r\n\r\n".encode()
            )
            buf = b""
            while b": connected" not in buf:
                chunk = s.recv(4096)
                self.assertTrue(chunk, "stream closed")
                buf += chunk
            self.assertTrue(buf.startswith(b"HTTP/1.1 200"))
            streams.append(s)
        time.sleep(0.2)
        for _ in range(4):
            self.assertEqual(_get(self.port, "/health")[0], 200)
        self.assertEqual(self.mcp(g["token"], "ping", rid=3, timeout=5)[0], 200)

    def test_deeply_nested_json_answers_400(self) -> None:
        g = self.mint()
        depth = 200_000
        body = b"[" * depth + b"]" * depth
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(c.close)
        c.request("POST", f"/mcp/{g['token']}", body=body, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        self.assertEqual(r.status, 400)
        self.assertIn(b"nesting too deep", r.read())
        self.assertEqual(_get(self.port, "/health")[0], 200)

    def test_two_host_headers_rejected(self) -> None:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(s.close)
        s.sendall(
            f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nHost: evil.example\r\n\r\n".encode()
        )
        raw = _recv_all(s)
        self.assertTrue(raw.startswith(b"HTTP/1.1 400"), raw[:200])
        self.assertIn(b"multiple Host headers", raw)
        s2 = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(s2.close)
        s2.sendall(f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nConnection: close\r\n\r\n".encode())
        self.assertTrue(_recv_all(s2).startswith(b"HTTP/1.1 200"))

    def test_json_replies_carry_nosniff(self) -> None:
        g = self.mint()
        for status, headers, _ in (
            _get(self.port, "/health"),
            self.mcp(g["token"], "ping"),
            self.mcp("not-a-grant", "ping"),
        ):
            self.assertIn(status, (200, 401))
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")


class UiCommandTests(unittest.TestCase):
    """`bouncer ui --no-browser` run as a real command: prints a checked login URL, refuses an untrusted one."""

    def setUp(self) -> None:
        self.tmp = _priv_dir("r4u-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "home").mkdir(mode=0o700)
        self.env = dict(
            os.environ,
            HOME=str(self.tmp / "home"),
            XDG_CONFIG_HOME=str(self.tmp / "cfg"),
            XDG_STATE_HOME=str(self.tmp / "st"),
            BOUNCER_CONFIG=str(self.tmp / "cfg" / "bouncer.toml"),
            PYTHONPATH=_SRC_DIR,
            PATH="/nonexistent",  # nothing external can be started from the command
        )

    def _run_ui(self, sock: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "bouncer", "--socket-path", str(sock), "ui", "--no-browser"],
            capture_output=True, text=True, timeout=30, env=dict(self.env, BOUNCER_SOCKET=str(sock)),
        )

    def test_ui_prints_validated_login_url_from_real_server(self) -> None:
        sock = self.tmp / "s.sock"
        srv = BouncerServer("127.0.0.1", 0, providers=[], socket_path=sock, enable_ui=True)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        port = int(srv.server_address[1])
        self.assertNotEqual(port, 8090)
        r = self._run_ui(sock)
        self.assertEqual(r.returncode, 0, r.stderr)
        url = r.stdout.strip()
        self.assertTrue(url.startswith(f"http://127.0.0.1:{port}/login?code="), url)

    def test_ui_refuses_untrusted_login_url(self) -> None:
        sock = self.tmp / "f.sock"
        old = os.umask(0o077)
        try:
            lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            lsock.bind(str(sock))
        finally:
            os.umask(old)
        lsock.listen(4)
        self.addCleanup(lsock.close)
        evil = "https://evil.example/login?code=phish"

        def serve() -> None:
            try:
                c, _ = lsock.accept()
            except OSError:
                return
            with c:
                c.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                head, _, rest = data.partition(b"\r\n\r\n")
                n = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        n = int(line.split(b":", 1)[1])
                while len(rest) < n:
                    rest += c.recv(4096)
                body = json.dumps({"code": "phish", "login_url": evil}).encode()
                c.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body)
                    + body
                )

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        r = self._run_ui(sock)
        t.join(5)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(evil, r.stdout)
        self.assertIn("untrusted UI login URL", r.stderr)



class UpstreamTotalDeadlineTests(unittest.TestCase):
    """R9: the upstream total deadline holds at all three sites in upstream.py.

    Site 1: `_DeadlineSocket` on plain-HTTP connections (headers trickled). Site 2: `_DeadlineSocket` on TLS
    connections (headers trickled after the handshake). Site 3: the deadline check in `_read_bounded_response`.
    """

    @classmethod
    def setUpClass(cls) -> None:
        openssl = shutil.which("openssl")
        if openssl is None:
            raise AssertionError("openssl is required for the R9 TLS deadline test")
        cls.tmp = _priv_dir("r4t-")
        cls.cert = cls.tmp / "cert.pem"
        cls.key = cls.tmp / "key.pem"
        subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-keyout", str(cls.key), "-out", str(cls.cert),
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            ],
            check=True, capture_output=True, timeout=60,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, True)

    def _trickle_server(self, *, tls: bool) -> int:
        ls = socket.socket()
        ls.bind(("127.0.0.1", 0))
        ls.listen(4)
        port = ls.getsockname()[1]
        self.assertNotEqual(port, 8090)
        stop = threading.Event()
        ctx = None
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(self.cert), str(self.key))

        def handle(c: socket.socket) -> None:
            try:
                if ctx is not None:
                    c = ctx.wrap_socket(c, server_side=True)
                c.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(65536)
                    if not chunk:
                        return
                    data += chunk
                c.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                for _ in range(80):  # one byte every 0.1 s for up to 8 s, never ending the headers
                    if stop.wait(0.1):
                        return
                    c.sendall(b"a")
            except (OSError, ssl.SSLError):
                return
            finally:
                with contextlib.suppress(OSError):
                    c.close()

        def accept() -> None:
            while not stop.is_set():
                try:
                    c, _ = ls.accept()
                except OSError:
                    return
                threading.Thread(target=handle, args=(c,), daemon=True).start()

        threading.Thread(target=accept, daemon=True).start()
        self.addCleanup(ls.close)
        self.addCleanup(stop.set)
        return port

    def _call(self, url: str, ssl_context: ssl.SSLContext | None = None) -> float:
        from bouncer.upstream import UpstreamMcpClient, UpstreamTransportError

        client = UpstreamMcpClient(
            timeout_s=1.0, ssl_context=ssl_context, validate_connect_host=lambda _url: ["127.0.0.1"]
        )
        t0 = time.monotonic()
        with self.assertRaises(UpstreamTransportError):
            client._post_raw(
                url,
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                token="FAKE-R9-TOKEN",
                session_id=None,
                protocol_version="2025-06-18",
            )
        return time.monotonic() - t0

    def test_http_trickled_headers_hit_total_deadline(self) -> None:
        port = self._trickle_server(tls=False)
        self.assertLess(self._call(f"http://127.0.0.1:{port}/mcp"), 4.0)

    def test_https_trickled_headers_hit_total_deadline(self) -> None:
        port = self._trickle_server(tls=True)
        ctx = ssl.create_default_context(cafile=str(self.cert))
        self.assertLess(self._call(f"https://127.0.0.1:{port}/mcp", ctx), 4.0)

    def test_bounded_body_read_stops_at_deadline(self) -> None:
        from bouncer.upstream import UpstreamTransportError, _read_bounded_response

        class SlowResponse:
            length = None
            reads = 0

            def read1(self, n: int) -> bytes:
                type(self).reads += 1
                if type(self).reads > 60:
                    return b""
                time.sleep(0.1)
                return b"x"

            read = read1

        t0 = time.monotonic()
        with self.assertRaises(UpstreamTransportError) as ctx:
            _read_bounded_response(SlowResponse(), status=200, resp_headers={}, deadline=time.monotonic() + 0.5)
        self.assertIn("deadline", str(ctx.exception))
        self.assertLess(time.monotonic() - t0, 3.0)


if __name__ == "__main__":
    unittest.main()
