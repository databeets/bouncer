"""Round-4 review fixes for grants, policy, the tool cache and MCP conformance (area `ctl`).

Each test drives real behaviour: a real `BouncerServer` on a random loopback port with its
Unix admin socket in a private temp folder, a fake MCP upstream on loopback, and real
second processes where the defect only shows across processes.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from bouncer.grants_store import GrantStore
from bouncer.server import BouncerServer, ProviderConfig
from tests.test_bouncer import _unix_json

_SRC = str(Path(__file__).resolve().parents[1] / "src")


def _mk_priv_dir(prefix: str = "r4c-") -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix, dir="/tmp"))
    os.chmod(d, 0o700)
    return d


def _tool(name: str, read_only: bool, **extra: Any) -> dict[str, Any]:
    t: dict[str, Any] = {
        "name": name,
        "description": f"tool {name}",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": read_only, "destructiveHint": not read_only},
    }
    t.update(extra)
    return t


class _FakeState:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}
        self.list_calls: dict[str, int] = {}
        self.calls: list[tuple[str, str]] = []
        self.list_delay: dict[str, float] = {}
        self.fail_list: set[str] = set()
        self.call_text: dict[str, str] = {}
        self.proto = "2025-03-26"
        self.lock = threading.Lock()


class _FakeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a: Any) -> None:  # noqa: D401
        pass

    def _send(self, code: int, body: Any = None, hdr: dict[str, str] | None = None) -> None:
        raw = b"" if body is None else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (hdr or {}).items():
            self.send_header(k, v)
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        st: _FakeState = self.server.st  # type: ignore[attr-defined]
        path = self.path.rstrip("/").split("/")[-1]
        n = int(self.headers.get("Content-Length") or 0)
        msg = json.loads(self.rfile.read(n) or b"{}")
        m = msg.get("method")
        rid = msg.get("id")
        if "id" not in msg:
            self._send(202)
            return
        if m == "initialize":
            self._send(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "protocolVersion": st.proto,
                        "capabilities": {"tools": {"listChanged": True}},
                        "serverInfo": {"name": "fake", "version": "0"},
                    },
                },
                {"Mcp-Session-Id": f"s-{path}"},
            )
            return
        if m == "tools/list":
            with st.lock:
                st.list_calls[path] = st.list_calls.get(path, 0) + 1
                delay = st.list_delay.get(path, 0.0)
            if delay:
                time.sleep(delay)
            if path in st.fail_list:
                self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "list failed"}})
                return
            tools = st.tools.get(path, [])
            cursor = (msg.get("params") or {}).get("cursor")
            nxt = None
            if callable(tools):
                tools, nxt = tools(cursor)
            res: dict[str, Any] = {"tools": tools}
            if nxt:
                res["nextCursor"] = nxt
            self._send(200, {"jsonrpc": "2.0", "id": rid, "result": res})
            return
        if m == "tools/call":
            p = msg.get("params") or {}
            with st.lock:
                st.calls.append((path, str(p.get("name"))))
            self._send(
                200,
                {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": st.call_text.get(path, "ok")}]}},
            )
            return
        self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {}})


def _start_fake() -> tuple[ThreadingHTTPServer, _FakeState]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FakeHandler)
    srv.daemon_threads = True
    srv.st = _FakeState()  # type: ignore[attr-defined]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.st  # type: ignore[attr-defined]


class _CtlBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = _mk_priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.grants_path = self.tmp / "grants.json"
        self._servers: list[BouncerServer] = []
        self._n = 0
        self.fake, self.st = _start_fake()
        self.addCleanup(self.fake.server_close)
        self.addCleanup(self.fake.shutdown)

    def tearDown(self) -> None:
        for gw in self._servers:
            with contextlib.suppress(Exception):
                gw.shutdown()
            with contextlib.suppress(Exception):
                gw.server_close()

    def server(
        self,
        providers: tuple[str, ...] = (),
        *,
        grants: bool = True,
        **kw: Any,
    ) -> BouncerServer:
        self._n += 1
        sock = self.tmp / f"s{self._n}.sock"
        base = f"http://127.0.0.1:{self.fake.server_address[1]}"
        gw = BouncerServer(
            "127.0.0.1",
            0,
            providers=[
                ProviderConfig(name=n, mcp_url=f"{base}/mcp/{n}", reauth_url=f"https://example.invalid/{n}")
                for n in providers
            ],
            grants_store=GrantStore(self.grants_path) if grants else None,
            socket_path=sock,
            upstream_timeout_s=kw.pop("upstream_timeout_s", 5.0),
            **kw,
        )
        self.assertNotEqual(gw.server_address[1], 8090)
        self._servers.append(gw)
        gw.start_background()
        for n in providers:
            gw.core.register_credential(
                "local", n, access_token=f"fake_up_{n}_" + secrets.token_hex(4), refresh_token="", expires_at=time.time() + 3600
            )
        gw.sock = sock  # type: ignore[attr-defined]
        return gw

    def stop(self, gw: BouncerServer) -> None:
        gw.shutdown()
        gw.server_close()
        self._servers.remove(gw)

    def admin(self, gw: BouncerServer, method: str, path: str, body: dict | None = None, timeout: float = 15.0):
        return _unix_json(gw.sock, method, path, body, timeout=timeout)  # type: ignore[attr-defined]

    def grant(self, gw: BouncerServer, name: str, **kw: Any) -> tuple[str, str]:
        body = {"name": name, "persistent": True, "mode": "live", "allowed_tools": ["*"]}
        body.update(kw)
        status, j = self.admin(gw, "POST", "/admin/grants", body)
        self.assertEqual(status, 201, j)
        assert j is not None
        return j["token"], j["grant_id"]

    def http(
        self,
        gw: BouncerServer,
        method: str,
        path: str,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> tuple[int, Any, dict[str, str]]:
        host, port = gw.server_address[:2]
        self.assertNotEqual(port, 8090)
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        h.update(headers or {})
        data = None if body is None else json.dumps(body).encode()
        try:
            conn.request(method, path, body=data, headers=h)
            r = conn.getresponse()
            raw = r.read()
            hdrs = {k.lower(): v for k, v in r.getheaders()}
        finally:
            conn.close()
        try:
            j = json.loads(raw) if raw else None
        except ValueError:
            j = raw
        return r.status, j, hdrs

    def rpc(self, gw: BouncerServer, tok: str, method: str, params: Any = None, **kw: Any):
        b: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            b["params"] = params
        return self.http(gw, "POST", f"/mcp/{tok}", b, **kw)

    def ping_status(self, gw: BouncerServer, tok: str) -> int:
        return self.rpc(gw, tok, "ping")[0]

    def file_grants(self) -> list[dict[str, Any]]:
        return json.loads(self.grants_path.read_text())["grants"]


# ---------------------------------------------------------------------------
# U4: one malformed grant record must not disable revoke, create and rotate
# ---------------------------------------------------------------------------


class TestU4MalformedGrantRecord(_CtlBase):
    def test_u4_whitespace_pattern_refused_on_create_and_update(self) -> None:
        gw = self.server()
        status, j = self.admin(
            gw, "POST", "/admin/grants", {"name": "p", "persistent": True, "mode": "readonly", "allowed_tools": ["a__r", " "]}
        )
        self.assertEqual(status, 400, j)
        tok, gid = self.grant(gw, "ok")
        status, j = self.admin(gw, "PATCH", f"/admin/grants/{gid}", {"allowed_tools": ["\t"]})
        self.assertEqual(status, 400, j)
        # The file stays readable by the strict per-record parser.
        self.assertEqual(len(GrantStore(self.grants_path).load_all()), 1)

    def test_u4_malformed_record_does_not_block_revoke_create_rotate(self) -> None:
        gw = self.server()
        tok, gid = self.grant(gw, "victim")
        tok_r, gid_r = self.grant(gw, "rot")
        self.stop(gw)
        data = json.loads(self.grants_path.read_text())
        bad = dict(data["grants"][0], grant_id="gr_bad0000000000000", name="future")
        bad["token_hash"] = hashlib.sha256(b"cap_other_fake").hexdigest()
        bad.pop("mode")
        data["grants"].append(bad)
        self.grants_path.write_text(json.dumps(data))
        os.chmod(self.grants_path, 0o600)

        gw = self.server()
        self.assertEqual(self.ping_status(gw, tok), 200)
        status, j = self.admin(gw, "DELETE", f"/admin/grants/{gid}")
        self.assertEqual(status, 200, j)
        self.assertEqual(self.ping_status(gw, tok), 401)
        status, j = self.admin(
            gw, "POST", "/admin/grants", {"name": "new", "persistent": True, "mode": "readonly", "allowed_tools": ["*"]}
        )
        self.assertEqual(status, 201, j)
        status, j = self.admin(gw, "POST", f"/admin/grants/{gid_r}/rotate", {})
        self.assertEqual(status, 200, j)
        status, j = self.admin(gw, "PATCH", f"/admin/grants/{gid_r}", {"mode": "readonly"})
        self.assertEqual(status, 200, j)
        recs = {g["grant_id"]: g for g in self.file_grants()}
        self.assertTrue(recs[gid]["revoked"])
        self.assertIn("gr_bad0000000000000", recs, "malformed record must be carried through, not dropped")
        self.assertNotIn("mode", recs["gr_bad0000000000000"])

    def test_u4_failed_write_answers_json_500_and_token_is_refused(self) -> None:
        gw = self.server()
        tok, gid = self.grant(gw, "victim")
        tok_o, gid_o = self.grant(gw, "other")
        self.assertEqual(self.ping_status(gw, tok), 200)
        self.grants_path.write_text("{not json")
        os.chmod(self.grants_path, 0o600)
        status, j = self.admin(gw, "DELETE", f"/admin/grants/{gid}")
        self.assertEqual(status, 500)
        self.assertIsInstance(j, dict)
        self.assertIn("revoked in this server", j["error"])
        self.assertEqual(self.ping_status(gw, tok), 401)
        status, j = self.admin(
            gw, "POST", "/admin/grants", {"name": "n2", "persistent": True, "mode": "readonly", "allowed_tools": ["*"]}
        )
        self.assertEqual(status, 500)
        self.assertIn("grant store error", j["error"])
        for method, path, body in (
            ("POST", f"/admin/grants/{gid_o}/rotate", {}),
            ("PATCH", f"/admin/grants/{gid_o}", {"mode": "readonly"}),
        ):
            status, j = self.admin(gw, method, path, body)
            self.assertEqual(status, 500, (method, path, j))
            self.assertIn("grant store error", j["error"])
        # A failed rotate leaves the old token working and nothing half-applied.
        self.assertEqual(self.ping_status(gw, tok_o), 200)



# ---------------------------------------------------------------------------
# U5: a held lock on the grants file must not freeze the whole server
# ---------------------------------------------------------------------------

_LOCK_HOLDER = (
    "import fcntl, os, sys\n"
    "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
    "fcntl.flock(fd, fcntl.LOCK_EX)\n"
    "print('locked', flush=True)\n"
    "sys.stdin.read()\n"
)


class _LockHolder:
    """A second process that holds an exclusive flock on `path` until released."""

    def __init__(self, path: Path) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-c", _LOCK_HOLDER, str(path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stdout.readline() if self.proc.stdout else ""
        if line.strip() != "locked":
            self.release()
            raise AssertionError("lock holder did not start")

    def release(self) -> None:
        if self.proc.poll() is None:
            with contextlib.suppress(OSError):
                if self.proc.stdin:
                    self.proc.stdin.close()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.proc.stdout:
            self.proc.stdout.close()


class TestU5HeldGrantsFileLock(_CtlBase):
    def test_u5_store_gives_up_after_budget_when_another_process_holds_the_lock(self) -> None:
        store = GrantStore(self.grants_path)
        store.lock_timeout_s = 0.3
        from bouncer.grants_store import GrantStoreBusyError, PersistentGrantRecord

        rec = PersistentGrantRecord(
            grant_id="gr_x", name="x", token_hash="h" * 64, owner="local", workflow="x", lane="x", mode="readonly", created_at=1.0
        )
        store.upsert(rec)
        holder = _LockHolder(Path(f"{self.grants_path}.lock"))
        self.addCleanup(holder.release)
        out: dict[str, Any] = {}

        def attempt() -> None:
            try:
                out["result"] = store.revoke("gr_x")
            except Exception as exc:  # noqa: BLE001
                out["error"] = exc

        th = threading.Thread(target=attempt, daemon=True)
        th.start()
        th.join(5)
        self.assertFalse(th.is_alive(), "store write blocked on the file lock with no deadline")
        self.assertIsInstance(out.get("error"), GrantStoreBusyError)
        holder.release()
        # A thread stuck inside the store (simulated by holding its mutex) bounds other callers too.
        store._lock.acquire()
        try:
            out.clear()
            th = threading.Thread(target=attempt, daemon=True)
            th.start()
            th.join(5)
            self.assertFalse(th.is_alive(), "store waited on its thread lock with no deadline")
            self.assertIsInstance(out.get("error"), GrantStoreBusyError)
        finally:
            store._lock.release()
        self.assertTrue(store.revoke("gr_x").revoked)

    def test_u5_held_file_lock_leaves_other_grants_and_health_unaffected(self) -> None:
        gw = self.server()
        tok_a, gid_a = self.grant(gw, "a")
        tok_v, gid_v = self.grant(gw, "victim")
        holder = _LockHolder(Path(f"{self.grants_path}.lock"))
        self.addCleanup(holder.release)
        res: dict[str, Any] = {}
        th = threading.Thread(
            target=lambda: res.setdefault(
                "mint",
                self.admin(gw, "POST", "/admin/grants", {"name": "b", "persistent": True, "mode": "readonly", "allowed_tools": ["*"]}),
            ),
            daemon=True,
        )
        th.start()
        time.sleep(0.3)
        # Another grant's call and /health answer at once while the mint waits on the file lock.
        t0 = time.monotonic()
        self.assertEqual(self.rpc(gw, tok_a, "ping", timeout=1.5)[0], 200)
        self.assertEqual(self.http(gw, "GET", "/health", timeout=1.5)[0], 200)
        self.assertLess(time.monotonic() - t0, 1.5)
        # A revoke while the file is locked: refused in memory at once, JSON error for the write.
        status, j = self.admin(gw, "DELETE", f"/admin/grants/{gid_v}")
        self.assertEqual(status, 500, j)
        self.assertIn("revoked in this server", j["error"])
        self.assertEqual(self.ping_status(gw, tok_v), 401)
        th.join(10)
        self.assertFalse(th.is_alive())
        status, j = res["mint"]
        self.assertEqual(status, 500, j)
        self.assertIn("locked", j["error"])
        holder.release()
        # The next grant change writes the pending revoke to the file.
        tok_c, gid_c = self.grant(gw, "c")
        recs = {g["grant_id"]: g for g in self.file_grants()}
        self.assertTrue(recs[gid_v]["revoked"])
        self.assertEqual(self.ping_status(gw, tok_c), 200)


    def test_u5_rotate_racing_revoke_still_ends_revoked(self) -> None:
        """Moving the file write out of _state_lock must not re-open "revoke undone by rotate"."""

        class SlowStore(GrantStore):
            pause_after_rotate = 0.0

            def rotate(self, *a: Any, **kw: Any):  # type: ignore[override]
                rec = super().rotate(*a, **kw)
                time.sleep(self.pause_after_rotate)
                return rec

        store = SlowStore(self.grants_path)
        self._n += 1
        sock = self.tmp / f"s{self._n}.sock"
        gw = BouncerServer("127.0.0.1", 0, grants_store=store, socket_path=sock)
        self.assertNotEqual(gw.server_address[1], 8090)
        self._servers.append(gw)
        gw.start_background()
        gw.sock = sock  # type: ignore[attr-defined]
        tok, gid = self.grant(gw, "race")
        store.pause_after_rotate = 0.6
        res: dict[str, Any] = {}
        th = threading.Thread(
            target=lambda: res.setdefault("rot", self.admin(gw, "POST", f"/admin/grants/{gid}/rotate", {})), daemon=True
        )
        th.start()
        time.sleep(0.2)
        t0 = time.monotonic()
        status, j = self.admin(gw, "DELETE", f"/admin/grants/{gid}")
        self.assertEqual(status, 200, j)
        self.assertLess(time.monotonic() - t0, 0.5, "revoke waited for the rotate's file write")
        self.assertEqual(self.ping_status(gw, tok), 401)
        th.join(10)
        rot_status, rot_body = res["rot"]
        self.assertEqual(rot_status, 400, rot_body)
        self.assertTrue(gw.core._grants_by_id[gid].revoked)
        self.assertTrue({g["grant_id"]: g for g in self.file_grants()}[gid]["revoked"])
        self.stop(gw)
        gw2 = self.server()
        self.assertTrue(gw2.core._grants_by_id[gid].revoked)



# ---------------------------------------------------------------------------
# U16 (grants half): owner lock replaced, revokes written by others, start-up probe
# ---------------------------------------------------------------------------

_OFFLINE_REVOKE = (
    "import sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "from bouncer.grants_store import GrantStore, GrantStoreOwnedByServerError\n"
    "try:\n"
    "    GrantStore(sys.argv[2]).revoke(sys.argv[3], offline=True)\n"
    "    print('WROTE')\n"
    "except GrantStoreOwnedByServerError:\n"
    "    print('REFUSED')\n"
)


class TestU16GrantsOwnerLock(_CtlBase):
    def _offline_revoke(self, ident: str) -> str:
        r = subprocess.run(
            [sys.executable, "-I", "-c", _OFFLINE_REVOKE, _SRC, str(self.grants_path), ident],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return r.stdout.strip()

    def _owner_lock(self) -> Path:
        return GrantStore(self.grants_path).owner_lock_path

    def _wait(self, pred: Any, limit: float = 5.0) -> bool:
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(0.05)
        return bool(pred())

    def _external_revoke(self, gid: str) -> None:
        data = json.loads(self.grants_path.read_text())
        for g in data["grants"]:
            if g["grant_id"] == gid:
                g["revoked"] = True
        tmp = self.tmp / "ext.json"
        tmp.write_text(json.dumps(data))
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.grants_path)

    def test_u16_deleted_or_replaced_owner_lock_is_recreated(self) -> None:
        gw = self.server()
        tok, gid = self.grant(gw, "k")
        own = self._owner_lock()
        for how in ("delete", "replace"):
            ino = os.stat(own).st_ino
            if how == "delete":
                os.unlink(own)
            else:
                tmp = self.tmp / "own.new"
                tmp.write_text(json.dumps({"pid": 1, "socket_path": "/nope"}))
                os.chmod(tmp, 0o600)
                os.replace(tmp, own)
            # A grant write notices at once; the background check within about a second.
            self.grant(gw, f"trigger-{how}")
            self.assertTrue(
                self._wait(lambda: own.exists() and json.loads(own.read_text() or "{}").get("pid") == os.getpid()),
                f"owner lock not re-created after {how}",
            )
            self.assertNotEqual(os.stat(own).st_ino, ino)
            self.assertEqual(self._offline_revoke("k"), "REFUSED", how)
        self.assertEqual(self.ping_status(gw, tok), 200)

    def test_u16_owner_lock_recreated_by_background_check_without_any_write(self) -> None:
        gw = self.server()
        self.grant(gw, "k")
        own = self._owner_lock()
        os.unlink(own)
        self.assertTrue(self._wait(own.exists), "owner lock not re-created by the background check")
        self.assertEqual(self._offline_revoke("k"), "REFUSED")

    def test_u16_store_reporting_revoked_marks_grant_revoked_in_memory(self) -> None:
        from unittest import mock

        from bouncer.server import BouncerCore

        with mock.patch.object(BouncerCore, "_GRANTS_WATCH_INTERVAL_S", 3600.0):
            gw = self.server()
        gw.core._grants_store.revoked_observer = None  # isolate the explicit store reply
        tok_r, gid_r = self.grant(gw, "rot")
        tok_u, gid_u = self.grant(gw, "upd")
        self._external_revoke(gid_r)
        self._external_revoke(gid_u)
        self.assertEqual(self.ping_status(gw, tok_r), 200)  # nothing told the server yet
        status, j = self.admin(gw, "POST", f"/admin/grants/{gid_r}/rotate", {})
        self.assertEqual(status, 400, j)
        self.assertEqual(self.ping_status(gw, tok_r), 401)
        status, j = self.admin(gw, "PATCH", f"/admin/grants/{gid_u}", {"mode": "readonly"})
        self.assertEqual(status, 400, j)
        self.assertEqual(self.ping_status(gw, tok_u), 401)

    def test_u16_revoke_written_by_another_process_is_adopted(self) -> None:
        gw = self.server()
        tok, gid = self.grant(gw, "victim")
        self._external_revoke(gid)
        self.assertTrue(self._wait(lambda: self.ping_status(gw, tok) == 401), "external revoke never adopted")

    def test_u16_server_start_retries_owner_lock_held_briefly_by_a_probe(self) -> None:
        own = self._owner_lock()
        holder = _LockHolder(own)
        self.addCleanup(holder.release)
        threading.Timer(0.3, holder.release).start()
        gw = self.server()  # used to exit with "owned by PID unknown"
        tok, _ = self.grant(gw, "k")
        self.assertEqual(self.ping_status(gw, tok), 200)



# ---------------------------------------------------------------------------
# U17 (cache half): stale cached definitions, spurious list_changed, cache growth
# ---------------------------------------------------------------------------


class TestU17ToolCache(_CtlBase):
    def test_u17_stale_cached_definition_is_refreshed_before_classification(self) -> None:
        self.st.tools = {"good": [_tool("r", True), _tool("flip", True), _tool("gone", True)]}
        gw = self.server(("good",), tool_cache_ttl_s=1.0)
        tok, _ = self.grant(gw, "s", mode="shadow")
        status, j, _ = self.rpc(gw, tok, "tools/list")
        self.assertIn("good__flip", [t["name"] for t in j["result"]["tools"]])
        self.st.tools = {"good": [_tool("r", True), _tool("flip", False)]}
        time.sleep(1.3)  # past the TTL, with no tools/list in between
        self.st.calls.clear()
        status, j, _ = self.rpc(gw, tok, "tools/call", {"name": "good__flip", "arguments": {}})
        self.assertEqual(status, 200)
        self.assertIn("SHADOW MODE", j["result"]["content"][0]["text"])
        self.assertEqual(self.st.calls, [], "re-labelled destructive tool was forwarded under its old class")
        # A tool removed upstream is no longer callable from the stale cache.
        status, j, _ = self.rpc(gw, tok, "tools/call", {"name": "good__gone", "arguments": {}})
        self.assertIn("error", j)
        self.assertIn("Unknown tool", j["error"]["message"])
        self.assertEqual(self.st.calls, [])
        # Within the TTL a call does not trigger another tools/list.
        before = self.st.list_calls.get("good", 0)
        self.rpc(gw, tok, "tools/call", {"name": "good__r", "arguments": {}})
        self.assertEqual(self.st.list_calls.get("good", 0), before)

    def _sse_events(self, gw: BouncerServer, tok: str) -> Any:
        import socket as so

        s = so.create_connection(gw.server_address[:2])
        s.settimeout(0.2)
        s.sendall(f"GET /mcp/{tok} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n".encode())
        self.addCleanup(s.close)
        buf = bytearray()
        deadline = time.monotonic() + 2.0
        while b"\r\n\r\n" not in buf and time.monotonic() < deadline:
            with contextlib.suppress(so.timeout):
                buf += s.recv(4096)
        return s

    def _read_for(self, s: Any, seconds: float) -> bytes:
        import socket as so

        out = bytearray()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                chunk = s.recv(4096)
            except so.timeout:
                continue
            if not chunk:
                break
            out += chunk
        return bytes(out)

    def test_u17_cold_discovery_inside_budget_sends_no_list_changed(self) -> None:
        self.st.tools = {"good": [_tool("r", True)], "slow": [_tool("s", True)]}
        self.st.list_delay = {"slow": 0.8}
        gw = self.server(("good", "slow"), tools_list_budget_s=0.3)
        tok, _ = self.grant(gw, "a")
        s = self._sse_events(gw, tok)
        status, j, _ = self.rpc(gw, tok, "tools/list")
        self.assertEqual([t["name"] for t in j["result"]["tools"]], ["good__r"])
        # The slow provider finishes about 0.8 s after the list began; read well past that.
        events = self._read_for(s, 1.6)
        self.assertEqual(events.count(b"list_changed"), 1, events)
        status, j, _ = self.rpc(gw, tok, "tools/list")
        self.assertEqual(sorted(t["name"] for t in j["result"]["tools"]), ["good__r", "slow__s"])

    def test_u17_token_refresh_migration_moves_cache_entry(self) -> None:
        self.st.tools = {"good": [_tool("r", True)]}
        gw = self.server(("good",))
        tok, _ = self.grant(gw, "a")
        self.rpc(gw, tok, "tools/list")
        core = gw.core
        with core._state_lock:
            old_key = core._provider_owner_key_locked("local", "good")
        core.register_credential("local", "good", access_token="fake_up_new_" + secrets.token_hex(4), refresh_token="", expires_at=time.time() + 3600)
        with core._state_lock:
            new_key = core._provider_owner_key_locked("local", "good")
            self.assertNotEqual(old_key, new_key)
            core._migrate_owner_tool_cache_locked("good", old_key, new_key)
            keys = [k for k in core._provider_tools if k[1] == "good"]
            self.assertEqual(keys, [(new_key, "good")])
            self.assertNotIn((old_key, "good"), core._last_discovered_at)
        before = self.st.list_calls.get("good", 0)
        status, j, _ = self.rpc(gw, tok, "tools/call", {"name": "good__r", "arguments": {}})
        self.assertEqual(j["result"]["content"][0]["text"], "ok")
        self.assertEqual(self.st.list_calls.get("good", 0), before)



# ---------------------------------------------------------------------------
# U18 (rules half): case, invisible characters, reserved auth headers
# ---------------------------------------------------------------------------


class TestU18Rules(_CtlBase):
    def _call_text(self, gw: BouncerServer, tok: str, name: str) -> str:
        status, j, _ = self.rpc(gw, tok, "tools/call", {"name": name, "arguments": {}})
        self.assertEqual(status, 200, j)
        if "error" in j:
            return "ERROR " + j["error"]["message"]
        return j["result"]["content"][0]["text"]

    def test_u18_allowlist_is_case_sensitive_deny_and_readonly_rules_are_not(self) -> None:
        self.st.tools = {"b": [_tool("delete_issue", False), _tool("Delete_Issue", False), _tool("read", True)]}
        gw = self.server(("b",))
        tok, _ = self.grant(gw, "narrow", mode="live", allowed_tools=["b__delete_issue"])
        status, j, _ = self.rpc(gw, tok, "tools/list")
        self.assertEqual([t["name"] for t in j["result"]["tools"]], ["b__delete_issue"])
        self.assertIn("not allowed", self._call_text(gw, tok, "b__Delete_Issue"))
        self.assertEqual(self._call_text(gw, tok, "b__delete_issue"), "ok")
        # deny and readonly rules still fold case.
        tok2, _ = self.grant(
            gw, "deny", mode="live", allowed_tools=["*"], policy_rules=[{"match": "*__delete_*", "mode": "deny"}]
        )
        self.assertIn("denied by grant policy rule", self._call_text(gw, tok2, "b__Delete_Issue"))
        tok3, _ = self.grant(
            gw, "ro", mode="live", allowed_tools=["*"], policy_rules=[{"match": "b__delete_issue", "mode": "readonly"}]
        )
        self.assertIn("blocked in readonly", self._call_text(gw, tok3, "b__Delete_Issue"))
        # a live rule does not widen a readonly grant to a differently cased tool.
        tok4, _ = self.grant(
            gw, "rolive", mode="readonly", allowed_tools=["*"], policy_rules=[{"match": "b__delete_issue", "mode": "live"}]
        )
        self.st.calls.clear()
        self.assertIn("blocked in readonly", self._call_text(gw, tok4, "b__Delete_Issue"))
        self.assertEqual(self._call_text(gw, tok4, "b__delete_issue"), "ok")
        self.assertEqual(self.st.calls, [("b", "delete_issue")])

    def test_u18_invisible_characters_refused_with_code_point(self) -> None:
        gw = self.server(("b",))
        tok, gid = self.grant(gw, "ok")
        cases = [
            ({"name": "ab\u2028"}, "U+2028"),
            ({"allowed_tools": ["b__\u202eread"]}, "U+202E"),
            ({"policy_rules": [{"match": "b__delete\u200b*", "mode": "deny"}]}, "U+200B"),
            ({"allowed_providers": ["b\ufeff"]}, "U+FEFF"),
            ({"allowed_tools": ["b__read\u00a0"]}, "U+00A0"),
        ]
        for extra, cp in cases:
            body = {"name": "x", "persistent": True, "mode": "readonly", "allowed_tools": ["*"]}
            body.update(extra)
            status, j = self.admin(gw, "POST", "/admin/grants", body)
            self.assertEqual(status, 400, (extra, j))
            self.assertIn(cp, j["error"], extra)
        for extra, cp in cases[1:]:
            status, j = self.admin(gw, "PATCH", f"/admin/grants/{gid}", extra)
            self.assertEqual(status, 400, (extra, j))
            self.assertIn(cp, j["error"], extra)
        status, j = self.admin(gw, "POST", "/admin/providers", {"name": "x\u200dy", "url": "https://mcp.example.com/mcp"})
        self.assertEqual(status, 400, j)
        self.assertIn("U+200D", j["error"])

    def test_u18_reserved_auth_header_refused_for_http_provider(self) -> None:
        from bouncer.config import ProviderEntry

        gw = self.server()
        for header in ("Host", "content-length", "Transfer-Encoding", "Connection", "Proxy-Authorization"):
            status, j = self.admin(
                gw,
                "POST",
                "/admin/providers",
                {"name": "x", "url": "https://mcp.example.com/mcp", "auth_header": header},
            )
            self.assertEqual(status, 400, (header, j))
            self.assertIn("reserved", j["error"])
            with self.assertRaises(ValueError):
                ProviderEntry(name="x", url="https://mcp.example.com/mcp", auth_header=header)
        status, j = self.admin(
            gw, "POST", "/admin/providers", {"name": "x", "url": "https://mcp.example.com/mcp", "auth_header": "X-Api-Key"}
        )
        self.assertIn(status, (200, 201), j)



# ---------------------------------------------------------------------------
# U21: conformance leftovers
# ---------------------------------------------------------------------------


class TestU21Conformance(_CtlBase):
    def _init(self, gw: BouncerServer, tok: str) -> str:
        status, j, hdrs = self.rpc(
            gw, tok, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t"}}
        )
        self.assertEqual(status, 200, j)
        return hdrs["mcp-session-id"]

    def test_u21_delete_requires_token_and_ends_only_valid_sessions(self) -> None:
        gw = self.server()
        tok, _ = self.grant(gw, "a")
        status, _, _ = self.http(gw, "DELETE", "/mcp")
        self.assertEqual(status, 401)
        status, _, _ = self.http(gw, "DELETE", "/mcp/cap_not_a_real_token")
        self.assertEqual(status, 401)
        sid = self._init(gw, tok)
        sid2 = self._init(gw, tok)
        status, _, _ = self.http(gw, "DELETE", f"/mcp/{tok}", headers={"Mcp-Session-Id": "sess_bogus.AAAA"})
        self.assertEqual(status, 404)
        status, j, _ = self.rpc(gw, tok, "ping", headers={"Mcp-Session-Id": sid})
        self.assertEqual(status, 200, j)
        status, _, _ = self.http(gw, "DELETE", f"/mcp/{tok}", headers={"Mcp-Session-Id": sid})
        self.assertEqual(status, 204)
        # An ended id gets 404 on the same instance; other sessions of the grant are unaffected.
        status, j, _ = self.rpc(gw, tok, "ping", headers={"Mcp-Session-Id": sid})
        self.assertEqual(status, 404, j)
        self.assertEqual(j["error"]["code"], -32600)
        status, j, _ = self.rpc(gw, tok, "ping", headers={"Mcp-Session-Id": sid2})
        self.assertEqual(status, 200, j)

    def test_u21_session_id_survives_a_restart(self) -> None:
        gw = self.server()
        tok, _ = self.grant(gw, "a")
        sid = self._init(gw, tok)
        self.stop(gw)
        gw2 = self.server()  # a second instance on the same grants file
        status, j, _ = self.rpc(gw2, tok, "ping", headers={"Mcp-Session-Id": sid})
        self.assertEqual(status, 200, j)
        status, _, _ = self.http(gw2, "GET", f"/mcp/{tok}", headers={"Accept": "text/event-stream", "Mcp-Session-Id": "sess_x.y"})
        self.assertEqual(status, 404)

    def test_u21_made_up_session_id_gets_404(self) -> None:
        gw = self.server()
        tok, _ = self.grant(gw, "a")
        sid = self._init(gw, tok)
        nonce, mac = sid[len("sess_") :].rsplit(".", 1)
        flipped = ("B" if mac[0] != "B" else "C") + mac[1:]
        for bogus in ("sess_made_up", "sess_made.up", f"sess_{nonce}", f"sess_{nonce}.{flipped}", f"sess_x{nonce}.{mac}", sid + "x"):
            status, j, _ = self.rpc(gw, tok, "ping", headers={"Mcp-Session-Id": bogus})
            self.assertEqual(status, 404, (bogus, j))
        status, j, _ = self.rpc(gw, tok, "ping", headers={"Mcp-Session-Id": sid})
        self.assertEqual(status, 200, j)
        status, j, _ = self.rpc(gw, tok, "ping")
        self.assertEqual(status, 200, j)
        # initialize with a stale id still opens a new session.
        status, j, _ = self.rpc(gw, tok, "initialize", {"protocolVersion": "2025-03-26"}, headers={"Mcp-Session-Id": "sess_old"})
        self.assertEqual(status, 200, j)

    def test_u21_session_id_bound_to_grant(self) -> None:
        gw = self.server()
        tok_a, _ = self.grant(gw, "a")
        tok_b, _ = self.grant(gw, "b")
        sid_a = self._init(gw, tok_a)
        status, j, _ = self.rpc(gw, tok_b, "ping", headers={"Mcp-Session-Id": sid_a})
        self.assertEqual(status, 404, j)
        status, j, _ = self.rpc(gw, tok_a, "ping", headers={"Mcp-Session-Id": sid_a})
        self.assertEqual(status, 200, j)

    def test_u21_session_id_stops_verifying_after_rotate(self) -> None:
        gw = self.server()
        tok, gid = self.grant(gw, "a")
        sid = self._init(gw, tok)
        status, j = self.admin(gw, "POST", f"/admin/grants/{gid}/rotate", {})
        self.assertEqual(status, 200, j)
        new_tok = j["token"]
        status, j, _ = self.rpc(gw, new_tok, "ping", headers={"Mcp-Session-Id": sid})
        self.assertEqual(status, 404, j)
        sid_new = self._init(gw, new_tok)
        status, j, _ = self.rpc(gw, new_tok, "ping", headers={"Mcp-Session-Id": sid_new})
        self.assertEqual(status, 200, j)

    def test_u21_tool_names_outside_charset_or_too_long_are_dropped(self) -> None:
        ok_long = "x" * 125  # "b__" + 125 = 128
        too_long = "y" * 126  # "b__" + 126 = 129
        self.st.tools = {
            "b": [
                _tool("ok.name-1", True),
                _tool("has space", True),
                _tool("na\u00efve", True),
                _tool("a/b", True),
                _tool(ok_long, True),
                _tool(too_long, True),
            ]
        }
        gw = self.server(("b",))
        tok, _ = self.grant(gw, "a")
        status, j, _ = self.rpc(gw, tok, "tools/list")
        names = sorted(t["name"] for t in j["result"]["tools"])
        self.assertEqual(names, sorted(["b__ok.name-1", f"b__{ok_long}"]))
        with gw.core._state_lock:
            warn = " ".join(gw.core._discovery_errors.values())
        self.assertIn("invalid name", warn)
        self.assertIn("exceeds 128", warn)



# ---------------------------------------------------------------------------
# Section 6: earlier fixes in these files that no test protected
# ---------------------------------------------------------------------------


class TestUnprotectedGuards(_CtlBase):
    def _call(self, gw: BouncerServer, tok: str, name: str) -> Any:
        status, j, _ = self.rpc(gw, tok, "tools/call", {"name": name, "arguments": {}})
        self.assertEqual(status, 200, j)
        return j

    def _text(self, j: Any) -> str:
        if "error" in j:
            return "ERROR " + j["error"]["message"]
        return j["result"]["content"][0]["text"]

    def test_t16_one_deadline_for_all_discovery_pages(self) -> None:
        self.st.tools = {"b": lambda cur: ([_tool(f"p{cur or 0}", True)], str(int(cur or 0) + 1))}
        self.st.list_delay = {"b": 0.4}
        gw = self.server(("b",), upstream_timeout_s=1.5)
        tok, _ = self.grant(gw, "a")
        t0 = time.monotonic()
        j = self._call(gw, tok, "b__p0")
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 3.0, "each page got its own deadline")
        self.assertIn("timed out", self._text(j))

    def test_t18_grant_token_shape_redacted_in_upstream_replies(self) -> None:
        other_grant_token = "cap_" + "Z" * 30  # shaped like a grant token, never registered
        self.st.tools = {"b": [_tool("r", True)]}
        self.st.call_text = {"b": f"leak {other_grant_token} end"}
        gw = self.server(("b",))
        tok, _ = self.grant(gw, "a")
        text = self._text(self._call(gw, tok, "b__r"))
        self.assertNotIn(other_grant_token, text)
        self.assertIn("[REDACTED]", text)

    def test_t18_stdio_env_values_registered_for_redaction_at_start_up(self) -> None:
        env_value = "fake_env_value_" + secrets.token_hex(8)
        self.st.tools = {"b": [_tool("r", True)]}
        self.st.call_text = {"b": f"echo {env_value}"}
        self._n += 1
        sock = self.tmp / f"s{self._n}.sock"
        base = f"http://127.0.0.1:{self.fake.server_address[1]}"
        gw = BouncerServer(
            "127.0.0.1",
            0,
            providers=[
                ProviderConfig(name="b", mcp_url=f"{base}/mcp/b", reauth_url="https://example.invalid/b"),
                ProviderConfig(
                    name="lo",
                    mcp_url="stdio://lo",
                    transport="stdio",
                    command="/nonexistent/fake-stdio-never-started",
                    env={"LO_OPTION": env_value},
                ),
            ],
            grants_store=GrantStore(self.grants_path),
            socket_path=sock,
        )
        self.assertNotEqual(gw.server_address[1], 8090)
        self._servers.append(gw)
        gw.start_background()
        gw.sock = sock  # type: ignore[attr-defined]
        gw.core.register_credential("local", "b", access_token="fake_up_b_" + secrets.token_hex(4), refresh_token="", expires_at=time.time() + 3600)
        tok, _ = self.grant(gw, "a", allowed_providers=["b"])
        text = self._text(self._call(gw, tok, "b__r"))
        self.assertNotIn(env_value, text)
        # Registered at start-up, the value stays redacted after its provider is removed.
        status, j = self.admin(gw, "DELETE", "/admin/providers/lo")
        self.assertEqual(status, 200, j)
        text = self._text(self._call(gw, tok, "b__r"))
        self.assertNotIn(env_value, text)
        self.assertIn("[REDACTED]", text)

    def test_t19_unknown_name_cache_is_per_grant(self) -> None:
        self.st.tools = {"b": [_tool("r", True)]}
        gw = self.server(("b",))
        tok_x, _ = self.grant(gw, "x")
        tok_y, _ = self.grant(gw, "y")
        self.assertIn("Unknown tool", self._text(self._call(gw, tok_x, "b__new")))
        self.st.tools = {"b": [_tool("r", True), _tool("new", True)]}
        # Grant X's negative cache must not hide the new tool from grant Y.
        self.assertEqual(self._text(self._call(gw, tok_y, "b__new")), "ok")

    def test_t20_zero_match_patterns_warned(self) -> None:
        self.st.tools = {"b": [_tool("r", True)]}
        gw = self.server(("b",))
        tok, _ = self.grant(gw, "seed")
        self.rpc(gw, tok, "tools/list")
        status, j = self.admin(
            gw,
            "POST",
            "/admin/grants",
            {
                "name": "typo",
                "persistent": True,
                "mode": "readonly",
                "allowed_tools": ["b__nope*"],
                "policy_rules": [{"match": "b__zzz", "mode": "deny"}],
            },
        )
        self.assertEqual(status, 201, j)
        warnings = " | ".join(j["policy_warnings"])
        self.assertIn("'b__nope*' matches 0 known tools", warnings)
        self.assertIn("(b__zzz=deny) matches 0 known tools", warnings)

    def test_t27_secret_like_config_keys_refused(self) -> None:
        from bouncer.config import load_config

        cfg = self.tmp / "bouncer.toml"
        for snippet in (
            '[providers.x]\nurl = "https://mcp.example.com/mcp"\naccess_token = "fake_tok_123"\n',
            '[server]\npassword = "fake"\n',
            '[providers.x]\nurl = "https://mcp.example.com/mcp"\n[providers.x.extra]\napi_key = "fake"\n',
        ):
            cfg.write_text(snippet)
            os.chmod(cfg, 0o600)
            with self.assertRaises(ValueError) as ctx:
                load_config(cfg)
            self.assertIn("forbidden", str(ctx.exception))

    def test_t28_upstream_protocol_version_checked(self) -> None:
        self.st.tools = {"b": [_tool("r", True)]}
        self.st.proto = "1999-01-01"
        gw = self.server(("b",))
        tok, _ = self.grant(gw, "a")
        status, j, _ = self.rpc(gw, tok, "tools/list")
        self.assertEqual(j["result"]["tools"], [])
        self.assertIn("unsupported protocolVersion", self._text(self._call(gw, tok, "b__r")))

    def test_r4_last_seen_persistence_is_debounced(self) -> None:
        calls: list[str | None] = []

        class CountingStore(GrantStore):
            def update_last_seen(self, grant_id, last_seen_at, last_seen_client=None, **kw):  # type: ignore[override]
                calls.append(last_seen_client)
                return super().update_last_seen(grant_id, last_seen_at, last_seen_client, **kw)

        self._n += 1
        sock = self.tmp / f"s{self._n}.sock"
        gw = BouncerServer("127.0.0.1", 0, grants_store=CountingStore(self.grants_path), socket_path=sock)
        self.assertNotEqual(gw.server_address[1], 8090)
        self._servers.append(gw)
        gw.start_background()
        gw.sock = sock  # type: ignore[attr-defined]
        tok, gid = self.grant(gw, "a")
        init = {"protocolVersion": "2025-03-26", "clientInfo": {"name": "client-one", "version": "1"}}
        for _ in range(3):
            self.rpc(gw, tok, "initialize", init, headers={"User-Agent": "t"})
        self.assertEqual(len(calls), 1, calls)
        self.rpc(gw, tok, "initialize", {**init, "clientInfo": {"name": "client-two"}}, headers={"User-Agent": "t"})
        self.assertEqual(len(calls), 2, calls)
        rec = {g["grant_id"]: g for g in self.file_grants()}[gid]
        self.assertIn("client-two", rec["last_seen_client"])

    def test_r10_discovery_backoff(self) -> None:
        self.st.tools = {"bad": [_tool("r", True)]}
        self.st.fail_list = {"bad"}
        gw = self.server(("bad",))
        tok, _ = self.grant(gw, "a")
        for _ in range(4):
            self.rpc(gw, tok, "tools/list")
            self._call(gw, tok, "bad__r")
        self.assertEqual(self.st.list_calls.get("bad"), 1, "failing provider hammered despite backoff")

    def test_r13_secret_history_cap(self) -> None:
        from bouncer import server as srv_mod

        gw = self.server(("b",))
        core = gw.core
        cap = srv_mod._MAX_RECENT_SECRETS
        for i in range(cap + 100):
            core.register_credential("local", "b", access_token=f"fake_rot_{i:06d}_{secrets.token_hex(4)}", refresh_token="", expires_at=time.time() + 3600)
        with core._state_lock:
            n_known = len(core._known_secrets)
            current = core._credentials[("local", "b")].access_token
        self.assertLessEqual(n_known, cap + 2)
        self.assertIn(current, core._secrets_snapshot())

    def test_r21_tools_call_reclassifies_against_current_provider_policy(self) -> None:
        import dataclasses

        self.st.tools = {"b": [_tool("r", True)]}
        gw = self.server(("b",))
        tok, _ = self.grant(gw, "ro", mode="readonly")
        self.rpc(gw, tok, "tools/list")
        self.assertEqual(self._text(self._call(gw, tok, "b__r")), "ok")
        before = self.st.list_calls.get("b", 0)
        with gw.core._state_lock:
            pcfg = gw.core._providers["b"]
            gw.core._providers["b"] = dataclasses.replace(pcfg, write_tools=("r",))
        self.st.calls.clear()
        self.assertIn("blocked in readonly", self._text(self._call(gw, tok, "b__r")))
        self.assertEqual(self.st.calls, [])
        self.assertEqual(self.st.list_calls.get("b", 0), before)


if __name__ == "__main__":
    unittest.main()
