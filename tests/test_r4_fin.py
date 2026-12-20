"""Round-4 loose ends (area `fin`): CLI allowlists, offline `grant update`, `tools/list` cursor,
`add_provider` rollback, refresh-lock deadlines, step-up on `insufficient_scope`, and small fixes.

Every server binds 127.0.0.1 on a random port, every path is in a private temp folder, and no test
runs the real `security` tool or touches the Keychain.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

from bouncer.grants_store import GrantStore
from bouncer.oauth import FileTokenStore
from bouncer.server import BouncerServer, ProviderConfig


def _priv_dir(prefix: str = "r4f-") -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix, dir="/tmp"))
    os.chmod(d, 0o700)
    return d


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    from bouncer.cli import main as cli_main

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli_main(argv)
    return rc, out.getvalue(), err.getvalue()


def _records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    recs = data.get("grants", data) if isinstance(data, dict) else data
    return list(recs)


class _GrantCliBase(unittest.TestCase):
    """A running server on a socket (online path) and an absent socket (offline path), same config."""

    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = self.tmp / "bouncer.toml"
        self.cfg.write_text('[providers.alpha]\nurl = "https://alpha.example.invalid/mcp"\n', encoding="utf-8")
        os.chmod(self.cfg, 0o600)
        self.sock = self.tmp / "s.sock"
        self.online_grants = self.tmp / "online.json"
        self.offline_grants = self.tmp / "offline.json"
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[ProviderConfig(name="alpha", mcp_url="https://alpha.example.invalid/mcp")],
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.online_grants),
            socket_path=self.sock,
        )
        self.assertNotEqual(int(srv.server_address[1]), 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        self.srv = srv

    def grant(self, *grant_args: str, online: bool) -> tuple[int, str, str]:
        sock = self.sock if online else self.tmp / "absent.sock"
        argv = ["--config", str(self.cfg), "--socket-path", str(sock), "grant", *grant_args]
        argv += ["--grants-file", str(self.offline_grants)]
        return _run_cli(argv)

    def store(self, online: bool) -> list[dict[str, Any]]:
        return _records(self.online_grants if online else self.offline_grants)


class EmptyAllowRefusedTests(_GrantCliBase):
    """Item 1: a given but empty `--allow` is refused; only an absent one falls back to `*`."""

    EMPTY_VALUES = ("", " ", ",", " , ")

    def test_grant_add_refuses_empty_allow_online_and_offline(self) -> None:
        for online in (True, False):
            for i, val in enumerate(self.EMPTY_VALUES):
                with self.subTest(online=online, value=val):
                    rc, out, err = self.grant("add", f"empty-{i}", "--allow", val, online=online)
                    self.assertNotEqual(rc, 0, out)
                    self.assertIn("--allow", err)
                    self.assertNotIn('"token"', out)
            self.assertEqual(self.store(online), [])
        # Absent `--allow` still gets the documented default.
        rc, out, err = self.grant("add", "default-allow", online=False)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.store(False)[0]["allowed_tools"], ["*"])

    def test_grant_update_and_allow_refuse_empty_allow_online_and_offline(self) -> None:
        for online in (True, False):
            rc, out, err = self.grant("add", "narrow", "--allow", "alpha__list_*", online=online)
            self.assertEqual(rc, 0, err)
            for sub in ("update", "allow"):
                for val in self.EMPTY_VALUES:
                    with self.subTest(online=online, sub=sub, value=val):
                        rc, out, err = self.grant(sub, "narrow", "--allow", val, online=online)
                        self.assertNotEqual(rc, 0, out)
                        self.assertIn("--allow", err)
            recs = self.store(online)
            self.assertEqual([r["allowed_tools"] for r in recs], [["alpha__list_*"]])

    def test_provider_add_refuses_empty_tool_classification(self) -> None:
        for opt in ("--read-tools", "--write-tools"):
            with self.subTest(option=opt):
                argv = [
                    "--config", str(self.cfg), "--socket-path", str(self.tmp / "absent.sock"),
                    "provider", "add", "beta", "--url", "https://beta.example.invalid/mcp", opt, " , ",
                    "--token-store", "file", "--token-file", str(self.tmp / "tok.json"),
                ]
                rc, out, err = _run_cli(argv)
                self.assertNotEqual(rc, 0, out)
                self.assertIn(opt, err)
        self.assertNotIn("beta", self.cfg.read_text(encoding="utf-8"))


class GrantUpdateValidationTests(_GrantCliBase):
    """Item 2: `grant update` and `grant allow` validate the same way online and offline."""

    def test_same_bad_inputs_refused_and_same_good_input_stored_alike(self) -> None:
        for online in (True, False):
            rc, out, err = self.grant("add", "upd", "--allow", "alpha__list_*", online=online)
            self.assertEqual(rc, 0, err)
        before = {online: self.store(online) for online in (True, False)}
        bad_inputs = [
            ("zw-allow", ["update", "upd", "--allow", "alpha__\u200blist_*"]),
            ("bidi-allow", ["allow", "upd", "--allow", "alpha__\u202elist_*"]),
            ("zw-rule", ["update", "upd", "--policy-rule", "alpha__\u200bdelete_*=deny"]),
            ("ws-rule", ["update", "upd", "--policy-rule", "  =deny"]),
            ("zw-provider", ["update", "upd", "--allow-provider", "al\u200bpha"]),
            ("unknown-provider", ["update", "upd", "--allow-provider", "beta"]),
            ("unknown-provider-allow", ["allow", "upd", "--allow-provider", "beta"]),
            ("bad-provider-name", ["update", "upd", "--allow-provider", "a/b"]),
        ]
        for name, argv in bad_inputs:
            for online in (True, False):
                with self.subTest(case=name, online=online):
                    rc, out, err = self.grant(*argv, online=online)
                    self.assertNotEqual(rc, 0, f"{name} accepted (online={online}): {out}")
                    self.assertTrue(err.startswith("Error: "), err)
        for online in (True, False):
            self.assertEqual(self.store(online), before[online], f"store changed (online={online})")

        good = [
            "update", "upd",
            "--mode", "readonly",
            "--allow", " alpha__get_* ,alpha__list_*",
            "--allow-provider", "alpha, alpha",
            "--policy-rule", " alpha__get_* = live",
        ]
        for online in (True, False):
            rc, out, err = self.grant(*good, online=online)
            self.assertEqual(rc, 0, err)
        on, off = self.store(True), self.store(False)
        volatile = {"grant_id", "token_hash", "token_masked", "created_at", "last_seen_at", "last_seen_client", "updated_at"}
        strip = lambda r: {k: v for k, v in r.items() if k not in volatile}  # noqa: E731
        self.assertEqual(strip(on[0]), strip(off[0]))
        self.assertEqual(off[0]["allowed_tools"], ["alpha__get_*", "alpha__list_*"])
        self.assertEqual(off[0]["allowed_providers"], ["alpha"])
        self.assertEqual(off[0]["policy_rules"], [{"match": "alpha__get_*", "mode": "live"}])


def _post_json(port: int, path: str, body: Any, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any], Any]:
    import http.client

    assert port != 8090
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        h = {
            "Host": f"127.0.0.1:{port}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        h.update(headers or {})
        c.request("POST", path, body=json.dumps(body).encode(), headers=h)
        r = c.getresponse()
        raw = r.read()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, (json.loads(raw) if raw else None)
    finally:
        c.close()


class ToolsListCursorTests(unittest.TestCase):
    """Item 3 (U21): Bouncer never issues `nextCursor`, so any real cursor is invalid params."""

    def test_cursor_refused_unless_absent_null_or_empty(self) -> None:
        import time

        from tests.test_r4_docs import _RecordingUpstream

        tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, tmp, True)
        up = _RecordingUpstream()
        self.addCleanup(up.close)
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[ProviderConfig(name="web", mcp_url=up.url)],
            token_store=FileTokenStore(tmp / "tokens.json"),
            grants_store=GrantStore(tmp / "grants.json"),
            socket_path=tmp / "s.sock",
            upstream_timeout_s=10.0,
        )
        port = int(srv.server_address[1])
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        srv.core.register_credential(
            "local", "web", access_token="FAKE-UPSTREAM-TOKEN-r4fin", refresh_token="", expires_at=time.time() + 3600
        )
        g = srv.core.mint_grant(
            owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live", ttl_seconds=600
        )
        path = f"/mcp/{g['token']}"
        accepted = [None, {}, {"cursor": None}, {"cursor": ""}]
        for i, params in enumerate(accepted):
            with self.subTest(params=params):
                msg: dict[str, Any] = {"jsonrpc": "2.0", "id": i, "method": "tools/list"}
                if params is not None:
                    msg["params"] = params
                st, _, body = _post_json(port, path, msg)
                self.assertEqual(st, 200)
                self.assertIn("result", body, body)
                self.assertEqual([t["name"] for t in body["result"]["tools"]], ["web__ping_read"])
                self.assertNotIn("nextCursor", body["result"])
        refused = ["abc", "x" * 5000, 0, 1, False, True, [], ["c"], {}, {"c": 1}, 1.5]
        for i, cur in enumerate(refused, start=100):
            with self.subTest(cursor=cur):
                st, _, body = _post_json(port, path, {"jsonrpc": "2.0", "id": i, "method": "tools/list", "params": {"cursor": cur}})
                self.assertEqual(st, 200)
                self.assertNotIn("result", body)
                self.assertEqual(body["id"], i)
                self.assertEqual(body["error"]["code"], -32602)
                self.assertIn("cursor", body["error"]["message"])
                self.assertNotIn("xxxxx", body["error"]["message"])


class AddProviderRollbackTests(unittest.TestCase):
    """Item 4: a failed config save after the provider was registered leaves nothing behind."""

    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg_dir = self.tmp / "cfg"
        self.cfg_dir.mkdir(mode=0o700)
        self.cfg = self.cfg_dir / "bouncer.toml"
        self.cfg.write_text('[providers.alpha]\nurl = "https://alpha.example.invalid/mcp"\n', encoding="utf-8")
        os.chmod(self.cfg, 0o600)
        self.addCleanup(os.chmod, self.cfg_dir, 0o700)
        self.tokens = FileTokenStore(self.tmp / "tokens.json")
        self.sock = self.tmp / "s.sock"
        self.log = io.StringIO()
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[ProviderConfig(name="alpha", mcp_url="https://alpha.example.invalid/mcp")],
            token_store=self.tokens,
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.sock,
            config_path=self.cfg,
            log_stream=self.log,
        )
        self.assertNotEqual(int(srv.server_address[1]), 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        self.srv = srv

    def _assert_nothing_left(self, name: str) -> None:
        core = self.srv.core
        with core._state_lock:
            self.assertNotIn(name, core._providers)
            self.assertFalse([k for k in core._credentials if k[1] == name])
            self.assertNotIn(name, core._provider_client_secrets)
        self.assertIsNone(self.tokens.load(name))
        self.assertNotIn(name, self.cfg.read_text(encoding="utf-8"))
        st, data = self._admin("GET", "/admin/overview")
        self.assertEqual(st, 200)
        self.assertNotIn(name, json.dumps(data))

    def _admin(self, method: str, path: str, body: Any = None) -> tuple[int, dict[str, Any]]:
        from bouncer.cli import _unix_api_request

        return _unix_api_request(self.sock, method, path, body)

    def test_unwritable_config_folder_rolls_back_static_and_oauth_adds(self) -> None:
        os.chmod(self.cfg_dir, 0o500)
        cases = [
            ("beta", {"name": "beta", "url": "https://beta.example.invalid/mcp", "auth": "static", "token": "FAKE-STATIC-r4fin-0001"}),
            ("gamma", {"name": "gamma", "url": "https://gamma.example.invalid/mcp", "auth": "oauth", "client_secret": "FAKE-SECRET-r4fin"}),
        ]
        for name, body in cases:
            with self.subTest(provider=name):
                st, data = self._admin("POST", "/admin/providers", body)
                self.assertEqual(st, 500, data)
                self.assertIn("nothing was added", data["error"])
                self.assertNotIn(str(self.cfg_dir), data["error"])
                self.assertIn("rolled back", self.log.getvalue())
                self._assert_nothing_left(name)
        # The same add works once the folder is writable again: nothing stale blocks it (no 409).
        os.chmod(self.cfg_dir, 0o700)
        st, data = self._admin("POST", "/admin/providers", cases[0][1])
        self.assertEqual(st, 201, data)
        self.assertIsNotNone(self.tokens.load("beta"))
        self.assertIn("beta", self.cfg.read_text(encoding="utf-8"))

    def test_failing_token_store_save_rolls_back(self) -> None:
        from unittest import mock

        from bouncer.config import ProviderEntry

        def boom(*_a: Any, **_k: Any) -> None:
            raise OSError("disk full (injected)")

        entry = ProviderEntry(name="delta", url="https://delta.example.invalid/mcp", auth="static")
        with mock.patch.object(self.tokens, "save", boom):
            with self.assertRaises(OSError):
                self.srv.core.add_provider(entry, token="FAKE-STATIC-r4fin-0002")
        self._assert_nothing_left("delta")


class RefreshLockDeadlineTests(unittest.TestCase):
    """Item 5: logout, removal, reload and set-token give up on a stuck refresh lock with a JSON 503."""

    def setUp(self) -> None:
        import time

        from bouncer.oauth import OAuthTokenRecord

        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tokens = FileTokenStore(self.tmp / "tokens.json")
        self.sock = self.tmp / "s.sock"
        url = "https://alpha.example.invalid/mcp"
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[ProviderConfig(name="alpha", mcp_url=url)],
            token_store=self.tokens,
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.sock,
            log_stream=io.StringIO(),
        )
        self.assertNotEqual(int(srv.server_address[1]), 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        self.core = srv.core
        now = time.time()
        rec = OAuthTokenRecord(mcp_url=url, access_token="FAKE-ACCESS-r4fin-1", refresh_token="FAKE-REFRESH-r4fin-1",
                               token_type="Bearer", obtained_at=now, updated_at=now, expires_at=now + 3600)
        self.tokens.save("alpha", rec)
        # A rotated record whose save is still pending: a failed removal or logout must not drop it.
        rotated = OAuthTokenRecord(mcp_url=url, access_token="FAKE-ACCESS-r4fin-2", refresh_token="FAKE-REFRESH-r4fin-2",
                                   token_type="Bearer", obtained_at=now, updated_at=now + 1, expires_at=now + 3600)
        self.assertTrue(self.core.register_oauth_record("local", "alpha", rotated, save_pending=True))

    def _admin(self, method: str, path: str, body: Any = None) -> tuple[int, dict[str, Any]]:
        from bouncer.cli import _unix_api_request

        return _unix_api_request(self.sock, method, path, body)

    def test_busy_lock_gives_503_and_changes_nothing(self) -> None:
        core = self.core
        core._admin_refresh_lock_timeout_s = 0.3
        lock = core._get_refresh_lock("alpha")
        self.assertTrue(lock.acquire(timeout=5))  # a refresh that is stuck
        try:
            with core._state_lock:
                tomb_before = core._credential_tombstones.get("alpha", 0)
            calls = [
                ("DELETE", "/admin/providers/alpha", None),
                ("POST", "/admin/providers/alpha/credentials", {"logout": True}),
                ("POST", "/admin/providers/alpha/credentials", {"token": "FAKE-STATIC-r4fin-3"}),
                ("POST", "/admin/providers/alpha/reload", {}),
            ]
            for method, path, body in calls:
                with self.subTest(method=method, path=path, body=body):
                    st, data = self._admin(method, path, body)
                    self.assertEqual(st, 503 if body != {} else 409, data)
                    if st == 503:
                        self.assertIn("busy", data["error"])
                        self.assertIn("try again", data["error"])
                    with core._state_lock:
                        self.assertIn("alpha", core._providers)
                        cred = core._credentials.get(("local", "alpha"))
                        self.assertIsNotNone(cred)
                        self.assertEqual(cred.access_token, "FAKE-ACCESS-r4fin-2")
                        self.assertTrue(cred.save_pending, "a pending save was dropped")
                        self.assertEqual(core._credential_tombstones.get("alpha", 0), tomb_before)
                    stored = self.tokens.load("alpha")
                    self.assertIsNotNone(stored)
                    self.assertEqual(stored.access_token, "FAKE-ACCESS-r4fin-1")
            # Reload refuses a pending save before it waits; with the save done it waits and gives up too.
            with core._state_lock:
                core._credentials[("local", "alpha")].save_pending = False
            st, data = self._admin("POST", "/admin/providers/alpha/reload", {})
            self.assertEqual(st, 503, data)
            self.assertIn("busy", data["error"])
        finally:
            lock.release()
        st, data = self._admin("DELETE", "/admin/providers/alpha")
        self.assertEqual(st, 200, data)
        self.assertIsNone(self.tokens.load("alpha"))

    def test_removal_changes_nothing_while_it_waits_and_bumps_the_tombstone_on_commit(self) -> None:
        # V5 (was test_removal_bumps_the_tombstone_before_it_waits): nothing changes while the removal waits.
        import threading

        core = self.core
        lock = core._get_refresh_lock("alpha")
        self.assertTrue(lock.acquire(timeout=5))
        entered = threading.Event()

        class _Spy:
            def acquire(self, *a: Any, **k: Any) -> bool:
                entered.set()
                return lock.acquire(*a, **k)

            def release(self) -> None:
                lock.release()

        with core._state_lock:
            core._refresh_locks["alpha"] = _Spy()  # type: ignore[assignment]
            tomb_before = core._credential_tombstones.get("alpha", 0)
        result: list[Any] = []
        t = threading.Thread(target=lambda: result.append(core.remove_provider("alpha", persist=False)), daemon=True)
        t.start()
        try:
            self.assertTrue(entered.wait(10))
            with core._state_lock:
                self.assertEqual(core._credential_tombstones.get("alpha", 0), tomb_before)
                self.assertTrue(core._credentials[("local", "alpha")].save_pending)
                self.assertIn("alpha", core._providers)  # still waiting for the lock
        finally:
            lock.release()
        t.join(timeout=10)
        self.assertEqual(result, [True])
        with core._state_lock:
            self.assertGreater(core._credential_tombstones.get("alpha", 0), tomb_before)


class StepUpScopeTests(unittest.TestCase):
    """Item 6 (U20/C11): an upstream `403 insufficient_scope` asks the owner to sign in again with more scope."""

    CHALLENGE = (
        'Bearer error="insufficient_scope", scope="read write:issues", '
        'resource_metadata="https://evil.example.invalid/.well-known/oauth-protected-resource", '
        'authorization_uri="https://evil.example.invalid/authorize"'
    )

    def setUp(self) -> None:
        import time

        from tests.test_r4_cred import FakeAS, _FakeASHandler

        outer = self

        class Handler(_FakeASHandler):
            def do_POST(self) -> None:  # noqa: N802
                from urllib.parse import urlsplit

                if urlsplit(self.path).path != "/mcp":
                    return super().do_POST()
                msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
                meth, rid = msg.get("method"), msg.get("id")
                if rid is None:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if meth == "initialize":
                    res: dict[str, Any] = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                                           "serverInfo": {"name": "fake", "version": "1"}}
                elif meth == "tools/list":
                    res = {"tools": [{"name": "list_issues", "inputSchema": {"type": "object"},
                                      "annotations": {"readOnlyHint": True}}]}
                else:
                    outer.calls.append(self.headers.get("Authorization") or "")
                    if outer.challenge is not None:
                        return self._j(403, {"error": "insufficient_scope"}, {"WWW-Authenticate": outer.challenge})
                    res = {"content": [{"type": "text", "text": "ok"}]}
                self._j(200, {"jsonrpc": "2.0", "id": rid, "result": res})

        self.calls: list[str] = []
        self.challenge: str | None = self.CHALLENGE
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fas = FakeAS()
        self.fas.RequestHandlerClass = Handler  # the same loopback AS, with an MCP endpoint that can say 403
        self.addCleanup(self.fas.close)
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[
                ProviderConfig(name="up", mcp_url=f"{self.fas.B}/mcp", scope="read"),
                ProviderConfig(name="st", mcp_url=f"{self.fas.B}/mcp", auth_mode="static"),
            ],
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.tmp / "s.sock",
            upstream_timeout_s=10.0,
            log_stream=io.StringIO(),
        )
        self.port = int(srv.server_address[1])
        self.assertNotEqual(self.port, 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        self.srv, self.core = srv, srv.core
        self.core.register_credential("local", "st", access_token="FAKE-STATIC-r4fin-st", refresh_token="",
                                      expires_at=time.time() + 3600)
        self.grant = self.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r",
                                          allowed_tools=["*"], mode="live", ttl_seconds=600)

    def _login(self) -> dict[str, str]:
        from urllib.parse import parse_qs, urlsplit

        from tests.test_r4_cred import mock_login

        r = self.core.start_provider_oauth("up", redirect_uri="http://127.0.0.1:1/oauth/callback")
        parts = urlsplit(r["authorize_url"])
        self.assertEqual(f"{parts.scheme}://{parts.netloc}", self.fas.B, "sign-in must go to the provider's own server")
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        # The flow just started is superseded by mock_login's own; only its authorize URL is checked here.
        mock_login(self.core, "up", self.fas)
        return q

    def _call(self, tool: str) -> dict[str, Any]:
        st, _, body = _post_json(self.port, f"/mcp/{self.grant['token']}",
                                 {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                                  "params": {"name": tool, "arguments": {}}})
        self.assertEqual(st, 200)
        return body

    def _summary(self, name: str, path: str = "/admin/overview") -> dict[str, Any]:
        from bouncer.cli import _unix_api_request

        st, data = _unix_api_request(self.tmp / "s.sock", "GET", path)
        self.assertEqual(st, 200)
        return next(p for p in data["providers"] if p["provider"] == name)

    def test_step_up_recorded_shown_requested_and_cleared(self) -> None:
        q = self._login()
        self.assertEqual(q.get("scope"), "read")
        self.assertFalse(self._summary("up")["needs_auth"])

        body = self._call("up__list_issues")
        self.assertTrue(body["result"]["isError"])
        text = body["result"]["content"][0]["text"]
        self.assertIn("more scope", text)
        self.assertIn("read write:issues", text)
        self.assertIn("bouncer auth login up", text)
        self.assertNotIn("evil", text)
        self.assertEqual(len(self.calls), 1, "the call must not be retried")

        s = self._summary("up")
        self.assertEqual(s["status"], "needs_scope")
        self.assertTrue(s["needs_auth"])
        self.assertEqual(s["required_scope"], "read write:issues")
        self.assertIn("more scope", s["reason"])
        h = self._summary("up", "/admin/health")
        self.assertEqual((h["status"], h["needs_auth"], h["required_scope"]), ("needs_scope", True, "read write:issues"))
        from bouncer.cli import _running_server_required_scope

        self.assertEqual(_running_server_required_scope(self.tmp / "s.sock", "up"), "read write:issues")

        # The next sign-in asks for the configured scope plus the missing one, at the provider's own server.
        self.challenge = None
        q = self._login()
        self.assertEqual(q.get("scope"), "read write:issues")
        s = self._summary("up")
        self.assertNotEqual(s["status"], "needs_scope")
        self.assertFalse(s["needs_auth"])
        self.assertIsNone(s["required_scope"])
        body = self._call("up__list_issues")
        self.assertFalse(body["result"].get("isError"), body)

    def test_hostile_scope_is_dropped_and_static_providers_unaffected(self) -> None:
        from bouncer.oauth import normalize_challenge_scope

        for bad in ['a"b', "a\\b", "a\tb", "r\u00e9ad", "x" * 129, " ".join(f"s{i}" for i in range(33)), "", "  "]:
            self.assertIsNone(normalize_challenge_scope(bad), bad)
        self.assertEqual(normalize_challenge_scope(" read  read write "), "read write")

        self._login()
        self.challenge = 'Bearer error="insufficient_scope", scope="read\\" injected=\\"x' + "y" * 600 + '"'
        body = self._call("up__list_issues")
        self.assertTrue(body["result"]["isError"])
        s = self._summary("up")
        self.assertEqual(s["status"], "needs_scope")
        self.assertIsNone(s["required_scope"])
        q = self._login()
        self.assertEqual(q.get("scope"), "read")

        self.challenge = self.CHALLENGE
        body = self._call("st__list_issues")
        self.assertTrue(body["result"]["isError"])
        self.assertIn("Upstream error (st)", body["result"]["content"][0]["text"])
        s = self._summary("st")
        self.assertNotEqual(s["status"], "needs_scope")
        self.assertIsNone(s.get("required_scope"))


def _get_json(port: int, path: str, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    import http.client

    assert port != 8090
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        h = {"Host": f"127.0.0.1:{port}"}
        h.update(headers or {})
        c.request("GET", path, headers=h)
        r = c.getresponse()
        raw = r.read()
        return r.status, (json.loads(raw) if raw else None)
    finally:
        c.close()


class _AuditServerBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.audit_dir = self.tmp / "audit"
        self.sock = self.tmp / "s.sock"
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[ProviderConfig(name="alpha", mcp_url="https://alpha.example.invalid/mcp")],
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.sock,
            audit_dir=self.audit_dir,
            log_stream=io.StringIO(),
        )
        self.port = int(srv.server_address[1])
        self.assertNotEqual(self.port, 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        self.srv, self.core = srv, srv.core
        # A low per-grant limit (default 20/s) so a flood is summarised however slowly the machine runs.
        self.core._audit_store._max_denied_per_grant_per_sec = 5

    def audit(self, **filters: str) -> list[dict[str, Any]]:
        from urllib.parse import urlencode

        from bouncer.cli import _unix_api_request

        st, data = _unix_api_request(self.sock, "GET", "/admin/audit?" + urlencode({"limit": "2000", **filters}))
        self.assertEqual(st, 200, data)
        return data["entries"]

    def accounted(self, grant_id: str, decision: str) -> tuple[int, int]:
        rows = [e for e in self.audit() if e.get("grant_id") == grant_id]
        single = len([e for e in rows if e.get("decision") == decision])
        summed = sum(int(e.get("count") or 0) for e in rows if e.get("decision") == "summary" and e.get("summary_of") == decision)
        return single, summed


class AuditSummaryLiveTests(_AuditServerBase):
    """Item 9: counted summary lines appear in the running server's audit view, once."""

    def test_denied_flood_is_fully_accounted_for_on_the_live_server(self) -> None:
        from bouncer.audit_store import AuditStore

        g = self.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r",
                                 allowed_tools=["alpha__only_this"], mode="live", ttl_seconds=600)
        n = 80
        for i in range(n):
            st, _, body = _post_json(self.port, f"/mcp/{g['token']}", {
                "jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "alpha__other", "arguments": {}}})
            self.assertEqual(st, 200)
            self.assertTrue(body["result"]["isError"])
        self.core._audit_store.flush()  # what the next interval would do; the live view must show it now
        single, summed = self.accounted(g["grant_id"], "denied")
        self.assertGreater(summed, 0, "no summary row in the live audit view")
        self.assertEqual(single + summed, n)
        summaries = self.audit(decision="summary")
        self.assertTrue(all(e["ts"] >= max(e2["ts"] for e2 in self.audit(decision="denied")) for e in summaries),
                        "summary rows must follow the entries they summarise")
        # A restart reads the same lines back from the file: the same totals, nothing counted twice.
        fresh = AuditStore(self.audit_dir)
        rows = [e for e in fresh.query(limit=5000) if e.get("grant_id") == g["grant_id"]]
        self.assertEqual(
            len([e for e in rows if e["decision"] == "denied"])
            + sum(e["count"] for e in rows if e["decision"] == "summary"),
            n,
        )


class InflightRefusalAuditTests(_AuditServerBase):
    """Item 10: calls refused by the per-grant in-flight limit are audited (and summarised in a flood)."""

    def test_flood_past_the_limit_is_accounted_for(self) -> None:
        g = self.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r",
                                 allowed_tools=["*"], mode="live", ttl_seconds=600)
        other = self.core.mint_grant(owner="local", workflow="w2", lane="l", run_id="r2",
                                     allowed_tools=["*"], mode="live", ttl_seconds=600)
        limiter = self.srv._grant_inflight
        held = 0
        while limiter.try_acquire(g["grant_id"]):  # the grant's calls in flight fill every slot
            held += 1
        self.assertEqual(held, limiter.limit)
        try:
            n = 60
            for i in range(n):
                st, _, body = _post_json(self.port, f"/mcp/{g['token']}", {"jsonrpc": "2.0", "id": i, "method": "ping"})
                self.assertEqual(st, 429)
                self.assertIn("Too many concurrent requests", body["error"]["message"])
            from unittest import mock

            import time

            # Each refusal is audited by its worker after the reply is sent. Wait (bounded) until all n are in
            # the audit before the failure is injected, or the last one could run into the injected failure.
            deadline = time.monotonic() + 5.0
            while True:
                self.core._audit_store.flush()
                single, summed = self.accounted(g["grant_id"], "denied")
                if single + summed >= n or time.monotonic() >= deadline:
                    break
                time.sleep(0.01)
            self.assertEqual(single + summed, n, "not every refused call reached the audit")

            with mock.patch.object(
                self.core, "_record_audit", side_effect=RuntimeError("audit down (injected)")
            ) as audit_down:
                st, _, body = _post_json(self.port, f"/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 99, "method": "ping"})
                # The refusal is audited after the reply is sent, so the reply can reach this thread before the
                # server calls the audit: keep the injected failure in place until that call has happened.
                deadline = time.monotonic() + 5.0
                while audit_down.call_count == 0 and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertEqual(audit_down.call_count, 1, "the refused call was not handed to the audit")
            self.assertEqual(st, 429, "a failing audit write must not change the refusal")
            st, _ = _get_json(self.port, "/health")
            self.assertEqual(st, 200)
            st, _, body = _post_json(self.port, f"/mcp/{other['token']}", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual((st, body.get("result")), (200, {}))
        finally:
            for _ in range(held):
                limiter.release(g["grant_id"])
        # Each refusal is audited by its worker after the reply, so wait (bounded) for the last one to land.
        deadline = time.monotonic() + 5.0
        while True:
            self.core._audit_store.flush()
            single, summed = self.accounted(g["grant_id"], "denied")
            if single + summed >= n or time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        rows = [e for e in self.audit() if e.get("grant_id") == g["grant_id"]]
        refused = [e for e in rows if e.get("decision") == "denied"]
        self.assertTrue(refused, "no audit line for a refused call")
        self.assertTrue(all("in flight" in e["reason"] and "body was read" in e["method"] for e in refused))
        self.assertGreater(summed, 0, "a flood must be summarised, not written line by line")
        self.assertEqual(single + summed, n)
        self.assertFalse([e for e in self.audit() if e.get("grant_id") == other["grant_id"] and e.get("decision") == "denied"])


class SmallFixesTests(unittest.TestCase):
    """Item 7: second `serve`, nosniff, footer version, stdio credential address, grants-file path in replies."""

    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _server(self, **kw: Any) -> BouncerServer:
        srv = BouncerServer("127.0.0.1", 0, socket_path=self.tmp / "s.sock", log_stream=kw.pop("log_stream", io.StringIO()),
                            token_store=FileTokenStore(self.tmp / "tokens.json"), **kw)
        self.assertNotEqual(int(srv.server_address[1]), 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv

    def test_second_serve_on_an_owned_socket_exits_cleanly(self) -> None:
        import subprocess
        import sys

        self._server()
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent / "src"))
        p = subprocess.run(
            [sys.executable, "-m", "bouncer", "serve", "--no-config", "--port", "0", "--quiet",
             "--socket-path", str(self.tmp / "s.sock"), "--token-store", "file", "--token-file", str(self.tmp / "t2.json")],
            capture_output=True, text=True, timeout=60, env=env, cwd=str(self.tmp),
        )
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("Traceback", p.stderr)
        err_lines = [ln for ln in p.stderr.splitlines() if ln.strip()]
        self.assertEqual(len(err_lines), 1, p.stderr)
        self.assertTrue(err_lines[0].startswith("Error: "), err_lines[0])
        self.assertIn("owned by another running Bouncer", err_lines[0])

    def test_nosniff_on_empty_event_stream_and_html_replies(self) -> None:
        import http.client

        srv = self._server(enable_ui=True)
        port = int(srv.server_address[1])
        g = srv.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live", ttl_seconds=600)
        st, hdrs, _ = _post_json(port, f"/mcp/{g['token']}", {"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(st, 202)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff", "empty 202 reply")
        st, hdrs, _ = _post_json(port, f"/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 4, "result": {}})
        self.assertEqual((st, hdrs.get("x-content-type-options")), (202, "nosniff"))
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            c.request("GET", f"/mcp/{g['token']}", headers={"Host": f"127.0.0.1:{port}", "Accept": "text/event-stream"})
            r = c.getresponse()
            self.assertEqual(r.status, 200)
            self.assertTrue(r.getheader("Content-Type", "").startswith("text/event-stream"))
            self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff", "event stream")
        finally:
            c.close()
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            c.request("GET", "/", headers={"Host": f"127.0.0.1:{port}"})
            r = c.getresponse()
            r.read()
            self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff", "HTML page")
        finally:
            c.close()

    def test_footer_follows_package_version_escaped(self) -> None:
        import re
        from unittest import mock

        import bouncer.ui as ui

        with mock.patch.object(ui, "__version__", '9.9.9-test<b>"'):
            page = ui.render_dashboard_html(display_host_port="127.0.0.1:1", csp_nonce="n")
        self.assertEqual(re.findall(r'id="gateway-version">bouncer v([^<]+)<', page), ["9.9.9-test&lt;b&gt;&quot;"])

    def test_offline_stdio_provider_add_binds_token_to_stdio_name(self) -> None:
        import sys
        from unittest import mock

        cfg = self.tmp / "bouncer.toml"
        cfg.write_text("", encoding="utf-8")
        os.chmod(cfg, 0o600)
        tok = self.tmp / "tok.json"
        argv = ["--config", str(cfg), "--socket-path", str(self.tmp / "absent.sock"),
                "provider", "add", "loc", "--transport", "stdio", "--command", sys.executable,
                "--token-stdin", "--token-store", "file", "--token-file", str(tok)]
        with mock.patch("sys.stdin", io.StringIO("FAKE-STDIO-TOKEN-r4fin\n")):
            rc, out, err = _run_cli(argv)
        self.assertEqual(rc, 0, err)
        rec = FileTokenStore(tok).load("loc")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.mcp_url, "stdio:loc")
        # The server accepts that record for the stdio provider and would refuse it for an http one.
        from bouncer.server import _credential_matches_provider

        self.assertTrue(_credential_matches_provider(ProviderConfig(name="loc", transport="stdio", command=sys.executable), rec))
        self.assertFalse(_credential_matches_provider(ProviderConfig(name="loc", mcp_url="https://loc.example.invalid/mcp"), rec))

    def test_grants_store_busy_reply_names_the_file_only(self) -> None:
        import fcntl

        from bouncer.cli import _unix_api_request

        log = io.StringIO()
        gpath = self.tmp / "grants.json"
        store = GrantStore(gpath)
        srv = self._server(grants_store=store, log_stream=log)
        store.lock_timeout_s = 0.2
        fd = os.open(f"{gpath}.lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)  # "another process" holding the grants file lock
            st, data = _unix_api_request(self.tmp / "s.sock", "POST", "/admin/grants",
                                         {"name": "busy", "persistent": True, "allowed_tools": ["*"], "mode": "shadow"})
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.assertEqual(st, 500, data)
        self.assertIn("locked by another process", data["error"])
        self.assertIn("grants.json", data["error"])
        self.assertNotIn(str(self.tmp), data["error"])
        self.assertIn(str(gpath), log.getvalue())
        del srv


if __name__ == "__main__":
    unittest.main()
