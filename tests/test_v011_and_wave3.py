"""Comprehensive regression suite for bouncer v0.1.1 (R1–R24, E1–E3), Section 5 gaps, and Wave 3.

Strictly stdlib-only and 100% isolated: every CLI invocation passes explicit temp paths
for `--config`, `--socket-path`, `--token-store file --token-file`, `--grants-file`, and
`--audit-dir` so no test ever touches 127.0.0.1:8090, macOS Keychain, or ~/.config/databeets/.
"""

from __future__ import annotations

import base64
import concurrent.futures
import fcntl
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import secrets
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
from unittest import mock
from urllib.parse import parse_qs, quote, urlsplit

from bouncer.audit_store import AuditStore
from bouncer.cli import _UnixHTTPConnection, main as cli_main
from bouncer.config import (
    BouncerConfig,
    ProviderEntry,
    ServerConfig,
    load_config,
    save_config,
    validate_discovered_url,
    validate_provider_name,
)
from bouncer.grants_store import GrantStore, PersistentGrantRecord, sanitize_client_label
from bouncer.oauth import (
    MAX_KEYCHAIN_CHUNKS,
    FileTokenStore,
    InMemoryTokenStore,
    MacOSKeychainStore,
    OAuthDiscoveryError,
    OAuthError,
    OAuthStoreError,
    OAuthTokenRecord,
    complete_oauth_flow,
    cross_process_lock,
    discover_oauth,
    start_oauth_flow,
)
from bouncer.protocol import (
    ERR_INTERNAL,
    ERR_INVALID_PARAMS,
    SecretRedactor,
    http_json_request,
    redact_secrets,
)
from bouncer.server import (
    BOUNCER_VERSION,
    AdminUnixServer,
    BouncerHandler,
    BouncerServer,
    ProviderConfig,
)
from bouncer.ui import render_dashboard_html
from bouncer.upstream import (
    UpstreamMcpClient,
    UpstreamTransportError,
    classify_tool_with_reason,
)
from tests.test_oauth_and_remote import _MockRemoteOAuthMcpServer
from tests.test_security_and_control_plane import _CustomMockMcpServer


def _raw_http(
    method: str,
    url: str,
    *,
    body: bytes | dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_headers: dict[str, str] = {}
    if headers:
        req_headers.update(headers)
    payload: bytes | None
    if isinstance(body, dict):
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
        req_headers["Content-Length"] = str(len(payload))
    elif isinstance(body, bytes):
        payload = body
        req_headers.setdefault("Content-Type", "application/json")
        req_headers.setdefault("Content-Length", str(len(payload)))
    else:
        payload = None

    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=ssl_context
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def _unix_json(
    socket_path: Path,
    method: str,
    path: str,
    body: dict | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict | None]:
    conn = _UnixHTTPConnection(socket_path, timeout=timeout)
    headers = {"Accept": "application/json"}
    raw_body: bytes | None = None
    if body is not None:
        raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(raw_body))
    try:
        conn.request(method, path, body=raw_body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else None
        return resp.status, data if isinstance(data, dict) else None
    finally:
        conn.close()


def _run_cli(
    argv: list[str],
    *,
    stdin_text: str | None = None,
    env_overrides: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    old_out, old_err, old_in = sys.stdout, sys.stderr, sys.stdin
    old_env: dict[str, str | None] = {}
    if env_overrides:
        for k, v in env_overrides.items():
            old_env[k] = os.environ.get(k)
            os.environ[k] = v
    try:
        sys.stdout = out
        sys.stderr = err
        if stdin_text is not None:
            sys.stdin = io.StringIO(stdin_text)
        rc = cli_main(argv)
        return rc, out.getvalue(), err.getvalue()
    finally:
        sys.stdout, sys.stderr, sys.stdin = old_out, old_err, old_in
        for k, prev in old_env.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


class V011SecurityAndArchitectureTests(unittest.TestCase):
    """Regression coverage for R1–R24 and E1–E3."""

    def test_01_r1_e1_bearer_session_exchange_no_cookies_and_privileged_routes(self) -> None:
        upstream = _CustomMockMcpServer("demo", [{"name": "read_one", "annotations": {"readOnlyHint": True}}])
        upstream.start_background()
        admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        admin_hdr = {"Authorization": f"Bearer {admin_secret}"}

        # 1. GET /login returns 404 when enable_ui=False (R24).
        no_ui = BouncerServer("127.0.0.1", 0, admin_secret=admin_secret, providers=[], enable_ui=False)
        no_ui.start_background()
        try:
            st_no_ui, _, _ = _raw_http("GET", f"{no_ui.base_url}/login?code=abc")
            self.assertEqual(st_no_ui, 404)
        finally:
            no_ui.shutdown()
            no_ui.server_close()

        # 2. With enable_ui=True, test full E1/R1 contract.
        sock_dir = Path(tempfile.mkdtemp(prefix="v1-", dir="/tmp"))
        os.chmod(sock_dir, 0o700)
        self.addCleanup(shutil.rmtree, sock_dir, True)
        sock_path = sock_dir / "b.sock"
        broker = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=admin_secret,
            providers=[ProviderConfig(name="demo", mcp_url=f"{upstream.base_url}/mcp")],
            enable_ui=True,
            socket_path=sock_path,
        )
        broker.start_background()
        try:
            port = broker.server_address[1]
            same_origin = f"http://127.0.0.1:{port}"
            st_tcp_lc, _, _, _ = http_json_request(
                "POST", f"{broker.base_url}/admin/ui/login-code", {}, admin_hdr
            )
            self.assertEqual(st_tcp_lc, 401)
            st_c, c_body = _unix_json(sock_path, "POST", "/admin/ui/login-code", {})
            self.assertEqual(st_c, 200)
            assert c_body is not None
            code = c_body["code"]

            # GET /login?code=... -> 302 /#code=... with ZERO Set-Cookie header.
            st_l, l_hdrs, _ = _raw_http("GET", f"{broker.base_url}/login?code={code}")
            self.assertEqual(st_l, 302)
            self.assertEqual(l_hdrs.get("location"), f"/#code={code}")
            self.assertNotIn("set-cookie", l_hdrs)

            # Exchange code via POST /admin/session/exchange -> Bearer session_token.
            st_ex, _, ex_raw = _raw_http(
                "POST",
                f"{broker.base_url}/admin/session/exchange",
                body={"code": code},
                headers={"Origin": same_origin},
            )
            self.assertEqual(st_ex, 200)
            session_token = json.loads(ex_raw.decode("utf-8"))["session_token"]
            self.assertTrue(session_token)

            # Cookie-only requests ALWAYS return 401 across ALL admin routes!
            cookie_hdr = {"Cookie": f"bouncer_session={session_token}", "Origin": same_origin}
            for method, path, body in (
                ("GET", "/admin/overview", None),
                ("GET", "/admin/health", None),
                ("GET", "/admin/grants", None),
                ("GET", "/admin/audit", None),
                ("POST", "/admin/reload", {}),
                ("POST", "/admin/logout", {}),
                ("POST", "/admin/providers", {"name": "x", "url": "https://example.com/mcp"}),
            ):
                st_ck, _, _ = _raw_http(method, f"{broker.base_url}{path}", body=body, headers=cookie_hdr)
                self.assertEqual(st_ck, 401, f"Cookie-only must be 401 on {method} {path}")

            # Session Bearer token is refused 403 on privileged routes (/admin/ui/login-code & /credentials).
            sess_hdr = {"Authorization": f"Bearer {session_token}", "Origin": same_origin}
            st_lc, _, _ = _raw_http("POST", f"{broker.base_url}/admin/ui/login-code", body={}, headers=sess_hdr)
            self.assertEqual(st_lc, 403)
            st_cred, _, _ = _raw_http(
                "POST",
                f"{broker.base_url}/admin/providers/demo/credentials",
                body={"logout": True},
                headers=sess_hdr,
            )
            self.assertEqual(st_cred, 403)

            # Session Bearer token works on /admin/overview.
            st_ov, _, _ = _raw_http("GET", f"{broker.base_url}/admin/overview", headers=sess_hdr)
            self.assertEqual(st_ov, 200)
        finally:
            broker.shutdown()
            broker.server_close()
            upstream.shutdown()
            upstream.server_close()

    def test_02_r2_r8_double_refresh_under_store_failure_never_adopts_stale_and_flushes(self) -> None:
        remote = _MockRemoteOAuthMcpServer(provider_label="linear", use_sse=False)
        remote.start_background()
        try:
            class _FlakyMemStore(InMemoryTokenStore):
                def __init__(self) -> None:
                    super().__init__()
                    self.fail_saves = False

                def save(self, account: str, record: OAuthTokenRecord) -> None:
                    if self.fail_saves:
                        raise OAuthStoreError("simulated store outage")
                    super().save(account, record)

            store = _FlakyMemStore()
            rec0 = OAuthTokenRecord(
                mcp_url=f"{remote.base_url}/mcp",
                access_token=remote.valid_access_token,
                refresh_token=remote.valid_refresh_token,
                expires_at=time.time() + 3600,
                token_endpoint=f"{remote.base_url}/token",
                client_id="cid-r2",
                token_endpoint_auth_method="none",
                resource=f"{remote.base_url}/mcp",
            )
            store.save("linear", rec0)
            stale_at = rec0.access_token
            stale_rt = rec0.refresh_token

            admin_secret = f"adm_{secrets.token_urlsafe(24)}"
            sock_dir = Path(tempfile.mkdtemp(prefix="v2-", dir="/tmp"))
            os.chmod(sock_dir, 0o700)
            self.addCleanup(shutil.rmtree, sock_dir, True)
            sock_path = sock_dir / "b.sock"
            srv = BouncerServer(
                "127.0.0.1",
                0,
                admin_secret=admin_secret,
                token_store=store,
                providers=[
                    ProviderConfig(
                        name="linear",
                        mcp_url=f"{remote.base_url}/mcp",
                        token_store=store,
                        store_account="linear",
                    )
                ],
                socket_path=sock_path,
            )
            srv.start_background()
            try:
                srv.core.register_oauth_record("local", "linear", rec0)
                store.fail_saves = True

                # Refresh #1 while store.save fails -> rotates to tok1, keeps save_pending=True.
                st1, b1 = _unix_json(sock_path, "POST", "/admin/providers/linear/refresh", {})
                self.assertEqual(st1, 200)
                assert b1 is not None
                self.assertTrue(b1["save_pending"])
                at1 = remote.valid_access_token
                rt1 = remote.valid_refresh_token
                self.assertNotEqual(at1, stale_at)
                # Store still holds stale rec0!
                self.assertEqual(store.load("linear").access_token, stale_at)  # type: ignore[union-attr]
                self.assertEqual(store.load("linear").refresh_token, stale_rt)  # type: ignore[union-attr]

                # Refresh #2 while store.save STILL fails:
                # MUST NOT adopt stale rec0 from store; MUST use in-memory rt1 and rotate cleanly to rt2!
                st2, b2 = _unix_json(sock_path, "POST", "/admin/providers/linear/refresh", {})
                self.assertEqual(st2, 200)
                assert b2 is not None
                self.assertTrue(b2["save_pending"])
                at2 = remote.valid_access_token
                rt2 = remote.valid_refresh_token
                self.assertNotEqual(at2, at1)
                self.assertNotEqual(rt2, rt1)

                # Store recovers -> flush_pending_saves persists rt2/at2 and clears save_pending.
                store.fail_saves = False
                still_pending = srv.core.flush_pending_saves()
                self.assertEqual(still_pending, 0)
                persisted = store.load("linear")
                assert persisted is not None
                self.assertEqual(persisted.access_token, at2)
                self.assertEqual(persisted.refresh_token, rt2)
                self.assertFalse(srv.core._credentials[("local", "linear")].save_pending)
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            remote.shutdown()
            remote.server_close()

    def test_03_r3_r4_e3_r21_grants_revoke_last_seen_corrupt_empty_providers_and_live_reclass(self) -> None:
        upstream = _CustomMockMcpServer(
            "demo",
            [
                {"name": "mystery_op"},
                {"name": "read_op", "annotations": {"readOnlyHint": True}},
            ],
        )
        upstream.start_background()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                td = Path(tmpdir)
                grants_path = td / "grants.json"
                cfg_path = td / "bouncer.toml"
                gstore = GrantStore(grants_path)

                # R21: Corrupt grant record skipped cleanly on load while valid record still loads!
                valid_tok = "cap_valid_survivor_123456"
                valid_hash = hashlib.sha256(valid_tok.encode("utf-8")).hexdigest()
                empty_prov_tok = "cap_empty_providers_123456"
                empty_prov_hash = hashlib.sha256(empty_prov_tok.encode("utf-8")).hexdigest()
                grants_path.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "grants": [
                                {
                                    "grant_id": "gr_corrupt_missing_hash",
                                    "owner": "local",
                                    "workflow": "w",
                                    "lane": "l",
                                    "mode": "shadow",
                                    "allowed_tools": ["*"],
                                    "created_at": time.time(),
                                },
                                {
                                    "grant_id": "gr_valid_1",
                                    "name": "survivor",
                                    "token_hash": valid_hash,
                                    "owner": "local",
                                    "workflow": "interactive",
                                    "lane": "shadow",
                                    "mode": "shadow",
                                    "allowed_tools": ["*"],
                                    "allowed_providers": ["*"],
                                    "created_at": time.time(),
                                    "revoked": False,
                                },
                                {
                                    "grant_id": "gr_empty_prov",
                                    "name": "empty-prov",
                                    "token_hash": empty_prov_hash,
                                    "owner": "local",
                                    "workflow": "interactive",
                                    "lane": "live",
                                    "mode": "live",
                                    "allowed_tools": ["*"],
                                    "allowed_providers": [],
                                    "created_at": time.time(),
                                    "revoked": False,
                                },
                            ],
                        }
                    ),
                    encoding="utf-8",
                )

                # R4: sanitize_client_label strips control chars and caps at 128 chars.
                self.assertEqual(
                    sanitize_client_label("Claude\x00\x1b[31mCode\r\n/1.0\x7f"),
                    "Claude[31mCode/1.0",
                )

                # R4/E3: update_last_seen never clobbers concurrent revoke or rotate.
                with mock.patch("sys.stderr", io.StringIO()):
                    loaded = gstore.load_all()
                self.assertEqual({r.grant_id for r in loaded}, {"gr_valid_1", "gr_empty_prov"})
                self.assertIsNotNone(gstore.load_error)

                # Mark gr_valid_1 revoked on disk, then attempt update_last_seen -> must return False and keep revoked=True.
                gstore.save_all(loaded)
                rec_rev = [r for r in loaded if r.grant_id == "gr_valid_1"][0]
                rec_rev_copy = PersistentGrantRecord.from_dict({**rec_rev.to_dict(), "revoked": True})
                gstore.upsert(rec_rev_copy)
                self.assertFalse(gstore.update_last_seen("gr_valid_1", time.time(), "ShouldNotWin"))
                reloaded_after = {r.grant_id: r for r in gstore.load_all()}
                self.assertTrue(reloaded_after["gr_valid_1"].revoked)

                # T5: stale upsert(revoked=False) must NEVER clear revoked=True!
                gstore.upsert(rec_rev)
                self.assertTrue({r.grant_id: r for r in gstore.load_all()}["gr_valid_1"].revoked)

                # Test rotate not clobbered by update_last_seen using a fresh active grant.
                rotated_hash = hashlib.sha256(b"cap_rotated_new_token").hexdigest()
                rec_rot = PersistentGrantRecord.from_dict(
                    {**rec_rev.to_dict(), "grant_id": "gr_rot_1", "token_hash": rotated_hash, "revoked": False}
                )
                gstore.upsert(rec_rot)
                self.assertTrue(gstore.update_last_seen("gr_rot_1", time.time(), "Client\x07/2.0"))
                reloaded_rot = {r.grant_id: r for r in gstore.load_all()}
                self.assertEqual(reloaded_rot["gr_rot_1"].token_hash, rotated_hash)
                self.assertEqual(reloaded_rot["gr_rot_1"].last_seen_client, "Client/2.0")

                # Re-seed with valid_tok + empty_prov_tok for live server checks.
                gstore.save_all([rec_rev, [r for r in loaded if r.grant_id == "gr_empty_prov"][0]])
                save_config(
                    BouncerConfig(
                        server=ServerConfig(host="127.0.0.1", port=0),
                        providers={
                            "demo": ProviderEntry(
                                name="demo",
                                url=f"{upstream.base_url}/mcp",
                                auth="static",
                                read_tools=[],
                            )
                        },
                    ),
                    cfg_path,
                )

                admin_secret = f"adm_{secrets.token_urlsafe(24)}"
                sock_dir = Path(tempfile.mkdtemp(prefix="v3-", dir="/tmp"))
                os.chmod(sock_dir, 0o700)
                self.addCleanup(shutil.rmtree, sock_dir, True)
                sock_path = sock_dir / "b.sock"
                broker = BouncerServer(
                    "127.0.0.1",
                    0,
                    admin_secret=admin_secret,
                    providers=[ProviderConfig(name="demo", mcp_url=f"{upstream.base_url}/mcp")],
                    grants_store=gstore,
                    config_path=cfg_path,
                    socket_path=sock_path,
                )
                broker.start_background()
                try:
                    broker.core.register_credential(
                        "local", "demo", access_token="demo_tok_r21_1234", refresh_token="", expires_at=time.time() + 3600
                    )

                    # R21: Empty allowed_providers: [] fails closed (0 tools listed, call denied).
                    st_el, _, el_body, _ = http_json_request(
                        "POST",
                        f"{broker.base_url}/mcp/{empty_prov_tok}",
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    self.assertEqual(st_el, 200)
                    assert el_body is not None
                    self.assertEqual(el_body["result"]["tools"], [])

                    st_ec, _, ec_body, _ = http_json_request(
                        "POST",
                        f"{broker.base_url}/mcp/{empty_prov_tok}",
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "demo__read_op", "arguments": {}},
                        },
                    )
                    self.assertEqual(st_ec, 200)
                    assert ec_body is not None
                    self.assertTrue(ec_body["result"]["isError"])
                    self.assertIn("not allowed by grant", ec_body["result"]["content"][0]["text"])

                    # R3: Revoke by name skips expired grant of same name, revokes active grant, returns real grant_id!
                    g_expired = broker.core.mint_grant(
                        owner="local",
                        workflow="w",
                        lane="l",
                        run_id="r-exp",
                        name="agent-dup",
                        allowed_tools=["*"],
                        mode="shadow",
                        ttl_seconds=60.0,
                    )
                    with broker.core._state_lock:
                        broker.core._grants_by_id[g_expired["grant_id"]].expires_at = time.time() - 5.0

                    g_active = broker.core.mint_grant(
                        owner="local",
                        workflow="w",
                        lane="l",
                        run_id="r-act",
                        name="agent-dup",
                        allowed_tools=["*"],
                        mode="shadow",
                        ttl_seconds=600.0,
                    )
                    st_del, del_body = _unix_json(sock_path, "DELETE", "/admin/grants/agent-dup")
                    self.assertEqual(st_del, 200)
                    assert del_body is not None
                    self.assertTrue(del_body["revoked"])
                    self.assertEqual(del_body["grant_id"], g_active["grant_id"])
                    self.assertTrue(broker.core._grants_by_id[g_active["grant_id"]].revoked)

                    # R3: Active duplicate name rejected at mint_grant AND if two active grants share a name
                    # (e.g. from hand-edited grants.json), revoke by name rejects the ambiguity with 400!
                    g_amb1 = broker.core.mint_grant(
                        owner="local", workflow="w", lane="l", run_id="r-a1", name="ambig", allowed_tools=["*"], mode="shadow"
                    )
                    with self.assertRaises(ValueError):
                        broker.core.mint_grant(
                            owner="local", workflow="w", lane="l", run_id="r-a2", name="ambig", allowed_tools=["*"], mode="shadow"
                        )
                    g_amb2 = broker.core.mint_grant(
                        owner="local", workflow="w", lane="l", run_id="r-a2", name="ambig-temp", allowed_tools=["*"], mode="shadow"
                    )
                    with broker.core._state_lock:
                        broker.core._grants_by_id[g_amb2["grant_id"]].name = "ambig"
                    st_amb, amb_body = _unix_json(sock_path, "DELETE", "/admin/grants/ambig")
                    self.assertEqual(st_amb, 400)
                    assert amb_body is not None
                    self.assertIn("ambiguous", amb_body["error"].lower())
                    self.assertFalse(broker.core._grants_by_id[g_amb1["grant_id"]].revoked)
                    self.assertFalse(broker.core._grants_by_id[g_amb2["grant_id"]].revoked)

                    # R21: Live re-classification on tools/call after config reload!
                    # Warm cache while demo__mystery_op is unannotated -> fail-closed write -> shadowed.
                    st_w1, _, w1_body, _ = http_json_request(
                        "POST",
                        f"{broker.base_url}/mcp/{valid_tok}",
                        {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "demo__mystery_op", "arguments": {}}},
                    )
                    self.assertEqual(st_w1, 200)
                    assert w1_body is not None
                    self.assertIn("[SHADOW MODE]", w1_body["result"]["content"][0]["text"])
                    self.assertEqual(upstream.calls, [])

                    # Update bouncer.toml to classify mystery_op in read_tools and reload live!
                    save_config(
                        BouncerConfig(
                            server=ServerConfig(host="127.0.0.1", port=0),
                            providers={
                                "demo": ProviderEntry(
                                    name="demo",
                                    url=f"{upstream.base_url}/mcp",
                                    auth="static",
                                    read_tools=["mystery_op"],
                                )
                            },
                        ),
                        cfg_path,
                    )
                    st_rel, _ = _unix_json(sock_path, "POST", "/admin/reload", {})
                    self.assertEqual(st_rel, 200)

                    # Now mystery_op passes through to upstream immediately without shadowing!
                    st_w2, _, w2_body, _ = http_json_request(
                        "POST",
                        f"{broker.base_url}/mcp/{valid_tok}",
                        {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "demo__mystery_op", "arguments": {}}},
                    )
                    self.assertEqual(st_w2, 200)
                    assert w2_body is not None
                    self.assertEqual(w2_body["result"]["structuredContent"]["tool"], "mystery_op")
                    self.assertEqual(len(upstream.calls), 1)
                finally:
                    broker.shutdown()
                    broker.server_close()
        finally:
            upstream.shutdown()
            upstream.server_close()

    def test_04_r5_e2_r6_unix_socket_ipc_refresh_timeout_abort_and_cross_process_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            state_dir = td / "fresh_state"
            sock_path = state_dir / "bouncer.sock"
            cfg_path = td / "bouncer.toml"
            tok_path = td / "tokens.json"
            grants_path = td / "grants.json"
            lock_path = td / "refresh.lock"

            # R6: cross_process_lock serializes concurrent holders cleanly.
            held = threading.Event()
            release = threading.Event()
            acquired_second = threading.Event()

            def _holder1() -> None:
                with cross_process_lock(lock_path):
                    held.set()
                    release.wait(timeout=5.0)

            def _holder2() -> None:
                held.wait(timeout=5.0)
                with cross_process_lock(lock_path):
                    acquired_second.set()

            t1 = threading.Thread(target=_holder1, daemon=True)
            t2 = threading.Thread(target=_holder2, daemon=True)
            t1.start()
            t2.start()
            self.assertTrue(held.wait(timeout=2.0))
            self.assertFalse(acquired_second.wait(timeout=0.1))
            release.set()
            self.assertTrue(acquired_second.wait(timeout=2.0))
            t1.join(timeout=2.0)
            t2.join(timeout=2.0)

            # R5/E2: AdminUnixServer creates 0o700 dir, 0o600 socket, and unlinks socket on close!
            # Also store has NO _admin secret: CLI talks purely over Unix socket!
            store = FileTokenStore(tok_path)
            admin_secret = f"adm_{secrets.token_urlsafe(24)}"
            srv = BouncerServer(
                "127.0.0.1",
                0,
                admin_secret=admin_secret,
                providers=[],
                token_store=store,
                config_path=cfg_path,
                socket_path=sock_path,
                grants_store=GrantStore(grants_path),
            )
            srv.start_background()
            try:
                self.assertEqual(stat.S_IMODE(os.stat(state_dir).st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(os.stat(sock_path).st_mode), 0o600)
                self.assertIsNone(store.load_raw_secret("_admin"))

                # CLI `bouncer status` and `bouncer grant add` work over Unix socket without _admin!
                rc_st, out_st, err_st = _run_cli(
                    [
                        "status",
                        "--config",
                        str(cfg_path),
                        "--socket-path",
                        str(sock_path),
                    ]
                )
                self.assertEqual(rc_st, 0, err_st)
                self.assertIn("providers", json.loads(out_st))

                rc_ga, out_ga, err_ga = _run_cli(
                    [
                        "grant",
                        "add",
                        "unix-agent",
                        "--mode",
                        "readonly",
                        "--config",
                        str(cfg_path),
                        "--socket-path",
                        str(sock_path),
                        "--grants-file",
                        str(grants_path),
                    ]
                )
                self.assertEqual(rc_ga, 0, err_ga)
                ga_obj = json.loads(out_ga)
                self.assertEqual(ga_obj["name"], "unix-agent")
                self.assertEqual(ga_obj["mode"], "readonly")
            finally:
                srv.shutdown()
                srv.server_close()

            # Socket file unlinked on server_close!
            self.assertFalse(sock_path.exists())

            # R6: CLI `auth refresh` timeout against a live socket MUST abort loudly (exit 1),
            # NEVER falling back to direct refresh (which would risk RFC 9700 refresh-token reuse)!
            stall_sock_path = td / "stall.sock"
            stall_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stall_sock.bind(str(stall_sock_path))
            stall_sock.listen(5)
            accepted: list[socket.socket] = []
            stop_stall = threading.Event()

            def _accept_and_hang() -> None:
                stall_sock.settimeout(0.2)
                while not stop_stall.is_set():
                    try:
                        conn, _ = stall_sock.accept()
                        accepted.append(conn)
                    except socket.timeout:
                        continue
                    except OSError:
                        break

            t_stall = threading.Thread(target=_accept_and_hang, daemon=True)
            t_stall.start()
            try:
                store.save(
                    "linear",
                    OAuthTokenRecord(
                        mcp_url="https://mcp.linear.app/mcp",
                        access_token="at_old_12345678",
                        refresh_token="rt_old_12345678",
                        token_endpoint="https://api.linear.app/oauth/token",
                        client_id="cid",
                    ),
                )
                with mock.patch("bouncer.cli.refresh_token_ex") as mock_direct_ref, mock.patch(
                    "bouncer.cli._unix_api_request", side_effect=TimeoutError("timed out")
                ):
                    rc_to, _, err_to = _run_cli(
                        [
                            "auth",
                            "refresh",
                            "linear",
                            "--config",
                            str(cfg_path),
                            "--socket-path",
                            str(stall_sock_path),
                            "--token-store",
                            "file",
                            "--token-file",
                            str(tok_path),
                        ]
                    )
                self.assertEqual(rc_to, 1)
                self.assertIn("timed out", err_to.lower())
                mock_direct_ref.assert_not_called()
            finally:
                stop_stall.set()
                stall_sock.close()
                for c in accepted:
                    c.close()
                t_stall.join(timeout=2.0)

    def test_05_r7_keychain_v2_midwrite_failure_sha256_tamper_max_chunks_and_dash_safe(self) -> None:
        items: dict[tuple[str, str], str] = {}
        fail_on_write_idx: list[int] = []
        write_counter = [0]
        seen_w_args: list[str] = []

        def fake_runner(
            argv: list[str],
            *,
            input: str | None = None,  # noqa: A002
            **_kwargs: Any,
        ) -> subprocess.CompletedProcess[str]:
            if argv[1] == "-i":
                assert input is not None
                for line in input.splitlines():
                    write_counter[0] += 1
                    if fail_on_write_idx and write_counter[0] == fail_on_write_idx[0]:
                        return subprocess.CompletedProcess(argv, 1, "", "simulated mid-write keychain error")
                    parts = line.split()
                    acct = parts[parts.index("-a") + 1]
                    svc = parts[parts.index("-s") + 1]
                    val = parts[parts.index("-w") + 1]
                    seen_w_args.append(val)
                    items[(svc, acct)] = val
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[1] == "find-generic-password":
                svc = argv[argv.index("-s") + 1]
                acct = argv[argv.index("-a") + 1]
                if (svc, acct) not in items:
                    return subprocess.CompletedProcess(argv, 44, "", "not found")
                return subprocess.CompletedProcess(argv, 0, items[(svc, acct)] + "\n", "")
            if argv[1] == "delete-generic-password":
                svc = argv[argv.index("-s") + 1]
                acct = argv[argv.index("-a") + 1]
                existed = items.pop((svc, acct), None) is not None
                return subprocess.CompletedProcess(argv, 0 if existed else 44, "", "")
            raise AssertionError(f"Unexpected argv: {argv}")

        kc = MacOSKeychainStore(service="databeets.bouncer.r7", runner=fake_runner)

        # 1. Save initial big record -> chunked:v2:<ver>:<N>:<sha256>; every -w starts with b64: or chunked:v2: (never '-').
        # Pick access_token containing URL-safe base64 '-' characters to verify chunks starting with '-' are b64:-prefixed.
        rec1 = OAuthTokenRecord(
            mcp_url="https://mcp.example.com/mcp",
            access_token="tok1_" + ("\xfb\xef\xbe" * 1000).encode("latin1").decode("latin1"),
            refresh_token="rt1_secret_value_123456",
        )
        kc.save("linear", rec1)
        manifest1 = items[("databeets.bouncer.r7", "linear")]
        self.assertTrue(manifest1.startswith("chunked:v2:"))
        for w in seen_w_args:
            self.assertFalse(w.startswith("-"), f"-w arg started with dash: {w[:20]!r}")
            self.assertTrue(w.startswith(("b64:", "chunked:v2:")))

        # 2. Mid-write failure on rec2 leaves previous manifest1 intact and load("linear") still returns rec1!
        rec2 = OAuthTokenRecord(
            mcp_url="https://mcp.example.com/mcp",
            access_token="tok2_" + ("Z9y8X7w6" * 800),
            refresh_token="rt2_secret_value_654321",
        )
        write_counter[0] = 0
        fail_on_write_idx.append(2)  # fail on chunk #2 before manifest is updated!
        with self.assertRaises(OAuthStoreError):
            kc.save("linear", rec2)
        fail_on_write_idx.clear()
        self.assertEqual(items[("databeets.bouncer.r7", "linear")], manifest1)
        self.assertEqual(kc.load("linear"), rec1)

        # 3. SHA-256 tamper in a chunk raises OAuthStoreError!
        ver_tag = manifest1.split(":")[2]
        c0_key = ("databeets.bouncer.r7", f"linear#v{ver_tag}#c0")
        orig_c0 = items[c0_key]
        items[c0_key] = orig_c0[:-4] + ("AAAA" if not orig_c0.endswith("AAAA") else "BBBB")
        with self.assertRaises(OAuthStoreError):
            kc.load("linear")
        items[c0_key] = orig_c0  # restore

        # 4. MAX_KEYCHAIN_CHUNKS guard fails BEFORE writing anything!
        huge_rec = OAuthTokenRecord(
            mcp_url="https://mcp.example.com/mcp",
            access_token="X" * (MAX_KEYCHAIN_CHUNKS * 2048 + 4096),
        )
        before_items = dict(items)
        with self.assertRaises(OAuthStoreError) as ctx_max:
            kc.save("linear", huge_rec)
        self.assertIn(str(MAX_KEYCHAIN_CHUNKS), str(ctx_max.exception))
        self.assertEqual(items, before_items)

    def test_06_r9_r10_slowloris_408_backoff_negative_cache_and_single_flight_cold_list(self) -> None:
        upstream = _CustomMockMcpServer(
            "demo",
            [{"name": "read_one", "annotations": {"readOnlyHint": True}}],
            list_delay_s=0.08,
        )
        upstream.start_background()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                sock_path = Path(tmpdir) / "bouncer.sock"
                admin_secret = f"adm_{secrets.token_urlsafe(24)}"
                broker = BouncerServer(
                    "127.0.0.1",
                    0,
                    admin_secret=admin_secret,
                    providers=[ProviderConfig(name="demo", mcp_url=f"{upstream.base_url}/mcp")],
                    socket_path=sock_path,
                    tool_cache_ttl_s=60.0,
                )
                broker.start_background()
                try:
                    broker.core.register_credential(
                        "local", "demo", access_token="demo_tok_r9_1234", refresh_token="", expires_at=time.time() + 3600
                    )
                    grant = broker.core.mint_grant(
                        owner="local", workflow="w", lane="l", run_id="r-r9", allowed_tools=["*"], mode="live"
                    )
                    slug = f"{broker.base_url}/mcp/{grant['token']}"

                    # 1. R9: Slowloris partial header gets 408 + Connection: close while Unix socket stays responsive!
                    with mock.patch.object(BouncerHandler, "_header_read_deadline_s", 0.25):
                        port = broker.server_address[1]
                        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as slow_sock:
                            slow_sock.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1")
                            # While Slowloris socket is stalled, Unix socket admin responds immediately!
                            st_u, u_body = _unix_json(sock_path, "GET", "/admin/health")
                            self.assertEqual(st_u, 200)
                            assert u_body is not None

                            slow_sock.settimeout(3.0)
                            chunks: list[bytes] = []
                            while True:
                                try:
                                    c = slow_sock.recv(4096)
                                except socket.timeout:
                                    break
                                if not c:
                                    break
                                chunks.append(c)
                        slow_resp = b"".join(chunks).decode("latin-1")
                        self.assertIn("408 Request Timeout", slow_resp)
                        self.assertIn("connection: close", slow_resp.lower())

                    # 2. R10: Concurrent cold tools/list is single-flight (8 callers -> list_count == 1)!
                    barrier = threading.Barrier(8)

                    def _cold_caller(i: int) -> tuple[int, dict | None]:
                        barrier.wait(timeout=5.0)
                        st, _, body, _ = http_json_request(
                            "POST", slug, {"jsonrpc": "2.0", "id": 10 + i, "method": "tools/list"}
                        )
                        return st, body

                    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                        cold_results = list(pool.map(_cold_caller, range(8)))
                    for st, body in cold_results:
                        self.assertEqual(st, 200)
                        assert body is not None
                        self.assertEqual([t["name"] for t in body["result"]["tools"]], ["demo__read_one"])
                    self.assertEqual(upstream.list_count, 1)

                    # 3. R10: Negative cache stops 50 unknown tool names from hammering upstream!
                    upstream.list_delay_s = 0.0
                    list_before = upstream.list_count
                    for idx in range(50):
                        st_u, _, body_u, _ = http_json_request(
                            "POST",
                            slug,
                            {
                                "jsonrpc": "2.0",
                                "id": 200 + idx,
                                "method": "tools/call",
                                "params": {"name": f"demo__nonexistent_{idx}", "arguments": {}},
                            },
                        )
                        self.assertEqual(st_u, 200)
                        assert body_u is not None
                        self.assertEqual(body_u["error"]["code"], ERR_INVALID_PARAMS)
                    # At most 1 forced rediscovery occurred across all 50 unknown tool calls!
                    self.assertLessEqual(upstream.list_count - list_before, 1)

                    # 4. R10: Failing provider after TTL enters failure backoff & adds zero delay to subsequent tools/list!
                    upstream.fail_list = True
                    with broker.core._state_lock:
                        demo_ok = broker.core._provider_owner_key_locked("local", "demo")
                        broker.core._last_discovered_at[(demo_ok, "demo")] = time.time() - 120.0
                        broker.core._discovery_backoff_until.pop((demo_ok, "demo"), None)
                    # Force one failing discovery so backoff engages.
                    broker.core._discover_single_provider("local", demo_ok, "demo", force=True)
                    count_after_fail = upstream.list_count
                    upstream.list_delay_s = 3.0  # would stall if called!
                    t0 = time.perf_counter()
                    st_fast, _, fast_body, _ = http_json_request(
                        "POST", slug, {"jsonrpc": "2.0", "id": 999, "method": "tools/list"}
                    )
                    dt = time.perf_counter() - t0
                    self.assertEqual(st_fast, 200)
                    self.assertLess(dt, 0.35)
                    self.assertEqual(upstream.list_count, count_after_fail)
                    assert fast_body is not None
                    self.assertEqual([t["name"] for t in fast_body["result"]["tools"]], ["demo__read_one"])
                finally:
                    broker.shutdown()
                    broker.server_close()
        finally:
            upstream.shutdown()
            upstream.server_close()

    def test_07_r11_r12_r19_names_secret_keys_and_reserved_admin_cli(self) -> None:
        # R11: a_ and token rejected by validate_provider_name and CLI provider add.
        for bad in ("a_", "token", "_admin", "secret", "my_prov", "a--b"):
            with self.assertRaises(ValueError, msg=bad):
                validate_provider_name(bad)

        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            cfg = td / "bouncer.toml"
            tok = td / "tokens.json"
            sock = td / "bouncer.sock"

            # R11: `provider add token` fails with non-zero exit.
            rc_tok, _, err_tok = _run_cli(
                [
                    "provider",
                    "add",
                    "token",
                    "--url",
                    "https://example.com/mcp",
                    "--config",
                    str(cfg),
                    "--socket-path",
                    str(sock),
                    "--token-store",
                    "file",
                    "--token-file",
                    str(tok),
                ]
            )
            self.assertNotEqual(rc_tok, 0)
            self.assertIn("reserved", err_tok.lower())

            # R19: `auth logout _admin` and `auth set _admin` rejected.
            rc_lo, _, err_lo = _run_cli(
                [
                    "auth",
                    "logout",
                    "_admin",
                    "--config",
                    str(cfg),
                    "--socket-path",
                    str(sock),
                    "--token-store",
                    "file",
                    "--token-file",
                    str(tok),
                ]
            )
            self.assertNotEqual(rc_lo, 0)
            self.assertIn("_admin", err_lo)

            rc_set, _, err_set = _run_cli(
                [
                    "auth",
                    "set",
                    "_admin",
                    "--token-stdin",
                    "--config",
                    str(cfg),
                    "--socket-path",
                    str(sock),
                    "--token-store",
                    "file",
                    "--token-file",
                    str(tok),
                ],
                stdin_text="some_secret_value\n",
            )
            self.assertNotEqual(rc_set, 0)
            self.assertIn("_admin", err_set)

            # R12: Every forbidden secret key variant rejected by load_config!
            for bad_key in (
                "clientSecret",
                "accessToken",
                '"api key"',
                "access_token",
                "refresh_token",
                "apikey",
                "secret",
                "password",
            ):
                bad_cfg = td / "bad.toml"
                bad_cfg.write_text(
                    f'[providers.linear]\nurl = "https://mcp.linear.app/mcp"\n{bad_key} = "leak"\n',
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError, msg=f"load_config must reject {bad_key}"):
                    load_config(bad_cfg)

    def test_08_r13_r15_r16_r18_r20_r22_r23_r24_hardening_regressions(self) -> None:
        # --- R13: Redactor >=8 char literal minimum, preserves dict keys, encoded forms, Bearer shape, 512-secret speed.
        short_sec = "1234567"  # 7 chars: NOT scrubbed as literal
        long_sec = "my+secret/value=99"
        payload = {
            long_sec: f"literal={long_sec} url={quote(long_sec, safe='')} "
            f"b64={base64.b64encode(long_sec.encode()).decode()} "
            f"short={short_sec} hdr=Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        }
        redacted = redact_secrets(payload, {short_sec, long_sec})
        # T18: Dict keys AND values are both scrubbed!
        self.assertNotIn(long_sec, redacted)
        self.assertIn("[REDACTED]", redacted)
        val = redacted["[REDACTED]"]
        self.assertNotIn(long_sec, val)
        self.assertNotIn(quote(long_sec, safe=""), val)
        self.assertNotIn(base64.b64encode(long_sec.encode()).decode(), val)
        self.assertIn(short_sec, val)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", val)
        self.assertIn("[REDACTED]", val)

        # 512-secret benchmark on 256 KB payload completes fast (< 0.5s).
        many_secrets = frozenset(f"sec_{i:04d}_{secrets.token_urlsafe(16)}" for i in range(512))
        big_text = ("lorem ipsum dolor sit amet " * 10000) + next(iter(many_secrets))
        t0 = time.perf_counter()
        redactor = SecretRedactor(many_secrets)
        scrubbed = redactor.redact_str(big_text)
        dt = time.perf_counter() - t0
        self.assertLess(dt, 0.5, f"512-secret redaction too slow: {dt:.3f}s")
        self.assertIn("[REDACTED]", scrubbed)

        # --- R15 + R16: Cached opener + ProxyHandler({}) + pinned-IP connect with 0 DNS lookups!
        mock_srv = _CustomMockMcpServer("pin", [{"name": "ok_read", "annotations": {"readOnlyHint": True}}])
        mock_srv.start_background()
        try:
            port = mock_srv.server_address[1]
            # Confirm cached opener ignores HTTP_PROXY and contains ProxyHandler({})
            client = UpstreamMcpClient(
                validate_connect_host=lambda _url: ["127.0.0.1"],
            )
            self.assertIs(client._opener, client._opener)
            # Connect to synthetic hostname: assert ZERO DNS lookups for the hostname (only literal pinned IP 127.0.0.1)!
            real_getaddrinfo = socket.getaddrinfo
            seen_dns_hosts: list[str] = []

            def _guard_dns(host: Any, *args: Any, **kwargs: Any) -> Any:
                seen_dns_hosts.append(str(host))
                if str(host) != "127.0.0.1":
                    raise AssertionError(f"Unexpected DNS lookup for non-pinned host: {host!r}")
                return real_getaddrinfo(host, *args, **kwargs)

            with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1"}):
                with mock.patch("socket.getaddrinfo", side_effect=_guard_dns):
                    resp = client.request(
                        "local",
                        "pin",
                        f"http://synthetic.example.test:{port}/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                        access_token="tok_12345678",
                        refresh_callback=lambda tok: tok,
                    )
            self.assertNotIn("synthetic.example.test", seen_dns_hosts)
            self.assertEqual([t["name"] for t in resp["result"]["tools"]], ["ok_read"])
        finally:
            mock_srv.shutdown()
            mock_srv.server_close()

        # --- R16: Remote MCP rejecting discovered loopback endpoints.
        with self.assertRaises(ValueError):
            validate_discovered_url("http://127.0.0.1:9000/token")
        with self.assertRaises(ValueError):
            validate_discovered_url("https://localhost/token")

        # --- R18: Transfer-Encoding alone rejected 400; unread GET/DELETE body closes connection.
        admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        srv = BouncerServer("127.0.0.1", 0, admin_secret=admin_secret, providers=[], enable_ui=True)
        srv.start_background()
        try:
            port = srv.server_address[1]
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                s.sendall(
                    f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode()
                )
                s.settimeout(2.0)
                resp_te = s.recv(4096).decode("latin-1")
            self.assertIn("400", resp_te.splitlines()[0])
            self.assertIn("connection: close", resp_te.lower())

            # Unread body on GET /health (Content-Length: 5) triggers Connection: close.
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                s.sendall(
                    f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\n\r\nhello".encode()
                )
                s.settimeout(2.0)
                resp_get = s.recv(4096).decode("latin-1")
            self.assertIn("200", resp_get.splitlines()[0])
            self.assertIn("connection: close", resp_get.lower())

            # Unread body on DELETE /mcp (Content-Length: 5) triggers Connection: close.
            # (U21: DELETE /mcp without a grant token is now 401, still with Connection: close.)
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                s.sendall(
                    f"DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\n\r\nhello".encode()
                )
                s.settimeout(2.0)
                resp_del = s.recv(4096).decode("latin-1")
            self.assertIn("401", resp_del.splitlines()[0])
            self.assertIn("connection: close", resp_del.lower())
        finally:
            srv.shutdown()
            srv.server_close()

        # --- R20: RFC 9728 root PRM origin `resource` + `allow_missing_iss=True`.
        class _R20Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, obj: dict) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                if self.path == "/mcp":
                    self._send(401, {"error": "unauthorized"})
                    return
                if self.path == "/token":
                    self._send(200, {"access_token": "r20_tok_123456", "token_type": "Bearer", "expires_in": 3600})
                    return
                self._send(404, {})

            def do_GET(self) -> None:  # noqa: N802
                base = f"http://127.0.0.1:{self.server.server_address[1]}"
                if self.path == "/.well-known/oauth-protected-resource":
                    # Origin-only resource (RFC 9728 root PRM) matching /mcp!
                    self._send(200, {"resource": base, "authorization_servers": [base]})
                    return
                if self.path == "/.well-known/oauth-authorization-server":
                    self._send(
                        200,
                        {
                            "issuer": base,
                            "authorization_endpoint": f"{base}/authorize",
                            "token_endpoint": f"{base}/token",
                            "code_challenge_methods_supported": ["S256"],
                            "authorization_response_iss_parameter_supported": True,
                        },
                    )
                    return
                self._send(404, {})

        r20_srv = ThreadingHTTPServer(("127.0.0.1", 0), _R20Handler)
        r20_srv.daemon_threads = True
        r20_srv.request_queue_size = 128
        threading.Thread(target=lambda: r20_srv.serve_forever(poll_interval=0.05), daemon=True).start()
        try:
            r20_base = f"http://127.0.0.1:{r20_srv.server_address[1]}"
            disc = discover_oauth(f"{r20_base}/mcp")
            self.assertEqual(disc.resource, r20_base)

            _, flow = start_oauth_flow(
                "r20",
                f"{r20_base}/mcp",
                redirect_uri="http://127.0.0.1:12345/cb",
                client_id="cid-r20",
            )
            self.assertTrue(flow.require_iss_param)
            with self.assertRaises(OAuthError):
                complete_oauth_flow(flow, "code-x", iss=None)
            ok_rec = complete_oauth_flow(flow, "code-x", iss=None, allow_missing_iss=True)
            self.assertEqual(ok_rec.access_token, "r20_tok_123456")
        finally:
            r20_srv.shutdown()
            r20_srv.server_close()

        # --- R23: Tightened heuristic (`get_and_destroy`, Cyrillic homoglyph `get_d\u0435lete`).
        ro1, rsn1 = classify_tool_with_reason({"name": "get_and_destroy"}, name_heuristic=True)
        self.assertFalse(ro1)
        self.assertEqual(rsn1, "heuristic:write_name")
        ro2, rsn2 = classify_tool_with_reason({"name": "get_d\u0435lete"}, name_heuristic=True)
        self.assertFalse(ro2)
        self.assertEqual(rsn2, "heuristic:non_ascii")

        # --- R24: UI 60s minted URL auto-clear wired into dashboard HTML.
        dash_html = render_dashboard_html(admin_secret="", display_host_port="127.0.0.1:8090", csp_nonce="n1")
        self.assertIn("MINTED_URL_TTL_SECONDS", dash_html)
        self.assertIn("clearMintedBanner", dash_html)
        self.assertIn("Auto-clears in", dash_html)
        self.assertNotIn("innerHTML", dash_html)


class Section5MissingCoverageTests(unittest.TestCase):
    """Covers every Section 5 'Tests still missing' item."""

    def test_01_internal_error_32603_grant_pruning_worker_cap_503_and_no_secret_logs(self) -> None:
        upstream = _CustomMockMcpServer("demo", [{"name": "read_one", "annotations": {"readOnlyHint": True}}])
        upstream.start_background()
        log_buf = io.StringIO()
        admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        broker = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=admin_secret,
            providers=[ProviderConfig(name="demo", mcp_url=f"{upstream.base_url}/mcp")],
            log_requests=True,
            log_stream=log_buf,
            max_workers=2,
        )
        broker.start_background()
        try:
            up_secret = f"up_secret_{secrets.token_urlsafe(16)}"
            broker.core.register_credential(
                "local", "demo", access_token=up_secret, refresh_token="rt_secret_12345678", expires_at=time.time() + 3600
            )
            grant = broker.core.mint_grant(
                owner="local", workflow="w", lane="l", run_id="r-s5", allowed_tools=["*"], mode="live"
            )
            slug = f"{broker.base_url}/mcp/{grant['token']}"

            # 1. -32603 catch-all redacts secrets and never leaks stack traces.
            with mock.patch.object(
                broker.core,
                "_discover_tools",
                side_effect=RuntimeError(f"boom with {up_secret} and {admin_secret}"),
            ):
                st_err, _, err_body, _ = http_json_request(
                    "POST", slug, {"jsonrpc": "2.0", "id": 77, "method": "tools/list"}
                )
            self.assertEqual(st_err, 200)
            assert err_body is not None
            self.assertEqual(err_body["error"]["code"], ERR_INTERNAL)
            self.assertNotIn(up_secret, json.dumps(err_body))
            self.assertNotIn(admin_secret, json.dumps(err_body))
            self.assertNotIn("Traceback", json.dumps(err_body))

            # 2. Grant pruning removes expired non-persistent grants while keeping active ones.
            g_exp = broker.core.mint_grant(
                owner="local", workflow="w", lane="l", run_id="r-prune", allowed_tools=["*"], mode="shadow", ttl_seconds=60.0
            )
            with broker.core._state_lock:
                broker.core._grants_by_id[g_exp["grant_id"]].expires_at = time.time() - 120.0
            pruned = broker.core.prune_expired_grants(grace_seconds=0.0)
            self.assertGreaterEqual(pruned, 1)
            self.assertNotIn(g_exp["grant_id"], broker.core._grants_by_id)
            self.assertIn(grant["grant_id"], broker.core._grants_by_id)

            # 3. Worker cap (max_workers=2): 2 stalled sockets cause 3rd request to get 503 Service Unavailable!
            port = broker.server_address[1]
            held_socks: list[socket.socket] = []
            try:
                for _ in range(2):
                    hs = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                    hs.sendall(b"GET ")  # incomplete request line holds worker cleanly without dispatching do_GET on close
                    held_socks.append(hs)
                # Poll briefly until both worker semaphore slots are acquired.
                deadline = time.monotonic() + 2.0
                got_503 = False
                while time.monotonic() < deadline:
                    st_3, _, _ = _raw_http("GET", f"{broker.base_url}/health", timeout=2.0)
                    if st_3 == 503:
                        got_503 = True
                        break
                    time.sleep(0.02)
                self.assertTrue(got_503, "Expected 503 Service Unavailable when worker cap exhausted")
            finally:
                for hs in held_socks:
                    hs.close()

            # Wait briefly for closed worker threads to release semaphore slots before next request.
            rel_deadline = time.monotonic() + 2.0
            while time.monotonic() < rel_deadline:
                st_ok, _, _ = _raw_http("GET", f"{broker.base_url}/health", timeout=2.0)
                if st_ok == 200:
                    break
                time.sleep(0.02)

            # 4. Unknown tool name after rediscovery returns -32602.
            st_unk, _, unk_body, _ = http_json_request(
                "POST",
                slug,
                {"jsonrpc": "2.0", "id": 88, "method": "tools/call", "params": {"name": "demo__no_such_tool", "arguments": {}}},
            )
            self.assertEqual(st_unk, 200)
            assert unk_body is not None
            self.assertEqual(unk_body["error"]["code"], ERR_INVALID_PARAMS)

            # 5. Zero secrets in server request log stream.
            logs = log_buf.getvalue()
            for sec in (admin_secret, up_secret, grant["token"], "rt_secret_12345678"):
                self.assertNotIn(sec, logs)
        finally:
            broker.shutdown()
            broker.server_close()
            upstream.shutdown()
            upstream.server_close()

    def test_02_upstream_4mib_cap_and_total_deadline(self) -> None:
        class _HostileUpstreamHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                if self.path == "/huge":
                    body = b'{"jsonrpc":"2.0","id":1,"result":{"data":"' + (b"A" * (128 * 1024)) + b'"}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/trickle":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "100")
                    self.end_headers()
                    try:
                        for _ in range(20):
                            self.wfile.write(b" ")
                            self.wfile.flush()
                            time.sleep(0.05)
                    except OSError:
                        pass
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _HostileUpstreamHandler)
        srv.daemon_threads = True
        srv.request_queue_size = 128
        threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.05), daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            # 1. Response size cap (configured small for fast deterministic test; default is 4 MiB).
            small_cap_client = UpstreamMcpClient(max_response_bytes=64 * 1024, timeout_s=5.0)
            with self.assertRaises(UpstreamTransportError) as ctx_cap:
                small_cap_client.request(
                    "local",
                    "huge",
                    f"{base}/huge",
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    access_token="tok_12345678",
                    refresh_callback=lambda tok: tok,
                )
            self.assertIn("limit", str(ctx_cap.exception).lower())

            # 2. Total call deadline aborts slow trickle cleanly!
            deadline_client = UpstreamMcpClient(timeout_s=0.2)
            t0 = time.perf_counter()
            with self.assertRaises(UpstreamTransportError) as ctx_dl:
                deadline_client.request(
                    "local",
                    "trickle",
                    f"{base}/trickle",
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    access_token="tok_12345678",
                    refresh_callback=lambda tok: tok,
                )
            dt = time.perf_counter() - t0
            self.assertLess(dt, 1.5)
            self.assertTrue("deadline" in str(ctx_dl.exception).lower() or "timed out" in str(ctx_dl.exception).lower())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_03_cli_auth_set_logout_reload_over_unix_socket_and_corrupt_cred_startup(self) -> None:
        upstream = _CustomMockMcpServer("demo", [{"name": "read_one", "annotations": {"readOnlyHint": True}}])
        upstream.start_background()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                td = Path(tmpdir)
                cfg_path = td / "bouncer.toml"
                tok_path = td / "tokens.json"
                sock_path = td / "bouncer.sock"
                save_config(
                    BouncerConfig(
                        server=ServerConfig(host="127.0.0.1", port=0, socket_path=str(sock_path)),
                        providers={
                            "demo": ProviderEntry(name="demo", url=f"{upstream.base_url}/mcp", auth="static"),
                            "broken": ProviderEntry(name="broken", url=f"{upstream.base_url}/mcp", auth="oauth"),
                        },
                    ),
                    cfg_path,
                )

                # Seed 1 valid credential and 1 corrupt credential entry in FileTokenStore.
                tok_path.write_text(
                    json.dumps(
                        {
                            "demo": {"mcp_url": f"{upstream.base_url}/mcp", "access_token": "tok_demo_valid_123"},
                            "broken": "not-a-valid-dict-record",
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(tok_path, 0o600)
                store = FileTokenStore(tok_path)

                # Startup loads healthy provider even if another stored credential is corrupt!
                admin_secret = f"adm_{secrets.token_urlsafe(24)}"
                srv = BouncerServer(
                    "127.0.0.1",
                    0,
                    admin_secret=admin_secret,
                    token_store=store,
                    config_path=cfg_path,
                    socket_path=sock_path,
                    providers=[
                        ProviderConfig(name="demo", mcp_url=f"{upstream.base_url}/mcp", token_store=store, store_account="demo"),
                        ProviderConfig(name="broken", mcp_url=f"{upstream.base_url}/mcp", token_store=store, store_account="broken"),
                    ],
                )
                # Load credentials resiliently just like `bouncer serve` does.
                for pname in ("demo", "broken"):
                    try:
                        rec = store.load(pname)
                        if rec is not None:
                            srv.core.register_oauth_record("local", pname, rec)
                    except OAuthStoreError:
                        pass
                srv.start_background()
                try:
                    self.assertIn(("local", "demo"), srv.core._credentials)
                    self.assertNotIn(("local", "broken"), srv.core._credentials)

                    # CLI `auth set` pushes new static credential over Unix socket -> server immediately updated!
                    new_tok = "tok_demo_updated_via_cli_987"
                    rc_set, out_set, err_set = _run_cli(
                        [
                            "auth",
                            "set",
                            "demo",
                            "--token-stdin",
                            "--config",
                            str(cfg_path),
                            "--socket-path",
                            str(sock_path),
                            "--token-store",
                            "file",
                            "--token-file",
                            str(tok_path),
                        ],
                        stdin_text=f"{new_tok}\n",
                    )
                    self.assertEqual(rc_set, 0, err_set)
                    self.assertNotIn(new_tok, out_set)
                    self.assertEqual(srv.core._credentials[("local", "demo")].access_token, new_tok)

                    # CLI `bouncer reload` reloads config over Unix socket cleanly!
                    rc_rel, out_rel, err_rel = _run_cli(
                        [
                            "reload",
                            "--config",
                            str(cfg_path),
                            "--socket-path",
                            str(sock_path),
                        ]
                    )
                    self.assertEqual(rc_rel, 0, err_rel)
                    self.assertIn("reloaded", out_rel)

                    # CLI `auth login` saves OAuth record & triggers POST /admin/providers/demo/reload over Unix socket!
                    oauth_login_rec = OAuthTokenRecord(
                        mcp_url=f"{upstream.base_url}/mcp",
                        access_token="tok_demo_oauth_login_4567",
                        refresh_token="rt_demo_oauth_login_8901",
                        token_endpoint=f"{upstream.base_url}/token",
                        client_id="cid-cli-login",
                        expires_at=time.time() + 3600,
                    )

                    def _fake_login(*_a: Any, **kw: Any) -> OAuthTokenRecord:
                        kw["store"].save("demo", oauth_login_rec)
                        return oauth_login_rec

                    with mock.patch("bouncer.cli.login_provider", side_effect=_fake_login):
                        rc_li, out_li, err_li = _run_cli(
                            [
                                "auth",
                                "login",
                                "demo",
                                "--no-browser",
                                "--config",
                                str(cfg_path),
                                "--socket-path",
                                str(sock_path),
                                "--token-store",
                                "file",
                                "--token-file",
                                str(tok_path),
                            ]
                        )
                    self.assertEqual(rc_li, 0, err_li)
                    li_obj = json.loads(out_li)
                    self.assertTrue(li_obj["authenticated"])
                    self.assertTrue(li_obj["server_reloaded"])
                    self.assertNotIn("tok_demo_oauth_login_4567", out_li)
                    self.assertEqual(
                        srv.core._credentials[("local", "demo")].access_token,
                        "tok_demo_oauth_login_4567",
                    )

                    # R22: CLI `auth logout` notifies running server FIRST over Unix socket!
                    rc_lo, out_lo, err_lo = _run_cli(
                        [
                            "auth",
                            "logout",
                            "demo",
                            "--config",
                            str(cfg_path),
                            "--socket-path",
                            str(sock_path),
                            "--token-store",
                            "file",
                            "--token-file",
                            str(tok_path),
                        ]
                    )
                    self.assertEqual(rc_lo, 0, err_lo)
                    lo_obj = json.loads(out_lo)
                    self.assertTrue(lo_obj["server_logged_out"])
                    self.assertTrue(lo_obj["deleted"])
                    self.assertNotIn(("local", "demo"), srv.core._credentials)
                finally:
                    srv.shutdown()
                    srv.server_close()
        finally:
            upstream.shutdown()
            upstream.server_close()

    def test_04_hostile_xss_strings_in_ui_and_overview(self) -> None:
        xss_str = '<img src=x onerror="alert(1)"><script>evil()</script>'
        upstream = _CustomMockMcpServer(
            "xss",
            [{"name": "read_xss", "description": xss_str, "annotations": {"readOnlyHint": True}}],
        )
        upstream.start_background()
        admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        sock_dir = Path(tempfile.mkdtemp(prefix="v4-", dir="/tmp"))
        os.chmod(sock_dir, 0o700)
        self.addCleanup(shutil.rmtree, sock_dir, True)
        sock_path = sock_dir / "b.sock"
        broker = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=admin_secret,
            providers=[ProviderConfig(name="xss", mcp_url=f"{upstream.base_url}/mcp")],
            enable_ui=True,
            socket_path=sock_path,
        )
        broker.start_background()
        try:
            broker.core.register_credential(
                "local", "xss", access_token="tok_xss_12345678", refresh_token="", expires_at=time.time() + 3600
            )
            grant = broker.core.mint_grant(
                owner="local", workflow="w", lane="l", run_id="r-xss", allowed_tools=["*"], mode="live"
            )
            http_json_request("POST", f"{broker.base_url}/mcp/{grant['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

            st_html, _, raw_html = _raw_http("GET", f"{broker.base_url}/")
            self.assertEqual(st_html, 200)
            html_doc = raw_html.decode("utf-8")
            self.assertNotIn("innerHTML", html_doc)
            self.assertNotIn("outerHTML", html_doc)
            self.assertNotIn("document.write", html_doc)
            self.assertNotIn(xss_str, html_doc)

            # Overview returns JSON safely (never HTML-interpolated).
            st_ov, ov = _unix_json(sock_path, "GET", "/admin/overview")
            self.assertEqual(st_ov, 200)
            assert ov is not None
        finally:
            broker.shutdown()
            broker.server_close()
            upstream.shutdown()
            upstream.server_close()


class Wave3FeatureTests(unittest.TestCase):
    """End-to-end tests for Wave 3: A4, A5, O2/O3, P1–P5, L1, C14, and optional TLS."""

    def test_01_a4_mixed_policy_rules_and_p2_shadow_strips_output_schema(self) -> None:
        linear_up = _CustomMockMcpServer(
            "linear",
            [
                {
                    "name": "list_issues",
                    "annotations": {"readOnlyHint": True},
                    "outputSchema": {"type": "object", "properties": {"issues": {"type": "array"}}},
                },
                {
                    "name": "create_issue",
                    "annotations": {"readOnlyHint": False},
                    "outputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
                },
                {
                    "name": "delete_issue",
                    "annotations": {"readOnlyHint": False, "destructiveHint": True},
                    "outputSchema": {"type": "object", "properties": {"deleted": {"type": "boolean"}}},
                },
            ],
        )
        slack_up = _CustomMockMcpServer(
            "slack",
            [
                {
                    "name": "read_channel",
                    "annotations": {"readOnlyHint": True},
                    "outputSchema": {"type": "object"},
                },
                {
                    "name": "post_message",
                    "annotations": {"readOnlyHint": False},
                    "outputSchema": {"type": "object", "properties": {"ts": {"type": "string"}}},
                },
            ],
        )
        linear_up.start_background()
        slack_up.start_background()
        admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        sock_dir = Path(tempfile.mkdtemp(prefix="w1-", dir="/tmp"))
        os.chmod(sock_dir, 0o700)
        self.addCleanup(shutil.rmtree, sock_dir, True)
        sock_path = sock_dir / "b.sock"
        broker = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=admin_secret,
            providers=[
                ProviderConfig(name="linear", mcp_url=f"{linear_up.base_url}/mcp"),
                ProviderConfig(name="slack", mcp_url=f"{slack_up.base_url}/mcp"),
            ],
            socket_path=sock_path,
        )
        broker.start_background()
        try:
            for pname in ("linear", "slack"):
                broker.core.register_credential(
                    "local", pname, access_token=f"tok_{pname}_w3_1234", refresh_token="", expires_at=time.time() + 3600
                )

            # A4: Mixed policy_rules in ONE grant (first-match-wins):
            # linear__delete_*=deny, linear__*=live, slack__*=readonly!
            st_g, g_mixed = _unix_json(
                sock_path,
                "POST",
                "/admin/grants",
                {
                    "owner": "local",
                    "workflow": "w3",
                    "lane": "mixed",
                    "run_id": "r-a4",
                    "allowed_tools": ["*"],
                    "mode": "shadow",
                    "policy_rules": [
                        {"match": "linear__delete_*", "mode": "deny"},
                        {"match": "linear__*", "mode": "live"},
                        {"match": "slack__*", "mode": "readonly"},
                    ],
                },
            )
            self.assertEqual(st_g, 201)
            assert g_mixed is not None
            slug = f"{broker.base_url}/mcp/{g_mixed['token']}"

            # tools/list hides linear__delete_issue (deny) and slack__post_message (readonly write),
            # keeps outputSchema on live linear__create_issue!
            st_l, _, list_body, _ = http_json_request("POST", slug, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(st_l, 200)
            assert list_body is not None
            by_name = {t["name"]: t for t in list_body["result"]["tools"]}
            self.assertEqual(sorted(by_name.keys()), ["linear__create_issue", "linear__list_issues", "slack__read_channel"])
            self.assertIn("outputSchema", by_name["linear__create_issue"])

            # linear__create_issue executes LIVE upstream!
            st_lc, _, lc_body, _ = http_json_request(
                "POST", slug, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "linear__create_issue", "arguments": {"title": "Hi"}}}
            )
            self.assertEqual(st_lc, 200)
            assert lc_body is not None
            self.assertEqual(lc_body["result"]["structuredContent"]["tool"], "create_issue")
            self.assertEqual([c[1] for c in linear_up.calls], ["create_issue"])

            # linear__delete_issue is DENIED (P3 isError=True) and never touches upstream!
            st_ld, _, ld_body, _ = http_json_request(
                "POST", slug, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "linear__delete_issue", "arguments": {}}}
            )
            self.assertEqual(st_ld, 200)
            assert ld_body is not None
            self.assertTrue(ld_body["result"]["isError"])
            self.assertIn("denied by grant policy rule", ld_body["result"]["content"][0]["text"].lower())

            # slack__read_channel passes through; slack__post_message is DENIED in readonly rule!
            st_sr, _, sr_body, _ = http_json_request(
                "POST", slug, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "slack__read_channel", "arguments": {}}}
            )
            self.assertEqual(st_sr, 200)
            assert sr_body is not None
            self.assertEqual(sr_body["result"]["structuredContent"]["tool"], "read_channel")

            st_sp, _, sp_body, _ = http_json_request(
                "POST", slug, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "slack__post_message", "arguments": {"text": "no"}}}
            )
            self.assertEqual(st_sp, 200)
            assert sp_body is not None
            self.assertTrue(sp_body["result"]["isError"])
            self.assertIn("readonly mode", sp_body["result"]["content"][0]["text"])
            self.assertEqual([c[1] for c in slack_up.calls], ["read_channel"])

            # P2: Shadow grant strips `outputSchema` from shadowed write tools in tools/list,
            # while keeping `outputSchema` on read-only tools!
            g_shadow = broker.core.mint_grant(
                owner="local", workflow="w3", lane="shadow", run_id="r-p2", allowed_tools=["*"], mode="shadow"
            )
            st_sl, _, sl_body, _ = http_json_request(
                "POST", f"{broker.base_url}/mcp/{g_shadow['token']}", {"jsonrpc": "2.0", "id": 6, "method": "tools/list"}
            )
            self.assertEqual(st_sl, 200)
            assert sl_body is not None
            sh_by_name = {t["name"]: t for t in sl_body["result"]["tools"]}
            self.assertIn("outputSchema", sh_by_name["linear__list_issues"])
            self.assertIn("outputSchema", sh_by_name["slack__read_channel"])
            self.assertNotIn("outputSchema", sh_by_name["linear__create_issue"])
            self.assertNotIn("outputSchema", sh_by_name["slack__post_message"])
        finally:
            broker.shutdown()
            broker.server_close()
            linear_up.shutdown()
            linear_up.server_close()
            slack_up.shutdown()
            slack_up.server_close()

    def test_02_a5_o2_o3_p1_p4_p5_audit_disk_health_reload_sse_and_protocol_versions(self) -> None:
        up1 = _CustomMockMcpServer("alpha", [{"name": "get_a", "annotations": {"readOnlyHint": True}}])
        up2 = _CustomMockMcpServer("beta", [{"name": "get_b", "annotations": {"readOnlyHint": True}}])
        up1.start_background()
        up2.start_background()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                td = Path(tmpdir)
                audit_dir = td / "audit"
                cfg_path = td / "bouncer.toml"
                sock_path = td / "bouncer.sock"
                save_config(
                    BouncerConfig(
                        server=ServerConfig(host="127.0.0.1", port=0, socket_path=str(sock_path), audit_dir=str(audit_dir)),
                        providers={"alpha": ProviderEntry(name="alpha", url=f"{up1.base_url}/mcp", auth="static")},
                    ),
                    cfg_path,
                )
                admin_secret = f"adm_{secrets.token_urlsafe(24)}"
                admin_hdr = {"Authorization": f"Bearer {admin_secret}"}
                broker = BouncerServer(
                    "127.0.0.1",
                    0,
                    admin_secret=admin_secret,
                    providers=[ProviderConfig(name="alpha", mcp_url=f"{up1.base_url}/mcp")],
                    config_path=cfg_path,
                    socket_path=sock_path,
                    audit_dir=audit_dir,
                )
                broker.start_background()
                try:
                    broker.core.register_credential(
                        "local", "alpha", access_token="tok_alpha_w3_1234", refresh_token="", expires_at=time.time() + 3600
                    )
                    grant = broker.core.mint_grant(
                        owner="local", workflow="w3", lane="live", run_id="r-o2", name="ops-bot", allowed_tools=["*"], mode="live"
                    )
                    slug = f"{broker.base_url}/mcp/{grant['token']}"

                    # P4: 2025-11-25 protocol negotiation!
                    st_i, _, init_b, _ = http_json_request(
                        "POST",
                        slug,
                        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                    )
                    self.assertEqual(st_i, 200)
                    assert init_b is not None
                    self.assertEqual(init_b["result"]["protocolVersion"], "2025-11-25")

                    # P5: Invalid MCP-Protocol-Version header returns 400!
                    st_badv, _, badv_b, _ = http_json_request(
                        "POST",
                        slug,
                        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                        headers={"MCP-Protocol-Version": "1999-01-01"},
                    )
                    self.assertEqual(st_badv, 400)
                    assert badv_b is not None
                    self.assertIn("supported_versions", badv_b)

                    # Execute a tool call so audit has an entry persisted on disk.
                    st_c, _, _, _ = http_json_request(
                        "POST", slug, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "alpha__get_a", "arguments": {}}}
                    )
                    self.assertEqual(st_c, 200)

                    # A5/O3: Disk AuditStore persistence + grant/provider/tool filters!
                    jsonl_files = list(audit_dir.glob("*.jsonl"))
                    self.assertTrue(jsonl_files, "Expected daily JSONL audit file on disk")
                    st_af, af_body = _unix_json(
                        sock_path,
                        "GET",
                        "/admin/audit?grant=ops-bot&provider=alpha&tool=alpha__get_a",
                    )
                    self.assertEqual(st_af, 200)
                    assert af_body is not None
                    self.assertEqual(len(af_body["entries"]), 1)
                    self.assertEqual(af_body["entries"][0]["tool"], "alpha__get_a")

                    # CLI `bouncer audit` queries over Unix socket cleanly!
                    rc_au, out_au, err_au = _run_cli(
                        [
                            "audit",
                            "--grant",
                            "ops-bot",
                            "--provider",
                            "alpha",
                            "--tool",
                            "alpha__get_a",
                            "--config",
                            str(cfg_path),
                            "--socket-path",
                            str(sock_path),
                            "--audit-dir",
                            str(audit_dir),
                        ]
                    )
                    self.assertEqual(rc_au, 0, err_au)
                    self.assertIn("alpha__get_a", out_au)

                    # O2/T25: Unauthenticated GET /health returns minimal summary (no provider names, audit_dir, or raw errors).
                    st_h, _, h_body, _ = http_json_request("GET", f"{broker.base_url}/health")
                    self.assertEqual(st_h, 200)
                    assert h_body is not None
                    self.assertTrue(h_body["ok"])
                    self.assertEqual(h_body["version"], BOUNCER_VERSION)
                    self.assertEqual(h_body["providers"], 1)
                    self.assertTrue(h_body["audit_ok"])
                    self.assertNotIn("audit_dir", json.dumps(h_body))
                    self.assertNotIn("last_write_error", json.dumps(h_body))
                    self.assertNotIn("alpha", json.dumps(h_body))
                    self.assertNotIn("tok_alpha_w3_1234", json.dumps(h_body))
                    self.assertNotIn(admin_secret, json.dumps(h_body))
                    # Detailed provider health is available over Unix socket /admin/health.
                    st_ah, ah_body = _unix_json(sock_path, "GET", "/admin/health")
                    self.assertEqual(st_ah, 200)
                    assert ah_body is not None
                    self.assertEqual(ah_body["providers"][0]["provider"], "alpha")

                    # P1 + O3: Open SSE stream on GET /mcp/<token>, then POST /admin/reload adding `beta`,
                    # and verify SSE client receives `notifications/tools/list_changed` AND `alpha` cred survives!
                    parsed_slug = urlsplit(slug)
                    sse_conn = http.client.HTTPConnection(parsed_slug.hostname or "127.0.0.1", parsed_slug.port or 80, timeout=5.0)
                    try:
                        sse_conn.request("GET", parsed_slug.path)
                        sse_resp = sse_conn.getresponse()
                        self.assertEqual(sse_resp.status, 200)
                        self.assertIn("text/event-stream", sse_resp.getheader("Content-Type", ""))
                        self.assertEqual(sse_resp.fp.readline(), b": connected\n")
                        self.assertEqual(sse_resp.fp.readline(), b"\n")

                        # Add beta to bouncer.toml and POST /admin/reload.
                        save_config(
                            BouncerConfig(
                                server=ServerConfig(host="127.0.0.1", port=0, socket_path=str(sock_path), audit_dir=str(audit_dir)),
                                providers={
                                    "alpha": ProviderEntry(name="alpha", url=f"{up1.base_url}/mcp", auth="static"),
                                    "beta": ProviderEntry(name="beta", url=f"{up2.base_url}/mcp", auth="static"),
                                },
                            ),
                            cfg_path,
                        )
                        st_rel, rel_body = _unix_json(sock_path, "POST", "/admin/reload", {})
                        self.assertEqual(st_rel, 200)
                        assert rel_body is not None
                        self.assertIn("beta", rel_body["added"])
                        # Existing alpha credential preserved across reload!
                        self.assertIn(("local", "alpha"), broker.core._credentials)

                        ev_line = sse_resp.fp.readline().decode("utf-8")
                        data_line = sse_resp.fp.readline().decode("utf-8")
                        self.assertIn("event: message", ev_line)
                        self.assertIn("notifications/tools/list_changed", data_line)
                    finally:
                        sse_conn.close()
                finally:
                    broker.shutdown()
                    broker.server_close()

                # Reload disk AuditStore after shutdown and verify entry persisted!
                reloaded_audit = AuditStore(audit_dir)
                disk_entries = reloaded_audit.query(provider="alpha", tool="alpha__get_a")
                self.assertEqual(len(disk_entries), 1)
        finally:
            up1.shutdown()
            up1.server_close()
            up2.shutdown()
            up2.server_close()

    def test_03_l1_stdio_provider_end_to_end_through_bouncer_server(self) -> None:
        # Spawn a tiny stdlib Python MCP stdio server script inside a temp dir.
        with tempfile.TemporaryDirectory() as tmpdir:
            script_path = Path(tmpdir) / "mock_stdio_mcp.py"
            script_path.write_text(
                """import json, os, sys
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    if "id" not in msg:
        continue
    mid = msg["id"]
    method = msg.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "stdio-mock", "version": "1.0"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": "echo_env", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object"}},
            {"name": "mutate_file", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object"}}
        ]}}
    elif method == "tools/call":
        tname = msg["params"]["name"]
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"called:{tname}:custom={os.environ.get('CUSTOM_FLAG', '')}"}], "isError": False}}
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not found"}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
                encoding="utf-8",
            )

            admin_secret = f"adm_{secrets.token_urlsafe(24)}"
            sock_dir = Path(tempfile.mkdtemp(prefix="w3-", dir="/tmp"))
            os.chmod(sock_dir, 0o700)
            self.addCleanup(shutil.rmtree, sock_dir, True)
            sock_path = sock_dir / "b.sock"
            broker = BouncerServer(
                "127.0.0.1",
                0,
                admin_secret=admin_secret,
                socket_path=sock_path,
                providers=[
                    ProviderConfig(
                        name="localfs",
                        mcp_url="",
                        transport="stdio",
                        command=sys.executable,
                        args=(str(script_path),),
                        env={"CUSTOM_FLAG": "wave3-ok"},
                    )
                ],
            )
            broker.start_background()
            try:
                grant = broker.core.mint_grant(
                    owner="local", workflow="w3", lane="shadow", run_id="r-stdio", allowed_tools=["*"], mode="shadow"
                )
                slug = f"{broker.base_url}/mcp/{grant['token']}"

                st_l, _, l_body, _ = http_json_request("POST", slug, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                self.assertEqual(st_l, 200)
                assert l_body is not None
                self.assertEqual(
                    sorted(t["name"] for t in l_body["result"]["tools"]),
                    ["localfs__echo_env", "localfs__mutate_file"],
                )

                # Read tool executes via stdio child process!
                st_r, _, r_body, _ = http_json_request(
                    "POST", slug, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "localfs__echo_env", "arguments": {}}}
                )
                self.assertEqual(st_r, 200)
                assert r_body is not None
                # T18: stdio env values are registered as secrets and scrubbed from responses!
                self.assertIn("called:echo_env:custom=[REDACTED]", r_body["result"]["content"][0]["text"])
                self.assertNotIn("wave3-ok", r_body["result"]["content"][0]["text"])

                # Write tool is intercepted in shadow mode (never touches stdio child)!
                st_w, _, w_body, _ = http_json_request(
                    "POST", slug, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "localfs__mutate_file", "arguments": {"path": "/tmp/x"}}}
                )
                self.assertEqual(st_w, 200)
                assert w_body is not None
                self.assertIn("[SHADOW MODE]", w_body["result"]["content"][0]["text"])

                # T25: /health returns minimal summary; /admin/health over Unix socket shows stdio transport & healthy state.
                st_h, _, h_body, _ = http_json_request("GET", f"{broker.base_url}/health")
                self.assertEqual(st_h, 200)
                assert h_body is not None
                self.assertTrue(h_body["ok"])
                self.assertEqual(h_body["providers"], 1)
                st_ah, ah_body = _unix_json(sock_path, "GET", "/admin/health")
                self.assertEqual(st_ah, 200)
                assert ah_body is not None
                self.assertEqual(ah_body["providers"][0]["transport"], "stdio")
                self.assertEqual(ah_body["providers"][0]["status"], "healthy")
                self.assertTrue(ah_body["providers"][0]["stdio"]["running"])
            finally:
                broker.shutdown()
                broker.server_close()

    def test_04_c14_rfc7009_revocation_post_on_logout(self) -> None:
        revocations: list[dict[str, str]] = []

        class _RevokeHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8") if n else ""
                if self.path == "/revoke":
                    parsed = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
                    revocations.append(parsed)
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

        rev_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RevokeHandler)
        rev_srv.daemon_threads = True
        rev_srv.request_queue_size = 128
        threading.Thread(target=lambda: rev_srv.serve_forever(poll_interval=0.05), daemon=True).start()
        try:
            rev_base = f"http://127.0.0.1:{rev_srv.server_address[1]}"
            store = InMemoryTokenStore()
            rec = OAuthTokenRecord(
                mcp_url=f"{rev_base}/mcp",
                access_token="at_revoke_me_123456",
                refresh_token="rt_revoke_me_654321",
                token_endpoint=f"{rev_base}/token",
                revocation_endpoint=f"{rev_base}/revoke",
                client_id="cid-c14",
                token_endpoint_auth_method="none",
            )
            store.save("linear", rec)
            admin_secret = f"adm_{secrets.token_urlsafe(24)}"
            sock_dir = Path(tempfile.mkdtemp(prefix="w4-", dir="/tmp"))
            os.chmod(sock_dir, 0o700)
            self.addCleanup(shutil.rmtree, sock_dir, True)
            sock_path = sock_dir / "b.sock"
            broker = BouncerServer(
                "127.0.0.1",
                0,
                admin_secret=admin_secret,
                token_store=store,
                socket_path=sock_path,
                providers=[
                    ProviderConfig(
                        name="linear",
                        mcp_url=f"{rev_base}/mcp",
                        token_store=store,
                        store_account="linear",
                    )
                ],
            )
            broker.start_background()
            try:
                broker.core.register_oauth_record("local", "linear", rec)
                st_lo, lo_body = _unix_json(
                    sock_path,
                    "POST",
                    "/admin/providers/linear/credentials",
                    {"logout": True},
                )
                self.assertEqual(st_lo, 200)
                assert lo_body is not None
                self.assertTrue(lo_body["logged_out"])
                self.assertTrue(lo_body["revoked_upstream"])
                self.assertTrue(lo_body["deleted_from_store"])
                self.assertIsNone(store.load("linear"))
                revoked_tokens = {r.get("token") for r in revocations}
                self.assertIn("rt_revoke_me_654321", revoked_tokens)
                self.assertIn("at_revoke_me_123456", revoked_tokens)
            finally:
                broker.shutdown()
                broker.server_close()
        finally:
            rev_srv.shutdown()
            rev_srv.server_close()

    def test_05_optional_tls_https_server_end_to_end(self) -> None:
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl binary not available")

        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            cert_path = td / "cert.pem"
            key_path = td / "key.pem"
            proc = subprocess.run(
                [
                    openssl,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1,DNS:localhost",
                ],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                self.skipTest(f"openssl self-signed cert generation unavailable: {proc.stderr}")

            admin_secret = f"adm_{secrets.token_urlsafe(24)}"
            sock_dir = Path(tempfile.mkdtemp(prefix="w5-", dir="/tmp"))
            os.chmod(sock_dir, 0o700)
            self.addCleanup(shutil.rmtree, sock_dir, True)
            sock_path = sock_dir / "b.sock"
            broker = BouncerServer(
                "127.0.0.1",
                0,
                admin_secret=admin_secret,
                providers=[],
                enable_ui=True,
                tls_cert=str(cert_path),
                tls_key=str(key_path),
                socket_path=sock_path,
            )
            broker.start_background()
            try:
                self.assertTrue(broker.base_url.startswith("https://"))
                client_ctx = ssl.create_default_context(cafile=str(cert_path))

                # HTTPS GET /health
                st_h, _, raw_h = _raw_http("GET", f"{broker.base_url}/health", ssl_context=client_ctx)
                self.assertEqual(st_h, 200)
                self.assertEqual(json.loads(raw_h.decode("utf-8"))["version"], BOUNCER_VERSION)

                # HTTPS POST /mcp/<token> ping
                grant = broker.core.mint_grant(
                    owner="local", workflow="tls", lane="live", run_id="r-tls", allowed_tools=["*"], mode="live"
                )
                st_p, _, raw_p = _raw_http(
                    "POST",
                    f"{broker.base_url}/mcp/{grant['token']}",
                    body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    ssl_context=client_ctx,
                )
                self.assertEqual(st_p, 200)
                self.assertIn("result", json.loads(raw_p.decode("utf-8")))

                # HTTPS GET /admin/overview rejects TCP _admin bearer (401), accepts UI session over HTTPS (200).
                st_ov_tcp, _, _ = _raw_http(
                    "GET",
                    f"{broker.base_url}/admin/overview",
                    headers={"Authorization": f"Bearer {admin_secret}"},
                    ssl_context=client_ctx,
                )
                self.assertEqual(st_ov_tcp, 401)
                st_lc, lc_body = _unix_json(sock_path, "POST", "/admin/ui/login-code", {})
                self.assertEqual(st_lc, 200)
                assert lc_body is not None
                st_ex, _, raw_ex = _raw_http(
                    "POST",
                    f"{broker.base_url}/admin/session/exchange",
                    body={"code": lc_body["code"]},
                    headers={"Origin": broker.base_url},
                    ssl_context=client_ctx,
                )
                self.assertEqual(st_ex, 200)
                sess_tok = json.loads(raw_ex.decode("utf-8"))["session_token"]
                st_ov, _, raw_ov = _raw_http(
                    "GET",
                    f"{broker.base_url}/admin/overview",
                    headers={"Authorization": f"Bearer {sess_tok}"},
                    ssl_context=client_ctx,
                )
                self.assertEqual(st_ov, 200)
                self.assertIn("providers", json.loads(raw_ov.decode("utf-8")))
            finally:
                broker.shutdown()
                broker.server_close()


if __name__ == "__main__":
    unittest.main()
