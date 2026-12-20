"""Tests for OAuth 2.1 + PKCE + DCR + Keychain, SSE/session upstream, and URL-slug grants."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import http.client
import io
import json
import os
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from bouncer.cli import main as cli_main
from bouncer.oauth import (
    FileTokenStore,
    InMemoryTokenStore,
    LoopbackCallbackServer,
    MacOSKeychainStore,
    OAuthDiscoveryError,
    OAuthError,
    OAuthLoginRequiredError,
    OAuthStoreError,
    OAuthStoreSaveError,
    OAuthTokenRecord,
    complete_oauth_flow,
    discover_oauth,
    generate_pkce_pair,
    login_provider,
    parse_www_authenticate,
    refresh_token,
    refresh_token_ex,
    start_oauth_flow,
)
from bouncer.protocol import (
    ERR_NEEDS_AUTH,
    ERR_TOOL_DENIED,
    ERR_UNAUTHORIZED,
    http_json_request,
)
from bouncer.server import BouncerServer, ProviderConfig
from bouncer.upstream import classify_tool_read_only, parse_sse_jsonrpc


class _MockRemoteOAuthMcpServer(ThreadingHTTPServer):
    """Loopback mock imitating Linear's OAuth 2.1 + DCR + Streamable HTTP SSE MCP server."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, *, provider_label: str = "linear", use_sse: bool = True) -> None:
        self.provider_label = provider_label
        self.use_sse = use_sse
        self.lock = threading.Lock()
        self.dcr_requests: list[dict[str, Any]] = []
        self.token_requests: list[dict[str, str]] = []
        self.mcp_requests: list[dict[str, Any]] = []
        self.auth_codes: dict[str, dict[str, str]] = {}
        self.valid_access_token = f"lin_at_{secrets.token_urlsafe(12)}"
        self.valid_refresh_token = f"lin_rt_{secrets.token_urlsafe(12)}"
        self.active_session_id = f"sess-{secrets.token_hex(4)}"
        self.expire_next_session = False
        self.revoke_refresh = False
        self.init_count = 0
        self.tools: list[dict[str, Any]] = [
            {
                "name": "list_issues",
                "description": "List issues (annotated readOnly).",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "get_issue",
                "description": "Get issue (unannotated read heuristic).",
                "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
            },
            {
                "name": "create_issue",
                "description": "Create issue (unannotated write heuristic).",
                "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}},
            },
            {
                "name": "update_issue",
                "description": "Update issue (explicit readOnlyHint false).",
                "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
                "annotations": {"readOnlyHint": False},
            },
            {
                "name": "delete_issue",
                "description": "Delete issue (destructiveHint true).",
                "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
                "annotations": {"readOnlyHint": True, "destructiveHint": True},
            },
        ]
        super().__init__(("127.0.0.1", 0), _MockRemoteHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=lambda: self.serve_forever(poll_interval=0.05), daemon=True)
        t.start()
        return t


class _MockRemoteHandler(BaseHTTPRequestHandler):
    server: _MockRemoteOAuthMcpServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, body: dict[str, Any], headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_sse(self, events: list[dict[str, Any]], headers: dict[str, str] | None = None) -> None:
        chunks = [": keepalive\r\n\r\n"]
        for ev in events:
            chunks.append(f"event: message\r\ndata: {json.dumps(ev)}\r\n\r\n")
        raw = "".join(chunks).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        base = self.server.base_url
        if path == "/.well-known/oauth-protected-resource/mcp":
            self._send_json(
                200,
                {
                    "resource": f"{base}/mcp",
                    "authorization_servers": [base],
                    "scopes_supported": ["read", "write"],
                },
            )
            return
        if path == "/.well-known/oauth-authorization-server":
            self._send_json(
                200,
                {
                    "issuer": base,
                    "authorization_endpoint": f"{base}/authorize",
                    "token_endpoint": f"{base}/token",
                    "registration_endpoint": f"{base}/register",
                    "scopes_supported": ["read", "write", "openid"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "token_endpoint_auth_methods_supported": [
                        "client_secret_basic",
                        "client_secret_post",
                        "none",
                    ],
                    "code_challenge_methods_supported": ["S256"],
                    "resource": f"{base}/mcp",
                },
            )
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""

        if path == "/register":
            body = json.loads(raw.decode("utf-8"))
            with self.server.lock:
                self.server.dcr_requests.append(body)
            self._send_json(
                201,
                {
                    "client_id": "dcr-client-123",
                    "token_endpoint_auth_method": body.get("token_endpoint_auth_method", "none"),
                    "redirect_uris": body.get("redirect_uris", []),
                },
            )
            return

        if path == "/token":
            parsed = {k: v[0] for k, v in parse_qs(raw.decode("utf-8"), keep_blank_values=True).items()}
            with self.server.lock:
                self.server.token_requests.append(parsed)
                grant_type = parsed.get("grant_type")
                if grant_type == "authorization_code":
                    code_entry = self.server.auth_codes.pop(parsed.get("code", ""), None)
                    if not code_entry:
                        self._send_json(400, {"error": "invalid_grant"})
                        return
                    verifier = parsed.get("code_verifier", "")
                    digest = hashlib.sha256(verifier.encode("ascii")).digest()
                    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
                    if challenge != code_entry["code_challenge"]:
                        self._send_json(400, {"error": "invalid_grant", "error_description": "PKCE mismatch"})
                        return
                    self._send_json(
                        200,
                        {
                            "access_token": self.server.valid_access_token,
                            "refresh_token": self.server.valid_refresh_token,
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "scope": "read write",
                        },
                    )
                    return

                if grant_type == "refresh_token":
                    if self.server.revoke_refresh or parsed.get("refresh_token") != self.server.valid_refresh_token:
                        self._send_json(400, {"error": "invalid_grant", "error_description": "token revoked"})
                        return
                    new_at = f"lin_at_rot_{secrets.token_urlsafe(12)}"
                    new_rt = f"lin_rt_rot_{secrets.token_urlsafe(12)}"
                    self.server.valid_access_token = new_at
                    self.server.valid_refresh_token = new_rt
                    self._send_json(
                        200,
                        {
                            "access_token": new_at,
                            "refresh_token": new_rt,
                            "token_type": "Bearer",
                            "expires_in": 7200,
                        },
                    )
                    return

            self._send_json(400, {"error": "unsupported_grant_type"})
            return

        if path == "/mcp":
            auth = self.headers.get("Authorization", "")
            with self.server.lock:
                expected_auth = f"Bearer {self.server.valid_access_token}"
            if auth != expected_auth:
                www = (
                    f'Bearer realm="OAuth", '
                    f'resource_metadata="{self.server.base_url}/.well-known/oauth-protected-resource/mcp", '
                    f'scope="read write"'
                )
                self._send_json(401, {"error": "unauthorized"}, {"WWW-Authenticate": www})
                return

            msg = json.loads(raw.decode("utf-8"))
            sid_header = self.headers.get("Mcp-Session-Id")
            method = msg.get("method")
            req_id = msg.get("id")

            with self.server.lock:
                self.server.mcp_requests.append(
                    {
                        "method": method,
                        "session_id": sid_header,
                        "accept": self.headers.get("Accept"),
                        "protocol_version": self.headers.get("MCP-Protocol-Version"),
                        "params": msg.get("params"),
                    }
                )

            if "id" not in msg or str(method).startswith("notifications/"):
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if method == "initialize":
                with self.server.lock:
                    self.server.init_count += 1
                    new_sid = f"sess-{self.server.init_count}"
                    self.server.active_session_id = new_sid
                resp_body = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": f"mock-{self.server.provider_label}", "version": "1.0"},
                    },
                }
                if self.server.use_sse:
                    self._send_sse([resp_body], {"Mcp-Session-Id": new_sid})
                else:
                    self._send_json(200, resp_body, {"Mcp-Session-Id": new_sid})
                return

            with self.server.lock:
                expire_now = self.server.expire_next_session
                if expire_now:
                    self.server.expire_next_session = False
                active_sid = self.server.active_session_id

            if expire_now or (sid_header and sid_header != active_sid):
                self._send_json(404, {"error": "Session expired"})
                return

            if method == "tools/list":
                resp_body = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": self.server.tools},
                }
                if self.server.use_sse:
                    self._send_sse(
                        [
                            {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info"}},
                            resp_body,
                        ],
                        {"Mcp-Session-Id": active_sid},
                    )
                else:
                    self._send_json(200, resp_body, {"Mcp-Session-Id": active_sid})
                return

            if method == "tools/call":
                params = msg.get("params") or {}
                tool_name = params.get("name", "")
                resp_body = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"provider": self.server.provider_label, "tool": tool_name})}],
                        "structuredContent": {"provider": self.server.provider_label, "tool": tool_name, "args": params.get("arguments", {})},
                        "isError": False,
                    },
                }
                if self.server.use_sse:
                    self._send_sse([resp_body], {"Mcp-Session-Id": active_sid})
                else:
                    self._send_json(200, resp_body, {"Mcp-Session-Id": active_sid})
                return

            self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "not found"}})
            return

        self._send_json(404, {"error": "not found"})


class OAuthAndRemoteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.remote = _MockRemoteOAuthMcpServer(provider_label="linear", use_sse=True)
        self.remote.start_background()

    def tearDown(self) -> None:
        self.remote.shutdown()
        self.remote.server_close()

    def test_01_www_authenticate_and_oauth_discovery(self) -> None:
        params = parse_www_authenticate(
            'Bearer realm="OAuth", resource_metadata="https://mcp.linear.app/.well-known/oauth-protected-resource/mcp", scope="read write"'
        )
        self.assertEqual(params["resource_metadata"], "https://mcp.linear.app/.well-known/oauth-protected-resource/mcp")
        self.assertEqual(params["scope"], "read write")

        disc = discover_oauth(f"{self.remote.base_url}/mcp")
        self.assertEqual(disc.resource, f"{self.remote.base_url}/mcp")
        self.assertEqual(disc.www_authenticate_scope, "read write")
        self.assertEqual(disc.server.token_endpoint, f"{self.remote.base_url}/token")
        self.assertEqual(disc.server.registration_endpoint, f"{self.remote.base_url}/register")
        self.assertIn("S256", disc.server.code_challenge_methods_supported)

    def test_02_pkce_dcr_callback_state_mismatch_and_full_login(self) -> None:
        verifier, challenge = generate_pkce_pair()
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        self.assertEqual(challenge, expected)

        # Verify loopback callback server returns HTTP 400 on state mismatch and keeps waiting for valid state.
        with LoopbackCallbackServer("127.0.0.1", 0, "/callback", expected_state="expected-state-xyz") as cb:
            bad_url = f"{cb.redirect_uri}?code=fake&state=wrong-state"
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_url, timeout=5)
            self.assertEqual(ctx.exception.code, 400)
            ctx.exception.close()
            self.assertEqual(cb.state_mismatch_count, 1)

            good_url = f"{cb.redirect_uri}?code=real-code&state=expected-state-xyz"
            with urllib.request.urlopen(good_url, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            params = cb.wait_for_callback(timeout=2.0)
            self.assertEqual(params["code"], "real-code")

        # Full login_provider flow (discovery -> DCR public client -> PKCE -> callback -> token exchange with RFC 8707 resource).
        store = InMemoryTokenStore()
        captured_urls: list[str] = []

        def fake_browser(auth_url: str) -> None:
            captured_urls.append(auth_url)
            q = parse_qs(urlsplit(auth_url).query)
            self.assertEqual(q["code_challenge_method"][0], "S256")
            self.assertEqual(q["resource"][0], f"{self.remote.base_url}/mcp")
            code = "auth-code-001"
            with self.remote.lock:
                self.remote.auth_codes[code] = {"code_challenge": q["code_challenge"][0]}
            redirect = f"{q['redirect_uri'][0]}?code={code}&state={q['state'][0]}"
            with urllib.request.urlopen(redirect, timeout=5) as r:
                assert r.status == 200

        record = login_provider(
            "linear",
            f"{self.remote.base_url}/mcp",
            store=store,
            open_browser=True,
            browser_opener=fake_browser,
            login_timeout=5.0,
        )
        self.assertEqual(record.access_token, self.remote.valid_access_token)
        self.assertEqual(record.refresh_token, self.remote.valid_refresh_token)
        self.assertEqual(record.token_endpoint_auth_method, "none")
        self.assertEqual(record.resource, f"{self.remote.base_url}/mcp")
        self.assertEqual(store.load("linear"), record)
        self.assertEqual(self.remote.dcr_requests[0]["token_endpoint_auth_method"], "none")
        self.assertEqual(self.remote.dcr_requests[0]["application_type"], "native")
        self.assertEqual(self.remote.token_requests[0]["resource"], f"{self.remote.base_url}/mcp")

        # Refresh token rotation persists new tokens back to store.
        old_at = record.access_token
        old_rt = record.refresh_token
        rotated = refresh_token(record, store=store, account="linear")
        self.assertNotEqual(rotated.access_token, old_at)
        self.assertNotEqual(rotated.refresh_token, old_rt)
        self.assertIsNotNone(rotated.expires_at)
        self.assertEqual(store.load("linear"), rotated)
        self.assertEqual(self.remote.token_requests[1]["resource"], f"{self.remote.base_url}/mcp")

        # Revoked refresh token raises OAuthLoginRequiredError.
        self.remote.revoke_refresh = True
        with self.assertRaises(OAuthLoginRequiredError):
            refresh_token(rotated, store=store, account="linear")

    def test_03_macos_keychain_store_stdin_only_and_file_store_0600(self) -> None:
        calls: list[tuple[list[str], str | None]] = []
        saved_secret_value: dict[str, str] = {}

        def fake_runner(argv: list[str], *, input: str | None = None, **_kwargs: Any) -> subprocess.CompletedProcess[str]:  # noqa: A002
            calls.append((list(argv), input))
            if argv[1] == "-i":
                assert input is not None
                parts = input.strip().split()
                saved_secret_value["w"] = parts[parts.index("-w") + 1]
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[1] == "find-generic-password":
                if "w" not in saved_secret_value:
                    return subprocess.CompletedProcess(argv, 44, "", "not found")
                return subprocess.CompletedProcess(argv, 0, saved_secret_value["w"] + "\n", "")
            if argv[1] == "delete-generic-password":
                existed = saved_secret_value.pop("w", None) is not None
                return subprocess.CompletedProcess(argv, 0 if existed else 44, "", "")
            raise AssertionError(f"Unexpected security argv: {argv}")

        kc = MacOSKeychainStore(service="databeets.bouncer", runner=fake_runner)
        self.assertIsNone(kc.load("linear"))

        rec = OAuthTokenRecord(
            mcp_url="https://mcp.linear.app/mcp",
            access_token="super-secret-access-token-123",
            refresh_token="super-secret-refresh-token-456",
            client_secret="super-secret-client-secret-789",
            expires_at=time.time() + 3600,
        )
        kc.save("linear", rec)
        save_argv, save_stdin = calls[-1]
        self.assertEqual(save_argv, ["/usr/bin/security", "-i"])
        self.assertIsNotNone(save_stdin)
        assert save_stdin is not None
        self.assertIn("-w b64:", save_stdin)
        for sec in (rec.access_token, rec.refresh_token, rec.client_secret):
            self.assertNotIn(sec, " ".join(save_argv))
            self.assertNotIn(sec, save_stdin)  # encoded as b64:

        loaded = kc.load("linear")
        self.assertEqual(loaded, rec)
        self.assertTrue(kc.delete("linear"))
        self.assertFalse(kc.delete("linear"))
        self.assertNotIn("super-secret-access-token-123", repr(rec))

        # FileTokenStore writes private 0o600 file atomically.
        with tempfile.TemporaryDirectory() as tmpdir:
            token_path = Path(tmpdir) / "tokens.json"
            fs = FileTokenStore(token_path)
            fs.save("linear", rec)
            mode = stat.S_IMODE(os.stat(token_path).st_mode)
            self.assertEqual(mode, 0o600)
            self.assertEqual(fs.load("linear"), rec)
            self.assertTrue(fs.delete("linear"))
            self.assertIsNone(fs.load("linear"))

    def test_04_sse_parsing_and_tool_classification(self) -> None:
        raw_sse = (
            ": ping\r\n\r\n"
            'event: message\r\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{"p":1}}\r\n\r\n'
            "event: message\r\n"
            'data: {"jsonrpc":"2.0","id":42,\r\n'
            'data: "result":{"ok":true}}\r\n\r\n'
            'data: [DONE]\r\n\r\n'
        ).encode("utf-8")
        parsed = parse_sse_jsonrpc(raw_sse, request_id=42)
        self.assertEqual(parsed, {"jsonrpc": "2.0", "id": 42, "result": {"ok": True}})

        # Read/write classification rules (annotations + fail-closed default + opt-in heuristic).
        self.assertTrue(classify_tool_read_only({"name": "custom_op", "annotations": {"readOnlyHint": True}}))
        self.assertFalse(classify_tool_read_only({"name": "list_things", "annotations": {"readOnlyHint": False}}))
        self.assertFalse(
            classify_tool_read_only({"name": "get_thing", "annotations": {"readOnlyHint": True, "destructiveHint": True}})
        )
        # Default S2/D2: unannotated tools fail closed (treated as write) when name_heuristic=False.
        for unannotated in ("list_issues", "get_issue", "query_run_sql", "get_or_provision_vm"):
            self.assertFalse(classify_tool_read_only({"name": unannotated}), unannotated)
        # Opt-in word-boundary name heuristic when name_heuristic=True.
        for ro_name in ("list_issues", "get_issue", "search_docs", "read_page", "fetch_url", "find_user", "describe_table", "show_config", "get_settings", "get_asset"):
            self.assertTrue(classify_tool_read_only({"name": ro_name}, name_heuristic=True), ro_name)
        for rw_name in ("create_issue", "update_issue", "delete_issue", "get_and_archive", "list_and_post", "save_issue", "query_run_sql", "get_or_provision_vm", "mystery_tool"):
            self.assertFalse(classify_tool_read_only({"name": rw_name}, name_heuristic=True), rw_name)

    def test_05_url_slug_grant_sse_session_404_reinit_refresh_and_redaction(self) -> None:
        store = InMemoryTokenStore()
        rec = OAuthTokenRecord(
            mcp_url=f"{self.remote.base_url}/mcp",
            access_token=self.remote.valid_access_token,
            refresh_token=self.remote.valid_refresh_token,
            expires_at=time.time() + 3600,
            token_endpoint=f"{self.remote.base_url}/token",
            client_id="dcr-client-123",
            token_endpoint_auth_method="none",
            resource=f"{self.remote.base_url}/mcp",
        )
        store.save("linear", rec)

        log_buf = io.StringIO()
        admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        sock_dir = Path(tempfile.mkdtemp(prefix="bo-", dir="/tmp"))
        os.chmod(sock_dir, 0o700)
        sock_path = sock_dir / "b.sock"
        broker = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=admin_secret,
            providers=[
                ProviderConfig(
                    name="linear",
                    mcp_url=f"{self.remote.base_url}/mcp",
                    token_store=store,
                    store_account="linear",
                )
            ],
            log_requests=True,
            log_stream=log_buf,
            socket_path=sock_path,
        )
        broker.start_background()
        try:
            broker.core.register_oauth_record("local", "linear", rec)
            grant = broker.core.mint_grant(
                owner="local",
                workflow="interactive",
                lane="proxy",
                run_id="run-slug",
                allowed_tools=["linear__list_*", "linear__get_*", "linear__create_*", "linear__update_*"],
                mode="shadow",
                ttl_seconds=300,
            )
            slug_url = f"{broker.base_url}/mcp/{grant['token']}"
            admin_hdr = {"Authorization": f"Bearer {admin_secret}"}

            # P1: Authenticated GET /mcp/<slug> opens SSE stream (200 text/event-stream);
            # DELETE -> 204; invalid slug -> 401.
            parsed_slug = urlsplit(slug_url)
            sse_conn = http.client.HTTPConnection(parsed_slug.hostname or "127.0.0.1", parsed_slug.port or 80, timeout=5.0)
            try:
                sse_conn.request("GET", parsed_slug.path)
                sse_resp = sse_conn.getresponse()
                self.assertEqual(sse_resp.status, 200)
                self.assertIn("text/event-stream", sse_resp.getheader("Content-Type", ""))
                first_line = sse_resp.fp.readline()
                self.assertEqual(first_line, b": connected\n")
            finally:
                sse_conn.close()

            st_del, _, _, _ = http_json_request("DELETE", slug_url)
            self.assertEqual(st_del, 204)
            st_bad, _, bad_body, _ = http_json_request(
                "POST", f"{broker.base_url}/mcp/cap_bad_slug", {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            )
            self.assertEqual(st_bad, 401)
            assert bad_body is not None
            self.assertEqual(bad_body["error"]["code"], ERR_UNAUTHORIZED)

            # Initialize + tools/list via URL-slug (ZERO Authorization header needed!).
            st_init, _, init_body, _ = http_json_request(
                "POST",
                slug_url,
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            )
            self.assertEqual(st_init, 200)
            assert init_body is not None
            self.assertEqual(init_body["result"]["protocolVersion"], "2025-03-26")

            st_list, _, list_body, _ = http_json_request(
                "POST", slug_url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
            )
            self.assertEqual(st_list, 200)
            assert list_body is not None
            names = sorted(t["name"] for t in list_body["result"]["tools"])
            self.assertEqual(
                names,
                ["linear__create_issue", "linear__get_issue", "linear__list_issues", "linear__update_issue"],
            )
            # Upstream saw initialize + notifications/initialized + tools/list with Mcp-Session-Id & Accept header.
            methods = [r["method"] for r in self.remote.mcp_requests]
            self.assertEqual(methods, ["initialize", "notifications/initialized", "tools/list"])
            self.assertIn("text/event-stream", self.remote.mcp_requests[-1]["accept"])
            self.assertEqual(self.remote.mcp_requests[-1]["protocol_version"], "2025-03-26")
            self.assertEqual(self.remote.mcp_requests[-1]["session_id"], "sess-1")

            # Allowlist denies linear__delete_issue before hitting upstream.
            st_deny, _, deny_body, _ = http_json_request(
                "POST",
                slug_url,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "linear__delete_issue", "arguments": {"id": "LIN-1"}},
                },
            )
            self.assertEqual(st_deny, 200)
            assert deny_body is not None
            self.assertTrue(deny_body["result"]["isError"])
            self.assertIn("linear__delete_issue", deny_body["result"]["content"][0]["text"])

            # Shadow mode passes annotated read tools through and intercepts unannotated/write tools (S2/D2).
            st_read, _, read_body, _ = http_json_request(
                "POST",
                slug_url,
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "linear__list_issues", "arguments": {}}},
            )
            self.assertEqual(st_read, 200)
            assert read_body is not None
            self.assertEqual(read_body["result"]["structuredContent"]["tool"], "list_issues")

            st_sh, _, sh_body, _ = http_json_request(
                "POST",
                slug_url,
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "linear__create_issue", "arguments": {"title": "Test"}},
                },
            )
            self.assertEqual(st_sh, 200)
            assert sh_body is not None
            self.assertFalse(sh_body["result"]["isError"])
            self.assertNotIn("structuredContent", sh_body["result"])
            self.assertIn("[SHADOW MODE]", sh_body["result"]["content"][0]["text"])
            self.assertIn("linear__create_issue", sh_body["result"]["content"][0]["text"])

            # HTTP 404 session-expired triggers automatic re-init once and retries cleanly.
            self.remote.expire_next_session = True
            st_reinit, _, reinit_body, _ = http_json_request(
                "POST",
                slug_url,
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "linear__list_issues", "arguments": {}}},
            )
            self.assertEqual(st_reinit, 200)
            assert reinit_body is not None
            self.assertEqual(reinit_body["result"]["structuredContent"]["tool"], "list_issues")
            self.assertEqual(self.remote.init_count, 2)

            # Upstream 401 rotates token via oauth.refresh_token and persists to Keychain/store!
            old_access = self.remote.valid_access_token
            self.remote.valid_access_token = f"lin_at_forced_{secrets.token_urlsafe(8)}"
            st_ref, _, ref_body, _ = http_json_request(
                "POST",
                slug_url,
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "linear__list_issues", "arguments": {}}},
            )
            self.assertEqual(st_ref, 200)
            assert ref_body is not None
            self.assertEqual(ref_body["result"]["structuredContent"]["tool"], "list_issues")
            persisted = store.load("linear")
            assert persisted is not None
            self.assertNotEqual(persisted.access_token, old_access)
            self.assertEqual(persisted.access_token, self.remote.valid_access_token)

            # Unrecoverable refresh failure -> MCP tool result with isError=True + CLI hint (P3).
            self.remote.valid_access_token = "lin_at_unreachable_now"
            self.remote.revoke_refresh = True
            st_na, _, na_body, _ = http_json_request(
                "POST",
                slug_url,
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "linear__list_issues", "arguments": {}}},
            )
            self.assertEqual(st_na, 200)
            assert na_body is not None
            self.assertTrue(na_body["result"]["isError"])
            na_text = na_body["result"]["content"][0]["text"]
            self.assertIn("needs-auth", na_text)
            self.assertIn("bouncer auth login linear", na_text)

            # Revoke grant via Unix socket admin (TCP _admin bearer rejected 401 per F2/T24) -> immediately 401.
            st_tcp_adm, _, _, _ = http_json_request(
                "DELETE", f"{broker.base_url}/admin/grants/{grant['grant_id']}", headers=admin_hdr
            )
            self.assertEqual(st_tcp_adm, 401)
            from tests.test_v011_and_wave3 import _unix_json

            st_del_u, _ = _unix_json(sock_path, "DELETE", f"/admin/grants/{grant['grant_id']}")
            self.assertEqual(st_del_u, 200)
            st_rev, _, _, _ = http_json_request("POST", slug_url, {"jsonrpc": "2.0", "id": 9, "method": "ping"})
            self.assertEqual(st_rev, 401)

            # Zero grant token / upstream secret leakage in audit log AND stderr request log.
            _, audit_body = _unix_json(sock_path, "GET", "/admin/audit")
            audit_blob = json.dumps(audit_body)
            stderr_blob = log_buf.getvalue()
            self.assertIn("[bouncer] shadow allowed tool=linear__list_issues wf=interactive lane=proxy", stderr_blob)
            self.assertIn("[bouncer] shadow shadowed tool=linear__create_issue wf=interactive lane=proxy", stderr_blob)
            self.assertIn("[bouncer] shadow denied tool=linear__delete_issue wf=interactive lane=proxy", stderr_blob)
            for secret in (
                grant["token"],
                admin_secret,
                old_access,
                persisted.access_token,
                persisted.refresh_token or "",
            ):
                if secret:
                    self.assertNotIn(secret, audit_blob)
                    self.assertNotIn(secret, stderr_blob)
        finally:
            broker.shutdown()
            broker.server_close()
            shutil.rmtree(sock_dir, ignore_errors=True)

    def test_06_multi_provider_collision_prefixing(self) -> None:
        second = _MockRemoteOAuthMcpServer(provider_label="jira", use_sse=False)
        second.tools = [
            {"name": "list_issues", "description": "Jira list_issues", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
            {"name": "get_board", "description": "Jira-only tool", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},
        ]
        second.start_background()
        admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        broker = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=admin_secret,
            providers=[
                ProviderConfig(name="linear", mcp_url=f"{self.remote.base_url}/mcp"),
                ProviderConfig(name="jira", mcp_url=f"{second.base_url}/mcp"),
            ],
        )
        broker.start_background()
        try:
            broker.core.register_credential("local", "linear", access_token=self.remote.valid_access_token, refresh_token="", expires_at=time.time() + 3600)
            broker.core.register_credential("local", "jira", access_token=second.valid_access_token, refresh_token="", expires_at=time.time() + 3600)
            grant = broker.core.mint_grant(
                owner="local",
                workflow="multi",
                lane="proxy",
                run_id="run-multi",
                allowed_tools=["*"],
                mode="shadow",
            )
            slug_url = f"{broker.base_url}/mcp/{grant['token']}"
            st, _, body, _ = http_json_request("POST", slug_url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(st, 200)
            assert body is not None
            names = sorted(t["name"] for t in body["result"]["tools"])
            self.assertIn("linear__list_issues", names)
            self.assertIn("jira__list_issues", names)
            self.assertIn("jira__get_board", names)
            self.assertIn("linear__get_issue", names)

            # Calling prefixed tool forwards raw upstream name `list_issues` to jira.
            st_c, _, c_body, _ = http_json_request(
                "POST", slug_url, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "jira__list_issues", "arguments": {}}}
            )
            self.assertEqual(st_c, 200)
            assert c_body is not None
            self.assertEqual(c_body["result"]["structuredContent"]["provider"], "jira")
            self.assertEqual(c_body["result"]["structuredContent"]["tool"], "list_issues")

            # Scoped grant for only `linear` keeps deterministic prefix `linear__list_issues`
            # and preserves `jira` tools in the shared cache.
            linear_grant = broker.core.mint_grant(
                owner="local",
                workflow="multi",
                lane="linear-only",
                run_id="run-linear-only",
                allowed_tools=["*"],
                allowed_providers=["linear"],
                mode="shadow",
            )
            lin_url = f"{broker.base_url}/mcp/{linear_grant['token']}"
            st_lin, _, lin_body, _ = http_json_request("POST", lin_url, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            self.assertEqual(st_lin, 200)
            assert lin_body is not None
            lin_names = sorted(t["name"] for t in lin_body["result"]["tools"])
            self.assertIn("linear__list_issues", lin_names)
            self.assertIn("linear__get_issue", lin_names)
            self.assertNotIn("jira__list_issues", lin_names)
            self.assertNotIn("jira__get_board", lin_names)
            self.assertTrue(any(k[1:] == ("jira", "list_issues") for k in broker.core._tool_cache))
            self.assertTrue(any(k[1] == "jira__list_issues" for k in broker.core._tool_cache_by_exposed))
        finally:
            broker.shutdown()
            broker.server_close()
            second.shutdown()
            second.server_close()

    def test_07_cli_auth_set_status_logout_file_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tf = str(Path(tmpdir) / "tokens.json")
            cfg_file = str(Path(tmpdir) / "bouncer.toml")
            sock_file = str(Path(tmpdir) / "bouncer.sock")
            old_stdin = sys.stdin
            try:
                sys.stdin = io.StringIO("ghp_synthetic_test_token_123456\n")
                out = io.StringIO()
                old_stdout = sys.stdout
                try:
                    sys.stdout = out
                    rc = cli_main([
                        "auth", "set", "github",
                        "--token-stdin",
                        "--url", "https://api.githubcopilot.com/mcp",
                        "--config", cfg_file,
                        "--socket-path", sock_file,
                        "--token-store", "file",
                        "--token-file", tf,
                    ])
                finally:
                    sys.stdout = old_stdout
            finally:
                sys.stdin = old_stdin
            self.assertEqual(rc, 0)
            self.assertNotIn("ghp_synthetic_test_token_123456", out.getvalue())

            out2 = io.StringIO()
            old_stdout = sys.stdout
            try:
                sys.stdout = out2
                rc2 = cli_main([
                    "auth", "status", "github",
                    "--config", cfg_file,
                    "--token-store", "file",
                    "--token-file", tf,
                ])
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc2, 0)
            status_obj = json.loads(out2.getvalue())
            self.assertTrue(status_obj["authenticated"])
            self.assertEqual(status_obj["auth_mode"], "static")
            self.assertNotIn("ghp_synthetic_test_token_123456", out2.getvalue())

            out3 = io.StringIO()
            old_stdout = sys.stdout
            try:
                sys.stdout = out3
                rc3 = cli_main([
                    "auth", "logout", "github",
                    "--config", cfg_file,
                    "--socket-path", sock_file,
                    "--token-store", "file",
                    "--token-file", tf,
                ])
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc3, 0)
            self.assertTrue(json.loads(out3.getvalue())["deleted"])

            out4 = io.StringIO()
            old_stdout = sys.stdout
            try:
                sys.stdout = out4
                rc4 = cli_main([
                    "auth", "status", "github",
                    "--config", cfg_file,
                    "--token-store", "file",
                    "--token-file", tf,
                ])
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc4, 1)
            self.assertFalse(json.loads(out4.getvalue())["authenticated"])

    def test_08_s4_oauth_redirects_blocked_zero_requests_to_target(self) -> None:
        target_hits: list[str] = []

        class _TargetHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                target_hits.append(f"GET {self.path}")
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def do_POST(self) -> None:  # noqa: N802
                target_hits.append(f"POST {self.path}")
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        target_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        t_target = threading.Thread(target=lambda: target_srv.serve_forever(poll_interval=0.05), daemon=True)
        t_target.start()
        target_url = f"http://127.0.0.1:{target_srv.server_address[1]}/steal"

        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self.send_response(302)
                self.send_header("Location", target_url)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(308)
                self.send_header("Location", target_url)
                self.send_header("Content-Length", "0")
                self.end_headers()

        redir_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        t_redir = threading.Thread(target=lambda: redir_srv.serve_forever(poll_interval=0.05), daemon=True)
        t_redir.start()
        redir_base = f"http://127.0.0.1:{redir_srv.server_address[1]}"

        try:
            rec = OAuthTokenRecord(
                mcp_url=f"{redir_base}/mcp",
                access_token="tok_a",
                refresh_token="rt_a",
                token_endpoint=f"{redir_base}/token",
                client_id="cid",
                client_secret="csec",
                token_endpoint_auth_method="client_secret_basic",
            )
            with self.assertRaises(OAuthError) as ctx:
                refresh_token(rec)
            self.assertIn("redirects are disabled", str(ctx.exception))
            self.assertIn("127.0.0.1", str(ctx.exception))
            self.assertEqual(target_hits, [])

            with self.assertRaises(OAuthError) as ctx2:
                discover_oauth(f"{redir_base}/mcp")
            self.assertIn("redirects are disabled", str(ctx2.exception))
            self.assertEqual(target_hits, [])
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            target_srv.shutdown()
            target_srv.server_close()

    def test_09_c1_refresh_store_failure_preserves_rotated_tokens(self) -> None:
        class _FlakyStore(InMemoryTokenStore):
            def __init__(self) -> None:
                super().__init__()
                self.fail_saves = True

            def save(self, account: str, record: OAuthTokenRecord) -> None:
                if self.fail_saves:
                    raise OAuthStoreError(f"Keychain locked while writing {record.access_token}")
                super().save(account, record)

        store = _FlakyStore()
        rec = OAuthTokenRecord(
            mcp_url=f"{self.remote.base_url}/mcp",
            access_token=self.remote.valid_access_token,
            refresh_token=self.remote.valid_refresh_token,
            token_endpoint=f"{self.remote.base_url}/token",
            client_id="dcr-client-123",
            token_endpoint_auth_method="none",
            resource=f"{self.remote.base_url}/mcp",
        )

        # 1. refresh_token_ex returns the new record AND a redacted save_error (never throws away rotated tokens!)
        updated1, save_err = refresh_token_ex(rec, store=store, account="linear")
        self.assertEqual(updated1.access_token, self.remote.valid_access_token)
        self.assertEqual(updated1.refresh_token, self.remote.valid_refresh_token)
        self.assertIsNotNone(save_err)
        assert save_err is not None
        self.assertNotIn(updated1.access_token, save_err)

        # 2. refresh_token raises OAuthStoreSaveError carrying .record so callers can still keep rotated tokens!
        with self.assertRaises(OAuthStoreSaveError) as ctx:
            refresh_token(updated1, store=store, account="linear")
        preserved = ctx.exception.record
        self.assertEqual(preserved.access_token, self.remote.valid_access_token)
        self.assertEqual(preserved.refresh_token, self.remote.valid_refresh_token)
        self.assertNotIn(preserved.access_token, str(ctx.exception))

        # 3. Once the store recovers, persisting preserved record and refreshing again succeeds!
        store.fail_saves = False
        store.save("linear", preserved)
        updated3 = refresh_token(preserved, store=store, account="linear")
        self.assertEqual(store.load("linear"), updated3)
        self.assertEqual(updated3.access_token, self.remote.valid_access_token)

    def test_10_c2_keychain_chunking_4095_limit_raw_secrets_and_b64_slice_redaction(self) -> None:
        items: dict[tuple[str, str], str] = {}
        seen_stdin_lines: list[str] = []

        def strict_security_runner(
            argv: list[str],
            *,
            input: str | None = None,  # noqa: A002
            **_kwargs: Any,
        ) -> subprocess.CompletedProcess[str]:
            if argv[1] == "-i":
                assert input is not None
                for line in input.splitlines():
                    seen_stdin_lines.append(line)
                    if len(line.encode("utf-8")) > 4095:
                        # Emulate macOS security -i splitting at byte 4095 and echoing tail!
                        tail = line[4095:4200]
                        return subprocess.CompletedProcess(argv, 1, "", f"security: unknown command '{tail}'")
                    parts = line.split()
                    acct = parts[parts.index("-a") + 1]
                    svc = parts[parts.index("-s") + 1]
                    val = parts[parts.index("-w") + 1]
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
            raise AssertionError(f"Unexpected security argv: {argv}")

        kc = MacOSKeychainStore(service="databeets.bouncer.test", runner=strict_security_runner)
        big_access = "jwt_" + ("A1b2C3d4" * 1024)  # 8196 bytes (> 8 KB)
        big_rec = OAuthTokenRecord(
            mcp_url="https://mcp.example.com/mcp",
            access_token=big_access,
            refresh_token="rt_super_secret_refresh_token_987654321",
            client_secret="cs_super_secret_client_secret_123456789",
            expires_at=time.time() + 3600,
        )
        kc.save("linear", big_rec)

        # Every stdin line stayed strictly under 4095 bytes.
        self.assertTrue(seen_stdin_lines)
        for line in seen_stdin_lines:
            self.assertLessEqual(len(line.encode("utf-8")), 4095)

        # R7: Versioned chunked:v2:<ver>:<N>:<sha256> manifest under "linear", chunks under "linear#v<ver>#c<i>" with b64: prefix.
        manifest = items[("databeets.bouncer.test", "linear")]
        self.assertTrue(manifest.startswith("chunked:v2:"))
        parts = manifest.split(":")
        self.assertEqual(len(parts), 5)
        ver_tag = parts[2]
        chunk_count = int(parts[3])
        self.assertGreater(chunk_count, 4)
        self.assertEqual(len(parts[4]), 64)
        for idx in range(chunk_count):
            chunk_val = items[("databeets.bouncer.test", f"linear#v{ver_tag}#c{idx}")]
            self.assertTrue(chunk_val.startswith("b64:"))

        # Round-trip load reconstructs exact record.
        self.assertEqual(kc.load("linear"), big_rec)

        # Overwriting with a small record cleans up stale chunk items.
        small_rec = OAuthTokenRecord(mcp_url="https://mcp.example.com/mcp", access_token="short_tok_123456")
        kc.save("linear", small_rec)
        self.assertTrue(items[("databeets.bouncer.test", "linear")].startswith("b64:"))
        for idx in range(chunk_count):
            self.assertNotIn(("databeets.bouncer.test", f"linear#v{ver_tag}#c{idx}"), items)
        self.assertEqual(kc.load("linear"), small_rec)

        # Saving big again and deleting removes manifest AND all chunks.
        kc.save("linear", big_rec)
        self.assertTrue(kc.delete("linear"))
        self.assertEqual(items, {})
        self.assertIsNone(kc.load("linear"))

        # Raw secret storage (D1 admin secret) across MacOSKeychainStore, FileTokenStore, InMemoryTokenStore.
        admin_sec = f"adm_{secrets.token_urlsafe(32)}"
        kc.save_raw_secret("admin_secret", admin_sec)
        self.assertEqual(kc.load_raw_secret("admin_secret"), admin_sec)
        self.assertTrue(kc.delete_raw_secret("admin_secret"))
        self.assertIsNone(kc.load_raw_secret("admin_secret"))

        mem = InMemoryTokenStore()
        mem.save_raw_secret("admin_secret", admin_sec)
        self.assertEqual(mem.load_raw_secret("admin_secret"), admin_sec)
        self.assertTrue(mem.delete_raw_secret("admin_secret"))
        self.assertIsNone(mem.load_raw_secret("admin_secret"))

        # Secret-slice redaction test: even if security echoes arbitrary base64 slices of secrets, zero slices leak!
        leak_rec = OAuthTokenRecord(
            mcp_url="https://mcp.example.com/mcp",
            access_token="at_secret_alpha_beta_gamma_11111111",
            refresh_token="rt_secret_delta_epsilon_zeta_22222222",
            client_secret="cs_secret_theta_iota_kappa_33333333",
        )
        raw_json = json.dumps(leak_rec.to_dict(), separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        full_b64 = base64.urlsafe_b64encode(raw_json).decode("ascii")
        # Extract base64 slices overlapping access_token, refresh_token, and client_secret.
        rt_b64_unaligned = base64.urlsafe_b64encode(b"\x00" + leak_rec.refresh_token.encode()).decode("ascii")[2:26]
        cs_b64_slice = base64.urlsafe_b64encode(leak_rec.client_secret.encode()).decode("ascii")[4:24]
        mid_payload_slice = full_b64[40:72]

        def leaking_runner(argv: list[str], *, input: str | None = None, **_kwargs: Any) -> subprocess.CompletedProcess[str]:  # noqa: A002
            if argv[1] == "find-generic-password":
                return subprocess.CompletedProcess(argv, 44, "", "")
            stderr = (
                f"err raw={leak_rec.refresh_token} "
                f"b64_rt={rt_b64_unaligned} "
                f"b64_cs={cs_b64_slice} "
                f"mid={mid_payload_slice}"
            )
            return subprocess.CompletedProcess(argv, 1, "", stderr)

        kc_leak = MacOSKeychainStore(service="databeets.bouncer.test", runner=leaking_runner)
        with self.assertRaises(OAuthStoreError) as ctx:
            kc_leak.save("linear", leak_rec)
        err_msg = str(ctx.exception)
        for forbidden in (
            leak_rec.access_token,
            leak_rec.refresh_token,
            leak_rec.client_secret,
            rt_b64_unaligned,
            cs_b64_slice,
            mid_payload_slice,
            rt_b64_unaligned[:10],
            cs_b64_slice[:10],
            mid_payload_slice[:10],
        ):
            self.assertNotIn(forbidden, err_msg)

    def test_11_c5_c6_c7_c8_c9_oauth_spec_conformance(self) -> None:
        # Flexible mock OAuth server to test C5, C6, C7, C8, C9 behaviors cleanly.
        config: dict[str, Any] = {
            "prm_status": 200,
            "prm_body": None,
            "as_path_status": 200,
            "as_root_status": 200,
            "as_body": None,
            "token_status": 200,
            "token_body": None,
            "token_content_type": "application/json",
            "as_paths_requested": [],
        }

        class _SpecHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, body: bytes, content_type: str = "application/json", headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                if headers:
                    for k, v in headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                if path == "/mcp":
                    self._send(401, b'{"error":"unauthorized"}', headers={"WWW-Authenticate": 'Bearer realm="test"'})
                    return
                if path == "/token":
                    body = config["token_body"]
                    raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
                    self._send(config["token_status"], raw, content_type=config["token_content_type"])
                    return
                self._send(404, b'{"error":"not found"}')

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path.startswith("/.well-known/oauth-protected-resource"):
                    if config["prm_status"] != 200 or config["prm_body"] is None:
                        self._send(404, b'{"error":"not found"}')
                        return
                    self._send(200, json.dumps(config["prm_body"]).encode("utf-8"))
                    return
                if "oauth-authorization-server" in path or "openid-configuration" in path:
                    config["as_paths_requested"].append(path)
                    is_root = path in (
                        "/.well-known/oauth-authorization-server",
                        "/.well-known/openid-configuration",
                    )
                    status = config["as_root_status"] if is_root else config["as_path_status"]
                    if status != 200 or config["as_body"] is None:
                        self._send(404, b'{"error":"not found"}')
                        return
                    self._send(200, json.dumps(config["as_body"]).encode("utf-8"))
                    return
                self._send(404, b'{"error":"not found"}')

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _SpecHandler)
        t = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.05), daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        try:
            # C7: http://192.168.0.2/token rejected during discovery.
            config["prm_status"] = 200
            config["prm_body"] = {"resource": f"{base}/mcp", "authorization_servers": [base]}
            config["as_body"] = {
                "issuer": base,
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": "http://192.168.0.2/token",
                "code_challenge_methods_supported": ["S256"],
            }
            with self.assertRaises(OAuthDiscoveryError):
                discover_oauth(f"{base}/mcp")

            # C7 / S6: hostname resolving to blocked IP rejected via DNS check.
            config["as_body"] = {
                "issuer": base,
                "authorization_endpoint": "https://evil.example.com/authorize",
                "token_endpoint": f"{base}/token",
                "code_challenge_methods_supported": ["S256"],
            }
            real_getaddrinfo = socket.getaddrinfo

            def _spoof_evil_dns(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
                if host == "evil.example.com":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
                return real_getaddrinfo(host, port, *args, **kwargs)

            with mock.patch("bouncer.config.socket.getaddrinfo", side_effect=_spoof_evil_dns):
                with self.assertRaises(OAuthDiscoveryError) as ctx_dns:
                    discover_oauth(f"{base}/mcp")
                self.assertIn("link-local", str(ctx_dns.exception))

            # C5: mismatched `issuer` in AS metadata rejected.
            config["as_body"] = {
                "issuer": "https://other-issuer.example.com",
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/token",
                "code_challenge_methods_supported": ["S256"],
            }
            with self.assertRaises(OAuthDiscoveryError):
                discover_oauth(f"{base}/mcp")

            # C5: issuer with path must NOT fall back to root well-known metadata.
            config["as_paths_requested"].clear()
            config["prm_body"] = {"resource": f"{base}/mcp", "authorization_servers": [f"{base}/tenant-a"]}
            config["as_path_status"] = 404
            config["as_root_status"] = 200
            config["as_body"] = {
                "issuer": base,
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/token",
                "code_challenge_methods_supported": ["S256"],
            }
            with self.assertRaises(OAuthDiscoveryError):
                discover_oauth(f"{base}/mcp")
            self.assertNotIn("/.well-known/oauth-authorization-server", config["as_paths_requested"])
            self.assertNotIn("/.well-known/openid-configuration", config["as_paths_requested"])

            # C6: missing code_challenge_methods_supported rejected by default, accepted with allow_unverified_pkce=True.
            config["prm_body"] = {"resource": f"{base}/mcp", "authorization_servers": [base]}
            config["as_path_status"] = 200
            config["as_body"] = {
                "issuer": base,
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/token",
            }
            with self.assertRaises(OAuthDiscoveryError):
                discover_oauth(f"{base}/mcp")
            disc_override = discover_oauth(f"{base}/mcp", allow_unverified_pkce=True)
            self.assertEqual(disc_override.server.token_endpoint, f"{base}/token")

            # C8: PRM `resource` mismatch rejected.
            config["prm_body"] = {"resource": f"{base}/different-mcp", "authorization_servers": [base]}
            config["as_body"] = {
                "issuer": base,
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/token",
                "code_challenge_methods_supported": ["S256"],
            }
            with self.assertRaises(OAuthDiscoveryError):
                discover_oauth(f"{base}/mcp")

            # C8: when PRM is absent (404), resource still defaults to canonical MCP URL!
            config["prm_status"] = 404
            config["prm_body"] = None
            disc_no_prm = discover_oauth(f"{base}/mcp/")
            self.assertEqual(disc_no_prm.resource, f"{base}/mcp")

            # C5 / RFC 9207: callback `iss` mismatch and required `iss` enforcement.
            config["as_body"] = {
                "issuer": base,
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/token",
                "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": True,
            }
            _, flow = start_oauth_flow(
                "linear",
                f"{base}/mcp",
                redirect_uri="http://127.0.0.1:12345/callback",
                client_id="cid-static",
            )
            self.assertEqual(flow.expected_issuer, base)
            self.assertTrue(flow.require_iss_param)
            with self.assertRaises(OAuthError):
                complete_oauth_flow(flow, "code-1", iss="https://evil.example.com")
            with self.assertRaises(OAuthError):
                complete_oauth_flow(flow, "code-1", iss=None)
            config["token_status"] = 200
            config["token_body"] = {"access_token": "at_iss_ok", "token_type": "Bearer", "expires_in": 3600}
            ok_rec = complete_oauth_flow(flow, "code-1", iss=base)
            self.assertEqual(ok_rec.access_token, "at_iss_ok")
            self.assertEqual(ok_rec.resource, f"{base}/mcp")

            # C9: `invalid_client` and `access_denied` -> OAuthLoginRequiredError; HTML 403 -> transient OAuthError!
            ref_rec = OAuthTokenRecord(
                mcp_url=f"{base}/mcp",
                access_token="old_at",
                refresh_token="old_rt",
                token_endpoint=f"{base}/token",
                client_id="cid",
            )
            for terminal_code, http_status in (("invalid_client", 401), ("access_denied", 403)):
                config["token_status"] = http_status
                config["token_content_type"] = "application/json"
                config["token_body"] = {"error": terminal_code, "error_description": "revoked"}
                with self.assertRaises(OAuthLoginRequiredError, msg=terminal_code) as ctx_term:
                    refresh_token(ref_rec)
                self.assertIn("bouncer auth login", str(ctx_term.exception))

            # Non-JSON HTML 403 (firewall/WAF) must raise transient OAuthError, NOT OAuthLoginRequiredError!
            config["token_status"] = 403
            config["token_content_type"] = "text/html"
            config["token_body"] = b"<html><body><h1>403 Forbidden - WAF</h1></body></html>"
            try:
                refresh_token(ref_rec)
                self.fail("Expected transient OAuthError for HTML 403")
            except OAuthLoginRequiredError:
                self.fail("HTML 403 must NOT raise OAuthLoginRequiredError")
            except OAuthError as exc:
                self.assertIn("403", str(exc))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_12_c13_file_token_store_flock_and_parent_dir_mode_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # Pre-existing user-chosen parent dir with mode 0o755 must NOT be chmodded to 0o700.
            existing_parent = Path(tmpdir) / "user_chosen"
            existing_parent.mkdir(mode=0o755)
            os.chmod(existing_parent, 0o755)
            token_path = existing_parent / "tokens.json"

            fs = FileTokenStore(token_path)
            rec = OAuthTokenRecord(mcp_url="https://mcp.example.com/mcp", access_token="tok_file_123")
            fs.save("linear", rec)
            self.assertEqual(stat.S_IMODE(os.stat(existing_parent).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(os.stat(token_path).st_mode), 0o600)
            self.assertTrue(Path(f"{token_path}.lock").exists())
            self.assertEqual(stat.S_IMODE(os.stat(f"{token_path}.lock").st_mode), 0o600)

            # Raw secret round-trip on FileTokenStore (does not break load() for token records).
            fs.save_raw_secret("admin_secret", "adm_secret_value_xyz")
            self.assertEqual(fs.load_raw_secret("admin_secret"), "adm_secret_value_xyz")
            self.assertIsNone(fs.load("admin_secret"))
            self.assertEqual(fs.load("linear"), rec)
            self.assertTrue(fs.delete_raw_secret("admin_secret"))
            self.assertIsNone(fs.load_raw_secret("admin_secret"))

            # Newly created nested directory gets 0o700.
            nested_path = Path(tmpdir) / "brand_new_dir" / "sub" / "tokens.json"
            fs_nested = FileTokenStore(nested_path)
            fs_nested.save("linear", rec)
            self.assertEqual(stat.S_IMODE(os.stat(nested_path.parent).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(nested_path).st_mode), 0o600)

            # Verify sibling .lock file actually uses fcntl.flock across independent handles.
            lock_path = Path(f"{token_path}.lock")
            done_event = threading.Event()
            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                def _writer() -> None:
                    FileTokenStore(token_path).save(
                        "github",
                        OAuthTokenRecord(mcp_url="https://api.githubcopilot.com/mcp", access_token="ghp_locked"),
                    )
                    done_event.set()

                writer_thread = threading.Thread(target=_writer, daemon=True)
                writer_thread.start()
                # Writer must block while external LOCK_EX is held.
                self.assertFalse(done_event.wait(timeout=0.15))
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)

            self.assertTrue(done_event.wait(timeout=2.0))
            writer_thread.join(timeout=2.0)
            self.assertEqual(fs.load("github").access_token, "ghp_locked")  # type: ignore[union-attr]
            self.assertEqual(fs.load("linear"), rec)


if __name__ == "__main__":
    unittest.main()
