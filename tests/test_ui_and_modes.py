"""Unit tests for readonly mode, live PATCH grant switching, Web UI, and browser safety."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.parse import urlsplit

from bouncer.cli import build_parser
from bouncer.mock_upstream import PROVIDERS, MockUpstreamServer
from bouncer.oauth import InMemoryTokenStore, OAuthTokenRecord
from bouncer.protocol import ERR_TOOL_DENIED, http_json_request
from bouncer.server import BouncerServer, ProviderConfig
from tests.test_bouncer import _unix_json


def _raw_http_request(
    method: str,
    url: str,
    *,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_headers: dict[str, str] = {}
    if headers:
        req_headers.update(headers)
    payload: bytes | None = None
    if body is not None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
        req_headers["Content-Length"] = str(len(payload))

    conn = http.client.HTTPConnection(host, port, timeout=10.0)
    try:
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


class BrokerUiAndModesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.owner = "alex-example"
        self.sock_dir = Path(tempfile.mkdtemp(prefix="bu-", dir="/tmp"))
        os.chmod(self.sock_dir, 0o700)
        self.sock_path = self.sock_dir / "b.sock"
        self.store = InMemoryTokenStore()
        self.upstream = MockUpstreamServer("127.0.0.1", 0, access_ttl_seconds=3600)
        self.upstream.start_background()

        self.providers = [
            ProviderConfig(
                name=p,
                mcp_url=f"{self.upstream.base_url}/mcp/{p}",
                reauth_url=f"https://broker.example.invalid/reauth/{p}",
                expiring_soon_seconds=1800,
                token_store=self.store,
                store_account=p,
            )
            for p in PROVIDERS
        ]
        self.admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        self.broker = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=self.admin_secret,
            providers=self.providers,
            enable_ui=True,
            token_store=self.store,
            socket_path=self.sock_path,
        )
        self.broker.start_background()
        self.admin_hdr = {"Authorization": f"Bearer {self.admin_secret}"}

        for p in PROVIDERS:
            creds = self.upstream.state.get_initial_credentials(p)
            rec = OAuthTokenRecord(
                mcp_url=f"{self.upstream.base_url}/mcp/{p}",
                access_token=creds["access_token"],
                refresh_token=creds["refresh_token"],
                expires_at=creds["expires_at"],
                token_endpoint=f"{self.upstream.base_url}/oauth/token",
                client_id="bouncer-test",
                token_endpoint_auth_method="none",
            )
            self.store.save(p, rec)
            self.broker.core.register_oauth_record(self.owner, p, rec)

    def tearDown(self) -> None:
        self.broker.shutdown()
        self.broker.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()
        shutil.rmtree(self.sock_dir, ignore_errors=True)

    def _mint_grant(
        self,
        *,
        workflow: str = "triage",
        lane: str = "interactive",
        run_id: str = "run-ui-01",
        allowed_tools: list[str] | None = None,
        allowed_providers: list[str] | None = None,
        mode: str = "shadow",
        ttl_seconds: float = 600.0,
    ) -> dict:
        if allowed_tools is None:
            allowed_tools = ["*"]
        payload: dict = {
            "owner": self.owner,
            "workflow": workflow,
            "lane": lane,
            "run_id": run_id,
            "allowed_tools": allowed_tools,
            "mode": mode,
            "ttl_seconds": ttl_seconds,
        }
        if allowed_providers is not None:
            payload["allowed_providers"] = allowed_providers
        st, body = _unix_json(self.sock_path, "POST", "/admin/grants", payload)
        self.assertEqual(st, 201)
        assert body is not None
        return body

    def _mcp(self, token: str, method: str, params: dict | None = None, req_id: int = 1) -> tuple[int, dict | None]:
        payload: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        st, _, body, _ = http_json_request(
            "POST",
            f"{self.broker.base_url}/mcp",
            payload,
            {"Authorization": f"Bearer {token}"},
        )
        return st, body

    def _patch_grant(
        self,
        grant_id: str,
        payload: dict,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict | None]:
        if headers is None:
            return _unix_json(self.sock_path, "PATCH", f"/admin/grants/{grant_id}", payload)
        st, _, body, _ = http_json_request(
            "PATCH",
            f"{self.broker.base_url}/admin/grants/{grant_id}",
            payload,
            headers,
        )
        return st, body

    def _ui_session_token(self) -> str:
        st_code, code_body = _unix_json(self.sock_path, "POST", "/admin/ui/login-code", {})
        self.assertEqual(st_code, 200)
        assert code_body is not None
        code = code_body["code"]
        st_login, login_hdrs, _ = _raw_http_request("GET", f"{self.broker.base_url}/login?code={code}")
        self.assertEqual(st_login, 302)
        self.assertEqual(login_hdrs.get("location"), f"/#code={code}")
        self.assertNotIn("set-cookie", login_hdrs)
        port = self.broker.server_address[1]
        st_ex, _, ex_raw = _raw_http_request(
            "POST",
            f"{self.broker.base_url}/admin/session/exchange",
            body={"code": code},
            headers={"Origin": f"http://127.0.0.1:{port}"},
        )
        self.assertEqual(st_ex, 200)
        ex_body = json.loads(ex_raw.decode("utf-8"))
        token = ex_body["session_token"]
        self.assertTrue(token)
        return token

    def test_01_readonly_mode_filters_list_and_blocks_writes(self) -> None:
        grant = self._mint_grant(run_id="run-ro", mode="readonly", allowed_tools=["*"])
        self.upstream.state.clear_executed_calls()

        # tools/list returns ONLY read-only tools (5 of 8 mock tools).
        st, list_body = self._mcp(grant["token"], "tools/list")
        self.assertEqual(st, 200)
        assert list_body is not None
        names = sorted(t["name"] for t in list_body["result"]["tools"])
        self.assertEqual(
            names,
            [
                "datadog__datadog_query_metrics",
                "drive__drive_get_doc",
                "drive__drive_list_docs",
                "pagerduty__pagerduty_get_oncall",
                "slack__slack_read_channel",
            ],
        )

        # Read tool still passes through upstream.
        st_read, read_body = self._mcp(
            grant["token"],
            "tools/call",
            {"name": "slack__slack_read_channel", "arguments": {"channel": "#ops-alerts"}},
        )
        self.assertEqual(st_read, 200)
        assert read_body is not None
        self.assertIn("messages", read_body["result"]["structuredContent"])

        # Every write tool is hard-denied with -32003 and never reaches upstream.
        for write_tool in (
            "slack__slack_add_reaction",
            "slack__slack_post_message",
            "pagerduty__pagerduty_trigger_page",
        ):
            st_w, w_body = self._mcp(
                grant["token"],
                "tools/call",
                {"name": write_tool, "arguments": {"channel": "#ops-alerts", "text": "nope"}},
            )
            self.assertEqual(st_w, 200)
            assert w_body is not None
            self.assertTrue(w_body["result"]["isError"])
            self.assertIn(
                f"Write tool '{write_tool}' blocked in readonly mode",
                w_body["result"]["content"][0]["text"],
            )

        self.assertEqual([c["tool"] for c in self.upstream.state.get_executed_calls()], ["slack_read_channel"])

        st_a, audit_body = _unix_json(self.sock_path, "GET", "/admin/audit?run_id=run-ro&decision=denied")
        self.assertEqual(st_a, 200)
        assert audit_body is not None
        self.assertEqual(len(audit_body["entries"]), 3)
        self.assertEqual(
            sorted(e["tool"] for e in audit_body["entries"]),
            [
                "pagerduty__pagerduty_trigger_page",
                "slack__slack_add_reaction",
                "slack__slack_post_message",
            ],
        )
        self.assertTrue(all(e["mode"] == "readonly" for e in audit_body["entries"]))

    def test_02_live_patch_switches_shadow_readonly_live_and_tools(self) -> None:
        grant = self._mint_grant(run_id="run-switch", mode="shadow", allowed_tools=["*"])
        gid = grant["grant_id"]
        self.upstream.state.clear_executed_calls()

        # Start in shadow: all 8 tools visible, write tool shadowed.
        _, list_s = self._mcp(grant["token"], "tools/list")
        assert list_s is not None
        self.assertEqual(len(list_s["result"]["tools"]), 8)
        _, call_s = self._mcp(
            grant["token"],
            "tools/call",
            {"name": "slack__slack_add_reaction", "arguments": {"channel": "#ops", "timestamp": "1.0", "name": "eyes"}},
        )
        assert call_s is not None
        self.assertFalse(call_s["result"]["isError"])
        self.assertNotIn("structuredContent", call_s["result"])
        self.assertIn("[SHADOW MODE]", call_s["result"]["content"][0]["text"])
        self.assertEqual(self.upstream.state.get_executed_calls(), [])

        # PATCH shadow -> readonly immediately.
        st_p1, p1 = self._patch_grant(gid, {"mode": "readonly"})
        self.assertEqual(st_p1, 200)
        assert p1 is not None
        self.assertEqual(p1["mode"], "readonly")
        self.assertNotIn(grant["token"], json.dumps(p1))
        self.assertIn("mcp_url_masked", p1)

        _, list_r = self._mcp(grant["token"], "tools/list")
        assert list_r is not None
        self.assertEqual(len(list_r["result"]["tools"]), 5)
        _, call_r = self._mcp(
            grant["token"],
            "tools/call",
            {"name": "slack__slack_add_reaction", "arguments": {"channel": "#ops", "timestamp": "1.0", "name": "eyes"}},
        )
        assert call_r is not None
        self.assertTrue(call_r["result"]["isError"])
        self.assertIn(
            "Write tool 'slack__slack_add_reaction' blocked in readonly mode",
            call_r["result"]["content"][0]["text"],
        )
        self.assertEqual(self.upstream.state.get_executed_calls(), [])

        # PATCH readonly -> live immediately.
        st_p2, p2 = self._patch_grant(gid, {"mode": "live"})
        self.assertEqual(st_p2, 200)
        assert p2 is not None
        self.assertEqual(p2["mode"], "live")

        _, list_l = self._mcp(grant["token"], "tools/list")
        assert list_l is not None
        self.assertEqual(len(list_l["result"]["tools"]), 8)
        _, call_l = self._mcp(
            grant["token"],
            "tools/call",
            {"name": "slack__slack_add_reaction", "arguments": {"channel": "#ops", "timestamp": "1.0", "name": "check"}},
        )
        assert call_l is not None
        self.assertTrue(call_l["result"]["structuredContent"]["ok"])
        self.assertEqual([c["tool"] for c in self.upstream.state.get_executed_calls()], ["slack_add_reaction"])

        # PATCH allowed_tools narrows access immediately.
        st_p3, p3 = self._patch_grant(gid, {"allowed_tools": ["drive__*"]})
        self.assertEqual(st_p3, 200)
        assert p3 is not None
        self.assertEqual(p3["allowed_tools"], ["drive__*"])
        _, call_blocked = self._mcp(
            grant["token"],
            "tools/call",
            {"name": "slack__slack_read_channel", "arguments": {"channel": "#ops"}},
        )
        assert call_blocked is not None
        self.assertTrue(call_blocked["result"]["isError"])
        self.assertIn("slack__slack_read_channel", call_blocked["result"]["content"][0]["text"])

        # Validation error cases.
        st_bad_mode, _ = self._patch_grant(gid, {"mode": "yolo"})
        self.assertEqual(st_bad_mode, 400)
        st_empty, _ = self._patch_grant(gid, {})
        self.assertEqual(st_empty, 400)
        st_missing, _ = self._patch_grant("gr_doesnotexist", {"mode": "readonly"})
        self.assertEqual(st_missing, 404)

    def test_03_ui_html_overview_payload_and_zero_secret_leakage(self) -> None:
        # Add a static token record provider scenario using a second broker to also test static status.
        grant = self._mint_grant(run_id="run-overview", mode="shadow", allowed_tools=["*"])
        # Populate tool cache + multiple audit decision types.
        self._mcp(grant["token"], "tools/list")
        self._mcp(grant["token"], "tools/call", {"name": "slack__slack_read_channel", "arguments": {"channel": "#ops"}})
        self._mcp(
            grant["token"],
            "tools/call",
            {"name": "slack__slack_add_reaction", "arguments": {"channel": "#ops", "timestamp": "1.0", "name": "eyes"}},
        )
        self._patch_grant(grant["grant_id"], {"mode": "readonly"})
        self._mcp(
            grant["token"],
            "tools/call",
            {"name": "slack__slack_post_message", "arguments": {"channel": "#ops", "text": "blocked"}},
        )

        # E1/R1: GET / serves the SPA shell with security headers and ZERO admin secret;
        # exchanging a login code returns a Bearer session token (never a cookie).
        session_token = self._ui_session_token()
        st_ui, hdrs, raw_html = _raw_http_request("GET", f"{self.broker.base_url}/")
        self.assertEqual(st_ui, 200)
        self.assertIn("text/html", hdrs.get("content-type", ""))
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertIn("script-src 'nonce-", hdrs.get("content-security-policy", ""))
        html_text = raw_html.decode("utf-8")
        self.assertIn("bouncer &middot; MCP Gateway", html_text)
        self.assertNotIn("Databeets MCP Gateway", html_text)
        self.assertIn('data-theme-choice="system"', html_text)
        self.assertIn('data-theme-choice="light"', html_text)
        self.assertIn('data-theme-choice="dark"', html_text)
        self.assertIn("class=\"brand-icon\"", html_text)
        self.assertIn("<dialog", html_text)
        self.assertIn("color-scheme: light dark", html_text)
        self.assertIn("/admin/session/exchange", html_text)
        self.assertNotIn("innerHTML", html_text)

        # Bearer session token works on /admin/overview.
        st_sess_ov, _, sess_ov, _ = http_json_request(
            "GET",
            f"{self.broker.base_url}/admin/overview",
            headers={"Authorization": f"Bearer {session_token}"},
        )
        self.assertEqual(st_sess_ov, 200)
        assert sess_ov is not None

        # Zero admin secret, session token, upstream OAuth secrets, or raw grant tokens in HTML page.
        upstream_secrets = self.upstream.state.get_all_secrets()
        for sec in upstream_secrets | {self.admin_secret, session_token, grant["token"]}:
            self.assertNotIn(sec, html_text)

        # GET /admin/grants returns required fields with masked token only.
        st_g, grants_body = _unix_json(self.sock_path, "GET", "/admin/grants")
        self.assertEqual(st_g, 200)
        assert grants_body is not None
        g0 = grants_body["grants"][0]
        for key in (
            "grant_id",
            "owner",
            "workflow",
            "lane",
            "run_id",
            "mode",
            "allowed_tools",
            "expires_at",
            "expires_in_seconds",
            "revoked",
            "mcp_url_masked",
        ):
            self.assertIn(key, g0)
        self.assertNotIn(grant["token"], json.dumps(grants_body))

        # GET /admin/overview returns providers + tool counts + grants + summary + newest-first audit.
        st_ov, ov = _unix_json(self.sock_path, "GET", "/admin/overview")
        self.assertEqual(st_ov, 200)
        assert ov is not None
        by_provider = {p["provider"]: p for p in ov["providers"]}
        self.assertEqual(set(by_provider.keys()), set(PROVIDERS))
        self.assertEqual(by_provider["slack"]["tools"], {"total": 3, "read_only": 1, "write": 2})
        self.assertEqual(by_provider["drive"]["tools"], {"total": 2, "read_only": 2, "write": 0})
        self.assertEqual(by_provider["pagerduty"]["tools"], {"total": 2, "read_only": 1, "write": 1})
        self.assertEqual(by_provider["datadog"]["tools"], {"total": 1, "read_only": 1, "write": 0})

        self.assertGreaterEqual(ov["summary"]["allowed"], 2)
        self.assertEqual(ov["summary"]["shadowed"], 1)
        self.assertEqual(ov["summary"]["denied"], 1)
        tool_audits = [e for e in ov["audit"] if e["method"] == "tools/call"]
        self.assertEqual(tool_audits[0]["decision"], "denied")
        self.assertEqual(tool_audits[0]["tool"], "slack__slack_post_message")
        self.assertLessEqual(len(ov["audit"]), 100)

        ov_blob = json.dumps(ov)
        for sec in upstream_secrets | {self.admin_secret, grant["token"]}:
            self.assertNotIn(sec, ov_blob)

        # Register a static OAuthTokenRecord and confirm overview reports status='static' + scope on oauth record.
        static_secret = "static_secret_token_987654321"
        oauth_secret = "oauth_secret_token_123456789"
        self.broker.core.register_oauth_record(
            self.owner,
            "drive",
            OAuthTokenRecord(mcp_url=self.providers[2].mcp_url, access_token=static_secret),
        )
        self.broker.core.register_oauth_record(
            self.owner,
            "datadog",
            OAuthTokenRecord(
                mcp_url=self.providers[3].mcp_url,
                access_token=oauth_secret,
                refresh_token="rt_secret_abcdef123456",
                token_endpoint="https://auth.example.invalid/token",
                expires_at=time.time() + 7200,
                scope="read write",
            ),
        )
        st_ov2, ov2 = _unix_json(self.sock_path, "GET", "/admin/overview")
        self.assertEqual(st_ov2, 200)
        assert ov2 is not None
        by_p2 = {p["provider"]: p for p in ov2["providers"]}
        self.assertEqual(by_p2["drive"]["status"], "static")
        self.assertEqual(by_p2["datadog"]["status"], "healthy")
        self.assertEqual(by_p2["datadog"]["scope"], "read write")
        ov2_blob = json.dumps(ov2)
        for sec in (static_secret, oauth_secret, "rt_secret_abcdef123456"):
            self.assertNotIn(sec, ov2_blob)

        # UI disabled by default on a fresh BouncerServer.
        no_ui = BouncerServer("127.0.0.1", 0, admin_secret=self.admin_secret, providers=self.providers)
        no_ui.start_background()
        try:
            st_404, _, _ = _raw_http_request("GET", f"{no_ui.base_url}/")
            self.assertEqual(st_404, 404)
        finally:
            no_ui.shutdown()
            no_ui.server_close()

    def test_04_origin_and_host_browser_safety(self) -> None:
        grant = self._mint_grant(run_id="run-csrf", mode="shadow", allowed_tools=["*"])
        gid = grant["grant_id"]
        port = self.broker.server_address[1]

        # Cross-origin PATCH with valid UI session token rejected with 403 and mode unchanged.
        sess_hdr = {"Authorization": f"Bearer {self._ui_session_token()}"}
        st_evil, _ = self._patch_grant(
            gid,
            {"mode": "live"},
            headers={**sess_hdr, "Origin": "https://evil.example"},
        )
        self.assertEqual(st_evil, 403)
        st_evil_noauth, _ = self._patch_grant(
            gid,
            {"mode": "live"},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(st_evil_noauth, 403)

        # Wrong port or opaque null origin rejected with 403.
        st_wrong_port, _ = self._patch_grant(
            gid,
            {"mode": "live"},
            headers={**sess_hdr, "Origin": f"http://127.0.0.1:{port + 1}"},
        )
        self.assertEqual(st_wrong_port, 403)
        st_null, _ = self._patch_grant(
            gid,
            {"mode": "live"},
            headers={**sess_hdr, "Origin": "null"},
        )
        self.assertEqual(st_null, 403)

        # Confirm grant mode stayed shadow.
        _, g_body = _unix_json(self.sock_path, "GET", "/admin/grants")
        assert g_body is not None
        self.assertEqual(g_body["grants"][0]["mode"], "shadow")

        # Cross-origin POST and DELETE also rejected with 403.
        st_post, _, _, _ = http_json_request(
            "POST",
            f"{self.broker.base_url}/admin/grants",
            {"owner": self.owner, "workflow": "w", "lane": "l", "run_id": "r", "allowed_tools": ["*"]},
            {**sess_hdr, "Origin": "https://evil.example"},
        )
        self.assertEqual(st_post, 403)
        st_del, _, _, _ = http_json_request(
            "DELETE",
            f"{self.broker.base_url}/admin/grants/{gid}",
            headers={**sess_hdr, "Origin": "https://evil.example"},
        )
        self.assertEqual(st_del, 403)

        # Non-loopback Host header (DNS rebinding) rejected with 403 on UI and /admin/*.
        st_rebind_ui, _, _ = _raw_http_request(
            "GET",
            f"{self.broker.base_url}/",
            headers={"Host": f"evil.example:{port}"},
        )
        self.assertEqual(st_rebind_ui, 403)
        st_rebind_adm, _, _ = _raw_http_request(
            "GET",
            f"{self.broker.base_url}/admin/overview",
            headers={**sess_hdr, "Host": f"evil.example:{port}"},
        )
        self.assertEqual(st_rebind_adm, 403)

        # Same-origin loopback Origins (127.0.0.1 and localhost) succeed with 200.
        st_ok1, body1 = self._patch_grant(
            gid,
            {"mode": "readonly"},
            headers={**sess_hdr, "Origin": f"http://127.0.0.1:{port}"},
        )
        self.assertEqual(st_ok1, 200)
        assert body1 is not None
        self.assertEqual(body1["mode"], "readonly")

        st_ok2, body2 = self._patch_grant(
            gid,
            {"mode": "live"},
            headers={**sess_hdr, "Origin": f"http://localhost:{port}"},
        )
        self.assertEqual(st_ok2, 200)
        assert body2 is not None
        self.assertEqual(body2["mode"], "live")

    def test_05_cli_flags_and_custom_grant_token(self) -> None:
        parser = build_parser()
        # R14: serve accepts --provider and rejects removed fallback-grant flags (--grant-token, --mode).
        serve_args = parser.parse_args(
            [
                "serve",
                "--provider",
                "linear=https://mcp.linear.app/mcp",
            ]
        )
        self.assertEqual(serve_args.provider, ["linear=https://mcp.linear.app/mcp"])
        for removed_flag in (["serve", "--grant-token", "cap_123"], ["serve", "--mode", "readonly"]):
            with self.assertRaises(SystemExit) as ctx:
                import io, sys
                old_err = sys.stderr
                try:
                    sys.stderr = io.StringIO()
                    parser.parse_args(removed_flag)
                finally:
                    sys.stderr = old_err
            self.assertNotEqual(ctx.exception.code, 0)

        # Grant mode & provider flags live on `grant add`.
        g_args = parser.parse_args(
            [
                "grant",
                "add",
                "readonly-agent",
                "--mode",
                "readonly",
            ]
        )
        self.assertEqual(g_args.mode, "readonly")

        reused = self.broker.core.mint_grant(
            owner=self.owner,
            workflow="cli",
            lane="ro",
            run_id="run-reuse",
            allowed_tools=["slack_read_channel"],
            mode="readonly",
            token="cap_preserved_token_123456",
        )
        self.assertEqual(reused["token"], "cap_preserved_token_123456")
        st, body = self._mcp("cap_preserved_token_123456", "ping")
        self.assertEqual(st, 200)
        assert body is not None
        self.assertIn("result", body)

        # Duplicate token rejected.
        with self.assertRaises(ValueError):
            self.broker.core.mint_grant(
                owner=self.owner,
                workflow="cli",
                lane="ro",
                run_id="run-dup",
                allowed_tools=["slack_read_channel"],
                mode="readonly",
                token="cap_preserved_token_123456",
            )

    def test_06_manual_provider_refresh_and_auto_refresh_metadata(self) -> None:
        # 1. Overview and health expose has_refresh_token, can_refresh, last_refreshed_at; UI exposes Refresh now & Auto-refresh.
        st_ov, ov = _unix_json(self.sock_path, "GET", "/admin/overview")
        self.assertEqual(st_ov, 200)
        assert ov is not None
        by_provider = {p["provider"]: p for p in ov["providers"]}
        self.assertTrue(by_provider["slack"]["has_refresh_token"])
        self.assertTrue(by_provider["slack"]["can_refresh"])
        self.assertIsNone(by_provider["slack"]["last_refreshed_at"])
        self.assertEqual(by_provider["slack"]["refresh_count"], 0)

        st_hl, hl = _unix_json(self.sock_path, "GET", "/admin/health")
        self.assertEqual(st_hl, 200)
        assert hl is not None
        hl_by_provider = {p["provider"]: p for p in hl["providers"]}
        self.assertTrue(hl_by_provider["slack"]["has_refresh_token"])
        self.assertTrue(hl_by_provider["slack"]["can_refresh"])
        self.assertIsNone(hl_by_provider["slack"]["last_refreshed_at"])

        sess_hdr = {"Authorization": f"Bearer {self._ui_session_token()}"}
        st_ui, _, raw_html = _raw_http_request("GET", f"{self.broker.base_url}/")
        self.assertEqual(st_ui, 200)
        html_text = raw_html.decode("utf-8")
        self.assertIn('id="btn-refresh"', html_text)
        self.assertIn("Auto-refresh: ON", html_text)
        self.assertIn("/admin/providers/", html_text)
        self.assertIn("/refresh", html_text)

        # Force slack token to be near-expiry so we can observe refreshed expires_in_seconds increase.
        old_access = self.broker.core._credentials[(self.owner, "slack")].access_token
        self.broker.core._credentials[(self.owner, "slack")].expires_at = time.time() + 120.0

        # 2. Cross-origin POST /admin/providers/slack/refresh rejected with 403 and does not rotate token.
        st_evil, _, _, _ = http_json_request(
            "POST",
            f"{self.broker.base_url}/admin/providers/slack/refresh",
            {"owner": self.owner},
            {**sess_hdr, "Origin": "https://evil.example"},
        )
        self.assertEqual(st_evil, 403)
        self.assertEqual(self.broker.core._credentials[(self.owner, "slack")].access_token, old_access)
        self.assertEqual(self.broker.core._credentials[(self.owner, "slack")].refresh_count, 0)

        # 3. Unknown provider returns 404.
        st_404, body_404 = _unix_json(
            self.sock_path,
            "POST",
            "/admin/providers/nonexistent/refresh",
            {"owner": self.owner},
        )
        self.assertEqual(st_404, 404)
        assert body_404 is not None
        self.assertIn("error", body_404)

        # 4. Valid manual refresh (with explicit owner) rotates token, updates counters/expiry, and records audit.
        st_ref, ref_body = _unix_json(
            self.sock_path,
            "POST",
            "/admin/providers/slack/refresh",
            {"owner": self.owner},
        )
        self.assertEqual(st_ref, 200)
        assert ref_body is not None
        self.assertTrue(ref_body["refreshed"])
        self.assertEqual(ref_body["provider"], "slack")
        self.assertEqual(ref_body["owner"], self.owner)
        self.assertEqual(ref_body["status"], "healthy")
        self.assertEqual(ref_body["refresh_count"], 1)
        self.assertTrue(ref_body["has_refresh_token"])
        self.assertTrue(ref_body["can_refresh"])
        self.assertIsNotNone(ref_body["last_refreshed_at"])
        self.assertGreater(ref_body["expires_in_seconds"], 1000.0)

        new_access = self.broker.core._credentials[(self.owner, "slack")].access_token
        self.assertNotEqual(new_access, old_access)

        # Empty-body POST (Content-Length: 0) also succeeds and resolves owner automatically.
        port = self.broker.server_address[1]
        st_empty, _, raw_empty = _raw_http_request(
            "POST",
            f"{self.broker.base_url}/admin/providers/slack/refresh",
            headers={**sess_hdr, "Origin": f"http://127.0.0.1:{port}", "Content-Length": "0"},
        )
        self.assertEqual(st_empty, 200)
        empty_body = json.loads(raw_empty.decode("utf-8"))
        self.assertTrue(empty_body["refreshed"])
        self.assertEqual(empty_body["refresh_count"], 2)

        # Confirm zero token leakage in refresh responses and audit log.
        st_aud, aud_body = _unix_json(self.sock_path, "GET", "/admin/audit")
        self.assertEqual(st_aud, 200)
        assert aud_body is not None
        refresh_entries = [e for e in aud_body["entries"] if e["method"] == "admin/refresh"]
        self.assertEqual(len(refresh_entries), 2)
        self.assertTrue(all(e["decision"] == "allowed" and e["provider"] == "slack" and e["owner"] == self.owner for e in refresh_entries))

        all_secrets = self.upstream.state.get_all_secrets() | {self.admin_secret, old_access, new_access}
        combined_text = json.dumps(ref_body) + json.dumps(empty_body) + json.dumps(aud_body)
        for sec in all_secrets:
            self.assertNotIn(sec, combined_text)

        # 5. Manual refresh on a static / non-refreshable credential returns 401 and does NOT revoke it.
        static_secret = "static_healthy_token_abcdef123456"
        self.broker.core.register_oauth_record(
            self.owner,
            "drive",
            OAuthTokenRecord(mcp_url=self.providers[2].mcp_url, access_token=static_secret),
        )
        st_ov_pre, ov_pre = _unix_json(self.sock_path, "GET", "/admin/overview")
        self.assertEqual(st_ov_pre, 200)
        assert ov_pre is not None
        drive_pre = {p["provider"]: p for p in ov_pre["providers"]}["drive"]
        self.assertFalse(drive_pre["has_refresh_token"])
        self.assertFalse(drive_pre["can_refresh"])
        self.assertEqual(drive_pre["status"], "static")

        st_static, body_static = _unix_json(
            self.sock_path,
            "POST",
            "/admin/providers/drive/refresh",
            {"owner": self.owner},
        )
        self.assertEqual(st_static, 401)
        assert body_static is not None
        self.assertTrue(body_static["needs_auth"])
        self.assertIn("hint", body_static)
        self.assertNotIn(static_secret, json.dumps(body_static))

        # Verify static credential is still healthy and NOT revoked.
        drive_cred = self.broker.core._credentials[(self.owner, "drive")]
        self.assertFalse(drive_cred.revoked)
        self.assertEqual(drive_cred.access_token, static_secret)

        st_ov_post, ov_post = _unix_json(self.sock_path, "GET", "/admin/overview")
        self.assertEqual(st_ov_post, 200)
        assert ov_post is not None
        drive_post = {p["provider"]: p for p in ov_post["providers"]}["drive"]
        self.assertEqual(drive_post["status"], "static")
        self.assertFalse(drive_post["needs_auth"])
        self.assertFalse(drive_post["has_refresh_token"])
        self.assertFalse(drive_post["can_refresh"])

    def test_07_add_provider_ui_favicon_oauth_banner_and_overview_meta(self) -> None:
        self._ui_session_token()
        st_ui, hdrs, raw_html = _raw_http_request("GET", f"{self.broker.base_url}/")
        self.assertEqual(st_ui, 200)
        csp = hdrs.get("content-security-policy", "")
        self.assertIn("script-src 'nonce-", csp)
        self.assertIn("img-src 'self' data:", csp)

        html_text = raw_html.decode("utf-8")
        # Dedicated HTTP favicon routes (/favicon.svg, /favicon.ico, /favicon.png) & zero innerHTML
        self.assertIn('rel="icon" type="image/png" sizes="64x64" href="/favicon.png?v=2"', html_text)
        self.assertIn('rel="shortcut icon" href="/favicon.ico?v=2"', html_text)
        self.assertIn('rel="icon" href="/favicon.svg?v=2" type="image/svg+xml"', html_text)
        self.assertIn('rel="apple-touch-icon" sizes="64x64" href="/favicon.png?v=2"', html_text)
        self.assertNotIn("innerHTML", html_text)

        for fav_path, expected_ctype in (
            ("/favicon.svg", "image/svg+xml"),
            ("/favicon.ico", "image/x-icon"),
            ("/favicon.png", "image/png"),
        ):
            st_fav, hdrs_fav, raw_fav = _raw_http_request("GET", f"{self.broker.base_url}{fav_path}")
            self.assertEqual(st_fav, 200)
            self.assertIn(expected_ctype, hdrs_fav.get("content-type", ""))
            self.assertGreater(len(raw_fav), 50)

        # + Add Provider button & native <dialog> modal with clipboard CLI flows (no password inputs, T1/F1)
        self.assertIn('id="add-provider-btn"', html_text)
        self.assertIn("+ Add Provider", html_text)
        self.assertIn('<dialog id="add-provider-dialog"', html_text)
        self.assertIn("OAuth (Auto / DCR)", html_text)
        self.assertIn("OAuth (Public Client ID)", html_text)
        self.assertIn("API Key / Static Token (CLI)", html_text)
        self.assertIn("OAuth App Secret (CLI)", html_text)
        self.assertIn("Save &amp; Connect with OAuth", html_text)
        self.assertIn("--from-clipboard --clear-clipboard", html_text)
        self.assertNotIn('type="password"', html_text)
        self.assertIn('action="/admin/providers"', html_text)

        # Dynamic provider API endpoints & server-bound OAuth flash banner wiring (S11)
        self.assertIn("/admin/providers", html_text)
        self.assertIn("/oauth/start", html_text)
        self.assertIn('id="oauth-banner"', html_text)
        self.assertIn('params.get("oauth_flash")', html_text)
        self.assertIn("/admin/oauth-flash/", html_text)
        self.assertIn("window.history.replaceState", html_text)
        self.assertIn("Confirm remove provider", html_text)

        # Default broker overview exposes allow_dynamic_providers=True and config_path=None
        st_ov, ov = _unix_json(self.sock_path, "GET", "/admin/overview")
        self.assertEqual(st_ov, 200)
        assert ov is not None
        self.assertIn("allow_dynamic_providers", ov)
        self.assertIn("config_path", ov)
        self.assertTrue(ov["allow_dynamic_providers"])
        self.assertIsNone(ov["config_path"])

        # Configured broker exposes exact config_path and allow_dynamic_providers=False
        locked_dir = Path(tempfile.mkdtemp(prefix="bl-", dir="/tmp"))
        os.chmod(locked_dir, 0o700)
        locked_sock = locked_dir / "b.sock"
        try:
          with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "bouncer.toml"
            locked = BouncerServer(
                "127.0.0.1",
                0,
                admin_secret=self.admin_secret,
                providers=self.providers,
                enable_ui=True,
                config_path=cfg_path,
                allow_dynamic_providers=False,
                socket_path=locked_sock,
            )
            locked.start_background()
            try:
                st_lov, lov = _unix_json(locked_sock, "GET", "/admin/overview")
                self.assertEqual(st_lov, 200)
                assert lov is not None
                self.assertFalse(lov["allow_dynamic_providers"])
                self.assertEqual(lov["config_path"], str(cfg_path))
            finally:
                locked.shutdown()
                locked.server_close()
        finally:
            shutil.rmtree(locked_dir, ignore_errors=True)

    def test_08_per_grant_allowed_providers_isolation_and_no_cache_clobber(self) -> None:
        # Spy on upstream provider calls so we can prove disallowed providers are never touched.
        upstream_calls: list[tuple[str, str]] = []
        orig_call = self.broker.core._call_upstream_mcp

        def _spy_call(owner: str, provider: str, payload: dict, *args: object, **kwargs: object) -> dict:
            upstream_calls.append((provider, str(payload.get("method", ""))))
            return orig_call(owner, provider, payload, *args, **kwargs)  # type: ignore[arg-type]

        self.broker.core._call_upstream_mcp = _spy_call  # type: ignore[method-assign]
        try:
            # Revoke drive credential completely so touching drive would fail with needs_auth.
            self.broker.core._credentials[(self.owner, "drive")].revoked = True
            self.broker.core._credentials[(self.owner, "drive")].last_error = "drive revoked for test"

            slack_grant = self._mint_grant(
                run_id="run-slack-only",
                mode="live",
                allowed_tools=["*"],
                allowed_providers=["slack"],
            )
            self.assertEqual(slack_grant["allowed_providers"], ["slack"])

            # /admin/grants and /admin/overview expose allowed_providers.
            st_g, grants_body = _unix_json(self.sock_path, "GET", "/admin/grants")
            self.assertEqual(st_g, 200)
            assert grants_body is not None
            self.assertEqual(grants_body["grants"][0]["allowed_providers"], ["slack"])

            # 1. tools/list on slack-scoped grant returns ONLY slack tools, never touches drive, and has no needsAuth.
            st_l, list_body = self._mcp(slack_grant["token"], "tools/list")
            self.assertEqual(st_l, 200)
            assert list_body is not None
            slack_names = sorted(t["name"] for t in list_body["result"]["tools"])
            self.assertEqual(
                slack_names,
                ["slack__slack_add_reaction", "slack__slack_post_message", "slack__slack_read_channel"],
            )
            self.assertNotIn("_meta", list_body["result"])
            self.assertEqual({p for p, _ in upstream_calls}, {"slack"})

            # 2. tools/call on uncached drive tool is denied with -32003 + denied audit, without touching drive.
            upstream_calls.clear()
            st_deny1, deny1 = self._mcp(
                slack_grant["token"],
                "tools/call",
                {"name": "drive__drive_get_doc", "arguments": {"doc_id": "doc-1"}},
            )
            self.assertEqual(st_deny1, 200)
            assert deny1 is not None
            self.assertTrue(deny1["result"]["isError"])
            self.assertIn("provider 'drive' not allowed by grant", deny1["result"]["content"][0]["text"])
            self.assertNotIn("drive", {p for p, _ in upstream_calls})

            # 3. Restore healthy drive credential; discover via drive-scoped grant and verify NO cache clobbering.
            drive_creds = self.upstream.state.get_initial_credentials("drive")
            self.broker.core.register_credential(
                self.owner,
                "drive",
                access_token=drive_creds["access_token"],
                refresh_token=drive_creds["refresh_token"],
                expires_at=drive_creds["expires_at"],
            )
            drive_grant = self._mint_grant(
                run_id="run-drive-only",
                mode="live",
                allowed_tools=["*"],
                allowed_providers=["drive"],
            )
            all_grant = self._mint_grant(
                run_id="run-all-prov",
                mode="live",
                allowed_tools=["*"],
                allowed_providers=["*"],
            )

            upstream_calls.clear()
            st_dl, drive_list = self._mcp(drive_grant["token"], "tools/list")
            self.assertEqual(st_dl, 200)
            assert drive_list is not None
            self.assertEqual(
                sorted(t["name"] for t in drive_list["result"]["tools"]),
                ["drive__drive_get_doc", "drive__drive_list_docs"],
            )
            self.assertEqual({p for p, _ in upstream_calls}, {"drive"})

            # Both slack AND drive remain cached in _tool_cache and visible in /admin/overview!
            st_ov, ov = _unix_json(self.sock_path, "GET", "/admin/overview")
            self.assertEqual(st_ov, 200)
            assert ov is not None
            by_p = {p["provider"]: p for p in ov["providers"]}
            self.assertEqual(by_p["slack"]["tools"]["total"], 3)
            self.assertEqual(by_p["drive"]["tools"]["total"], 2)

            # 4. Now that drive__drive_get_doc IS cached, slack-scoped grant calling drive__drive_get_doc is denied immediately
            #    (0 upstream calls, -32003, denied audit entry).
            upstream_calls.clear()
            st_deny2, deny2 = self._mcp(
                slack_grant["token"],
                "tools/call",
                {"name": "drive__drive_get_doc", "arguments": {"doc_id": "doc-2"}},
            )
            self.assertEqual(st_deny2, 200)
            assert deny2 is not None
            self.assertTrue(deny2["result"]["isError"])
            self.assertIn("provider 'drive' not allowed by grant", deny2["result"]["content"][0]["text"])
            self.assertEqual(upstream_calls, [])

            st_a, audit_body = _unix_json(
                self.sock_path,
                "GET",
                "/admin/audit?run_id=run-slack-only&decision=denied",
            )
            self.assertEqual(st_a, 200)
            assert audit_body is not None
            self.assertGreaterEqual(len(audit_body["entries"]), 2)
            self.assertTrue(
                all(
                    e["provider"] == "drive" and e["reason"] == "provider 'drive' not allowed by grant"
                    for e in audit_body["entries"]
                )
            )

            # 5. Concurrent tools/list across slack-only, drive-only, and wildcard grants do not clobber each other.
            results: dict[str, list[str]] = {}
            errors: list[Exception] = []

            def _worker(label: str, tok: str) -> None:
                try:
                    st_w, body_w = self._mcp(tok, "tools/list")
                    assert st_w == 200 and body_w is not None
                    results[label] = sorted(t["name"] for t in body_w["result"]["tools"])
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [
                threading.Thread(target=_worker, args=("slack", slack_grant["token"])),
                threading.Thread(target=_worker, args=("drive", drive_grant["token"])),
                threading.Thread(target=_worker, args=("all", all_grant["token"])),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
            self.assertEqual(errors, [])
            self.assertEqual(
                results["slack"],
                ["slack__slack_add_reaction", "slack__slack_post_message", "slack__slack_read_channel"],
            )
            self.assertEqual(results["drive"], ["drive__drive_get_doc", "drive__drive_list_docs"])
            self.assertEqual(len(results["all"]), 8)

            # Re-listing with slack-only afterwards still preserves all 8 cached tools across all 4 providers.
            self._mcp(slack_grant["token"], "tools/list")
            self.assertEqual(len(self.broker.core._tool_cache), 8)
        finally:
            self.broker.core._call_upstream_mcp = orig_call  # type: ignore[method-assign]

    def test_09_live_patch_allowed_providers_validation_and_ui_script_check(self) -> None:
        grant = self._mint_grant(
            run_id="run-patch-prov",
            mode="live",
            allowed_tools=["*"],
            allowed_providers=["slack"],
        )
        gid = grant["grant_id"]

        # Initially drive is denied (P3: MCP tool result with isError=True).
        _, deny_pre = self._mcp(grant["token"], "tools/call", {"name": "drive__drive_get_doc", "arguments": {"doc_id": "d1"}})
        assert deny_pre is not None
        self.assertTrue(deny_pre["result"]["isError"])
        self.assertIn("provider 'drive' not allowed by grant", deny_pre["result"]["content"][0]["text"])

        # Live PATCH adding drive takes effect immediately.
        st_p1, p1 = self._patch_grant(gid, {"allowed_providers": ["slack", "drive"]})
        self.assertEqual(st_p1, 200)
        assert p1 is not None
        self.assertEqual(p1["allowed_providers"], ["slack", "drive"])

        _, list_2 = self._mcp(grant["token"], "tools/list")
        assert list_2 is not None
        self.assertEqual(len(list_2["result"]["tools"]), 5)
        _, ok_drive = self._mcp(grant["token"], "tools/call", {"name": "drive__drive_get_doc", "arguments": {"doc_id": "d1"}})
        assert ok_drive is not None
        self.assertIn("result", ok_drive)

        # Live PATCH updating both mode and allowed_providers together.
        st_p2, p2 = self._patch_grant(gid, {"mode": "readonly", "allowed_providers": ["drive"]})
        self.assertEqual(st_p2, 200)
        assert p2 is not None
        self.assertEqual(p2["mode"], "readonly")
        self.assertEqual(p2["allowed_providers"], ["drive"])

        # Live PATCH back to wildcard ["*"] restores all providers (still readonly -> 5 read tools).
        st_p3, p3 = self._patch_grant(gid, {"allowed_providers": ["*"]})
        self.assertEqual(st_p3, 200)
        assert p3 is not None
        self.assertEqual(p3["allowed_providers"], ["*"])
        _, list_all_ro = self._mcp(grant["token"], "tools/list")
        assert list_all_ro is not None
        self.assertEqual(len(list_all_ro["result"]["tools"]), 5)

        # Audit log recorded the live grant updates.
        _, aud = _unix_json(self.sock_path, "GET", "/admin/audit?run_id=run-patch-prov")
        assert aud is not None
        update_entries = [e for e in aud["entries"] if e["method"] == "admin/grant_update"]
        self.assertEqual(len(update_entries), 3)

        # Invalid allowed_providers rejected with 400 on POST and PATCH; failed PATCH does not partially mutate mode.
        for bad_payload in (
            {"allowed_providers": []},
            {"allowed_providers": ["nonexistent"]},
            {"allowed_providers": "slack"},
            {"allowed_providers": [123]},
            {"mode": "live", "allowed_providers": ["nonexistent"]},
        ):
            st_bad, _ = self._patch_grant(gid, bad_payload)
            self.assertEqual(st_bad, 400, f"Expected 400 for PATCH {bad_payload!r}")

        _, g_after = _unix_json(self.sock_path, "GET", "/admin/grants")
        assert g_after is not None
        matched = [g for g in g_after["grants"] if g["grant_id"] == gid][0]
        self.assertEqual(matched["mode"], "readonly")
        self.assertEqual(matched["allowed_providers"], ["*"])

        for bad_post in ([], ["nonexistent"], "slack"):
            st_post_bad, _ = _unix_json(
                self.sock_path,
                "POST",
                "/admin/grants",
                {
                    "owner": self.owner,
                    "workflow": "w",
                    "lane": "l",
                    "run_id": "r-bad",
                    "allowed_tools": ["*"],
                    "allowed_providers": bad_post,
                },
            )
            self.assertEqual(st_post_bad, 400, f"Expected 400 for POST allowed_providers={bad_post!r}")

        # Web UI HTML includes grant-providers-fieldset & allowed_providers wiring, zero innerHTML, valid JS.
        self._ui_session_token()
        st_ui, _, raw_html = _raw_http_request("GET", f"{self.broker.base_url}/")
        self.assertEqual(st_ui, 200)
        html_text = raw_html.decode("utf-8")
        self.assertIn('id="grant-providers-fieldset"', html_text)
        self.assertIn('id="grant-provider-all"', html_text)
        self.assertIn("allowed_providers", html_text)
        self.assertIn("provider-pills", html_text)
        self.assertIn("updateGrantProviders", html_text)
        self.assertNotIn("innerHTML", html_text)

        node_bin = shutil.which("node")
        if node_bin:
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", html_text, flags=re.S)
            self.assertGreaterEqual(len(scripts), 2, "dashboard missing script blocks")
            for idx, src in enumerate(scripts):
                with tempfile.NamedTemporaryFile("w", suffix=".js", delete=True) as js_file:
                    js_file.write(src)
                    js_file.flush()
                    proc = subprocess.run([node_bin, "--check", js_file.name], capture_output=True, text=True)
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"dashboard script block #{idx} failed node --check: {proc.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
