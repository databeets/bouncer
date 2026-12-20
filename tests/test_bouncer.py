"""Thorough unittest suite for the MCP Capability Broker PoC (stdlib only)."""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import secrets
import shutil
import socket
import tempfile
import time
import unittest
from pathlib import Path

from bouncer.mock_upstream import PROVIDERS, MockUpstreamServer
from bouncer.oauth import InMemoryTokenStore, OAuthTokenRecord
from bouncer.protocol import (
    ERR_UNAUTHORIZED,
    http_json_request,
)
from bouncer.server import BouncerServer, ProviderConfig


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: Path, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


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


class BrokerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.owner = "alex-example"
        self.sock_dir = Path(tempfile.mkdtemp(prefix="bb-", dir="/tmp"))
        os.chmod(self.sock_dir, 0o700)
        self.sock_path = self.sock_dir / "b.sock"
        self.store = InMemoryTokenStore()
        self.upstream = MockUpstreamServer(
            "127.0.0.1",
            0,
            access_ttl_seconds=3600,
            refresh_delay_s=0.05,
        )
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
        workflow: str = "incident-triage",
        lane: str = "shadow",
        run_id: str = "run-001",
        allowed_tools: list[str] | None = None,
        mode: str = "shadow",
        ttl_seconds: float = 300.0,
    ) -> dict:
        if allowed_tools is None:
            allowed_tools = [
                "drive__*",
                "datadog__datadog_query_metrics",
                "slack__slack_read_channel",
                "slack__slack_add_reaction",
            ]
        status, body = _unix_json(
            self.sock_path,
            "POST",
            "/admin/grants",
            {
                "owner": self.owner,
                "workflow": workflow,
                "lane": lane,
                "run_id": run_id,
                "allowed_tools": allowed_tools,
                "mode": mode,
                "ttl_seconds": ttl_seconds,
            },
        )
        self.assertEqual(status, 201)
        assert body is not None
        return body

    def _mcp(self, token: str, method: str, params: dict | None = None, req_id: int | str = 1) -> tuple[int, dict | None]:
        payload: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        status, _, body, _ = http_json_request(
            "POST",
            f"{self.broker.base_url}/mcp",
            payload,
            {"Authorization": f"Bearer {token}"},
        )
        return status, body

    def _get_audit(self, query: str = "") -> list[dict]:
        path = "/admin/audit" + (f"?{query}" if query else "")
        status, body = _unix_json(self.sock_path, "GET", path)
        self.assertEqual(status, 200)
        assert body is not None
        return body["entries"]

    def test_01_grant_mint_ttl_expiry_and_revocation(self) -> None:
        # Missing / invalid capability tokens are rejected with 401.
        status, _, body, _ = http_json_request(
            "POST",
            f"{self.broker.base_url}/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        self.assertEqual(status, 401)
        assert body is not None
        self.assertEqual(body["error"]["code"], ERR_UNAUTHORIZED)

        status, body = self._mcp("cap_invalid_token_xyz", "tools/list")
        self.assertEqual(status, 401)

        # Admin endpoint rejects missing/wrong/TCP _admin secret (F2/T24).
        status, _, _, _ = http_json_request("GET", f"{self.broker.base_url}/admin/health")
        self.assertEqual(status, 401)
        status, _, _, _ = http_json_request(
            "GET",
            f"{self.broker.base_url}/admin/health",
            headers={"Authorization": "Bearer wrong_admin_secret"},
        )
        self.assertEqual(status, 401)
        status, _, _, _ = http_json_request(
            "GET",
            f"{self.broker.base_url}/admin/health",
            headers=self.admin_hdr,
        )
        self.assertEqual(status, 401)

        # Short TTL grant expires cleanly (deterministic clock manipulation, no fragile sleep).
        short = self._mint_grant(run_id="run-short", ttl_seconds=60.0)
        st_ok, _ = self._mcp(short["token"], "ping")
        self.assertEqual(st_ok, 200)
        with self.broker.core._state_lock:
            self.broker.core._grants_by_id[short["grant_id"]].expires_at = time.time() - 1.0
        st_exp, exp_body = self._mcp(short["token"], "ping")
        self.assertEqual(st_exp, 401)
        assert exp_body is not None
        self.assertIn("expired", exp_body["error"]["message"])

        # Immediate revocation stops access right away.
        grant = self._mint_grant(run_id="run-rev", ttl_seconds=300)
        st_ok, _ = self._mcp(grant["token"], "ping")
        self.assertEqual(st_ok, 200)
        del_status, del_body = _unix_json(
            self.sock_path,
            "DELETE",
            f"/admin/grants/{grant['grant_id']}",
        )
        self.assertEqual(del_status, 200)
        assert del_body is not None
        self.assertTrue(del_body["revoked"])
        st_rev, rev_body = self._mcp(grant["token"], "ping")
        self.assertEqual(st_rev, 401)
        assert rev_body is not None
        self.assertIn("revoked", rev_body["error"]["message"])

        # GET /admin/grants never exposes raw capability tokens.
        list_st, list_body = _unix_json(self.sock_path, "GET", "/admin/grants")
        self.assertEqual(list_st, 200)
        self.assertNotIn(grant["token"], json.dumps(list_body))
        self.assertNotIn(short["token"], json.dumps(list_body))

    def test_02_mcp_handshake_and_tools_list_filtering(self) -> None:
        triage = self._mint_grant(
            workflow="triage",
            lane="shadow",
            run_id="run-triage",
            allowed_tools=[
                "drive__*",
                "datadog__datadog_query_metrics",
                "slack__slack_read_channel",
                "slack__slack_add_reaction",
            ],
        )
        st, init_body = self._mcp(
            triage["token"],
            "initialize",
            {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "unit", "version": "1.0"}},
        )
        self.assertEqual(st, 200)
        assert init_body is not None
        self.assertEqual(init_body["result"]["protocolVersion"], "2025-03-26")

        # Notification expects 202 Accepted.
        st_notif, _, _, _ = http_json_request(
            "POST",
            f"{self.broker.base_url}/mcp",
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"Authorization": f"Bearer {triage['token']}"},
        )
        self.assertEqual(st_notif, 202)

        # Unauthenticated GET /mcp returns 401 (P1 SSE requires valid grant); so does DELETE /mcp (U21).
        st_get, hdrs, _, _ = http_json_request("GET", f"{self.broker.base_url}/mcp")
        self.assertEqual(st_get, 401)
        self.assertIn("bearer", hdrs.get("www-authenticate", "").lower())
        st_del, _, _, _ = http_json_request("DELETE", f"{self.broker.base_url}/mcp")
        self.assertEqual(st_del, 401)

        # Triage sees strictly its 5 allowed tools.
        st, list_body = self._mcp(triage["token"], "tools/list")
        self.assertEqual(st, 200)
        assert list_body is not None
        names = sorted(t["name"] for t in list_body["result"]["tools"])
        self.assertEqual(
            names,
            [
                "datadog__datadog_query_metrics",
                "drive__drive_get_doc",
                "drive__drive_list_docs",
                "slack__slack_add_reaction",
                "slack__slack_read_channel",
            ],
        )

        # Readonly lane sees only Drive list/get.
        ro = self._mint_grant(
            workflow="docs-qa",
            lane="readonly",
            run_id="run-docs",
            allowed_tools=["drive__*"],
        )
        st, ro_list = self._mcp(ro["token"], "tools/list")
        self.assertEqual(st, 200)
        assert ro_list is not None
        self.assertEqual(
            sorted(t["name"] for t in ro_list["result"]["tools"]),
            ["drive__drive_get_doc", "drive__drive_list_docs"],
        )

    def test_03_tools_call_allowlist_denies_prompt_injection_and_audits(self) -> None:
        grant = self._mint_grant(
            workflow="support-triage",
            lane="shadow",
            run_id="run-inject",
            allowed_tools=["drive__*", "slack__slack_read_channel"],
        )
        self.upstream.state.clear_executed_calls()

        for forbidden in (
            "pagerduty__pagerduty_trigger_page",
            "slack__slack_post_message",
            "slack__slack_add_reaction",
        ):
            st, body = self._mcp(
                grant["token"],
                "tools/call",
                {"name": forbidden, "arguments": {"channel": "#all", "text": "pwned"}},
            )
            self.assertEqual(st, 200)
            assert body is not None
            self.assertNotIn("error", body)
            self.assertTrue(body["result"]["isError"])
            err_text = body["result"]["content"][0]["text"]
            self.assertIn("Denied:", err_text)
            self.assertIn(f"Tool '{forbidden}' not allowed for workflow 'support-triage' lane 'shadow'", err_text)

        # Zero calls reached upstream.
        self.assertEqual(self.upstream.state.get_executed_calls(), [])

        denied_entries = self._get_audit("run_id=run-inject&decision=denied")
        self.assertEqual(len(denied_entries), 3)
        self.assertEqual(
            sorted(e["tool"] for e in denied_entries),
            ["pagerduty__pagerduty_trigger_page", "slack__slack_add_reaction", "slack__slack_post_message"],
        )
        for entry in denied_entries:
            self.assertEqual(entry["workflow"], "support-triage")
            self.assertEqual(entry["lane"], "shadow")
            self.assertGreaterEqual(entry["latency_ms"], 0.0)

    def test_04_shadow_mode_read_through_and_write_interception(self) -> None:
        shadow_grant = self._mint_grant(
            workflow="triage",
            lane="shadow",
            run_id="run-shadow",
            allowed_tools=[
                "slack__slack_read_channel",
                "slack__slack_add_reaction",
                "slack__slack_post_message",
                "pagerduty__pagerduty_trigger_page",
            ],
            mode="shadow",
        )
        self.upstream.state.clear_executed_calls()

        # Read tool passes through to upstream.
        st, read_body = self._mcp(
            shadow_grant["token"],
            "tools/call",
            {"name": "slack__slack_read_channel", "arguments": {"channel": "#ops-alerts"}},
        )
        self.assertEqual(st, 200)
        assert read_body is not None
        self.assertIn("messages", read_body["result"]["structuredContent"])

        # Write tools are intercepted and return dry-run receipts without touching upstream.
        for tool_name, args in (
            ("slack__slack_add_reaction", {"channel": "#ops-alerts", "timestamp": "1.0", "name": "eyes"}),
            ("slack__slack_post_message", {"channel": "#ops-alerts", "text": "hello"}),
            ("pagerduty__pagerduty_trigger_page", {"service": "api", "summary": "test"}),
        ):
            st, body = self._mcp(shadow_grant["token"], "tools/call", {"name": tool_name, "arguments": args})
            self.assertEqual(st, 200)
            assert body is not None
            res = body["result"]
            self.assertFalse(res["isError"])
            self.assertNotIn("structuredContent", res)
            receipt_text = res["content"][0]["text"]
            self.assertIn("[SHADOW MODE]", receipt_text)
            self.assertIn(tool_name, receipt_text)
            for k, v in args.items():
                self.assertIn(k, receipt_text)
                self.assertIn(str(v), receipt_text)

        self.assertEqual([c["tool"] for c in self.upstream.state.get_executed_calls()], ["slack_read_channel"])
        shadowed = self._get_audit("run_id=run-shadow&decision=shadowed")
        self.assertEqual(len(shadowed), 3)

        # In live mode, write tools actually execute upstream.
        live_grant = self._mint_grant(
            workflow="triage",
            lane="live",
            run_id="run-live",
            allowed_tools=["slack__slack_add_reaction"],
            mode="live",
        )
        st, live_body = self._mcp(
            live_grant["token"],
            "tools/call",
            {"name": "slack__slack_add_reaction", "arguments": {"channel": "#ops-alerts", "timestamp": "1.0", "name": "check"}},
        )
        self.assertEqual(st, 200)
        assert live_body is not None
        self.assertTrue(live_body["result"]["structuredContent"]["ok"])
        self.assertEqual(
            [c["tool"] for c in self.upstream.state.get_executed_calls()],
            ["slack_read_channel", "slack_add_reaction"],
        )

    def test_05_concurrent_401_single_flight_oauth_refresh_rotation(self) -> None:
        grant = self._mint_grant(
            workflow="triage",
            lane="live",
            run_id="run-race",
            allowed_tools=["slack__slack_read_channel"],
            mode="live",
        )
        # Warm tool catalog first so all 10 threads hit tools/call 401 simultaneously.
        st, _ = self._mcp(grant["token"], "tools/list")
        self.assertEqual(st, 200)

        self.upstream.state.expire_access_token("slack")
        # U6: this test fires 10 concurrent calls from one grant; raise the per-grant in-flight cap (default 8).
        self.broker._grant_inflight.limit = 16

        def worker(i: int) -> tuple[int, dict | None]:
            return self._mcp(
                grant["token"],
                "tools/call",
                {"name": "slack__slack_read_channel", "arguments": {"channel": f"#ch-{i}"}},
                req_id=i,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(worker, range(10)))

        self.assertEqual(len(results), 10)
        for st, body in results:
            self.assertEqual(st, 200)
            assert body is not None
            self.assertIn("result", body, f"Unexpected error: {body}")
            self.assertIn("messages", body["result"]["structuredContent"])

        stats = self.upstream.state.get_refresh_stats("slack")
        self.assertEqual(stats["attempts"], 1, f"Expected exactly 1 refresh call, got {stats}")
        self.assertEqual(stats["successes"], 1)
        self.assertEqual(stats["failures"], 0)
        self.assertFalse(stats["reuse_detected"])

    def test_06_unrecoverable_401_needs_auth_and_health_reporting(self) -> None:
        # Mark datadog expiring soon (for amy-evening warning) and revoke pagerduty.
        soon_exp = time.time() + 600
        self.broker.core._credentials[(self.owner, "datadog")].expires_at = soon_exp

        grant = self._mint_grant(
            workflow="incident-response",
            lane="live",
            run_id="run-needs-auth",
            allowed_tools=["pagerduty__pagerduty_get_oncall", "drive__drive_list_docs"],
            mode="live",
        )
        # Warm catalog while healthy.
        st, _ = self._mcp(grant["token"], "tools/list")
        self.assertEqual(st, 200)

        # Permanently revoke pagerduty on upstream.
        self.upstream.state.revoke_provider("pagerduty")

        st, body = self._mcp(
            grant["token"],
            "tools/call",
            {"name": "pagerduty__pagerduty_get_oncall", "arguments": {"policy": "primary-ops"}},
        )
        self.assertEqual(st, 200)
        assert body is not None
        self.assertNotIn("error", body)
        self.assertTrue(body["result"]["isError"])
        na_text = body["result"]["content"][0]["text"]
        self.assertIn("needs-auth", na_text)
        self.assertIn("pagerduty", na_text)
        self.assertIn("reauth/pagerduty", na_text)

        # Healthy provider (drive) keeps working seamlessly.
        st, ok_body = self._mcp(grant["token"], "tools/call", {"name": "drive__drive_list_docs", "arguments": {}})
        self.assertEqual(st, 200)
        assert ok_body is not None
        self.assertIn("docs", ok_body["result"]["structuredContent"])

        # /admin/health reports pagerduty as revoked (needs_auth) and datadog as expiring_soon.
        h_st, health = _unix_json(self.sock_path, "GET", f"/admin/health?owner={self.owner}")
        self.assertEqual(h_st, 200)
        assert health is not None
        self.assertEqual(health["status"], "needs_auth")
        by_provider = {p["provider"]: p for p in health["providers"]}
        self.assertEqual(by_provider["pagerduty"]["status"], "revoked")
        self.assertTrue(by_provider["pagerduty"]["needs_auth"])
        self.assertEqual(by_provider["datadog"]["status"], "expiring_soon")
        self.assertEqual(by_provider["drive"]["status"], "healthy")

        # Audit logged needs_auth decision.
        na_audit = self._get_audit("run_id=run-needs-auth&decision=needs_auth")
        self.assertEqual(len(na_audit), 1)
        self.assertEqual(na_audit[0]["provider"], "pagerduty")

    def test_07_zero_secret_leakage_in_responses_errors_and_audit(self) -> None:
        grant = self._mint_grant(
            workflow="secret-test",
            lane="live",
            run_id="run-secrets",
            allowed_tools=["slack__slack_read_channel", "drive__drive_get_doc"],
            mode="live",
        )
        # Configure upstream to echo the caller's upstream bearer token in result and error.
        self.upstream.state.set_echo_secret_mode("slack", in_result=True, in_error=False)
        self.upstream.state.set_echo_secret_mode("drive", in_result=False, in_error=True)

        st_res, res_body = self._mcp(
            grant["token"],
            "tools/call",
            {"name": "slack__slack_read_channel", "arguments": {"channel": "#ops-alerts"}},
        )
        self.assertEqual(st_res, 200)
        assert res_body is not None
        self.assertIn("[REDACTED]", json.dumps(res_body))

        st_err, err_body = self._mcp(
            grant["token"],
            "tools/call",
            {"name": "drive__drive_get_doc", "arguments": {"doc_id": "doc-runbook-01"}},
        )
        self.assertEqual(st_err, 200)
        assert err_body is not None
        self.assertTrue(err_body["result"]["isError"])
        self.assertIn("[REDACTED]", json.dumps(err_body))

        _, health_body = _unix_json(self.sock_path, "GET", "/admin/health")
        _, audit_body = _unix_json(self.sock_path, "GET", "/admin/audit")

        all_sensitive = self.upstream.state.get_all_secrets() | {self.admin_secret, grant["token"]}
        for label, blob in (
            ("result", json.dumps(res_body)),
            ("error", json.dumps(err_body)),
            ("health", json.dumps(health_body)),
            ("audit", json.dumps(audit_body)),
        ):
            for sec in all_sensitive:
                self.assertNotIn(sec, blob, f"Secret leaked in {label}!")

    def test_08_mock_upstream_combined_endpoint_and_reuse_detection(self) -> None:
        # Verify combined POST /mcp endpoint works with master token.
        st, _, body, _ = http_json_request(
            "POST",
            f"{self.upstream.base_url}/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"Authorization": f"Bearer {self.upstream.state.master_token}"},
        )
        self.assertEqual(st, 200)
        assert body is not None
        self.assertEqual(len(body["result"]["tools"]), 8)

        # Verify mock upstream's RFC 9700 refresh-token reuse detection revokes family if unserialized.
        rt1 = self.upstream.state.get_initial_credentials("drive")["refresh_token"]
        code1, rot1 = self.upstream.state.rotate_refresh_token(rt1, "drive")
        self.assertEqual(code1, 200)
        self.assertNotEqual(rot1["refresh_token"], rt1)
        code2, rot2 = self.upstream.state.rotate_refresh_token(rt1, "drive")
        self.assertEqual(code2, 400)
        self.assertEqual(rot2["error"], "invalid_grant")
        stats = self.upstream.state.get_refresh_stats("drive")
        self.assertTrue(stats["reuse_detected"])
        self.assertTrue(stats["revoked"])


if __name__ == "__main__":
    unittest.main()
