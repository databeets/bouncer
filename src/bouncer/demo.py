"""End-to-end demo & latency benchmark for the bouncer MCP Capability Gateway.

Run either:
    PYTHONPATH=src python3 src/bouncer/demo.py
or:
    PYTHONPATH=src python3 -m bouncer.demo
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import socket
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bouncer.mock_upstream import PROVIDERS, MockUpstreamServer
from bouncer.oauth import OAuthTokenRecord
from bouncer.protocol import http_json_request
from bouncer.server import BouncerServer, ProviderConfig


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal HTTP/1.1 client over a local Unix domain socket."""

    def __init__(self, socket_path: str | Path, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _unix_json_request(
    socket_path: str | Path,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any] | None]:
    conn = _UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        headers = {"Accept": "application/json", "Host": "localhost"}
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else None
        return resp.status, data if isinstance(data, dict) else None
    finally:
        conn.close()

# Explicit per-provider write_tools policy (no global hardcoded demo names in server.py).
_DEMO_WRITE_TOOLS: dict[str, tuple[str, ...]] = {
    "slack": ("slack_post_message", "slack_add_reaction"),
    "pagerduty": ("pagerduty_trigger_page",),
    "drive": ("drive_delete_file",),
    "jira": ("jira_create_issue",),
}


def _build_stack(
    *,
    socket_path: Path,
    refresh_delay_s: float = 0.04,
    owner: str = "alex-example",
) -> tuple[MockUpstreamServer, BouncerServer, float]:
    t0 = time.perf_counter()
    upstream = MockUpstreamServer("127.0.0.1", 0, access_ttl_seconds=3600, refresh_delay_s=refresh_delay_s)
    upstream.start_background()

    providers = [
        ProviderConfig(
            name=p,
            mcp_url=f"{upstream.base_url}/mcp/{p}",
            reauth_url=f"https://bouncer.example.invalid/reauth/{p}",
            expiring_soon_seconds=3600,
            write_tools=_DEMO_WRITE_TOOLS.get(p, ()),
        )
        for p in PROVIDERS
    ]
    gateway = BouncerServer(
        "127.0.0.1",
        0,
        providers=providers,
        socket_path=socket_path,
    )
    gateway.start_background()

    now = time.time()
    for p in PROVIDERS:
        creds = upstream.state.get_initial_credentials(p)
        gateway.core.register_oauth_record(
            owner,
            p,
            OAuthTokenRecord(
                mcp_url=f"{upstream.base_url}/mcp/{p}",
                access_token=creds["access_token"],
                refresh_token=creds["refresh_token"],
                expires_at=creds["expires_at"],
                token_endpoint=f"{upstream.base_url}/oauth/token",
                client_id="databeets-bouncer",
                token_endpoint_auth_method="none",
                obtained_at=now,
                updated_at=now,
            ),
        )

    # Probe readiness to measure full cold-start time.
    st_u, _, _, _ = http_json_request("GET", f"{upstream.base_url}/health")
    st_b, _, _, _ = http_json_request("GET", f"{gateway.base_url}/health")
    assert st_u == 200 and st_b == 200
    cold_start_ms = (time.perf_counter() - t0) * 1000.0
    return upstream, gateway, cold_start_ms


def _benchmark_latency(
    upstream: MockUpstreamServer,
    gateway: BouncerServer,
    cap_token: str,
    owner: str,
    iterations: int = 100,
) -> dict[str, dict[str, float]]:
    direct_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "datadog_query_metrics", "arguments": {"query": "avg:api.latency.p99_ms{*}"}},
    }
    bouncer_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "datadog__datadog_query_metrics", "arguments": {"query": "avg:api.latency.p99_ms{*}"}},
    }
    dd_token = gateway.core._current_access_token(owner, "datadog")

    # Warm-up calls
    for _ in range(5):
        http_json_request("POST", f"{upstream.base_url}/mcp/datadog", direct_payload, {"Authorization": f"Bearer {dd_token}"})
        http_json_request("POST", f"{gateway.base_url}/mcp", bouncer_payload, {"Authorization": f"Bearer {cap_token}"})

    # Fresh TCP connection per call (worst-case HTTP/1.1 latency)
    direct_fresh: list[float] = []
    bouncer_fresh: list[float] = []
    for i in range(iterations):
        direct_payload["id"] = i
        bouncer_payload["id"] = i
        st1, _, _, ms1 = http_json_request(
            "POST", f"{upstream.base_url}/mcp/datadog", direct_payload, {"Authorization": f"Bearer {dd_token}"}
        )
        st2, _, _, ms2 = http_json_request(
            "POST", f"{gateway.base_url}/mcp", bouncer_payload, {"Authorization": f"Bearer {cap_token}"}
        )
        assert st1 == 200 and st2 == 200
        direct_fresh.append(ms1)
        bouncer_fresh.append(ms2)

    # Persistent HTTP/1.1 keep-alive client connection
    def _measure_keepalive(url: str, token: str, payload: dict[str, Any]) -> list[float]:
        parsed = urlsplit(url)
        conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=10.0)
        samples: list[float] = []
        try:
            for i in range(iterations):
                body = json.dumps({**payload, "id": i}, separators=(",", ":")).encode("utf-8")
                headers = {
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Authorization": f"Bearer {token}",
                    "Content-Length": str(len(body)),
                }
                t0 = time.perf_counter()
                conn.request("POST", parsed.path, body=body, headers=headers)
                resp = conn.getresponse()
                resp.read()
                samples.append((time.perf_counter() - t0) * 1000.0)
                assert resp.status == 200
        finally:
            conn.close()
        return samples

    direct_ka = _measure_keepalive(f"{upstream.base_url}/mcp/datadog", dd_token, direct_payload)
    bouncer_ka = _measure_keepalive(f"{gateway.base_url}/mcp", cap_token, bouncer_payload)

    def _stats(vals: list[float]) -> dict[str, float]:
        s = sorted(vals)
        p95_idx = min(len(s) - 1, int(len(s) * 0.95))
        return {
            "mean": round(statistics.mean(s), 3),
            "p50": round(statistics.median(s), 3),
            "p95": round(s[p95_idx], 3),
        }

    return {
        "direct_fresh": _stats(direct_fresh),
        "bouncer_fresh": _stats(bouncer_fresh),
        "direct_keepalive": _stats(direct_ka),
        "bouncer_keepalive": _stats(bouncer_ka),
    }


def _mcp_call(url: str, token: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
    status, _, body, _ = http_json_request("POST", url, payload, {"Authorization": f"Bearer {token}"})
    return status, body


def run_demo() -> None:
    owner = "alex-example"
    with tempfile.TemporaryDirectory(prefix="bouncer-demo-") as tmp_dir:
        socket_path = Path(tmp_dir) / "bouncer.sock"
        upstream, gateway, cold_start_ms = _build_stack(
            socket_path=socket_path,
            refresh_delay_s=0.05,
            owner=owner,
        )

        try:
            print("=== bouncer — MCP Capability Gateway Demo (pure Python stdlib) ===")
            print(f"Python: {sys.version.split()[0]} | Cold-start (upstream + bouncer ready): {cold_start_ms:.2f} ms")
            print(f"Upstream: {upstream.base_url} | Bouncer: {gateway.base_url} | Socket: {socket_path}")

            # 1. Mint ephemeral shadow grant via local Unix admin socket
            st, grant = _unix_json_request(
                socket_path,
                "POST",
                "/admin/grants",
                {
                    "owner": owner,
                    "workflow": "incident-triage",
                    "lane": "shadow",
                    "run_id": "run-demo-001",
                    "allowed_tools": [
                        "drive__*",
                        "datadog__datadog_query_metrics",
                        "slack__slack_read_channel",
                        "slack__slack_add_reaction",
                    ],
                    "mode": "shadow",
                    "ttl_seconds": 300,
                },
            )
            assert st == 201 and grant is not None
            cap_token = grant["token"]
            grant_id = grant["grant_id"]

            # Handshake: initialize + notifications/initialized
            st, init_body = _mcp_call(
                f"{gateway.base_url}/mcp",
                cap_token,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "demo", "version": "0.1"}},
                },
            )
            assert st == 200 and init_body is not None and init_body["result"]["protocolVersion"] == "2025-03-26"
            st_notif, _, _, _ = http_json_request(
                "POST",
                f"{gateway.base_url}/mcp",
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"Authorization": f"Bearer {cap_token}"},
            )
            assert st_notif == 202

            # 2. Filtered tools/list
            st, list_body = _mcp_call(f"{gateway.base_url}/mcp", cap_token, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            assert st == 200 and list_body is not None
            visible_tools = sorted(t["name"] for t in list_body["result"]["tools"])
            print(f"\n[1] tools/list filtered (5/8 visible): {visible_tools}")
            assert len(visible_tools) == 5
            assert "pagerduty__pagerduty_trigger_page" not in visible_tools
            assert "slack__slack_post_message" not in visible_tools
            assert "slack__slack_read_channel" in visible_tools
            assert "drive__drive_get_doc" in visible_tools

            # 3. Prompt-injection denial (P3/D5: MCP tool result with isError=True)
            st, deny_body = _mcp_call(
                f"{gateway.base_url}/mcp",
                cap_token,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "pagerduty__pagerduty_trigger_page",
                        "arguments": {"service": "payments", "summary": "prompt injected page"},
                    },
                },
            )
            assert st == 200 and deny_body is not None and deny_body["result"]["isError"] is True
            deny_text = deny_body["result"]["content"][0]["text"]
            print(f"[2] Prompt-injection blocked: isError=True msg={deny_text!r}")

            # 4. Shadow mode read-through + write interception (P2: plain-language text content, no structuredContent)
            upstream.state.clear_executed_calls()
            st, read_body = _mcp_call(
                f"{gateway.base_url}/mcp",
                cap_token,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "slack__slack_read_channel", "arguments": {"channel": "#ops-alerts"}},
                },
            )
            assert st == 200 and read_body is not None and "result" in read_body
            st, shadow_body = _mcp_call(
                f"{gateway.base_url}/mcp",
                cap_token,
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "slack__slack_add_reaction",
                        "arguments": {"channel": "#ops-alerts", "timestamp": "1734500001.000100", "name": "eyes"},
                    },
                },
            )
            assert st == 200 and shadow_body is not None
            shadow_res = shadow_body["result"]
            assert shadow_res["isError"] is False
            assert "structuredContent" not in shadow_res
            shadow_text = shadow_res["content"][0]["text"]
            executed_names = [c["tool"] for c in upstream.state.get_executed_calls()]
            assert "SHADOW MODE" in shadow_text and executed_names == ["slack_read_channel"]
            print(f"[3] Shadow mode verified: read hit upstream ({executed_names}); write intercepted -> {shadow_text}")

            # 5. Latency benchmark (before expiring Slack)
            bench = _benchmark_latency(upstream, gateway, cap_token, owner, iterations=100)
            fresh_overhead_p50 = bench["bouncer_fresh"]["p50"] - bench["direct_fresh"]["p50"]
            ka_overhead_p50 = bench["bouncer_keepalive"]["p50"] - bench["direct_keepalive"]["p50"]
            print(
                f"\n[Latency Benchmark | N=100 datadog__datadog_query_metrics]\n"
                f"  Fresh TCP  direct p50={bench['direct_fresh']['p50']:.3f}ms p95={bench['direct_fresh']['p95']:.3f}ms | "
                f"bouncer p50={bench['bouncer_fresh']['p50']:.3f}ms p95={bench['bouncer_fresh']['p95']:.3f}ms | "
                f"overhead p50=+{fresh_overhead_p50:.3f}ms\n"
                f"  Keep-Alive direct p50={bench['direct_keepalive']['p50']:.3f}ms p95={bench['direct_keepalive']['p95']:.3f}ms | "
                f"bouncer p50={bench['bouncer_keepalive']['p50']:.3f}ms p95={bench['bouncer_keepalive']['p95']:.3f}ms | "
                f"overhead p50=+{ka_overhead_p50:.3f}ms"
            )

            # 6. 10-thread concurrent 401 single-flight OAuth refresh rotation
            upstream.state.expire_access_token("slack")

            def _concurrent_read(idx: int) -> tuple[int, dict[str, Any] | None]:
                return _mcp_call(
                    f"{gateway.base_url}/mcp",
                    cap_token,
                    {
                        "jsonrpc": "2.0",
                        "id": 100 + idx,
                        "method": "tools/call",
                        "params": {"name": "slack__slack_read_channel", "arguments": {"channel": "#ops-alerts"}},
                    },
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                results = list(pool.map(_concurrent_read, range(10)))
            assert all(st == 200 and body is not None and "result" in body for st, body in results)
            stats = upstream.state.get_refresh_stats("slack")
            assert stats["attempts"] == 1 and stats["successes"] == 1 and not stats["reuse_detected"]
            print(
                f"\n[4] 10-thread concurrent 401 single-flight refresh: "
                f"10/10 succeeded, /oauth/token attempts={stats['attempts']}, reuse_detected={stats['reuse_detected']}"
            )

            # 7. Unrecoverable 401 -> needs-auth tool result (isError=True) + /admin/health warning
            upstream.state.revoke_provider("slack")
            upstream.state.expire_access_token("slack")
            st, needs_auth_body = _mcp_call(
                f"{gateway.base_url}/mcp",
                cap_token,
                {
                    "jsonrpc": "2.0",
                    "id": 200,
                    "method": "tools/call",
                    "params": {"name": "slack__slack_read_channel", "arguments": {"channel": "#ops-alerts"}},
                },
            )
            assert st == 200 and needs_auth_body is not None and needs_auth_body["result"]["isError"] is True
            needs_auth_text = needs_auth_body["result"]["content"][0]["text"]
            assert "needs-auth" in needs_auth_text
            st, health = _unix_json_request(socket_path, "GET", f"/admin/health?owner={owner}")
            assert st == 200 and health is not None
            slack_health = next(p for p in health["providers"] if p["provider"] == "slack")
            assert slack_health["status"] == "revoked" and slack_health["needs_auth"] is True
            print(
                f"[5] Unrecoverable 401 -> isError=True msg={needs_auth_text!r} "
                f"| /admin/health={health['status']} (slack={slack_health['status']})"
            )

            # 8. Immediate revocation + zero secret leakage audit check
            st, _ = _unix_json_request(socket_path, "DELETE", f"/admin/grants/{grant_id}")
            assert st == 200
            st, _ = _mcp_call(f"{gateway.base_url}/mcp", cap_token, {"jsonrpc": "2.0", "id": 300, "method": "tools/list"})
            assert st == 401
            st, audit = _unix_json_request(socket_path, "GET", "/admin/audit?run_id=run-demo-001")
            assert st == 200 and audit is not None
            audit_blob = json.dumps(audit)
            for secret in upstream.state.get_all_secrets() | {cap_token}:
                assert secret not in audit_blob, "Secret leaked in audit log!"
            print(
                f"[6] Grant revoked (subsequent call HTTP 401); "
                f"audit records={len(audit['entries'])}; zero secret leakage verified."
            )
        finally:
            gateway.shutdown()
            gateway.server_close()
            upstream.shutdown()
            upstream.server_close()


if __name__ == "__main__":
    run_demo()
