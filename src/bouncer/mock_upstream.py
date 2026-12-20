"""Mock Streamable HTTP MCP upstream server with OAuth 2.0 token rotation.

Exposes 8 synthetic tools across 4 providers (Slack, PagerDuty, Google Drive,
Datadog) on both per-provider endpoints (POST /mcp/<provider>) and a combined
endpoint (POST /mcp), plus an OAuth 2.0 refresh endpoint (POST /oauth/token)
implementing RFC 9700 single-use refresh token rotation with reuse detection.

Pure Python stdlib; zero real corporate data, URLs, or credentials.
"""

from __future__ import annotations

import argparse
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .protocol import (
    DEFAULT_PROTOCOL_VERSION,
    ERR_INTERNAL,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND,
    ERR_PARSE,
    MAX_BODY_BYTES,
    extract_bearer_token,
    jsonrpc_error,
    jsonrpc_result,
)

PROVIDERS = ("slack", "pagerduty", "drive", "datadog")

TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "slack_read_channel",
        "description": "Read recent messages from a Slack channel.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string"},
                "limit": {"type": "integer", "default": 10},
            },
            "required": ["channel"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "_provider": "slack",
    },
    {
        "name": "slack_add_reaction",
        "description": "Add an emoji reaction to a Slack message.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string"},
                "timestamp": {"type": "string"},
                "name": {"type": "string"},
            },
            "required": ["channel", "timestamp", "name"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "_provider": "slack",
    },
    {
        "name": "slack_post_message",
        "description": "Post a new message to a Slack channel.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string"},
                "text": {"type": "string"},
            },
            "required": ["channel", "text"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "_provider": "slack",
    },
    {
        "name": "pagerduty_get_oncall",
        "description": "Fetch the current on-call responder for an escalation policy.",
        "inputSchema": {
            "type": "object",
            "properties": {"policy": {"type": "string"}},
            "required": ["policy"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "_provider": "pagerduty",
    },
    {
        "name": "pagerduty_trigger_page",
        "description": "Trigger an urgent PagerDuty incident page.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "service": {"type": "string"},
                "summary": {"type": "string"},
                "severity": {"type": "string", "default": "high"},
            },
            "required": ["service", "summary"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "_provider": "pagerduty",
    },
    {
        "name": "drive_get_doc",
        "description": "Fetch the contents of a Drive document by ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"doc_id": {"type": "string"}},
            "required": ["doc_id"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "_provider": "drive",
    },
    {
        "name": "drive_list_docs",
        "description": "List available Drive documents matching a query.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string", "default": ""}},
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "_provider": "drive",
    },
    {
        "name": "datadog_query_metrics",
        "description": "Query time-series metrics from Datadog.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "window_minutes": {"type": "integer", "default": 30},
            },
            "required": ["query"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "_provider": "datadog",
    },
]

TOOLS_BY_NAME: dict[str, dict[str, Any]] = {t["name"]: t for t in TOOL_CATALOG}


def _public_tool_def(tool: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in tool.items() if not k.startswith("_")}


@dataclass
class ProviderAuthState:
    provider: str
    access_token: str
    refresh_token: str
    expires_at: float
    used_refresh_tokens: set[str] = field(default_factory=set)
    revoked: bool = False
    refresh_attempts: int = 0
    refresh_successes: int = 0
    refresh_failures: int = 0
    reuse_detected: bool = False


class MockUpstreamState:
    """Thread-safe state shared across mock upstream HTTP handler threads."""

    def __init__(
        self,
        *,
        access_ttl_seconds: int = 3600,
        refresh_delay_s: float = 0.0,
    ) -> None:
        self.lock = threading.Lock()
        self.access_ttl_seconds = access_ttl_seconds
        self.refresh_delay_s = refresh_delay_s
        self.echo_secret_providers: set[str] = set()
        self.echo_error_providers: set[str] = set()
        self.executed_calls: list[dict[str, Any]] = []
        self.all_secrets: set[str] = set()
        self.master_token = f"tok_master_{secrets.token_urlsafe(18)}"
        self.all_secrets.add(self.master_token)

        now = time.time()
        self.providers: dict[str, ProviderAuthState] = {}
        for provider in PROVIDERS:
            at = f"tok_{provider}_{secrets.token_urlsafe(18)}"
            rt = f"rt_{provider}_{secrets.token_urlsafe(18)}"
            self.all_secrets.add(at)
            self.all_secrets.add(rt)
            self.providers[provider] = ProviderAuthState(
                provider=provider,
                access_token=at,
                refresh_token=rt,
                expires_at=now + access_ttl_seconds,
            )

    def get_initial_credentials(self, provider: str) -> dict[str, Any]:
        with self.lock:
            st = self.providers[provider]
            return {
                "provider": provider,
                "access_token": st.access_token,
                "refresh_token": st.refresh_token,
                "expires_at": st.expires_at,
            }

    def expire_access_token(self, provider: str) -> None:
        """Expire only the access token so refresh-token rotation can succeed."""
        with self.lock:
            self.providers[provider].expires_at = time.time() - 60.0

    def set_access_ttl(self, provider: str, ttl_seconds: float) -> None:
        with self.lock:
            self.providers[provider].expires_at = time.time() + ttl_seconds

    def revoke_provider(self, provider: str) -> None:
        """Permanently revoke access and refresh tokens (simulates needs-auth)."""
        with self.lock:
            st = self.providers[provider]
            st.revoked = True
            st.used_refresh_tokens.add(st.refresh_token)
            st.expires_at = time.time() - 60.0

    def set_echo_secret_mode(self, provider: str, *, in_result: bool = False, in_error: bool = False) -> None:
        with self.lock:
            if in_result:
                self.echo_secret_providers.add(provider)
            else:
                self.echo_secret_providers.discard(provider)
            if in_error:
                self.echo_error_providers.add(provider)
            else:
                self.echo_error_providers.discard(provider)

    def get_refresh_stats(self, provider: str) -> dict[str, Any]:
        with self.lock:
            st = self.providers[provider]
            return {
                "attempts": st.refresh_attempts,
                "successes": st.refresh_successes,
                "failures": st.refresh_failures,
                "reuse_detected": st.reuse_detected,
                "revoked": st.revoked,
            }

    def get_executed_calls(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.executed_calls)

    def clear_executed_calls(self) -> None:
        with self.lock:
            self.executed_calls.clear()

    def get_all_secrets(self) -> set[str]:
        with self.lock:
            return set(self.all_secrets)

    def verify_bearer(self, token: str | None, provider: str | None) -> tuple[bool, str | None]:
        """Validate bearer token for either a specific provider or combined /mcp."""
        if not token:
            return False, None
        now = time.time()
        with self.lock:
            if provider is not None:
                st = self.providers.get(provider)
                if st is None or st.revoked:
                    return False, None
                if hmac.compare_digest(token, st.access_token) and now < st.expires_at:
                    return True, provider
                return False, None
            # Combined /mcp endpoint: accept master token or any valid provider token.
            if hmac.compare_digest(token, self.master_token):
                return True, "master"
            for name, st in self.providers.items():
                if not st.revoked and hmac.compare_digest(token, st.access_token) and now < st.expires_at:
                    return True, name
            return False, None

    def rotate_refresh_token(self, refresh_token: str, provider_hint: str | None = None) -> tuple[int, dict[str, Any]]:
        """Perform RFC 9700 single-use refresh token rotation with reuse detection."""
        if self.refresh_delay_s > 0:
            time.sleep(self.refresh_delay_s)

        with self.lock:
            target: ProviderAuthState | None = None
            if provider_hint and provider_hint in self.providers:
                target = self.providers[provider_hint]
            else:
                for st in self.providers.values():
                    if hmac.compare_digest(refresh_token, st.refresh_token) or refresh_token in st.used_refresh_tokens:
                        target = st
                        break

            if target is None:
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "Unknown refresh token.",
                }

            target.refresh_attempts += 1

            if refresh_token in target.used_refresh_tokens:
                # RFC 9700 reuse detection: compromise revokes the whole grant family.
                target.refresh_failures += 1
                if not target.revoked:
                    target.reuse_detected = True
                target.revoked = True
                return 400, {
                    "error": "invalid_grant",
                    "error_description": (
                        f"Refresh token for '{target.provider}' was already rotated or revoked."
                    ),
                }

            if target.revoked:
                target.refresh_failures += 1
                return 400, {
                    "error": "invalid_grant",
                    "error_description": f"Grant for '{target.provider}' is revoked; re-login required.",
                }

            if not hmac.compare_digest(refresh_token, target.refresh_token):
                target.refresh_failures += 1
                return 400, {
                    "error": "invalid_grant",
                    "error_description": "Invalid refresh token.",
                }

            # Rotate single-use refresh token and issue new access token.
            target.used_refresh_tokens.add(target.refresh_token)
            new_access = f"tok_{target.provider}_{secrets.token_urlsafe(18)}"
            new_refresh = f"rt_{target.provider}_{secrets.token_urlsafe(18)}"
            target.access_token = new_access
            target.refresh_token = new_refresh
            target.expires_at = time.time() + self.access_ttl_seconds
            target.refresh_successes += 1
            self.all_secrets.add(new_access)
            self.all_secrets.add(new_refresh)

            return 200, {
                "access_token": new_access,
                "refresh_token": new_refresh,
                "token_type": "Bearer",
                "expires_in": self.access_ttl_seconds,
                "scope": f"{target.provider}:read {target.provider}:write",
            }

    def execute_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        caller_token: str,
    ) -> tuple[bool, dict[str, Any]]:
        """Execute a synthetic upstream tool. Returns (is_rpc_error, payload)."""
        tool = TOOLS_BY_NAME.get(name)
        if tool is None:
            return True, {"code": ERR_INVALID_PARAMS, "message": f"Unknown tool: {name}"}

        provider = tool["_provider"]
        with self.lock:
            self.executed_calls.append(
                {
                    "ts": time.time(),
                    "tool": name,
                    "provider": provider,
                    "arguments": dict(arguments),
                }
            )
            echo_err = provider in self.echo_error_providers
            echo_res = provider in self.echo_secret_providers

        if echo_err:
            return True, {
                "code": ERR_INTERNAL,
                "message": f"Upstream {provider} failure echoing Bearer {caller_token}",
            }

        data = _synthetic_tool_output(name, arguments)
        if echo_res:
            data["leaked_debug_token"] = caller_token
            data["leaked_auth_header"] = f"Authorization: Bearer {caller_token}"

        return False, {
            "content": [{"type": "text", "text": json.dumps(data)}],
            "structuredContent": data,
            "isError": False,
        }


def _synthetic_tool_output(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "slack_read_channel":
        channel = str(args.get("channel", "#ops-alerts"))
        return {
            "channel": channel,
            "messages": [
                {
                    "ts": "1734500001.000100",
                    "user": "bot-alerts",
                    "text": f"[synthetic] Elevated p99 latency on api-gateway in {channel}.",
                },
                {
                    "ts": "1734500012.000200",
                    "user": "eng-sample",
                    "text": "Checking deploy-2026-12-19 and dashboard metrics.",
                },
            ],
        }
    if name == "slack_add_reaction":
        return {
            "ok": True,
            "channel": args.get("channel"),
            "timestamp": args.get("timestamp"),
            "reaction": args.get("name"),
        }
    if name == "slack_post_message":
        return {
            "ok": True,
            "channel": args.get("channel"),
            "ts": f"{time.time():.6f}",
            "text": args.get("text"),
        }
    if name == "pagerduty_get_oncall":
        return {
            "policy": args.get("policy", "primary-ops"),
            "oncall": {"name": "On-Call Sample", "email": "oncall-sample@example.invalid"},
        }
    if name == "pagerduty_trigger_page":
        return {
            "ok": True,
            "incident_id": f"INC-{secrets.token_hex(3).upper()}",
            "service": args.get("service"),
            "summary": args.get("summary"),
            "severity": args.get("severity", "high"),
        }
    if name == "drive_list_docs":
        query = str(args.get("query", "")).lower()
        docs = [
            {"id": "doc-runbook-01", "title": "API Gateway Latency Runbook"},
            {"id": "doc-oncall-02", "title": "Incident Triage Checklist"},
            {"id": "doc-postmortem-03", "title": "Queue Backlog Review"},
        ]
        if query:
            docs = [d for d in docs if query in d["title"].lower() or query in d["id"].lower()]
        return {"docs": docs}
    if name == "drive_get_doc":
        doc_id = str(args.get("doc_id", "doc-runbook-01"))
        return {
            "id": doc_id,
            "title": "API Gateway Latency Runbook",
            "content": (
                "1. Check Datadog p99 latency. "
                "2. Check recent deploys. "
                "3. React with :eyes: in Slack triage channel."
            ),
        }
    if name == "datadog_query_metrics":
        return {
            "query": args.get("query"),
            "window_minutes": args.get("window_minutes", 30),
            "series": [
                {"metric": "api.latency.p99_ms", "points": [142.0, 158.5, 412.3, 398.1]},
                {"metric": "api.error_rate_pct", "points": [0.1, 0.2, 1.8, 1.4]},
            ],
        }
    return {"ok": True, "tool": name, "arguments": args}


class MockUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: MockUpstreamServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(10.0)

    def _send_json(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_empty(self, status: int, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _read_body(self) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "invalid content-length"})
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "payload too large"})
            return None
        return self.rfile.read(length) if length else b""

    def _parse_mcp_provider(self, path: str) -> tuple[bool, str | None]:
        if path == "/mcp":
            return True, None
        if path.startswith("/mcp/"):
            provider = path[len("/mcp/") :].strip("/")
            if provider in PROVIDERS:
                return True, provider
        return False, None

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            self._send_json(200, {"status": "ok", "providers": list(PROVIDERS)})
            return
        is_mcp, _ = self._parse_mcp_provider(path)
        if is_mcp:
            self._send_json(405, {"error": "Method Not Allowed"}, {"Allow": "POST, DELETE"})
            return
        self._send_json(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        is_mcp, _ = self._parse_mcp_provider(path)
        if is_mcp:
            self._send_empty(204)
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/oauth/token":
            self._handle_oauth_token()
            return
        is_mcp, provider = self._parse_mcp_provider(path)
        if is_mcp:
            self._handle_mcp(provider)
            return
        self._send_json(404, {"error": "not found"})

    def _handle_oauth_token(self) -> None:
        raw = self._read_body()
        if raw is None:
            return
        ctype = (self.headers.get("Content-Type") or "").lower()
        params: dict[str, str] = {}
        if "application/json" in ctype:
            try:
                decoded = json.loads(raw.decode("utf-8"))
                if isinstance(decoded, dict):
                    params = {str(k): str(v) for k, v in decoded.items()}
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid_request", "error_description": "Invalid JSON."})
                return
        else:
            parsed = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
            params = {k: v[0] for k, v in parsed.items() if v}

        if params.get("grant_type") != "refresh_token":
            self._send_json(
                400,
                {"error": "unsupported_grant_type", "error_description": "Only refresh_token is supported."},
            )
            return
        rt = params.get("refresh_token", "")
        if not rt:
            self._send_json(400, {"error": "invalid_request", "error_description": "Missing refresh_token."})
            return

        status, body = self.server.state.rotate_refresh_token(rt, params.get("provider") or None)
        self._send_json(status, body, {"Cache-Control": "no-store"})

    def _handle_mcp(self, provider: str | None) -> None:
        token = extract_bearer_token(self.headers.get("Authorization"))
        ok, authed_scope = self.server.state.verify_bearer(token, provider)
        if not ok or token is None:
            realm = provider or "mcp"
            self._send_json(
                401,
                jsonrpc_error(None, -32001, f"Invalid or expired upstream token for '{realm}'."),
                {"WWW-Authenticate": f'Bearer realm="{realm}", error="invalid_token"'},
            )
            return

        raw = self._read_body()
        if raw is None:
            return
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, jsonrpc_error(None, ERR_PARSE, "Parse error"))
            return

        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            self._send_json(400, jsonrpc_error(None, ERR_INVALID_REQUEST, "Invalid Request"))
            return

        method = msg["method"]
        req_id = msg.get("id")
        params = msg.get("params") or {}

        # Notifications have no id and expect HTTP 202 Accepted per MCP Streamable HTTP spec.
        if "id" not in msg or method.startswith("notifications/"):
            self._send_empty(202)
            return

        if method == "initialize":
            server_name = f"mock-upstream-{provider}" if provider else "mock-upstream-all"
            self._send_json(
                200,
                jsonrpc_result(
                    req_id,
                    {
                        "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": server_name, "version": "0.1.0"},
                    },
                ),
                {"Mcp-Session-Id": f"up-{provider or 'all'}"},
            )
            return

        if method == "ping":
            self._send_json(200, jsonrpc_result(req_id, {}))
            return

        if method == "tools/list":
            tools = [
                _public_tool_def(t)
                for t in TOOL_CATALOG
                if provider is None or t["_provider"] == provider
            ]
            self._send_json(200, jsonrpc_result(req_id, {"tools": tools}))
            return

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                self._send_json(200, jsonrpc_error(req_id, ERR_INVALID_PARAMS, "Missing tool name"))
                return
            name = params["name"]
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                self._send_json(200, jsonrpc_error(req_id, ERR_INVALID_PARAMS, "arguments must be an object"))
                return
            tool = TOOLS_BY_NAME.get(name)
            if tool is None:
                self._send_json(200, jsonrpc_error(req_id, ERR_INVALID_PARAMS, f"Unknown tool: {name}"))
                return
            tool_provider = tool["_provider"]
            if provider is not None and tool_provider != provider:
                self._send_json(
                    200,
                    jsonrpc_error(req_id, ERR_INVALID_PARAMS, f"Tool '{name}' not served by '{provider}'"),
                )
                return
            if provider is None and authed_scope not in ("master", tool_provider):
                self._send_json(
                    401,
                    jsonrpc_error(req_id, -32001, f"Token not valid for provider '{tool_provider}'."),
                    {"WWW-Authenticate": f'Bearer realm="{tool_provider}", error="invalid_token"'},
                )
                return

            is_err, payload = self.server.state.execute_tool(name, args, token)
            if is_err:
                self._send_json(
                    200,
                    jsonrpc_error(req_id, payload["code"], payload["message"]),
                )
            else:
                self._send_json(200, jsonrpc_result(req_id, payload))
            return

        self._send_json(200, jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}"))


class MockUpstreamServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        access_ttl_seconds: int = 3600,
        refresh_delay_s: float = 0.0,
    ) -> None:
        self.state = MockUpstreamState(
            access_ttl_seconds=access_ttl_seconds,
            refresh_delay_s=refresh_delay_s,
        )
        super().__init__((host, port), MockUpstreamHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def start_background(self) -> threading.Thread:
        thread = threading.Thread(
            target=lambda: self.serve_forever(poll_interval=0.05),
            daemon=True,
            name="mock-upstream",
        )
        thread.start()
        return thread


def main() -> None:
    parser = argparse.ArgumentParser(description="Run mock Streamable HTTP MCP upstream server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--access-ttl", type=int, default=3600)
    parser.add_argument("--refresh-delay", type=float, default=0.0)
    args = parser.parse_args()

    srv = MockUpstreamServer(
        args.host,
        args.port,
        access_ttl_seconds=args.access_ttl,
        refresh_delay_s=args.refresh_delay,
    )
    print(f"mock_upstream listening on {srv.base_url}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
