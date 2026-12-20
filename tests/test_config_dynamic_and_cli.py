"""Tests for bouncer.toml config, URL validation, custom auth headers, dynamic providers, Web OAuth, and CLI."""

from __future__ import annotations

import http.client
import io
import json
import os
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from tests.test_bouncer import _unix_json

from bouncer.cli import _parse_allow_providers, build_parser, main as cli_main
from bouncer.config import (
    BouncerConfig,
    ProviderEntry,
    ServerConfig,
    default_audit_dir,
    default_config_path,
    default_grants_path,
    load_config,
    resolve_and_validate_host,
    save_config,
    validate_discovered_url,
    validate_mcp_url,
    validate_provider_name,
)
from bouncer.oauth import (
    FileTokenStore,
    InMemoryTokenStore,
    OAuthTokenRecord,
    default_token_file,
)
from bouncer.protocol import http_json_request
from bouncer.server import BouncerServer, ProviderConfig
from tests.test_oauth_and_remote import _MockRemoteOAuthMcpServer


class _ApiKeyMcpServer(ThreadingHTTPServer):
    """Mock MCP server that authenticates via a custom header (e.g. X-API-Key: <raw_key>)."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, expected_header: str, expected_value: str) -> None:
        self.expected_header = expected_header
        self.expected_value = expected_value
        self.seen_headers: list[dict[str, str]] = []
        super().__init__(("127.0.0.1", 0), _ApiKeyMcpHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=lambda: self.serve_forever(poll_interval=0.05), daemon=True)
        t.start()
        return t


class _ApiKeyMcpHandler(BaseHTTPRequestHandler):
    server: _ApiKeyMcpServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b""
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        self.server.seen_headers.append(hdrs)
        if hdrs.get(self.server.expected_header.lower()) != self.server.expected_value:
            self._send_json(401, {"error": "unauthorized"})
            return
        msg = json.loads(raw.decode("utf-8"))
        method = msg.get("method")
        req_id = msg.get("id")
        if "id" not in msg or str(method).startswith("notifications/"):
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "apikey-mcp", "version": "1.0"},
                    },
                },
            )
            return
        if method == "tools/list":
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {
                                "name": "get_widget",
                                "description": "Get widget",
                                "inputSchema": {"type": "object"},
                                "annotations": {"readOnlyHint": True},
                            }
                        ]
                    },
                },
            )
            return
        if method == "tools/call":
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": '{"widget":"ok"}'}],
                        "structuredContent": {"widget": "ok"},
                        "isError": False,
                    },
                },
            )
            return
        self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "not found"}})


def _raw_get(url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    parsed = urlsplit(url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=10.0)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


class ConfigAndValidationTests(unittest.TestCase):
    def test_01_provider_name_and_mcp_url_validation(self) -> None:
        self.assertEqual(validate_provider_name("linear"), "linear")
        self.assertEqual(validate_provider_name("my-mcp-1"), "my-mcp-1")
        for bad_name in (
            "",
            "Linear",
            "-bad",
            "bad-",
            "a--b",
            "_bad",
            "my_mcp-1",
            "a_",
            "bad name",
            "bad/name",
            "a" * 65,
            "a__b",
            "linear__prod",
            "foo__",
            "_admin",
            "token",
            "secret",
        ):
            with self.assertRaises(ValueError, msg=bad_name):
                validate_provider_name(bad_name)

        # Valid admin-entered URLs (D7: allows private LAN HTTPS, http only on loopback)
        self.assertEqual(validate_mcp_url("https://MCP.LINEAR.APP:443/mcp/"), "https://mcp.linear.app/mcp")
        self.assertEqual(validate_mcp_url("https://192.168.1.50/mcp"), "https://192.168.1.50/mcp")
        self.assertEqual(validate_mcp_url("https://10.0.0.5:8443/mcp"), "https://10.0.0.5:8443/mcp")
        self.assertEqual(validate_mcp_url("https://[fd00::1]/mcp"), "https://[fd00::1]/mcp")
        self.assertEqual(validate_mcp_url("http://127.0.0.1:8080/mcp/"), "http://127.0.0.1:8080/mcp")
        self.assertEqual(validate_mcp_url("http://localhost:9000/"), "http://localhost:9000/")
        self.assertEqual(validate_mcp_url("http://[::1]:9000/mcp"), "http://[::1]:9000/mcp")

        # Private HTTPS blocked when allow_private_https=False
        with self.assertRaises(ValueError):
            validate_mcp_url("https://192.168.1.50/mcp", allow_private_https=False)

        # Rejected admin URLs (non-http, remote/LAN http, userinfo, metadata/link-local/unspecified/multicast)
        for bad_url in (
            "",
            "ftp://example.com/mcp",
            "file:///etc/passwd",
            "http://mcp.linear.app/mcp",
            "http://192.168.1.50/mcp",
            "https://user:pass@mcp.linear.app/mcp",
            "https://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/mcp",
            "https://0.0.0.0/mcp",
            "https://[::]/mcp",
            "https://224.0.0.1/mcp",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://[::ffff:169.254.169.254]/mcp",
            "https://example.com/mcp\r\nX-Injected: 1",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                validate_mcp_url(bad_url)

        # validate_discovered_url: strict for upstream-learned OAuth URLs (R16: blocks loopback unless allow_loopback=True)
        self.assertEqual(validate_discovered_url("https://auth.example.com/token"), "https://auth.example.com/token")
        for loopback_disc in (
            "http://127.0.0.1:9000/token",
            "http://localhost:9000/token",
            "http://[::1]:9000/token",
        ):
            with self.assertRaises(ValueError, msg=f"loopback should fail by default: {loopback_disc}"):
                validate_discovered_url(loopback_disc)
            self.assertEqual(validate_discovered_url(loopback_disc, allow_loopback=True), loopback_disc)
        for bad_disc in (
            "http://192.168.0.2/token",
            "https://192.168.0.2/token",
            "https://10.0.0.1/token",
            "https://172.16.0.5/token",
            "https://[fd00::1]/token",
            "https://[::ffff:192.168.0.2]/token",
            "https://169.254.169.254/token",
            "https://[fe80::1]/token",
            "https://0.0.0.0/token",
            "https://224.0.0.1/token",
            "https://metadata.google.internal/token",
            "http://auth.example.com/token",
        ):
            with self.assertRaises(ValueError, msg=bad_disc):
                validate_discovered_url(bad_disc)

        # resolve_and_validate_host: DNS resolution SSRF checks (S6 + D7)
        self.assertEqual(
            resolve_and_validate_host("http://127.0.0.1:9000/token", allow_private=False),
            ["127.0.0.1"],
        )
        with mock.patch(
            "bouncer.config.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
        ):
            self.assertEqual(
                resolve_and_validate_host("https://auth.example.com/token", allow_private=False),
                ["93.184.216.34"],
            )

        # Non-loopback hostname resolving to private/metadata/loopback is blocked for discovered URLs
        for blocked_ip in ("169.254.169.254", "192.168.1.50", "10.0.0.1", "127.0.0.1", "0.0.0.0", "224.0.0.1", "fd00::1", "fe80::1"):
            family = socket.AF_INET6 if ":" in blocked_ip else socket.AF_INET
            sockaddr = (blocked_ip, 443, 0, 0) if ":" in blocked_ip else (blocked_ip, 443)
            with mock.patch(
                "bouncer.config.socket.getaddrinfo",
                return_value=[(family, socket.SOCK_STREAM, 6, "", sockaddr)],
            ):
                with self.assertRaises(ValueError, msg=f"allow_private=False should block {blocked_ip}"):
                    resolve_and_validate_host("https://evil.example.com/token", allow_private=False)

        # D7: admin-entered HTTPS allows RFC1918/ULA via DNS while still blocking metadata/link-local/unspecified/multicast
        with mock.patch(
            "bouncer.config.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.50", 443))],
        ):
            self.assertEqual(
                resolve_and_validate_host("https://homeassistant.local/mcp", allow_private=True),
                ["192.168.1.50"],
            )
        for always_blocked_ip in ("169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1"):
            family = socket.AF_INET6 if ":" in always_blocked_ip else socket.AF_INET
            sockaddr = (always_blocked_ip, 443, 0, 0) if ":" in always_blocked_ip else (always_blocked_ip, 443)
            with mock.patch(
                "bouncer.config.socket.getaddrinfo",
                return_value=[(family, socket.SOCK_STREAM, 6, "", sockaddr)],
            ):
                with self.assertRaises(ValueError, msg=f"allow_private=True must still block {always_blocked_ip}"):
                    resolve_and_validate_host("https://rebind.example.com/mcp", allow_private=True)

    def test_02_toml_config_roundtrip_env_and_secret_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "nested" / "bouncer.toml"
            # Missing config returns defaults cleanly.
            empty = load_config(cfg_path)
            self.assertEqual(empty.server.port, 8090)
            self.assertFalse(hasattr(empty.server, "allow_providers"))
            self.assertFalse(hasattr(empty.server, "ttl"))
            self.assertFalse(hasattr(empty.server, "allow"))
            self.assertEqual(empty.providers, {})

            # T27: Deprecated server keys (ttl, allow, allow_providers) warn and are ignored on load.
            legacy_cfg_path = Path(tmpdir) / "legacy.toml"
            legacy_cfg_path.write_text(
                '[server]\nport = 8090\nttl = 1800\nallow = ["list_*"]\nallow_providers = ["linear"]\n',
                encoding="utf-8",
            )
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                legacy_loaded = load_config(legacy_cfg_path)
            self.assertEqual(legacy_loaded.server.port, 8090)
            for dep in ("ttl", "allow", "allow_providers"):
                self.assertIn(dep, err_buf.getvalue())

            cfg = BouncerConfig(
                server=ServerConfig(
                    host="127.0.0.1",
                    port=8095,
                    owner="dmitry",
                    mode="readonly",
                    allow_dynamic_providers=False,
                ),
                providers={
                    "linear": ProviderEntry(
                        name="linear",
                        url="https://mcp.linear.app/mcp",
                        auth="oauth",
                        client_id="cid-123",
                        scope="read write",
                        resource="https://mcp.linear.app/mcp",
                    ),
                    "custom": ProviderEntry(
                        name="custom",
                        url="http://127.0.0.1:9999/mcp",
                        auth="static",
                        auth_header="X-API-Key",
                        auth_scheme="",
                        read_tools=["get_*", "list_*"],
                        write_tools=["delete_*"],
                        trust_annotations=False,
                        name_heuristic=True,
                        allow_unverified_pkce=True,
                    ),
                },
            )
            save_config(cfg, cfg_path)
            rendered_toml = cfg_path.read_text(encoding="utf-8")
            # Defaults omitted for `linear`, non-defaults emitted for `custom`.
            self.assertIn('read_tools = ["get_*", "list_*"]', rendered_toml)
            self.assertIn('write_tools = ["delete_*"]', rendered_toml)
            self.assertIn("trust_annotations = false", rendered_toml)
            self.assertIn("name_heuristic = true", rendered_toml)
            self.assertIn("allow_unverified_pkce = true", rendered_toml)
            loaded = load_config(cfg_path)
            self.assertEqual(loaded, cfg)
            self.assertEqual(loaded.providers["linear"].read_tools, [])
            self.assertTrue(loaded.providers["linear"].trust_annotations)
            self.assertFalse(loaded.providers["linear"].name_heuristic)
            self.assertFalse(loaded.providers["linear"].allow_unverified_pkce)
            self.assertEqual(loaded.providers["custom"].read_tools, ["get_*", "list_*"])
            self.assertEqual(loaded.providers["custom"].write_tools, ["delete_*"])
            self.assertFalse(loaded.providers["custom"].trust_annotations)
            self.assertTrue(loaded.providers["custom"].name_heuristic)
            self.assertTrue(loaded.providers["custom"].allow_unverified_pkce)

            # C13: Deep recursive forbidden secret keys in TOML are rejected on load.
            forbidden_samples = [
                '[providers.linear]\nurl = "https://mcp.linear.app/mcp"\nclient_secret = "oops"\n',
                '[providers.linear]\nurl = "https://mcp.linear.app/mcp"\nclient-secret = "oops"\n',
                'token = "root-level-leak"\n[server]\nport = 8090\n',
                '[providers.linear]\nurl = "https://mcp.linear.app/mcp"\n[providers.linear.headers]\nAuthorization = "Bearer leak"\n',
                '[providers.linear]\nurl = "https://mcp.linear.app/mcp"\napi-key = "k"\n',
                '[server]\nprivate-key = "pem"\n',
                '[[extra]]\nbearer = "leak"\n',
            ]
            bad_path = Path(tmpdir) / "bad.toml"
            for idx, bad_toml in enumerate(forbidden_samples):
                bad_path.write_text(bad_toml, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"sample {idx}: {bad_toml!r}"):
                    load_config(bad_path)

            # XDG_CONFIG_HOME and BOUNCER_CONFIG resolution.
            old_bouncer = os.environ.pop("BOUNCER_CONFIG", None)
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            try:
                os.environ["XDG_CONFIG_HOME"] = tmpdir
                self.assertEqual(default_config_path(), Path(tmpdir) / "databeets" / "bouncer.toml")
                self.assertEqual(default_grants_path(), Path(tmpdir) / "databeets" / "bouncer-grants.json")
                self.assertEqual(default_audit_dir(), Path(tmpdir) / "databeets" / "audit")
                self.assertEqual(default_token_file(), Path(tmpdir) / "databeets" / "bouncer-tokens.json")
                os.environ["BOUNCER_CONFIG"] = str(cfg_path)
                self.assertEqual(default_config_path(), cfg_path)
            finally:
                if old_bouncer is None:
                    os.environ.pop("BOUNCER_CONFIG", None)
                else:
                    os.environ["BOUNCER_CONFIG"] = old_bouncer
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg

    def test_03_oauth_record_auth_header_scheme_backward_compat(self) -> None:
        legacy = OAuthTokenRecord.from_dict({"mcp_url": "https://mcp.linear.app/mcp", "access_token": "tok_old_123456"})
        self.assertEqual(legacy.auth_header, "Authorization")
        self.assertEqual(legacy.auth_scheme, "Bearer")

        apikey_rec = OAuthTokenRecord(
            mcp_url="https://api.example.com/mcp",
            access_token="sk_custom_api_key_9999",
            auth_header="X-API-Key",
            auth_scheme="",
        )
        roundtrip = OAuthTokenRecord.from_dict(apikey_rec.to_dict())
        self.assertEqual(roundtrip.auth_header, "X-API-Key")
        self.assertEqual(roundtrip.auth_scheme, "")


class DynamicProvidersAndWebOAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.remote_oauth = _MockRemoteOAuthMcpServer(provider_label="linear", use_sse=True)
        self.remote_oauth.start_background()
        self.api_key_secret = f"sk_custom_{secrets.token_urlsafe(12)}"
        self.remote_apikey = _ApiKeyMcpServer("X-API-Key", self.api_key_secret)
        self.remote_apikey.start_background()

    def tearDown(self) -> None:
        self.remote_oauth.shutdown()
        self.remote_oauth.server_close()
        self.remote_apikey.shutdown()
        self.remote_apikey.server_close()

    def test_01_zero_provider_startup_dynamic_static_and_web_oauth_flow(self) -> None:
        sock_dir = Path(tempfile.mkdtemp(prefix="cd-", dir="/tmp"))
        os.chmod(sock_dir, 0o700)
        sock_path = sock_dir / "b.sock"
        try:
          with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "bouncer.toml"
            store = InMemoryTokenStore()
            admin_secret = f"adm_{secrets.token_urlsafe(24)}"
            admin_hdr = {"Authorization": f"Bearer {admin_secret}"}

            # Start with ZERO providers!
            srv = BouncerServer(
                "127.0.0.1",
                0,
                admin_secret=admin_secret,
                providers=[],
                enable_ui=True,
                config_path=cfg_path,
                token_store=store,
                allow_dynamic_providers=True,
                default_owner="local",
                socket_path=sock_path,
            )
            srv.start_background()
            try:
                grant = srv.core.mint_grant(
                    owner="local",
                    workflow="interactive",
                    lane="proxy",
                    run_id="run-dyn",
                    allowed_tools=["*"],
                    mode="shadow",
                )
                slug_url = f"{srv.base_url}/mcp/{grant['token']}"

                # TCP _admin bearer is rejected (F2/T24); Unix socket admin succeeds.
                st_tcp, _, _, _ = http_json_request("GET", f"{srv.base_url}/admin/overview", headers=admin_hdr)
                self.assertEqual(st_tcp, 401)
                st_ov0, ov0 = _unix_json(sock_path, "GET", "/admin/overview")
                self.assertEqual(st_ov0, 200)
                assert ov0 is not None
                self.assertEqual(ov0["providers"], [])
                self.assertTrue(ov0["allow_dynamic_providers"])
                self.assertEqual(ov0["config_path"], str(cfg_path))

                # 1. Dynamically add static X-API-Key provider (auth_scheme="").
                st_add1, body_add1 = _unix_json(
                    sock_path,
                    "POST",
                    "/admin/providers",
                    {
                        "name": "widgets",
                        "url": f"{self.remote_apikey.base_url}/mcp",
                        "auth": "static",
                        "token": self.api_key_secret,
                        "auth_header": "X-API-Key",
                        "auth_scheme": "",
                    },
                )
                self.assertEqual(st_add1, 201)
                assert body_add1 is not None
                self.assertEqual(body_add1["provider"], "widgets")
                self.assertEqual(body_add1["status"], "static")
                self.assertEqual(body_add1["auth_header"], "X-API-Key")
                self.assertEqual(body_add1["auth_scheme"], "")
                self.assertNotIn(self.api_key_secret, json.dumps(body_add1))

                # Verify persisted to TOML with ZERO secret leakage.
                toml_text = cfg_path.read_text(encoding="utf-8")
                self.assertIn("[providers.widgets]", toml_text)
                self.assertIn('auth_header = "X-API-Key"', toml_text)
                self.assertIn('auth_scheme = ""', toml_text)
                self.assertNotIn(self.api_key_secret, toml_text)

                # Verify token is in token store and upstream actually receives `X-API-Key: <key>`.
                stored_w = store.load("widgets")
                assert stored_w is not None
                self.assertEqual(stored_w.access_token, self.api_key_secret)

                st_list, _, list_body, _ = http_json_request(
                    "POST", slug_url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
                )
                self.assertEqual(st_list, 200)
                assert list_body is not None
                self.assertEqual([t["name"] for t in list_body["result"]["tools"]], ["widgets__get_widget"])
                self.assertEqual(self.remote_apikey.seen_headers[-1]["x-api-key"], self.api_key_secret)
                self.assertNotIn("authorization", self.remote_apikey.seen_headers[-1])

                # 2. Dynamically add OAuth provider + run Web UI /oauth/start -> /oauth/callback flow!
                st_add2, body_add2 = _unix_json(
                    sock_path,
                    "POST",
                    "/admin/providers",
                    {
                        "name": "linear",
                        "url": f"{self.remote_oauth.base_url}/mcp",
                        "auth": "oauth",
                        "scope": "read write",
                    },
                )
                self.assertEqual(st_add2, 201)
                assert body_add2 is not None
                self.assertEqual(body_add2["status"], "missing")

                st_start, start_body = _unix_json(
                    sock_path,
                    "POST",
                    "/admin/providers/linear/oauth/start",
                    {},
                )
                self.assertEqual(st_start, 200)
                assert start_body is not None
                self.assertEqual(start_body["provider"], "linear")
                self.assertNotIn("code_verifier", start_body)
                auth_url = start_body["authorize_url"]
                q = parse_qs(urlsplit(auth_url).query)
                self.assertEqual(q["code_challenge_method"][0], "S256")
                self.assertEqual(q["redirect_uri"][0], f"{srv.display_base_url}/oauth/callback")

                # Simulate authorization server issuing code & browser following redirect to /oauth/callback.
                auth_code = "web-oauth-code-001"
                with self.remote_oauth.lock:
                    self.remote_oauth.auth_codes[auth_code] = {"code_challenge": q["code_challenge"][0]}

                cb_url = f"{srv.base_url}/oauth/callback?code={auth_code}&state={q['state'][0]}"
                st_cb, cb_hdrs, _ = _raw_get(cb_url)
                self.assertEqual(st_cb, 302)
                cb_loc = cb_hdrs.get("location", "")
                self.assertTrue(cb_loc.startswith("/?oauth_flash="), f"Unexpected redirect: {cb_loc!r}")
                self.assertEqual(cb_hdrs.get("cache-control"), "no-store")
                flash_id = parse_qs(urlsplit(cb_loc).query)["oauth_flash"][0]
                st_fl, fl_body = _unix_json(sock_path, "GET", f"/admin/oauth-flash/{flash_id}")
                self.assertEqual(st_fl, 200)
                assert fl_body is not None
                self.assertTrue(fl_body["ok"])
                self.assertEqual(fl_body["provider"], "linear")
                # Flash is single-use.
                st_fl2, _ = _unix_json(sock_path, "GET", f"/admin/oauth-flash/{flash_id}")
                self.assertEqual(st_fl2, 404)

                # Replaying the exact same single-use state fails cleanly!
                st_replay, replay_hdrs, _ = _raw_get(cb_url)
                self.assertEqual(st_replay, 302)
                replay_loc = replay_hdrs.get("location", "")
                self.assertTrue(replay_loc.startswith("/?oauth_flash="), f"Unexpected replay redirect: {replay_loc!r}")
                replay_fid = parse_qs(urlsplit(replay_loc).query)["oauth_flash"][0]
                st_rfl, rfl_body = _unix_json(sock_path, "GET", f"/admin/oauth-flash/{replay_fid}")
                self.assertEqual(st_rfl, 200)
                assert rfl_body is not None
                self.assertFalse(rfl_body["ok"])

                # Token persisted to store and Linear tools now work via MCP!
                stored_lin = store.load("linear")
                assert stored_lin is not None
                self.assertEqual(stored_lin.access_token, self.remote_oauth.valid_access_token)

                st_list2, _, list_body2, _ = http_json_request(
                    "POST", slug_url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                )
                self.assertEqual(st_list2, 200)
                assert list_body2 is not None
                names2 = sorted(t["name"] for t in list_body2["result"]["tools"])
                self.assertIn("linear__list_issues", names2)
                self.assertIn("widgets__get_widget", names2)

                # Provider error callback redirects to /?oauth_flash=<id> with error details server-side.
                st_start2, start_body2 = _unix_json(
                    sock_path, "POST", "/admin/providers/linear/oauth/start", {}
                )
                self.assertEqual(st_start2, 200)
                assert start_body2 is not None
                q2 = parse_qs(urlsplit(start_body2["authorize_url"]).query)
                st_err_cb, err_cb_hdrs, _ = _raw_get(
                    f"{srv.base_url}/oauth/callback?error=access_denied&error_description=user+cancelled&state={q2['state'][0]}"
                )
                self.assertEqual(st_err_cb, 302)
                loc = err_cb_hdrs.get("location", "")
                self.assertTrue(loc.startswith("/?oauth_flash="), f"Unexpected error redirect: {loc!r}")
                err_fid = parse_qs(urlsplit(loc).query)["oauth_flash"][0]
                st_efl, efl_body = _unix_json(sock_path, "GET", f"/admin/oauth-flash/{err_fid}")
                self.assertEqual(st_efl, 200)
                assert efl_body is not None
                self.assertFalse(efl_body["ok"])
                self.assertEqual(efl_body["provider"], "linear")
                self.assertIn("access_denied", efl_body["message"])

                # 3. T2: Remove ALWAYS deletes credentials even if ?keep_credentials=1 is passed!
                st_rm1, rm1_body = _unix_json(
                    sock_path,
                    "DELETE",
                    "/admin/providers/widgets?keep_credentials=1",
                )
                self.assertEqual(st_rm1, 200)
                assert rm1_body is not None
                self.assertTrue(rm1_body["removed"])
                self.assertTrue(rm1_body["credentials_deleted"])
                self.assertIsNone(store.load("widgets"))

                st_rm2, rm2_body = _unix_json(
                    sock_path,
                    "DELETE",
                    "/admin/providers/linear",
                )
                self.assertEqual(st_rm2, 200)
                assert rm2_body is not None
                self.assertTrue(rm2_body["removed"])
                self.assertTrue(rm2_body["credentials_deleted"])
                self.assertIsNone(store.load("linear"))
                self.assertEqual(load_config(cfg_path).providers, {})

                # Zero secret leakage in audit or overview.
                _, audit_body = _unix_json(sock_path, "GET", "/admin/audit")
                _, ov_end = _unix_json(sock_path, "GET", "/admin/overview")
                blob = json.dumps(audit_body) + json.dumps(ov_end) + cfg_path.read_text(encoding="utf-8")
                for secret in (
                    self.api_key_secret,
                    self.remote_oauth.valid_access_token,
                    self.remote_oauth.valid_refresh_token,
                    admin_secret,
                    grant["token"],
                ):
                    self.assertNotIn(secret, blob)
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            shutil.rmtree(sock_dir, ignore_errors=True)

    def test_02_allow_dynamic_providers_false_blocks_crud_but_allows_oauth_start(self) -> None:
        sock_dir = Path(tempfile.mkdtemp(prefix="cd2-", dir="/tmp"))
        os.chmod(sock_dir, 0o700)
        sock_path = sock_dir / "b.sock"
        admin_secret = f"adm_{secrets.token_urlsafe(24)}"
        store = InMemoryTokenStore()
        srv = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=admin_secret,
            providers=[
                ProviderConfig(
                    name="linear",
                    mcp_url=f"{self.remote_oauth.base_url}/mcp",
                    token_store=store,
                    store_account="linear",
                )
            ],
            token_store=store,
            allow_dynamic_providers=False,
            socket_path=sock_path,
        )
        srv.start_background()
        try:
            st_add, _ = _unix_json(
                sock_path,
                "POST",
                "/admin/providers",
                {"name": "other", "url": "https://mcp.example.com/mcp"},
            )
            self.assertEqual(st_add, 403)

            st_del, _ = _unix_json(
                sock_path,
                "DELETE",
                "/admin/providers/linear",
            )
            self.assertEqual(st_del, 403)

            # OAuth start is STILL allowed so users can connect admin-configured providers!
            st_start, start_body = _unix_json(
                sock_path,
                "POST",
                "/admin/providers/linear/oauth/start",
                {},
            )
            self.assertEqual(st_start, 200)
            assert start_body is not None
            self.assertIn("authorize_url", start_body)
        finally:
            srv.shutdown()
            srv.server_close()
            shutil.rmtree(sock_dir, ignore_errors=True)


class CliSubcommandsTests(unittest.TestCase):
    def _run_cli(self, argv: list[str], stdin_text: str | None = None) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        old_out, old_err, old_in = sys.stdout, sys.stderr, sys.stdin
        try:
            sys.stdout = out
            sys.stderr = err
            if stdin_text is not None:
                sys.stdin = io.StringIO(stdin_text)
            rc = cli_main(argv)
            return rc, out.getvalue(), err.getvalue()
        finally:
            sys.stdout, sys.stderr, sys.stdin = old_out, old_err, old_in

    def test_01_provider_add_list_remove_and_auth_refresh(self) -> None:
        remote = _MockRemoteOAuthMcpServer(provider_label="linear", use_sse=False)
        remote.start_background()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                cfg_file = str(Path(tmpdir) / "bouncer.toml")
                tok_file = str(Path(tmpdir) / "tokens.json")
                sock_file = str(Path(tmpdir) / "bouncer.sock")
                secret_key = "sk_cli_secret_value_123456"

                # provider add static with --token-stdin and custom auth header/scheme
                rc, out, err = self._run_cli(
                    [
                        "--config",
                        cfg_file,
                        "--socket-path",
                        sock_file,
                        "provider",
                        "add",
                        "widgets",
                        "--url",
                        "https://api.example.com/mcp",
                        "--auth",
                        "static",
                        "--auth-header",
                        "X-API-Key",
                        "--auth-scheme",
                        "",
                        "--token-stdin",
                        "--token-store",
                        "file",
                        "--token-file",
                        tok_file,
                    ],
                    stdin_text=f"{secret_key}\n",
                )
                self.assertEqual(rc, 0, err)
                self.assertNotIn(secret_key, out)
                self.assertNotIn(secret_key, Path(cfg_file).read_text(encoding="utf-8"))
                added = json.loads(out)
                self.assertTrue(added["authenticated"])
                self.assertEqual(added["auth_header"], "X-API-Key")
                self.assertEqual(added["auth_scheme"], "")

                # provider list (--config after subcommand works too)
                rc_list, out_list, err_list = self._run_cli(
                    [
                        "provider",
                        "list",
                        "--config",
                        cfg_file,
                        "--token-store",
                        "file",
                        "--token-file",
                        tok_file,
                    ]
                )
                self.assertEqual(rc_list, 0, err_list)
                self.assertNotIn(secret_key, out_list)
                listed = json.loads(out_list)
                self.assertEqual(len(listed["providers"]), 1)
                self.assertEqual(listed["providers"][0]["name"], "widgets")
                self.assertTrue(listed["providers"][0]["authenticated"])

                # Seed an OAuth token in FileTokenStore and run `bouncer auth refresh linear`
                fs = FileTokenStore(Path(tok_file))
                fs.save(
                    "linear",
                    OAuthTokenRecord(
                        mcp_url=f"{remote.base_url}/mcp",
                        access_token=remote.valid_access_token,
                        refresh_token=remote.valid_refresh_token,
                        token_endpoint=f"{remote.base_url}/token",
                        client_id="dcr-client-123",
                        token_endpoint_auth_method="none",
                        expires_at=time.time() + 10,
                    ),
                )
                old_at = remote.valid_access_token
                rc_ref, out_ref, err_ref = self._run_cli(
                    [
                        "auth",
                        "refresh",
                        "linear",
                        "--config",
                        cfg_file,
                        "--socket-path",
                        sock_file,
                        "--token-store",
                        "file",
                        "--token-file",
                        tok_file,
                    ]
                )
                self.assertEqual(rc_ref, 0, err_ref)
                ref_obj = json.loads(out_ref)
                self.assertTrue(ref_obj["refreshed"])
                self.assertNotIn(remote.valid_access_token, out_ref)
                rotated = fs.load("linear")
                assert rotated is not None
                self.assertNotEqual(rotated.access_token, old_at)
                self.assertEqual(rotated.access_token, remote.valid_access_token)

                # T2: --keep-credentials is removed from `provider remove`; remove always deletes creds.
                with self.assertRaises(SystemExit) as ctx_kc:
                    self._run_cli(
                        [
                            "provider",
                            "remove",
                            "widgets",
                            "--keep-credentials",
                            "--config",
                            cfg_file,
                            "--socket-path",
                            sock_file,
                            "--token-store",
                            "file",
                            "--token-file",
                            tok_file,
                        ]
                    )
                self.assertEqual(ctx_kc.exception.code, 2)
                rc_rm, out_rm, err_rm = self._run_cli(
                    [
                        "provider",
                        "remove",
                        "widgets",
                        "--config",
                        cfg_file,
                        "--socket-path",
                        sock_file,
                        "--token-store",
                        "file",
                        "--token-file",
                        tok_file,
                    ]
                )
                self.assertEqual(rc_rm, 0, err_rm)
                rm_obj = json.loads(out_rm)
                self.assertTrue(rm_obj["removed"])
                self.assertTrue(rm_obj["credentials_deleted"])
                self.assertIsNone(fs.load("widgets"))

                # R14: serve parser works with 0 --provider flags and --no-config / --no-dynamic-providers;
                # --allow-provider lives on `grant create` (and is rejected on `serve`).
                parser = build_parser()
                s_args = parser.parse_args(
                    [
                        "serve",
                        "--no-config",
                        "--no-dynamic-providers",
                    ]
                )
                self.assertEqual(s_args.provider, [])
                self.assertTrue(s_args.no_config)
                self.assertTrue(s_args.no_dynamic_providers)

                g_args = parser.parse_args(
                    [
                        "grant",
                        "add",
                        "dev-agent",
                        "--allow-provider",
                        "linear",
                        "--allow-provider",
                        "github,slack",
                    ]
                )
                self.assertEqual(g_args.allow_provider, ["linear", "github,slack"])
                self.assertEqual(
                    _parse_allow_providers(g_args.allow_provider, fallback=["*"]),
                    ["linear", "github", "slack"],
                )
                self.assertEqual(_parse_allow_providers(None, fallback=["linear"]), ["linear"])
                with self.assertRaises(ValueError):
                    _parse_allow_providers([", "], fallback=["*"])
        finally:
            remote.shutdown()
            remote.server_close()


if __name__ == "__main__":
    unittest.main()
