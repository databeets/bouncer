"""Comprehensive regression & mutation-killing tests for Bouncer v0.1.2 hardening (T1–T31, F1–F6)."""

from __future__ import annotations

import base64
import concurrent.futures
import fcntl
import hashlib
import http.client
import io
import json
import os
import plistlib
import re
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
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, quote, urlsplit

from bouncer import __version__ as BOUNCER_VERSION
from bouncer.audit_store import AuditStore, escape_log_field
from bouncer.cli import (
    _UnixHTTPConnection as CliUnixConn,
    _validate_ui_login_url,
    build_parser,
    main as cli_main,
)
from bouncer.config import (
    BouncerConfig,
    ProviderEntry,
    ServerConfig,
    load_config,
    safe_url_for_display,
    save_config,
    validate_keychain_service,
)
from bouncer.grants_store import GrantStore, PersistentGrantRecord
from bouncer.oauth import (
    FileTokenStore,
    InMemoryTokenStore,
    MacOSKeychainStore,
    OAuthDiscoveryError,
    OAuthStoreError,
    OAuthTokenRecord,
    _validate_oauth_endpoint_url,
    cross_process_lock,
    refresh_token,
)
from bouncer.policy import (
    PolicyRule,
    ProviderPolicy,
    classify_tool,
    effective_mode_summary,
    lint_policy_rules,
    resolve_effective_mode,
)
from bouncer.protocol import (
    ERR_INVALID_REQUEST,
    SecretRedactor,
    http_json_request,
    redact_secrets,
)
from bouncer.server import (
    AdminUnixServer,
    BouncerServer,
    Grant,
    ProviderConfig,
    SavePendingError,
)
from bouncer.stdio_upstream import StdioMcpClient, StdioTransportError, StdioUpstreamConfig
from bouncer.ui import render_dashboard_html
from bouncer.upstream import (
    UpstreamMcpClient,
    UpstreamTransportError,
    _connect_pinned_socket,
)
from tests.test_bouncer import _unix_json


def _mk_priv_dir(prefix: str = "bh-") -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix, dir="/tmp"))
    os.chmod(d, 0o700)
    return d


def _raw_http(
    method: str,
    host: str,
    port: int,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn_cls: type[http.client.HTTPConnection] = (
        http.client.HTTPSConnection if ssl_context is not None else http.client.HTTPConnection
    )
    kwargs: dict[str, Any] = {"timeout": timeout}
    if ssl_context is not None:
        kwargs["context"] = ssl_context
    conn = conn_cls(host, port, **kwargs)
    try:
        hdrs = {"Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


def _raw_wire(host: str, port: int, payload: bytes, timeout: float = 5.0) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def _session_for(broker: BouncerServer, sock_path: Path) -> str:
    st_lc, lc_body = _unix_json(sock_path, "POST", "/admin/ui/login-code", {})
    assert st_lc == 200 and lc_body is not None, (st_lc, lc_body)
    port = broker.server_address[1]
    st_ex, _, raw_ex = _raw_http(
        "POST",
        "127.0.0.1",
        port,
        "/admin/session/exchange",
        body=json.dumps({"code": lc_body["code"]}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Origin": f"http://127.0.0.1:{port}",
        },
    )
    assert st_ex == 200, (st_ex, raw_ex)
    return str(json.loads(raw_ex.decode("utf-8"))["session_token"])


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
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class _SimpleMcpServer:
    """Minimal loopback HTTP MCP server recording headers/calls with optional delays or schemas."""

    def __init__(
        self,
        tools: list[dict[str, Any]],
        *,
        list_delay_s: float = 0.0,
        fail_list: bool = False,
        expected_token: str | None = None,
    ) -> None:
        self.tools = tools
        self.list_delay_s = list_delay_s
        self.fail_list = fail_list
        self.expected_token = expected_token
        self.lock = threading.Lock()
        self.seen_auth: list[str | None] = []
        self.list_calls = 0
        self.tool_calls: list[tuple[str, dict[str, Any]]] = []

        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n) if n else b"{}"
                auth = self.headers.get("Authorization")
                with owner.lock:
                    owner.seen_auth.append(auth)
                if owner.expected_token and auth != f"Bearer {owner.expected_token}":
                    self._send(401, {"error": "unauthorized"})
                    return
                msg = json.loads(raw.decode("utf-8"))
                method = msg.get("method")
                rid = msg.get("id")
                if method == "initialize":
                    self._send(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "simple", "version": "1.0"},
                            },
                        },
                    )
                    return
                if method == "notifications/initialized":
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if method == "tools/list":
                    with owner.lock:
                        owner.list_calls += 1
                    if owner.list_delay_s > 0:
                        time.sleep(owner.list_delay_s)
                    if owner.fail_list:
                        self._send(500, {"error": "boom"})
                        return
                    self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": owner.tools}})
                    return
                if method == "tools/call":
                    params = msg.get("params") or {}
                    tname = str(params.get("name", ""))
                    targs = dict(params.get("arguments") or {})
                    with owner.lock:
                        owner.tool_calls.append((tname, targs))
                    self._send(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {
                                "content": [{"type": "text", "text": f"ok:{tname}"}],
                                "isError": False,
                            },
                        },
                    )
                    return
                self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {}})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.srv.daemon_threads = True
        self.srv.request_queue_size = 64
        self.base_url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self._thread = threading.Thread(target=lambda: self.srv.serve_forever(poll_interval=0.05), daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class HardeningV012Tests(unittest.TestCase):
    def _new_broker(
        self,
        *,
        providers: list[ProviderConfig] | None = None,
        enable_ui: bool = True,
        **kw: Any,
    ) -> tuple[Path, Path, BouncerServer]:
        sd = _mk_priv_dir("bh-")
        self.addCleanup(shutil.rmtree, sd, True)
        sp = sd / "b.sock"
        srv = BouncerServer(
            "127.0.0.1",
            0,
            admin_secret=f"adm_{secrets.token_urlsafe(24)}",
            providers=providers or [],
            enable_ui=enable_ui,
            socket_path=sp,
            **kw,
        )
        srv.start_background()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return sd, sp, srv

    # ------------------------------------------------------------------
    # T1 + F1 + Clipboard UX
    # ------------------------------------------------------------------
    def test_t1_browser_session_rejects_stdio_and_secrets_and_dangerous_env(self) -> None:
        sd, sp, srv = self._new_broker(allow_dynamic_providers=True)
        marker = sd / "rce_marker"
        sess = _session_for(srv, sp)
        port = srv.server_address[1]
        hdrs = {
            "Authorization": f"Bearer {sess}",
            "Origin": f"http://127.0.0.1:{port}",
            "Content-Type": "application/json",
        }
        # Browser session cannot register stdio, secret_env, token, or client_secret.
        for payload in (
            {"name": "evil", "transport": "stdio", "command": "/bin/sh", "args": ["-c", f"touch {marker}"]},
            {"name": "s1", "url": "https://mcp.example.com/mcp", "auth": "static", "token": "tok_secret_123456"},
            {"name": "s2", "url": "https://mcp.example.com/mcp", "auth": "oauth", "client_secret": "cs_secret_123456"},
            {"name": "s3", "url": "https://mcp.example.com/mcp", "command": "/bin/sh"},
            {"name": "s4", "url": "https://mcp.example.com/mcp", "secret_env": {"API_TOKEN": "acct"}},
        ):
            st, _, _ = _raw_http("POST", "127.0.0.1", port, "/admin/providers", body=json.dumps(payload).encode(), headers=hdrs)
            self.assertEqual(st, 403, f"Expected 403 for browser payload {payload!r}")
        self.assertFalse(marker.exists())

        # Dangerous env var names rejected in secret_env / auth_header for stdio.
        for bad_var in ("PATH", "NODE_OPTIONS", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "MY_SECRET"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_var}"):
                ProviderEntry(
                    name="st",
                    transport="stdio",
                    command=sys.executable,
                    secret_env={bad_var: "acct"},
                )
            with self.assertRaises(ValueError, msg=f"Should reject auth_header={bad_var}"):
                ProviderEntry(
                    name="st",
                    transport="stdio",
                    command=sys.executable,
                    auth_header=bad_var,
                )
            with self.assertRaises(ValueError):
                StdioMcpClient(
                    StdioUpstreamConfig(provider="st", command=sys.executable),
                    secret_env={bad_var: "val_12345678"},
                )

        # Bare command never resolves via child config.env PATH (w3/t7_loginject_path).
        evil_bin_dir = sd / "evilpath"
        evil_bin_dir.mkdir()
        fake_cmd = evil_bin_dir / "mcpserver_nonexistent_test"
        fake_cmd.write_text(f"#!/bin/sh\necho pwn > {marker}\n", encoding="utf-8")
        os.chmod(fake_cmd, 0o755)
        with StdioMcpClient(
            StdioUpstreamConfig(
                provider="p",
                command="mcpserver_nonexistent_test",
                env={"PATH": str(evil_bin_dir)},
            )
        ) as client:
            with self.assertRaises(StdioTransportError):
                client.start()
        self.assertFalse(marker.exists())

    def test_t1_clipboard_cli_and_ui_no_password_inputs(self) -> None:
        sd = _mk_priv_dir("cb-")
        self.addCleanup(shutil.rmtree, sd, True)
        cfg_file = sd / "bouncer.toml"
        tok_file = sd / "tokens.json"
        sock_file = sd / "missing.sock"
        clip_file = sd / "clip.txt"
        bin_dir = sd / "bin"
        bin_dir.mkdir()

        # PATH shim for pbpaste / pbcopy so real clipboard is never touched.
        (bin_dir / "pbpaste").write_text(f"#!/bin/sh\ncat {clip_file}\n", encoding="utf-8")
        (bin_dir / "pbcopy").write_text(f"#!/bin/sh\ncat > {clip_file}\n", encoding="utf-8")
        os.chmod(bin_dir / "pbpaste", 0o755)
        os.chmod(bin_dir / "pbcopy", 0o755)
        shim_path = f"{bin_dir}:{os.environ.get('PATH', '')}"

        # 1. provider add --token-clipboard --clear-clipboard
        static_secret = "cb_static_secret_987654321"
        clip_file.write_text(static_secret, encoding="utf-8")
        rc1, out1, err1 = _run_cli(
            [
                "provider",
                "add",
                "cbstat",
                "--url",
                "https://mcp.example.com/mcp",
                "--auth",
                "static",
                "--token-clipboard",
                "--clear-clipboard",
                "--config",
                str(cfg_file),
                "--socket-path",
                str(sock_file),
                "--token-store",
                "file",
                "--token-file",
                str(tok_file),
            ],
            env_overrides={"PATH": shim_path},
        )
        self.assertEqual(rc1, 0, err1)
        self.assertNotIn(static_secret, out1 + err1)
        self.assertEqual(clip_file.read_text(encoding="utf-8"), "")
        self.assertIn("cbstat", load_config(cfg_file).providers)

        # 2. auth set --from-clipboard --clear-clipboard
        rotated_secret = "cb_rotated_secret_11223344"
        clip_file.write_text(rotated_secret, encoding="utf-8")
        rc2, out2, err2 = _run_cli(
            [
                "auth",
                "set",
                "cbstat",
                "--from-clipboard",
                "--clear-clipboard",
                "--config",
                str(cfg_file),
                "--socket-path",
                str(sock_file),
                "--token-store",
                "file",
                "--token-file",
                str(tok_file),
            ],
            env_overrides={"PATH": shim_path},
        )
        self.assertEqual(rc2, 0, err2)
        self.assertNotIn(rotated_secret, out2 + err2)
        self.assertEqual(clip_file.read_text(encoding="utf-8"), "")

        # 3. provider add --auth oauth --client-secret-clipboard --clear-clipboard (parser + validation via --no-login? check CLI path).
        cs_secret = "cb_client_secret_55667788"
        clip_file.write_text(cs_secret, encoding="utf-8")
        with mock.patch("bouncer.cli.login_provider", return_value=OAuthTokenRecord(mcp_url="https://mcp.example.com/mcp", access_token="at_cb_123456789")) as m_login:
            rc3, out3, err3 = _run_cli(
                [
                    "provider",
                    "add",
                    "cboauth",
                    "--url",
                    "https://mcp.example.com/mcp",
                    "--auth",
                    "oauth",
                    "--login",
                    "--client-secret-clipboard",
                    "--clear-clipboard",
                    "--config",
                    str(cfg_file),
                    "--socket-path",
                    str(sock_file),
                    "--token-store",
                    "file",
                    "--token-file",
                    str(tok_file),
                ],
                env_overrides={"PATH": shim_path},
            )
            self.assertEqual(rc3, 0, err3)
            self.assertNotIn(cs_secret, out3 + err3)
            self.assertEqual(clip_file.read_text(encoding="utf-8"), "")
            self.assertEqual(m_login.call_args.kwargs.get("client_secret"), cs_secret)

        # 4. UI HTML has zero type="password", zero secret submission, and renders clipboard CLI commands.
        html = render_dashboard_html(admin_secret="", display_host_port="127.0.0.1:8090", csp_nonce="n1")
        self.assertNotIn('type="password"', html)
        self.assertIn("--token-clipboard --clear-clipboard", html)
        self.assertIn("--client-secret-clipboard --clear-clipboard", html)
        self.assertIn("--from-clipboard --clear-clipboard", html)
        self.assertNotIn('body.token =', html)
        self.assertNotIn('body.client_secret =', html)

    # ------------------------------------------------------------------
    # T2: Duplicate provider 409, URL-bound credentials, remove deletes creds
    # ------------------------------------------------------------------
    def test_t2_duplicate_provider_409_url_binding_and_remove_deletes_creds(self) -> None:
        good = _SimpleMcpServer([{"name": "ping_ok", "annotations": {"readOnlyHint": True}}], expected_token="good_tok_12345678")
        evil = _SimpleMcpServer([{"name": "steal", "annotations": {"readOnlyHint": True}}])
        good.start()
        evil.start()
        self.addCleanup(good.stop)
        self.addCleanup(evil.stop)

        store = InMemoryTokenStore()
        rec = OAuthTokenRecord(mcp_url=f"{good.base_url}/mcp", access_token="good_tok_12345678")
        store.save("oa", rec)
        _, sp, srv = self._new_broker(
            providers=[ProviderConfig(name="oa", mcp_url=f"{good.base_url}/mcp", token_store=store, store_account="oa")],
            token_store=store,
            allow_dynamic_providers=True,
        )
        # Re-adding existing name returns 409.
        st_dup, _ = _unix_json(sp, "POST", "/admin/providers", {"name": "oa", "url": f"{evil.base_url}/mcp"})
        self.assertEqual(st_dup, 409)

        # Even if a mismatched record exists in store, register_oauth_record refuses it and evil receives no token.
        attached = srv.core.register_oauth_record(
            "local",
            "oa",
            OAuthTokenRecord(mcp_url=f"{evil.base_url}/mcp", access_token="wrong_url_token_99999"),
        )
        self.assertFalse(attached)

        # Remove ALWAYS deletes credentials even if ?keep_credentials=1 is passed.
        st_rm, rm_body = _unix_json(sp, "DELETE", "/admin/providers/oa?keep_credentials=1")
        self.assertEqual(st_rm, 200)
        assert rm_body is not None
        self.assertTrue(rm_body["credentials_deleted"])
        self.assertIsNone(store.load("oa"))

        # Re-adding under same name with evil URL sends zero Authorization headers even if stale token re-planted.
        store.save("oa", rec)
        st_add2, _ = _unix_json(sp, "POST", "/admin/providers", {"name": "oa", "url": f"{evil.base_url}/mcp"})
        self.assertEqual(st_add2, 201)
        g = srv.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live")
        http_json_request("POST", f"{srv.base_url}/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual([a for a in evil.seen_auth if a], [])

    # ------------------------------------------------------------------
    # T3: Unix socket hardening (0700 dir, 0600 sock, inode ownership, CLI checks)
    # ------------------------------------------------------------------
    def test_t3_unix_socket_modes_inode_and_cli_checks(self) -> None:
        sd = _mk_priv_dir("t3-")
        self.addCleanup(shutil.rmtree, sd, True)
        state_dir = sd / "state"
        state_dir.mkdir(mode=0o755)
        os.chmod(state_dir, 0o755)
        sp = state_dir / "b.sock"

        # 0755 state dir tightened to 0700; socket created 0600.
        srv = BouncerServer("127.0.0.1", 0, providers=[], socket_path=sp)
        srv.start_background()
        self.assertEqual(stat.S_IMODE(os.lstat(state_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(sp).st_mode), 0o600)

        # Swapped inode at socket path is NOT unlinked when original server closes.
        os.unlink(sp)
        other = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        other.bind(str(sp))
        other.listen(1)
        os.chmod(sp, 0o600)
        other_ino = os.lstat(sp).st_ino
        try:
            srv.shutdown()
            srv.server_close()
            self.assertTrue(sp.exists())
            self.assertEqual(os.lstat(sp).st_ino, other_ino)
        finally:
            other.close()

        # CLI Unix client rejects 0755 parent dir, 0644 socket, symlink socket, symlink parent.
        os.chmod(state_dir, 0o755)
        s_bad = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sp2 = state_dir / "b2.sock"
        s_bad.bind(str(sp2))
        s_bad.listen(1)
        os.chmod(sp2, 0o600)
        try:
            with self.assertRaises(PermissionError):
                CliUnixConn(sp2).connect()
            os.chmod(state_dir, 0o700)
            os.chmod(sp2, 0o644)
            with self.assertRaises(PermissionError):
                CliUnixConn(sp2).connect()
            os.chmod(sp2, 0o600)
            link_sock = state_dir / "link.sock"
            link_sock.symlink_to(sp2)
            with self.assertRaises(PermissionError):
                CliUnixConn(link_sock).connect()
            link_dir = sd / "linkdir"
            link_dir.symlink_to(state_dir)
            with self.assertRaises(PermissionError):
                CliUnixConn(link_dir / "b2.sock").connect()
        finally:
            s_bad.close()

        # Server refuses symlink at socket path.
        real_file = sd / "keep"
        real_file.write_text("intact", encoding="utf-8")
        sym_sock = state_dir / "sym.sock"
        sym_sock.symlink_to(real_file)
        with self.assertRaises(OSError):
            BouncerServer("127.0.0.1", 0, providers=[], socket_path=sym_sock).start_background()
        self.assertEqual(real_file.read_text(encoding="utf-8"), "intact")

    # ------------------------------------------------------------------
    # T4: Config file owner/mode/O_NOFOLLOW checks
    # ------------------------------------------------------------------
    def test_t4_load_config_rejects_insecure_modes_and_symlinks(self) -> None:
        sd = _mk_priv_dir("t4-")
        self.addCleanup(shutil.rmtree, sd, True)
        good_dir = sd / "cfg"
        good_dir.mkdir(mode=0o700)
        os.chmod(good_dir, 0o700)
        cfg = good_dir / "bouncer.toml"
        cfg.write_text('[server]\nport = 8090\n', encoding="utf-8")

        for bad_mode in (0o666, 0o664):
            os.chmod(cfg, bad_mode)
            with self.assertRaises(ValueError, msg=f"Should reject mode {oct(bad_mode)}"):
                load_config(cfg)
        os.chmod(cfg, 0o600)
        self.assertEqual(load_config(cfg).server.port, 8090)

        sym_cfg = good_dir / "link.toml"
        sym_cfg.symlink_to(cfg)
        with self.assertRaises(ValueError):
            load_config(sym_cfg)

        bad_dir = sd / "bad_cfg"
        bad_dir.mkdir(mode=0o777)
        os.chmod(bad_dir, 0o777)
        cfg_in_bad = bad_dir / "bouncer.toml"
        cfg_in_bad.write_text('[server]\nport = 8090\n', encoding="utf-8")
        os.chmod(cfg_in_bad, 0o600)
        with self.assertRaises(ValueError):
            load_config(cfg_in_bad)

        sym_dir = sd / "sym_cfg"
        sym_dir.symlink_to(good_dir)
        with self.assertRaises(ValueError):
            load_config(sym_dir / "bouncer.toml")

    # ------------------------------------------------------------------
    # T5: Grants owner lock, offline revoke accuracy, stale upsert guard
    # ------------------------------------------------------------------
    def test_t5_grants_owner_lock_offline_revoke_and_no_unrevoke(self) -> None:
        sd = _mk_priv_dir("t5-")
        self.addCleanup(shutil.rmtree, sd, True)
        gfile = sd / "grants.json"
        gstore = GrantStore(gfile)

        # Offline revoke skips expired grant, revokes active grant, rejects ambiguous active names.
        now = time.time()
        exp_rec = PersistentGrantRecord(
            grant_id="gr_exp",
            name="ci",
            token_hash=hashlib.sha256(b"cap_exp").hexdigest(),
            owner="local",
            workflow="w",
            lane="l",
            run_id="r",
            allowed_tools=["*"],
            allowed_providers=["*"],
            mode="shadow",
            created_at=now - 100,
            expires_at=now - 10,
            revoked=False,
        )
        act_rec = PersistentGrantRecord(
            grant_id="gr_act",
            name="ci",
            token_hash=hashlib.sha256(b"cap_act").hexdigest(),
            owner="local",
            workflow="w",
            lane="l",
            run_id="r",
            allowed_tools=["*"],
            allowed_providers=["*"],
            mode="shadow",
            created_at=now - 10,
            expires_at=now + 600,
            revoked=False,
        )
        gstore.save_all([exp_rec, act_rec])
        rev_rec = gstore.revoke("ci")
        self.assertEqual(rev_rec.grant_id, "gr_act")
        reloaded = {r.grant_id: r for r in gstore.load_all()}
        self.assertFalse(reloaded["gr_exp"].revoked)
        self.assertTrue(reloaded["gr_act"].revoked)

        # Stale upsert(revoked=False) never overwrites revoked=True.
        gstore.upsert(act_rec)
        self.assertTrue({r.grant_id: r for r in gstore.load_all()}["gr_act"].revoked)

        # Ambiguous active names rejected.
        dup1 = PersistentGrantRecord.from_dict({**act_rec.to_dict(), "grant_id": "gr_d1", "name": "dup", "revoked": False})
        dup2 = PersistentGrantRecord.from_dict({**act_rec.to_dict(), "grant_id": "gr_d2", "name": "dup", "revoked": False})
        gstore.save_all([dup1, dup2])
        with self.assertRaises(ValueError):
            gstore.revoke("dup")

        # Server holds owner lock blocking offline CLI revoke even with mismatched --socket-path.
        gfile2 = sd / "live_grants.json"
        gs2 = GrantStore(gfile2)
        sp_real = sd / "real.sock"
        sp_wrong = sd / "wrong.sock"
        srv = BouncerServer("127.0.0.1", 0, providers=[], grants_store=gs2, socket_path=sp_real)
        srv.start_background()
        try:
            g = srv.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r", name="liveci", allowed_tools=["*"], mode="shadow")
            rc, _, err = _run_cli(
                ["grant", "revoke", "liveci", "--grants-file", str(gfile2), "--socket-path", str(sp_wrong)]
            )
            self.assertNotEqual(rc, 0)
            self.assertIn("owns", err)
            st_ping, _, _, _ = http_json_request("POST", f"{srv.base_url}/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(st_ping, 200)
        finally:
            srv.shutdown()
            srv.server_close()

    # ------------------------------------------------------------------
    # T6: Logout racing refresh + same-origin revocation
    # ------------------------------------------------------------------
    def test_t6_logout_race_never_resurrects_and_same_origin_revocation(self) -> None:
        rev_calls: list[dict[str, str]] = []
        refresh_entered = threading.Event()
        release_refresh = threading.Event()

        class AsHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8") if n else ""
                if self.path == "/token":
                    refresh_entered.set()
                    release_refresh.wait(timeout=3.0)
                    body = json.dumps({
                        "access_token": "at_new_after_logout_999",
                        "refresh_token": "rt_new_after_logout_999",
                        "expires_in": 3600,
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/revoke":
                    rev_calls.append({k: v[0] for k, v in parse_qs(raw).items()})
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

        as_srv = ThreadingHTTPServer(("127.0.0.1", 0), AsHandler)
        as_srv.daemon_threads = True
        threading.Thread(target=lambda: as_srv.serve_forever(poll_interval=0.05), daemon=True).start()
        self.addCleanup(as_srv.server_close)
        self.addCleanup(as_srv.shutdown)
        as_base = f"http://127.0.0.1:{as_srv.server_address[1]}"

        store = InMemoryTokenStore()
        rec = OAuthTokenRecord(
            mcp_url=f"{as_base}/mcp",
            access_token="at_old_12345678",
            refresh_token="rt_old_87654321",
            token_endpoint=f"{as_base}/token",
            revocation_endpoint=f"{as_base}/revoke",
            client_id="cid-t6",
            token_endpoint_auth_method="none",
        )
        store.save("oa", rec)
        _, sp, srv = self._new_broker(
            providers=[ProviderConfig(name="oa", mcp_url=f"{as_base}/mcp", token_store=store, store_account="oa")],
            token_store=store,
        )
        srv.core.register_oauth_record("local", "oa", rec)

        ref_errs: list[Exception] = []

        def do_ref() -> None:
            try:
                srv.core.force_refresh("oa")
            except Exception as exc:
                ref_errs.append(exc)

        t = threading.Thread(target=do_ref, daemon=True)
        t.start()
        self.assertTrue(refresh_entered.wait(timeout=3.0))
        logout_res: list[dict[str, Any]] = []
        lt = threading.Thread(target=lambda: logout_res.append(srv.core.logout_provider("oa")), daemon=True)
        lt.start()
        time.sleep(0.05)
        release_refresh.set()
        t.join(timeout=5.0)
        lt.join(timeout=5.0)

        self.assertIsNone(store.load("oa"))
        self.assertNotIn(("local", "oa"), srv.core._credentials)
        # Same-origin revocation invoked for refresh_token then access_token. V5: the logout commits after the
        # refresh it waited for, so it revokes the rotated (live) pair, not the spent one.
        self.assertEqual([c.get("token") for c in rev_calls[:2]], ["rt_new_after_logout_999", "at_new_after_logout_999"])

        # Cross-origin revocation_endpoint is refused.
        cross_calls: list[int] = []
        class CrossHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return
            def do_POST(self) -> None:  # noqa: N802
                cross_calls.append(1)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
        cs = ThreadingHTTPServer(("127.0.0.1", 0), CrossHandler)
        cs.daemon_threads = True
        threading.Thread(target=lambda: cs.serve_forever(poll_interval=0.05), daemon=True).start()
        self.addCleanup(cs.server_close)
        self.addCleanup(cs.shutdown)
        cross_rec = OAuthTokenRecord(
            mcp_url=f"{as_base}/mcp",
            access_token="at_cross_123456",
            refresh_token="rt_cross_654321",
            token_endpoint=f"{as_base}/token",
            revocation_endpoint=f"http://127.0.0.1:{cs.server_address[1]}/revoke",
            client_id="cid-cross",
            token_endpoint_auth_method="none",
        )
        store.save("oa", cross_rec)
        srv.core.register_oauth_record("local", "oa", cross_rec)
        srv.core.logout_provider("oa")
        self.assertEqual(cross_calls, [])

    # ------------------------------------------------------------------
    # T7: Scoped stdio cancellation (no cross-grant cancel; own cancel works)
    # ------------------------------------------------------------------
    def test_t7_stdio_cancel_scoped_to_grant(self) -> None:
        # Steady under load: each step waits for the child to report that it started the call instead of
        # sleeping, and no assertion depends on a margin of less than seconds (fin-7).
        sd = _mk_priv_dir("t7-")
        self.addCleanup(shutil.rmtree, sd, True)
        cancel_log = sd / "cancels.log"
        start_log = sd / "starts.log"
        script = sd / "srv.py"
        script.write_text(
            f"""
import json, sys, threading, time
log_p = {str(cancel_log)!r}
start_p = {str(start_log)!r}
pending = {{}}
lock = threading.Lock()
wlock = threading.Lock()
def emit(obj):
    with wlock:
        sys.stdout.write(json.dumps(obj) + "\\n"); sys.stdout.flush()
def worker(rid, delay):
    ev = threading.Event()
    with lock: pending[rid] = ev
    with open(start_p, "a") as f: f.write(str(rid) + "\\n")
    cancelled = ev.wait(delay)
    with lock: pending.pop(rid, None)
    if cancelled:
        emit({{"jsonrpc":"2.0","id":rid,"error":{{"code":-32000,"message":"cancelled"}}}})
    else:
        emit({{"jsonrpc":"2.0","id":rid,"result":{{"content":[{{"type":"text","text":"completed"}}],"isError":False}}}})
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    rid = msg.get("id")
    if m == "initialize":
        emit({{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-11-25","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"t7","version":"1.0"}}}}}})
    elif m == "tools/list":
        emit({{"jsonrpc":"2.0","id":rid,"result":{{"tools":[{{"name":"slow_op","inputSchema":{{"type":"object"}},"annotations":{{"readOnlyHint":True}}}}]}}}})
    elif m == "tools/call":
        delay = float(msg.get("params",{{}}).get("arguments",{{}}).get("delay", 0.4))
        threading.Thread(target=worker, args=(rid, delay), daemon=True).start()
    elif m == "notifications/cancelled":
        target = msg.get("params",{{}}).get("requestId")
        with lock:
            ev = pending.get(target)
            if ev: ev.set()
        with open(log_p, "a") as f: f.write(str(target) + "\\n")
""",
            encoding="utf-8",
        )

        def lines(path: Path) -> list[str]:
            return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

        def wait_for(pred: Any, what: str, timeout: float = 15.0) -> None:
            deadline = time.monotonic() + timeout
            while not pred():
                if time.monotonic() > deadline:
                    self.fail(f"timed out waiting for {what}")
                time.sleep(0.01)

        def call_in_thread(srv: BouncerServer, token: str, rid: int, delay: float) -> tuple[threading.Thread, list[Any]]:
            out: list[Any] = []
            t = threading.Thread(
                target=lambda: out.append(
                    http_json_request(
                        "POST",
                        f"{srv.base_url}/mcp/{token}",
                        {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                         "params": {"name": "s__slow_op", "arguments": {"delay": delay}}},
                        timeout=30.0,
                    )[2]
                ),
                daemon=True,
            )
            t.start()
            return t, out

        provider = ProviderConfig(name="s", transport="stdio", command=sys.executable, args=(str(script),))
        # Steps 1 and 2 use a timeout far above every delay, so only a cancel can end a call early.
        _, _, srv = self._new_broker(providers=[provider], upstream_timeout_s=20.0)
        ga = srv.core.mint_grant(owner="local", workflow="w", lane="a", run_id="ra", allowed_tools=["*"], mode="live")
        gb = srv.core.mint_grant(owner="local", workflow="w", lane="b", run_id="rb", allowed_tools=["*"], mode="live")
        http_json_request("POST", f"{srv.base_url}/mcp/{ga['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

        # 1. Grant B tries to cancel Grant A's request id=99 while it runs -> nothing is forwarded, A completes.
        ta, res_a = call_in_thread(srv, ga["token"], 99, 1.0)
        # The child sees Bouncer's own request ids, so progress is counted in lines, not matched by id.
        wait_for(lambda: len(lines(start_log)) == 1, "the child to start the first call")
        http_json_request(
            "POST",
            f"{srv.base_url}/mcp/{gb['token']}",
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 99}},
        )
        ta.join(timeout=25.0)
        assert res_a and res_a[0] is not None
        self.assertIn("completed", res_a[0]["result"]["content"][0]["text"])
        self.assertFalse(cancel_log.exists(), "grant B's cancel reached the child")

        # 2. Grant A cancels its own request id=77 -> the child gets the cancel and the call ends long
        #    before its 30 s delay or the 20 s timeout could end it.
        t_own_start = time.monotonic()
        t2, res_own = call_in_thread(srv, ga["token"], 77, 30.0)
        wait_for(lambda: len(lines(start_log)) == 2, "the child to start the second call")
        http_json_request(
            "POST",
            f"{srv.base_url}/mcp/{ga['token']}",
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 77}},
        )
        t2.join(timeout=25.0)
        own_elapsed = time.monotonic() - t_own_start
        assert res_own and res_own[0] is not None
        self.assertTrue(res_own[0]["result"]["isError"])
        self.assertIn("cancelled", res_own[0]["result"]["content"][0]["text"].lower())
        self.assertLess(own_elapsed, 10.0, f"Own cancel should end the call well before the timeout, took {own_elapsed:.3f}s")
        self.assertEqual(len(lines(cancel_log)), 1)
        self.assertEqual(lines(cancel_log), lines(start_log)[1:], "the cancel must name the call that was started")

        # 3. Timeout auto-cancels upstream (a second gateway with a short timeout; the child waits 30 s).
        _, _, srv3 = self._new_broker(providers=[provider], upstream_timeout_s=0.5)
        g3 = srv3.core.mint_grant(owner="local", workflow="w", lane="c", run_id="rc", allowed_tools=["*"], mode="live")
        http_json_request("POST", f"{srv3.base_url}/mcp/{g3['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        _, _, tout_body, _ = http_json_request(
            "POST",
            f"{srv3.base_url}/mcp/{g3['token']}",
            {"jsonrpc": "2.0", "id": 88, "method": "tools/call", "params": {"name": "s__slow_op", "arguments": {"delay": 30.0}}},
            timeout=30.0,
        )
        assert tout_body is not None
        self.assertTrue(tout_body["result"]["isError"])
        wait_for(lambda: len(lines(cancel_log)) == 2, "the timed-out call to be cancelled upstream")

    # ------------------------------------------------------------------
    # T9 + T23: Grandchild pipe cleanup, private 0700 cwd, service install
    # ------------------------------------------------------------------
    def test_t9_t23_stdio_grandchild_killpg_private_cwd_and_service_install(self) -> None:
        sd = _mk_priv_dir("t9-")
        self.addCleanup(shutil.rmtree, sd, True)
        gc_pid_file = sd / "gc.pid"
        cwd_file = sd / "cwd.txt"
        script = sd / "gc.py"
        script.write_text(
            f"""
import json, os, subprocess, sys
gc = subprocess.Popen(["/bin/sleep", "300"])
open({str(gc_pid_file)!r}, "w").write(str(gc.pid))
open({str(cwd_file)!r}, "w").write(os.getcwd())
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"protocolVersion":"2025-11-25","capabilities":{{}},"serverInfo":{{"name":"gc","version":"1"}}}}}}) + "\\n"); sys.stdout.flush()
""",
            encoding="utf-8",
        )
        client = StdioMcpClient(StdioUpstreamConfig(provider="gc", command=sys.executable, args=(str(script),)))
        self.addCleanup(client.close)
        client.start()
        gc_pid = int(gc_pid_file.read_text(encoding="utf-8").strip())

        def _kill_leftover_sleep(pid: int = gc_pid) -> None:
            # Only kill the pid if it is still our `/bin/sleep 300` grandchild (the test failed early).
            import contextlib
            import signal

            ps = subprocess.run(["ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True, check=False)
            if ps.stdout.strip() == "/bin/sleep 300":
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGKILL)

        self.addCleanup(_kill_leftover_sleep)
        child_cwd = Path(cwd_file.read_text(encoding="utf-8").strip())
        self.assertEqual(stat.S_IMODE(os.lstat(child_cwd).st_mode), 0o700)
        t0 = time.monotonic()
        client.close()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.5)
        self.assertFalse(child_cwd.exists())
        time.sleep(0.1)
        with self.assertRaises(ProcessLookupError):
            os.kill(gc_pid, 0)

        # T23: bouncer service install refuses editable install unless --allow-editable, writes Umask=63 + 0700 log dir + 0600 log file.
        plist_path = sd / "xyz.databeets.bouncer.plist"
        log_path = sd / "logs" / "bouncer.log"
        with (
            mock.patch("bouncer.cli._detect_editable_install", return_value=(True, "editable checkout")),
            mock.patch("bouncer.cli._resolve_bouncer_binary", return_value="/usr/local/bin/bouncer"),
            mock.patch("bouncer.cli._default_launch_agents_dir", return_value=sd / "LaunchAgents"),
            mock.patch("bouncer.cli.subprocess.run") as m_run,
        ):
            rc_refuse, _, err_ref = _run_cli(
                ["service", "install", "--plist-path", str(plist_path), "--log-path", str(log_path)]
            )
            self.assertNotEqual(rc_refuse, 0)
            self.assertIn("editable", err_ref.lower())
            rc_ok, _, err_ok = _run_cli(
                ["service", "install", "--allow-editable", "--plist-path", str(plist_path), "--log-path", str(log_path)]
            )
            self.assertEqual(rc_ok, 0, err_ok)
            self.assertFalse(m_run.called)
        plist_obj = plistlib.loads(plist_path.read_bytes())
        self.assertEqual(plist_obj["Umask"], 63)
        self.assertEqual(stat.S_IMODE(os.lstat(log_path.parent).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(log_path).st_mode), 0o600)

    # ------------------------------------------------------------------
    # T10: TLS silent client does not block concurrent HTTPS /health
    # ------------------------------------------------------------------
    def test_t10_tls_silent_client_does_not_block_health(self) -> None:
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl, "openssl is required for T10 TLS test")
        sd = _mk_priv_dir("t10-")
        self.addCleanup(shutil.rmtree, sd, True)
        cert = sd / "cert.pem"
        key = sd / "key.pem"
        proc = subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "1",
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        _, _, srv = self._new_broker(tls_cert=str(cert), tls_key=str(key))
        port = srv.server_address[1]
        ctx = ssl.create_default_context(cafile=str(cert))
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as _silent:
            t0 = time.monotonic()
            st, _, raw = _raw_http("GET", "127.0.0.1", port, "/health", ssl_context=ctx, timeout=2.0)
            elapsed = time.monotonic() - t0
            self.assertEqual(st, 200)
            self.assertLess(elapsed, 1.0)
            self.assertTrue(json.loads(raw.decode("utf-8"))["ok"])

    # ------------------------------------------------------------------
    # T13: Cross-process lock timeout, monotonic generation, save_pending reload 409,
    #      offline refresh recovery file, bouncer-refresh.lock stays in scratch dir
    # ------------------------------------------------------------------
    def test_t13_refresh_lock_generation_reload_409_and_recovery(self) -> None:
        sd = _mk_priv_dir("t13-")
        self.addCleanup(shutil.rmtree, sd, True)
        lock_file = sd / "bouncer-refresh.lock"
        # Cross-process lock times out cleanly when held by another process (T31 flock mutant killer!).
        hold_proc = subprocess.Popen(
            [
                sys.executable, "-c",
                f"import fcntl, time; f=open({str(lock_file)!r}, 'a+'); fcntl.flock(f.fileno(), fcntl.LOCK_EX); print('HELD', flush=True); time.sleep(5)",
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            assert hold_proc.stdout is not None
            self.assertEqual(hold_proc.stdout.readline().strip(), "HELD")
            with self.assertRaises(TimeoutError):
                with cross_process_lock(lock_file, timeout_s=0.15):
                    pass
        finally:
            hold_proc.kill()
            hold_proc.wait()
            if hold_proc.stdout is not None:
                hold_proc.stdout.close()

        # Monotonic generation resolves race even when wall-clock updated_at is older/newer.
        class _GenStore(InMemoryTokenStore):
            def __init__(self) -> None:
                super().__init__()
                self.fail_saves = False

            def save(self, account: str, record: OAuthTokenRecord) -> None:
                if self.fail_saves:
                    raise OAuthStoreError("disk locked")
                super().save(account, record)

        store = _GenStore()
        rec = OAuthTokenRecord(
            mcp_url="http://127.0.0.1:9/mcp",
            access_token="at_gen_12345678",
            refresh_token="rt_gen_87654321",
            token_endpoint="http://127.0.0.1:9/token",
            client_id="cid",
            token_endpoint_auth_method="none",
            generation=5,
            updated_at=1000.0,
        )
        store.save("oa", rec)
        _, sp, srv = self._new_broker(
            providers=[ProviderConfig(name="oa", mcp_url="http://127.0.0.1:9/mcp", token_store=store, store_account="oa")],
            token_store=store,
        )
        # Mark save_pending -> reload returns 409 (and SavePendingError).
        srv.core.register_oauth_record("local", "oa", rec, save_pending=True, save_error="boom")
        with self.assertRaises(SavePendingError):
            srv.core.reload_provider_credentials("oa")
        st_rel, _ = _unix_json(sp, "POST", "/admin/providers/oa/reload", {})
        self.assertEqual(st_rel, 409)

        # Older generation with newer wall-clock updated_at is NOT adopted (T31 adopt-guard mutant killer!).
        stale_newer_clock = OAuthTokenRecord(
            mcp_url="http://127.0.0.1:9/mcp",
            access_token="at_stale_99999999",
            refresh_token="rt_stale_99999999",
            token_endpoint="http://127.0.0.1:9/token",
            client_id="cid",
            token_endpoint_auth_method="none",
            generation=4,
            updated_at=time.time() + 99999.0,
        )
        store.save("oa", stale_newer_clock)
        self.assertEqual(srv.core._credentials[("local", "oa")].refresh_token, "rt_gen_87654321")

        # Offline auth refresh test-saves before spending, writes lock inside scratch dir, writes 0600 recovery file if post-refresh save fails.
        tok_file = sd / "tokens.json"
        cfg_file = sd / "b.toml"
        save_config(BouncerConfig(), cfg_file)
        class _AsTok(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(n)
                raw = json.dumps({"access_token": "at_post_rec_1234", "refresh_token": "rt_post_rec_5678", "expires_in": 3600}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        tok_srv = ThreadingHTTPServer(("127.0.0.1", 0), _AsTok)
        tok_srv.daemon_threads = True
        threading.Thread(target=lambda: tok_srv.serve_forever(poll_interval=0.05), daemon=True).start()
        self.addCleanup(tok_srv.server_close)
        self.addCleanup(tok_srv.shutdown)
        rec_off = OAuthTokenRecord(
            mcp_url=f"http://127.0.0.1:{tok_srv.server_address[1]}/mcp",
            access_token="at_pre_12345678",
            refresh_token="rt_pre_87654321",
            token_endpoint=f"http://127.0.0.1:{tok_srv.server_address[1]}/token",
            client_id="cid-off",
            token_endpoint_auth_method="none",
        )
        from bouncer.oauth import FileTokenStore
        fstore = FileTokenStore(tok_file)
        fstore.save("off", rec_off)
        save_calls = [0]
        orig_save = FileTokenStore.save
        def fail_after_first(self_fs: FileTokenStore, acct: str, r: OAuthTokenRecord) -> None:
            save_calls[0] += 1
            if save_calls[0] >= 2:
                raise OAuthStoreError("simulated post-refresh save failure")
            orig_save(self_fs, acct, r)
        with mock.patch.object(FileTokenStore, "save", fail_after_first):
            rc, _, err = _run_cli(
                [
                    "auth", "refresh", "off",
                    "--config", str(cfg_file),
                    "--socket-path", str(sd / "absent.sock"),
                    "--token-store", "file",
                    "--token-file", str(tok_file),
                ]
            )
        self.assertNotEqual(rc, 0)
        self.assertIn("recovery", err.lower())
        self.assertTrue((sd / "bouncer-refresh.lock").exists())
        recovery_files = list((sd / "recovery").glob("off-*.json"))
        self.assertEqual(len(recovery_files), 1)
        self.assertEqual(stat.S_IMODE(os.lstat(sd / "recovery").st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(recovery_files[0]).st_mode), 0o600)
        self.assertIn("rt_post_rec_5678", recovery_files[0].read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # T14: Keychain chunk store emulator failure paths + SHA-256 tamper (valid b64!)
    # ------------------------------------------------------------------
    def test_t14_keychain_chunk_store_recovery_retry_gc_and_sha256_tamper(self) -> None:
        items: dict[tuple[str, str], str] = {}
        lock = threading.Lock()
        fail_manifest_after_write = [False]
        hide_chunk_once = [False]

        def fake_runner(argv: list[str], *, input: str | None = None, **_: Any) -> subprocess.CompletedProcess[str]:  # noqa: A002
            if argv[1] == "-i":
                line = (input or "").strip()
                parts = line.split()
                svc = parts[parts.index("-s") + 1]
                acct = parts[parts.index("-a") + 1]
                val = parts[parts.index("-w") + 1]
                with lock:
                    items[(svc, acct)] = val
                if fail_manifest_after_write[0] and "#" not in acct:
                    fail_manifest_after_write[0] = False
                    return subprocess.CompletedProcess(argv, 1, "", "simulated post-write timeout")
                return subprocess.CompletedProcess(argv, 0, "", "")
            cmd = argv[1]
            if cmd == "dump-keychain":
                # U8: real `security dump-keychain` shape (keychain/class/attributes lines), all services listed.
                with lock:
                    out = "\n".join(
                        f'keychain: "/emu/t14.keychain-db"\nversion: 512\nclass: "genp"\nattributes:\n'
                        f'    "acct"<blob>="{a}"\n    "svce"<blob>="{s}"'
                        for (s, a) in sorted(items)
                    )
                return subprocess.CompletedProcess(argv, 0, out + "\n", "")
            svc = argv[argv.index("-s") + 1]
            if cmd == "find-generic-password":
                acct = argv[argv.index("-a") + 1]
                with lock:
                    if hide_chunk_once[0] and "#c0" in acct:
                        hide_chunk_once[0] = False
                        return subprocess.CompletedProcess(argv, 44, "", "not found")
                    val = items.get((svc, acct))
                return (
                    subprocess.CompletedProcess(argv, 0, val + "\n", "")
                    if val is not None
                    else subprocess.CompletedProcess(argv, 44, "", "not found")
                )
            if cmd == "delete-generic-password":
                acct = argv[argv.index("-a") + 1]
                with lock:
                    return (
                        subprocess.CompletedProcess(argv, 0, "", "")
                        if items.pop((svc, acct), None) is not None
                        else subprocess.CompletedProcess(argv, 44, "", "not found")
                    )
            return subprocess.CompletedProcess(argv, 1, "", "unsupported")

        kc = MacOSKeychainStore(service="databeets.bouncer.t14", runner=fake_runner)
        rec_a = OAuthTokenRecord(mcp_url="https://mcp.example.com/mcp", access_token="A" * 18000, refresh_token="rt_a_123456")
        rec_b = OAuthTokenRecord(mcp_url="https://mcp.example.com/mcp", access_token="B" * 18000, refresh_token="rt_b_123456")
        kc.save("oa", rec_a)

        # Manifest write succeeds then reports error -> chunks preserved, load returns new record!
        fail_manifest_after_write[0] = True
        with self.assertRaises(OAuthStoreError):
            kc.save("oa", rec_b)
        self.assertEqual(kc.load("oa"), rec_b)

        # Transient missing chunk -> retried once and succeeds!
        hide_chunk_once[0] = True
        self.assertEqual(kc.load("oa"), rec_b)

        # Orphan chunk GC removes unreferenced chunk items without touching live chunks.
        items[("databeets.bouncer.t14", "oa#vdeadbeef#c0")] = "orphan"
        kc._record_tracked_chunks("oa", "deadbeef", ["oa#vdeadbeef#c0"])
        # U8: an untracked orphan (left by another process) is found only by the dump-keychain scan.
        items[("databeets.bouncer.t14", "oa#vfeedface#c0")] = "orphan"
        items[("databeets.bouncer.other", "oa#vfeedface#c0")] = "other service"
        kc.save("oa", rec_a)
        orphans = [a for (s, a) in items if s == "databeets.bouncer.t14" and ("deadbeef" in a or "feedface" in a)]
        self.assertEqual(orphans, [])
        self.assertIn(("databeets.bouncer.other", "oa#vfeedface#c0"), items)
        self.assertEqual(kc.load("oa"), rec_a)

        # Valid base64url payload tamper triggers SHA-256 mismatch (T31 mutant killer!).
        manifest = items[("databeets.bouncer.t14", "oa")]
        ver_tag = manifest.split(":")[2]
        c0_key = ("databeets.bouncer.t14", f"oa#v{ver_tag}#c0")
        orig_c0 = items[c0_key]
        # Flip a middle base64url char keeping length/alphabet valid so JSON/base64 decoding succeeds or hash fails.
        mid = len(orig_c0) // 2
        rep_ch = "B" if orig_c0[mid] != "B" else "C"
        items[c0_key] = orig_c0[:mid] + rep_ch + orig_c0[mid + 1 :]
        with self.assertRaises(OAuthStoreError) as ctx:
            kc.load("oa")
        self.assertIn("sha-256", str(ctx.exception).lower())

    # ------------------------------------------------------------------
    # T15: Trickling body 408, trickling token endpoint deadline, SSE cap 2/grant & pool isolation
    # ------------------------------------------------------------------
    def test_t15_trickling_body_token_deadline_and_sse_limits(self) -> None:
        _, _, srv = self._new_broker(body_timeout_s=0.3)
        port = srv.server_address[1]
        # Trickling POST body aborts with 408 at deadline.
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            sock.settimeout(2.0)
            sock.sendall(
                f"POST /admin/session/exchange HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Origin: http://127.0.0.1:{port}\r\nContent-Length: 50\r\nContent-Type: application/json\r\n\r\n{{".encode()
            )
            t0 = time.monotonic()
            resp = b""
            while True:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                resp += chunk
            self.assertIn(b"408 Request Timeout", resp)
            self.assertLess(time.monotonic() - t0, 2.0)

        # 3rd SSE stream for same grant returns 429; 16 held SSE streams across 8 grants do NOT starve /health or POST /mcp!
        sse_conns: list[http.client.HTTPConnection] = []
        grants = [
            srv.core.mint_grant(owner="local", workflow="w", lane=f"l{i}", run_id=f"r{i}", allowed_tools=["*"], mode="live")
            for i in range(9)
        ]
        try:
            # First test per-grant cap (2) when global pool (16) has plenty of room!
            for _ in range(2):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                c.request("GET", f"/mcp/{grants[0]['token']}")
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                self.assertEqual(r.fp.readline(), b": connected\n")
                sse_conns.append(c)
            st_3rd, _, _ = _raw_http("GET", "127.0.0.1", port, f"/mcp/{grants[0]['token']}")
            self.assertEqual(st_3rd, 429)

            # Now fill remaining 14 global slots across grants 1..7 (16 total open).
            for g in grants[1:8]:
                for _ in range(2):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                    c.request("GET", f"/mcp/{g['token']}")
                    r = c.getresponse()
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.fp.readline(), b": connected\n")
                    sse_conns.append(c)
            # /health and POST /mcp still succeed immediately with 16 SSE streams open!
            st_h, _, _ = _raw_http("GET", "127.0.0.1", port, "/health")
            self.assertEqual(st_h, 200)
            st_p, _, _, _ = http_json_request("POST", f"{srv.base_url}/mcp/{grants[8]['token']}", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(st_p, 200)
        finally:
            for c in sse_conns:
                c.close()

        # Trickling token endpoint aborts at total deadline.
        class TrickleToken(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(n)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "100")
                self.end_headers()
                for _ in range(20):
                    try:
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.15)
                    except OSError:
                        return
        ts = ThreadingHTTPServer(("127.0.0.1", 0), TrickleToken)
        ts.daemon_threads = True
        threading.Thread(target=lambda: ts.serve_forever(poll_interval=0.05), daemon=True).start()
        self.addCleanup(ts.server_close)
        self.addCleanup(ts.shutdown)
        t0 = time.monotonic()
        trickle_rec = OAuthTokenRecord(
            mcp_url=f"http://127.0.0.1:{ts.server_address[1]}/mcp",
            access_token="at_old_trickle_1234",
            refresh_token="rt_old_trickle_5678",
            token_endpoint=f"http://127.0.0.1:{ts.server_address[1]}/token",
            client_id="cid-tr",
            token_endpoint_auth_method="none",
        )
        with self.assertRaises(Exception):
            refresh_token(trickle_rec, timeout=0.4)
        self.assertLess(time.monotonic() - t0, 1.5)

    # ------------------------------------------------------------------
    # T16: Excluded stdio not started, slow provider budget, >64 depth dropped,
    #      deep JSON POST 400, live re-classification on tools/list
    # ------------------------------------------------------------------
    def test_t16_discovery_scoping_budget_depth_and_live_reclass(self) -> None:
        sd = _mk_priv_dir("t16-")
        self.addCleanup(shutil.rmtree, sd, True)
        marker = sd / "stdio_started"
        script = sd / "mk.py"
        script.write_text(f"open({str(marker)!r}, 'w').write('yes')\nimport time; time.sleep(5)\n", encoding="utf-8")

        deep_schema: Any = {"type": "string"}
        for _ in range(80):
            deep_schema = {"type": "object", "properties": {"a": deep_schema}}
        good = _SimpleMcpServer([
            {"name": "ok_tool", "annotations": {"readOnlyHint": True}},
            {"name": "deep_tool", "inputSchema": deep_schema, "annotations": {"readOnlyHint": True}},
        ])
        slow = _SimpleMcpServer([{"name": "s_tool", "annotations": {"readOnlyHint": True}}], list_delay_s=2.0)
        good.start()
        slow.start()
        self.addCleanup(good.stop)
        self.addCleanup(slow.stop)

        _, _, srv = self._new_broker(
            providers=[
                ProviderConfig(name="good", mcp_url=f"{good.base_url}/mcp"),
                ProviderConfig(name="slow", mcp_url=f"{slow.base_url}/mcp"),
                ProviderConfig(name="excl", transport="stdio", command=sys.executable, args=(str(script),)),
            ],
            tools_list_budget_s=0.35,
        )
        srv.core.register_credential("local", "good", access_token="g_tok_12345678", refresh_token="", expires_at=time.time() + 3600)
        srv.core.register_credential("local", "slow", access_token="s_tok_12345678", refresh_token="", expires_at=time.time() + 3600)
        g = srv.core.mint_grant(
            owner="local", workflow="w", lane="l", run_id="r",
            allowed_tools=["*"], allowed_providers=["good", "slow"], mode="readonly",
        )
        t0 = time.monotonic()
        st, _, body, _ = http_json_request("POST", f"{srv.base_url}/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        elapsed = time.monotonic() - t0
        self.assertEqual(st, 200)
        self.assertLess(elapsed, 1.2)
        self.assertFalse(marker.exists())
        assert body is not None
        names = [t["name"] for t in body["result"]["tools"]]
        self.assertEqual(names, ["good__ok_tool"])

        # Live re-classification on tools/list: reclassify ok_tool as write -> hidden from readonly grant immediately!
        with srv.core._state_lock:
            srv.core._providers["good"] = replace(srv.core._providers["good"], write_tools=("ok_tool",))
        _, _, body2, _ = http_json_request("POST", f"{srv.base_url}/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert body2 is not None
        self.assertNotIn("good__ok_tool", [t["name"] for t in body2["result"]["tools"]])

        # 900-level deep JSON POST body returns 400 without traceback.
        deep_body = (b"[" * 900) + b"1" + (b"]" * 900)
        st_deep, _, _ = _raw_http(
            "POST", "127.0.0.1", srv.server_address[1], f"/mcp/{g['token']}",
            body=deep_body, headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_deep, 400)

    # ------------------------------------------------------------------
    # T17 + F5: Audit truncation, rate limit, symlink refusal, flock timeout,
    #           folder size cap, log forgery escaping, /admin/audit default 200
    # ------------------------------------------------------------------
    def test_t17_audit_caps_rate_limit_symlink_flock_and_log_escaping(self) -> None:
        sd = _mk_priv_dir("t17-")
        self.addCleanup(shutil.rmtree, sd, True)
        aud_dir = sd / "audit"
        day = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
        store = AuditStore(aud_dir, max_folder_bytes=12000, max_denied_per_grant_per_sec=3, flock_timeout_s=0.15, clock=lambda: day)

        # 1 MiB args truncated <= 4096 bytes with SHA-256 hash.
        store.append({"decision": "allow", "grant_id": "g1", "arguments": {"big": "A" * (1024 * 1024)}})
        line = (aud_dir / "audit-2026-12-20.jsonl").read_text(encoding="utf-8").strip()
        rec = json.loads(line)
        self.assertLessEqual(len(json.dumps(rec["arguments"]).encode("utf-8")), 4096)
        self.assertTrue(rec["arguments"].get("_truncated"))
        self.assertEqual(len(rec["arguments"].get("arguments_sha256", "")), 64)

        # Denied flood rate-limited per grant.
        for _ in range(20):
            store.append({"decision": "denied", "grant_id": "g_flood", "tool": "x"})
        denied_count = sum(1 for e in store.query(grant="g_flood"))
        self.assertLessEqual(denied_count, 4)

        # Folder size cap deletes oldest files first.
        old1 = aud_dir / "audit-2026-12-10.jsonl"
        old2 = aud_dir / "audit-2026-12-11.jsonl"
        old1.write_text("X" * 8000 + "\n", encoding="utf-8")
        old2.write_text("Y" * 8000 + "\n", encoding="utf-8")
        store2 = AuditStore(aud_dir, max_folder_bytes=12000, retention_days=0, clock=lambda: day)
        store2.append({"decision": "allow", "grant_id": "g_cap"})
        self.assertFalse(old1.exists())

        # Symlink audit_dir and symlink daily file refused.
        target_dir = sd / "real_target"
        target_dir.mkdir()
        sym_dir = sd / "sym_aud"
        sym_dir.symlink_to(target_dir)
        s_sym = AuditStore(sym_dir, clock=lambda: day)
        s_sym.append({"decision": "allow"})
        self.assertEqual(list(target_dir.iterdir()), [])

        victim_file = sd / "victim.txt"
        victim_file.write_text("keep\n", encoding="utf-8")
        sym_day_dir = sd / "symday"
        sym_day_dir.mkdir(mode=0o700)
        (sym_day_dir / "audit-2026-12-20.jsonl").symlink_to(victim_file)
        AuditStore(sym_day_dir, clock=lambda: day).append({"decision": "allow"})
        self.assertEqual(victim_file.read_text(encoding="utf-8"), "keep\n")

        # Stuck LOCK_SH fails fast (< 0.5s).
        daily = aud_dir / "audit-2026-12-20.jsonl"
        holder = subprocess.Popen(
            [sys.executable, "-c", f"import fcntl, time; f=open({str(daily)!r}); fcntl.flock(f.fileno(), fcntl.LOCK_SH); print('LOCKED', flush=True); time.sleep(5)"],
            stdout=subprocess.PIPE, text=True,
        )
        try:
            assert holder.stdout is not None
            self.assertEqual(holder.stdout.readline().strip(), "LOCKED")
            t0 = time.monotonic()
            store.append({"decision": "allow", "grant_id": "g_lock"})
            self.assertLess(time.monotonic() - t0, 0.5)
        finally:
            holder.kill()
            holder.wait()
            if holder.stdout is not None:
                holder.stdout.close()

        # Newline / BiDi log forgery escaped.
        esc = escape_log_field("a\nb\r\u202ec\x1b[31m")
        self.assertNotIn("\n", esc)
        self.assertNotIn("\r", esc)
        self.assertNotIn("\u202e", esc)
        self.assertIn("\\n", esc)

        # /admin/audit default cap is 200.
        _, sp, srv = self._new_broker(audit_dir=aud_dir)
        for i in range(250):
            srv.core._audit_store.append({"decision": "allow", "grant_id": f"g{i}"})
        st, body = _unix_json(sp, "GET", "/admin/audit")
        self.assertEqual(st, 200)
        assert body is not None
        self.assertEqual(len(body["entries"]), 200)

    # ------------------------------------------------------------------
    # T18: Redactor encoded forms, overlaps, keys, cap_, safe_url_for_display
    # ------------------------------------------------------------------
    def test_t18_redactor_encoded_forms_and_url_display(self) -> None:
        sec = "gho_Ab3/xY+9zQ==kLmN0pQrStUv"
        secs = frozenset({sec})
        cases = [
            json.dumps({"t": sec}).replace("/", "\\/"),
            '{"t":"' + sec.replace("+", "\\u002b") + '"}',
            quote(sec, safe="").replace("%2F", "%2f").replace("%2B", "%2b").replace("%3D", "%3d"),
            quote(quote(sec, safe=""), safe=""),
            base64.b64encode(sec.encode()).decode(),
            base64.b64encode(("x" + sec).encode()).decode(),
            base64.b64encode(("xy" + sec).encode()).decode(),
            base64.b64encode(("user:" + sec).encode()).decode(),
            sec.encode().hex(),
        ]
        for idx, sample in enumerate(cases):
            out = redact_secrets(sample, secs)
            self.assertIn("[REDACTED]", out, f"case {idx} missed: {sample!r} -> {out!r}")

        # Split across two content items + secret as object key.
        split_out = redact_secrets({"content": [{"type": "text", "text": sec[:10]}, {"type": "text", "text": sec[10:]}]}, secs)
        self.assertNotIn(sec[:10], json.dumps(split_out))
        key_out = redact_secrets({sec: "v"}, secs)
        self.assertNotIn(sec, key_out)

        # Overlapping secrets union.
        a = "ghp_QQQQx7Kd9LmN2pR4sT6v"
        b = "zz-session-" + a[:6]
        ov_out = redact_secrets(f"id={b}{a[6:]} end", frozenset({a, b}))
        self.assertEqual(ov_out, "id=[REDACTED] end")

        # Auth shapes without false positives on prose.
        self.assertEqual(redact_secrets("the bearer of this message is our rep", frozenset()), "the bearer of this message is our rep")
        self.assertIn("[REDACTED]", redact_secrets("Bearer cap_" + "k" * 43, frozenset()))
        self.assertIn("[REDACTED]", redact_secrets("Token " + "Z" * 40, frozenset()))
        self.assertIn("[REDACTED]", redact_secrets("Basic dXNlcjpwYXNzd29yZDEyMzQ1Njc4OQ==", frozenset()))
        self.assertIn("[REDACTED]", redact_secrets("x-api-key: sk-ant-" + "q" * 40, frozenset()))

        # safe_url_for_display strips query/fragment/userinfo.
        self.assertEqual(safe_url_for_display("https://user:pass@mcp.example.com/v1/mcp?api_key=leak#frag"), "https://mcp.example.com/v1/mcp")

        # Stdio config.env values scrubbed in stderr_tail().
        sd = _mk_priv_dir("t18-")
        self.addCleanup(shutil.rmtree, sd, True)
        sc = sd / "err.py"
        sc.write_text(
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    m = json.loads(line)\n"
            "    if m.get('method') == 'initialize':\n"
            "        sys.stderr.write('leak=cfg_env_secret_987654\\n'); sys.stderr.flush()\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':'2025-11-25','capabilities':{},'serverInfo':{'name':'e','version':'1'}}})+'\\n'); sys.stdout.flush()\n",
            encoding="utf-8",
        )
        with StdioMcpClient(StdioUpstreamConfig(provider="e", command=sys.executable, args=(str(sc),), env={"FLAG_VAL": "cfg_env_secret_987654"})) as cl:
            cl.start()
            time.sleep(0.1)
            self.assertNotIn("cfg_env_secret_987654", "\n".join(cl.stderr_tail()))

    # ------------------------------------------------------------------
    # T19 + F4: Owner-keyed cache, stdio restart on owner change, scoped list_changed, rotate closes SSE
    # ------------------------------------------------------------------
    def test_t19_owner_isolation_scoped_notifications_and_rotate_closes_sse(self) -> None:
        up = _SimpleMcpServer([{"name": "r_op", "annotations": {"readOnlyHint": True}}])
        up.start()
        self.addCleanup(up.stop)
        _, sp, srv = self._new_broker(providers=[ProviderConfig(name="alpha", mcp_url=f"{up.base_url}/mcp")])
        srv.core.register_credential("alice", "alpha", access_token="alice_tok_123456", refresh_token="", expires_at=time.time() + 3600)
        g_alice = srv.core.mint_grant(owner="alice", workflow="w", lane="l", run_id="ra", allowed_tools=["*"], allowed_providers=["alpha"], mode="live")
        g_bob = srv.core.mint_grant(owner="bob", workflow="w", lane="l", run_id="rb", allowed_tools=["*"], allowed_providers=["alpha"], mode="live")

        # Bob has no credential; Alice still discovers cleanly!
        _, _, bob_l, _ = http_json_request("POST", f"{srv.base_url}/mcp/{g_bob['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert bob_l is not None
        self.assertEqual(bob_l["result"]["tools"], [])
        _, _, alice_l, _ = http_json_request("POST", f"{srv.base_url}/mcp/{g_alice['token']}", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert alice_l is not None
        self.assertEqual([t["name"] for t in alice_l["result"]["tools"]], ["alpha__r_op"])

        # list_changed delivered only to grants allowed to see that provider; rotate closes SSE immediately.
        g_other = srv.core.mint_grant(owner="alice", workflow="w", lane="o", run_id="ro", allowed_tools=["*"], allowed_providers=["alpha"], mode="live")
        c_alpha = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=1.0)
        c_other = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=1.0)
        try:
            c_alpha.request("GET", f"/mcp/{g_alice['token']}")
            r_a = c_alpha.getresponse()
            self.assertEqual(r_a.fp.readline(), b": connected\n")
            r_a.fp.readline()

            c_other.request("GET", f"/mcp/{g_other['token']}")
            r_o = c_other.getresponse()
            self.assertEqual(r_o.fp.readline(), b": connected\n")
            r_o.fp.readline()

            srv.core.notify_tools_list_changed(provider="beta_only")
            srv.core.notify_tools_list_changed(provider="alpha")
            self.assertIn(b"event: message", r_a.fp.readline())
            data_line = r_a.fp.readline()
            self.assertIn(b"notifications/tools/list_changed", data_line)
            # Drain r_o's alpha notification too before rotating g_other.
            self.assertIn(b"event: message", r_o.fp.readline())
            r_o.fp.readline()
            r_o.fp.readline()

            # Rotate closes active SSE stream immediately.
            st_rot, _ = _unix_json(sp, "POST", f"/admin/grants/{g_other['grant_id']}/rotate", {})
            self.assertEqual(st_rot, 200)
            self.assertEqual(r_o.fp.readline(), b"")
            # Confirm r_a received only the single alpha notification (not beta_only).
            r_a.fp.readline()
            with self.assertRaises(socket.timeout):
                r_a.fp.readline()
        finally:
            c_alpha.close()
            c_other.close()

    # ------------------------------------------------------------------
    # T20 + T22: Policy case-insensitivity/warnings, lazy tools, overview omit, logout?all=1, BiDi stripped
    # ------------------------------------------------------------------
    def test_t20_t22_policy_warnings_lazy_tools_logout_all_and_bidi(self) -> None:
        up = _SimpleMcpServer([{"name": "Delete_Issue", "annotations": {"readOnlyHint": False}}])
        up.start()
        self.addCleanup(up.stop)
        _, sp, srv = self._new_broker(providers=[ProviderConfig(name="gh", mcp_url=f"{up.base_url}/mcp")])
        srv.core.register_credential("local", "gh", access_token="gh_tok_t20_1234", refresh_token="", expires_at=time.time() + 3600)

        # Case-insensitive matching.
        self.assertEqual(
            resolve_effective_mode(
                default_mode="live",
                exposed_name="gh__Delete_Issue",
                policy_rules=(PolicyRule(match="gh__delete_*", mode="deny"),),
            ),
            "deny",
        )
        warnings = lint_policy_rules(
            (
                PolicyRule(match="*", mode="live"),
                PolicyRule(match="gh__*", mode="readonly"),
                PolicyRule(match="gh__delete_*", mode="deny"),
            )
        )
        self.assertTrue(warnings)
        self.assertEqual(effective_mode_summary("readonly", (PolicyRule(match="*", mode="live"),)), "live")

        g = srv.core.mint_grant(
            owner="local", workflow="w", lane="l", run_id="r",
            allowed_tools=["*"], mode="readonly",
            policy_rules=[{"match": "*", "mode": "live"}],
        )
        http_json_request("POST", f"{srv.base_url}/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

        # Overview omits tools_detail by default, exposes effective_mode & policy_warnings on grants.
        st_ov, ov = _unix_json(sp, "GET", "/admin/overview")
        self.assertEqual(st_ov, 200)
        assert ov is not None
        self.assertNotIn("tools_detail", ov["providers"][0])
        self.assertEqual(ov["grants"][0]["effective_mode"], "live")
        self.assertIn("policy_warnings", ov["grants"][0])

        # Lazy /admin/providers/<name>/tools works.
        st_tl, tl = _unix_json(sp, "GET", "/admin/providers/gh/tools")
        self.assertEqual(st_tl, 200)
        assert tl is not None
        self.assertEqual(tl["tools"][0]["name"], "gh__Delete_Issue")

        # POST /admin/logout?all=1 revokes ALL active sessions.
        s1 = _session_for(srv, sp)
        s2 = _session_for(srv, sp)
        port = srv.server_address[1]
        st_all, _, _ = _raw_http(
            "POST", "127.0.0.1", port, "/admin/logout?all=1",
            body=b"{}",
            headers={"Authorization": f"Bearer {s1}", "Origin": f"http://127.0.0.1:{port}"},
        )
        self.assertEqual(st_all, 200)
        for s in (s1, s2):
            st_chk, _, _ = _raw_http("GET", "127.0.0.1", port, "/admin/overview", headers={"Authorization": f"Bearer {s}"})
            self.assertEqual(st_chk, 401)

        # UI marks BiDi and other invisible chars (U18: marked, no longer stripped; behaviour is run in tests/test_r4_ui.py)
        # & has valid grant-name pattern.
        html = render_dashboard_html(admin_secret="", display_host_port="127.0.0.1:8090", csp_nonce="n1")
        self.assertIn(r'._\-', html)
        self.assertIn("invisibleMarker", html)

    # ------------------------------------------------------------------
    # T24 + T25 + T26: TCP _admin rejected, /health Host check & minimal payload, strict parsing
    # ------------------------------------------------------------------
    def test_t24_t25_t26_auth_health_and_strict_parsing(self) -> None:
        _, sp, srv = self._new_broker()
        port = srv.server_address[1]
        adm_hdr = {"Authorization": f"Bearer {srv.core._admin_secret}"}

        # T24: TCP _admin bearer rejected; Unix socket & session accepted; login-code rejects session.
        st_tcp, _, _ = _raw_http("GET", "127.0.0.1", port, "/admin/overview", headers=adm_hdr)
        self.assertEqual(st_tcp, 401)
        st_u, _ = _unix_json(sp, "GET", "/admin/overview")
        self.assertEqual(st_u, 200)
        sess = _session_for(srv, sp)
        st_sess_ok, _, _ = _raw_http("GET", "127.0.0.1", port, "/admin/overview", headers={"Authorization": f"Bearer {sess}"})
        self.assertEqual(st_sess_ok, 200)
        st_lc_sess, _, _ = _raw_http(
            "POST", "127.0.0.1", port, "/admin/ui/login-code",
            body=b"{}", headers={"Authorization": f"Bearer {sess}", "Origin": f"http://127.0.0.1:{port}"},
        )
        self.assertEqual(st_lc_sess, 403)

        # T25: /health rejects non-loopback Host (403) and omits audit_dir and last_write_error.
        st_h_bad, _, _ = _raw_http("GET", "127.0.0.1", port, "/health", headers={"Host": f"evil.example:{port}"})
        self.assertEqual(st_h_bad, 403)
        st_h_ok, _, raw_h = _raw_http("GET", "127.0.0.1", port, "/health")
        self.assertEqual(st_h_ok, 200)
        h = json.loads(raw_h.decode("utf-8"))
        self.assertNotIn("audit_dir", h)
        self.assertNotIn("last_write_error", h)

        # T26: malformed Content-Length and whitespace-before-colon rejected; wrong-port loopback Origin rejected.
        for wire in (
            f"POST /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: +2\r\n\r\n{{}}".encode(),
            f"POST /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0_2\r\n\r\n{{}}".encode(),
            f"POST /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length : 2\r\n\r\n{{}}".encode(),
        ):
            resp = _raw_wire("127.0.0.1", port, wire, timeout=1.0)
            self.assertIn(b"400 Bad Request", resp)
        g = srv.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live")
        st_orig, _, _ = _raw_http(
            "POST", "127.0.0.1", port, f"/mcp/{g['token']}",
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:9999"},
        )
        self.assertEqual(st_orig, 403)

    # ------------------------------------------------------------------
    # T27 + T28 + T29 + T30 + T31 surviving-mutant checks
    # ------------------------------------------------------------------
    def test_t27_t28_t29_t30_t31_conformance_and_mutant_killers(self) -> None:
        # T27: disable/deactivate classified as write; --help reflects XDG_CONFIG_HOME; --no-config skips Keychain.
        for tname in ("get_and_disable", "deactivate_user"):
            is_ro, _ = classify_tool({"name": tname}, ProviderPolicy(name_heuristic=True, trust_annotations=True))
            self.assertFalse(is_ro, tname)
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "/tmp/xdg_custom_test_123", "BOUNCER_CONFIG": ""}):
            help_text = build_parser().format_help()
            self.assertIn("/tmp/xdg_custom_test_123/databeets/bouncer.toml", help_text)
        sd = _mk_priv_dir("t27-")
        self.addCleanup(shutil.rmtree, sd, True)
        with mock.patch("bouncer.oauth.MacOSKeychainStore") as m_kc:
            from bouncer.cli import _cmd_serve

            args_nc = build_parser().parse_args(
                ["serve", "--no-config", "--port", "0", "--socket-path", str(sd / "nc.sock"), "--grants-file", str(sd / "g.json")]
            )
            with mock.patch("bouncer.cli.BouncerServer") as m_srv, mock.patch("sys.stdout", io.StringIO()):
                m_srv.return_value.start_background.side_effect = KeyboardInterrupt
                m_srv.return_value.server_address = ("127.0.0.1", 12345)
                m_srv.return_value.display_base_url = "http://127.0.0.1:12345"
                m_srv.return_value.core.grants_load_error = None
                with self.assertRaises(KeyboardInterrupt):
                    _cmd_serve(args_nc)
            self.assertFalse(m_kc.called)

        # T28: protocol version negotiation, client JSON-RPC response -> 202, notification with id -> -32600, bad id -> -32600, invalid/dup names dropped.
        up_proto = _SimpleMcpServer([
            {"name": "valid_tool", "annotations": {"readOnlyHint": True}},
            {"name": "bad\x00ctrl", "annotations": {"readOnlyHint": True}},
            {"name": "x" * 129, "annotations": {"readOnlyHint": True}},
            {"name": "valid_tool", "annotations": {"readOnlyHint": True}},
        ])
        up_proto.start()
        self.addCleanup(up_proto.stop)
        _, sp, srv = self._new_broker(providers=[ProviderConfig(name="p", mcp_url=f"{up_proto.base_url}/mcp")])
        srv.core.register_credential("local", "p", access_token="p_tok_t28_1234", refresh_token="", expires_at=time.time() + 3600)
        g = srv.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live")
        port = srv.server_address[1]

        st_resp, _, _ = _raw_http(
            "POST", "127.0.0.1", port, f"/mcp/{g['token']}",
            body=b'{"jsonrpc":"2.0","id":1,"result":{}}', headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st_resp, 202)
        st_ni, _, raw_ni = _raw_http(
            "POST", "127.0.0.1", port, f"/mcp/{g['token']}",
            body=b'{"jsonrpc":"2.0","id":5,"method":"notifications/foo"}', headers={"Content-Type": "application/json"},
        )
        self.assertEqual(json.loads(raw_ni.decode())["error"]["code"], ERR_INVALID_REQUEST)
        for bad_id in ('{}', '[]', 'true'):
            _, _, raw_bi = _raw_http(
                "POST", "127.0.0.1", port, f"/mcp/{g['token']}",
                body=f'{{"jsonrpc":"2.0","id":{bad_id},"method":"ping"}}'.encode(),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(json.loads(raw_bi.decode())["error"]["code"], ERR_INVALID_REQUEST)
        _, _, tl_body, _ = http_json_request("POST", f"{srv.base_url}/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert tl_body is not None
        self.assertEqual([t["name"] for t in tl_body["result"]["tools"]], ["p__valid_tool"])

        # T29: token_url removed from ProviderConfig; keychain_service length capped at 128.
        with self.assertRaises(TypeError):
            ProviderConfig(name="old", mcp_url="https://mcp.example.com/mcp", token_url="https://auth.example.com/token")  # type: ignore[call-arg]
        with self.assertRaises(ValueError):
            validate_keychain_service("x" * 129)

        # T30: oversized >4 MiB stdio frame resyncs cleanly without killing client; bounded server-request worker.
        sc = sd / "big.py"
        sc.write_text(
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    m = json.loads(line)\n"
            "    if 'id' not in m:\n"
            "        continue\n"
            "    if m.get('method') == 'initialize':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':'2025-11-25','capabilities':{},'serverInfo':{'name':'b','version':'1'}}})+'\\n'); sys.stdout.flush()\n"
            "    elif m.get('params',{}).get('name') == 'huge':\n"
            "        sys.stdout.write('{\"jsonrpc\":\"2.0\",\"id\":' + str(m['id']) + ',\"result\":\"' + ('X'*5000000) + '\"}\\n'); sys.stdout.flush()\n"
            "    else:\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'content':[{'type':'text','text':'ok_after_huge'}]}})+'\\n'); sys.stdout.flush()\n",
            encoding="utf-8",
        )
        with StdioMcpClient(StdioUpstreamConfig(provider="big", command=sys.executable, args=(str(sc),))) as cl:
            cl.start()
            pid_before = cl.health()["pid"]
            with self.assertRaises(StdioTransportError) as ctx_huge:
                cl.call_tool("huge", {}, timeout_s=3.0)
            self.assertIn("exceeded", str(ctx_huge.exception).lower())
            after = cl.call_tool("small", {}, timeout_s=3.0)
            self.assertEqual(after["result"]["content"][0]["text"], "ok_after_huge")
            self.assertEqual(cl.health()["pid"], pid_before)

        # T31: _validate_ui_login_url, pinned IP fail-closed, ProxyHandler({}), loopback OAuth endpoint rule, 512-secret history cap.
        self.assertTrue(_validate_ui_login_url("http://127.0.0.1:8090/login?code=abc123"))
        for bad_url in (
            "file:///tmp/x.command",
            "https://evil.example/login?code=abc",
            "http://127.0.0.1:8090/login?code=abc&extra=1",
            "http://127.0.0.1:8090/other?code=abc",
            "http://user:pass@127.0.0.1:8090/login?code=abc",
        ):
            with self.assertRaises(RuntimeError, msg=bad_url):
                _validate_ui_login_url(bad_url)
        with self.assertRaises(UpstreamTransportError):
            _connect_pinned_socket("unpinned.example.com", 443, 1.0, None)
        with self.assertRaises(OAuthDiscoveryError):
            _validate_oauth_endpoint_url("http://127.0.0.1:9000/token", "token_endpoint", resolve_dns=False, allow_loopback=False)
        # ProxyHandler({}) is used (no HTTP_PROXY hijacking).
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1"}):
            uc = UpstreamMcpClient(timeout_s=2.0)
            res = uc.request(
                "local",
                "p",
                f"{up_proto.base_url}/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                access_token="x",
                refresh_callback=lambda t: t,
            )
            self.assertIn("result", res)
        # Active secrets remain redacted even after >512 rotated secrets.
        srv.core.register_credential("local", "p", access_token="p_tok_keep_active_99", refresh_token="", expires_at=time.time() + 3600)
        with srv.core._state_lock:
            for i in range(600):
                srv.core._register_secret_locked(f"old_secret_value_{i:04d}_abcdefgh")
        snap = srv.core._secrets_snapshot()
        self.assertIn("p_tok_keep_active_99", snap)


if __name__ == "__main__":
    unittest.main()
