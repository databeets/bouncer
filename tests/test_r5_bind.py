"""Round-6 `bind` fixes: which address a stored credential may be sent to (P1, V10) and upstream protocol versions (P2).

Every server here binds 127.0.0.1 on a random port, every path is in a private temp folder, no test runs the real
`security` tool, touches the Keychain or starts a browser.
"""

from __future__ import annotations

import http.client
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import bouncer
from bouncer.config import ProviderEntry
from bouncer.grants_store import GrantStore
from bouncer.oauth import (
    FileTokenStore,
    OAuthDiscoveryError,
    OAuthTokenRecord,
    record_bound_to_mcp_url,
    resource_covers_mcp_url,
    start_oauth_flow,
)
from bouncer.server import BouncerCore, BouncerServer, CredentialState, ProviderConfig, _credential_matches_provider

_SRC = str(Path(bouncer.__file__).resolve().parent.parent)


def _priv_dir(prefix: str) -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix))
    os.chmod(d, 0o700)
    return d


class _Up(ThreadingHTTPServer):
    """Loopback MCP server + authorization server.

    `prm` maps a well-known PRM path to a function of the base URL giving the `resource` it names. The MCP
    endpoint at `mcp_path` accepts only tokens this server issued and answers `initialize` with `pv`.
    """

    daemon_threads = True

    def __init__(self, *, mcp_paths: tuple[str, ...] = ("/mcp",), prm: dict[str, Any] | None = None,
                 pv: str = "2025-06-18", static_token: str | None = None, www_prm: str | None = None) -> None:
        self.mcp_paths = mcp_paths
        self.www_prm = www_prm  # path of a PRM document named by the MCP's WWW-Authenticate header
        self.prm = prm or {}
        self.pv = pv
        self.lock = threading.Lock()
        self.valid: set[str] = {static_token} if static_token else set()
        self.rt: str | None = None
        self.registrations = 0
        self.token_reqs: list[dict[str, str]] = []
        self.mcp_auth: list[str | None] = []
        self.mcp_calls: list[tuple[str, str | None]] = []  # (method, MCP-Protocol-Version header)
        super().__init__(("127.0.0.1", 0), _UpHandler)
        assert self.server_address[1] != 8090
        self._t = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._t.start()

    @property
    def B(self) -> str:  # noqa: N802
        return f"http://127.0.0.1:{self.server_address[1]}"

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def challenge(self) -> str:
        return f'Bearer resource_metadata="{self.B}{self.www_prm}"' if self.www_prm else "Bearer"

    def leaked(self, token: str) -> bool:
        return any(a and token in a for a in self.mcp_auth)

    def refreshes(self) -> list[dict[str, str]]:
        with self.lock:
            return [r for r in self.token_reqs if r.get("grant_type") == "refresh_token"]

    def close(self) -> None:
        self.shutdown()
        self.server_close()


class _UpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _j(self, code: int, body: Any, hdrs: dict[str, str] | None = None) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (hdrs or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        s: _Up = self.server  # type: ignore[assignment]
        p = urlsplit(self.path).path
        if p in s.prm:
            return self._j(200, {"resource": s.prm[p](s.B), "authorization_servers": [s.B]})
        if p == "/.well-known/oauth-authorization-server":
            return self._j(200, {
                "issuer": s.B,
                "authorization_endpoint": f"{s.B}/authorize",
                "token_endpoint": f"{s.B}/token",
                "registration_endpoint": f"{s.B}/register",
                "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": True,
            })
        if p in s.mcp_paths:
            return self._j(401, {"error": "unauthorized"}, {"WWW-Authenticate": s.challenge()})
        self._j(404, {"error": "nf"})

    def do_POST(self) -> None:  # noqa: N802
        s: _Up = self.server  # type: ignore[assignment]
        p = urlsplit(self.path).path
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if p in s.mcp_paths:
            auth = self.headers.get("Authorization")
            with s.lock:
                s.mcp_auth.append(auth)
                ok = bool(auth) and auth.startswith("Bearer ") and auth[7:] in s.valid
            if not ok:
                return self._j(401, {"error": "unauthorized"}, {"WWW-Authenticate": s.challenge()})
            msg = json.loads(raw or b"{}")
            method = msg.get("method")
            with s.lock:
                s.mcp_calls.append((method, self.headers.get("MCP-Protocol-Version")))
            if "id" not in msg:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if method == "initialize":
                result: Any = {"protocolVersion": s.pv, "capabilities": {"tools": {}},
                               "serverInfo": {"name": "fake", "version": "0"}}
            elif method == "tools/list":
                result = {"tools": [{"name": "get_item", "inputSchema": {"type": "object"},
                                     "annotations": {"readOnlyHint": True}}]}
            elif method == "tools/call":
                result = {"content": [{"type": "text", "text": "ok:" + str((msg.get("params") or {}).get("name"))}]}
            else:
                result = {}
            return self._j(200, {"jsonrpc": "2.0", "id": msg["id"], "result": result})
        if p == "/register":
            with s.lock:
                s.registrations += 1
            return self._j(201, {"client_id": f"dcr-{secrets.token_hex(3)}", "token_endpoint_auth_method": "none"})
        if p == "/token":
            form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
            with s.lock:
                s.token_reqs.append(form)
                if form.get("grant_type") == "refresh_token" and form.get("refresh_token") != s.rt:
                    return self._j(400, {"error": "invalid_grant"})
                at = "AT_FAKE_" + secrets.token_urlsafe(10)
                s.rt = "RT_FAKE_" + secrets.token_urlsafe(10)
                s.valid.add(at)
                return self._j(200, {"access_token": at, "refresh_token": s.rt, "token_type": "Bearer",
                                     "expires_in": 3600})
        self._j(404, {"error": "nf"})


def _root_prm(fn: Any) -> dict[str, Any]:
    return {"/.well-known/oauth-protected-resource": fn}


def _mock_login(core: Any, provider: str, up: _Up) -> dict[str, Any]:
    r = core.start_provider_oauth(provider, redirect_uri="http://127.0.0.1:1/oauth/callback")
    q = {k: v[0] for k, v in parse_qs(urlsplit(r["authorize_url"]).query).items()}
    return core.complete_provider_oauth(q["state"], code="CODE_" + secrets.token_urlsafe(6), iss=up.B)


def _tools_list(core: Any, name: str) -> str:
    try:
        core._call_upstream_mcp("local", name, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    except Exception as exc:  # noqa: BLE001
        return type(exc).__name__
    return "ok"


def _unix_req(sock_path: Path, method: str, path: str, body: Any = None, timeout: float = 20.0) -> tuple[int, Any]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sock_path))
        raw = json.dumps(body).encode() if body is not None else b""
        head = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        if body is not None:
            head += f"Content-Type: application/json\r\nContent-Length: {len(raw)}\r\n"
        s.sendall((head + "\r\n").encode() + raw)
        chunks = []
        while True:
            b = s.recv(65536)
            if not b:
                break
            chunks.append(b)
    finally:
        s.close()
    hdr, _, payload = b"".join(chunks).partition(b"\r\n\r\n")
    return int(hdr.split()[1]), json.loads(payload or b"{}")


def _child_env(home: Path) -> dict[str, str]:
    return dict(os.environ, PYTHONPATH=_SRC, PYTHONDONTWRITEBYTECODE="1", HOME=str(home),
                XDG_CONFIG_HOME=str(home / "cfg"), XDG_STATE_HOME=str(home / "st"), PATH=str(home / "nobin"))


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = _priv_dir("r6bind-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.tok = self.dir / "tok" / "tokens.json"
        self.store = FileTokenStore(self.tok)

    def up(self, **kw: Any) -> _Up:
        u = _Up(**kw)
        self.addCleanup(u.close)
        return u

    def core(self, providers: list[ProviderConfig]) -> BouncerCore:
        c = BouncerCore(token_store=self.store, audit_dir=self.dir / f"audit-{secrets.token_hex(3)}",
                        upstream_timeout_s=10, providers=providers)
        self.addCleanup(c.shutdown)
        return c

    def pcfg(self, name: str, url: str, **kw: Any) -> ProviderConfig:
        return ProviderConfig(name=name, mcp_url=url, token_store=self.store, store_account=name, **kw)

    def write_cfg(self, provs: list[tuple[str, str]]) -> Path:
        cfg = self.dir / "bouncer.toml"
        body = '[server]\nhost = "127.0.0.1"\n'
        for name, url in provs:
            body += f'\n[providers.{name}]\nurl = "{url}"\nauth = "oauth"\n'
        fd = os.open(cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, body.encode())
        os.close(fd)
        return cfg


# ----------------------------------------------------------------------
# P1: a provider whose metadata names only the origin (or a parent path) as `resource` keeps its sign-in
# ----------------------------------------------------------------------
class P1ResourceCoverageTests(_Base):
    def test_p1_origin_only_resource_survives_a_real_restart_and_refreshes(self) -> None:
        up = self.up(prm=_root_prm(lambda b: b))  # root PRM names only the origin
        url = f"{up.B}/mcp"
        core = self.core([self.pcfg("oa", url)])
        _mock_login(core, "oa", up)
        saved = self.store.load("oa")
        assert saved is not None
        self.assertEqual(saved.mcp_url, url)
        self.assertEqual(saved.resource, up.B)
        core.shutdown()

        # A real restart: `bouncer serve` loads the record from the store at start-up.
        sock = self.dir / "s.sock"
        proc = subprocess.Popen(
            [sys.executable, "-m", "bouncer", "serve", "--no-config", "--port", "0", "--quiet",
             "--token-store", "file", "--token-file", str(self.tok), "--socket-path", str(sock),
             "--grants-file", str(self.dir / "grants.json"), "--audit-dir", str(self.dir / "audit-serve"),
             "--provider", f"oa={url}"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=_child_env(self.dir), cwd=str(self.dir),
        )
        try:
            assert proc.stdout is not None
            started = False
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                if "Press Ctrl-C" in line:
                    started = True
                    break
            self.assertTrue(started, "serve did not start")
            st, ov = _unix_req(sock, "GET", "/admin/overview")
            self.assertEqual(st, 200, ov)
            item = next(p for p in ov["providers"] if p.get("provider") == "oa")
            self.assertFalse(item.get("needs_auth"), item)
            self.assertNotEqual(item.get("status"), "missing", item)
            st, body = _unix_req(sock, "POST", "/admin/providers/oa/refresh", {})
            self.assertEqual(st, 200, body)
            self.assertEqual(len(up.refreshes()), 1)
            self.assertEqual(up.refreshes()[0].get("resource"), up.B)
        finally:
            proc.send_signal(signal.SIGINT)
            try:
                proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
        after = self.store.load("oa")
        assert after is not None
        self.assertEqual(after.refresh_token, up.rt)

        # And the refreshed record is used: a third start sends it to the provider URL.
        core3 = self.core([self.pcfg("oa", url)])
        self.assertTrue(core3.register_oauth_record("local", "oa", after))
        self.assertEqual(_tools_list(core3, "oa"), "ok")
        self.assertTrue(up.leaked(after.access_token))

    def test_p1_cli_offline_refresh_of_origin_resource_record(self) -> None:
        up = self.up(prm=_root_prm(lambda b: b))
        url = f"{up.B}/mcp"
        _mock_login(self.core([self.pcfg("oa", url)]), "oa", up)
        cfg = self.write_cfg([("oa", url)])
        p = subprocess.run(
            [sys.executable, "-m", "bouncer", "auth", "refresh", "oa", "--config", str(cfg),
             "--socket-path", str(self.dir / "none.sock"), "--token-store", "file", "--token-file", str(self.tok),
             "--http-timeout", "10"],
            capture_output=True, text=True, env=_child_env(self.dir), timeout=60, cwd=str(self.dir),
        )
        self.assertEqual(p.returncode, 0, p.stderr[-800:])
        self.assertEqual(len(up.refreshes()), 1)

    def test_p1_parent_path_resource_is_accepted_at_discovery_and_after_restart(self) -> None:
        # A parent-path resource comes only from the owner's configuration (metadata may not name one).
        up = self.up(mcp_paths=("/api/mcp",),
                     prm={"/.well-known/oauth-protected-resource/api/mcp": lambda b: f"{b}/api/mcp"})
        url = f"{up.B}/api/mcp"
        _mock_login(self.core([self.pcfg("oa", url, resource=f"{up.B}/api")]), "oa", up)
        saved = self.store.load("oa")
        assert saved is not None
        self.assertEqual(saved.resource, f"{up.B}/api")
        core2 = self.core([self.pcfg("oa", url)])  # restart: memory empty
        self.assertTrue(core2.register_oauth_record("local", "oa", saved))
        self.assertEqual(_tools_list(core2, "oa"), "ok")
        self.assertTrue(up.leaked(saved.access_token))

    def _bad_resources(self, up: _Up, other: _Up) -> dict[str, str]:
        return {
            "sibling path": f"{up.B}/mcp2",
            "other path": f"{up.B}/other",
            "child path": f"{up.B}/mcp/x",
            "other port": f"{other.B}/mcp",
            "other host": f"http://localhost:{up.port}/mcp",
            "https vs http": f"https://127.0.0.1:{up.port}/mcp",
        }

    def test_p1_resource_that_does_not_cover_the_url_is_refused_at_use(self) -> None:
        up, other = self.up(prm=_root_prm(lambda b: b)), self.up()
        url = f"{up.B}/mcp"
        for label, res in self._bad_resources(up, other).items():
            with self.subTest(label):
                at = "AT_FAKE_BAD_" + secrets.token_hex(4)
                up.valid.add(at)
                rec = OAuthTokenRecord(mcp_url=url, resource=res, access_token=at, token_type="Bearer")
                self.store.save("oa", rec)
                core = self.core([self.pcfg("oa", url)])  # a start-up with this record in the store
                self.assertFalse(core.register_oauth_record("local", "oa", rec))
                self.assertEqual(_tools_list(core, "oa"), "NeedsAuthError")
                self.assertFalse(up.leaked(at))
                self.assertFalse(other.leaked(at))
                self.assertFalse(_credential_matches_provider(ProviderConfig(name="oa", mcp_url=url), rec))
                core.shutdown()

    def test_p1_resource_that_does_not_cover_the_url_is_refused_at_discovery(self) -> None:
        other = self.up()
        for label in ("sibling path", "other path", "child path", "other port", "other host", "https vs http"):
            # Also with a good configured resource: metadata naming another resource is never used.
            for configured in (False, True):
                with self.subTest(label, configured=configured):
                    holder: dict[str, str] = {}
                    up = self.up(prm=_root_prm(lambda b: holder["res"]))
                    holder["res"] = self._bad_resources(up, other)[label]
                    kw = {"resource": f"{up.B}/mcp"} if configured else {}
                    core = self.core([self.pcfg("oa", f"{up.B}/mcp", **kw)])
                    with self.assertRaises(OAuthDiscoveryError):
                        core.start_provider_oauth("oa", redirect_uri="http://127.0.0.1:1/oauth/callback")
                    self.assertEqual(up.registrations, 0)
                    core.shutdown()

    def test_p1_configured_resource_must_cover_the_url(self) -> None:
        up = self.up(prm=_root_prm(lambda b: b))
        core = self.core([self.pcfg("oa", f"{up.B}/mcp", resource=f"{up.B}/elsewhere")])
        with self.assertRaises(OAuthDiscoveryError):
            core.start_provider_oauth("oa", redirect_uri="http://127.0.0.1:1/oauth/callback")
        core2 = self.core([self.pcfg("ob", f"{up.B}/mcp", resource=f"{up.B}/")])
        _mock_login(core2, "ob", up)
        saved = self.store.load("ob")
        assert saved is not None
        self.assertTrue(_credential_matches_provider(ProviderConfig(name="ob", mcp_url=f"{up.B}/mcp"), saved))

    def test_p1_empty_binding_and_record_url_mismatch_are_refused(self) -> None:
        up = self.up()
        url = f"{up.B}/mcp"
        cases = {
            "both empty": OAuthTokenRecord(mcp_url="", resource="", access_token="AT_FAKE_E1"),
            "both empty (None)": OAuthTokenRecord(mcp_url="", resource=None, access_token="AT_FAKE_E2"),
            # The record's own URL must equal the provider URL even when the resource is the whole origin.
            "record url elsewhere": OAuthTokenRecord(mcp_url=f"{up.B}/old", resource=up.B, access_token="AT_FAKE_E3"),
            "stdio binding": OAuthTokenRecord(mcp_url="stdio:oa", access_token="AT_FAKE_E4"),
        }
        for label, rec in cases.items():
            with self.subTest(label):
                up.valid.add(rec.access_token)
                core = self.core([self.pcfg("oa", url)])
                self.assertFalse(core.register_oauth_record("local", "oa", rec))
                self.assertEqual(_tools_list(core, "oa"), "NeedsAuthError")
                self.assertFalse(up.leaked(rec.access_token))
                core.shutdown()

    def test_p1_older_record_with_resource_only_matches_only_its_exact_url(self) -> None:
        url = "http://127.0.0.1:9/mcp"
        exact = OAuthTokenRecord(mcp_url="", resource="HTTP://127.0.0.1:9/mcp/", access_token="AT_FAKE_O1")
        origin = OAuthTokenRecord(mcp_url="", resource="http://127.0.0.1:9", access_token="AT_FAKE_O2")
        self.assertTrue(_credential_matches_provider(ProviderConfig(name="oa", mcp_url=url), exact))
        self.assertFalse(_credential_matches_provider(ProviderConfig(name="oa", mcp_url=url), origin))
        self.assertFalse(_credential_matches_provider(ProviderConfig(name="oa", mcp_url="http://127.0.0.1:9/x"), exact))

    def test_p1_coverage_rule_edges(self) -> None:
        u = "http://127.0.0.1:8123/api/mcp"
        yes = ["http://127.0.0.1:8123", "http://127.0.0.1:8123/", "HTTP://127.0.0.1:8123/api",
               "http://127.0.0.1:8123/api/", "http://127.0.0.1:8123/api/mcp", "http://127.0.0.1:8123/api/mcp/"]
        no = ["http://127.0.0.1:8123/ap", "http://127.0.0.1:8123/api/mc", "http://127.0.0.1:8123/API",
              "http://127.0.0.1:8123/api/mcp/x", "http://127.0.0.1:8124/api", "http://localhost:8123/api",
              "https://127.0.0.1:8123/api", "http://u:p@127.0.0.1:8123/api", "http://127.0.0.1:8123/api#f",
              "http://127.0.0.1:8123/api?x=1", "http://127.0.0.1:8123/x/../api", "http://127.0.0.1:8123/api/%2e",
              "http://127.0.0.1:8123/a pi", "http://127.0.0.1:8123/a\npi", "", "stdio:oa", "ftp://127.0.0.1:8123/api",
              "http://127.0.0.1:99999/api", None]
        for r in yes:
            self.assertTrue(resource_covers_mcp_url(r, u), r)
        # Encoded slashes, backslashes and dot-segment look-alikes, in the URL or in the resource.
        for r, url in (("https://h/a", "https://h/a/..%2f..%2fadmin"), ("https://h/a", "https://h/a/..;/admin"),
                       ("https://h/a", "https://h/a/.;x/b"), ("https://h/a", "https://h/a/%2E%2E/admin"),
                       ("https://h/a", "https://h/a/x%5c..%5cadmin"), ("https://h/a", "https://h/a/x\\..\\b"),
                       ("https://h/a", "https://h/a/%252e%252e/admin"), ("https://h/a%2fb", "https://h/a%2fb/c"),
                       ("https://h/a/..;", "https://h/a/..;/b"), ("https://h/a/x%2F..", "https://h/a/x%2F../b")):
            self.assertFalse(resource_covers_mcp_url(r, url), (r, url))
        self.assertTrue(resource_covers_mcp_url("https://h/a", "https://h/a/b;v=1/c"))
        for r in no:
            self.assertFalse(resource_covers_mcp_url(r, u), r)
        # Default ports compare equal; a resource with a query names exactly one URL.
        self.assertTrue(resource_covers_mcp_url("https://h.example", "https://h.example:443/mcp"))
        self.assertTrue(resource_covers_mcp_url("http://h.example:80/mcp?t=1", "http://h.example/mcp?t=1"))
        self.assertFalse(resource_covers_mcp_url("http://h.example/mcp?t=1", "http://h.example/mcp?t=2"))
        self.assertFalse(resource_covers_mcp_url("http://h.example/", "http://h.example/x/../../etc"))
        rec = OAuthTokenRecord(mcp_url="http://127.0.0.1:8123/api/mcp/", resource="http://127.0.0.1:8123",
                               access_token="x")
        # The fragment of the provider URL itself is never sent, so it does not matter.
        self.assertTrue(resource_covers_mcp_url("http://127.0.0.1:8123", u + "#frag"))
        self.assertTrue(record_bound_to_mcp_url(rec, u))
        self.assertFalse(record_bound_to_mcp_url(rec, "http://127.0.0.1:8123/api/mcp/other"))


class P1StrictDiscoveryTests(_Base):
    """RFC 9728 §3.3 at discovery: only the root document may name the origin; everything else names the URL."""

    def _discover(self, up: _Up, url: str, explicit: str | None = None) -> Any:
        from bouncer.oauth import default_ssl_context, discover_oauth

        if not hasattr(self, "_ctx"):
            self._ctx = default_ssl_context()
        return discover_oauth(url, timeout=10, explicit_resource=explicit, ssl_context=self._ctx)

    def test_p1_tenant_metadata_cannot_widen_the_token_to_the_origin(self) -> None:
        # The reviewer's scenario: the tenant's MCP names its own PRM document, which names the origin.
        up = self.up(mcp_paths=("/u/mallory/mcp",), www_prm="/u/mallory/prm",
                     prm={"/u/mallory/prm": lambda b: f"{b}/"})
        url = f"{up.B}/u/mallory/mcp"
        with self.assertRaises(OAuthDiscoveryError):
            self._discover(up, url)
        core = self.core([self.pcfg("oa", url)])
        with self.assertRaises(OAuthDiscoveryError):
            core.start_provider_oauth("oa", redirect_uri="http://127.0.0.1:1/oauth/callback")
        self.assertEqual(up.registrations, 0)
        self.assertEqual(up.token_reqs, [])
        # Nor a parent path, nor from the path-specific location.
        for prm, name in ((f"/u/mallory/prm", lambda b: f"{b}/u"),
                          ("/.well-known/oauth-protected-resource/u/mallory/mcp", lambda b: f"{b}/"),
                          ("/.well-known/oauth-protected-resource/u/mallory/mcp", lambda b: f"{b}/u/mallory")):
            with self.subTest(prm=prm, res=name("B")):
                u2 = self.up(mcp_paths=("/u/mallory/mcp",), www_prm=prm if prm.startswith("/u/") else None,
                             prm={prm: name})
                with self.assertRaises(OAuthDiscoveryError):
                    self._discover(u2, f"{u2.B}/u/mallory/mcp")
        # The root document may name the origin (P1), and a tenant document may name the exact URL.
        root = self.up(mcp_paths=("/u/mallory/mcp",), prm=_root_prm(lambda b: b))
        self.assertEqual(self._discover(root, f"{root.B}/u/mallory/mcp").resource, root.B)
        exact = self.up(mcp_paths=("/u/mallory/mcp",), www_prm="/u/mallory/prm",
                        prm={"/u/mallory/prm": lambda b: f"{b}/u/mallory/mcp"})
        self.assertEqual(self._discover(exact, f"{exact.B}/u/mallory/mcp").resource, f"{exact.B}/u/mallory/mcp")

    def test_p1_every_resource_discovery_accepts_is_accepted_at_use(self) -> None:
        # No drift: whatever discovery accepts and stores, the use-time rule accepts for the same URL.
        path = "/api/mcp"
        candidates = [
            lambda b: f"{b}/api/mcp", lambda b: f"{b}/api/mcp/", lambda b: f"{b.upper()}/api/mcp", lambda b: b,
            lambda b: f"{b}/", lambda b: f"{b}/api", lambda b: f"{b}/api/mcp#frag", lambda b: f"{b}/#frag",
            lambda b: f"{b}/api/m\tcp", lambda b: f"{b}/api/mcp\n", lambda b: f"{b}/api/mcp?x=1",
            lambda b: f"{b}/api/mcp2", lambda b: f"{b}/api/mcp/x", lambda b: b.replace("http:", "https:"),
        ]
        locations = {"header": "/prm", "path": f"/.well-known/oauth-protected-resource{path}",
                     "root": "/.well-known/oauth-protected-resource"}
        accepted: list[tuple[str, str, str | None]] = []
        for loc, prm_path in locations.items():
            holder: dict[str, Any] = {}
            up = self.up(mcp_paths=(path,), www_prm=prm_path if loc == "header" else None,
                         prm={prm_path: lambda b: holder["f"](b)})
            url = f"{up.B}{path}"
            for i, cand in enumerate(candidates):
                holder["f"] = cand
                for explicit in (None, "api", "origin"):
                    exp = {None: None, "api": f"{up.B}/api", "origin": up.B}[explicit]
                    try:
                        disc = self._discover(up, url, exp)
                    except OAuthDiscoveryError:
                        continue
                    accepted.append((loc, cand("B"), explicit))
                    rec = OAuthTokenRecord(mcp_url=disc.mcp_url, resource=disc.resource, access_token="AT_FAKE_D")
                    self.assertTrue(resource_covers_mcp_url(disc.resource, url), (loc, i, explicit, disc.resource))
                    self.assertTrue(_credential_matches_provider(ProviderConfig(name="oa", mcp_url=url), rec),
                                    (loc, i, explicit, disc.resource))
        # Not vacuous: the exact URL everywhere, the origin from the root document only.
        self.assertIn(("root", "B", None), accepted)
        self.assertIn(("header", "B/api/mcp", None), accepted)
        self.assertNotIn(("header", "B", None), accepted)
        self.assertNotIn(("path", "B", None), accepted)


# ----------------------------------------------------------------------
# P2: HTTP upstreams that answer with protocol version 2024-11-05
# ----------------------------------------------------------------------
class P2ProtocolVersionTests(_Base):
    def test_p2_http_upstream_answering_2024_11_05_works_end_to_end(self) -> None:
        tok = "FAKE-UPSTREAM-TOKEN-p2-2024"
        up = self.up(pv="2024-11-05", static_token=tok)
        srv = BouncerServer("127.0.0.1", 0, providers=[ProviderConfig(name="old", mcp_url=f"{up.B}/mcp")],
                            token_store=self.store, grants_store=GrantStore(self.dir / "grants.json"),
                            socket_path=self.dir / "s.sock", audit_dir=self.dir / "audit", upstream_timeout_s=10.0)
        port = int(srv.server_address[1])
        self.assertNotEqual(port, 8090)
        srv.start_background()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        srv.core.register_credential("local", "old", access_token=tok, refresh_token="", expires_at=time.time() + 3600)
        g = srv.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live",
                                ttl_seconds=600)

        def mcp(method: str, params: Any = None, rid: int = 1) -> dict[str, Any]:
            body: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
            if params is not None:
                body["params"] = params
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            try:
                c.request("POST", f"/mcp/{g['token']}", body=json.dumps(body).encode(),
                          headers={"Content-Type": "application/json", "Host": f"127.0.0.1:{port}"})
                r = c.getresponse()
                raw = r.read()
            finally:
                c.close()
            self.assertEqual(r.status, 200, raw)
            return json.loads(raw)

        init = mcp("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                  "clientInfo": {"name": "t", "version": "0"}})
        self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")
        listed = mcp("tools/list", rid=2)
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertIn("old__get_item", names)
        called = mcp("tools/call", {"name": "old__get_item", "arguments": {}}, rid=3)
        self.assertFalse(called["result"].get("isError"), called)
        self.assertEqual(called["result"]["content"][0]["text"], "ok:get_item")
        # The upstream session runs at the version it chose, on every request after `initialize`.
        after_init = [(m, h) for m, h in up.mcp_calls if m != "initialize"]
        self.assertIn(("tools/list", "2024-11-05"), after_init)
        self.assertIn(("tools/call", "2024-11-05"), after_init)
        self.assertTrue(all(h == "2024-11-05" for _m, h in after_init), after_init)

    def test_p2_http_stdio_and_server_version_lists_are_the_same(self) -> None:
        from bouncer import server, stdio_upstream, upstream

        self.assertEqual(tuple(upstream.SUPPORTED_UPSTREAM_PROTOCOL_VERSIONS),
                         tuple(stdio_upstream.SUPPORTED_STDIO_PROTOCOL_VERSIONS))
        self.assertEqual(set(upstream.SUPPORTED_UPSTREAM_PROTOCOL_VERSIONS), set(server.SUPPORTED_PROTOCOL_VERSIONS))


# ----------------------------------------------------------------------
# V10: the binding check on the CLI refresh, client reuse and server sign-in routes
# ----------------------------------------------------------------------
_CLI_CAPTURE_LOGIN = r"""
import json, sys
import bouncer.cli as cli
cli._running_server_required_scope = lambda socket_path, name: "admin:all"
def fake_login(*a, **kw):
    print("CAPTURED " + json.dumps({"url": a[1], "extra_scope": kw.get("extra_scope")}), flush=True)
    raise SystemExit(7)
cli.login_provider = fake_login
sys.exit(cli.main(sys.argv[1:]))
"""


class V10BindingRouteTests(_Base):
    def test_v10_cli_offline_refresh_refuses_a_record_of_another_address(self) -> None:
        orig, att = self.up(prm=_root_prm(lambda b: b)), self.up()
        _mock_login(self.core([self.pcfg("oa", f"{orig.B}/mcp")]), "oa", orig)
        before = self.store.load("oa")
        assert before is not None
        cfg = self.write_cfg([("oa", f"{att.B}/mcp")])  # the configured provider now points elsewhere
        p = subprocess.run(
            [sys.executable, "-m", "bouncer", "auth", "refresh", "oa", "--config", str(cfg),
             "--socket-path", str(self.dir / "none.sock"), "--token-store", "file", "--token-file", str(self.tok),
             "--http-timeout", "10"],
            capture_output=True, text=True, env=_child_env(self.dir), timeout=60, cwd=str(self.dir),
        )
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn("bound to a different address", p.stderr)
        self.assertEqual(orig.refreshes(), [], "the refresh token was spent for a record of another address")
        self.assertEqual(att.token_reqs, [])
        after = self.store.load("oa")
        assert after is not None
        self.assertEqual(after.refresh_token, before.refresh_token)

    def test_v10_stored_client_is_not_reused_for_another_provider_url(self) -> None:
        up = self.up(mcp_paths=("/mcp", "/mcp-other"), prm=_root_prm(lambda b: b))
        _mock_login(self.core([self.pcfg("oa", f"{up.B}/mcp")]), "oa", up)
        rec = self.store.load("oa")
        assert rec is not None and rec.client_id and rec.redirect_uri
        self.assertEqual(up.registrations, 1)
        # Same authorization server, same name, same redirect URI, another MCP URL (what CLI
        # `login_provider` passes in).
        _, flow = start_oauth_flow("oa", f"{up.B}/mcp-other", redirect_uri=rec.redirect_uri,
                                   registered_client=rec, timeout=10)
        self.assertNotEqual(flow.client_id, rec.client_id)
        self.assertEqual(up.registrations, 2)
        # Same URL and redirect URI: still reused (U20 kept).
        _, flow2 = start_oauth_flow("oa", f"{up.B}/mcp", redirect_uri=rec.redirect_uri,
                                    registered_client=rec, timeout=10)
        self.assertEqual(flow2.client_id, rec.client_id)
        self.assertEqual(up.registrations, 2)

    def test_v10_cli_login_provider_does_not_reuse_a_client_of_another_url(self) -> None:
        import urllib.request

        from bouncer.oauth import login_provider

        up = self.up(mcp_paths=("/mcp", "/mcp-other"), prm=_root_prm(lambda b: b))

        def opener(url: str) -> None:
            q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
            cb = f"{q['redirect_uri']}?code=CODE_FAKE&state={q['state']}&iss={up.B}"
            threading.Thread(target=lambda: urllib.request.urlopen(cb, timeout=10).read(), daemon=True).start()

        r1 = login_provider("oa", f"{up.B}/mcp", store=self.store, browser_opener=opener, timeout=10, login_timeout=20)
        r2 = login_provider("oa", f"{up.B}/mcp-other", store=self.store, browser_opener=opener, timeout=10,
                            login_timeout=20)
        self.assertEqual(up.registrations, 2)
        self.assertNotEqual(r1.client_id, r2.client_id)

    def test_v10_server_signin_takes_nothing_from_a_credential_of_another_address(self) -> None:
        old, new = self.up(prm=_root_prm(lambda b: b)), self.up(prm=_root_prm(lambda b: b))
        core = self.core([])
        core.add_provider(ProviderEntry(name="oa", url=f"{new.B}/mcp", auth="oauth", client_id="cfg-client"),
                          persist=False)
        rec = OAuthTokenRecord(mcp_url=f"{old.B}/mcp", access_token="AT_FAKE_OLD_V10", token_type="Bearer",
                               client_id="old-client", client_secret="CS_FAKE_OLD_V10", issuer=new.B,
                               token_endpoint=f"{new.B}/token", token_endpoint_auth_method="client_secret_post")
        core._credentials[("local", "oa")] = CredentialState(
            access_token=rec.access_token, refresh_token="", expires_at=time.time() + 3600, oauth_record=rec,
            binding=f"{old.B}/mcp", step_up_scope="admin:all",
        )
        r = core.start_provider_oauth("oa", redirect_uri="http://127.0.0.1:1/oauth/callback")
        q = {k: v[0] for k, v in parse_qs(urlsplit(r["authorize_url"]).query).items()}
        self.assertNotIn("admin:all", q.get("scope", ""))
        flow = core._pending_oauth[q["state"]]
        self.assertNotEqual(flow.client_secret, "CS_FAKE_OLD_V10")
        self.assertEqual(flow.client_id, "cfg-client")

        # A credential bound to this provider still carries its step-up scope into the new sign-in (U20 kept).
        core._credentials[("local", "oa")].binding = f"{new.B}/mcp"
        core._credentials[("local", "oa")].oauth_record = OAuthTokenRecord(
            mcp_url=f"{new.B}/mcp", access_token="AT_FAKE_NEW_V10", token_type="Bearer")
        r = core.start_provider_oauth("oa", redirect_uri="http://127.0.0.1:1/oauth/callback")
        q = {k: v[0] for k, v in parse_qs(urlsplit(r["authorize_url"]).query).items()}
        self.assertIn("admin:all", q.get("scope", ""))

    def test_v10_cli_login_uses_the_servers_step_up_scope_only_for_the_configured_url(self) -> None:
        cfg = self.write_cfg([("oa", "http://127.0.0.1:9/mcp")])
        base = ["auth", "login", "oa", "--config", str(cfg), "--socket-path", str(self.dir / "none.sock"),
                "--token-store", "file", "--token-file", str(self.tok), "--no-browser"]
        got = {}
        for label, extra in (("configured", []), ("elsewhere", ["--url", "http://127.0.0.1:10/mcp"])):
            p = subprocess.run([sys.executable, "-c", _CLI_CAPTURE_LOGIN, *base, *extra], capture_output=True,
                               text=True, env=_child_env(self.dir), timeout=60, cwd=str(self.dir))
            line = next((ln for ln in p.stdout.splitlines() if ln.startswith("CAPTURED ")), None)
            self.assertIsNotNone(line, p.stderr[-800:])
            got[label] = json.loads(line[len("CAPTURED "):])
        self.assertEqual(got["configured"]["extra_scope"], "admin:all")
        self.assertIsNone(got["elsewhere"]["extra_scope"])


if __name__ == "__main__":
    unittest.main()
