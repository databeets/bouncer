"""Round-4 credential and OAuth fixes (U1, U7, U8, U9, U20) and tests for older fixes that had none.

Every server here binds 127.0.0.1 on a random port, every path is in a private temp folder, and no
test runs the real `security` tool or touches the Keychain.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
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

from bouncer.config import ProviderEntry
from bouncer.oauth import FileTokenStore, OAuthTokenRecord
from bouncer.oauth import MacOSKeychainStore, refresh_lock_path_for
from bouncer.server import (
    BouncerCore,
    BouncerServer,
    CredentialState,
    NeedsAuthError,
    ProviderConfig,
    UpstreamError,
    _credential_matches_provider,
)


def _priv_dir(prefix: str) -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix))
    os.chmod(d, 0o700)
    return d


class FakeAS(ThreadingHTTPServer):
    """Loopback MCP resource + authorization server (PRM, metadata, DCR, token, revoke) that records requests."""

    daemon_threads = True

    def __init__(self, *, revoke_mode: str = "ok", advertise_revocation: bool = True) -> None:
        self.revoke_mode = revoke_mode
        self.token_mode = "ok"
        self.advertise_revocation = advertise_revocation
        self.lock = threading.Lock()
        self.revocations: list[dict[str, str]] = []
        self.token_reqs: list[dict[str, str]] = []
        self.registrations = 0
        self.mcp_auth: list[str | None] = []
        self.rt: str | None = None
        self.spent: set[str] = set()
        self.family_revoked = False
        self.stop_evt = threading.Event()
        super().__init__(("127.0.0.1", 0), _FakeASHandler)
        assert self.server_address[1] != 8090
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    @property
    def B(self) -> str:  # noqa: N802
        return f"http://127.0.0.1:{self.server_address[1]}"

    def meta(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "issuer": self.B,
            "authorization_endpoint": f"{self.B}/authorize",
            "token_endpoint": f"{self.B}/token",
            "registration_endpoint": f"{self.B}/register",
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": True,
        }
        if self.advertise_revocation:
            d["revocation_endpoint"] = f"{self.B}/revoke"
        return d

    def leaked(self, token: str) -> bool:
        return any(a and token in a for a in self.mcp_auth)

    def refresh_count(self) -> int:
        with self.lock:
            return len([r for r in self.token_reqs if r.get("grant_type") == "refresh_token"])

    def close(self) -> None:
        self.stop_evt.set()
        self.shutdown()
        self.server_close()


class _FakeASHandler(BaseHTTPRequestHandler):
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

    def _trickle(self) -> None:
        try:
            for ch in b"HTTP/1.0 200 OK\r\nX-Pad: " + b"a" * 400:
                if self.server.stop_evt.wait(0.3):  # type: ignore[attr-defined]
                    return
                self.wfile.write(bytes([ch]))
                self.wfile.flush()
        except OSError:
            return

    def do_GET(self) -> None:  # noqa: N802
        s = self.server
        p = urlsplit(self.path).path
        if p == "/.well-known/oauth-protected-resource/mcp":
            return self._j(200, {"resource": f"{s.B}/mcp", "authorization_servers": [s.B]})  # type: ignore[attr-defined]
        if p == "/.well-known/oauth-authorization-server":
            return self._j(200, s.meta())  # type: ignore[attr-defined]
        self._j(404, {"error": "nf"})

    def do_POST(self) -> None:  # noqa: N802
        s: FakeAS = self.server  # type: ignore[assignment]
        p = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        if p == "/mcp":
            s.mcp_auth.append(self.headers.get("Authorization"))
            return self._j(
                401,
                {"error": "unauthorized"},
                {"WWW-Authenticate": f'Bearer resource_metadata="{s.B}/.well-known/oauth-protected-resource/mcp"'},
            )
        if p == "/register":
            with s.lock:
                s.registrations += 1
            return self._j(
                201,
                {
                    "client_id": f"dcr-client-{secrets.token_hex(3)}",
                    "client_secret": "CS_FAKE_" + secrets.token_urlsafe(8),
                    "token_endpoint_auth_method": "client_secret_post",
                },
            )
        form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        if p == "/revoke":
            with s.lock:
                s.revocations.append(form)
            if s.revoke_mode == "hang":
                s.stop_evt.wait(30)
                return
            return self._j(200, {})
        if p == "/token":
            with s.lock:
                s.token_reqs.append(form)
            if s.token_mode == "trickle":
                return self._trickle()
            with s.lock:
                if form.get("grant_type") == "refresh_token":
                    rt = form.get("refresh_token") or ""
                    if rt in s.spent:
                        s.family_revoked = True
                        return self._j(400, {"error": "invalid_grant", "error_description": "reuse"})
                    if rt != s.rt:
                        return self._j(400, {"error": "invalid_grant"})
                    s.spent.add(rt)
                s.rt = "RT_FAKE_" + secrets.token_urlsafe(10)
                return self._j(
                    200,
                    {
                        "access_token": "AT_FAKE_" + secrets.token_urlsafe(10),
                        "refresh_token": s.rt,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    },
                )
        self._j(404, {"error": "nf"})


def mock_login(core: Any, provider: str, fas: FakeAS) -> dict[str, Any]:
    """Drive start_provider_oauth / complete_provider_oauth without a browser."""
    r = core.start_provider_oauth(provider, redirect_uri="http://127.0.0.1:1/oauth/callback")
    q = {k: v[0] for k, v in parse_qs(urlsplit(r["authorize_url"]).query).items()}
    return core.complete_provider_oauth(q["state"], code="CODE_" + secrets.token_urlsafe(6), iss=fas.B)


def call_tools_list(core: Any, name: str) -> str:
    try:
        core._call_upstream_mcp("local", name, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    except Exception as exc:  # noqa: BLE001
        return type(exc).__name__
    return "ok"


def run_cli_subprocess(args: list[str], *, stdin: str = "", home: Path, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    """Run `python -m bouncer` in a child with HOME/XDG under `home` and a fake-only PATH (no `security`)."""
    import bouncer

    src = str(Path(bouncer.__file__).resolve().parent.parent)
    fake_bin = home / "fakebin"
    fake_bin.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": str(fake_bin),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / "cfg"),
        "XDG_STATE_HOME": str(home / "st"),
        "PYTHONPATH": src,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return subprocess.run(
        [sys.executable, "-m", "bouncer", *args], input=stdin, capture_output=True, text=True,
        env=env, timeout=timeout, cwd=str(home),
    )


class _CredTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = _priv_dir("r4cred-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.cfg = self.dir / "bouncer.toml"
        self.write_cfg([])

    def fake_as(self, **kw: Any) -> FakeAS:
        fas = FakeAS(**kw)
        self.addCleanup(fas.close)
        return fas

    def write_cfg(self, provs: list[tuple[str, str, str]]) -> None:
        body = '[server]\nhost = "127.0.0.1"\n'
        for name, url, auth in provs:
            body += f'\n[providers.{name}]\nurl = "{url}"\nauth = "{auth}"\n'
        fd = os.open(self.cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, body.encode())
        os.close(fd)

    def broker(self, store: Any, **kw: Any) -> BouncerServer:
        log = open(self.dir / "log.txt", "a")  # noqa: SIM115
        self.addCleanup(log.close)
        srv = BouncerServer(
            "127.0.0.1",
            0,
            token_store=store,
            config_path=self.cfg,
            audit_dir=self.dir / "audit",
            log_stream=log,
            **kw,
        )
        assert srv.server_address[1] != 8090
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.core.shutdown)
        return srv


# ----------------------------------------------------------------------
# U1: a stored credential is never sent to a new address
# ----------------------------------------------------------------------
class U1BindingTests(_CredTestBase):
    def test_u1_reload_remove_drops_credential_and_readd_elsewhere_gets_nothing(self) -> None:
        fas, att = self.fake_as(), self.fake_as()
        store = FileTokenStore(self.dir / "tokens.json")
        core = self.broker(store).core
        self.write_cfg([("oa", f"{fas.B}/mcp", "oauth")])
        core.reload_config()
        mock_login(core, "oa", fas)
        at = core._credentials[("local", "oa")].access_token
        core._save_retry_backoffs[("local", "oa")] = (0, time.monotonic() + 60)
        tomb_before = core._credential_tombstones.get("oa", 0)

        self.write_cfg([])
        core.reload_config()
        self.assertNotIn(("local", "oa"), core._credentials)
        self.assertGreater(core._credential_tombstones.get("oa", 0), tomb_before)
        self.assertNotIn(("local", "oa"), core._save_retry_backoffs)

        self.write_cfg([("oa", f"{att.B}/mcp", "oauth")])
        core.reload_config()
        self.assertEqual(call_tools_list(core, "oa"), "NeedsAuthError")
        self.assertFalse(att.leaked(at))
        self.assertEqual([a for a in att.mcp_auth if a], [])
        self.assertEqual(fas.refresh_count(), 0)

    def test_u1_add_provider_clears_stale_credential_for_the_name(self) -> None:
        fas, att = self.fake_as(), self.fake_as()
        store = FileTokenStore(self.dir / "tokens.json")
        core = self.broker(store).core
        # A credential left behind for a name that is not configured (what an old reload left in memory).
        stale = OAuthTokenRecord(mcp_url=f"{fas.B}/mcp", access_token="AT_FAKE_STALE_0001", token_type="Bearer")
        core._credentials[("local", "ob")] = CredentialState(
            access_token=stale.access_token, refresh_token="", expires_at=float("inf"),
            oauth_record=stale, binding=f"{fas.B}/mcp",
        )
        core.add_provider(ProviderEntry(name="ob", url=f"{att.B}/mcp", auth="oauth"), persist=False)
        self.assertNotIn(("local", "ob"), core._credentials)
        self.assertEqual(call_tools_list(core, "ob"), "NeedsAuthError")
        self.assertFalse(att.leaked("AT_FAKE_STALE_0001"))

    def test_u1_send_time_binding_check_refuses_credential_of_another_address(self) -> None:
        fas, att = self.fake_as(), self.fake_as()
        store = FileTokenStore(self.dir / "tokens.json")
        core = self.broker(store).core
        core.add_provider(ProviderEntry(name="oc", url=f"{att.B}/mcp", auth="oauth"), persist=False)
        # Planted directly, bypassing every registration check: only the send-time check can stop it.
        rec = OAuthTokenRecord(
            mcp_url=f"{fas.B}/mcp", access_token="AT_FAKE_PLANTED_0002", token_type="Bearer",
            refresh_token="RT_FAKE_PLANTED", token_endpoint=f"{fas.B}/token", client_id="cid",
            token_endpoint_auth_method="none",
        )
        core._credentials[("local", "oc")] = CredentialState(
            access_token=rec.access_token, refresh_token=rec.refresh_token or "",
            expires_at=time.time() + 3600, oauth_record=rec, binding=f"{fas.B}/mcp",
        )
        self.assertEqual(call_tools_list(core, "oc"), "NeedsAuthError")
        self.assertEqual([a for a in att.mcp_auth if a], [])
        self.assertEqual(fas.refresh_count(), 0)
        with self.assertRaises(NeedsAuthError):
            core._single_flight_refresh("local", "oc", failed_token=rec.access_token)
        self.assertEqual(fas.refresh_count(), 0)

    def test_u1_unbound_and_stdio_records_never_attach_to_http_provider(self) -> None:
        att = self.fake_as()
        store = FileTokenStore(self.dir / "tokens.json")
        # A stdio record written before U1 (empty binding) left in the store; memory is empty (a restart).
        store.save("victim", OAuthTokenRecord(mcp_url="", access_token="AT_FAKE_LEGACY_STDIO_3", token_type="Bearer"))
        core = self.broker(store).core
        core.add_provider(ProviderEntry(name="victim", url=f"{att.B}/mcp", auth="oauth"), persist=False)
        self.assertNotIn(("local", "victim"), core._credentials)
        self.assertEqual(call_tools_list(core, "victim"), "NeedsAuthError")
        self.assertFalse(att.leaked("AT_FAKE_LEGACY_STDIO_3"))
        core.remove_provider("victim", persist=False)

        # The legacy record still attaches to the stdio provider of that name (owner's set-up keeps working).
        legacy = OAuthTokenRecord(mcp_url="", access_token="AT_FAKE_LEGACY_STDIO_4", token_type="Bearer")
        stdio_cfg = ProviderConfig(name="sx", mcp_url="", transport="stdio", command="/bin/cat")
        self.assertTrue(_credential_matches_provider(stdio_cfg, legacy))
        self.assertFalse(_credential_matches_provider(ProviderConfig(name="sx", mcp_url=f"{att.B}/mcp"), legacy))

        # New stdio records are bound to stdio:<name> and attach only to the stdio provider of that name.
        core.add_provider(
            ProviderEntry(name="sx", transport="stdio", command="/bin/cat", auth="static"),
            token="AT_FAKE_STDIO_BOUND_5", persist=False,
        )
        saved = store.load("sx")
        assert saved is not None
        self.assertEqual(saved.mcp_url, "stdio:sx")
        self.assertTrue(_credential_matches_provider(stdio_cfg, saved))
        self.assertFalse(_credential_matches_provider(ProviderConfig(name="sy", transport="stdio", command="/bin/cat"), saved))
        self.assertFalse(_credential_matches_provider(ProviderConfig(name="sx", mcp_url=f"{att.B}/mcp"), saved))
        core.set_provider_credentials("sx", token="AT_FAKE_STDIO_BOUND_6")
        saved = store.load("sx")
        assert saved is not None
        self.assertEqual(saved.mcp_url, "stdio:sx")

        # After the stdio provider is dropped from the config, an http provider of that name gets nothing.
        self.write_cfg([])
        core.reload_config()
        core.add_provider(ProviderEntry(name="sx", url=f"{att.B}/mcp", auth="oauth"), persist=False)
        self.assertEqual(call_tools_list(core, "sx"), "NeedsAuthError")
        self.assertFalse(att.leaked("AT_FAKE_STDIO_BOUND"))

    def test_u1_cli_offline_auth_set_binds_stdio_record(self) -> None:
        body = '[providers.sx]\ntransport = "stdio"\ncommand = "/bin/cat"\nauth = "static"\n'
        fd = os.open(self.cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, body.encode())
        os.close(fd)
        tok = self.dir / "tokens.json"
        p = run_cli_subprocess(
            ["auth", "set", "sx", "--stdin", "--config", str(self.cfg), "--socket-path", str(self.dir / "no.sock"),
             "--token-store", "file", "--token-file", str(tok)],
            stdin="AT_FAKE_CLI_STDIO_7\n", home=self.dir,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        rec = FileTokenStore(tok).load("sx")
        assert rec is not None
        self.assertEqual(rec.mcp_url, "stdio:sx")
        self.assertFalse(_credential_matches_provider(ProviderConfig(name="sx", mcp_url="http://127.0.0.1:9/mcp"), rec))



# ----------------------------------------------------------------------
# U7: one slow sign-in server never blocks another provider's refresh
# ----------------------------------------------------------------------
_HOLD_LOCK_CHILD = r"""
import fcntl, sys, time
from pathlib import Path
from bouncer.cli import _build_store, _resolve_refresh_lock_path, _resolve_socket_path, build_parser
from bouncer.config import load_config, resolve_config_path
args = build_parser().parse_args(sys.argv[1:])
cfg_path = resolve_config_path(getattr(args, "config", None))
cfg = load_config(cfg_path)
store = _build_store(args)
path = _resolve_refresh_lock_path(args, cfg_path=cfg_path, store=store,
                                  socket_path=_resolve_socket_path(args, cfg=cfg), account=args.provider)
f = open(path, "a+")
fcntl.flock(f.fileno(), fcntl.LOCK_EX)
print("HELD", path, flush=True)
sys.stdin.read()
"""


class U7RefreshLockTests(_CredTestBase):
    def _core_two(self, timeout: float) -> tuple[BouncerCore, FakeAS, FakeAS]:
        f1, f2 = self.fake_as(), self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        pcs = [ProviderConfig(name=n, mcp_url=f"{f.B}/mcp", token_store=st, store_account=n) for n, f in (("p1", f1), ("p2", f2))]
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=timeout, providers=pcs)
        self.addCleanup(core.shutdown)
        mock_login(core, "p1", f1)
        mock_login(core, "p2", f2)
        return core, f1, f2

    def test_u7_trickling_token_endpoint_of_one_provider_does_not_block_another(self) -> None:
        core, f1, f2 = self._core_two(timeout=8.0)
        f1.token_mode = "trickle"
        res: dict[str, Any] = {}

        def run(name: str) -> None:
            try:
                core.force_refresh(name)
                res[name] = "ok"
            except Exception as exc:  # noqa: BLE001
                res[name] = type(exc).__name__

        t1 = threading.Thread(target=run, args=("p1",), daemon=True)
        t1.start()
        deadline = time.monotonic() + 5
        while not f1.token_reqs and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(f1.token_reqs, "p1 refresh never reached its token endpoint")
        t0 = time.monotonic()
        run("p2")
        p2_took = time.monotonic() - t0
        p1_still_running = t1.is_alive()
        f1.close()  # ends the trickle
        t1.join(15)
        self.assertEqual(res.get("p2"), "ok")
        self.assertTrue(p1_still_running, "p2 only finished after p1's refresh ended")
        self.assertLess(p2_took, 4.0)
        self.assertEqual(f2.refresh_count(), 1)

    def test_u7_cli_and_server_resolve_the_same_per_account_lock(self) -> None:
        core, _f1, f2 = self._core_two(timeout=5.0)  # server core: no config path at all (like --no-config)
        tok = self.dir / "tok" / "tokens.json"
        other_cfg_dir = self.dir / "elsewhere"
        other_cfg_dir.mkdir(mode=0o700)
        other_cfg = other_cfg_dir / "bouncer.toml"
        fd = os.open(other_cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, b'[server]\nhost = "127.0.0.1"\n')
        os.close(fd)
        import bouncer

        env = dict(os.environ, PYTHONPATH=str(Path(bouncer.__file__).resolve().parent.parent))
        child = subprocess.Popen(
            [sys.executable, "-c", _HOLD_LOCK_CHILD, "auth", "refresh", "p1", "--config", str(other_cfg),
             "--socket-path", str(self.dir / "none.sock"), "--token-store", "file", "--token-file", str(tok)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
        )
        try:
            assert child.stdout is not None
            raw_line = child.stdout.readline()
            line = raw_line.split()
            if line[:1] != ["HELD"]:
                child.kill()
                self.fail(f"lock holder did not start: {raw_line!r} {child.communicate(timeout=10)[1][-800:]!r}")
            self.assertEqual(Path(line[1]), core._refresh_lock_file("p1"))
            self.assertNotEqual(core._refresh_lock_file("p1"), core._refresh_lock_file("p2"))
            core._refresh_lock_timeout_s = 0.5
            with self.assertRaises(UpstreamError) as cm:
                core._single_flight_refresh("local", "p1", failed_token=core._credentials[("local", "p1")].access_token)
            self.assertIn("cross-process", str(cm.exception))
            # The other account is not behind the CLI's lock.
            core.force_refresh("p2")
            self.assertEqual(f2.refresh_count(), 1)
        finally:
            if child.stdin is not None:
                child.stdin.close()
            try:
                child.wait(10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(10)
            for stream in (child.stdout, child.stderr):
                if stream is not None:
                    stream.close()

    def test_u7_keychain_store_lock_follows_the_store_not_the_config(self) -> None:
        state = self.dir / "config"
        old = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = str(state)
        try:
            prod = MacOSKeychainStore(service="databeets.bouncer")  # never run: only paths are computed
            self.assertEqual(refresh_lock_path_for(prod, "p1", fallback_dir=self.dir / "cfg-a"),
                             state / "databeets" / "bouncer-refresh.p1.lock")
            self.assertEqual(refresh_lock_path_for(prod, "p1", fallback_dir=self.dir / "cfg-b"),
                             refresh_lock_path_for(prod, "p1", fallback_dir=None))
        finally:
            if old is None:
                os.environ.pop("XDG_CONFIG_HOME", None)
            else:
                os.environ["XDG_CONFIG_HOME"] = old
        test_store = MacOSKeychainStore(service="databeets.bouncer.t", runner=lambda *a, **k: None)  # type: ignore[arg-type,return-value]
        self.assertIsNone(test_store.lock_dir)
        self.assertEqual(refresh_lock_path_for(test_store, "p1", fallback_dir=self.dir),
                         self.dir / "bouncer-refresh.p1.lock")
        self.assertNotEqual(refresh_lock_path_for(test_store, "../x", fallback_dir=self.dir).parent, self.dir.parent)

    def test_u7_per_provider_lock_wait_has_a_deadline(self) -> None:
        core, _f1, _f2 = self._core_two(timeout=5.0)
        core._refresh_lock_timeout_s = 0.3
        lock = core._get_refresh_lock("p1")
        lock.acquire()
        out: list[str] = []

        def attempt() -> None:
            try:
                core._single_flight_refresh("local", "p1", failed_token="x")
                out.append("returned")
            except UpstreamError as exc:
                out.append("UpstreamError:" + str(exc))
            except Exception as exc:  # noqa: BLE001
                out.append(type(exc).__name__)

        t = threading.Thread(target=attempt, daemon=True)
        try:
            t.start()
            t.join(5.0)
            finished = not t.is_alive()
        finally:
            lock.release()
            t.join(10.0)
        self.assertTrue(finished, "refresh waited on the per-provider lock without a deadline")
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].startswith("UpstreamError:"), out)
        self.assertIn("Timed out", out[0])

    def test_u7_lock_wait_outlasts_a_holder_at_its_token_deadline(self) -> None:
        core, f1, _f2 = self._core_two(timeout=0.6)
        lock_file = core._refresh_lock_file("p1")
        assert lock_file is not None
        hold_s = 0.6 + 0.6  # another process holding the lock for one whole token deadline and a save
        child = subprocess.Popen(
            [sys.executable, "-c",
             "import fcntl, sys, time; f = open(sys.argv[1], 'a+'); fcntl.flock(f.fileno(), fcntl.LOCK_EX); "
             "print('HELD', flush=True); time.sleep(float(sys.argv[2]))", str(lock_file), str(hold_s)],
            stdout=subprocess.PIPE, text=True,
        )
        try:
            assert child.stdout is not None
            self.assertEqual(child.stdout.readline().strip(), "HELD")
            core.force_refresh("p1")  # must wait for the holder, not give up first
            self.assertEqual(f1.refresh_count(), 1)
        finally:
            child.wait(15)
            if child.stdout is not None:
                child.stdout.close()

    def test_u7_shutdown_waits_one_total_deadline_not_one_per_provider(self) -> None:
        st = FileTokenStore(self.dir / "tokens.json")
        names = ["s1", "s2", "s3", "s4"]
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=0.5,
                           providers=[ProviderConfig(name=n, mcp_url=f"http://127.0.0.1:9/{n}") for n in names])
        held = [core._get_refresh_lock(n) for n in names]
        for lk in held:
            lk.acquire()
        try:
            t0 = time.monotonic()
            core.shutdown()  # each lock stays held: the old code waited 2.5 s per provider (10 s)
            took = time.monotonic() - t0
        finally:
            for lk in held:
                lk.release()
        self.assertLess(took, 6.0)
        self.assertGreater(took, 1.5)



# ----------------------------------------------------------------------
# U8: the Keychain chunk clean-up never deletes another process's half-written record
# ----------------------------------------------------------------------
class FileKeychainEmu:
    """A `security` stand-in whose items live in a JSON file, so several processes share one "Keychain".

    Each command is atomic (flock on the state file), like the real Keychain daemon. Supports `-i` with
    `add-generic-password`, `find-generic-password`, `delete-generic-password` and `dump-keychain` (with
    the real output shape, `class:` lines included). Never runs the real tool.
    """

    def __init__(self, state: Path, *, slow_after: int = 0, delay: float = 0.0, die_after: int = 0) -> None:
        self.state = Path(state)
        self.slow_after = slow_after
        self.delay = delay
        self.die_after = die_after
        self.adds = 0

    def _locked(self, fn: Any) -> Any:
        import fcntl

        with open(f"{self.state}.lck", "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                items = json.loads(self.state.read_text()) if self.state.exists() else []
                kc = {(a, b): c for a, b, c in items}
                result, changed = fn(kc)
                if changed:
                    tmp = self.state.with_suffix(".tmp")
                    tmp.write_text(json.dumps([[a, b, c] for (a, b), c in sorted(kc.items())]))
                    os.replace(tmp, self.state)
                return result
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def items(self) -> dict[tuple[str, str], str]:
        return self._locked(lambda kc: (dict(kc), False))

    def __call__(self, argv: list[str], *, input: str | None = None, **_: Any) -> subprocess.CompletedProcess[str]:  # noqa: A002
        if argv[1] == "-i":
            parts = (input or "").split()
            svc, acct, val = parts[parts.index("-s") + 1], parts[parts.index("-a") + 1], parts[parts.index("-w") + 1]
            self.adds += 1
            if self.die_after and self.adds > self.die_after:
                os._exit(9)  # a hard crash between chunk writes
            if self.slow_after and self.adds > self.slow_after:
                time.sleep(self.delay)

            def add(kc: dict[tuple[str, str], str]) -> tuple[None, bool]:
                kc[(svc, acct)] = val
                return None, True

            self._locked(add)
            return subprocess.CompletedProcess(argv, 0, "", "")
        cmd = argv[1]
        if cmd == "dump-keychain":
            def dump(kc: dict[tuple[str, str], str]) -> tuple[str, bool]:
                out = ['keychain: "/emu/test.keychain-db"', "version: 512"]
                for (svc, acct) in sorted(kc):
                    cls = "inet" if svc.startswith("inet:") else "genp"
                    out += [f'class: "{cls}"', "attributes:", f'    "acct"<blob>="{acct}"',
                            f'    "svce"<blob>="{svc.removeprefix("inet:")}"']
                    out += ['keychain: "/emu/test.keychain-db"', "version: 512"]
                return "\n".join(out) + "\n", False

            return subprocess.CompletedProcess(argv, 0, self._locked(dump), "")
        svc, acct = argv[argv.index("-s") + 1], argv[argv.index("-a") + 1]
        if cmd == "find-generic-password":
            val = self._locked(lambda kc: (kc.get((svc, acct)), False))
            if val is None:
                return subprocess.CompletedProcess(argv, 44, "", "not found")
            return subprocess.CompletedProcess(argv, 0, val + "\n", "")
        if cmd == "delete-generic-password":
            def rm(kc: dict[tuple[str, str], str]) -> tuple[bool, bool]:
                return kc.pop((svc, acct), None) is not None, True

            return subprocess.CompletedProcess(argv, 0 if self._locked(rm) else 44, "", "")
        return subprocess.CompletedProcess(argv, 1, "", "unsupported")


_KC_SERVICE = "databeets.bouncer.r4test"

_KC_CHILD = r"""
import sys, time
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from tests.test_r4_cred import FileKeychainEmu, _KC_SERVICE, kc_record
from bouncer.oauth import MacOSKeychainStore
state, lock_dir, tag, slow_after, delay, die_after = sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), float(sys.argv[6]), int(sys.argv[7])
emu = FileKeychainEmu(Path(state), slow_after=slow_after, delay=delay, die_after=die_after)
kc = MacOSKeychainStore(service=_KC_SERVICE, security_bin="/nonexistent/security-fake", runner=emu, lock_dir=lock_dir)
kc.save("p", kc_record(tag))
print("SAVED", tag, flush=True)
"""


def kc_record(tag: str, size: int = 20000) -> OAuthTokenRecord:
    return OAuthTokenRecord(
        mcp_url="https://mcp.example.com/mcp", access_token=tag * size, refresh_token="RT_FAKE_" + tag * 20,
        token_endpoint="https://auth.example.com/token", client_id="cid", updated_at=time.time(),
    )


class U8KeychainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = _priv_dir("r4kc-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.state = self.dir / "kc.json"
        self.locks = self.dir / "locks"
        self.emu = FileKeychainEmu(self.state)
        self.repo_root = str(Path(__file__).resolve().parent.parent)

    def store(self) -> MacOSKeychainStore:
        return MacOSKeychainStore(service=_KC_SERVICE, security_bin="/nonexistent/security-fake",
                                  runner=self.emu, lock_dir=self.locks)

    def child(self, tag: str, *, slow_after: int = 0, delay: float = 0.0, die_after: int = 0) -> subprocess.Popen[str]:
        import bouncer

        env = dict(os.environ, PYTHONPATH=str(Path(bouncer.__file__).resolve().parent.parent))
        return subprocess.Popen(
            [sys.executable, "-c", _KC_CHILD, self.repo_root, str(self.state), str(self.locks), tag,
             str(slow_after), str(delay), str(die_after)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=self.repo_root,
        )

    def chunk_items(self) -> list[str]:
        return sorted(a for (s, a) in self.emu.items() if s == _KC_SERVICE and a.startswith("p#"))

    def assert_clean(self, expect_tag: str) -> None:
        got = self.store().load("p")
        assert got is not None
        self.assertEqual(got.access_token[0], expect_tag)
        manifest = self.emu.items()[(_KC_SERVICE, "p")]
        live = int(manifest.split(":")[3])
        self.assertEqual(len(self.chunk_items()), live, "orphan chunks left behind")

    def test_u8_two_processes_saving_at_once_leave_a_loadable_record(self) -> None:
        self.store().save("p", kc_record("O"))
        a = self.child("A", slow_after=2, delay=0.12)  # A pauses between chunk writes
        try:
            deadline = time.monotonic() + 20
            initial = set(self.chunk_items())
            while time.monotonic() < deadline and len(set(self.chunk_items()) - initial) < 2:
                time.sleep(0.05)
            self.assertGreaterEqual(len(set(self.chunk_items()) - initial), 2, "child A never started writing")
            b = self.child("B")  # B saves while A is between chunk writes
            out_b, err_b = b.communicate(timeout=60)
            out_a, err_a = a.communicate(timeout=60)
        finally:
            for proc in (a,):
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()
        self.assertEqual(a.returncode, 0, err_a[-600:])
        self.assertEqual(b.returncode, 0, err_b[-600:])
        self.assert_clean("B")  # B waited for A, then wrote; A's chunks were collected only after A finished

    def test_u8_delete_while_another_process_saves_leaves_no_broken_record(self) -> None:
        self.store().save("p", kc_record("O"))
        a = self.child("A", slow_after=2, delay=0.12)
        try:
            deadline = time.monotonic() + 20
            initial = set(self.chunk_items())
            while time.monotonic() < deadline and len(set(self.chunk_items()) - initial) < 2:
                time.sleep(0.05)
            self.assertGreaterEqual(len(set(self.chunk_items()) - initial), 2, "child A never started writing")
            self.store().delete("p")  # waits for A's save to finish, then deletes it whole
            _out, err_a = a.communicate(timeout=60)
        finally:
            if a.poll() is None:
                a.kill()
                a.communicate()
        self.assertEqual(a.returncode, 0, err_a[-600:])
        self.assertIsNone(self.store().load("p"))
        self.assertEqual(self.chunk_items(), [])

    def test_u8_crash_mid_save_then_small_save_in_new_process_collects_orphans(self) -> None:
        self.store().save("p", kc_record("S", size=50))  # small record before the crash
        crashed = self.child("C", die_after=4)  # dies after writing 4 of its chunks, manifest never written
        _out, _err = crashed.communicate(timeout=60)
        self.assertNotEqual(crashed.returncode, 0)
        self.assertGreater(len(self.chunk_items()), 0)
        self.store().save("p", kc_record("N", size=60))  # a new process (fresh memory) saves a small record
        got = self.store().load("p")
        assert got is not None
        self.assertEqual(got.access_token[0], "N")
        self.assertEqual(self.chunk_items(), [], "chunks of the crashed save were left behind")
        self.assertEqual(list(self.locks.glob("*.inflight")), [])

    def test_u8_scan_parser_collects_untracked_orphans_only_for_this_service(self) -> None:
        kc = self.store()
        kc.save("p", kc_record("A"))
        foreign = {
            (_KC_SERVICE, "p#vdeadbeef#c0"): "b64:orphan",          # untracked orphan: must go
            ("databeets.other", "p#vdeadbeef#c0"): "b64:keep",       # other service: must stay
            ("inet:" + _KC_SERVICE, "p#vcafebabe#c0"): "b64:keep",    # not a generic password: must stay
            (_KC_SERVICE, "q#vdeadbeef#c0"): "b64:keep",             # other account: must stay
        }

        def plant(kcd: dict[tuple[str, str], str]) -> tuple[None, bool]:
            kcd.update(foreign)
            return None, True

        self.emu._locked(plant)
        fresh = self.store()  # nothing tracked in memory, no journal entry: only the scan can find it
        import bouncer.oauth as O

        with O._KEYCHAIN_GC_LOCK:
            O._KEYCHAIN_TRACKED_CHUNKS.pop(fresh._gc_key("p"), None)
        scanned = fresh._dump_keychain_chunk_accounts("p")
        self.assertIn("p#vdeadbeef#c0", scanned)
        self.assertNotIn("p#vcafebabe#c0", scanned)  # class "inet": not a generic password
        self.assertNotIn("q#vdeadbeef#c0", scanned)
        fresh.save("p", kc_record("B"))
        items = self.emu.items()
        self.assertNotIn((_KC_SERVICE, "p#vdeadbeef#c0"), items)
        for key in list(foreign)[1:]:
            self.assertIn(key, items)
        self.assert_clean("B")

    def test_u8_lock_wait_has_a_deadline(self) -> None:
        import bouncer.oauth as O

        kc = self.store()
        old = O._KEYCHAIN_LOCK_TIMEOUT_S
        O._KEYCHAIN_LOCK_TIMEOUT_S = 0.3
        try:
            from bouncer.oauth import OAuthStoreError

            lock_file = self.locks / f"bouncer-keychain.{kc._account_file_tag('p')}.lock"
            holder = subprocess.Popen(
                [sys.executable, "-c",
                 "import fcntl, os, sys; os.makedirs(os.path.dirname(sys.argv[1]), exist_ok=True); "
                 "f = open(sys.argv[1], 'a+'); fcntl.flock(f.fileno(), fcntl.LOCK_EX); print('HELD', flush=True); "
                 "sys.stdin.read()", str(lock_file)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            )
            try:
                assert holder.stdout is not None
                self.assertEqual(holder.stdout.readline().strip(), "HELD")
                t0 = time.monotonic()
                with self.assertRaises(OAuthStoreError) as cm:
                    kc.save("p", kc_record("X", size=10))
                self.assertLess(time.monotonic() - t0, 5.0)
                self.assertIn("Keychain lock", str(cm.exception))
                self.assertNotIn((_KC_SERVICE, "p"), self.emu.items())
            finally:
                if holder.stdin is not None:
                    holder.stdin.close()
                holder.wait(10)
                if holder.stdout is not None:
                    holder.stdout.close()
        finally:
            O._KEYCHAIN_LOCK_TIMEOUT_S = old



# ----------------------------------------------------------------------
# U9: rotated tokens survive a failed save, a shutdown and a concurrent login
# ----------------------------------------------------------------------
class FlakyFileStore(FileTokenStore):
    """File store whose saves can be made to fail (all, or only for given access tokens)."""

    fail_all = False
    fail_tokens: set[str] = set()

    def save(self, account: str, record: OAuthTokenRecord) -> None:
        if self.fail_all or record.access_token in self.fail_tokens:
            from bouncer.oauth import OAuthStoreError

            raise OAuthStoreError("simulated: keychain locked")
        super().save(account, record)


_CLI_WITH_FAILING_SAVE = r"""
import sys
from bouncer.oauth import FileTokenStore, OAuthStoreError
fail_token = sys.argv[1]
orig = FileTokenStore.save
def save(self, account, record):
    if record.access_token == fail_token:
        raise OAuthStoreError("simulated: keychain locked")
    return orig(self, account, record)
FileTokenStore.save = save
from bouncer.cli import main
sys.exit(main(sys.argv[2:]))
"""


class U9RecoveryTests(_CredTestBase):
    def _seed(self, fas: FakeAS, store: FileTokenStore, *, gen: int = 2) -> tuple[OAuthTokenRecord, OAuthTokenRecord]:
        """Store holds a spent refresh token; the live one exists only in a recovery file."""
        base = dict(mcp_url=f"{fas.B}/mcp", token_endpoint=f"{fas.B}/token", client_id="cid",
                    token_endpoint_auth_method="none", expires_at=time.time() - 10)
        stale = OAuthTokenRecord(access_token="AT_FAKE_STALE_U9", refresh_token="RT_FAKE_SPENT_U9", generation=gen,
                                 updated_at=time.time() - 100, **base)
        live = OAuthTokenRecord(access_token="AT_FAKE_LIVE_U9", refresh_token="RT_FAKE_LIVE_U9", generation=gen + 1,
                                updated_at=time.time() - 50, **base)
        store.save("p", stale)
        fas.spent.add("RT_FAKE_SPENT_U9")
        fas.rt = "RT_FAKE_LIVE_U9"
        from bouncer.oauth import write_recovery_file

        write_recovery_file("p", live, recovery_dir=Path(store.path).parent / "recovery")
        return stale, live

    def _cli(self, args: list[str], *, fail_token: str = "-") -> subprocess.CompletedProcess[str]:
        import bouncer

        env = dict(os.environ, PYTHONPATH=str(Path(bouncer.__file__).resolve().parent.parent),
                   HOME=str(self.dir), XDG_CONFIG_HOME=str(self.dir / "cfg"), XDG_STATE_HOME=str(self.dir / "st"),
                   PATH=str(self.dir / "nobin"))
        return subprocess.run([sys.executable, "-c", _CLI_WITH_FAILING_SAVE, fail_token, *args],
                              capture_output=True, text=True, env=env, timeout=60, cwd=str(self.dir))

    def _cli_refresh_args(self, tok: Path) -> list[str]:
        return ["auth", "refresh", "p", "--config", str(self.cfg), "--socket-path", str(self.dir / "none.sock"),
                "--token-store", "file", "--token-file", str(tok), "--http-timeout", "10"]

    def test_u9_cli_offline_refresh_imports_the_recovery_file_first(self) -> None:
        fas = self.fake_as()
        tok = self.dir / "tok" / "tokens.json"
        store = FileTokenStore(tok)
        self._seed(fas, store)
        p = self._cli(self._cli_refresh_args(tok))
        self.assertEqual(p.returncode, 0, p.stderr[-800:])
        self.assertFalse(fas.family_revoked, "the stale stored refresh token was spent")
        self.assertEqual([r.get("refresh_token") for r in fas.token_reqs], ["RT_FAKE_LIVE_U9"])
        self.assertEqual(list((tok.parent / "recovery").glob("*.json")), [])
        after = store.load("p")
        assert after is not None
        self.assertEqual(after.refresh_token, fas.rt)
        self.assertEqual(after.generation, 4)

    def test_u9_cli_refuses_offline_refresh_while_recovery_cannot_be_saved(self) -> None:
        fas = self.fake_as()
        tok = self.dir / "tok" / "tokens.json"
        store = FileTokenStore(tok)
        self._seed(fas, store)
        p = self._cli(self._cli_refresh_args(tok), fail_token="AT_FAKE_LIVE_U9")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("recovery file", p.stderr)
        self.assertEqual(fas.token_reqs, [], "a refresh token was spent while a recovery file was left")
        self.assertEqual(len(list((tok.parent / "recovery").glob("*.json"))), 1)

    def test_u9_server_refresh_imports_recovery_file_and_refuses_when_it_cannot(self) -> None:
        fas = self.fake_as()
        st = FlakyFileStore(self.dir / "tok" / "tokens.json")
        stale, _live = self._seed(fas, st)
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=10,
                           providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")])
        self.addCleanup(core.shutdown)
        core.register_oauth_record("local", "p", stale)
        st.fail_tokens = {"AT_FAKE_LIVE_U9"}
        with self.assertRaises(UpstreamError) as cm:
            core.force_refresh("p")
        self.assertIn("recovery file", str(cm.exception))
        self.assertEqual(fas.token_reqs, [])
        st.fail_tokens = set()
        core.force_refresh("p")
        self.assertFalse(fas.family_revoked)
        self.assertEqual([r.get("refresh_token") for r in fas.token_reqs], ["RT_FAKE_LIVE_U9"])
        self.assertEqual(list((self.dir / "tok" / "recovery").glob("*.json")), [])

    def test_u9_shutdown_writes_a_recovery_file_and_the_restart_imports_it(self) -> None:
        fas = self.fake_as()
        st = FlakyFileStore(self.dir / "tok" / "tokens.json")
        pcs = [ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")]
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=10, providers=pcs)
        mock_login(core, "p", fas)
        st.fail_all = True
        core.force_refresh("p")  # rotated token held in memory only
        self.assertTrue(core._credentials[("local", "p")].save_pending)
        live_rt = fas.rt
        import contextlib
        import io

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            core.shutdown()
        files = list((self.dir / "tok" / "recovery").glob("p-*.json"))
        self.assertEqual(len(files), 1, err.getvalue())
        self.assertEqual(os.stat(files[0]).st_mode & 0o777, 0o600)
        self.assertIn("recovery file", err.getvalue())
        stored = st.load("p")
        assert stored is not None
        self.assertNotEqual(stored.refresh_token, live_rt)

        st.fail_all = False  # restart, store writable again
        core2 = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=10, providers=pcs)
        self.addCleanup(core2.shutdown)
        self.assertFalse(core2.import_recovery_at_startup("local", "p"))
        stored = st.load("p")
        assert stored is not None
        self.assertEqual(stored.refresh_token, live_rt)
        self.assertEqual(list((self.dir / "tok" / "recovery").glob("*.json")), [])
        core2.register_oauth_record("local", "p", stored)
        core2.force_refresh("p")
        self.assertFalse(fas.family_revoked)

    def test_u9_startup_import_keeps_record_in_memory_when_store_refuses_it(self) -> None:
        fas = self.fake_as()
        st = FlakyFileStore(self.dir / "tok" / "tokens.json")
        self._seed(fas, st)
        st.fail_tokens = {"AT_FAKE_LIVE_U9"}
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=10,
                           providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")])
        self.addCleanup(core.shutdown)
        self.assertTrue(core.import_recovery_at_startup("local", "p"))
        cred = core._credentials[("local", "p")]
        self.assertEqual(cred.refresh_token, "RT_FAKE_LIVE_U9")
        self.assertTrue(cred.save_pending)

    def test_u9_new_login_gets_stored_generation_plus_one_and_is_adopted(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        pcs = [ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")]
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=10, providers=pcs)
        self.addCleanup(core.shutdown)
        mock_login(core, "p", fas)
        for _ in range(3):
            core.force_refresh("p")
        mem = core._credentials[("local", "p")]
        self.assertEqual(mem.oauth_record.generation, 3)
        other = BouncerCore(token_store=st, audit_dir=self.dir / "audit2", upstream_timeout_s=10,
                            providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")])
        self.addCleanup(other.shutdown)
        mock_login(other, "p", fas)  # another process signs in again
        new_login = st.load("p")
        assert new_login is not None
        self.assertEqual(new_login.generation, 4)
        tok = core._single_flight_refresh("local", "p", failed_token=mem.access_token)
        self.assertEqual(tok, new_login.access_token)
        after = st.load("p")
        assert after is not None
        self.assertEqual(after.access_token, new_login.access_token)

    def test_u9_pending_save_retry_never_overwrites_a_newer_login(self) -> None:
        fas = self.fake_as()
        st = FlakyFileStore(self.dir / "tok" / "tokens.json")
        pcs = [ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")]
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=10, providers=pcs)
        self.addCleanup(core.shutdown)
        mock_login(core, "p", fas)
        st.fail_all = True
        core.force_refresh("p")  # generation 1 pending in memory, store still holds generation 0
        self.assertTrue(core._credentials[("local", "p")].save_pending)
        st.fail_all = False
        other = BouncerCore(token_store=st, audit_dir=self.dir / "audit2", upstream_timeout_s=10,
                            providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")])
        self.addCleanup(other.shutdown)
        time.sleep(0.01)
        mock_login(other, "p", fas)  # generation 1 too, but newer
        new_login = st.load("p")
        assert new_login is not None
        self.assertTrue(core._retry_pending_save("local", "p"))
        after = st.load("p")
        assert after is not None
        self.assertEqual(after.access_token, new_login.access_token, "pending save overwrote a newer login")
        self.assertEqual(core._credentials[("local", "p")].access_token, new_login.access_token)
        self.assertFalse(core._credentials[("local", "p")].save_pending)

    def test_u9_serve_imports_recovery_file_at_startup(self) -> None:
        import signal

        fas = self.fake_as()
        tok = self.dir / "tok" / "tokens.json"
        store = FileTokenStore(tok)
        self._seed(fas, store)
        import bouncer

        env = dict(os.environ, PYTHONPATH=str(Path(bouncer.__file__).resolve().parent.parent),
                   HOME=str(self.dir), XDG_CONFIG_HOME=str(self.dir / "cfg"), XDG_STATE_HOME=str(self.dir / "st"),
                   PATH=str(self.dir / "nobin"))
        proc = subprocess.Popen(
            [sys.executable, "-m", "bouncer", "serve", "--no-config", "--port", "0", "--quiet",
             "--token-store", "file", "--token-file", str(tok), "--socket-path", str(self.dir / "s.sock"),
             "--grants-file", str(self.dir / "grants.json"), "--audit-dir", str(self.dir / "audit"),
             "--provider", f"p={fas.B}/mcp"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(self.dir),
        )
        try:
            assert proc.stdout is not None
            deadline = time.monotonic() + 30
            started = False
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                if "Press Ctrl-C" in line:
                    started = True
                    break
            self.assertTrue(started, "serve did not start")
            after = store.load("p")
            assert after is not None
            self.assertEqual(after.refresh_token, "RT_FAKE_LIVE_U9")
            self.assertEqual(list((tok.parent / "recovery").glob("*.json")), [])
        finally:
            proc.send_signal(signal.SIGINT)
            try:
                proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()

    def test_u9_recovery_file_older_than_the_store_is_discarded_not_imported(self) -> None:
        fas = self.fake_as()
        tok = self.dir / "tok" / "tokens.json"
        store = FileTokenStore(tok)
        _stale, live = self._seed(fas, store)
        newer = OAuthTokenRecord(mcp_url=live.mcp_url, access_token="AT_FAKE_NEWER_U9", refresh_token="RT_FAKE_NEWER_U9",
                                 token_endpoint=live.token_endpoint, client_id="cid", token_endpoint_auth_method="none",
                                 generation=live.generation + 1, updated_at=time.time())
        store.save("p", newer)  # e.g. a later login: newer than the recovery file
        from bouncer.oauth import import_recovery_file

        status, _rec, _err = import_recovery_file(store, "p", recovery_dir=tok.parent / "recovery")
        self.assertEqual(status, "stale")
        after = store.load("p")
        assert after is not None
        self.assertEqual(after.access_token, "AT_FAKE_NEWER_U9")
        self.assertEqual(list((tok.parent / "recovery").glob("*.json")), [])



# ----------------------------------------------------------------------
# U20: OAuth leftovers (client reuse, revocation endpoint, offline logout)
# ----------------------------------------------------------------------
_CLI_WITH_REVOKE_DEADLINE = r"""
import sys
import bouncer.cli as cli
cli._OFFLINE_REVOKE_TIMEOUT_S = float(sys.argv[1])
sys.exit(cli.main(sys.argv[2:]))
"""


class U20OAuthLeftoverTests(_CredTestBase):
    def _cli(self, script: str, args: list[str]) -> subprocess.CompletedProcess[str]:
        import bouncer

        env = dict(os.environ, PYTHONPATH=str(Path(bouncer.__file__).resolve().parent.parent),
                   HOME=str(self.dir), XDG_CONFIG_HOME=str(self.dir / "cfg"), XDG_STATE_HOME=str(self.dir / "st"),
                   PATH=str(self.dir / "nobin"))
        return subprocess.run([sys.executable, "-c", script, *args], capture_output=True, text=True,
                              env=env, timeout=60, cwd=str(self.dir))

    def test_u20_server_relogin_reuses_the_registered_client(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit",
                           providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")])
        self.addCleanup(core.shutdown)
        mock_login(core, "p", fas)
        first = core._credentials[("local", "p")].oauth_record
        mock_login(core, "p", fas)
        second = core._credentials[("local", "p")].oauth_record
        self.assertEqual(fas.registrations, 1)
        self.assertEqual(first.client_id, second.client_id)
        self.assertEqual(second.client_secret, first.client_secret)

    def test_u20_cli_login_reuses_the_registered_client_only_at_the_same_server(self) -> None:
        import urllib.request

        from bouncer.oauth import login_provider

        fas = self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")

        def opener(url: str) -> None:
            q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
            cb = f"{q['redirect_uri']}?code=CODE_FAKE&state={q['state']}&iss={fas.B}"
            threading.Thread(target=lambda: urllib.request.urlopen(cb, timeout=10).read(), daemon=True).start()

        def free_port() -> int:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                return int(s.getsockname()[1])

        def do_login(port: int) -> OAuthTokenRecord:
            return login_provider("p", f"{fas.B}/mcp", store=st, browser_opener=opener, timeout=10,
                                  login_timeout=20, callback_port=port)

        # The client is reused only on the redirect URI it was registered for (v0.1.3): same callback port.
        port = free_port()
        r1 = do_login(port)
        r2 = do_login(port)
        self.assertEqual(fas.registrations, 1)
        self.assertEqual(r1.client_id, r2.client_id)
        self.assertEqual(r2.redirect_uri, f"http://127.0.0.1:{port}/callback")
        # A stored client of another authorization server is never reused.
        other = self.fake_as()
        st.save("p", OAuthTokenRecord(mcp_url=f"{fas.B}/mcp", access_token="AT_FAKE_X", client_id="foreign-client",
                                      issuer=other.B, token_endpoint=f"{other.B}/token",
                                      redirect_uri=r2.redirect_uri))
        r3 = do_login(port)
        self.assertEqual(fas.registrations, 2)
        self.assertNotEqual(r3.client_id, "foreign-client")

    def test_u20_revocation_prefers_the_records_own_endpoint(self) -> None:
        fas, elsewhere = self.fake_as(), self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit",
                           providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")])
        self.addCleanup(core.shutdown)
        mock_login(core, "p", fas)
        # A provider-level endpoint on another origin fails the origin check; the record's own must be used.
        core._provider_revocation_endpoints["p"] = f"{elsewhere.B}/revoke"
        out = core.logout_provider("p")
        self.assertTrue(out["revoked_upstream"], out.get("revocation"))
        self.assertGreaterEqual(len(fas.revocations), 1)
        self.assertEqual(elsewhere.revocations, [])

    def _offline_logout(self, fas: FakeAS, deadline_s: float) -> tuple[subprocess.CompletedProcess[str], Path]:
        tok = self.dir / "tok" / "tokens.json"
        st = FileTokenStore(tok)
        st.save("p", OAuthTokenRecord(
            mcp_url=f"{fas.B}/mcp", access_token="AT_FAKE_LOGOUT", refresh_token="RT_FAKE_LOGOUT",
            token_endpoint=f"{fas.B}/token", issuer=fas.B, client_id="cid", token_endpoint_auth_method="none",
            revocation_endpoint=f"{fas.B}/revoke",
        ))
        from bouncer.oauth import write_recovery_file

        write_recovery_file("p", st.load("p"), recovery_dir=tok.parent / "recovery")  # type: ignore[arg-type]
        p = self._cli(_CLI_WITH_REVOKE_DEADLINE, [str(deadline_s), "auth", "logout", "p", "--config", str(self.cfg),
                      "--socket-path", str(self.dir / "none.sock"), "--token-store", "file", "--token-file", str(tok)])
        return p, tok

    def test_u20_offline_logout_revokes_upstream_and_clears_recovery_files(self) -> None:
        fas = self.fake_as()
        p, tok = self._offline_logout(fas, 5.0)
        self.assertEqual(p.returncode, 0, p.stderr[-600:])
        out = json.loads(p.stdout)
        self.assertTrue(out["revoked_upstream"])
        self.assertEqual({r.get("token") for r in fas.revocations}, {"RT_FAKE_LOGOUT", "AT_FAKE_LOGOUT"})
        self.assertIsNone(FileTokenStore(tok).load("p"))
        self.assertEqual(list((tok.parent / "recovery").glob("*.json")), [])

    def test_u20_offline_logout_revocation_has_a_total_deadline_and_says_so(self) -> None:
        fas = self.fake_as(revoke_mode="hang")
        t0 = time.monotonic()
        p, tok = self._offline_logout(fas, 0.6)
        took = time.monotonic() - t0
        self.assertEqual(p.returncode, 0, p.stderr[-600:])
        self.assertLess(took, 15.0)
        self.assertFalse(json.loads(p.stdout)["revoked_upstream"])
        self.assertIn("deleted locally only", p.stderr)
        self.assertIsNone(FileTokenStore(tok).load("p"))

    def test_u20_server_logout_clears_recovery_files_so_nothing_comes_back(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        pcs = [ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")]
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", providers=pcs)
        self.addCleanup(core.shutdown)
        mock_login(core, "p", fas)
        from bouncer.oauth import write_recovery_file

        write_recovery_file("p", st.load("p"), recovery_dir=self.dir / "tok" / "recovery")  # type: ignore[arg-type]
        core.logout_provider("p")
        self.assertEqual(list((self.dir / "tok" / "recovery").glob("*.json")), [])
        core2 = BouncerCore(token_store=st, audit_dir=self.dir / "audit", providers=pcs)
        self.addCleanup(core2.shutdown)
        core2.import_recovery_at_startup("local", "p")
        self.assertIsNone(st.load("p"))
        # Removing a provider clears its recovery files too.
        mock_login(core2, "p", fas)
        write_recovery_file("p", st.load("p"), recovery_dir=self.dir / "tok" / "recovery")  # type: ignore[arg-type]
        core2.remove_provider("p", persist=False)
        self.assertEqual(list((self.dir / "tok" / "recovery").glob("*.json")), [])



# ----------------------------------------------------------------------
# Work order section 6: tests for older credential fixes that had none
# ----------------------------------------------------------------------
class SlowSaveStore(FileTokenStore):
    """File store that can pause inside save() for chosen access tokens and records every save."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.slow_tokens: set[str] = set()
        self.fail_tokens: set[str] = set()
        self.in_slow_save = threading.Event()
        self.release = threading.Event()
        self.saved_tokens: list[str] = []

    def save(self, account: str, record: OAuthTokenRecord) -> None:
        if record.access_token in self.fail_tokens:
            from bouncer.oauth import OAuthStoreError

            raise OAuthStoreError("simulated: keychain locked")
        if record.access_token in self.slow_tokens or "*" in self.slow_tokens:
            self.in_slow_save.set()
            self.release.wait(10)
        super().save(account, record)
        self.saved_tokens.append(record.access_token)


class _DelayedTokenAS(FakeAS):
    """FakeAS whose refresh responses can be held until released."""

    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        self.hold_refresh = threading.Event()
        self.refresh_arrived = threading.Event()
        self.hold_refresh.set()


class _DelayedHandler(_FakeASHandler):
    def do_POST(self) -> None:  # noqa: N802
        s = self.server
        if urlsplit(self.path).path == "/token" and getattr(s, "hold_refresh", None) is not None:
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n)
            form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
            if form.get("grant_type") == "refresh_token":
                s.refresh_arrived.set()  # type: ignore[attr-defined]
                s.hold_refresh.wait(10)  # type: ignore[attr-defined]
            # Re-dispatch with the body already read.
            self.rfile = __import__("io").BytesIO(raw)
            self.headers.replace_header("Content-Length", str(len(raw)))
        super().do_POST()


class Section6Tests(_CredTestBase):
    def _core(self, fas: FakeAS, store: FileTokenStore, **kw: Any) -> BouncerCore:
        core = BouncerCore(token_store=store, audit_dir=self.dir / "audit", upstream_timeout_s=10,
                           providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=store, store_account="p")],
                           **kw)
        self.addCleanup(core.shutdown)
        return core

    def _delayed_as(self) -> _DelayedTokenAS:
        fas = _DelayedTokenAS()
        fas.RequestHandlerClass = _DelayedHandler
        self.addCleanup(fas.hold_refresh.set)
        self.addCleanup(fas.close)
        return fas

    # T2: the stored-record check at refresh time
    def test_t2_refresh_never_adopts_a_stored_record_bound_to_another_address(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        core = self._core(fas, st)
        mock_login(core, "p", fas)
        mem = core._credentials[("local", "p")]
        foreign = OAuthTokenRecord(mcp_url="http://127.0.0.1:9/other-mcp", access_token="AT_FAKE_FOREIGN_T2",
                                   refresh_token="RT_FAKE_FOREIGN_T2", generation=mem.oauth_record.generation + 5,
                                   expires_at=time.time() + 3600, token_endpoint=f"{fas.B}/token", client_id="x")
        FileTokenStore.save(st, "p", foreign)
        tok = core._single_flight_refresh("local", "p", failed_token=mem.access_token)
        self.assertNotEqual(tok, "AT_FAKE_FOREIGN_T2")
        self.assertEqual(fas.refresh_count(), 1)
        self.assertNotEqual(core._credentials[("local", "p")].access_token, "AT_FAKE_FOREIGN_T2")

    # T2: dropping a credential when a reload changes the URL
    def test_t2_reload_with_changed_url_drops_the_credential(self) -> None:
        fas, att = self.fake_as(), self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        core = self.broker(st).core
        self.write_cfg([("p", f"{fas.B}/mcp", "oauth")])
        core.reload_config()
        mock_login(core, "p", fas)
        at = core._credentials[("local", "p")].access_token
        self.write_cfg([("p", f"{att.B}/mcp", "oauth")])
        core.reload_config()
        health = {p["provider"]: p for p in core.get_health(owner="local")["providers"]}
        self.assertIn(health["p"]["status"], ("missing", "revoked"))
        self.assertEqual(call_tools_list(core, "p"), "NeedsAuthError")
        self.assertFalse(att.leaked(at))

    # T6: the logout lock alone (logout during the refresh's store save)
    def test_t6_logout_waits_for_a_refresh_save_in_progress(self) -> None:
        fas = self.fake_as()
        st = SlowSaveStore(self.dir / "tok" / "tokens.json")
        core = self._core(fas, st)
        mock_login(core, "p", fas)
        st.slow_tokens = {"*"}
        t = threading.Thread(target=lambda: _try(lambda: core.force_refresh("p")), daemon=True)
        t.start()
        self.assertTrue(st.in_slow_save.wait(10), "refresh never reached its save")
        lt = threading.Thread(target=lambda: core.logout_provider("p"), daemon=True)
        lt.start()
        time.sleep(0.3)  # logout has bumped the tombstone and is waiting for the refresh lock
        st.release.set()
        t.join(10)
        lt.join(10)
        self.assertFalse(lt.is_alive())
        self.assertIsNone(st.load("p"), "a rotated token was written back after logout")
        self.assertNotIn(("local", "p"), core._credentials)

    # T6/V5: logout while the token request is in flight. The logout waits, then commits after the refresh:
    # nothing is left anywhere and the rotated (live) token is the one revoked upstream. (Before V5 the
    # refresh threw its rotated token away because of a tombstone bumped before the wait.)
    def test_t6_refresh_never_saves_a_token_rotated_after_logout_began(self) -> None:
        fas = self._delayed_as()
        st = SlowSaveStore(self.dir / "tok" / "tokens.json")
        core = self._core(fas, st)
        mock_login(core, "p", fas)
        st.saved_tokens.clear()
        fas.hold_refresh.clear()
        res: list[str] = []
        t = threading.Thread(target=lambda: res.append(_try(lambda: core.force_refresh("p"))), daemon=True)
        t.start()
        self.assertTrue(fas.refresh_arrived.wait(10))
        lt = threading.Thread(target=lambda: core.logout_provider("p"), daemon=True)
        lt.start()
        time.sleep(0.3)  # logout waits for the refresh lock
        fas.hold_refresh.set()
        t.join(10)
        lt.join(10)
        self.assertFalse(lt.is_alive())
        self.assertIn(res[0], ("ok", "NeedsAuthError"))
        self.assertIsNone(st.load("p"))
        self.assertNotIn(("local", "p"), core._credentials)
        self.assertEqual(len(st.saved_tokens), 1)
        self.assertIn(st.saved_tokens[0], {r.get("token") for r in fas.revocations})

    # T6: persisting the revocation endpoint after a real (mock) login
    def test_t6_revocation_endpoint_is_persisted_by_login_and_used_after_restart(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        core = self._core(fas, st)
        mock_login(core, "p", fas)
        stored = st.load("p")
        assert stored is not None
        self.assertEqual(stored.revocation_endpoint, f"{fas.B}/revoke")
        core2 = self._core(fas, st)  # restart: only the stored record knows the endpoint
        core2.register_oauth_record("local", "p", stored)
        out = core2.logout_provider("p")
        self.assertTrue(out["revoked_upstream"])
        self.assertEqual({r.get("token") for r in fas.revocations}, {stored.access_token, stored.refresh_token})

    # T6: the revocation deadline
    def test_t6_logout_revocation_has_a_total_deadline(self) -> None:
        import bouncer.server as server_mod

        fas = self.fake_as(revoke_mode="hang")
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        core = self._core(fas, st)
        mock_login(core, "p", fas)
        old = server_mod._REVOKE_TIMEOUT_S
        server_mod._REVOKE_TIMEOUT_S = 0.5
        try:
            t0 = time.monotonic()
            out = core.logout_provider("p")
            took = time.monotonic() - t0
        finally:
            server_mod._REVOKE_TIMEOUT_S = old
        self.assertLess(took, 5.0)
        self.assertFalse(out["revoked_upstream"])
        self.assertTrue(out["revocation"].get("timed_out"))
        self.assertIsNone(st.load("p"))

    # T13 / R2: generation bump, generation compare and the adopt guards, through real refreshes
    def test_t13_r2_generation_and_adopt_guards_on_real_refreshes(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.dir / "tok" / "tokens.json")
        core = self._core(fas, st)
        mock_login(core, "p", fas)
        core.force_refresh("p")
        core.force_refresh("p")
        mem = core._credentials[("local", "p")]
        self.assertEqual(mem.oauth_record.generation, 2)  # every refresh bumps the generation
        self.assertEqual(st.load("p").generation, 2)  # type: ignore[union-attr]
        url = f"{fas.B}/mcp"

        def stored_rec(at: str, rt: str, gen: int, *, expired: bool = False) -> OAuthTokenRecord:
            return OAuthTokenRecord(mcp_url=url, access_token=at, refresh_token=rt, generation=gen,
                                    expires_at=time.time() + (-100 if expired else 3600), updated_at=time.time() + 999,
                                    token_endpoint=f"{fas.B}/token", client_id="cid", token_endpoint_auth_method="none")

        # 1. Older generation with a newer clock: never adopted, own refresh token spent.
        FileTokenStore.save(st, "p", stored_rec("AT_FAKE_OLDER", "RT_FAKE_OLDER", 1))
        n = fas.refresh_count()
        tok = core._single_flight_refresh("local", "p", failed_token=core._credentials[("local", "p")].access_token)
        self.assertNotEqual(tok, "AT_FAKE_OLDER")
        self.assertEqual(fas.refresh_count(), n + 1)
        self.assertNotEqual(fas.token_reqs[-1].get("refresh_token"), "RT_FAKE_OLDER")
        # 2. Newer generation, valid: adopted without contacting the AS.
        gen = core._credentials[("local", "p")].oauth_record.generation
        FileTokenStore.save(st, "p", stored_rec("AT_FAKE_NEWER", "RT_FAKE_NEWER", gen + 1))
        n = fas.refresh_count()
        tok = core._single_flight_refresh("local", "p", failed_token=core._credentials[("local", "p")].access_token)
        self.assertEqual(tok, "AT_FAKE_NEWER")
        self.assertEqual(fas.refresh_count(), n)
        # 3. Newer generation whose access token is the one that just failed: not returned; its RT is spent.
        fas.rt = "RT_FAKE_NEWEST"
        FileTokenStore.save(st, "p", stored_rec("AT_FAKE_NEWER", "RT_FAKE_NEWEST", gen + 2))
        tok = core._single_flight_refresh("local", "p", failed_token="AT_FAKE_NEWER")
        self.assertNotEqual(tok, "AT_FAKE_NEWER")
        self.assertEqual(fas.token_reqs[-1].get("refresh_token"), "RT_FAKE_NEWEST")
        # 4. Newer generation but expired: not returned; its refresh token is spent instead of ours.
        gen = core._credentials[("local", "p")].oauth_record.generation
        fas.rt = "RT_FAKE_EXPIRED_GEN"
        FileTokenStore.save(st, "p", stored_rec("AT_FAKE_EXPIRED", "RT_FAKE_EXPIRED_GEN", gen + 1, expired=True))
        tok = core._single_flight_refresh("local", "p", failed_token=core._credentials[("local", "p")].access_token)
        self.assertNotEqual(tok, "AT_FAKE_EXPIRED")
        self.assertEqual(fas.token_reqs[-1].get("refresh_token"), "RT_FAKE_EXPIRED_GEN")
        self.assertFalse(fas.family_revoked)

    # T13: waiting for a refresh at shutdown
    def test_t13_shutdown_waits_for_a_refresh_in_flight(self) -> None:
        fas = self._delayed_as()
        st = SlowSaveStore(self.dir / "tok" / "tokens.json")
        core = BouncerCore(token_store=st, audit_dir=self.dir / "audit", upstream_timeout_s=10,
                           providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")])
        mock_login(core, "p", fas)
        fas.hold_refresh.clear()
        t = threading.Thread(target=lambda: _try(lambda: core.force_refresh("p")), daemon=True)
        t.start()
        self.assertTrue(fas.refresh_arrived.wait(10))
        threading.Timer(0.4, fas.hold_refresh.set).start()
        import contextlib
        import io

        with contextlib.redirect_stderr(io.StringIO()):
            core.shutdown()
        stored = st.load("p")  # read as soon as shutdown returns, before the process would exit
        t.join(10)
        assert stored is not None
        self.assertEqual(stored.refresh_token, fas.rt, "shutdown did not wait: the rotated token was not saved")

    # R8: "save only if still current"
    def test_r8_retry_does_not_clear_pending_for_a_record_that_replaced_it(self) -> None:
        fas = self.fake_as()
        st = SlowSaveStore(self.dir / "tok" / "tokens.json")
        core = self._core(fas, st)
        mock_login(core, "p", fas)
        first = core._credentials[("local", "p")].oauth_record
        core.register_oauth_record("local", "p", first, save_pending=True, save_error="x")
        st.slow_tokens = {first.access_token}
        rt = threading.Thread(target=lambda: core._retry_pending_save("local", "p"), daemon=True)
        rt.start()
        self.assertTrue(st.in_slow_save.wait(10))
        # A new login completes while the retry is saving the older record; its own save fails.
        replacement = OAuthTokenRecord(mcp_url=f"{fas.B}/mcp", access_token="AT_FAKE_REPLACEMENT_R8",
                                       refresh_token="RT_FAKE_REPLACEMENT_R8", generation=first.generation + 1,
                                       token_endpoint=f"{fas.B}/token", client_id="cid")
        core.register_oauth_record("local", "p", replacement, save_pending=True, save_error="simulated")
        st.release.set()
        rt.join(10)
        cred = core._credentials[("local", "p")]
        self.assertEqual(cred.access_token, "AT_FAKE_REPLACEMENT_R8")
        self.assertTrue(cred.save_pending, "the retry of the older record cleared the newer record's pending save")

    # R15: proxies from the environment are ignored on the OAuth side
    def test_r15_oauth_requests_ignore_proxy_environment(self) -> None:
        fas = self.fake_as()
        fas.rt = "RT_FAKE_PROXY"
        proxied: list[str] = []

        class _Proxy(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                proxied.append(self.path)
                self.send_response(502)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST

        proxy = ThreadingHTTPServer(("127.0.0.1", 0), _Proxy)
        proxy.daemon_threads = True
        threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.addCleanup(proxy.server_close)
        self.addCleanup(proxy.shutdown)
        import bouncer

        child = (
            "import sys, time\n"
            "from bouncer.oauth import OAuthTokenRecord, refresh_token_ex\n"
            "B = sys.argv[1]\n"
            "rec = OAuthTokenRecord(mcp_url=B + '/mcp', access_token='AT_FAKE_P', refresh_token='RT_FAKE_PROXY',\n"
            "    token_endpoint=B + '/token', client_id='cid', token_endpoint_auth_method='none')\n"
            "new, _ = refresh_token_ex(rec, persist=False, timeout=5)\n"
            "print('OK' if new.access_token.startswith('AT_FAKE_') else 'BAD')\n"
        )
        purl = f"http://127.0.0.1:{proxy.server_address[1]}"
        env = {"PATH": str(self.dir), "HOME": str(self.dir),
               "PYTHONPATH": str(Path(bouncer.__file__).resolve().parent.parent),
               "http_proxy": purl, "HTTP_PROXY": purl, "https_proxy": purl, "HTTPS_PROXY": purl}
        p = subprocess.run([sys.executable, "-c", child, fas.B], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(proxied, [], "an OAuth request went through the environment proxy")
        self.assertEqual(p.stdout.strip(), "OK", p.stderr[-600:])

    # R16: OAuth connections go to the address that was validated, not a fresh DNS answer
    def test_r16_oauth_connection_is_pinned_to_the_validated_address(self) -> None:
        import socket
        from unittest import mock

        from bouncer.oauth import refresh_token_ex

        fas = self.fake_as()
        fas.rt = "RT_FAKE_PIN"
        port = fas.server_address[1]
        real = socket.getaddrinfo
        calls = {"n": 0}

        def rebinding(host: Any, *a: Any, **k: Any) -> Any:
            if host == "localhost":
                calls["n"] += 1
                if calls["n"] > 1:  # every later lookup "rebinds" to nowhere
                    raise socket.gaierror(socket.EAI_NONAME, "rebound")
                return real("127.0.0.1", *a, **k)
            return real(host, *a, **k)

        rec = OAuthTokenRecord(mcp_url=f"http://localhost:{port}/mcp", access_token="AT_FAKE_PIN0",
                               refresh_token="RT_FAKE_PIN", token_endpoint=f"http://localhost:{port}/token",
                               client_id="cid", token_endpoint_auth_method="none")
        with mock.patch("socket.getaddrinfo", rebinding):
            new, _ = refresh_token_ex(rec, persist=False, timeout=5)
        self.assertTrue(new.access_token.startswith("AT_FAKE_"))
        self.assertEqual(calls["n"], 1)


def _try(fn: Any) -> str:
    try:
        fn()
        return "ok"
    except Exception as exc:  # noqa: BLE001
        return type(exc).__name__


if __name__ == "__main__":
    unittest.main()
