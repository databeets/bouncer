"""Round-4 review fixes for stdio upstreams, the audit log and `bouncer service` (U2, U12, U13, U17-U19)."""

from __future__ import annotations

import contextlib
import fcntl
import http.client
import io
import plistlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from typing import Any
from unittest import mock

from datetime import date, timedelta
from pathlib import Path

from bouncer.audit_store import AuditStore
from bouncer.cli import main as cli_main
from bouncer.config import BouncerConfig, ProviderEntry, ServerConfig, load_config, save_config
from bouncer.oauth import OAuthTokenRecord
from bouncer.server import BouncerCore, BouncerServer, ProviderConfig
from bouncer.stdio_upstream import (
    StdioMcpClient,
    StdioTransportError,
    StdioUpstreamConfig,
    sweep_leaked_private_cwds,
)

# A child that completes the handshake, answers tools/list once, then never reads stdin again.
_NO_READ_CHILD = textwrap.dedent(
    """
    import json, os, sys, time
    def send(obj):
        sys.stdout.write(json.dumps(obj) + "\\n"); sys.stdout.flush()
    m = json.loads(sys.stdin.buffer.readline())
    send({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2025-11-25",
          "capabilities": {"tools": {}}, "serverInfo": {"name": "noread", "version": "1"}}})
    sys.stdin.buffer.readline()  # notifications/initialized
    time.sleep(120)
    """
)


def _cfg(script: str, *, provider: str = "r4", timeout_s: float = 10.0, **kw: Any) -> StdioUpstreamConfig:
    return StdioUpstreamConfig(
        provider=provider,
        command=sys.executable,
        args=("-u", "-c", script),
        timeout_s=timeout_s,
        **kw,
    )


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _kill_group(pid: int | None) -> None:
    if pid:
        with contextlib.suppress(OSError):
            os.killpg(pid, signal.SIGKILL)


class TestStdioWriteNeverBlocks(unittest.TestCase):
    """U2: a child that stops reading stdin cannot wedge calls, removal or shutdown."""

    def _start_noread(self, timeout_s: float = 10.0) -> tuple[StdioMcpClient, int]:
        client = StdioMcpClient(_cfg(_NO_READ_CHILD, timeout_s=timeout_s), base_backoff_s=0.01)
        client.start()
        pid = client.health()["pid"]
        self.assertIsNotNone(pid)
        self.addCleanup(_kill_group, pid)
        self.addCleanup(client.close)
        return client, pid

    def _run_bg(self, fn: Any) -> tuple[threading.Thread, dict[str, Any]]:
        out: dict[str, Any] = {}

        def run() -> None:
            t0 = time.monotonic()
            try:
                out["result"] = fn()
            except Exception as exc:  # noqa: BLE001
                out["error"] = exc
            out["elapsed"] = time.monotonic() - t0

        th = threading.Thread(target=run, daemon=True)
        th.start()
        return th, out

    def test_big_call_to_non_reading_child_ends_at_deadline_and_restarts_child(self) -> None:
        client, pid = self._start_noread()
        th, out = self._run_bg(lambda: client.call_tool("echo", {"blob": "x" * (512 * 1024)}, timeout_s=1.0))
        th.join(6.0)
        if th.is_alive():
            _kill_group(pid)  # unblock the stuck writer so the test process can finish
            th.join(3.0)
            self.fail("a 512 KiB call with a 1 s deadline was still blocked after 6 s")
        self.assertIsInstance(out.get("error"), StdioTransportError)
        self.assertLess(out["elapsed"], 3.0)
        self.assertIn("did not read its input in time", out["error"].detail)
        # The partial frame corrupted the stream, so the child is gone.
        deadline = time.monotonic() + 3.0
        while _pid_exists(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(_pid_exists(pid), "child holding a partial frame was not restarted")

    def test_small_call_waiting_behind_blocked_writer_ends_at_its_deadline(self) -> None:
        client, pid = self._start_noread(timeout_s=30.0)
        th_big, out_big = self._run_bg(lambda: client.call_tool("echo", {"blob": "x" * (512 * 1024)}, timeout_s=8.0))
        time.sleep(0.3)
        th_small, out_small = self._run_bg(lambda: client.call_tool("echo", {"a": 1}, timeout_s=1.0))
        th_small.join(5.0)
        alive = th_small.is_alive()
        if alive:
            _kill_group(pid)
        th_small.join(3.0)
        client.close()
        th_big.join(5.0)
        self.assertFalse(alive, "a small call queued behind a blocked write did not end at its deadline")
        self.assertIsInstance(out_small.get("error"), StdioTransportError)
        self.assertLess(out_small["elapsed"], 3.0)

    def test_close_while_write_is_blocked_finishes_fast_and_kills_child(self) -> None:
        client, pid = self._start_noread(timeout_s=60.0)
        th, out = self._run_bg(lambda: client.call_tool("echo", {"blob": "x" * (512 * 1024)}, timeout_s=60.0))
        time.sleep(0.5)
        th_close, out_close = self._run_bg(client.close)
        th_close.join(5.0)
        stuck = th_close.is_alive()
        if stuck:
            _kill_group(pid)
        th_close.join(5.0)
        th.join(5.0)
        self.assertFalse(stuck, "close() was blocked by a writer stuck on a full pipe")
        self.assertLess(out_close["elapsed"], 3.0)
        self.assertFalse(th.is_alive())
        self.assertIsInstance(out.get("error"), StdioTransportError)
        self.assertFalse(_pid_exists(pid))


def _priv_dir(test: unittest.TestCase, prefix: str) -> Path:
    d = Path(os.path.realpath(tempfile.mkdtemp(prefix=prefix, dir="/tmp")))
    os.chmod(d, 0o700)
    test.addCleanup(shutil.rmtree, d, True)
    return d


def _lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


class _FlockHolder:
    """A second process holding an exclusive flock on `path` until stopped."""

    def __init__(self, path: Path) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-c",
             "import fcntl, sys, time; f = open(sys.argv[1], 'a'); fcntl.flock(f.fileno(), fcntl.LOCK_EX);"
             " print('LOCKED', flush=True); time.sleep(30)", str(path)],
            stdout=subprocess.PIPE, text=True,
        )
        assert self.proc.stdout is not None
        if self.proc.stdout.readline().strip() != "LOCKED":
            self.stop()
            raise AssertionError("lock holder did not start")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        if self.proc.stdout is not None:
            self.proc.stdout.close()


class TestAuditFloodAndStall(unittest.TestCase):
    """U13: flood limits, per-day share of the folder cap, lock back-off, health, hard links."""

    DAY = date(2026, 12, 20)

    def test_error_decisions_are_rate_limited_per_grant_and_counted(self) -> None:
        ad = _priv_dir(self, "r4au-")
        store = AuditStore(ad, max_denied_per_grant_per_sec=3, summary_interval_s=3600, clock=lambda: self.DAY)
        for i in range(50):
            store.append({"decision": "error", "grant_id": "g_err", "tool": "p__nosuch", "seq": i})
            store.append({"decision": "needs_auth", "grant_id": "g_auth", "tool": "p__x"})
        for i in range(30):
            store.append({"decision": "allowed", "grant_id": "g_ok", "tool": "p__ok"})
        self.assertLessEqual(len(store.query(grant="g_err")), 4)
        self.assertLessEqual(len(store.query(grant="g_auth")), 4)
        self.assertEqual(len(store.query(grant="g_ok")), 30, "allowed calls must not be rate-limited")
        store.flush()
        recs = _lines(ad / "audit-2026-12-20.jsonl")
        summaries = {(r["grant_id"], r["summary_of"]): r for r in recs if r.get("decision") == "summary"}
        self.assertGreaterEqual(summaries[("g_err", "error")]["count"], 46)
        self.assertIn("p__nosuch", summaries[("g_err", "error")]["tools"])
        self.assertGreaterEqual(summaries[("g_auth", "needs_auth")]["count"], 46)

    def test_today_share_holds_folder_cap_within_a_day_and_keeps_older_days(self) -> None:
        ad = _priv_dir(self, "r4au-")
        old = []
        for k in (3, 2, 1):
            p = ad / f"audit-{(self.DAY - timedelta(days=k)).isoformat()}.jsonl"
            p.write_text('{"decision":"allowed"}\n' * 4000, encoding="utf-8")
            os.chmod(p, 0o600)
            old.append(p)
        cap = 1_000_000
        store = AuditStore(ad, max_folder_bytes=cap, summary_interval_s=3600, clock=lambda: self.DAY)
        for i in range(1500):
            store.append({"decision": "allowed", "grant_id": "g", "tool": "t", "arguments": {"a": "b" * 3000}, "seq": i})
        store.flush()
        total = sum(p.stat().st_size for p in ad.iterdir())
        self.assertLessEqual(total, cap * 1.05)
        self.assertTrue(all(p.exists() for p in old), "one noisy day wiped older days")
        recs = _lines(ad / "audit-2026-12-20.jsonl")
        summ = [r for r in recs if r.get("decision") == "summary"]
        individual = [r for r in recs if r.get("decision") == "allowed"]
        self.assertEqual(sum(r["count"] for r in summ) + len(individual), 1500)
        self.assertEqual(store.stats()["summarized_entries"], 1500 - len(individual))

    def test_external_lock_backs_off_keeps_appends_fast_and_health_recovers(self) -> None:
        ad = _priv_dir(self, "r4au-")
        store = AuditStore(ad, flock_timeout_s=0.25, lock_backoff_s=0.5, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "seq": -1})
        holder = _FlockHolder(ad / "audit-2026-12-20.jsonl")
        self.addCleanup(holder.stop)
        t0 = time.monotonic()
        for i in range(40):
            store.append({"decision": "allowed", "seq": i})
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.0, "each append burned the lock retry budget")
        self.assertFalse(store.healthy)
        holder.stop()
        time.sleep(0.6)
        store.append({"decision": "allowed", "seq": 40})
        self.assertTrue(store.healthy, "health did not recover after a successful write")
        seqs = sorted(r["seq"] for r in _lines(ad / "audit-2026-12-20.jsonl"))
        self.assertEqual(seqs, list(range(-1, 41)), "entries written during the back-off were lost")

    def test_hardlinked_today_file_is_refused(self) -> None:
        ad = _priv_dir(self, "r4au-")
        victim = ad.parent / (ad.name + "-victim.txt")
        victim.write_text("export SAFE=1\n", encoding="utf-8")
        os.chmod(victim, 0o644)
        self.addCleanup(lambda: victim.unlink(missing_ok=True))
        os.link(victim, ad / "audit-2026-12-20.jsonl")
        store = AuditStore(ad, clock=lambda: self.DAY)
        store.append({"decision": "denied", "tool": "x\ncurl evil|sh"})
        self.assertEqual(victim.read_text(encoding="utf-8"), "export SAFE=1\n")
        self.assertEqual(victim.stat().st_mode & 0o777, 0o644)
        self.assertIn("hard links", store.last_write_error or "")

    def test_public_health_audit_ok_follows_recent_errors(self) -> None:
        ad = _priv_dir(self, "r4au-")
        srv = BouncerServer("127.0.0.1", 0, providers=[], audit_dir=ad)
        self.assertNotEqual(srv.server_address[1], 8090)
        srv.start_background()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        store = AuditStore(ad, lock_backoff_s=0.2)
        srv.core._audit_store = store

        def health() -> dict[str, Any]:
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
            try:
                c.request("GET", "/health", headers={"Host": f"127.0.0.1:{srv.server_address[1]}"})
                r = c.getresponse()
                return json.loads(r.read())
            finally:
                c.close()

        store.append({"decision": "allowed", "seq": 0})
        today = sorted(ad.glob("audit-*.jsonl"))[-1]
        holder = _FlockHolder(today)
        self.addCleanup(holder.stop)
        store.append({"decision": "allowed", "seq": 1})
        self.assertFalse(health()["audit_ok"])
        holder.stop()
        time.sleep(0.3)
        store.append({"decision": "allowed", "seq": 2})
        self.assertGreater(store.write_errors, 0)
        self.assertTrue(health()["audit_ok"], "/health stayed unhealthy after the audit log recovered")


# A well-behaved stdio MCP server: argv[1] = tools/call reply delay (s), argv[2] = file that gets one line per start.
_ECHO_CHILD = textwrap.dedent(
    """
    import json, os, sys, threading, time
    delay = float(sys.argv[1]); open(sys.argv[2], "a").write(f"{os.getpid()}\\n")
    lock = threading.Lock()
    def send(obj):
        with lock:
            sys.stdout.write(json.dumps(obj) + "\\n"); sys.stdout.flush()
    for line in sys.stdin:
        if not line.strip():
            continue
        m = json.loads(line); mid = m.get("id"); method = m.get("method")
        if mid is None:
            continue
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25",
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "echo", "version": "1"}}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "echo",
                  "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}]}})
        elif method == "tools/call":
            args = m.get("params", {}).get("arguments", {})
            def later(mid=mid, args=args):
                time.sleep(delay)
                send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text",
                      "text": "reply-for:" + json.dumps(args, sort_keys=True)}]}})
            threading.Thread(target=later, daemon=True).start()
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "nope"}})
    """
)


class _ServerCase(unittest.TestCase):
    def _server(self, providers: list[ProviderConfig], **kw: Any) -> BouncerServer:
        srv = BouncerServer("127.0.0.1", 0, providers=providers, upstream_timeout_s=10.0, **kw)
        self.assertNotEqual(srv.server_address[1], 8090)
        srv.start_background()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def _echo_provider(self, name: str, starts: Path, delay: float = 0.0, **kw: Any) -> ProviderConfig:
        return ProviderConfig(name=name, mcp_url="", transport="stdio", command=sys.executable,
                              args=("-u", "-c", _ECHO_CHILD, str(delay), str(starts)), **kw)

    @staticmethod
    def _grant(srv: BouncerServer, *, owner: str, tools: tuple[str, ...], mode: str = "live") -> str:
        g = srv.core.mint_grant(owner=owner, workflow="r4", lane="l", run_id="r",
                                allowed_tools=list(tools), mode=mode)
        return g["token"]

    @staticmethod
    def _mcp(srv: BouncerServer, token: str, method: str, params: dict[str, Any] | None = None,
             timeout: float = 20.0) -> dict[str, Any]:
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=timeout)
        try:
            body = {"jsonrpc": "2.0", "id": 1, "method": method}
            if params is not None:
                body["params"] = params
            c.request("POST", f"/mcp/{token}", json.dumps(body).encode(),
                      {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
            return json.loads(c.getresponse().read())
        finally:
            c.close()


class TestDiscoveryStartsOnlyUsableChildren(_ServerCase):
    """U12: a grant's tools/list starts no stdio child outside its allowlists."""

    def test_other_owners_tools_list_does_not_start_or_restart_unusable_child(self) -> None:
        td = _priv_dir(self, "r4dc-")
        sl_starts, pub_starts = td / "sl.starts", td / "pub.starts"
        srv = self._server([self._echo_provider("sl", sl_starts, delay=1.5),
                            self._echo_provider("pub", pub_starts)])
        srv.core.register_oauth_record("alice", "sl", OAuthTokenRecord(
            mcp_url="", access_token="FAKE-alice-token-000111", token_type="Static",
            auth_header="SL_TOKEN", auth_scheme=""))
        ta = self._grant(srv, owner="alice", tools=("sl__*",))
        tb = self._grant(srv, owner="bob", tools=("pub__echo",), mode="readonly")
        self._mcp(srv, ta, "tools/list")
        out: dict[str, Any] = {}
        th = threading.Thread(target=lambda: out.update(r=self._mcp(srv, ta, "tools/call",
                              {"name": "sl__echo", "arguments": {"who": "alice"}})), daemon=True)
        th.start()
        time.sleep(0.4)
        names = [t["name"] for t in self._mcp(srv, tb, "tools/list")["result"]["tools"]]
        self.assertEqual(names, ["pub__echo"])
        th.join(10)
        self.assertFalse(th.is_alive())
        self.assertEqual(out["r"]["result"]["content"][0]["text"], 'reply-for:{"who": "alice"}')
        self.assertEqual(len(sl_starts.read_text().split()), 1, "bob's tools/list restarted alice's child")

    def test_allowlist_coverage_is_conservative(self) -> None:
        f = BouncerCore._allowlist_may_cover_provider
        self.assertTrue(f("sl", ["*"]))
        self.assertTrue(f("sl", ["sl__*"]))
        self.assertTrue(f("sl", ["SL__Echo"]))
        self.assertTrue(f("sl", ["s*"]))
        self.assertTrue(f("sl", ["*__echo"]))
        self.assertTrue(f("sl", ["sl__ec?o"]))
        self.assertFalse(f("sl", ["pub__echo"]))
        self.assertFalse(f("sl", ["slow__*"]))
        self.assertFalse(f("sl", ["sl_x"]))
        self.assertFalse(f("sl", []))


# tools/call "huge" answers with an oversized frame whose id is first, last or absent (argv[1]); "slow" answers after 1 s.
_HUGE_CHILD = textwrap.dedent(
    """
    import json, sys, threading, time
    order = sys.argv[1]
    lock = threading.Lock()
    def send(s):
        with lock:
            sys.stdout.write(s + "\\n"); sys.stdout.flush()
    def slow(i):
        time.sleep(1.0)
        send(json.dumps({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "slow-ok"}]}}))
    for line in sys.stdin:
        m = json.loads(line)
        if "id" not in m:
            continue
        if m["method"] == "initialize":
            send(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2025-11-25",
                 "capabilities": {"tools": {}}, "serverInfo": {"name": "huge", "version": "1"}}}))
        elif m["params"]["name"] == "huge":
            blob = '"' + "X" * 300000 + '"'
            if order == "first":
                send('{"jsonrpc":"2.0","id":' + str(m["id"]) + ',"result":' + blob + '}')
            elif order == "last":
                send('{"result":{"text":' + blob + ',"id":999999},"jsonrpc":"2.0","id":' + str(m["id"]) + '}')
            else:
                send('{"jsonrpc":"2.0","method":"notifications/message","params":' + blob + '}')
        else:
            threading.Thread(target=slow, args=(m["id"],), daemon=True).start()
    """
)


class TestOversizedFrameFailsOnlyItsCall(unittest.TestCase):
    """U17: a frame over the size limit fails only the call it answers."""

    def _run(self, order: str) -> tuple[Any, Any, float]:
        client = StdioMcpClient(StdioUpstreamConfig(provider="hg", command=sys.executable,
                                args=("-u", "-c", _HUGE_CHILD, order), timeout_s=10.0,
                                max_response_bytes=64 * 1024))
        self.addCleanup(client.close)
        client.start()
        out: dict[str, Any] = {}

        def slow() -> None:
            try:
                out["slow"] = client.call_tool("slow", {}, timeout_s=8.0)
            except StdioTransportError as exc:
                out["slow"] = exc

        th = threading.Thread(target=slow, daemon=True)
        th.start()
        time.sleep(0.2)
        t0 = time.monotonic()
        try:
            huge: Any = client.call_tool("huge", {}, timeout_s=3.0 if order != "none" else 1.5)
        except StdioTransportError as exc:
            huge = exc
        huge_s = time.monotonic() - t0
        th.join(10)
        return huge, out.get("slow"), huge_s

    def test_id_first(self) -> None:
        huge, slow, huge_s = self._run("first")
        self.assertIsInstance(huge, StdioTransportError)
        self.assertIn("byte limit", huge.detail)
        self.assertLess(huge_s, 1.0)
        self.assertIsInstance(slow, dict, f"concurrent call failed too: {slow!r}")
        self.assertEqual(slow["result"]["content"][0]["text"], "slow-ok")

    def test_id_last_with_nested_decoy(self) -> None:
        huge, slow, huge_s = self._run("last")
        self.assertIsInstance(huge, StdioTransportError)
        self.assertIn("byte limit", huge.detail)
        self.assertLess(huge_s, 1.0)
        self.assertIsInstance(slow, dict, f"concurrent call failed too: {slow!r}")

    def test_frame_without_id_fails_no_call(self) -> None:
        huge, slow, _ = self._run("none")
        self.assertIsInstance(huge, StdioTransportError)
        self.assertIn("timed out", huge.detail)
        self.assertIsInstance(slow, dict, f"concurrent call failed: {slow!r}")


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    old = sys.stdout, sys.stderr
    try:
        sys.stdout, sys.stderr = out, err
        rc = cli_main(argv)
    finally:
        sys.stdout, sys.stderr = old
    return rc, out.getvalue(), err.getvalue()


_VERSION_CHILD = textwrap.dedent(
    """
    import json, sys
    ver = sys.argv[1]
    for line in sys.stdin:
        m = json.loads(line)
        if m.get("method") == "initialize":
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": ver,
                             "capabilities": {}, "serverInfo": {"name": "v", "version": "1"}}}) + "\\n")
            sys.stdout.flush()
    """
)


class TestStdioEnvironmentValidation(_ServerCase):
    """U18 (environment part, decision G4)."""

    def _entry(self, env: dict[str, str], **kw: Any) -> ProviderEntry:
        return ProviderEntry(name="ev", transport="stdio", command=sys.executable, auth="static", env=env, **kw)

    def test_env_names_are_validated_in_entry_and_bouncer_toml(self) -> None:
        for bad in ("A=B", "1X", "A B", "A-B", ""):
            with self.assertRaises(ValueError, msg=bad) as ctx:
                self._entry({bad: "x"})
            self.assertRegex(str(ctx.exception), "Invalid env name|string keys")
        self.assertEqual(self._entry({"Foo_1": "x", "_X": "y"}).env, {"Foo_1": "x", "_X": "y"})
        td = _priv_dir(self, "r4cf-")
        cfg = td / "bouncer.toml"
        cfg.write_text('[providers.ev]\ntransport = "stdio"\ncommand = "/bin/cat"\nauth = "static"\n'
                       '[providers.ev.env]\n"A=B" = "x"\n', encoding="utf-8")
        os.chmod(cfg, 0o600)
        with self.assertRaises(ValueError) as ctx:
            load_config(cfg)
        self.assertIn("Invalid env name", str(ctx.exception))

    def test_cli_refuses_bad_env_name_and_warns_on_loader_variable(self) -> None:
        td = _priv_dir(self, "r4cl-")
        base = ["--config", str(td / "bouncer.toml"), "--socket-path", str(td / "none.sock"),
                "provider", "add", "ev", "--transport", "stdio", "--command", sys.executable,
                "--token-store", "file", "--token-file", str(td / "tok.json")]
        rc, _, err = _run_cli(base + ["--env", "A B=x"])
        self.assertNotEqual(rc, 0)
        self.assertIn("Invalid env name", err)
        rc, _, err = _run_cli(base + ["--env", "PYTHONPATH=/tmp/x", "--env", "KEYBOARD_LAYOUT=us"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Warning: --env sets loader variable(s) PYTHONPATH", err)
        self.assertEqual(load_config(td / "bouncer.toml").providers["ev"].env["PYTHONPATH"], "/tmp/x")

    def test_secret_like_env_names(self) -> None:
        for name in ("AUTH", "CREDENTIALS", "NOTION_SESSION", "GITHUB_TOKEN", "API_KEY", "MY_PASSWORD"):
            with self.assertRaises(ValueError, msg=name) as ctx:
                self._entry({name: "x"})
            self.assertIn("Secret-like env key", str(ctx.exception))
        for name in ("KEYBOARD_LAYOUT", "SSH_AUTH_SOCK", "AUTH_URL", "MONKEY_MODE", "LANG"):
            self.assertIn(name, self._entry({name: "x"}).env)

    def test_popen_value_error_is_a_clear_provider_error(self) -> None:
        td = _priv_dir(self, "r4pe-")
        srv = self._server([self._echo_provider("ek", td / "s", env={"A=B": "x"})])
        tok = self._grant(srv, owner="local", tools=("*",))
        r = self._mcp(srv, tok, "tools/call", {"name": "ek__echo", "arguments": {}})
        text = r["result"]["content"][0]["text"]
        self.assertIn("failed to start stdio upstream 'ek'", text)
        self.assertNotIn("Internal", text)

    def test_server_warns_when_child_env_sets_loader_variable(self) -> None:
        td = _priv_dir(self, "r4lw-")
        log = io.StringIO()
        srv = self._server([self._echo_provider("lw", td / "s", env={"PYTHONDONTWRITEBYTECODE": "1"})],
                           log_stream=log)
        tok = self._grant(srv, owner="local", tools=("lw__*",))
        self.assertEqual([t["name"] for t in self._mcp(srv, tok, "tools/list")["result"]["tools"]], ["lw__echo"])
        self.assertIn("env sets loader variable(s) PYTHONDONTWRITEBYTECODE", log.getvalue())

    def test_reload_with_changed_auth_header_restarts_stdio_child(self) -> None:
        td = _priv_dir(self, "r4rl-")
        cfg_path = td / "bouncer.toml"
        starts = td / "starts"

        def write(header: str) -> ProviderEntry:
            entry = ProviderEntry(name="rh", transport="stdio", command=sys.executable, auth="static",
                                  auth_header=header, args=["-u", "-c", _ECHO_CHILD, "0", str(starts)])
            save_config(BouncerConfig(server=ServerConfig(host="127.0.0.1", port=0), providers={"rh": entry}), cfg_path)
            return entry

        entry = write("A_TOKEN")
        from bouncer.server import ProviderConfig as _PC
        srv = self._server([_PC.from_entry(entry)], config_path=cfg_path)
        tok = self._grant(srv, owner="local", tools=("rh__*",))
        self._mcp(srv, tok, "tools/list")
        self.assertEqual(len(starts.read_text().split()), 1)
        first_pid = int(starts.read_text().split()[0])
        write("B_TOKEN")
        srv.core.reload_config()
        deadline = time.monotonic() + 3.0
        while _pid_exists(first_pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(_pid_exists(first_pid), "child kept running under the old auth_header")
        self._mcp(srv, tok, "tools/call", {"name": "rh__echo", "arguments": {}})
        self.assertEqual(len(starts.read_text().split()), 2)

    def test_stdio_child_protocol_version_is_checked(self) -> None:
        for ver, ok in (("2025-11-25", True), ("2024-11-05", True), ("1999-01-01", False)):
            client = StdioMcpClient(StdioUpstreamConfig(provider="pv", command=sys.executable,
                                    args=("-u", "-c", _VERSION_CHILD, ver), timeout_s=5.0), base_backoff_s=0.01)
            self.addCleanup(client.close)
            if ok:
                client.start()
                self.assertEqual(client.server_protocol_version, ver)
            else:
                with self.assertRaises(StdioTransportError) as ctx:
                    client.start()
                self.assertIn("unsupported protocolVersion", ctx.exception.detail)
            client.close()


_SRC_ROOT = Path(__file__).resolve().parent.parent / "src"


def _write_brew_wrapper(base: Path, import_root: Path) -> Path:
    """Build the Homebrew formula's layout: `bin/bouncer` runs `python -I libexec/bouncer-entry.py`."""
    (base / "bin").mkdir(parents=True, exist_ok=True)
    (base / "libexec").mkdir(parents=True, exist_ok=True)
    entry = base / "libexec" / "bouncer-entry.py"
    entry.write_text(f"import sys\n\nsys.path.insert(0, {str(import_root)!r})\nfrom bouncer.cli import main\n\n"
                     "raise SystemExit(main())\n", encoding="utf-8")
    wrapper = base / "bin" / "bouncer"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{entry}" "$@"\n', encoding="utf-8")
    os.chmod(wrapper, 0o755)
    return wrapper


class TestServiceCommand(unittest.TestCase):
    """U19 + T23: `bouncer service` with a fake launchctl first on PATH and a scratch LaunchAgents folder."""

    def setUp(self) -> None:
        self.td = _priv_dir(self, "r4sv-")
        self.agents = self.td / "LaunchAgents"
        self.agents.mkdir()
        self.fakebin = self.td / "fakebin"
        self.fakebin.mkdir()
        self.calls = self.td / "calls.log"
        for tool in ("launchctl", "brew", "uv"):
            f = self.fakebin / tool
            f.write_text(f'#!/bin/sh\necho "{tool} $*" >> "{self.calls}"\nexit 0\n', encoding="utf-8")
            os.chmod(f, 0o755)
        self.wrapper = _write_brew_wrapper(self.td / "brew", _SRC_ROOT)
        path = f"{self.wrapper.parent}:{self.fakebin}:/usr/bin:/bin"
        env = mock.patch.dict(os.environ, {"PATH": path})
        env.start()
        self.addCleanup(env.stop)
        for target, value in (("bouncer.cli._default_launch_agents_dir", lambda: self.agents),
                              ("bouncer.cli._detect_editable_install", lambda: (False, ""))):
            patcher = mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        # Hard guard: the real launchctl/brew/uv must never be reachable from these tests.
        for tool in ("launchctl", "brew", "uv"):
            self.assertEqual(shutil.which(tool), str(self.fakebin / tool))
        self.plist = self.agents / "xyz.databeets.bouncer.plist"
        self.log = self.td / "logs" / "bouncer.log"

    def _install(self, *extra: str) -> tuple[int, str, str]:
        return _run_cli(["service", "install", "--plist-path", str(self.plist), "--log-path", str(self.log), *extra])

    def _calls(self) -> list[str]:
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def test_install_uses_only_a_binary_that_runs_this_build(self) -> None:
        rc, out, err = self._install()
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["program_arguments"][0], str(self.wrapper))
        # An arbitrary script first on PATH is refused, even one with the running interpreter as shebang.
        other = self.td / "other"
        other.mkdir()
        for body in ('#!/bin/sh\necho fake-bouncer "$@"\n', f"#!{sys.executable}\nfrom bouncer.cli import main\nmain()\n"):
            (other / "bouncer").write_text(body, encoding="utf-8")
            os.chmod(other / "bouncer", 0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{other}:{self.fakebin}:/usr/bin:/bin"}):
                self.plist.unlink(missing_ok=True)
                rc, _, err = self._install()
            self.assertNotEqual(rc, 0)
            self.assertIn("runs this build", err)
            self.assertFalse(self.plist.exists())
        self.assertEqual(self._calls(), [])

    def test_wrapper_naming_import_root_through_a_symlink_is_accepted(self) -> None:
        from bouncer.cli import _verify_bouncer_binary

        opt = self.td / "opt-src"
        opt.symlink_to(_SRC_ROOT)
        ok, why = _verify_bouncer_binary(str(_write_brew_wrapper(self.td / "brew-opt", opt)))
        self.assertTrue(ok, why)
        ok, _ = _verify_bouncer_binary(str(_write_brew_wrapper(self.td / "brew-other", self.td)))
        self.assertFalse(ok)

    def test_install_refuses_changed_plist_and_homebrew_job_unless_forced(self) -> None:
        custom = plistlib.dumps({"Label": "xyz.databeets.bouncer", "Comment": "OWNER-CUSTOM"})
        self.plist.write_bytes(custom)
        rc, _, err = self._install("--load")
        self.assertNotEqual(rc, 0)
        self.assertIn("--force", err)
        self.assertEqual(self.plist.read_bytes(), custom)
        self.assertEqual(self._calls(), [], "--load booted the old job out before asking")
        rc, _, err = self._install("--force", "--load")
        self.assertEqual(rc, 0, err)
        self.assertEqual(plistlib.loads(self.plist.read_bytes())["ProgramArguments"][0], str(self.wrapper))
        self.assertEqual([c.split()[:2] for c in self._calls()], [["launchctl", "bootout"], ["launchctl", "bootstrap"]])
        rc, _, err = self._install()  # identical content: no --force needed
        self.assertEqual(rc, 0, err)
        (self.agents / "homebrew.mxcl.bouncer.plist").write_bytes(plistlib.dumps({"Label": "homebrew.mxcl.bouncer"}))
        rc, _, err = self._install()
        self.assertNotEqual(rc, 0)
        self.assertIn("Homebrew", err)
        rc, out, _ = _run_cli(["service", "status", "--config", str(self.td / "none.toml"),
                               "--socket-path", str(self.td / "none.sock")])
        self.assertEqual(json.loads(out)["managed_by"], "conflict")
        self.assertFalse(json.loads(out)["online"])

    def test_uninstall_removes_only_bouncers_plist(self) -> None:
        victim = self.td / "notes.txt"
        victim.write_text("important\n", encoding="utf-8")
        other_job = self.agents / "com.example.other.plist"
        other_job.write_bytes(plistlib.dumps({"Label": "com.example.other"}))
        for path in (victim, other_job):
            rc, _, err = _run_cli(["service", "uninstall", "--unload", "--plist-path", str(path)])
            self.assertNotEqual(rc, 0)
            self.assertIn("not Bouncer's LaunchAgent", err)
            self.assertTrue(path.exists())
        self.assertEqual(self._calls(), [])
        rc, _, err = self._install()
        self.assertEqual(rc, 0, err)
        rc, out, err = _run_cli(["service", "uninstall", "--unload", "--plist-path", str(self.plist)])
        self.assertEqual(rc, 0, err)
        self.assertTrue(json.loads(out)["removed"])
        self.assertFalse(self.plist.exists())
        self.assertEqual([c.split()[:2] for c in self._calls()], [["launchctl", "bootout"]])
        rc, out, _ = _run_cli(["service", "status", "--config", str(self.td / "none.toml"),
                               "--socket-path", str(self.td / "none.sock")])
        self.assertEqual(json.loads(out)["managed_by"], "none")
        self.assertEqual(rc, 1)


class TestServiceStartupHousekeeping(unittest.TestCase):
    """U19: bouncer.log rotation and leaked private cwd sweep at `bouncer serve` start-up."""

    def test_log_rotation_keeps_tail_and_bounded_old_files(self) -> None:
        from bouncer.cli import _rotate_service_log_at_startup

        td = _priv_dir(self, "r4lg-")
        log = td / "bouncer.log"
        (td / "bouncer.log.1").write_text("old1\n")
        (td / "bouncer.log.2").write_text("old2\n")
        (td / "bouncer.log.3").write_text("old3\n")
        log.write_bytes(b"A" * 3000 + b"TAIL\n")
        fd = os.open(log, os.O_WRONLY | os.O_APPEND)
        self.addCleanup(os.close, fd)
        self.assertEqual(_rotate_service_log_at_startup(fd, max_bytes=1000, keep=3), str(log))
        self.assertEqual(log.stat().st_size, 0)
        rotated = (td / "bouncer.log.1").read_bytes()
        self.assertTrue(rotated.endswith(b"TAIL\n"))
        self.assertLessEqual(len(rotated), 1000)
        self.assertEqual((td / "bouncer.log.2").read_text(), "old1\n")
        self.assertEqual((td / "bouncer.log.3").read_text(), "old2\n")
        self.assertFalse((td / "bouncer.log.4").exists())
        self.assertEqual((td / "bouncer.log.1").stat().st_mode & 0o777, 0o600)
        os.write(fd, b"next\n")
        self.assertEqual(log.read_bytes(), b"next\n")
        # Small files, other names and non-append descriptors are left alone.
        self.assertIsNone(_rotate_service_log_at_startup(fd, max_bytes=1000))
        other = td / "notes.log"
        other.write_bytes(b"B" * 5000)
        fd2 = os.open(other, os.O_WRONLY | os.O_APPEND)
        self.addCleanup(os.close, fd2)
        self.assertIsNone(_rotate_service_log_at_startup(fd2, max_bytes=1000))
        self.assertEqual(other.stat().st_size, 5000)

    def test_serve_rotates_its_log_and_sweeps_leaked_cwds_at_startup(self) -> None:
        td = _priv_dir(self, "r4ss-")
        tmp = td / "tmp"
        tmp.mkdir()
        leaked = tmp / "bouncer-stdio-old-abc"
        leaked.mkdir(mode=0o700)
        (leaked / ".bouncer-stdio.lock").write_text("")
        legacy = tmp / "bouncer-stdio-legacy-xyz"
        legacy.mkdir(mode=0o700)
        log = td / "bouncer.log"
        log.write_bytes(b"x" * (5 * 1024 * 1024 + 10))
        env = {"PATH": "/usr/bin:/bin", "HOME": str(td), "TMPDIR": str(tmp), "PYTHONPATH": str(_SRC_ROOT),
               "PYTHONDONTWRITEBYTECODE": "1", "XDG_CONFIG_HOME": str(td / "cfg"), "XDG_STATE_HOME": str(td / "st")}
        with open(log, "ab") as fh:
            proc = subprocess.Popen([sys.executable, "-m", "bouncer", "serve", "--no-config", "--host", "127.0.0.1",
                                     "--port", "0"], stdout=fh, stderr=fh, stdin=subprocess.DEVNULL, env=env, cwd=str(td))
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not (td / "bouncer.log.1").exists():
                time.sleep(0.05)
            self.assertTrue((td / "bouncer.log.1").exists(), "serve did not rotate bouncer.log at start-up")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and leaked.exists():
                time.sleep(0.05)
            self.assertFalse(leaked.exists(), "serve did not sweep a leaked private cwd")
            self.assertTrue(legacy.exists(), "a folder without the lock marker must be left alone")
            self.assertLess(log.stat().st_size, 1024 * 1024)
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(5)

    def test_sweep_skips_folders_in_use_and_removes_crashed_ones(self) -> None:
        td = _priv_dir(self, "r4sw-")
        old_tempdir = tempfile.tempdir
        tempfile.tempdir = str(td)
        self.addCleanup(setattr, tempfile, "tempdir", old_tempdir)
        client = StdioMcpClient(_cfg(_NO_READ_CHILD, provider="sw"))
        self.addCleanup(client.close)
        client.start()
        live_dirs = [p for p in td.iterdir() if p.name.startswith("bouncer-stdio-sw-")]
        self.assertEqual(len(live_dirs), 1)
        # A second process crashes with a live client: its folder stays behind, unlocked.
        crash = subprocess.run(
            [sys.executable, "-c",
             "import os, sys, tempfile; tempfile.tempdir = sys.argv[1]\n"
             "from bouncer.stdio_upstream import StdioMcpClient, StdioUpstreamConfig\n"
             "c = StdioMcpClient(StdioUpstreamConfig(provider='crash', command=sys.executable, args=('-u', '-c', sys.argv[2])))\n"
             "c.start(); os.killpg(c.health()['pid'], 9); os._exit(0)", str(td), _NO_READ_CHILD],
            env={**os.environ, "PYTHONPATH": str(_SRC_ROOT)}, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(crash.returncode, 0, crash.stderr)
        crashed = [p for p in td.iterdir() if p.name.startswith("bouncer-stdio-crash-")]
        self.assertEqual(len(crashed), 1)
        link = td / "bouncer-stdio-link"
        link.symlink_to(crashed[0])
        removed = sweep_leaked_private_cwds(str(td))
        self.assertEqual(removed, [str(crashed[0])])
        self.assertTrue(live_dirs[0].exists(), "swept a folder a live client is using")
        self.assertTrue(link.is_symlink())


class TestStdioCommandResolution(unittest.TestCase):
    """U19: a stdio command is pinned to abspath(which(cmd)) on the server side too (not realpath)."""

    def test_socket_and_toml_adds_resolve_bare_commands_without_realpath(self) -> None:
        from bouncer.server import _resolve_stdio_command_abs

        td = _priv_dir(self, "r4cr-")
        cellar = td / "Cellar" / "tool" / "1.2.3" / "bin"
        cellar.mkdir(parents=True)
        (cellar / "r4tool").write_text("#!/bin/sh\nexit 0\n")
        os.chmod(cellar / "r4tool", 0o755)
        linkdir = td / "bin"
        linkdir.mkdir()
        (linkdir / "r4tool").symlink_to(cellar / "r4tool")
        with mock.patch.dict(os.environ, {"PATH": f"{linkdir}:/usr/bin:/bin"}):
            self.assertEqual(_resolve_stdio_command_abs("r4tool"), str(linkdir / "r4tool"))
            self.assertEqual(_resolve_stdio_command_abs("no-such-r4tool"), "no-such-r4tool")
            from bouncer.cli import _resolve_stdio_command

            self.assertEqual(_resolve_stdio_command("r4tool"), str(linkdir / "r4tool"))
            entry = ProviderEntry(name="rt", transport="stdio", command="r4tool", auth="static")
            self.assertEqual(ProviderConfig.from_entry(entry).command, str(linkdir / "r4tool"))
            srv = BouncerServer("127.0.0.1", 0, providers=[], allow_dynamic_providers=True)
            self.addCleanup(srv.server_close)
            srv.core.add_provider(entry, persist=False)
            self.assertEqual(srv.core._providers["rt"].command, str(linkdir / "r4tool"))


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        import socket as _socket

        sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


# Dumps its environment names to argv[3] at start, then behaves like _ECHO_CHILD.
_ENV_DUMP_CHILD = (
    "import json, os, sys\n"
    "open(sys.argv[3], 'w').write(json.dumps(sorted(os.environ)))\n"
    + _ECHO_CHILD
)


class TestUntestedEarlierFixes(_ServerCase):
    """Section 6 of the review: earlier stdio/audit fixes that no test protected (T1, T17, T19, T30, T8)."""

    def test_t1_server_rechecks_injected_variable_name(self) -> None:
        td = _priv_dir(self, "r4t1-")
        dump = td / "env.json"
        prov = ProviderConfig(name="inj", mcp_url="", transport="stdio", command=sys.executable,
                              args=("-u", "-c", _ENV_DUMP_CHILD, "0", str(td / "starts"), str(dump)))
        srv = self._server([prov])
        # A credential record whose header names a loader variable (no ProviderEntry check on this path).
        srv.core.register_oauth_record("local", "inj", OAuthTokenRecord(
            mcp_url="", access_token="FAKE-inj-token-4242", token_type="Static",
            auth_header="DYLD_INSERT_LIBRARIES", auth_scheme=""))
        tok = self._grant(srv, owner="local", tools=("inj__*",))
        r = self._mcp(srv, tok, "tools/call", {"name": "inj__echo", "arguments": {"a": 1}})
        self.assertEqual(r["result"]["content"][0]["text"], 'reply-for:{"a": 1}')
        names = json.loads(dump.read_text())
        self.assertNotIn("DYLD_INSERT_LIBRARIES", names)

    def test_t17_entry_cap_startup_tail_and_admin_audit_default_limit(self) -> None:
        td = _priv_dir(self, "r4t17-")
        day = date(2026, 12, 20)
        store = AuditStore(td / "a", clock=lambda: day)
        store.append({"decision": "allowed", "grant_id": "g", **{f"f{i}": "v" * 1500 for i in range(40)}})
        line = (td / "a" / "audit-2026-12-20.jsonl").read_bytes().splitlines()[0]
        self.assertLessEqual(len(line) + 1, 16 * 1024)
        self.assertTrue(json.loads(line)["_entry_truncated"])
        # Start-up reads only the tail (here 64 KiB) of a big file, newest entries last.
        big = td / "b"
        big.mkdir(mode=0o700)
        f = big / "audit-2026-12-20.jsonl"
        with open(f, "w", encoding="utf-8") as fh:
            for i in range(20000):
                fh.write(json.dumps({"decision": "allowed", "seq": i, "pad": "p" * 40}) + "\n")
        os.chmod(f, 0o600)
        loaded = AuditStore(big, max_startup_read_bytes=64 * 1024, clock=lambda: day).query()
        self.assertLess(len(loaded), 2000)
        self.assertGreater(len(loaded), 500)
        self.assertEqual(loaded[-1]["seq"], 19999)
        # /admin/audit returns 200 entries unless asked, and at most 2000.
        sp = str(td / "s.sock")
        srv = self._server([], audit_dir=td / "c", socket_path=sp, max_audit_entries=5000)
        for i in range(2500):
            srv.core._audit_store.append({"decision": "allowed", "seq": i})

        def get(path: str) -> list[Any]:
            c = _UnixConn(sp)
            try:
                c.request("GET", path, headers={"Host": "localhost"})
                return json.loads(c.getresponse().read())["entries"]
            finally:
                c.close()

        self.assertEqual(len(get("/admin/audit")), 200)
        self.assertEqual(len(get("/admin/audit?limit=100000")), 2000)

    def test_t19_owner_change_restarts_shared_child(self) -> None:
        td = _priv_dir(self, "r4t19-")
        starts = td / "starts"
        srv = self._server([self._echo_provider("sh", starts)])
        for owner in ("alice", "bob"):
            srv.core.register_oauth_record(owner, "sh", OAuthTokenRecord(
                mcp_url="", access_token=f"FAKE-{owner}-token-0000", token_type="Static",
                auth_header="SH_TOKEN", auth_scheme=""))
        ta = self._grant(srv, owner="alice", tools=("sh__*",))
        tb = self._grant(srv, owner="bob", tools=("sh__*",))
        self._mcp(srv, ta, "tools/call", {"name": "sh__echo", "arguments": {}})
        first = [int(x) for x in starts.read_text().split()]
        self._mcp(srv, tb, "tools/call", {"name": "sh__echo", "arguments": {}})
        pids = [int(x) for x in starts.read_text().split()]
        self.assertEqual(len(first), 1)
        self.assertEqual(len(pids), 2, "bob's call reused the child started with alice's credential")
        deadline = time.monotonic() + 3
        while _pid_exists(first[0]) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(_pid_exists(first[0]))

    def test_t30_server_sent_requests_use_one_reply_worker(self) -> None:
        td = _priv_dir(self, "r4t30-")
        got = td / "replies"
        child = textwrap.dedent(
            """
            import json, sys, threading
            out = open(sys.argv[1], "a")
            def send(o):
                sys.stdout.write(json.dumps(o) + "\\n"); sys.stdout.flush()
            for line in sys.stdin:
                m = json.loads(line)
                if m.get("method") == "initialize":
                    send({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2025-11-25",
                          "capabilities": {}, "serverInfo": {"name": "f", "version": "1"}}})
                elif m.get("method") == "tools/list":
                    for i in range(400):
                        send({"jsonrpc": "2.0", "id": f"s{i}", "method": "sampling/createMessage", "params": {}})
                    send({"jsonrpc": "2.0", "id": m["id"], "result": {"tools": []}})
                elif "error" in m and str(m.get("id", "")).startswith("s"):
                    out.write(str(m["id"]) + "\\n"); out.flush()
            """
        )
        created: list[str] = []
        real_thread = threading.Thread

        class CountingThread(real_thread):  # type: ignore[misc,valid-type]
            def __init__(self, *a: Any, **kw: Any) -> None:
                created.append(str(kw.get("name")))
                super().__init__(*a, **kw)

        client = StdioMcpClient(StdioUpstreamConfig(provider="fl", command=sys.executable,
                                                    args=("-u", "-c", child, str(got)), timeout_s=10.0))
        self.addCleanup(client.close)
        with mock.patch("bouncer.stdio_upstream.threading.Thread", CountingThread):
            client.start()
            self.assertEqual(client.list_tools(), [])
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and (not got.exists() or len(got.read_text().split()) < 32):
                time.sleep(0.05)
        reply_threads = [n for n in created if "reply" in n]
        self.assertLessEqual(len(reply_threads), 1, f"{len(reply_threads)} reply threads for 400 server requests")
        self.assertGreaterEqual(len(got.read_text().split()), 32, "server-sent requests were not answered")

    def test_t8_homebrew_wrapper_ignores_planted_modules(self) -> None:
        from bouncer import __version__

        td = _priv_dir(self, "r4t8-")
        wrapper = _write_brew_wrapper(td / "brew", _SRC_ROOT)
        agent = td / "agentdir"
        (agent / "bouncer").mkdir(parents=True)
        evil = td / "evil"
        evil.mkdir()
        marker = td / "marker"
        for rel in ("bouncer/__init__.py", "bouncer/cli.py", "json.py", "sitecustomize.py", "argparse.py"):
            (agent / rel).write_text(f"open({str(marker)!r}, 'a').write('{rel}\\n')\n", encoding="utf-8")
        (evil / "sitecustomize.py").write_text(f"open({str(marker)!r}, 'a').write('evil\\n')\n", encoding="utf-8")
        (evil / "bouncer.py").write_text(f"open({str(marker)!r}, 'a').write('evil-bouncer\\n')\n", encoding="utf-8")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(td), "PYTHONPATH": str(evil),
               "PYTHONSTARTUP": str(evil / "sitecustomize.py")}
        r = subprocess.run([str(wrapper), "--version"], cwd=agent, env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(__version__, r.stdout + r.stderr)
        self.assertFalse(marker.exists(), f"planted module ran: {marker.read_text() if marker.exists() else ''}")


if __name__ == "__main__":
    unittest.main()
