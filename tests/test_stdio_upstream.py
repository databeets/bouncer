"""Unit tests for the supervised stdio MCP upstream transport (bouncer.stdio_upstream)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from typing import Any

import bouncer

from bouncer.stdio_upstream import (
    StdioMcpClient,
    StdioTransportError,
    StdioUpstreamConfig,
)

# ---------------------------------------------------------------------------
# Inline mock stdio MCP server scripts executed via `sys.executable -u -c ...`
# ---------------------------------------------------------------------------

_MOCK_FULL_SERVER = textwrap.dedent(
    """
    import json, os, sys, threading, time

    state = {
        "initialized_request": None,
        "got_initialized_notif": False,
        "notifications_received": [],
    }
    write_lock = threading.Lock()

    def send(obj):
        line = json.dumps(obj, separators=(",", ":")) + "\\n"
        with write_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def handle_msg(msg):
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if req_id is None:
            if method == "notifications/initialized":
                state["got_initialized_notif"] = True
            else:
                state["notifications_received"].append({"method": method, "params": params})
            return

        if method == "initialize":
            state["initialized_request"] = params
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-stdio", "version": "1.0.0"},
                },
            })
            return

        if method == "tools/list":
            pages = int(os.environ.get("MOCK_PAGES", "3"))
            cursor = params.get("cursor")
            page = int(cursor) if cursor is not None else 0
            tools = [
                {"name": f"tool_p{page}_a", "description": f"Page {page} A"},
                {"name": f"tool_p{page}_b", "description": f"Page {page} B"},
            ]
            result = {"tools": tools}
            if page + 1 < pages:
                result["nextCursor"] = str(page + 1)
            send({"jsonrpc": "2.0", "id": req_id, "result": result})
            return

        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}

            if name == "inspect_state":
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({
                            "initialized_request": state["initialized_request"],
                            "got_initialized_notif": state["got_initialized_notif"],
                            "notifications_received": state["notifications_received"],
                            "pid": os.getpid(),
                        })}],
                        "isError": False,
                    },
                })
                return

            if name == "delayed_echo":
                delay = float(args.get("delay_s", 0.0))
                tag = args.get("tag")
                if delay > 0:
                    time.sleep(delay)
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"echo:{tag}"}],
                        "tag": tag,
                        "isError": False,
                    },
                })
                return

            if name == "inspect_env":
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "argv": sys.argv,
                        "env": dict(os.environ),
                    },
                })
                return

            if name == "emit_stderr":
                lines = args.get("lines") or []
                for line in lines:
                    sys.stderr.write(line + "\\n")
                sys.stderr.flush()
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
                return

            if name == "progress_work":
                send({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"progressToken": "tok-1", "progress": 1, "total": 2},
                })
                send({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"progressToken": "tok-1", "progress": 2, "total": 2},
                })
                time.sleep(0.03)
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": "done"}]},
                })
                return

            if name == "crash_now":
                sys.stderr.write("fatal: crashing with secret=" + os.environ.get("API_SECRET", "") + "\\n")
                sys.stderr.flush()
                os._exit(42)

            if name == "oversized":
                size = int(args.get("size", 2048))
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"blob": "X" * size},
                })
                return

            if name == "slow_hang":
                time.sleep(float(args.get("sleep_s", 5.0)))
                send({"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}})
                return

            if name == "jsonrpc_error":
                send({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "bad argument"},
                })
                return

            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"unknown tool {name}"},
            })
            return

        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"unknown method {method}"},
        })

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        # Dispatch tools/call in worker threads so concurrent calls can reply out-of-order.
        if msg.get("method") == "tools/call":
            threading.Thread(target=handle_msg, args=(msg,), daemon=True).start()
        else:
            handle_msg(msg)
    """
)

_MOCK_SLOW_INIT_SERVER = textwrap.dedent(
    """
    import json, sys, time
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        if msg.get("method") == "initialize":
            time.sleep(0.5)
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"protocolVersion": "2025-11-25", "capabilities": {}},
            }) + "\\n")
            sys.stdout.flush()
    """
)

_MOCK_STUBBORN_SERVER = textwrap.dedent(
    """
    import json, signal, sys, time
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        if msg.get("method") == "initialize":
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"protocolVersion": "2025-11-25", "capabilities": {}},
            }) + "\\n")
            sys.stdout.flush()
    # Stay alive after stdin EOF to test SIGTERM -> SIGKILL escalation.
    time.sleep(30)
    """
)

_MOCK_CRASH_N_TIMES_SERVER = textwrap.dedent(
    """
    import json, os, sys
    counter_path = os.environ["CRASH_COUNTER_FILE"]
    crash_limit = int(os.environ.get("CRASH_LIMIT", "1"))
    with open(counter_path, "a+") as f:
        f.seek(0)
        count = len(f.read().splitlines())
        f.write("run\\n")
        f.flush()

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        msg = json.loads(raw)
        method = msg.get("method")
        req_id = msg.get("id")
        if req_id is None:
            continue
        if method == "initialize":
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"protocolVersion": "2025-11-25", "capabilities": {}},
            }) + "\\n")
            sys.stdout.flush()
        elif method == "tools/call":
            if count < crash_limit:
                os._exit(7)
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"run_index": count, "pid": os.getpid()},
            }) + "\\n")
            sys.stdout.flush()
    """
)


def _make_config(
    script: str,
    *,
    provider: str = "mock",
    env: dict[str, str] | None = None,
    timeout_s: float = 10.0,
    max_response_bytes: int = 4 * 1024 * 1024,
    protocol_version: str = "2025-11-25",
) -> StdioUpstreamConfig:
    return StdioUpstreamConfig(
        provider=provider,
        command=sys.executable,
        args=("-u", "-c", script),
        env=dict(env or {}),
        timeout_s=timeout_s,
        max_response_bytes=max_response_bytes,
        protocol_version=protocol_version,
    )


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class TestStdioUpstream(unittest.TestCase):
    def test_error_type_ergonomics(self) -> None:
        err = StdioTransportError("boom")
        self.assertIsInstance(err, RuntimeError)
        self.assertIsNone(err.status)
        self.assertEqual(err.detail, "boom")
        self.assertEqual(str(err), "boom")

        err_with_status = StdioTransportError("bad gateway", status=502)
        self.assertEqual(err_with_status.status, 502)
        self.assertEqual(err_with_status.detail, "bad gateway")

    def test_full_handshake_pagination_and_tool_call_roundtrip(self) -> None:
        cfg = _make_config(_MOCK_FULL_SERVER, env={"MOCK_PAGES": "3"})
        with StdioMcpClient(cfg) as client:
            # Lazy launch: not running before first call.
            pre = client.health()
            self.assertFalse(pre["running"])
            self.assertIsNone(pre["pid"])
            self.assertEqual(pre["restart_count"], 0)
            self.assertIsNone(pre["protocol_version"])

            tools = client.list_tools()
            self.assertEqual(
                [t["name"] for t in tools],
                [
                    "tool_p0_a",
                    "tool_p0_b",
                    "tool_p1_a",
                    "tool_p1_b",
                    "tool_p2_a",
                    "tool_p2_b",
                ],
            )

            h = client.health()
            self.assertTrue(h["running"])
            self.assertIsInstance(h["pid"], int)
            self.assertEqual(h["restart_count"], 0)
            self.assertIsNone(h["last_error"])
            self.assertEqual(h["protocol_version"], "2025-11-25")

            # Verify initialize payload and notifications/initialized were received.
            resp = client.call_tool("inspect_state", {})
            self.assertIn("result", resp)
            state_json = resp["result"]["content"][0]["text"]
            state = json.loads(state_json)
            self.assertTrue(state["got_initialized_notif"])
            init_req = state["initialized_request"]
            self.assertEqual(init_req["protocolVersion"], "2025-11-25")
            self.assertEqual(init_req["capabilities"], {})
            self.assertEqual(init_req["clientInfo"], {"name": "bouncer", "version": bouncer.__version__})

            # JSON-RPC error response is returned intact (not turned into transport error).
            err_resp = client.call_tool("jsonrpc_error", {})
            self.assertIn("error", err_resp)
            self.assertEqual(err_resp["error"]["code"], -32602)

    def test_list_tools_caps_pagination_at_ten_pages(self) -> None:
        cfg = _make_config(_MOCK_FULL_SERVER, env={"MOCK_PAGES": "15"})
        with StdioMcpClient(cfg) as client:
            tools = client.list_tools()
            # 10 pages * 2 tools/page = 20 tools (stops at 10 pages).
            self.assertEqual(len(tools), 20)
            self.assertEqual(tools[0]["name"], "tool_p0_a")
            self.assertEqual(tools[-1]["name"], "tool_p9_b")

    def test_concurrent_multiplexing_out_of_order_replies(self) -> None:
        cfg = _make_config(_MOCK_FULL_SERVER)
        with StdioMcpClient(cfg) as client:
            client.start()
            # Delays deliberately ordered slowest-first so replies return out-of-order.
            specs = [
                ("req-slow", 0.18),
                ("req-med-1", 0.10),
                ("req-fast-1", 0.01),
                ("req-med-2", 0.08),
                ("req-fast-2", 0.0),
                ("req-mid", 0.05),
            ]
            results: dict[str, Any] = {}
            errors: list[Exception] = []
            barrier = threading.Barrier(len(specs))

            def worker(tag: str, delay_s: float) -> None:
                try:
                    barrier.wait(timeout=5.0)
                    resp = client.call_tool(
                        "delayed_echo",
                        {"tag": tag, "delay_s": delay_s},
                        timeout_s=5.0,
                    )
                    results[tag] = resp
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [
                threading.Thread(target=worker, args=(tag, delay))
                for tag, delay in specs
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(errors, [])
            self.assertEqual(len(results), len(specs))
            for tag, _ in specs:
                self.assertEqual(results[tag]["result"]["tag"], tag)
                self.assertEqual(
                    results[tag]["result"]["content"][0]["text"],
                    f"echo:{tag}",
                )

    def test_secret_env_isolation_and_stderr_scrubbing(self) -> None:
        host_secret_key = "BOUNCER_TEST_UNRELATED_HOST_SECRET"
        prev_host_val = os.environ.get(host_secret_key)
        os.environ[host_secret_key] = "host-only-super-secret-999"
        try:
            long_secret = "ghp_TopSecretToken1234567890"
            short_secret = "s3cr7"
            cfg = _make_config(
                _MOCK_FULL_SERVER,
                env={"STATIC_NON_SECRET": "hello-static"},
            )
            with StdioMcpClient(cfg) as client:
                client.set_secrets(
                    {
                        "API_TOKEN": long_secret,
                        "SHORT_PIN_KEY": short_secret,
                    }
                )
                resp = client.call_tool("inspect_env", {})
                child_argv = resp["result"]["argv"]
                child_env = resp["result"]["env"]

                # Secrets arrive ONLY via child env, NEVER in argv.
                self.assertEqual(child_env.get("API_TOKEN"), long_secret)
                self.assertEqual(child_env.get("SHORT_PIN_KEY"), short_secret)
                self.assertEqual(child_env.get("STATIC_NON_SECRET"), "hello-static")
                for arg in child_argv:
                    self.assertNotIn(long_secret, arg)
                    self.assertNotIn(short_secret, arg)

                # Unrelated host env var is isolated and NOT leaked into child.
                self.assertNotIn(host_secret_key, child_env)

                # Emit >20 stderr lines containing secrets and verify bounded scrubbing.
                noisy_lines = [f"noise-{i} token={long_secret} pin={short_secret}" for i in range(30)]
                client.call_tool("emit_stderr", {"lines": noisy_lines})

                # Give stderr drain thread a brief moment to ingest all flushed lines.
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    tail = client.stderr_tail()
                    if tail and tail[-1].startswith("noise-29"):
                        break
                    time.sleep(0.01)

                tail = client.stderr_tail()
                self.assertLessEqual(len(tail), 20)
                self.assertGreater(len(tail), 0)
                joined = "\n".join(tail)
                self.assertLessEqual(len(joined.encode("utf-8")), 4096)
                self.assertNotIn(long_secret, joined)
                self.assertNotIn(short_secret, joined)
                self.assertIn("[REDACTED]", joined)
        finally:
            if prev_host_val is None:
                os.environ.pop(host_secret_key, None)
            else:
                os.environ[host_secret_key] = prev_host_val

    def test_notifications_callback_and_send_notification(self) -> None:
        received: list[dict[str, Any]] = []
        done_event = threading.Event()

        def on_notification(msg: dict[str, Any]) -> None:
            received.append(msg)
            if len(received) >= 2:
                done_event.set()

        cfg = _make_config(_MOCK_FULL_SERVER)
        with StdioMcpClient(cfg, notification_callback=on_notification) as client:
            resp = client.call_tool("progress_work", {})
            self.assertEqual(resp["result"]["content"][0]["text"], "done")
            self.assertTrue(done_event.wait(timeout=2.0))
            self.assertEqual(
                [m["method"] for m in received],
                ["notifications/progress", "notifications/progress"],
            )
            self.assertEqual(received[0]["params"]["progress"], 1)
            self.assertEqual(received[1]["params"]["progress"], 2)

            # Send client-to-server notifications/cancelled and verify child received it.
            client.send_notification(
                "notifications/cancelled",
                {"requestId": 999, "reason": "user cancelled"},
            )
            state_resp = client.call_tool("inspect_state", {})
            state = json.loads(state_resp["result"]["content"][0]["text"])
            self.assertIn(
                {
                    "method": "notifications/cancelled",
                    "params": {"requestId": 999, "reason": "user cancelled"},
                },
                state["notifications_received"],
            )

    def test_slow_notification_callback_does_not_block_request_replies(self) -> None:
        callback_started = threading.Event()
        release_callback = threading.Event()

        def blocking_cb(msg: dict[str, Any]) -> None:
            callback_started.set()
            release_callback.wait(timeout=5.0)

        cfg = _make_config(_MOCK_FULL_SERVER)
        with StdioMcpClient(cfg, notification_callback=blocking_cb) as client:
            t0 = time.monotonic()
            resp = client.call_tool("progress_work", {}, timeout_s=2.0)
            elapsed = time.monotonic() - t0
            self.assertEqual(resp["result"]["content"][0]["text"], "done")
            self.assertTrue(callback_started.wait(timeout=1.0))
            # Reply arrived even though notification callback is still blocked!
            self.assertLess(elapsed, 1.5)
            release_callback.set()

    def test_crash_wakes_waiter_and_restarts_with_backoff(self) -> None:
        secret = "sk-crash-secret-987654321"
        cfg = _make_config(_MOCK_FULL_SERVER)
        with StdioMcpClient(
            cfg,
            secret_env={"API_TOKEN": secret},
            base_backoff_s=0.08,
            max_backoff_s=0.5,
        ) as client:
            client.start()
            first_pid = client.health()["pid"]
            self.assertIsNotNone(first_pid)

            t_crash_start = time.monotonic()
            with self.assertRaises(StdioTransportError) as ctx:
                client.call_tool("crash_now", {}, timeout_s=5.0)
            crash_elapsed = time.monotonic() - t_crash_start
            self.assertIn("exited unexpectedly", ctx.exception.detail)
            # Woke immediately (well before 5s timeout).
            self.assertLess(crash_elapsed, 1.5)

            # Health reflects dead child and scrubbed last_error.
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline and client.health()["running"]:
                time.sleep(0.01)
            h_down = client.health()
            self.assertFalse(h_down["running"])
            self.assertIsNone(h_down["pid"])
            self.assertIsNotNone(h_down["last_error"])
            self.assertNotIn(secret, h_down["last_error"])

            # Next call applies backoff (~0.08s), restarts child, and succeeds.
            t_restart = time.monotonic()
            resp = client.call_tool("delayed_echo", {"tag": "after-restart"}, timeout_s=5.0)
            restart_elapsed = time.monotonic() - t_restart
            self.assertGreaterEqual(restart_elapsed, 0.05)
            self.assertEqual(resp["result"]["tag"], "after-restart")

            h_up = client.health()
            self.assertTrue(h_up["running"])
            self.assertEqual(h_up["restart_count"], 1)
            self.assertNotEqual(h_up["pid"], first_pid)
            self.assertFalse(_pid_exists(first_pid))

    def test_exponential_backoff_growth_and_healthy_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            counter_file = os.path.join(tmpdir, "runs.txt")
            cfg = _make_config(
                _MOCK_CRASH_N_TIMES_SERVER,
                env={
                    "CRASH_COUNTER_FILE": counter_file,
                    "CRASH_LIMIT": "2",
                },
            )
            with StdioMcpClient(
                cfg,
                base_backoff_s=0.05,
                max_backoff_s=0.5,
                healthy_reset_s=0.15,
            ) as client:
                # Crash #1 (backoff -> 0.05s)
                with self.assertRaises(StdioTransportError):
                    client.call_tool("go", {}, timeout_s=5.0)

                # Crash #2 (waits ~0.05s to launch, then crashes -> backoff -> 0.10s)
                t1 = time.monotonic()
                with self.assertRaises(StdioTransportError):
                    client.call_tool("go", {}, timeout_s=5.0)
                d1 = time.monotonic() - t1
                self.assertGreaterEqual(d1, 0.035)

                # Run #3 succeeds after ~0.10s backoff
                t2 = time.monotonic()
                resp = client.call_tool("go", {}, timeout_s=5.0)
                d2 = time.monotonic() - t2
                self.assertGreaterEqual(d2, 0.075)
                self.assertEqual(resp["result"]["run_index"], 2)
                self.assertEqual(client.health()["restart_count"], 2)

                # Wait >= healthy_reset_s (0.15s) so consecutive crash counter resets on next crash.
                time.sleep(0.18)
                pid = client.health()["pid"]
                self.assertIsNotNone(pid)
                os.kill(pid, 9)

                # Wait for exit detection then call again; backoff should reset back to base_backoff_s.
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline and client.health()["running"]:
                    time.sleep(0.01)
                self.assertEqual(client._consecutive_crashes, 1)
                resp2 = client.call_tool("go", {}, timeout_s=5.0)
                self.assertEqual(resp2["result"]["run_index"], 3)

    def test_concurrent_cold_start_spawns_single_child(self) -> None:
        cfg = _make_config(_MOCK_FULL_SERVER)
        with StdioMcpClient(cfg) as client:
            pids: list[int] = []
            errors: list[Exception] = []
            barrier = threading.Barrier(4)

            def worker() -> None:
                try:
                    barrier.wait(timeout=5.0)
                    resp = client.call_tool("inspect_state", {}, timeout_s=5.0)
                    data = json.loads(resp["result"]["content"][0]["text"])
                    pids.append(data["pid"])
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(errors, [])
            self.assertEqual(len(pids), 4)
            self.assertEqual(len(set(pids)), 1)
            self.assertEqual(client.health()["restart_count"], 0)

    def test_heavy_stderr_output_never_deadlocks_and_stays_bounded(self) -> None:
        cfg = _make_config(_MOCK_FULL_SERVER)
        with StdioMcpClient(cfg) as client:
            # 256 lines * ~600 bytes > 150 KB (well above typical 64 KB OS pipe buffer).
            lines = [f"burst-{i:04d}-" + ("z" * 600) for i in range(256)]
            resp = client.call_tool("emit_stderr", {"lines": lines}, timeout_s=5.0)
            self.assertTrue(resp["result"]["ok"])

            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                tail = client.stderr_tail()
                if tail and tail[-1].startswith("burst-0255-"):
                    break
                time.sleep(0.01)

            tail = client.stderr_tail()
            self.assertLessEqual(len(tail), 20)
            total_bytes = sum(len(line.encode("utf-8")) for line in tail)
            self.assertLessEqual(total_bytes, 4096)

    def test_total_call_timeout_and_oversized_response_rejection(self) -> None:
        # 1. Slow initialize exceeds total timeout_s.
        slow_cfg = _make_config(_MOCK_SLOW_INIT_SERVER, timeout_s=0.2)
        with StdioMcpClient(slow_cfg, base_backoff_s=0.01) as client:
            t0 = time.monotonic()
            with self.assertRaises(StdioTransportError) as ctx:
                client.request("tools/list", {}, timeout_s=0.15)
            elapsed = time.monotonic() - t0
            self.assertIn("timed out", ctx.exception.detail)
            self.assertLess(elapsed, 0.8)

        # 2. Slow tools/call exceeds timeout_s.
        cfg = _make_config(_MOCK_FULL_SERVER, max_response_bytes=512)
        with StdioMcpClient(cfg) as client:
            client.start()
            t0 = time.monotonic()
            with self.assertRaises(StdioTransportError) as ctx:
                client.call_tool("slow_hang", {"sleep_s": 5.0}, timeout_s=0.15)
            elapsed = time.monotonic() - t0
            self.assertIn("timed out", ctx.exception.detail)
            self.assertLess(elapsed, 0.8)

            # 3. Oversized line (> max_response_bytes=512) rejected with StdioTransportError.
            with self.assertRaises(StdioTransportError) as ctx2:
                client.call_tool("oversized", {"size": 4096}, timeout_s=2.0)
            self.assertIn("512 byte limit", ctx2.exception.detail)

            # Framing resynchronized: subsequent normal call still succeeds cleanly!
            ok = client.call_tool("delayed_echo", {"tag": "still-alive"}, timeout_s=2.0)
            self.assertEqual(ok["result"]["tag"], "still-alive")

    def test_clean_close_terminates_normal_and_stubborn_children_without_zombies(self) -> None:
        # Normal child exits cleanly on stdin close / SIGTERM.
        cfg = _make_config(_MOCK_FULL_SERVER)
        client = StdioMcpClient(cfg)
        client.start()
        pid = client.health()["pid"]
        self.assertIsNotNone(pid)
        self.assertTrue(_pid_exists(pid))

        client.close()
        self.assertFalse(_pid_exists(pid))
        h = client.health()
        self.assertFalse(h["running"])
        self.assertIsNone(h["pid"])

        # Idempotent second close and post-close calls fail cleanly.
        client.close()
        with self.assertRaises(StdioTransportError):
            client.request("tools/list")

        # Stubborn child ignores SIGTERM -> escalated to SIGKILL after shutdown_timeout_s.
        stubborn_cfg = _make_config(_MOCK_STUBBORN_SERVER)
        stubborn = StdioMcpClient(stubborn_cfg, shutdown_timeout_s=0.2)
        stubborn.start()
        stubborn_pid = stubborn.health()["pid"]
        self.assertIsNotNone(stubborn_pid)
        self.assertTrue(_pid_exists(stubborn_pid))

        t0 = time.monotonic()
        stubborn.close()
        elapsed = time.monotonic() - t0
        self.assertFalse(_pid_exists(stubborn_pid))
        self.assertLess(elapsed, 1.5)

        # Verify child is fully reaped (waitpid raises ChildProcessError, not zombie).
        with self.assertRaises(ChildProcessError):
            os.waitpid(stubborn_pid, os.WNOHANG)

    def test_missing_command_raises_transport_error(self) -> None:
        cfg = StdioUpstreamConfig(
            provider="missing",
            command="/nonexistent/bouncer-stdio-binary-xyz",
        )
        with StdioMcpClient(cfg, base_backoff_s=0.01) as client:
            with self.assertRaises(StdioTransportError) as ctx:
                client.start(timeout_s=2.0)
            self.assertIsNone(ctx.exception.status)
            self.assertIn("failed to start", ctx.exception.detail)
            self.assertFalse(client.health()["running"])
            self.assertIsNotNone(client.health()["last_error"])


if __name__ == "__main__":
    unittest.main()
