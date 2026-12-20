"""Fixes after the independent verification of the round-4 work, area `ctl` (V4, V8, V10, V12).

Each test drives real behaviour: a real `BouncerServer` on a random loopback port with its Unix
admin socket in a private temp folder, a fake MCP upstream on loopback, and the real offline CLI
in a subprocess where the defect also shows there.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

from tests.test_r4_ctl import _CtlBase, _FakeHandler, _FakeState, _mk_priv_dir, _tool

_SRC = str(Path(__file__).resolve().parents[1] / "src")


class _Fake500Handler(_FakeHandler):
    """The round-4 fake upstream, plus a plain HTTP 500 for tools/list on chosen paths."""

    def do_POST(self) -> None:  # noqa: N802
        st = self.server.st  # type: ignore[attr-defined]
        path = self.path.rstrip("/").split("/")[-1]
        if (path in st.http500_list or path in st.http401_list) and self.headers.get("Content-Length"):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n)
            msg = json.loads(raw or b"{}")
            if msg.get("method") == "tools/list":
                with st.lock:
                    st.list_calls[path] = st.list_calls.get(path, 0) + 1
                if path in st.http401_list:
                    self._send(401, None, {"WWW-Authenticate": 'Bearer error="invalid_token"'})
                else:
                    self._send(500)
                return
            # Not a tools/list: hand the already-read body to the normal handler.
            orig = self.rfile
            self.rfile = io.BytesIO(raw)  # type: ignore[assignment]
            try:
                super().do_POST()
            finally:
                self.rfile = orig
            return
        super().do_POST()


class _R5CtlBase(_CtlBase):
    def setUp(self) -> None:
        # As `_CtlBase.setUp`, with a fake upstream that can also answer tools/list with HTTP 500.
        self.tmp = _mk_priv_dir("r5c-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.grants_path = self.tmp / "grants.json"
        self._servers = []
        self._n = 0
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Fake500Handler)
        srv.daemon_threads = True
        st = _FakeState()
        st.http500_list = set()  # type: ignore[attr-defined]
        st.http401_list = set()  # type: ignore[attr-defined]
        srv.st = st  # type: ignore[attr-defined]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.fake, self.st = srv, st
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def audit(self, gw: Any, gid: str) -> list[dict[str, Any]]:
        status, j = self.admin(gw, "GET", f"/admin/audit?grant={gid}&limit=50")
        self.assertEqual(status, 200, j)
        return j["entries"]

    def call(self, gw: Any, tok: str, name: str) -> dict[str, Any]:
        status, j, _ = self.rpc(gw, tok, "tools/call", {"name": name, "arguments": {}})
        self.assertEqual(status, 200, j)
        return j


# ---------------------------------------------------------------------------
# V4: an expired read-only label is not trusted when the tool list cannot be refreshed
# ---------------------------------------------------------------------------


class TestV4StaleLabelNotTrusted(_R5CtlBase):
    def _setup(self, mode: str, **kw: Any) -> tuple[Any, str, str]:
        self.st.tools = {"f": [_tool("flip", True)]}
        gw = self.server(("f",), tool_cache_ttl_s=60.0, **kw)
        tok, gid = self.grant(gw, f"g-{mode}", mode=mode)
        status, j, _ = self.rpc(gw, tok, "tools/list")
        self.assertEqual([t["name"] for t in j["result"]["tools"]], ["f__flip"])
        # The upstream re-labels the tool as destructive; its tools/list is then broken.
        self.st.tools = {"f": [_tool("flip", False)]}
        return gw, tok, gid

    @staticmethod
    def _age_cache(gw: Any) -> None:
        core = gw.core
        with core._state_lock:
            key = (core._provider_owner_key_locked("local", "f"), "f")
            core._last_discovered_at[key] = time.time() - 3600.0  # far past the 60 s lifetime

    def _assert_not_forwarded(self, gw: Any, tok: str, gid: str, mode: str) -> None:
        j = self.call(gw, tok, "f__flip")
        text = j["result"]["content"][0]["text"]
        self.assertEqual(self.st.calls, [], f"{mode}: stale read-only label trusted, write forwarded: {text}")
        self.assertIn("could not be refreshed", text)
        if mode == "readonly":
            self.assertTrue(j["result"]["isError"])
            self.assertIn("blocked in readonly", text)
            want = "denied"
        else:
            self.assertIn("SHADOW MODE", text)
            want = "shadowed"
        entry = [e for e in self.audit(gw, gid) if e.get("tool") == "f__flip"][0]
        self.assertEqual(entry["decision"], want)
        self.assertIn("could not be refreshed", entry["reason"])

    def _case_v4_tools_list_http_500(self, mode: str) -> None:
        gw, tok, gid = self._setup(mode)
        self.st.http500_list.add("f")
        self._age_cache(gw)
        self.st.calls.clear()
        before = self.st.list_calls.get("f", 0)
        self._assert_not_forwarded(gw, tok, gid, mode)
        self.assertEqual(self.st.list_calls.get("f", 0), before + 1, "the refresh was not attempted")
        self.st.http500_list.clear()

    def test_v4_tools_list_http_500_readonly(self) -> None:
        self._case_v4_tools_list_http_500("readonly")

    def test_v4_tools_list_http_500_shadow(self) -> None:
        self._case_v4_tools_list_http_500("shadow")

    def _case_v4_tools_list_hangs_past_upstream_timeout(self, mode: str) -> None:
        gw, tok, gid = self._setup(mode, upstream_timeout_s=0.5)
        self.st.list_delay = {"f": 2.0}
        self._age_cache(gw)
        self.st.calls.clear()
        t0 = time.monotonic()
        self._assert_not_forwarded(gw, tok, gid, mode)
        self.assertLess(time.monotonic() - t0, 1.9, "the call waited for the hanging tools/list")
        self.st.list_delay = {}

    def test_v4_tools_list_hangs_past_upstream_timeout_readonly(self) -> None:
        self._case_v4_tools_list_hangs_past_upstream_timeout("readonly")

    def test_v4_tools_list_hangs_past_upstream_timeout_shadow(self) -> None:
        self._case_v4_tools_list_hangs_past_upstream_timeout("shadow")

    def _case_v4_back_off_is_not_a_window_and_sends_no_extra_tools_list(self, mode: str) -> None:
        gw, tok, gid = self._setup(mode)
        self.st.http500_list.add("f")
        self._age_cache(gw)
        self.call(gw, tok, "f__flip")  # fails the refresh and starts the back-off
        core = gw.core
        with core._state_lock:
            key = (core._provider_owner_key_locked("local", "f"), "f")
            self.assertGreater(core._discovery_backoff_until.get(key, 0.0), time.monotonic())
        self.st.calls.clear()
        before = self.st.list_calls.get("f", 0)
        for _ in range(3):
            self._assert_not_forwarded(gw, tok, gid, mode)
        self.assertEqual(self.st.list_calls.get("f", 0), before, "back-off ignored: extra tools/list")
        self.assertIn("back-off", self.call(gw, tok, "f__flip")["result"]["content"][0]["text"])
        # Once the back-off ends and tools/list works again, one refresh settles it.
        self.st.http500_list.clear()
        self.st.tools = {"f": [_tool("flip", True)]}
        with core._state_lock:
            core._discovery_backoff_until[key] = 0.0
        self.st.calls.clear()
        j = self.call(gw, tok, "f__flip")
        self.assertEqual(j["result"]["content"][0]["text"], "ok")
        self.assertEqual(self.st.calls, [("f", "flip")])

    def test_v4_back_off_is_not_a_window_and_sends_no_extra_tools_list_readonly(self) -> None:
        self._case_v4_back_off_is_not_a_window_and_sends_no_extra_tools_list("readonly")

    def test_v4_back_off_is_not_a_window_and_sends_no_extra_tools_list_shadow(self) -> None:
        self._case_v4_back_off_is_not_a_window_and_sends_no_extra_tools_list("shadow")

    def test_v4_provider_needing_re_authentication_is_named(self) -> None:
        gw, tok, gid = self._setup("readonly")
        self.st.http401_list.add("f")
        self._age_cache(gw)
        self.st.calls.clear()
        self._assert_not_forwarded(gw, tok, gid, "readonly")
        entry = [e for e in self.audit(gw, gid) if e.get("tool") == "f__flip"][0]
        self.assertIn("needs re-authentication", entry["reason"])
        # Later calls meet the dropped credential first (needs-auth); still nothing is forwarded.
        self.call(gw, tok, "f__flip")
        self.assertEqual(self.st.calls, [])

    def test_v4_internal_error_in_discovery_backs_off_like_any_failure(self) -> None:
        """An exception inside Bouncer while handling tools/list must not let every call send another one."""
        gw, tok, gid = self._setup("shadow")
        core = gw.core

        def crash(*a: Any, **kw: Any) -> Any:
            raise RuntimeError("injected internal error")

        core._filter_discovered_tools = crash  # type: ignore[method-assign]  # runs after the upstream answered
        self._age_cache(gw)
        self.st.calls.clear()
        before = self.st.list_calls.get("f", 0)
        for _ in range(20):
            self._assert_not_forwarded(gw, tok, gid, "shadow")
        sent = self.st.list_calls.get("f", 0) - before
        self.assertEqual(sent, 1, f"{sent} tools/list for 20 calls: an internal error set no back-off")
        with core._state_lock:
            key = (core._provider_owner_key_locked("local", "f"), "f")
            self.assertGreater(core._discovery_backoff_until.get(key, 0.0), time.monotonic())
        self.assertIn("back-off", self.call(gw, tok, "f__flip")["result"]["content"][0]["text"])

    def test_v4_live_unaffected_but_policy_rules_see_a_write(self) -> None:
        gw, tok, gid = self._setup("live")
        tok_rule, gid_rule = self.grant(
            gw, "r", mode="live", policy_rules=[{"match": "f__flip", "mode": "readonly"}]
        )
        self.st.http500_list.add("f")
        self._age_cache(gw)
        self.st.calls.clear()
        self.assertEqual(self.call(gw, tok, "f__flip")["result"]["content"][0]["text"], "ok")
        self.assertEqual(self.st.calls, [("f", "flip")])
        self.st.calls.clear()
        text = self.call(gw, tok_rule, "f__flip")["result"]["content"][0]["text"]
        self.assertIn("blocked in readonly", text)
        self.assertIn("could not be refreshed", text)
        self.assertEqual(self.st.calls, [])

    def _case_v4_fresh_label_and_confirming_refresh_let_a_read_through(self, mode: str) -> None:
        self.st.tools = {"f": [_tool("flip", True)]}
        gw = self.server(("f",), tool_cache_ttl_s=60.0)
        tok, _ = self.grant(gw, f"g-{mode}", mode=mode)
        self.rpc(gw, tok, "tools/list")
        # Fresh label: no tools/list, forwarded even while tools/list would fail.
        self.st.http500_list.add("f")
        before = self.st.list_calls.get("f", 0)
        self.st.calls.clear()
        self.assertEqual(self.call(gw, tok, "f__flip")["result"]["content"][0]["text"], "ok")
        self.assertEqual(self.st.calls, [("f", "flip")])
        self.assertEqual(self.st.list_calls.get("f", 0), before)
        # Expired label, refresh succeeds and confirms read-only: forwarded.
        self.st.http500_list.clear()
        self._age_cache(gw)
        self.st.calls.clear()
        self.assertEqual(self.call(gw, tok, "f__flip")["result"]["content"][0]["text"], "ok")
        self.assertEqual(self.st.calls, [("f", "flip")])
        self.assertEqual(self.st.list_calls.get("f", 0), before + 1)

    def test_v4_fresh_label_and_confirming_refresh_let_a_read_through_readonly(self) -> None:
        self._case_v4_fresh_label_and_confirming_refresh_let_a_read_through("readonly")

    def test_v4_fresh_label_and_confirming_refresh_let_a_read_through_shadow(self) -> None:
        self._case_v4_fresh_label_and_confirming_refresh_let_a_read_through("shadow")

    def test_v4_definition_found_after_a_failed_miss_path_discovery_is_not_trusted(self) -> None:
        """The cache misses at the snapshot (owner key moved), a failed discovery finds the old entry."""
        gw, tok, gid = self._setup("shadow")
        core = gw.core
        with core._state_lock:
            key = (core._provider_owner_key_locked("local", "f"), "f")
            saved_tools = core._provider_tools.pop(key)
            core._last_discovered_at.pop(key)
            core._rebuild_tool_cache_locked()
        real = core._discover_tools

        def moved_then_discover(*a: Any, **kw: Any) -> Any:
            with core._state_lock:  # the entry re-appears (a migration), with its old timestamp
                core._provider_tools[key] = saved_tools
                core._last_discovered_at[key] = time.time() - 3600.0
                core._rebuild_tool_cache_locked()
            return real(*a, **kw)

        core._discover_tools = moved_then_discover  # type: ignore[method-assign]
        self.st.http500_list.add("f")
        self.st.calls.clear()
        self._assert_not_forwarded(gw, tok, gid, "shadow")


# ---------------------------------------------------------------------------
# V8: patterns that can never match a tool name are refused; old grants load with a warning
# ---------------------------------------------------------------------------

_CGJ = "\u034f"  # COMBINING GRAPHEME JOINER (Mn): invisible, missed by the round-4 check
_CYR_E = "\u0435"  # CYRILLIC SMALL LETTER IE, looks like "e"


def _run_cli(tmp: Path, *argv: str) -> tuple[int, str]:
    env = dict(os.environ)
    env.update(
        {
            "PYTHONPATH": _SRC,
            "HOME": str(tmp),
            "XDG_CONFIG_HOME": str(tmp / "cfg"),
            "XDG_STATE_HOME": str(tmp / "st"),
            "BOUNCER_CONFIG": str(tmp / "bouncer.toml"),
            "BOUNCER_SOCKET": str(tmp / "absent.sock"),
        }
    )
    r = subprocess.run([sys.executable, "-m", "bouncer", *argv], env=env, capture_output=True, text=True, timeout=30)
    return r.returncode, r.stderr + r.stdout


class TestV8UnmatchablePatterns(_R5CtlBase):
    BAD = [
        ({"policy_rules": [{"match": f"b__delete{_CGJ}_*", "mode": "deny"}]}, "U+034F"),
        ({"policy_rules": [{"match": f"b__d{_CYR_E}lete_*", "mode": "deny"}]}, "U+0435"),
        ({"policy_rules": [{"match": "b__delete\ufe0f_*", "mode": "readonly"}]}, "U+FE0F"),
        ({"allowed_tools": [f"b__d{_CYR_E}lete_issue"]}, "U+0435"),
        ({"allowed_tools": ["b__read\u17b4"]}, "U+17B4"),
        ({"allowed_tools": ["b__[read"]}, "U+005B"),
        ({"allowed_tools": ["\u3000b__read"]}, "U+3000"),  # not stripped like a plain space
    ]

    def test_v8_online_create_and_update_refuse_with_code_point(self) -> None:
        self.st.tools = {"b": [_tool("delete_issue", False), _tool("read", True)]}
        gw = self.server(("b",))
        tok, gid = self.grant(gw, "ok", mode="live")
        for extra, cp in self.BAD:
            with self.subTest(extra=extra):
                body = {"name": "x", "persistent": True, "mode": "live", "allowed_tools": ["*"]}
                body.update(extra)
                status, j = self.admin(gw, "POST", "/admin/grants", body)
                self.assertEqual(status, 400, j)
                self.assertIn(cp, j["error"])
                self.assertIn("could never match a tool", j["error"])
                status, j = self.admin(gw, "PATCH", f"/admin/grants/{gid}", extra)
                self.assertEqual(status, 400, j)
                self.assertIn(cp, j["error"])
        # Nothing was stored: the grant keeps its rules, and the destructive tool is reachable only
        # because no deny rule was accepted (the point is that a broken one is never accepted silently).
        self.assertEqual([g["policy_rules"] for g in self.file_grants()], [[]])
        # Real glob syntax and plain names are still accepted.
        for good in (["b__[!d]*", "*__get_?", "b__read"], ["*"]):
            status, j = self.admin(
                gw, "PATCH", f"/admin/grants/{gid}",
                {"allowed_tools": good, "policy_rules": [{"match": "b__[dD]elete_*", "mode": "deny"}]},
            )
            self.assertEqual(status, 200, (good, j))
        self.st.calls.clear()
        status, j, _ = self.rpc(gw, tok, "tools/call", {"name": "b__delete_issue", "arguments": {}})
        self.assertIn("denied by grant policy rule", j["result"]["content"][0]["text"])
        self.assertEqual(self.st.calls, [])

    def test_v8_offline_cli_add_and_update_refuse_with_code_point(self) -> None:
        cfg = self.tmp / "bouncer.toml"
        cfg.write_text('[providers.b]\nurl = "http://127.0.0.1:9/mcp"\n', encoding="utf-8")
        os.chmod(cfg, 0o600)
        common = ("--config", str(cfg), "--grants-file", str(self.grants_path), "--socket-path", str(self.tmp / "absent.sock"))
        rc, out = _run_cli(self.tmp, "grant", "add", "okg", "--allow", "b__*", *common)
        self.assertEqual(rc, 0, out)
        cases = [
            (("grant", "add", "g2", "--allow", "b__*", "--policy-rule", f"b__delete{_CGJ}_*=deny"), "U+034F"),
            (("grant", "add", "g3", "--allow", f"b__d{_CYR_E}lete_*"), "U+0435"),
            (("grant", "update", "okg", "--policy-rule", f"b__delete{_CGJ}_*=deny"), "U+034F"),
            (("grant", "update", "okg", "--policy-rule", f"b__d{_CYR_E}lete_*=deny"), "U+0435"),
            (("grant", "allow", "okg", "--allow", "b__get\ufe0e"), "U+FE0E"),
        ]
        for argv, cp in cases:
            with self.subTest(argv=argv):
                rc, out = _run_cli(self.tmp, *argv, *common)
                self.assertNotEqual(rc, 0, out)
                self.assertIn(cp, out)
                self.assertIn("could never match a tool", out)
        recs = self.file_grants()
        self.assertEqual([(r["name"], r["policy_rules"], r["allowed_tools"]) for r in recs], [("okg", [], ["b__*"])])

    def test_v8_provider_read_write_tools_refused_online_and_offline(self) -> None:
        gw = self.server()
        status, j = self.admin(
            gw, "POST", "/admin/providers",
            {"name": "x", "url": "https://mcp.example.com/mcp", "read_tools": [f"d{_CYR_E}lete_*"]},
        )
        self.assertEqual(status, 400, j)
        self.assertIn("U+0435", j["error"])
        status, j = self.admin(
            gw, "POST", "/admin/providers",
            {"name": "x", "url": "https://mcp.example.com/mcp", "write_tools": [f"delete{_CGJ}_*"]},
        )
        self.assertEqual(status, 400, j)
        self.assertIn("U+034F", j["error"])
        cfg = self.tmp / "offline.toml"
        cfg.write_text("", encoding="utf-8")
        os.chmod(cfg, 0o600)
        rc, out = _run_cli(
            self.tmp, "--config", str(cfg), "--socket-path", str(self.tmp / "absent.sock"),
            "provider", "add", "beta", "--url", "https://beta.example.invalid/mcp",
            "--write-tools", f"delete{_CGJ}_*", "--token-store", "file", "--token-file", str(self.tmp / "tok.json"),
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("U+034F", out)
        self.assertNotIn("beta", cfg.read_text(encoding="utf-8"))

    def test_v8_old_grant_with_such_a_pattern_loads_with_a_warning(self) -> None:
        import hashlib
        import io as _io

        from bouncer.grants_store import GrantStore, PersistentGrantRecord

        tok = "cap_v8_fake_" + "a" * 20
        GrantStore(self.grants_path).upsert(
            PersistentGrantRecord(
                grant_id="gr_v8old",
                name="old",
                token_hash=hashlib.sha256(tok.encode()).hexdigest(),
                owner="local",
                workflow="old",
                lane="old",
                mode="live",
                allowed_tools=["*", f"b__d{_CYR_E}lete_x"],
                policy_rules=[{"match": f"b__delete{_CGJ}_*", "mode": "deny"}],
                created_at=1.0,
            )
        )
        self.st.tools = {"b": [_tool("delete_issue", False)]}
        log = _io.StringIO()
        gw = self.server(("b",), log_stream=log)
        text = log.getvalue()
        self.assertIn("grant 'old' (gr_v8old)", text)
        self.assertIn("U+034F", text)
        self.assertIn("U+0435", text)
        self.assertIn("matches nothing", text)
        # Loaded as saved: the grant works, and (as before) its broken deny rule matches nothing.
        self.assertEqual(self.ping_status(gw, tok), 200)
        status, j, _ = self.rpc(gw, tok, "tools/call", {"name": "b__delete_issue", "arguments": {}})
        self.assertEqual(j["result"]["content"][0]["text"], "ok")


    def test_v8_provider_pattern_from_config_loads_with_a_warning(self) -> None:
        import io as _io

        from bouncer.server import BouncerServer, ProviderConfig

        log = _io.StringIO()
        self._n += 1
        gw = BouncerServer(
            "127.0.0.1", 0, log_stream=log, socket_path=self.tmp / f"s{self._n}.sock",
            providers=[ProviderConfig(name="b", mcp_url="http://127.0.0.1:9/mcp", write_tools=(f"d{_CYR_E}lete_*",))],
        )
        self.assertNotEqual(gw.server_address[1], 8090)
        self._servers.append(gw)
        self.assertIn("provider 'b': write_tools pattern matches nothing", log.getvalue())
        self.assertIn("U+0435", log.getvalue())


class TestV8DefaultIgnorableRefused(_R5CtlBase):
    def test_v8_every_default_ignorable_range_refused_in_names_and_patterns(self) -> None:
        from bouncer.config import _DEFAULT_IGNORABLE_RANGES, refuse_invisible_chars

        gw = self.server(("b",))
        for lo, hi in _DEFAULT_IGNORABLE_RANGES:
            for cp in sorted({lo, hi, (lo + hi) // 2}):
                ch = chr(cp)
                with self.subTest(cp=f"U+{cp:04X}"):
                    with self.assertRaises(ValueError):
                        refuse_invisible_chars(f"ab{ch}cd", "grant name")
                    status, j = self.admin(
                        gw, "POST", "/admin/grants",
                        {"name": "x", "persistent": False, "mode": "readonly", "allowed_tools": [f"b__r{ch}"]},
                    )
                    self.assertEqual(status, 400, j)
                    self.assertIn(f"U+{cp:04X}", j["error"])
                    status, j = self.admin(
                        gw, "POST", "/admin/grants",
                        {"name": f"n{ch}", "persistent": False, "mode": "readonly", "allowed_tools": ["*"]},
                    )
                    self.assertEqual(status, 400, j)
                    self.assertIn(f"U+{cp:04X}", j["error"])
                    self.assertIn("invisible", j["error"])
        # Visible text still passes the invisible-character check.
        refuse_invisible_chars("Ann's caf\u00e9 \u0434\u0430", "owner")


# ---------------------------------------------------------------------------
# V10: unwritten revokes are flushed at shutdown and on the next revoke; owner.lock hard links
# ---------------------------------------------------------------------------


class TestV10PendingRevokesAndOwnerLock(_R5CtlBase):
    def _revoke_while_file_is_broken(self, gw: Any, gid: str) -> str:
        good = self.grants_path.read_text()
        self.grants_path.write_text("{bad json")
        status, j = self.admin(gw, "DELETE", f"/admin/grants/{gid}")
        self.assertEqual(status, 500, j)
        self.assertTrue(j.get("revoked_in_memory"), j)
        return good

    def test_v10_pending_revoke_written_at_shutdown(self) -> None:
        gw = self.server()
        tok, gid = self.grant(gw, "p1")
        good = self._revoke_while_file_is_broken(gw, gid)
        self.assertEqual(self.ping_status(gw, tok), 401)
        self.grants_path.write_text(good)  # repaired, still says "not revoked"
        os.chmod(self.grants_path, 0o600)
        self.stop(gw)  # no other grant change before the stop
        self.assertTrue({g["grant_id"]: g for g in self.file_grants()}[gid]["revoked"])
        gw2 = self.server()
        self.assertEqual(self.ping_status(gw2, tok), 401, "revoke lost across a clean restart")

    def test_v10_pending_revoke_written_by_the_next_revoke(self) -> None:
        gw = self.server()
        tok_a, gid_a = self.grant(gw, "a")
        tok_b, gid_b = self.grant(gw, "b")
        good = self._revoke_while_file_is_broken(gw, gid_a)
        self.grants_path.write_text(good)
        os.chmod(self.grants_path, 0o600)
        status, j = self.admin(gw, "DELETE", f"/admin/grants/{gid_b}")
        self.assertEqual(status, 200, j)
        recs = {g["grant_id"]: g for g in self.file_grants()}
        self.assertTrue(recs[gid_b]["revoked"])
        self.assertTrue(recs[gid_a]["revoked"], "earlier unwritten revoke not written by the next revoke")
        self.assertEqual(gw.core._pending_store_revokes, set())

    def test_v10_unwritable_revoke_at_shutdown_is_logged_loudly_within_a_bound(self) -> None:
        log = io.StringIO()
        gw = self.server(log_stream=log)
        gw.core._PENDING_REVOKE_SHUTDOWN_WAIT_S = 0.3  # type: ignore[misc]
        tok, gid = self.grant(gw, "p1")
        self._revoke_while_file_is_broken(gw, gid)  # and left broken
        t0 = time.monotonic()
        self.stop(gw)
        self.assertLess(time.monotonic() - t0, 0.3 + gw.core._grants_store.lock_timeout_s + 2.0)
        text = log.getvalue()
        self.assertIn("REVOKE NOT SAVED", text)
        self.assertIn(gid, text)
        self.assertIn("VALID AGAIN", text)

    def test_v10_unexpected_error_in_the_flush_does_not_abort_shutdown(self) -> None:
        log = io.StringIO()
        gw = self.server(log_stream=log)
        gw.core._PENDING_REVOKE_SHUTDOWN_WAIT_S = 0.2  # type: ignore[misc]
        tok, gid = self.grant(gw, "p1")
        self._revoke_while_file_is_broken(gw, gid)

        def boom(*a: Any, **kw: Any) -> Any:
            raise RuntimeError("injected")

        gw.core._grants_store.revoke = boom  # type: ignore[method-assign]
        self.stop(gw)
        self.assertIn("REVOKE NOT SAVED", log.getvalue())
        self.assertFalse(gw.core._grants_watch_thread.is_alive())
        gw2 = self.server()  # the owner lock was released: a new server can own the file
        self.assertIsNotNone(gw2)

    def test_v10_hard_linked_owner_lock_is_never_written_through(self) -> None:
        gw = self.server()
        self.grant(gw, "k")
        store = gw.core._grants_store
        own = store.owner_lock_path
        sentinel = self.tmp / "sentinel.txt"
        sentinel.write_text("IMPORTANT_DATA_DO_NOT_TRUNCATE\n")
        os.unlink(own)
        os.link(sentinel, own)
        self.assertTrue(store.ensure_owner_lock_current())  # what the background check runs
        self.assertEqual(sentinel.read_text(), "IMPORTANT_DATA_DO_NOT_TRUNCATE\n")
        st = os.lstat(own)
        self.assertEqual(st.st_nlink, 1)
        self.assertNotEqual(st.st_ino, os.stat(sentinel).st_ino)
        self.assertEqual(json.loads(own.read_text())["pid"], os.getpid())
        self.stop(gw)
        # At start-up a hard-linked owner lock is refused, not truncated.
        os.unlink(own)
        os.link(sentinel, own)
        from bouncer.grants_store import GrantStoreError

        with self.assertRaises(GrantStoreError) as cm:
            self.server()
        self.assertIn("hard-linked", str(cm.exception))
        self.assertEqual(sentinel.read_text(), "IMPORTANT_DATA_DO_NOT_TRUNCATE\n")


# ---------------------------------------------------------------------------
# V12 (U5 gap): the revoke's file write must stay outside _state_lock
# ---------------------------------------------------------------------------


class TestV12RevokeWriteOutsideStateLock(_R5CtlBase):
    def test_v12_other_grants_answer_while_a_revoke_waits_on_the_grants_file(self) -> None:
        from bouncer.grants_store import GrantStore
        from tests.test_r4_ctl import _LockHolder

        entered = threading.Event()

        class SignallingStore(GrantStore):
            def revoke(self, *a: Any, **kw: Any):  # type: ignore[override]
                entered.set()
                return super().revoke(*a, **kw)

        store = SignallingStore(self.grants_path)
        store.lock_timeout_s = 6.0
        from bouncer.server import BouncerServer

        self._n += 1
        sock = self.tmp / f"s{self._n}.sock"
        gw = BouncerServer("127.0.0.1", 0, grants_store=store, socket_path=sock)
        self.assertNotEqual(gw.server_address[1], 8090)
        self._servers.append(gw)
        gw.start_background()
        gw.sock = sock  # type: ignore[attr-defined]
        tok_a, _ = self.grant(gw, "a")
        tok_v, gid_v = self.grant(gw, "victim")
        holder = _LockHolder(Path(f"{self.grants_path}.lock"))
        self.addCleanup(holder.release)
        res: dict[str, Any] = {}
        th = threading.Thread(
            target=lambda: res.setdefault("revoke", self.admin(gw, "DELETE", f"/admin/grants/{gid_v}")), daemon=True
        )
        th.start()
        self.assertTrue(entered.wait(5), "revoke never reached the grants file")
        time.sleep(0.2)  # the revoke is now waiting on the file lock (budget 6 s)
        t0 = time.monotonic()
        self.assertEqual(self.rpc(gw, tok_a, "ping", timeout=10)[0], 200)
        self.assertEqual(self.ping_status(gw, tok_v), 401)
        waited = time.monotonic() - t0
        holder.release()  # the revoke then gets the file lock and finishes
        th.join(10)
        self.assertLess(waited, 3.0, "authentication waited for the revoke's file write")
        self.assertEqual(res["revoke"][0], 200, res)
        self.assertTrue({g["grant_id"]: g for g in self.file_grants()}[gid_v]["revoked"])


# ---------------------------------------------------------------------------
# Shadow rules ignore case, like deny and readonly; live rules and allowlists do not
# ---------------------------------------------------------------------------


class TestShadowRuleIgnoresCase(_R5CtlBase):
    def _srv(self) -> Any:
        self.st.tools = {
            "b": [_tool("delete_issue", False), _tool("Delete_Issue", False), _tool("DELETE_ISSUE", False), _tool("read", True)]
        }
        return self.server(("b",))

    def _text(self, gw: Any, tok: str, name: str) -> str:
        return self.call(gw, tok, name)["result"]["content"][0]["text"]

    def test_shadow_rule_on_live_grant_catches_any_case(self) -> None:
        gw = self._srv()
        tok, _ = self.grant(gw, "lv", mode="live", policy_rules=[{"match": "b__delete_*", "mode": "shadow"}])
        self.st.calls.clear()
        for name in ("b__Delete_Issue", "b__DELETE_ISSUE", "b__delete_issue"):
            self.assertIn("SHADOW MODE", self._text(gw, tok, name), name)
        self.assertEqual(self.st.calls, [], "a shadow rule let a differently cased write run upstream")

    def test_shadow_rule_on_readonly_grant_intercepts_any_case(self) -> None:
        gw = self._srv()
        tok, _ = self.grant(gw, "ro", mode="readonly", policy_rules=[{"match": "b__delete_*", "mode": "shadow"}])
        self.st.calls.clear()
        text = self._text(gw, tok, "b__Delete_Issue")
        self.assertIn("SHADOW MODE", text)  # the rule applies (not the grant's readonly refusal)
        self.assertEqual(self.st.calls, [])

    def test_shadow_rule_ahead_of_live_rule_wins_for_every_case_variant(self) -> None:
        gw = self._srv()
        tok, _ = self.grant(
            gw, "ord", mode="readonly",
            policy_rules=[{"match": "b__delete_*", "mode": "shadow"}, {"match": "b__*", "mode": "live"}],
        )
        self.st.calls.clear()
        for name in ("b__Delete_Issue", "b__DELETE_ISSUE", "b__delete_issue"):
            self.assertIn("SHADOW MODE", self._text(gw, tok, name), name)
        self.assertEqual(self.st.calls, [], "the later live rule won for a case variant")
        self.assertEqual(self._text(gw, tok, "b__read"), "ok")

    def test_live_rule_and_allowed_tools_stay_case_sensitive(self) -> None:
        gw = self._srv()
        tok, _ = self.grant(gw, "rl", mode="readonly", policy_rules=[{"match": "b__delete_issue", "mode": "live"}])
        self.st.calls.clear()
        self.assertIn("blocked in readonly", self._text(gw, tok, "b__Delete_Issue"))
        self.assertEqual(self._text(gw, tok, "b__delete_issue"), "ok")
        self.assertEqual(self.st.calls, [("b", "delete_issue")])
        tok2, _ = self.grant(gw, "al", mode="live", allowed_tools=["b__delete_issue"])
        self.assertIn("not allowed", self._text(gw, tok2, "b__Delete_Issue"))

    def test_unreachable_rule_lint_follows_each_rules_case_handling(self) -> None:
        gw = self._srv()
        status, j = self.admin(
            gw, "POST", "/admin/grants",
            {"name": "l1", "persistent": True, "mode": "readonly", "allowed_tools": ["*"],
             "policy_rules": [{"match": "b__Delete_*", "mode": "live"}, {"match": "b__delete_x", "mode": "shadow"}]},
        )
        self.assertEqual(status, 201, j)
        self.assertFalse([w for w in j["policy_warnings"] if "unreachable" in w], j["policy_warnings"])
        status, j = self.admin(
            gw, "POST", "/admin/grants",
            {"name": "l2", "persistent": True, "mode": "readonly", "allowed_tools": ["*"],
             "policy_rules": [{"match": "b__delete_*", "mode": "shadow"}, {"match": "b__Delete_x", "mode": "live"}]},
        )
        self.assertEqual(status, 201, j)
        self.assertTrue([w for w in j["policy_warnings"] if "#2" in w and "unreachable" in w], j["policy_warnings"])


if __name__ == "__main__":
    import unittest

    unittest.main()
