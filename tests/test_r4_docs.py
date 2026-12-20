"""Round-4 documents and structure fixes (U23 version source, U24 grant validation and packaging, U26 setsid sweep)."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import bouncer
from bouncer.grants_store import GrantStore
from bouncer.oauth import FileTokenStore
from bouncer.server import BouncerServer, ProviderConfig

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "src" / "bouncer"


def _priv_dir(prefix: str = "r4d-") -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix, dir="/tmp"))
    os.chmod(d, 0o700)
    return d


def _pyproject_version() -> str:
    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'(?ms)^\[project\]\s*$.*?^version\s*=\s*"([^"]+)"', text)
    assert m, "no [project] version in pyproject.toml"
    return m.group(1)


class _RecordingUpstream:
    """Minimal Streamable HTTP MCP upstream that records the initialize request it receives."""

    def __init__(self) -> None:
        self.client_info: dict[str, Any] | None = None
        self.user_agent: str | None = None
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                msg = json.loads(self.rfile.read(n) or b"{}")
                meth, rid = msg.get("method"), msg.get("id")
                res: dict[str, Any] = {}
                if meth == "initialize":
                    outer.client_info = (msg.get("params") or {}).get("clientInfo")
                    outer.user_agent = self.headers.get("User-Agent")
                    res = {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "rec", "version": "1"},
                    }
                elif meth == "tools/list":
                    res = {"tools": [{"name": "ping_read", "inputSchema": {"type": "object"}}]}
                if rid is None:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                raw = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        ThreadingHTTPServer.daemon_threads = True
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/mcp"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


_STDIO_RECORDER = textwrap.dedent(
    """
    import json, os, sys
    out = sys.argv[1]
    for line in sys.stdin:
        msg = json.loads(line)
        meth, rid = msg.get("method"), msg.get("id")
        if meth == "initialize":
            with open(out, "w") as f:
                json.dump(msg.get("params", {}).get("clientInfo"), f)
            res = {"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                   "serverInfo": {"name": "srec", "version": "1"}}
        elif meth == "tools/list":
            res = {"tools": [{"name": "s_read", "inputSchema": {"type": "object"}}]}
        elif rid is None:
            continue
        else:
            res = {}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\\n")
        sys.stdout.flush()
    """
)


class VersionSourceTests(unittest.TestCase):
    """U23: every place that states the version agrees with pyproject.toml."""

    def setUp(self) -> None:
        self.expected = _pyproject_version()
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_static_mentions_match_pyproject(self) -> None:
        exp = self.expected
        self.assertEqual(bouncer.__version__, exp, "bouncer.__version__")
        lock = (REPO / "uv.lock").read_text(encoding="utf-8")
        m = re.search(r'(?m)^name = "bouncer"\nversion = "([^"]+)"', lock)
        self.assertIsNotNone(m, "bouncer package entry in uv.lock")
        self.assertEqual(m.group(1), exp, "uv.lock")
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        first = readme.split("\n\n", 2)[1]
        mentions = re.findall(r"`v(\d+\.\d+\.\d+)`", first)
        self.assertEqual(mentions, [exp], "README version line")
        # oauth.py and ui.py are read as text: their versions are still literals.
        from bouncer import oauth

        self.assertEqual(oauth.DEFAULT_USER_AGENT, f"databeets-bouncer/{exp}", "OAuth User-Agent")
        oauth_src = (SRC / "oauth.py").read_text(encoding="utf-8")
        infos = re.findall(r'"clientInfo":\s*\{"name":\s*"databeets-bouncer",\s*"version":\s*([^}]+)\}', oauth_src)
        self.assertTrue(infos, "OAuth clientInfo not found in oauth.py")
        for v in infos:
            v = v.strip()
            if v.startswith('"'):
                self.assertEqual(v.strip('"'), exp, "OAuth clientInfo version")
        # The Web UI footer and the OAuth strings follow bouncer.__version__ (no literal left to drift);
        # the rendered footer is checked against pyproject.toml in the live test below.
        ui_src = (SRC / "ui.py").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'id="gateway-version">bouncer v([^<]+)<', ui_src), ["__GATEWAY_VERSION__"])
        for name in ("ui.py", "oauth.py"):
            src = (SRC / name).read_text(encoding="utf-8")
            self.assertNotIn(f'"{exp}"', src, f"hard-coded version in {name}")
            self.assertNotIn(f"/{exp}\"", src, f"hard-coded version in {name}")
        from bouncer.ui import render_dashboard_html

        page = render_dashboard_html(display_host_port="127.0.0.1:1", csp_nonce="n")
        self.assertEqual(re.findall(r'id="gateway-version">bouncer v([^<]+)<', page), [exp], "Web UI footer")

    def test_live_replies_and_client_info_match_pyproject(self) -> None:
        exp = self.expected
        up = _RecordingUpstream()
        self.addCleanup(up.close)
        script = self.tmp / "stdio_rec.py"
        script.write_text(_STDIO_RECORDER, encoding="utf-8")
        rec = self.tmp / "stdio_client_info.json"
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[
                ProviderConfig(name="web", mcp_url=up.url),
                ProviderConfig(name="loc", transport="stdio", command=sys.executable, args=(str(script), str(rec))),
            ],
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.tmp / "grants.json"),
            socket_path=self.tmp / "s.sock",
            upstream_timeout_s=10.0,
            enable_ui=True,
        )
        port = int(srv.server_address[1])
        self.assertNotEqual(port, 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        srv.core.register_credential(
            "local", "web", access_token="FAKE-UPSTREAM-TOKEN-r4docs", refresh_token="", expires_at=time.time() + 3600
        )
        g = srv.core.mint_grant(
            owner="local", workflow="w", lane="l", run_id="r", allowed_tools=["*"], mode="live", ttl_seconds=600
        )

        def req(method: str, path: str, body: Any = None) -> tuple[int, bytes]:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                raw = json.dumps(body).encode() if body is not None else None
                h = {"Host": f"127.0.0.1:{port}"}
                if raw is not None:
                    h["Content-Type"] = "application/json"
                    h["Accept"] = "application/json, text/event-stream"
                c.request(method, path, body=raw, headers=h)
                r = c.getresponse()
                return r.status, r.read()
            finally:
                c.close()

        st, body = req("GET", "/health")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["version"], exp, "/health version")

        init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        }
        st, body = req("POST", f"/mcp/{g['token']}", init)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["result"]["serverInfo"]["version"], exp, "initialize serverInfo")

        st, body = req("POST", f"/mcp/{g['token']}", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(st, 200)
        names = {t["name"] for t in json.loads(body)["result"]["tools"]}
        self.assertIn("web__ping_read", names)
        self.assertIn("loc__s_read", names)
        self.assertEqual(up.client_info, {"name": "databeets-bouncer", "version": exp}, "http upstream clientInfo")
        self.assertEqual(up.user_agent, f"databeets-bouncer/{exp}", "http upstream User-Agent")
        self.assertEqual(json.loads(rec.read_text())["version"], exp, "stdio child clientInfo")

        # The library defaults, used when a caller builds the clients itself.
        import inspect

        from bouncer.stdio_upstream import StdioMcpClient, StdioUpstreamConfig
        from bouncer.upstream import UpstreamMcpClient

        self.assertEqual(
            inspect.signature(UpstreamMcpClient.__init__).parameters["client_version"].default,
            exp,
            "UpstreamMcpClient default client_version",
        )
        rec2 = self.tmp / "stdio_default.json"
        cli = StdioMcpClient(
            StdioUpstreamConfig(provider="d", command=sys.executable, args=(str(script), str(rec2)), timeout_s=10.0)
        )
        try:
            cli.list_tools()
        finally:
            cli.close()
        self.assertEqual(json.loads(rec2.read_text())["version"], exp, "StdioMcpClient default clientInfo")

        st, body = req("GET", "/")
        self.assertEqual(st, 200)
        self.assertEqual(
            re.findall(r'id="gateway-version">bouncer v([^<]+)<', body.decode("utf-8")), [exp], "Web UI footer"
        )


class GrantAddValidationTests(unittest.TestCase):
    """U24: `bouncer grant add` through a running server and offline validate the same way."""

    def setUp(self) -> None:
        self.tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = self.tmp / "bouncer.toml"
        self.cfg.write_text('[providers.alpha]\nurl = "https://alpha.example.invalid/mcp"\n', encoding="utf-8")
        os.chmod(self.cfg, 0o600)
        self.sock = self.tmp / "s.sock"
        self.online_grants = self.tmp / "online.json"
        self.offline_grants = self.tmp / "offline.json"
        srv = BouncerServer(
            "127.0.0.1",
            0,
            providers=[ProviderConfig(name="alpha", mcp_url="https://alpha.example.invalid/mcp")],
            token_store=FileTokenStore(self.tmp / "tokens.json"),
            grants_store=GrantStore(self.online_grants),
            socket_path=self.sock,
        )
        self.assertNotEqual(int(srv.server_address[1]), 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))

    def _cli(self, *grant_args: str, online: bool) -> tuple[int, str, str]:
        import contextlib
        import io

        from bouncer.cli import main as cli_main

        sock = self.sock if online else self.tmp / "absent.sock"
        argv = ["--config", str(self.cfg), "--socket-path", str(sock), "grant", "add", *grant_args]
        argv += ["--grants-file", str(self.offline_grants)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main(argv)
        return rc, out.getvalue(), err.getvalue()

    @staticmethod
    def _records(path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        recs = data.get("grants", data) if isinstance(data, dict) else data
        return list(recs)

    def test_same_bad_inputs_refused_and_same_good_input_stored_alike(self) -> None:
        bad_inputs = [
            ("zw-allow", ["--allow", "alpha__\u200blist_*"]),
            ("zw-rule", ["--policy-rule", "alpha__\u200bdelete_*=deny"]),
            ("bidi-rule", ["--policy-rule", "alpha__\u202edelete_*=deny"]),
            ("zw-provider", ["--allow-provider", "al\u200bpha"]),
            ("unknown-provider", ["--allow-provider", "beta"]),
        ]
        for name, extra in bad_inputs:
            for online in (True, False):
                with self.subTest(case=name, online=online):
                    rc, out, err = self._cli(name, *extra, online=online)
                    self.assertNotEqual(rc, 0, f"{name} accepted (online={online}): {out}")
                    self.assertNotIn('"token"', out)
        self.assertEqual(self._records(self.online_grants), [])
        self.assertEqual(self._records(self.offline_grants), [])

        good = [
            "--mode", "shadow",
            "--allow", "alpha__list_*, alpha__get_*",
            "--allow-provider", "alpha,alpha",
            "--policy-rule", " alpha__get_* = live",
            "--policy-rule", "alpha__delete_*=deny",
            "--owner", "tester",
        ]
        rc1, out1, err1 = self._cli("same-grant", *good, online=True)
        self.assertEqual(rc1, 0, err1)
        rc2, out2, err2 = self._cli("same-grant", *good, online=False)
        self.assertEqual(rc2, 0, err2)
        on, off = self._records(self.online_grants), self._records(self.offline_grants)
        self.assertEqual(len(on), 1)
        self.assertEqual(len(off), 1)
        volatile = {"grant_id", "token_hash", "token_masked", "created_at", "last_seen_at", "last_seen_client"}
        strip = lambda r: {k: v for k, v in r.items() if k not in volatile}  # noqa: E731
        self.assertEqual(strip(on[0]), strip(off[0]))
        self.assertEqual(off[0]["policy_rules"], [{"match": "alpha__get_*", "mode": "live"}, {"match": "alpha__delete_*", "mode": "deny"}])
        self.assertEqual(off[0]["allowed_providers"], ["alpha"])



class PackagingTests(unittest.TestCase):
    """U24: demo.py and mock_upstream.py are left out of the wheel and nothing installed needs them."""

    SCAFFOLDING = ("demo.py", "mock_upstream.py")

    def test_wheel_excludes_scaffolding(self) -> None:
        import tomllib

        cfg = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        wheel = cfg["tool"]["hatch"]["build"]["targets"]["wheel"]
        self.assertEqual(wheel["packages"], ["src/bouncer"])
        excluded = set(wheel.get("exclude", []))
        for name in self.SCAFFOLDING:
            self.assertIn(f"src/bouncer/{name}", excluded)

    def test_package_works_without_scaffolding(self) -> None:
        import subprocess

        tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, tmp, True)
        pkg = tmp / "site" / "bouncer"
        shutil.copytree(SRC, pkg, ignore=shutil.ignore_patterns("__pycache__", *self.SCAFFOLDING))
        mods = sorted(p.stem for p in pkg.glob("*.py") if p.stem not in ("__main__",))
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp),
            "XDG_CONFIG_HOME": str(tmp / "cfg"),
            "XDG_STATE_HOME": str(tmp / "st"),
            "PYTHONPATH": str(tmp / "site"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        code = "import importlib, sys\nfor m in sys.argv[1:]:\n    importlib.import_module(m)\nprint('ok')"
        r = subprocess.run(
            [sys.executable, "-c", code, *[f"bouncer.{m}" if m != "__init__" else "bouncer" for m in mods]],
            env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run(
            [sys.executable, "-m", "bouncer", "--help"], env=env, capture_output=True, text=True, timeout=60
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("serve", r.stdout)
        self.assertNotIn("demo", r.stdout)



_SETSID_CHILD = textwrap.dedent(
    """
    import json, subprocess, sys
    gc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(120)"],
        start_new_session=True,  # setsid(): leaves the child's process group
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    with open(sys.argv[1], "w") as f:
        f.write(str(gc.pid))
    for line in sys.stdin:
        msg = json.loads(line)
        meth, rid = msg.get("method"), msg.get("id")
        if rid is None:
            continue
        if meth == "initialize":
            res = {"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                   "serverInfo": {"name": "setsid", "version": "1"}}
        elif meth == "tools/list":
            res = {"tools": [{"name": "noop", "inputSchema": {"type": "object"}}]}
        else:
            res = {}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\\n")
        sys.stdout.flush()
    """
)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A zombie still answers kill(0); ask ps for its state.
    import subprocess

    r = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
    st = r.stdout.strip()
    return bool(st) and not st.startswith("Z")


class SetsidSweepTests(unittest.TestCase):
    """U26: a grandchild that calls setsid() does not survive the stdio client's shutdown."""

    def test_setsid_grandchild_is_killed_on_close(self) -> None:
        from bouncer.stdio_upstream import StdioMcpClient, StdioUpstreamConfig

        tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, tmp, True)
        script = tmp / "setsid_child.py"
        script.write_text(_SETSID_CHILD, encoding="utf-8")
        pid_file = tmp / "gc.pid"
        cli = StdioMcpClient(
            StdioUpstreamConfig(provider="ss", command=sys.executable, args=(str(script), str(pid_file)), timeout_s=10.0)
        )
        closed = False

        def _cleanup() -> None:
            if not closed:
                cli.close()
            if pid_file.exists():
                gc = int(pid_file.read_text() or "0")
                # Only a process that is still its own session leader is ours to kill.
                with contextlib.suppress(OSError):
                    if gc > 1 and os.getsid(gc) == gc:
                        os.kill(gc, signal.SIGKILL)

        self.addCleanup(_cleanup)
        self.assertEqual([t["name"] for t in cli.list_tools()], ["noop"])
        gc = int(pid_file.read_text())
        self.assertTrue(_pid_alive(gc))
        self.assertEqual(os.getsid(gc), gc, "grandchild did not start its own session")
        self.assertNotEqual(os.getpgid(gc), cli._current.pgid if cli._current else -1)
        cli.close()
        closed = True
        deadline = time.monotonic() + 5.0
        while _pid_alive(gc) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(_pid_alive(gc), "setsid grandchild survived StdioMcpClient.close()")



class OverviewCostTests(unittest.TestCase):
    """Rest of U11: one overview reply scans each distinct string once and each provider's tools only."""

    def test_reply_redaction_scans_each_distinct_string_once_and_matches_a_fresh_scan(self) -> None:
        from bouncer.protocol import SecretRedactor

        secret = "FAKE-SECRET-r4docs-0123456789"
        calls: list[str] = []

        class Counting(SecretRedactor):
            def redact_str(self, text: str) -> str:
                calls.append(text)
                return super().redact_str(text)

        import base64
        import urllib.parse

        b64 = base64.b64encode(secret.encode()).decode()
        texts = [
            "readonly",
            f"x {secret} y",
            f"Authorization: Bearer {secret}",
            urllib.parse.quote(secret, safe=""),
            b64,
            "cap_" + "A" * 24,
            "Bearer sk-fakefakefakefake",
            "annotation:readOnlyHint",
        ]
        row = {"name": "p__t", "reason": texts[-1], "texts": list(texts), secret: "key-holds-secret"}
        body = {"grants": [dict(row, known_tools=list(texts)) for _ in range(50)], "providers": [row] * 20}

        red = Counting([secret])
        out = red.redact(body)
        distinct = {t for t in texts} | {"name", "p__t", "reason", "texts", secret, "key-holds-secret",
                                         "grants", "known_tools", "providers"}
        self.assertEqual(sorted(calls), sorted(distinct), "each distinct string scanned exactly once")

        ref = SecretRedactor([secret])

        def walk(v: Any) -> Any:
            if isinstance(v, str):
                return ref.redact_str(v)
            if isinstance(v, dict):
                return {walk(k): walk(x) for k, x in v.items()}
            if isinstance(v, (list, tuple)):
                return [walk(x) for x in v]
            return v

        self.assertEqual(out, walk(body))
        dumped = json.dumps(out)
        for leaked in (secret, b64, urllib.parse.quote(secret, safe=""), "cap_" + "A" * 24, "sk-fakefakefakefake"):
            self.assertNotIn(leaked, dumped)

    def test_tool_stats_use_a_per_provider_grouping_that_follows_cache_rebuilds(self) -> None:
        from bouncer.server import CachedTool

        tmp = _priv_dir()
        self.addCleanup(shutil.rmtree, tmp, True)
        srv = BouncerServer(
            "127.0.0.1", 0, providers=[], token_store=FileTokenStore(tmp / "t.json"), socket_path=tmp / "s.sock"
        )
        self.addCleanup(srv.server_close)
        core = srv.core

        def make_cache(n_prov: int, tag: str) -> dict[tuple[str, str, str], CachedTool]:
            cache: dict[tuple[str, str, str], CachedTool] = {}
            for p in range(n_prov):
                pname = f"p{p}"
                for ok in ("ownA", "ownB"):
                    for t in range(6):
                        raw = f"{tag}{t % 4}"  # duplicate exposed names within one provider
                        cache[(ok, pname, f"{raw}-{t}")] = CachedTool(
                            provider=pname,
                            upstream_name=raw,
                            exposed_name=f"{pname}__{raw}",
                            definition={},
                            is_read_only=(t % 2 == 0),
                            classification_reason=f"r{t}",
                        )
            return cache

        def reference(cache: dict[Any, Any], pname: str, owner_key: str | None) -> tuple[dict[str, int], list[dict[str, Any]]]:
            counts = {"total": 0, "read_only": 0, "write": 0}
            details: list[dict[str, Any]] = []
            seen: set[str] = set()
            for (ok_key, prov, _raw), ct in cache.items():
                if prov != pname or (owner_key is not None and ok_key != owner_key) or ct.exposed_name in seen:
                    continue
                seen.add(ct.exposed_name)
                counts["total"] += 1
                counts["read_only" if ct.is_read_only else "write"] += 1
                details.append({"name": ct.exposed_name, "upstream_name": ct.upstream_name,
                                "is_read_only": ct.is_read_only, "reason": ct.classification_reason})
            details.sort(key=lambda item: item["name"])
            return counts, details

        class CountingDict(dict):
            scans = 0

            def items(self):  # type: ignore[override]
                CountingDict.scans += 1
                return super().items()

        for tag in ("a", "b"):  # the second round replaces the cache, as a rebuild does (same size)
            cache = CountingDict(make_cache(12, tag))
            CountingDict.scans = 0
            with core._state_lock:
                core._tool_cache = cache
                for p in range(13):
                    for ok in ("ownA", "ownB", None):
                        self.assertEqual(
                            core._provider_tool_stats_locked(f"p{p}", owner_key=ok), reference(dict(cache), f"p{p}", ok)
                        )
            self.assertEqual(CountingDict.scans, 1, "the tool cache was scanned once per provider instead of once")


if __name__ == "__main__":
    unittest.main()
