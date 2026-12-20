"""Follow-up fixes after the independent verification of round 4 (V2, V5, V12/U7): recovery files and the
logout/refresh state machine. Servers bind 127.0.0.1 on random ports, every path is in a private temp folder,
threads are ordered with events, and nothing runs the real `security` tool or touches the Keychain.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from bouncer import oauth as O
from bouncer.oauth import (
    REFRESH_LOCK_TIMEOUT_S,
    FileTokenStore,
    OAuthTokenRecord,
    discard_recovery_files,
    import_recovery_file,
    write_recovery_file,
)
from bouncer.server import BouncerCore, ProviderBusyError, ProviderConfig, _credential_matches_provider
from tests.test_r4_cred import FakeAS, FlakyFileStore, _priv_dir, mock_login

_HOLD_FLOCK = (
    "import fcntl, sys; f = open(sys.argv[1], 'a+'); fcntl.flock(f.fileno(), fcntl.LOCK_EX); "
    "print('HELD', flush=True); sys.stdin.read()"
)

_CLI_LOGIN = r"""
import sys, threading, urllib.request
from urllib.parse import parse_qs, urlsplit
import bouncer.oauth as O
iss = sys.argv[1]
def opener(url):
    q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    cb = f"{q['redirect_uri']}?code=CODE_FAKE&state={q['state']}&iss={iss}"
    threading.Thread(target=lambda: urllib.request.urlopen(cb, timeout=10).read(), daemon=True).start()
    return True
O.webbrowser.open = opener
from bouncer.cli import main
sys.exit(main(sys.argv[2:]))
"""


def _old_51f84fc_write_recovery_file(account: str, record: OAuthTokenRecord, *, recovery_dir: Path) -> Path:
    """The writer of `51f84fc` (copied), to prove its files still import after the V2 read checks."""
    import re

    rdir = Path(recovery_dir)
    if not rdir.exists():
        rdir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(rdir, 0o700)
    safe_acct = re.sub(r"[^A-Za-z0-9._-]+", "_", account).strip("._-") or "provider"
    path = rdir / f"{safe_acct}-{int(time.time())}-{secrets.token_hex(4)}.json"
    payload = (json.dumps({"account": account, "saved_at": time.time(), "record": record.to_dict()},
                          indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    return path


def _rec(url: str, tag: str, gen: int, **kw: Any) -> OAuthTokenRecord:
    return OAuthTokenRecord(mcp_url=url, access_token=f"AT_FAKE_{tag}", refresh_token=f"RT_FAKE_{tag}",
                            generation=gen, updated_at=time.time(), **kw)


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = _priv_dir("r5cred-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.tok = self.dir / "tok" / "tokens.json"
        self.rdir = self.tok.parent / "recovery"
        self.cfg = self.dir / "bouncer.toml"
        self.write_cfg([])

    def write_cfg(self, provs: list[tuple[str, str]]) -> None:
        body = '[server]\nhost = "127.0.0.1"\n'
        for name, url in provs:
            body += f'\n[providers.{name}]\nurl = "{url}"\nauth = "oauth"\n'
        fd = os.open(self.cfg, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, body.encode())
        os.close(fd)

    def fake_as(self) -> FakeAS:
        fas = FakeAS()
        self.addCleanup(fas.close)
        return fas

    def core(self, store: Any, url: str, **kw: Any) -> tuple[BouncerCore, io.StringIO]:
        log = io.StringIO()
        core = BouncerCore(token_store=store, audit_dir=self.dir / "audit", log_stream=log, upstream_timeout_s=10,
                           providers=[ProviderConfig(name="p", mcp_url=url, token_store=store, store_account="p")],
                           **kw)
        self.addCleanup(core.shutdown)
        return core, log

    def files(self) -> list[str]:
        return sorted(p.name for p in self.rdir.iterdir()) if self.rdir.is_dir() else []

    def cli(self, args: list[str], script: str | None = None, extra: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        import bouncer

        env = dict(os.environ, PYTHONPATH=str(Path(bouncer.__file__).resolve().parent.parent),
                   HOME=str(self.dir), XDG_CONFIG_HOME=str(self.dir / "cfg"), XDG_STATE_HOME=str(self.dir / "st"),
                   PATH=str(self.dir / "nobin"))
        cmd = [sys.executable, "-c", script, *(extra or [])] if script else [sys.executable, "-m", "bouncer"]
        return subprocess.run([*cmd, *args, "--config", str(self.cfg), "--socket-path", str(self.dir / "none.sock"),
                               "--token-store", "file", "--token-file", str(self.tok)],
                              capture_output=True, text=True, env=env, timeout=60, cwd=str(self.dir))

    def hold_flock(self, path: Path) -> subprocess.Popen[str]:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        child = subprocess.Popen([sys.executable, "-c", _HOLD_FLOCK, str(path)], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, text=True)

        def release() -> None:
            if child.poll() is None:
                assert child.stdin is not None
                child.stdin.close()
                child.wait(10)
            for s in (child.stdin, child.stdout):
                if s is not None and not s.closed:
                    s.close()

        self.addCleanup(release)
        child.release = release  # type: ignore[attr-defined]
        assert child.stdout is not None
        self.assertEqual(child.stdout.readline().strip(), "HELD")
        return child


# ----------------------------------------------------------------------
# V2.1: reading recovery files
# ----------------------------------------------------------------------
class V2ReadTests(_Base):
    URL = "http://127.0.0.1:9/mcp"

    def test_v2_loose_linked_or_odd_recovery_files_are_refused_kept_and_warned_once(self) -> None:
        st = FileTokenStore(self.tok)
        st.save("p", _rec(self.URL, "GOOD1", 1))
        self.rdir.mkdir(mode=0o700)
        planted = {}
        p = write_recovery_file("p", _rec(self.URL, "LOOSE", 90), recovery_dir=self.rdir)
        os.chmod(p, 0o666)
        planted["loose"] = p
        target = self.dir / "elsewhere.json"
        target.write_text(json.dumps({"account": "p", "saved_at": 1.0, "record": _rec(self.URL, "SYMLINK", 91).to_dict()}))
        os.chmod(target, 0o600)
        planted["symlink"] = self.rdir / "p-1-symlink1.json"
        planted["symlink"].symlink_to(target)
        h = write_recovery_file("p", _rec(self.URL, "HARDLINK", 92), recovery_dir=self.rdir)
        os.link(h, self.dir / "hardlink-twin.json")
        planted["hardlink"] = h
        big = _rec(self.URL, "BIG", 93).to_dict()
        big["scope"] = "x" * (O._RECOVERY_MAX_BYTES + 10)
        planted["big"] = self.rdir / "p-2-bigfile1.json"
        fd = os.open(planted["big"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, json.dumps({"account": "p", "saved_at": 1.0, "record": big}).encode())
        os.close(fd)
        planted["fifo"] = self.rdir / "p-3-fifo0001.json"
        os.mkfifo(planted["fifo"], 0o600)
        os.chmod(self.rdir, 0o777)  # ours, but open to everyone
        warnings: list[str] = []
        for _ in range(2):
            status, rec, _err = import_recovery_file(st, "p", recovery_dir=self.rdir, warn=warnings.append)
            self.assertEqual((status, rec), ("none", None))
        self.assertEqual(st.load("p").access_token, "AT_FAKE_GOOD1")  # type: ignore[union-attr]
        self.assertEqual(stat.S_IMODE(os.lstat(self.rdir).st_mode), 0o700)
        for kind, path in planted.items():
            self.assertTrue(os.path.lexists(path), kind)
        refused = [w for w in warnings if w.startswith("ignoring recovery file")]
        self.assertEqual(len(refused), len(planted), warnings)  # once each, not once per call
        self.assertTrue(any("was open to group or others" in w for w in warnings), warnings)
        self.assertFalse(any("AT_FAKE" in w or "RT_FAKE" in w for w in warnings), warnings)
        # A full discard (logout, removal) deletes them all without reading them; a symlink's target stays.
        discard_recovery_files(self.rdir, "p", warn=warnings.append)
        for kind, path in planted.items():
            self.assertFalse(os.path.lexists(path), kind)
        self.assertTrue(target.exists())

    def test_v2_file_or_folder_of_another_user_is_not_imported(self) -> None:
        st = FileTokenStore(self.tok)
        write_recovery_file("p", _rec(self.URL, "FOREIGN", 5), recovery_dir=self.rdir)
        real_fstat = os.fstat

        def foreign_files(fd: int) -> os.stat_result:
            s = real_fstat(fd)
            if stat.S_ISREG(s.st_mode):
                return os.stat_result((s.st_mode, s.st_ino, s.st_dev, s.st_nlink, s.st_uid + 4242, *tuple(s)[5:10]))
            return s

        warnings: list[str] = []
        with mock.patch.object(O.os, "fstat", side_effect=foreign_files):
            self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir, warn=warnings.append)[0], "none")
        self.assertTrue(any("owned by another user" in w for w in warnings), warnings)
        with mock.patch.object(O.os, "getuid", return_value=os.getuid() + 4242):
            self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir, warn=warnings.append)[0], "none")
        self.assertTrue(any("ignoring recovery folder" in w and "another user" in w for w in warnings), warnings)
        self.assertIsNone(st.load("p"))
        self.assertEqual(len(self.files()), 1)
        # A symlinked recovery folder is not used either.
        link = self.dir / "linked-recovery"
        link.symlink_to(self.rdir)
        self.assertEqual(import_recovery_file(st, "p", recovery_dir=link, warn=warnings.append)[0], "none")
        self.assertIsNone(st.load("p"))
        self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir)[0], "imported")

    def test_v2_files_written_by_51f84fc_still_import(self) -> None:
        st = FileTokenStore(self.tok)
        st.save("p", _rec(self.URL, "OLDSTORE", 1))
        self.rdir.parent.mkdir(parents=True, exist_ok=True)
        _old_51f84fc_write_recovery_file("p", _rec(self.URL, "OLDWRITER", 2), recovery_dir=self.rdir)
        warnings: list[str] = []
        status, rec, _ = import_recovery_file(st, "p", recovery_dir=self.rdir, warn=warnings.append)
        self.assertEqual(status, "imported", warnings)
        self.assertEqual(st.load("p").access_token, "AT_FAKE_OLDWRITER")  # type: ignore[union-attr]
        self.assertEqual(self.files(), [])
        self.assertEqual(warnings, [])

    def test_v2_writer_is_0600_in_0700_and_refuses_a_planted_symlink(self) -> None:
        self.rdir.mkdir(parents=True, mode=0o755)
        os.chmod(self.rdir, 0o755)
        p = write_recovery_file("p", _rec(self.URL, "W", 1), recovery_dir=self.rdir)
        self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(self.rdir).st_mode), 0o700)
        shutil.rmtree(self.rdir)
        target = self.dir / "attacker-dir"
        target.mkdir(mode=0o700)
        self.rdir.symlink_to(target)
        with self.assertRaises(O.OAuthStoreError):
            write_recovery_file("p", _rec(self.URL, "W2", 2), recovery_dir=self.rdir)
        self.assertEqual(list(target.iterdir()), [])


# ----------------------------------------------------------------------
# V2.2: every removal path discards recovery files
# ----------------------------------------------------------------------
class V2RemovalTests(_Base):
    def test_v2_offline_cli_provider_remove_discards_recovery_files(self) -> None:
        url = "http://127.0.0.1:9/mcp"
        self.write_cfg([("p", url)])
        st = FileTokenStore(self.tok)
        st.save("p", _rec(url, "REMOVED", 1))
        write_recovery_file("p", _rec(url, "REMOVED_ROT", 2), recovery_dir=self.rdir)
        (self.rdir / "p-1-quarant1.json.bad").write_bytes(b"x")
        r = self.cli(["provider", "remove", "p"])
        self.assertEqual(r.returncode, 0, r.stderr[-600:])
        self.assertIsNone(st.load("p"))
        self.assertEqual(self.files(), [])
        self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir)[0], "none")
        self.assertIsNone(st.load("p"))

    def test_v2_shutdown_recovery_file_written_after_a_logout_committed_is_taken_back(self) -> None:
        fas = self.fake_as()
        st = FlakyFileStore(self.tok)
        core, _log = self.core(st, f"{fas.B}/mcp")
        mock_login(core, "p", fas)
        core._save_retry_stop.set()  # no background retry: the flush below is the only writer
        st.fail_all = True
        core.force_refresh("p")  # rotated token in memory only, save pending
        self.assertTrue(core._credentials[("local", "p")].save_pending)
        st.fail_all = False
        real_write = O.write_recovery_file

        def logout_then_write(*a: Any, **k: Any) -> Path:
            core.logout_provider("p")  # commits between the flush's snapshot and its file write
            return real_write(*a, **k)

        with mock.patch("bouncer.server.write_recovery_file", side_effect=logout_then_write), \
                mock.patch.object(core, "_retry_pending_save", return_value=False), \
                contextlib.redirect_stderr(io.StringIO()):
            core.flush_pending_saves()
        self.assertEqual(self.files(), [])
        self.assertIsNone(st.load("p"))

    def test_v2_failed_provider_add_discards_quarantined_files_of_the_account(self) -> None:
        st = FileTokenStore(self.tok)
        core, _log = self.core(st, "http://127.0.0.1:9/mcp", config_path=self.cfg, allow_dynamic_providers=True)
        self.rdir.mkdir(parents=True, mode=0o700)
        bad = self.rdir / "s-1-quarant1.json.bad"
        bad.write_bytes(b"{")
        from bouncer.config import ProviderEntry

        with mock.patch("bouncer.server.save_config", side_effect=OSError("disk full")), self.assertRaises(OSError):
            core.add_provider(ProviderEntry(name="s", url="http://127.0.0.1:9/s", auth="static"), token="STATIC_FAKE_S")
        self.assertIsNone(st.load("s"))
        self.assertFalse(bad.exists())


# ----------------------------------------------------------------------
# V2.3: binding check on import
# ----------------------------------------------------------------------
class V2BindingTests(_Base):
    def test_v2_server_never_imports_a_recovery_record_bound_elsewhere(self) -> None:
        new_url, old_url = "http://127.0.0.1:2222/mcp", "http://127.0.0.1:1111/mcp"
        st = FileTokenStore(self.tok)
        st.save("p", _rec(new_url, "NEWURL1", 1))
        write_recovery_file("p", _rec(old_url, "OLDURL5", 5), recovery_dir=self.rdir)
        core, log = self.core(st, new_url)
        self.assertFalse(core.import_recovery_at_startup("local", "p"))
        self.assertEqual(st.load("p").access_token, "AT_FAKE_NEWURL1")  # type: ignore[union-attr]
        self.assertEqual(self.files(), [])
        self.assertIn("bound to another address", log.getvalue())
        self.assertNotIn("AT_FAKE_OLDURL5", log.getvalue())

    def test_v2_server_refresh_import_applies_the_binding_check(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        core, log = self.core(st, f"{fas.B}/mcp")
        mock_login(core, "p", fas)
        live_rt = fas.rt
        write_recovery_file("p", _rec("http://127.0.0.1:1111/mcp", "OLDURL9", 99, token_endpoint=f"{fas.B}/token",
                                      client_id="x"), recovery_dir=self.rdir)
        core.force_refresh("p")
        self.assertEqual([r.get("refresh_token") for r in fas.token_reqs if r.get("grant_type") == "refresh_token"],
                         [live_rt])
        self.assertEqual(st.load("p").mcp_url, f"{fas.B}/mcp")  # type: ignore[union-attr]
        self.assertEqual(self.files(), [])
        self.assertIn("bound to another address", log.getvalue())

    def test_v2_cli_refresh_never_imports_a_recovery_record_bound_elsewhere(self) -> None:
        fas = self.fake_as()
        url = f"{fas.B}/mcp"
        self.write_cfg([("p", url)])
        st = FileTokenStore(self.tok)
        fas.rt = "RT_FAKE_CLI_LIVE"
        st.save("p", OAuthTokenRecord(mcp_url=url, access_token="AT_FAKE_CLI_LIVE", refresh_token="RT_FAKE_CLI_LIVE",
                                      token_endpoint=f"{fas.B}/token", client_id="cid",
                                      token_endpoint_auth_method="none", generation=1))
        write_recovery_file("p", _rec("http://127.0.0.1:1111/mcp", "CLI_OLDURL", 7, token_endpoint=f"{fas.B}/token",
                                      client_id="cid", token_endpoint_auth_method="none"), recovery_dir=self.rdir)
        r = self.cli(["auth", "refresh", "p", "--http-timeout", "10"])
        self.assertEqual(r.returncode, 0, r.stderr[-600:])
        self.assertIn("bound to another address", r.stderr)
        self.assertEqual([q.get("refresh_token") for q in fas.token_reqs], ["RT_FAKE_CLI_LIVE"])
        after = st.load("p")
        assert after is not None
        self.assertEqual((after.mcp_url, after.generation), (url, 2))
        self.assertEqual(self.files(), [])


# ----------------------------------------------------------------------
# V2.4: a stale recovery file never replaces a newer login
# ----------------------------------------------------------------------
class V2NewLoginTests(_Base):
    def _stale(self, fas: FakeAS, gen: int = 50) -> None:
        write_recovery_file("p", _rec(f"{fas.B}/mcp", "STALE50", gen, token_endpoint=f"{fas.B}/token",
                                      expires_at=time.time() + 3600), recovery_dir=self.rdir)

    def test_v2_server_login_outranks_and_discards_a_stale_recovery_file(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        self._stale(fas)
        core, _log = self.core(st, f"{fas.B}/mcp")
        mock_login(core, "p", fas)
        stored = st.load("p")
        assert stored is not None
        self.assertEqual(stored.generation, 51)
        self.assertEqual(self.files(), [])
        core2, _ = self.core(st, f"{fas.B}/mcp")
        core2.import_recovery_at_startup("local", "p")
        self.assertEqual(st.load("p").access_token, stored.access_token)  # type: ignore[union-attr]

    def test_v2_server_login_wins_even_if_the_process_dies_before_the_files_are_deleted(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        self._stale(fas)
        core, _log = self.core(st, f"{fas.B}/mcp")
        with mock.patch("bouncer.server.discard_recovery_files", return_value=0):  # "dies" before the delete
            mock_login(core, "p", fas)
        login_at = st.load("p").access_token  # type: ignore[union-attr]
        self.assertEqual(len(self.files()), 1)
        core2, _ = self.core(st, f"{fas.B}/mcp")
        core2.import_recovery_at_startup("local", "p")
        self.assertEqual(st.load("p").access_token, login_at)  # type: ignore[union-attr]

    def test_v2_server_login_waits_for_the_account_lock_and_has_a_defined_result_on_timeout(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        core, _log = self.core(st, f"{fas.B}/mcp")
        lock_file = core._refresh_lock_file("p")
        assert lock_file is not None
        holder = self.hold_flock(lock_file)
        core._refresh_lock_timeout_s = 0.3
        out = mock_login(core, "p", fas)  # the other process keeps the lock past the deadline
        self.assertTrue(out["save_pending"])
        self.assertIn("deferred", out["save_error"])
        self.assertIsNone(st.load("p"), "a login was saved without the account lock")
        cred = core._credentials[("local", "p")]
        self.assertTrue(cred.save_pending)
        holder.release()  # type: ignore[attr-defined]
        self.assertTrue(core._retry_pending_save("local", "p"))
        self.assertEqual(st.load("p").access_token, cred.access_token)  # type: ignore[union-attr]

    def test_v2_cli_login_outranks_and_discards_a_stale_recovery_file(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        self._stale(fas, gen=40)
        r = self.cli(["auth", "login", "p", "--url", f"{fas.B}/mcp", "--http-timeout", "10", "--login-timeout", "20"],
                     script=_CLI_LOGIN, extra=[fas.B])
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        stored = st.load("p")
        assert stored is not None
        self.assertEqual(stored.generation, 41)
        self.assertEqual(self.files(), [])
        self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir)[0], "none")

    def test_v2_cli_login_does_not_save_without_the_account_lock(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        lock = O.refresh_lock_path_for(st, "p")
        assert lock is not None
        self.hold_flock(lock)
        script = _CLI_LOGIN.replace("from bouncer.cli import main",
                                    "import bouncer.cli as C\n_orig = O.cross_process_lock\n"
                                    "C.cross_process_lock = lambda path, timeout_s=0.3: _orig(path, timeout_s=0.3)\n"
                                    "from bouncer.cli import main")
        r = self.cli(["auth", "login", "p", "--url", f"{fas.B}/mcp", "--http-timeout", "10", "--login-timeout", "20"],
                     script=script, extra=[fas.B])
        self.assertEqual(r.returncode, 1, r.stderr[-800:])
        self.assertIsNone(st.load("p"))
        out = json.loads(r.stdout)
        self.assertTrue(out["save_pending"])
        self.assertIn("timed out", out["save_error"])
        self.assertEqual(len(self.files()), 1)  # the token is not lost: it waits in a recovery file


# ----------------------------------------------------------------------
# V2.5: a reload's dropped pending save
# ----------------------------------------------------------------------
class V2ReloadDroppedSaveTests(_Base):
    def _setup(self, store: Any) -> BouncerCore:
        url = "http://127.0.0.1:9/mcp"
        self.write_cfg([("p", url)])
        core, _log = self.core(store, url, config_path=self.cfg)
        core._save_retry_stop.set()  # keep the background retry out of these checks
        core.register_oauth_record("local", "p", _rec(url, "PENDING2", 2), save_pending=True, save_error="x")
        self.write_cfg([])
        return core

    def test_v2_dropped_pending_save_never_overwrites_a_newer_stored_record(self) -> None:
        st = FileTokenStore(self.tok)
        core = self._setup(st)
        st.save("p", _rec("http://127.0.0.1:9/mcp", "NEWER5", 5))
        core.reload_config()
        self.assertEqual(st.load("p").access_token, "AT_FAKE_NEWER5")  # type: ignore[union-attr]
        self.assertEqual(self.files(), [])

    def test_v2_dropped_pending_save_waits_for_the_account_lock_or_goes_to_a_recovery_file(self) -> None:
        st = FileTokenStore(self.tok)
        core = self._setup(st)
        st.save("p", _rec("http://127.0.0.1:9/mcp", "OLD1", 1))
        lock_file = core._refresh_lock_file("p")
        assert lock_file is not None
        self.hold_flock(lock_file)
        with mock.patch("bouncer.server._SAVE_RETRY_LOCK_TIMEOUT_S", 0.3):
            core.reload_config()
        self.assertEqual(st.load("p").access_token, "AT_FAKE_OLD1")  # type: ignore[union-attr]
        recs = O._recovery_files_for(self.rdir, "p")
        self.assertEqual([r.access_token for r, _s, _p in recs], ["AT_FAKE_PENDING2"])

    def test_v2_dropped_pending_save_that_fails_goes_to_a_recovery_file(self) -> None:
        st = FlakyFileStore(self.tok)
        core = self._setup(st)
        st.fail_all = True
        core.reload_config()
        recs = O._recovery_files_for(self.rdir, "p")
        self.assertEqual([r.access_token for r, _s, _p in recs], ["AT_FAKE_PENDING2"])


# ----------------------------------------------------------------------
# V2.6: discard up to the imported generation; quarantine of unreadable records
# ----------------------------------------------------------------------
class V2ImportDiscardTests(_Base):
    URL = "http://127.0.0.1:9/mcp"

    def test_v2_import_keeps_a_newer_file_written_meanwhile(self) -> None:
        st = FileTokenStore(self.tok)
        write_recovery_file("p", _rec(self.URL, "G2", 2), recovery_dir=self.rdir)
        real_save = st.save

        def racing_save(account: str, record: OAuthTokenRecord) -> None:
            real_save(account, record)
            write_recovery_file("p", _rec(self.URL, "G3", 3), recovery_dir=self.rdir)  # e.g. a shutdown elsewhere

        with mock.patch.object(st, "save", side_effect=racing_save):
            self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir)[0], "imported")
        self.assertEqual([r.generation for r, _s, _p in O._recovery_files_for(self.rdir, "p")], [3])

    def test_v2_unreadable_record_is_quarantined_once_and_removed_on_logout(self) -> None:
        st = FileTokenStore(self.tok)
        self.rdir.mkdir(parents=True, mode=0o700)
        bad = self.rdir / "p-5-badjson1.json"
        fd = os.open(bad, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, b'{"account": "p", "record": {"access_token": 5')  # cut short
        os.close(fd)
        warnings: list[str] = []
        self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir, warn=warnings.append)[0], "none")
        self.assertEqual(self.files(), ["p-5-badjson1.json.bad"])
        self.assertEqual(stat.S_IMODE(os.lstat(self.rdir / "p-5-badjson1.json.bad").st_mode), 0o600)
        self.assertEqual(len(warnings), 1)
        self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir, warn=warnings.append)[0], "none")
        self.assertEqual(len(warnings), 1, "a quarantined file was read again")
        # A server logout removes it with the others.
        core, _log = self.core(st, self.URL)
        core.register_oauth_record("local", "p", _rec(self.URL, "LIVE", 1))
        core.logout_provider("p")
        self.assertEqual(self.files(), [])


# ----------------------------------------------------------------------
# V5: a logout or removal that times out (503) leaves no trace
# ----------------------------------------------------------------------
class _SpyLock:
    """Wraps a provider's refresh lock and reports each waiter."""

    def __init__(self, lock: Any) -> None:
        self.lock = lock
        self.waiters = threading.Semaphore(0)
        self.timeouts: list[float] = []

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        self.timeouts.append(timeout)
        self.waiters.release()
        return self.lock.acquire(blocking, timeout)

    def release(self) -> None:
        self.lock.release()


class V5TimeoutTests(_Base):
    def _setup(self) -> tuple[FakeAS, FileTokenStore, BouncerCore, _SpyLock, threading.Event, threading.Event]:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        core, _log = self.core(st, f"{fas.B}/mcp")
        mock_login(core, "p", fas)
        core._save_retry_stop.set()
        spy = _SpyLock(core._get_refresh_lock("p"))
        core._refresh_locks["p"] = spy  # type: ignore[assignment]
        arrived, go = threading.Event(), threading.Event()
        real = O.refresh_token_ex

        def held_refresh(*a: Any, **k: Any) -> Any:
            arrived.set()
            self.assertTrue(go.wait(10))
            return real(*a, **k)

        p = mock.patch("bouncer.server.oauth_refresh_token_ex", side_effect=held_refresh)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(go.set)
        return fas, st, core, spy, arrived, go

    def test_v5_several_waiters_time_out_in_any_order_and_the_refresh_keeps_its_token(self) -> None:
        fas, st, core, spy, arrived, go = self._setup()
        # A second owner with a pending save: its flag must survive the failed logouts.
        bob = _rec(f"{fas.B}/mcp", "BOB", 0)
        core.register_oauth_record("bob", "p", bob, save_pending=True, save_error="x")
        with core._state_lock:
            tomb0 = core._credential_tombstones.get("p", 0)
        at0 = core._credentials[("local", "p")].access_token
        res: dict[str, str] = {}
        rt = threading.Thread(target=lambda: res.update(refresh=str(core._single_flight_refresh("local", "p", at0))))
        rt.start()
        self.assertTrue(arrived.wait(10))
        self.assertTrue(spy.waiters.acquire(timeout=10))  # the refresh itself
        core._admin_refresh_lock_timeout_s = 0.3

        def call(tag: str, fn: Any) -> None:
            try:
                fn()
                res[tag] = "ok"
            except ProviderBusyError:
                res[tag] = "503"

        ws = [threading.Thread(target=call, args=("logout1", lambda: core.logout_provider("p"))),
              threading.Thread(target=call, args=("remove", lambda: core.remove_provider("p", persist=False))),
              threading.Thread(target=call, args=("logout2", lambda: core.logout_provider("p", owner="bob")))]
        for w in ws:
            w.start()
            self.assertTrue(spy.waiters.acquire(timeout=10))
        for w in ws:
            w.join(10)
        self.assertEqual({k: v for k, v in res.items() if k != "refresh"},
                         {"logout1": "503", "remove": "503", "logout2": "503"})
        go.set()
        rt.join(10)
        live = core._credentials[("local", "p")]
        self.assertEqual(res["refresh"], live.access_token)
        self.assertEqual(live.refresh_token, fas.rt)
        self.assertEqual(st.load("p").refresh_token, fas.rt)  # type: ignore[union-attr]
        with core._state_lock:
            self.assertEqual(core._credential_tombstones.get("p", 0), tomb0)
            self.assertTrue(core._credentials[("bob", "p")].save_pending)
            self.assertIn("p", core._providers)

    def test_v5_refresh_finishing_while_a_logout_waits_keeps_its_token_when_that_logout_times_out(self) -> None:
        fas, st, core, spy, arrived, go = self._setup()
        at0 = core._credentials[("local", "p")].access_token
        saving, finish = threading.Event(), threading.Event()
        real_save = st.save

        def slow_save(account: str, record: OAuthTokenRecord) -> None:
            saving.set()
            self.assertTrue(finish.wait(10))
            real_save(account, record)

        res: dict[str, str] = {}

        def refresh() -> None:
            try:
                res["refresh"] = core._single_flight_refresh("local", "p", at0)
            except Exception as exc:  # noqa: BLE001
                res["refresh"] = type(exc).__name__

        rt = threading.Thread(target=refresh)
        with mock.patch.object(st, "save", side_effect=slow_save):
            rt.start()
            self.assertTrue(arrived.wait(10))
            self.assertTrue(spy.waiters.acquire(timeout=10))
            core._admin_refresh_lock_timeout_s = 0.5
            lt = threading.Thread(target=lambda: res.update(logout=_busy(lambda: core.logout_provider("p"))))
            lt.start()
            self.assertTrue(spy.waiters.acquire(timeout=10))  # the logout is waiting
            go.set()  # the token answer arrives; the refresh checks the tombstone, then saves
            if saving.wait(5):
                lt.join(10)  # the logout gives up while the refresh still holds the lock
                finish.set()
            rt.join(10)
            lt.join(10)
        self.assertEqual(res.get("logout"), "503")
        self.assertNotEqual(res["refresh"], "NeedsAuthError", "the refresh threw away its rotated token")
        self.assertEqual(st.load("p").refresh_token, fas.rt)  # type: ignore[union-attr]
        self.assertEqual(core._credentials[("local", "p")].refresh_token, fas.rt)

    def test_v5_logout_that_commits_after_waiting_leaves_no_token_and_revokes_the_rotated_one(self) -> None:
        fas, st, core, spy, arrived, go = self._setup()
        at0 = core._credentials[("local", "p")].access_token
        write_recovery_file("p", st.load("p"), recovery_dir=self.rdir)  # type: ignore[arg-type]
        res: dict[str, Any] = {}
        rt = threading.Thread(target=lambda: res.update(refresh=_busy(lambda: core._single_flight_refresh("local", "p", at0))))
        rt.start()
        self.assertTrue(arrived.wait(10))
        self.assertTrue(spy.waiters.acquire(timeout=10))
        lt = threading.Thread(target=lambda: res.update(logout=core.logout_provider("p")))
        lt.start()
        self.assertTrue(spy.waiters.acquire(timeout=10))
        go.set()
        rt.join(10)
        lt.join(10)
        self.assertTrue(res["logout"]["logged_out"])
        self.assertIsNone(st.load("p"))
        self.assertNotIn(("local", "p"), core._credentials)
        self.assertEqual(self.files(), [])
        self.assertIn(fas.rt, {r.get("token") for r in fas.revocations})

    def test_v5_manual_refresh_reports_needs_auth_when_a_logout_commits_right_after_it(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        core, _log = self.core(st, f"{fas.B}/mcp")
        mock_login(core, "p", fas)

        def logout_now(*_a: Any) -> bool:
            core.logout_provider("p")  # commits between the refresh and the reply it builds
            return True

        from bouncer.server import NeedsAuthError

        with mock.patch.object(core, "_retry_pending_save", side_effect=logout_now), self.assertRaises(NeedsAuthError):
            core.force_refresh("p")
        self.assertIsNone(st.load("p"))

    def test_v5_logout_waits_for_another_process_holding_the_account_lock(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        core, _log = self.core(st, f"{fas.B}/mcp")
        mock_login(core, "p", fas)
        lock_file = core._refresh_lock_file("p")
        assert lock_file is not None
        holder = self.hold_flock(lock_file)  # e.g. an offline CLI refresh of the same account
        core._admin_refresh_lock_timeout_s = 0.3
        with self.assertRaises(ProviderBusyError):
            core.logout_provider("p")
        self.assertIsNotNone(st.load("p"))
        self.assertIn(("local", "p"), core._credentials)
        holder.release()  # type: ignore[attr-defined]
        self.assertTrue(core.logout_provider("p")["logged_out"])
        self.assertIsNone(st.load("p"))


def _busy(fn: Any) -> Any:
    try:
        return fn()
    except ProviderBusyError:
        return "503"
    except Exception as exc:  # noqa: BLE001
        return type(exc).__name__


# ----------------------------------------------------------------------
# V12 / U7: the refresh-lock wait follows the upstream timeout plus a margin
# ----------------------------------------------------------------------
class U7LockWaitTests(_Base):
    def _waits(self, upstream_timeout_s: float) -> tuple[list[float], list[float]]:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        core, _log = self.core(st, f"{fas.B}/mcp")
        mock_login(core, "p", fas)
        core2 = BouncerCore(token_store=st, audit_dir=self.dir / "audit2", log_stream=io.StringIO(),
                            upstream_timeout_s=upstream_timeout_s,
                            providers=[ProviderConfig(name="p", mcp_url=f"{fas.B}/mcp", token_store=st, store_account="p")])
        self.addCleanup(core2.shutdown)
        core2._upstream_timeout_s = 10.0  # only the lock waits computed at start-up are under test
        core2.register_oauth_record("local", "p", st.load("p"))  # type: ignore[arg-type]
        spy = _SpyLock(core2._get_refresh_lock("p"))
        core2._refresh_locks["p"] = spy  # type: ignore[assignment]
        xproc: list[float] = []
        real = O.cross_process_lock

        def rec_lock(path: Any, *, timeout_s: float = REFRESH_LOCK_TIMEOUT_S) -> Any:
            xproc.append(timeout_s)
            return real(path, timeout_s=timeout_s)

        with mock.patch("bouncer.server.cross_process_lock", side_effect=rec_lock):
            core2.force_refresh("p")
        self.assertEqual(fas.refresh_count(), 1)
        return spy.timeouts, xproc

    def test_u7_refresh_lock_waits_follow_the_upstream_timeout_plus_margin(self) -> None:
        for upstream in (0.5, 100.0):
            with self.subTest(upstream=upstream):
                thread_waits, xproc_waits = self._waits(upstream)
                floor = max(REFRESH_LOCK_TIMEOUT_S, upstream + 30.0)
                self.assertTrue(thread_waits and xproc_waits)
                self.assertGreaterEqual(thread_waits[0], floor)
                self.assertGreaterEqual(xproc_waits[0], upstream + 30.0 - 1.0)
                self.assertGreaterEqual(xproc_waits[0], REFRESH_LOCK_TIMEOUT_S - 1.0)
                shutil.rmtree(self.dir / "audit2", True)


# ----------------------------------------------------------------------
# Follow-up review of V2/V5 (five points)
# ----------------------------------------------------------------------
class V2FollowUpTests(_Base):
    URL = "http://127.0.0.1:9/mcp"

    def test_r2_1_a_recovery_file_being_written_is_never_seen_half_written(self) -> None:
        st = FileTokenStore(self.tok)
        st.save("p", _rec(self.URL, "OLD3", 3))
        paused, resume = threading.Event(), threading.Event()
        real_write = os.write

        def slow_write(fd: int, data: Any) -> int:
            if threading.current_thread().name == "rec-writer" and not paused.is_set():
                paused.set()
                self.assertTrue(resume.wait(10))
            return real_write(fd, data)

        out: list[Path] = []
        w = threading.Thread(target=lambda: out.append(write_recovery_file("p", _rec(self.URL, "LOGIN9", 9), recovery_dir=self.rdir)),
                             name="rec-writer")
        with mock.patch.object(O.os, "write", side_effect=slow_write):
            w.start()
            self.assertTrue(paused.wait(10))
            warnings: list[str] = []
            self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir, warn=warnings.append)[0], "none")
            self.assertEqual(discard_recovery_files(self.rdir, "p", up_to_generation=100, warn=warnings.append), 0)
            self.assertFalse([n for n in self.files() if not n.startswith(".")], "a half-written file carries a recovery name")
            resume.set()
            w.join(10)
        self.assertEqual(warnings, [])
        self.assertEqual(self.files(), [out[0].name])
        self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir)[0], "imported")
        self.assertEqual(st.load("p").access_token, "AT_FAKE_LOGIN9")  # type: ignore[union-attr]

    def test_r2_1_temporary_files_are_never_imported_and_crash_leftovers_are_removed(self) -> None:
        st = FileTokenStore(self.tok)
        self.rdir.mkdir(parents=True, mode=0o700)
        payload = json.dumps({"account": "p", "saved_at": 1.0, "record": _rec(self.URL, "TMP", 50).to_dict()}).encode()
        for name, age in ((".p-1-fresh001.json.tmp", 0), (".p-1-stale001.json.tmp", 3600)):
            fd = os.open(self.rdir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, payload)
            os.close(fd)
            os.utime(self.rdir / name, (time.time() - age, time.time() - age))
        self.assertEqual(import_recovery_file(st, "p", recovery_dir=self.rdir)[0], "none")
        self.assertIsNone(st.load("p"))
        self.assertEqual(self.files(), [".p-1-fresh001.json.tmp"])  # the crash leftover is gone
        discard_recovery_files(self.rdir, "p")  # logout: the temporary file goes too
        self.assertEqual(self.files(), [])

    def test_r2_2_deferred_login_is_never_replaced_by_a_refresh_of_the_old_login(self) -> None:
        st = FileTokenStore(self.tok)
        st.save("p", _rec(self.URL, "OLD", 5, obtained_at=100.0))
        core, _log = self.core(st, self.URL)
        core._save_retry_stop.set()
        core._refresh_lock_timeout_s = 0.3
        lock_file = core._refresh_lock_file("p")
        holding, release, done = threading.Event(), threading.Event(), threading.Event()

        def other_refresh() -> None:  # another holder of the account lock refreshes the OLD login
            with O.cross_process_lock(lock_file, timeout_s=5):
                holding.set()
                self.assertTrue(release.wait(10))
                st.save("p", _rec(self.URL, "OLD_ROTATED", 6, obtained_at=100.0))  # a refresh keeps obtained_at
            done.set()

        t = threading.Thread(target=other_refresh)
        t.start()
        self.assertTrue(holding.wait(10))
        login = _rec(self.URL, "NEW_LOGIN", 0, obtained_at=200.0)
        rec, pending, _err = core._persist_new_login("local", "p", login, min_generation=0)
        self.assertTrue(pending)
        self.assertEqual(rec.generation, 6)
        release.set()
        t.join(10)
        self.assertTrue(done.is_set())
        self.assertTrue(core._retry_pending_save("local", "p"))
        self.assertEqual(core._credentials[("local", "p")].access_token, "AT_FAKE_NEW_LOGIN")
        stored = st.load("p")
        assert stored is not None
        self.assertEqual((stored.access_token, stored.generation), ("AT_FAKE_NEW_LOGIN", 7))

    def test_r2_2_a_deferred_login_written_at_shutdown_outranks_the_store_at_restart(self) -> None:
        st = FileTokenStore(self.tok)
        st.save("p", _rec(self.URL, "OLD", 5, obtained_at=100.0))
        core, _log = self.core(st, self.URL)
        core._save_retry_stop.set()
        core.register_oauth_record("local", "p", _rec(self.URL, "NEW_LOGIN", 6, obtained_at=200.0), save_pending=True,
                                   save_error="deferred", pending_login=True)
        st.save("p", _rec(self.URL, "OLD_ROTATED", 6, obtained_at=100.0))  # another process's refresh of the old login
        with mock.patch.object(core, "_retry_pending_save", return_value=False), contextlib.redirect_stderr(io.StringIO()):
            core.flush_pending_saves()
        core2, _ = self.core(st, self.URL)
        core2.import_recovery_at_startup("local", "p")
        self.assertEqual(st.load("p").access_token, "AT_FAKE_NEW_LOGIN")  # type: ignore[union-attr]

    def test_r2_3_provider_add_with_a_busy_lock_answers_503_and_deletes_nothing(self) -> None:
        from bouncer.cli import _unix_api_request
        from bouncer.grants_store import GrantStore
        from bouncer.server import BouncerServer

        st = FileTokenStore(self.tok)
        sock = self.dir / "s.sock"
        srv = BouncerServer("127.0.0.1", 0, providers=[], token_store=st, grants_store=GrantStore(self.dir / "g.json"),
                            socket_path=sock, log_stream=io.StringIO(), allow_dynamic_providers=True)
        self.assertNotEqual(int(srv.server_address[1]), 8090)
        srv.start_background()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        srv.core._admin_refresh_lock_timeout_s = 0.3
        st.save("q", _rec("http://127.0.0.1:9/other", "HOLDER", 4))  # what the lock holder just saved
        kept = write_recovery_file("q", _rec("http://127.0.0.1:9/other", "HOLDER_ROT", 5), recovery_dir=self.rdir)
        lock_file = O.refresh_lock_path_for(st, "q")
        assert lock_file is not None
        self.hold_flock(lock_file)
        code, data = _unix_api_request(sock, "POST", "/admin/providers",
                                       {"name": "q", "url": "http://127.0.0.1:9/q", "auth": "static", "token": "STATIC_FAKE_Q"})
        self.assertEqual(code, 503, data)
        self.assertIn("busy", data["error"])
        self.assertIn("try again", data["error"])
        self.assertEqual(st.load("q").access_token, "AT_FAKE_HOLDER")  # type: ignore[union-attr]
        self.assertTrue(kept.exists())
        self.assertNotIn("q", srv.core._providers)

    def test_r2_4_full_discard_removes_every_file_of_the_account(self) -> None:
        a = write_recovery_file("p", _rec(self.URL, "LOOSE", 1), recovery_dir=self.rdir)
        os.chmod(a, 0o644)
        b = write_recovery_file("p", _rec(self.URL, "LINKED", 2), recovery_dir=self.rdir)
        os.link(b, self.dir / "twin.json")
        (self.rdir / "p-3-quarant1.json.bad").write_bytes(b"x")
        (self.rdir / ".p-4-tempfil1.json.tmp").write_bytes(b"x")
        target = self.dir / "target.json"
        target.write_text("keep me")
        (self.rdir / "p-5-symlink1.json").symlink_to(target)
        # A record of another account whose name maps to the same file prefix stays.
        other = write_recovery_file("p/", _rec(self.URL, "OTHER", 1), recovery_dir=self.rdir)
        self.assertTrue(other.name.startswith("p-"))
        warnings: list[str] = []
        discard_recovery_files(self.rdir, "p", warn=warnings.append)
        self.assertEqual(self.files(), [other.name])
        self.assertEqual(target.read_text(), "keep me")
        self.assertFalse(any("AT_FAKE" in w for w in warnings))

    def test_r2_5_login_is_stored_when_the_lock_file_cannot_be_opened(self) -> None:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        core, log = self.core(st, f"{fas.B}/mcp")
        lock_file = core._refresh_lock_file("p")
        assert lock_file is not None
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        lock_file.mkdir()  # opening it O_RDWR fails (EISDIR)
        out = mock_login(core, "p", fas)
        self.assertFalse(out["save_pending"], out.get("save_error"))
        self.assertIsNotNone(st.load("p"))
        self.assertIn("in-process lock only", log.getvalue())

    def test_r2_5_pending_save_and_startup_import_work_when_the_lock_file_cannot_be_opened(self) -> None:
        st = FlakyFileStore(self.tok)
        core, _log = self.core(st, self.URL)
        core._save_retry_stop.set()
        lock_file = core._refresh_lock_file("p")
        assert lock_file is not None
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        lock_file.mkdir()
        core.register_oauth_record("local", "p", _rec(self.URL, "PENDING", 2), save_pending=True, save_error="x")
        self.assertTrue(core._retry_pending_save("local", "p"))
        self.assertEqual(st.load("p").access_token, "AT_FAKE_PENDING")  # type: ignore[union-attr]
        write_recovery_file("p", _rec(self.URL, "RECOVERED", 3), recovery_dir=self.rdir)
        core2, _ = self.core(st, self.URL)
        core2.import_recovery_at_startup("local", "p")
        self.assertEqual(st.load("p").access_token, "AT_FAKE_RECOVERED")  # type: ignore[union-attr]


# ----------------------------------------------------------------------
# T6 after V5: the refresh's tombstone checks, reached by a credential registered without the account lock
# (a login whose save was deferred because the lock stayed busy) while the refresh is in flight.
# ----------------------------------------------------------------------
class T6TombstoneAfterV5Tests(_Base):
    def _setup(self) -> tuple[FakeAS, FileTokenStore, BouncerCore, threading.Event, threading.Event]:
        fas = self.fake_as()
        st = FileTokenStore(self.tok)
        core, _log = self.core(st, f"{fas.B}/mcp")
        mock_login(core, "p", fas)
        core._save_retry_stop.set()  # the explicit retry below is the only one
        arrived, go = threading.Event(), threading.Event()
        real = O.refresh_token_ex

        def held_refresh(*a: Any, **k: Any) -> Any:
            arrived.set()
            self.assertTrue(go.wait(10))
            return real(*a, **k)

        p = mock.patch("bouncer.server.oauth_refresh_token_ex", side_effect=held_refresh)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(go.set)
        return fas, st, core, arrived, go

    def _deferred_login(self, core: BouncerCore, fas: FakeAS) -> None:
        core._refresh_lock_timeout_s = 0.3  # the in-flight refresh holds the account lock past this
        old = core._credentials[("local", "p")].oauth_record
        assert old is not None and old.obtained_at is not None
        new = OAuthTokenRecord(mcp_url=f"{fas.B}/mcp", access_token="AT_FAKE_NEW_LOGIN_T6",
                               refresh_token="RT_FAKE_NEW_LOGIN_T6", token_endpoint=f"{fas.B}/token",
                               expires_at=time.time() + 3600, updated_at=time.time(),
                               obtained_at=old.obtained_at + 1.0)  # signed in after the old login
        _rec, pending, _err = core._persist_new_login("local", "p", new, min_generation=0)
        self.assertTrue(pending)

    def _check_outcome(self, st: FileTokenStore, core: BouncerCore, res: dict[str, str], old_at: str) -> None:
        self.assertEqual(res["refresh"], "NeedsAuthError")
        cred = core._credentials[("local", "p")]
        self.assertEqual(cred.access_token, "AT_FAKE_NEW_LOGIN_T6", "the refresh of the old login replaced the new one")
        self.assertTrue(cred.save_pending and cred.pending_login)
        self.assertTrue(core._retry_pending_save("local", "p"))
        stored = st.load("p")
        assert stored is not None
        self.assertEqual(stored.access_token, "AT_FAKE_NEW_LOGIN_T6")
        self.assertNotEqual(stored.access_token, old_at)
        self.assertEqual(self.files(), [])

    def _refresh_thread(self, core: BouncerCore, at0: str, res: dict[str, str]) -> threading.Thread:
        def run() -> None:
            try:
                res["refresh"] = core._single_flight_refresh("local", "p", at0)
            except Exception as exc:  # noqa: BLE001
                res["refresh"] = type(exc).__name__

        return threading.Thread(target=run)

    def test_t6_presave_check_keeps_a_rotated_old_login_out_of_the_store(self) -> None:
        fas, st, core, arrived, go = self._setup()
        at0 = core._credentials[("local", "p")].access_token
        saved: list[str] = []
        real_save = st.save

        def spy_save(account: str, record: OAuthTokenRecord) -> None:
            saved.append(record.access_token)
            real_save(account, record)

        res: dict[str, str] = {}
        rt = self._refresh_thread(core, at0, res)
        with mock.patch.object(st, "save", side_effect=spy_save):
            rt.start()
            self.assertTrue(arrived.wait(10))  # the token request of the OLD login is in flight
            self._deferred_login(core, fas)
            go.set()
            rt.join(10)
        self.assertEqual(saved, [], "the rotated token of the old login was written over the newer login")
        self.assertEqual(st.load("p").access_token, at0)  # type: ignore[union-attr]
        self._check_outcome(st, core, res, at0)

    def test_t6_postsave_check_keeps_the_newer_login_in_memory(self) -> None:
        fas, st, core, arrived, go = self._setup()
        at0 = core._credentials[("local", "p")].access_token
        saving, finish = threading.Event(), threading.Event()
        real_save = st.save

        def slow_save(account: str, record: OAuthTokenRecord) -> None:
            saving.set()
            self.assertTrue(finish.wait(10))
            real_save(account, record)

        res: dict[str, str] = {}
        rt = self._refresh_thread(core, at0, res)
        with mock.patch.object(st, "save", side_effect=slow_save):
            rt.start()
            self.assertTrue(arrived.wait(10))
            go.set()
            self.assertTrue(saving.wait(10))  # past the pre-save check, inside the store save
            self._deferred_login(core, fas)
            finish.set()
            rt.join(10)
        self._check_outcome(st, core, res, at0)


# ----------------------------------------------------------------------
# A deferred server sign-in never overwrites a sign-in made later elsewhere (sign-in times: obtained_at)
# ----------------------------------------------------------------------
class DeferredLoginVsNewerSignInTests(_Base):
    URL = "http://127.0.0.1:9/mcp"

    def _core_with_deferred_login(self, st: FileTokenStore) -> BouncerCore:
        st.save("p", _rec(self.URL, "OLD", 5, obtained_at=100.0))
        core, _log = self.core(st, self.URL)
        core._save_retry_stop.set()
        core.register_oauth_record("local", "p", _rec(self.URL, "SERVER_T0", 6, obtained_at=200.0), save_pending=True,
                                   save_error="deferred", pending_login=True)
        return core

    def test_retry_adopts_a_sign_in_stored_later_by_another_process(self) -> None:
        st = FileTokenStore(self.tok)
        core = self._core_with_deferred_login(st)
        st.save("p", _rec(self.URL, "CLI_T1", 6, obtained_at=300.0))  # `bouncer auth login` while the save waited
        self.assertTrue(core._retry_pending_save("local", "p"))
        self.assertEqual(st.load("p").access_token, "AT_FAKE_CLI_T1")  # type: ignore[union-attr]
        cred = core._credentials[("local", "p")]
        self.assertEqual(cred.access_token, "AT_FAKE_CLI_T1")
        self.assertFalse(cred.save_pending or cred.pending_login)

    def test_retry_keeps_a_stored_sign_in_of_the_same_time(self) -> None:
        st = FileTokenStore(self.tok)
        core = self._core_with_deferred_login(st)
        st.save("p", _rec(self.URL, "SAME_TIME", 6, obtained_at=200.0))
        self.assertTrue(core._retry_pending_save("local", "p"))
        self.assertEqual(st.load("p").access_token, "AT_FAKE_SAME_TIME")  # type: ignore[union-attr]

    def test_retry_adopts_a_later_sign_in_that_waits_in_a_recovery_file(self) -> None:
        st = FileTokenStore(self.tok)
        core = self._core_with_deferred_login(st)
        write_recovery_file("p", _rec(self.URL, "CLI_T1_REC", 6, obtained_at=300.0), recovery_dir=self.rdir)
        self.assertTrue(core._retry_pending_save("local", "p"))
        self.assertEqual(st.load("p").access_token, "AT_FAKE_CLI_T1_REC")  # type: ignore[union-attr]
        self.assertEqual(core._credentials[("local", "p")].access_token, "AT_FAKE_CLI_T1_REC")
        self.assertEqual(self.files(), [])

    def test_shutdown_writes_no_recovery_file_for_a_deferred_sign_in_older_than_the_store(self) -> None:
        st = FileTokenStore(self.tok)
        core = self._core_with_deferred_login(st)
        st.save("p", _rec(self.URL, "CLI_T1", 6, obtained_at=300.0))
        with mock.patch.object(core, "_retry_pending_save", return_value=False), contextlib.redirect_stderr(io.StringIO()):
            core.flush_pending_saves()
        self.assertEqual(self.files(), [])
        core2, _ = self.core(st, self.URL)
        core2.import_recovery_at_startup("local", "p")
        self.assertEqual(st.load("p").access_token, "AT_FAKE_CLI_T1")  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
