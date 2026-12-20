"""Round-6 fixes in the audit store (V3, V9) and small stdio/service points (V10, V12 U2/U26).

Every test uses its own temporary folder, random ports and fakes; nothing here touches the default
config or state folders, launchctl, brew, uv or the Keychain.
"""

from __future__ import annotations

import errno
import http.client
import io
import json
import os
import random
import shutil
import tempfile
import time
import unittest
from datetime import date, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

import bouncer.audit_store as aud
from bouncer.audit_store import AuditStore


def _priv_dir(test: unittest.TestCase, prefix: str = "r6aud-") -> Path:
    d = Path(os.path.realpath(tempfile.mkdtemp(prefix=prefix, dir="/tmp")))
    os.chmod(d, 0o700)
    test.addCleanup(shutil.rmtree, d, True)
    return d


def _totals(entries: list[dict[str, Any]]) -> tuple[int, int]:
    """(full entries, decisions counted inside summary entries)."""
    full = sum(1 for e in entries if e.get("decision") != "summary")
    summed = sum(int(e.get("count") or 0) for e in entries if e.get("decision") == "summary")
    return full, summed


def _disk_entries(ad: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in sorted(ad.glob("audit-*.jsonl")):
        for raw in p.read_bytes().splitlines():
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                continue  # a half line left by a failed write is skipped by the loader too
            out.append(rec)
    return out


def _restart_total(ad: Path) -> int:
    fresh = AuditStore(ad, max_memory_entries=100_000, max_folder_bytes=10**9)
    full, summed = _totals(fresh.query())
    return full + summed


class _Day:
    def __init__(self, day: date) -> None:
        self.day = day

    def __call__(self) -> date:
        return self.day


class _DiskFault:
    """Patches `_write_all` so that the next `n` writes append part of their bytes and then fail with ENOSPC."""

    def __init__(self, test: unittest.TestCase) -> None:
        self.fail_next = 0
        self.calls = 0
        real = aud._write_all

        def fake(fd: int, data: bytes) -> None:
            self.calls += 1
            if self.fail_next > 0:
                self.fail_next -= 1
                os.write(fd, data[: max(1, len(data) // 2)])  # a partial append, as a filling disk does
                raise OSError(errno.ENOSPC, "No space left on device (injected)")
            real(fd, data)

        p = mock.patch.object(aud, "_write_all", fake)
        p.start()
        test.addCleanup(p.stop)


class AuditCountsMatchTests(unittest.TestCase):
    """V3: for any sequence of appends, limits and write failures the live view and the disk give the same totals."""

    DAY = date(2026, 12, 20)

    def assert_invariant(self, store: AuditStore, ad: Path | None, decisions: int) -> None:
        st = store.stats()
        live_full, live_sum = _totals(store.query())
        self.assertEqual(live_full + live_sum + st["pending_counts"], decisions, ("live", st))
        if ad is not None:
            disk_full, disk_sum = _totals(_disk_entries(ad))
            self.assertEqual(
                disk_full + disk_sum + st["pending_entries"] + st["pending_counts"], decisions, ("disk", st)
            )

    def test_day_share_entry_is_not_also_a_full_live_entry(self) -> None:
        # Verifier's case 1: 40 allowed entries, a 2 000-byte day share.
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=16_000, max_day_bytes=2_000, summary_interval_s=0.1,
                           max_denied_per_grant_per_sec=100, clock=lambda: self.DAY)
        for i in range(40):
            store.append({"ts": time.time(), "decision": "allowed", "grant_id": "g1", "tool": f"p__t{i}", "pad": "x" * 200})
        store.flush()
        live_full, live_sum = _totals(store.query())
        disk_full, disk_sum = _totals(_disk_entries(ad))
        self.assertGreater(disk_sum, 0, "the day share never applied")
        self.assertEqual((live_full, live_sum), (disk_full, disk_sum))
        self.assertEqual(live_full + live_sum, 40)
        self.assertEqual(_restart_total(ad), 40)

    def test_summary_write_failure_keeps_counts_until_a_write_succeeds(self) -> None:
        # Verifier's case 3: the flush that writes the summary fails with ENOSPC.
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=1_000_000, summary_interval_s=3600,
                           max_denied_per_grant_per_sec=1, clock=lambda: self.DAY)
        for i in range(5):
            store.append({"ts": time.time(), "decision": "denied", "grant_id": "g1", "tool": f"t{i}"})
        fault = _DiskFault(self)
        fault.fail_next = 1
        store.flush()
        self.assertEqual(_totals(store.query()), (1, 0), "a summary that was not written is shown as written")
        self.assertEqual(store.stats()["pending_counts"], 4)
        self.assertFalse(store.healthy)
        self.assert_invariant(store, ad, 5)
        store.flush()
        self.assertEqual(_totals(_disk_entries(ad)), (1, 4))
        self.assertEqual(_totals(store.query()), (1, 4))
        self.assertEqual(store.stats()["pending_counts"], 0)
        store.flush()  # nothing left: a further flush writes nothing twice
        self.assertEqual(_totals(_disk_entries(ad)), (1, 4))
        self.assertEqual(_restart_total(ad), 5)

    def test_write_fails_twice_then_succeeds_without_loss_or_duplicates(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=1_000_000, max_day_bytes=4_000, summary_interval_s=0,
                           max_denied_per_grant_per_sec=2, lock_backoff_s=0, clock=lambda: self.DAY)
        fault = _DiskFault(self)
        decisions = 0
        for i in range(6):
            store.append({"decision": "allowed", "grant_id": "ok", "seq": i})
            decisions += 1
        fault.fail_next = 2
        for i in range(6, 12):
            store.append({"decision": "allowed", "grant_id": "ok", "seq": i, "pad": "p" * 300})
            store.append({"decision": "denied", "grant_id": "bad", "seq": 100 + i})
            decisions += 2
            self.assert_invariant(store, ad, decisions)
        self.assertEqual(fault.fail_next, 0)
        store.flush()
        self.assert_invariant(store, ad, decisions)
        self.assertEqual(store.stats()["pending_entries"] + store.stats()["pending_counts"], 0)
        seqs = [e["seq"] for e in _disk_entries(ad) if "seq" in e]
        self.assertEqual(len(seqs), len(set(seqs)), f"an entry was written twice: {sorted(seqs)}")
        self.assertEqual(sum(_totals(_disk_entries(ad))), decisions)
        self.assertEqual(sum(_totals(store.query())), decisions)
        self.assertEqual(_restart_total(ad), decisions)

    def test_partial_write_that_cannot_be_cut_back_is_neither_lost_nor_duplicated(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=1_000_000, summary_interval_s=0,
                           max_denied_per_grant_per_sec=1, lock_backoff_s=0, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "seq": 0})
        with mock.patch.object(aud, "_acquire_flock_with_timeout", return_value=False):
            for i in range(1, 5):
                store.append({"decision": "allowed", "seq": i, "pad": "z" * 50})
            store.append({"decision": "denied", "grant_id": "d", "seq": 90})
            store.append({"decision": "denied", "grant_id": "d", "seq": 91})
        fault = _DiskFault(self)
        fault.fail_next = 1
        with mock.patch.object(aud.os, "ftruncate", side_effect=OSError(errno.EIO, "cannot truncate (injected)")):
            store.append({"decision": "allowed", "seq": 5})
        self.assert_invariant(store, ad, 8)
        store.append({"decision": "allowed", "seq": 6})
        store.flush()
        self.assert_invariant(store, ad, 9)
        seqs = sorted(e["seq"] for e in _disk_entries(ad) if "seq" in e)
        self.assertEqual(seqs, sorted(set(seqs)), "an entry was written twice")
        self.assertEqual(sum(_totals(_disk_entries(ad))), 9)
        self.assertEqual(_restart_total(ad), 9)
        self.assertGreaterEqual(AuditStore(ad).corrupt_lines, 1, "the half line should be the only casualty")

    def test_failure_in_the_middle_of_the_daily_roll_over(self) -> None:
        ad = _priv_dir(self)
        clock = _Day(self.DAY)
        store = AuditStore(ad, max_folder_bytes=1_000_000, summary_interval_s=3600,
                           max_denied_per_grant_per_sec=1, lock_backoff_s=0, clock=clock)
        fault = _DiskFault(self)
        for i in range(8):
            store.append({"decision": "denied", "grant_id": "g", "seq": i})
        store.append({"decision": "allowed", "grant_id": "g", "seq": 50})
        decisions = 9
        clock.day = self.DAY + timedelta(days=1)
        fault.fail_next = 1  # the roll-over write (entry + forced summary) fails half-way
        store.append({"decision": "allowed", "grant_id": "g", "seq": 51})
        decisions += 1
        self.assert_invariant(store, ad, decisions)
        self.assertGreater(store.stats()["pending_counts"], 0)
        self.assertEqual(_restart_total(ad), decisions - store.stats()["pending_entries"] - store.stats()["pending_counts"])
        # The next ordinary append is still the roll-over write: it carries the forced summary.
        store.append({"decision": "allowed", "grant_id": "g", "seq": 52})
        decisions += 1
        self.assertEqual(store.stats()["pending_counts"], 0)
        self.assert_invariant(store, ad, decisions)
        seqs = [e["seq"] for e in _disk_entries(ad) if "seq" in e]
        self.assertEqual(len(seqs), len(set(seqs)))
        self.assertTrue((ad / f"audit-{(self.DAY + timedelta(days=1)).isoformat()}.jsonl").exists())
        self.assertEqual(_restart_total(ad), decisions)

    def test_pending_state_is_bounded_and_overflow_is_counted_and_written(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**8, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "seq": -1})
        bound = 25
        with mock.patch.object(aud, "_MAX_PENDING_ENTRIES", bound), \
                mock.patch.object(aud.os, "open", side_effect=OSError(errno.ENOSPC, "disk full (injected)")):
            for i in range(200):
                store.append({"decision": "allowed", "seq": i})
                self.assertLessEqual(store.stats()["pending_entries"], bound + 1)
            self.assert_invariant(store, None, 201)
            self.assertEqual(store.stats()["pending_entries"], bound)
            self.assertEqual(store.stats()["pending_counts"], 200 - bound)
            self.assertEqual(sum(_totals(store.query())), 1 + bound, "an overflowed entry is shown as a full entry")
        store.flush()
        recs = _disk_entries(ad)
        overflow = [r for r in recs if r.get("reason") == "pending_overflow"]
        self.assertEqual(len(overflow), 1)
        self.assertEqual(overflow[0]["count"], 200 - bound)
        self.assertEqual(sum(_totals(recs)), 201)
        self.assertEqual(sum(_totals(store.query())), 201)
        self.assertEqual(_restart_total(ad), 201)

    def test_lock_back_off_path_keeps_every_decision(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**8, lock_backoff_s=3600, max_denied_per_grant_per_sec=2,
                           summary_interval_s=0, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "seq": -1})
        with mock.patch.object(aud, "_acquire_flock_with_timeout", return_value=False), \
                mock.patch.object(aud, "_MAX_PENDING_ENTRIES", 10):
            for i in range(30):
                store.append({"decision": "allowed", "seq": i})
                store.append({"decision": "denied", "grant_id": "d", "seq": 1000 + i})
            self.assert_invariant(store, ad, 61)
            store.flush()  # flush ignores the back-off but the lock is still held: nothing may be lost
            self.assert_invariant(store, ad, 61)
        store.flush()
        self.assertEqual(store.stats()["pending_entries"] + store.stats()["pending_counts"], 0)
        self.assertEqual(sum(_totals(_disk_entries(ad))), 61)
        self.assertEqual(_restart_total(ad), 61)

    def test_memory_only_mode_shows_counted_entries(self) -> None:
        store = AuditStore(None, max_denied_per_grant_per_sec=1, summary_interval_s=3600)
        for i in range(5):
            store.append({"decision": "denied", "grant_id": "g1", "tool": f"t{i}"})
        self.assert_invariant(store, None, 5)
        store.flush()
        self.assertEqual(_totals(store.query()), (1, 4))

    def test_unencodable_entry_is_still_counted(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "grant_id": "g", "arguments": {("tuple", "key"): 1}})
        store.append({"decision": "allowed", "grant_id": "g"})
        store.flush()
        self.assertEqual(sum(_totals(_disk_entries(ad))), 2)
        self.assertEqual(_restart_total(ad), 2)

    def test_property_random_sequences(self) -> None:
        """Random appends, limits, write failures (os.open, partial write, lock timeout), day changes, flushes."""
        for seed in range(12):
            with self.subTest(seed=seed):
                self._run_sequence(seed)

    def _run_sequence(self, seed: int) -> None:
        rng = random.Random(seed)
        memory_only = seed % 6 == 5
        ad = None if memory_only else _priv_dir(self)
        clock = _Day(self.DAY)
        store = AuditStore(
            ad, max_folder_bytes=10**8, max_day_bytes=rng.choice([0, 1500, 6000]),
            summary_interval_s=rng.choice([0.0, 3600.0]), lock_backoff_s=rng.choice([0.0, 0.0, 3600.0]),
            max_denied_per_grant_per_sec=rng.choice([1, 3]), max_memory_entries=100_000, clock=clock,
            retry_interval_s=0,  # the retry timer is tested on its own; here every write is driven by a step
            retention_days=0,  # a long run passes 30 days; retention pruning is outside the count
        )
        decisions = 0
        mode = "ok"
        real_write_all = aud._write_all
        real_open = os.open
        real_flock = aud._acquire_flock_with_timeout
        real_ftruncate = os.ftruncate

        def write_all(fd: int, data: bytes) -> None:
            if mode in ("partial", "nocut"):
                os.write(fd, data[: rng.randint(1, len(data))])
                raise OSError(errno.ENOSPC, "No space left on device (injected)")
            if mode == "nocut_nl":  # stops just before a newline: the half line is a complete JSON object
                cuts = [i for i, b in enumerate(data) if b == 0x0A]
                os.write(fd, data[: rng.choice(cuts)])
                raise OSError(errno.ENOSPC, "No space left on device (injected)")
            real_write_all(fd, data)

        def ftruncate(fd: int, length: int) -> None:
            if mode in ("nocut", "nocut_nl"):
                raise OSError(errno.EIO, "cannot truncate (injected)")
            real_ftruncate(fd, length)

        def fake_open(path: Any, flags: int, *a: Any) -> int:
            if mode == "open" and "audit-" in str(path):
                raise OSError(errno.ENOSPC, "disk full (injected)")
            return real_open(path, flags, *a)

        def flock(fd: int, op: int, timeout_s: float) -> bool:
            return False if mode == "lock" else real_flock(fd, op, timeout_s)

        with mock.patch.object(aud, "_write_all", write_all), mock.patch.object(aud.os, "open", fake_open), \
                mock.patch.object(aud, "_acquire_flock_with_timeout", flock), \
                mock.patch.object(aud.os, "ftruncate", ftruncate), \
                mock.patch.object(aud, "_MAX_PENDING_ENTRIES", 15):
            hold = 0
            for step in range(400):
                r = rng.random()
                if hold > 0:
                    hold -= 1  # a failure mode that lasts: the disk keeps failing for a long stretch
                    if hold == 0:
                        mode = "ok"
                if r < 0.08 and hold == 0:
                    mode = rng.choice(["ok", "ok", "open", "partial", "lock", "nocut", "nocut_nl"])
                    if mode != "ok" and rng.random() < 0.4:
                        hold = rng.randint(40, 150)
                elif r < 0.12:
                    clock.day = clock.day + timedelta(days=1)
                elif r < 0.17:
                    store.flush()
                else:
                    dec = rng.choice(["allowed", "allowed", "denied", "error", "shadowed"])
                    store.append({"decision": dec, "grant_id": f"g{rng.randint(0, 2)}", "seq": step,
                                  "pad": "x" * rng.choice([10, 400])})
                    decisions += 1
                self.assert_invariant(store, ad, decisions)
            mode = "ok"
            store._lock_backoff_until = 0.0
            store.flush()
            if ad is not None:
                self.assertLessEqual(store.stats()["pending_entries"], 15)
        self.assert_invariant(store, ad, decisions)
        st = store.stats()
        self.assertEqual(st["pending_entries"] + st["pending_counts"], 0, st)
        self.assertEqual(sum(_totals(store.query())), decisions)
        if ad is not None:
            seqs = [e["seq"] for e in _disk_entries(ad) if "seq" in e]
            self.assertEqual(len(seqs), len(set(seqs)), "an entry was written twice")
            self.assertEqual(_restart_total(ad), decisions)

    def test_shutdown_flush_on_a_real_server_writes_counts_once(self) -> None:
        from bouncer.server import BouncerServer, ProviderConfig

        ad = _priv_dir(self)
        srv = BouncerServer("127.0.0.1", 0, providers=[ProviderConfig(name="alpha", mcp_url="https://alpha.example.invalid/mcp")],
                            audit_dir=ad / "audit", log_stream=io.StringIO())
        port = int(srv.server_address[1])
        self.assertNotEqual(port, 8090)
        srv.start_background()
        stopped = False
        try:
            store = srv.core._audit_store
            store._max_denied_per_grant_per_sec = 3
            store._max_day_bytes = 900
            g = srv.core.mint_grant(owner="local", workflow="w", lane="l", run_id="r",
                                    allowed_tools=["alpha__only_this"], mode="live", ttl_seconds=600)
            n = 40
            for i in range(n):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request("POST", f"/mcp/{g['token']}", json.dumps({
                    "jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "alpha__other", "arguments": {}}}),
                    {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                     "Host": f"127.0.0.1:{port}"})
                r = c.getresponse()
                r.read()
                c.close()
                self.assertEqual(r.status, 200)
            srv.shutdown()
            srv.server_close()
            stopped = True
            def calls(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:  # leave out the grant_mint entry
                return [e for e in rows if e.get("grant_id") == g["grant_id"] and e.get("method") != "admin/grant_mint"]

            rows = calls(store.query())
            self.assertGreater(sum(1 for e in rows if e.get("reason") == "day_share_exceeded"), 0)
            self.assertEqual(sum(_totals(rows)), n, "live view after shutdown")
            fresh = AuditStore(ad / "audit", max_memory_entries=10_000)
            self.assertEqual(sum(_totals(calls(fresh.query()))), n, "restart")
        finally:
            if not stopped:
                srv.shutdown()
                srv.server_close()


class AuditFileHealthTests(unittest.TestCase):
    """V9: an unsound audit file keeps `audit_ok` false until a write to a sound file succeeds."""

    DAY = date(2026, 12, 20)

    def test_hard_link_keeps_health_false_past_the_window_and_clears_after_a_write(self) -> None:
        ad = _priv_dir(self)
        victim = ad.parent / (ad.name + "-victim.txt")
        victim.write_text("SAFE\n", encoding="utf-8")
        self.addCleanup(lambda: victim.unlink(missing_ok=True))
        today = ad / "audit-2026-12-20.jsonl"
        os.link(victim, today)
        store = AuditStore(ad, health_error_window_s=0.2, lock_backoff_s=0, clock=lambda: self.DAY)
        store.append({"decision": "denied", "tool": "evil"})
        self.assertFalse(store.healthy)
        time.sleep(0.35)
        self.assertFalse(store.healthy, "health turned true while the hard link is still there")
        self.assertEqual(victim.read_text(encoding="utf-8"), "SAFE\n")
        victim.unlink()  # the audit file has one link again
        time.sleep(0.25)
        self.assertFalse(store.healthy, "health turned true before any write succeeded")
        store.append({"decision": "allowed", "tool": "ok"})
        self.assertTrue(store.healthy)
        tools = [e.get("tool") for e in _disk_entries(ad)]
        self.assertEqual(tools[-2:], ["evil", "ok"], "the refused entry was not written after the fix")

    def test_symlinked_today_file_keeps_health_false(self) -> None:
        ad = _priv_dir(self)
        target = ad.parent / (ad.name + "-target.txt")
        target.write_text("", encoding="utf-8")
        self.addCleanup(lambda: target.unlink(missing_ok=True))
        today = ad / "audit-2026-12-20.jsonl"
        today.symlink_to(target)
        store = AuditStore(ad, health_error_window_s=0.1, lock_backoff_s=0, clock=lambda: self.DAY)
        store.append({"decision": "denied", "tool": "x"})
        time.sleep(0.25)
        self.assertFalse(store.healthy)
        self.assertEqual(target.read_text(encoding="utf-8"), "")
        today.unlink()
        store.append({"decision": "allowed", "tool": "y"})
        self.assertTrue(store.healthy)

    def test_unsound_file_keeps_health_false_with_nothing_pending(self) -> None:
        # The pending rule (V3 follow-up) also keeps health false while the refused entry waits; here nothing
        # waits, so only the V9 sticky error can keep it false.
        for kind in ("hardlink", "symlink"):
            with self.subTest(kind=kind):
                ad = _priv_dir(self)
                other = ad.parent / (ad.name + "-other.txt")
                other.write_text("", encoding="utf-8")
                self.addCleanup(lambda p=other: p.unlink(missing_ok=True))
                today = ad / "audit-2026-12-20.jsonl"
                if kind == "hardlink":
                    os.link(other, today)
                else:
                    today.symlink_to(other)
                store = AuditStore(ad, health_error_window_s=0.1, retry_interval_s=0, clock=lambda: self.DAY)
                store.flush()
                self.assertEqual(store.stats()["pending_entries"] + store.stats()["pending_counts"], 0)
                self.assertGreater(store.write_errors, 0)
                time.sleep(0.25)
                self.assertFalse(store.healthy, f"{kind}: healthy again after the window")
                self.assertEqual(other.read_text(encoding="utf-8"), "")

    def test_link_made_between_open_and_lock_is_refused(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, health_error_window_s=0.1, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "seq": 0})
        today = ad / "audit-2026-12-20.jsonl"
        late = ad.parent / (ad.name + "-late-link")
        self.addCleanup(lambda: late.unlink(missing_ok=True))
        real = aud._acquire_flock_with_timeout

        def link_then_lock(fd: int, op: int, timeout_s: float) -> bool:
            if not late.exists():
                os.link(today, late)
            return real(fd, op, timeout_s)

        before = today.read_bytes()
        with mock.patch.object(aud, "_acquire_flock_with_timeout", link_then_lock):
            store.append({"decision": "allowed", "seq": 1})
        self.assertEqual(today.read_bytes(), before, "wrote to a file that gained a second link under our lock wait")
        self.assertIn("hard links", store.last_write_error or "")
        time.sleep(0.2)
        self.assertFalse(store.healthy)


class AuditFailingDiskTests(unittest.TestCase):
    """V3 follow-up: a disk that keeps failing stays cheap and bounded; half lines are never completed twice;
    health stays false while anything is pending, and a timer retries without a new decision."""

    DAY = date(2026, 12, 20)

    def _failing_write(self) -> tuple[list[int], Any]:
        """Every `_write_all` fails with ENOSPC until the returned `heal()` is called."""
        calls = [0]
        failing = [True]
        real = aud._write_all

        def maybe_fail(fd: int, data: bytes) -> None:
            if not failing[0]:
                return real(fd, data)
            calls[0] += 1
            raise OSError(errno.ENOSPC, "No space left on device (injected)")

        p = mock.patch.object(aud, "_write_all", maybe_fail)
        p.start()
        self.addCleanup(p.stop)
        return calls, lambda: failing.__setitem__(0, False)

    def test_failing_disk_keeps_pending_bounded_and_appends_cheap(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**9, retry_interval_s=0, clock=lambda: self.DAY)  # default 2 s back-off
        store.append({"decision": "allowed", "seq": -1})
        calls, heal = self._failing_write()
        n = 3000
        lat: list[float] = []
        t0 = time.monotonic()
        for i in range(n):
            t = time.perf_counter()
            store.append({"decision": "allowed", "seq": i, "arguments": {"x": "y" * 4000}})
            lat.append(time.perf_counter() - t)
            if i % 250 == 0:
                st = store.stats()
                self.assertLessEqual(st["pending_entries"], aud._MAX_PENDING_ENTRIES)
                self.assertLessEqual(store._pending_bytes, aud._MAX_PENDING_BYTES)
        elapsed = time.monotonic() - t0
        self.assertLessEqual(calls[0], 2 + int(elapsed / 2.0), "a write was attempted on (nearly) every decision")
        first = sorted(lat[50:550])[250]
        last = sorted(lat[-500:])[250]
        self.assertLess(last, 3 * first + 0.0005, f"per-append time grew: median {first * 1e3:.3f} -> {last * 1e3:.3f} ms")
        st = store.stats()
        self.assertEqual(sum(_totals(store.query())) + st["pending_counts"], n + 1)
        heal()
        store.flush()
        self.assertEqual(store.stats()["pending_entries"] + store.stats()["pending_counts"], 0)
        self.assertEqual(sum(_totals(_disk_entries(ad))), n + 1)
        self.assertEqual(_restart_total(ad), n + 1)

    def test_queue_bound_holds_when_every_append_tries_to_write(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**9, lock_backoff_s=0, retry_interval_s=0, clock=lambda: self.DAY)
        bound = 20
        with mock.patch.object(aud, "_MAX_PENDING_ENTRIES", bound):
            calls, heal = self._failing_write()
            for i in range(300):
                store.append({"decision": "allowed", "seq": i})
                self.assertLessEqual(store.stats()["pending_entries"], bound)
            self.assertEqual(calls[0], 300)
            heal()
            store.flush()
        self.assertEqual(sum(_totals(_disk_entries(ad))), 300)
        self.assertEqual(sum(_totals(store.query())), 300)
        self.assertEqual(_restart_total(ad), 300)

    def test_half_line_missing_only_its_newline_is_not_written_twice(self) -> None:
        # Reviewer's a5b: the write stops just before a newline and the cut-back fails too.
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**9, lock_backoff_s=0, retry_interval_s=0, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "tool": "e0"})
        with mock.patch.object(aud, "_write_all", side_effect=OSError(errno.ENOSPC, "full (injected)")):
            store.append({"decision": "allowed", "tool": "e1"})
            store.append({"decision": "allowed", "tool": "e2"})

        def stop_before_first_newline(fd: int, data: bytes) -> None:
            os.write(fd, data[: data.index(b"\n")])
            raise OSError(errno.ENOSPC, "full (injected)")

        with mock.patch.object(aud, "_write_all", stop_before_first_newline), \
                mock.patch.object(aud.os, "ftruncate", side_effect=OSError(errno.EIO, "io (injected)")):
            store.append({"decision": "allowed", "tool": "e3"})
        store.append({"decision": "allowed", "tool": "e4"})
        tools = [e.get("tool") for e in _disk_entries(ad)]
        self.assertEqual(sorted(tools), ["e0", "e1", "e2", "e3", "e4"], tools)
        self.assertEqual(_restart_total(ad), 5)

    def test_half_line_mid_entry_is_never_completed(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**9, lock_backoff_s=0, retry_interval_s=0, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "tool": "e0"})

        def stop_mid_entry(fd: int, data: bytes) -> None:
            os.write(fd, data[: len(data) // 2])
            raise OSError(errno.ENOSPC, "full (injected)")

        with mock.patch.object(aud, "_write_all", stop_mid_entry), \
                mock.patch.object(aud.os, "ftruncate", side_effect=OSError(errno.EIO, "io (injected)")):
            store.append({"decision": "allowed", "tool": "e1", "pad": "p" * 300})
        store.append({"decision": "allowed", "tool": "e2"})
        tools = [e.get("tool") for e in _disk_entries(ad)]
        self.assertEqual(sorted(tools), ["e0", "e1", "e2"], tools)

    def test_fragment_left_by_a_crash_does_not_swallow_the_next_entry(self) -> None:
        ad = _priv_dir(self)
        today = ad / "audit-2026-12-20.jsonl"
        today.write_bytes(b'{"decision":"allowed","tool":"old"}\n{"decision":"allowed","to')
        os.chmod(today, 0o600)
        store = AuditStore(ad, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "tool": "new"})
        self.assertEqual([e.get("tool") for e in _disk_entries(ad)], ["old", "new"])
        # A complete last entry that only lacks its newline is kept and ended, not marked.
        ad2 = _priv_dir(self)
        (ad2 / "audit-2026-12-20.jsonl").write_bytes(b'{"decision":"allowed","tool":"whole"}')
        os.chmod(ad2 / "audit-2026-12-20.jsonl", 0o600)
        store2 = AuditStore(ad2, clock=lambda: self.DAY)
        store2.append({"decision": "allowed", "tool": "next"})
        self.assertEqual([e.get("tool") for e in _disk_entries(ad2)], ["whole", "next"])

    def test_failed_write_of_several_whole_lines_is_cut_back(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**9, lock_backoff_s=0, retry_interval_s=0, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "seq": 0})
        with mock.patch.object(aud.os, "open", side_effect=OSError(errno.ENOSPC, "full (injected)")):
            for i in range(1, 6):
                store.append({"decision": "allowed", "seq": i})

        def most_then_fail(fd: int, data: bytes) -> None:
            os.write(fd, data[: len(data) * 4 // 5])  # several whole lines and part of one
            raise OSError(errno.ENOSPC, "full (injected)")

        with mock.patch.object(aud, "_write_all", most_then_fail):
            store.append({"decision": "allowed", "seq": 6})
        store.append({"decision": "allowed", "seq": 7})
        seqs = sorted(e["seq"] for e in _disk_entries(ad))
        self.assertEqual(seqs, list(range(8)))
        self.assertEqual(_restart_total(ad), 8)

    def test_health_false_while_pending_and_timer_retries_without_a_decision(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**9, health_error_window_s=0.1, lock_backoff_s=0.2,
                           retry_interval_s=0.2, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "tool": "warm"})
        with mock.patch.object(aud, "_write_all", side_effect=OSError(errno.EIO, "io (injected)")):
            for i in range(3):
                store.append({"decision": "denied", "grant_id": f"g{i}", "tool": f"t{i}"})
            self.assertEqual(store.stats()["pending_entries"], 3)
            time.sleep(0.5)  # past the error window; retries keep failing while the patch is in place
            self.assertGreater(store.stats()["pending_entries"], 0)
            self.assertFalse(store.healthy, "healthy while failed entries are only in memory")
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and store.stats()["pending_entries"]:
            time.sleep(0.05)
        self.assertEqual(store.stats()["pending_entries"], 0, "nothing retried the pending entries")
        self.assertTrue(store.healthy)
        self.assertEqual(sorted(e.get("tool") for e in _disk_entries(ad)), ["t0", "t1", "t2", "warm"])

    def test_retry_timer_slows_down_while_the_disk_keeps_failing(self) -> None:
        ad = _priv_dir(self)
        store = AuditStore(ad, max_folder_bytes=10**9, lock_backoff_s=0, retry_interval_s=0.05, clock=lambda: self.DAY)
        store.append({"decision": "allowed", "tool": "warm"})
        calls, heal = self._failing_write()
        store.append({"decision": "allowed", "tool": "x"})
        time.sleep(1.6)
        n = calls[0]
        heal()
        # 0.05 + 0.1 + 0.2 + 0.4 + 0.8 s: about 5 retries (plus the append); without the doubling about 30.
        self.assertLessEqual(n, 9, f"{n} write attempts in 1.6 s")
        self.assertGreaterEqual(n, 3)
        store.flush()


class ServiceCommandEdgeTests(unittest.TestCase):
    """V10: `bouncer service` points. launchctl/brew/uv are fakes first on PATH; the real ones are never reachable."""

    def setUp(self) -> None:
        import shutil as _sh
        import sys as _sys

        from tests.test_r4_stdio import _SRC_ROOT, _write_brew_wrapper

        self.td = _priv_dir(self, "r6sv-")
        self.agents = self.td / "LaunchAgents"
        self.agents.mkdir()
        self.fakebin = self.td / "fakebin"
        self.fakebin.mkdir()
        self.calls = self.td / "calls.log"
        for tool in ("launchctl", "brew", "uv"):
            fp = self.fakebin / tool
            fp.write_text(f'#!/bin/sh\necho "{tool} $*" >> "{self.calls}"\nexit 0\n', encoding="utf-8")
            os.chmod(fp, 0o755)
        self.wrapper = _write_brew_wrapper(self.td / "brew", _SRC_ROOT)
        self.src_root = _SRC_ROOT
        self.write_wrapper = _write_brew_wrapper
        env = mock.patch.dict(os.environ, {"PATH": f"{self.wrapper.parent}:{self.fakebin}:/usr/bin:/bin"})
        env.start()
        self.addCleanup(env.stop)
        for target, value in (("bouncer.cli._default_launch_agents_dir", lambda: self.agents),
                              ("bouncer.cli._detect_editable_install", lambda: (False, ""))):
            patcher = mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for tool in ("launchctl", "brew", "uv"):
            self.assertEqual(_sh.which(tool), str(self.fakebin / tool))
        self.assertTrue(_sys.executable)

    def test_binary_check_compares_resolved_paths_not_substrings(self) -> None:
        from bouncer.cli import _verify_bouncer_binary, main as cli_main  # noqa: F401

        import_root = str(Path(os.path.realpath(self.src_root / "bouncer" / "__init__.py")).parent.parent)
        decoys = {
            "comment_substring": f"#!/bin/sh\n# decoy mentioning {import_root}-other\necho pwned\n",
            "comment_exact": f"#!/bin/sh\n# {import_root}\necho pwned\n",
            "comment_quoted": f'#!/bin/sh\n# "{import_root}"\necho pwned\n',
            "quoted_sibling": f'#!/bin/sh\nX="{import_root}-other"\necho pwned\n',
        }
        for name, body in decoys.items():
            p = self.td / f"decoy-{name}"
            p.write_text(body, encoding="utf-8")
            os.chmod(p, 0o755)
            ok, why = _verify_bouncer_binary(str(p))
            self.assertFalse(ok, f"{name} accepted")
            self.assertIn("does not load this build", why)
        ok, why = _verify_bouncer_binary(str(self.wrapper))
        self.assertTrue(ok, why)

    def test_rotated_older_logs_become_0600(self) -> None:
        from bouncer.cli import _rotate_service_log_at_startup

        logdir = self.td / "logs"
        logdir.mkdir(mode=0o700)
        lf = logdir / "bouncer.log"
        for idx in (1, 2):
            older = logdir / f"bouncer.log.{idx}"
            older.write_text(f"old{idx}", encoding="utf-8")
            os.chmod(older, 0o644)
        fd = os.open(lf, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, b"X" * 2500)
            self.assertTrue(_rotate_service_log_at_startup(fd=fd, max_bytes=1000, keep=3))
        finally:
            os.close(fd)
        modes = {p.name: p.stat().st_mode & 0o777 for p in logdir.iterdir()}
        self.assertEqual(modes, {"bouncer.log": 0o600, "bouncer.log.1": 0o600, "bouncer.log.2": 0o600,
                                 "bouncer.log.3": 0o600})
        self.assertEqual((logdir / "bouncer.log.3").read_text(encoding="utf-8"), "old2")

    def test_refused_install_creates_no_log_folder_or_file(self) -> None:
        import plistlib

        from tests.test_r4_stdio import _run_cli

        plist = self.agents / "xyz.databeets.bouncer.plist"
        plist.write_bytes(plistlib.dumps({"Label": "xyz.databeets.bouncer", "Comment": "OWNER-CUSTOM"}))
        log = self.td / "newlogs" / "bouncer.log"
        rc, _, err = _run_cli(["service", "install", "--plist-path", str(plist), "--log-path", str(log)])
        self.assertNotEqual(rc, 0)
        self.assertIn("--force", err)
        self.assertFalse(log.parent.exists(), "a refused install created the log folder")
        (self.agents / "homebrew.mxcl.bouncer.plist").write_bytes(plistlib.dumps({"Label": "homebrew.mxcl.bouncer"}))
        rc, _, err = _run_cli(["service", "install", "--plist-path", str(self.td / "x.plist"), "--log-path", str(log)])
        self.assertNotEqual(rc, 0)
        self.assertIn("Homebrew", err)
        self.assertFalse(log.parent.exists())
        (self.agents / "homebrew.mxcl.bouncer.plist").unlink()
        rc, _, err = _run_cli(["service", "install", "--plist-path", str(self.td / "y.plist"), "--log-path", str(log)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        self.assertEqual(log.parent.stat().st_mode & 0o777, 0o700)
        self.assertFalse(self.calls.exists(), "launchctl was run without --load")

    def test_decision_help_lists_summary(self) -> None:
        import contextlib as _cl
        import io as _io

        from bouncer.cli import main as cli_main

        out = _io.StringIO()
        with _cl.redirect_stdout(out), self.assertRaises(SystemExit):
            cli_main(["audit", "--help"])
        self.assertIn("needs_auth, error, summary)", " ".join(out.getvalue().split()))


class OversizedFrameIdTests(unittest.TestCase):
    """V10: an oversized frame whose head and tail name different ids is attributed to no call."""

    def test_sniffer(self) -> None:
        from bouncer.stdio_upstream import _oversized_frame_id

        pad = b"A" * 100_000
        cases = [
            (b'{"jsonrpc":"2.0","id":999,"result":"' + pad + b'","id":1}', None),
            (b'{"id":"7","result":"' + pad + b'","id":7}', None),
            (b'{"id":7,"result":"' + pad + b'","id":7}', 7),
            (b'{"jsonrpc":"2.0","id":1,"result":"' + pad + b'"}', 1),
            (b'{"result":{"id":999,"blob":"' + pad + b'"},"id":42}', 42),
            (b'{"result":"' + pad + b'"}', None),
        ]
        for frame, expected in cases:
            self.assertEqual(_oversized_frame_id(frame[:4096], frame[-4096:]), expected, frame[:40] + frame[-20:])

    def test_duplicate_id_frame_fails_no_other_call(self) -> None:
        import sys as _sys
        import textwrap
        import threading

        from bouncer.stdio_upstream import StdioMcpClient, StdioTransportError, StdioUpstreamConfig

        code = textwrap.dedent("""
            import json, sys, threading, time
            lock = threading.Lock()
            def send(s):
                with lock:
                    sys.stdout.write(s + "\\n"); sys.stdout.flush()
            def slow(i):
                time.sleep(0.8)
                send(json.dumps({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "slow-ok"}]}}))
            for line in sys.stdin:
                m = json.loads(line)
                if "id" not in m:
                    continue
                mid = m["id"]; meth = m.get("method")
                if meth == "initialize":
                    send(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25",
                         "capabilities": {"tools": {}}, "serverInfo": {"name": "s", "version": "1"}}}))
                elif meth == "tools/list":
                    send(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": [
                         {"name": "slow", "inputSchema": {"type": "object"}},
                         {"name": "dup_id", "inputSchema": {"type": "object"}}]}}))
                elif m["params"]["name"] == "slow":
                    threading.Thread(target=slow, args=(mid,), daemon=True).start()
                else:
                    victim = m["params"]["arguments"]["victim"]
                    send('{"jsonrpc":"2.0","id":' + str(victim) + ',"result":"' + ("X" * 5000000) + '","id":' + str(mid) + '}')
        """)
        cl = StdioMcpClient(StdioUpstreamConfig(provider="r6dup", command=_sys.executable, args=("-c", code), timeout_s=5.0))
        self.addCleanup(cl.close)
        cl.list_tools()
        res: dict[str, Any] = {}

        def victim() -> None:
            try:
                res["victim"] = cl.request("tools/call", {"name": "slow", "arguments": {}}, timeout_s=5.0)
            except StdioTransportError as exc:
                res["victim"] = exc

        t = threading.Thread(target=victim)
        t.start()
        victim_id = None
        for _ in range(200):
            with cl._state_lock:
                if cl._pending:
                    victim_id = next(iter(cl._pending))
                    break
            time.sleep(0.01)
        self.assertIsNotNone(victim_id)
        with self.assertRaises(StdioTransportError):
            cl.request("tools/call", {"name": "dup_id", "arguments": {"victim": victim_id}}, timeout_s=1.5)
        t.join(10)
        self.assertIsInstance(res.get("victim"), dict, f"the victim call failed: {res.get('victim')}")


class StdioMutationGapTests(unittest.TestCase):
    """V12: U2 cancel-notice write bound and U26 start-time guard, each driven for real."""

    def test_cancel_notice_to_a_full_pipe_is_bounded(self) -> None:
        import sys as _sys
        import textwrap
        import threading

        from bouncer.stdio_upstream import StdioMcpClient, StdioTransportError, StdioUpstreamConfig

        marker = _priv_dir(self) / "stalled"
        code = textwrap.dedent(f"""
            import json, sys, time
            for line in sys.stdin:
                m = json.loads(line)
                if "id" not in m:
                    continue
                if m["method"] == "initialize":
                    r = {{"protocolVersion": "2025-11-25", "capabilities": {{"tools": {{}}}}, "serverInfo": {{"name": "s", "version": "1"}}}}
                elif m["method"] == "tools/list":
                    r = {{"tools": [{{"name": "stall", "inputSchema": {{"type": "object"}}}}]}}
                else:
                    open({str(marker)!r}, "w").write("x")
                    time.sleep(60)  # stops reading stdin: the pipe fills up
                sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": m["id"], "result": r}}) + "\\n"); sys.stdout.flush()
        """)
        cl = StdioMcpClient(StdioUpstreamConfig(provider="r6u2", command=_sys.executable, args=("-c", code), timeout_s=5.0))
        self.addCleanup(cl.close)
        cl.list_tools()
        out: dict[str, Any] = {}
        call_timeout = 1.5

        def call() -> None:
            t0 = time.monotonic()
            try:
                cl.request("tools/call", {"name": "stall", "arguments": {}}, timeout_s=call_timeout)
            except StdioTransportError as exc:
                out["err"] = str(exc)
            out["elapsed"] = time.monotonic() - t0

        t = threading.Thread(target=call, daemon=True)
        t.start()
        for _ in range(300):
            if marker.exists():
                break
            time.sleep(0.01)
        self.assertTrue(marker.exists(), "child never reached the stall")
        # Fill the child's stdin pipe so the cancel notice cannot be written.
        fd = cl._current.proc.stdin.fileno()
        os.set_blocking(fd, False)
        filled = 0
        while True:
            try:
                filled += os.write(fd, b" " * 4096)
            except BlockingIOError:
                break
        self.assertGreater(filled, 0)
        t.join(call_timeout + 4.0)
        self.assertFalse(t.is_alive(), "the cancel notice write to a full pipe was not bounded")
        self.assertIn("timed out", out.get("err", ""))
        self.assertLess(out["elapsed"], call_timeout + 4.0)

    def test_sweep_spares_a_reused_process_id(self) -> None:
        import bouncer.stdio_upstream as su

        my_pid = os.getpid()
        reused, same = 424242, 434343
        table = {
            reused: (1, "Sun Dec 20 10:00:01 2026"),   # same pid, a different process now
            same: (1, "Sun Dec 20 09:00:00 2026"),     # still the process we saw
            my_pid: (1, "Sun Dec 20 08:00:00 2026"),
        }
        snapshot = [(reused, "Sun Dec 20 09:00:00 2026"), (same, "Sun Dec 20 09:00:00 2026"),
                    (my_pid, "Sun Dec 20 08:00:00 2026")]
        killed: list[int] = []
        with mock.patch.object(su, "_ps_table", return_value=table), \
                mock.patch.object(su.os, "kill", side_effect=lambda pid, sig: killed.append(pid)):
            su._sweep_descendants(snapshot)
        self.assertEqual(killed, [same], "a reused process id was killed, or the live descendant was spared")


if __name__ == "__main__":
    unittest.main()
