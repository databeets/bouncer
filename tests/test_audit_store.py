"""Unit tests for the standalone rotating JSONL AuditStore (A5)."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from bouncer.audit_store import AuditStore


class AuditStoreTests(unittest.TestCase):
    def test_memory_only_ring_buffer_cap_and_isolation(self) -> None:
        store = AuditStore(None, retention_days=14, max_memory_entries=3)
        for i in range(5):
            payload = {"seq": i, "decision": "allow", "tool": f"linear__t{i}"}
            store.append(payload)
            payload["decision"] = "mutated-after-append"

        self.assertEqual(len(store), 3)
        entries = store.query()
        self.assertEqual([e["seq"] for e in entries], [2, 3, 4])
        self.assertTrue(all(e["decision"] == "allow" for e in entries))

        # Mutating returned query results must not corrupt internal state.
        entries[0]["decision"] = "tampered"
        self.assertEqual(store.query()[0]["decision"], "allow")

        self.assertEqual(store.prune(), 0)
        stats = store.stats()
        self.assertFalse(stats["disk_enabled"])
        self.assertIsNone(stats["audit_dir"])
        self.assertEqual(stats["memory_count"], 3)
        self.assertEqual(stats["write_errors"], 0)
        self.assertIsNone(stats["last_write_error"])
        self.assertEqual(stats["retention_days"], 14)

    def test_disk_persistence_reload_chronological_and_corrupt_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_dir = Path(td) / "audit"
            day1 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
            day2 = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
            current = [day1]

            store = AuditStore(
                audit_dir,
                max_memory_entries=100,
                clock=lambda: current[0],
            )
            store.append({"seq": 1, "tool": "linear__list_issues", "note": "café ✓"})
            store.append({"seq": 2, "tool": "linear__get_issue", "note": "line\nbreak"})
            current[0] = day2
            store.append({"seq": 3, "tool": "github__list_prs"})

            file1 = audit_dir / "audit-2026-12-18.jsonl"
            file2 = audit_dir / "audit-2026-12-19.jsonl"
            self.assertTrue(file1.is_file())
            self.assertTrue(file2.is_file())

            # Verify UTF-8 non-ASCII is preserved unescaped and single-line JSONL holds.
            raw_text = file1.read_text(encoding="utf-8")
            self.assertIn("café ✓", raw_text)
            self.assertEqual(len(raw_text.splitlines()), 2)

            # Inject blank lines, truncated JSON, non-object JSON, and invalid UTF-8.
            with file1.open("ab") as fh:
                fh.write(b"\n")
                fh.write(b'{"seq": 999, "truncated": true\n')
                fh.write(b"[1, 2, 3]\n")
                fh.write(b'"just-a-string"\n')
                fh.write(b"\xff\xfeinvalid-utf8\n")
            with file2.open("ab") as fh:
                fh.write(b'{"seq": 4, "tool": "github__get_pr"}\n')
                fh.write(b"{broken json\n")

            reloaded = AuditStore(audit_dir, max_memory_entries=100)
            entries = reloaded.query()
            self.assertEqual([e["seq"] for e in entries], [1, 2, 3, 4])
            self.assertEqual(entries[0]["note"], "café ✓")
            self.assertEqual(entries[1]["note"], "line\nbreak")
            self.assertEqual(reloaded.corrupt_lines, 5)
            self.assertEqual(reloaded.stats()["memory_count"], 4)
            self.assertTrue(reloaded.stats()["disk_enabled"])
            self.assertEqual(reloaded.stats()["audit_dir"], str(audit_dir))

            # Reloading with a smaller max_memory_entries keeps only the newest N entries.
            capped = AuditStore(audit_dir, max_memory_entries=2)
            self.assertEqual([e["seq"] for e in capped.query()], [3, 4])

            # Spanning across two files when capping.
            capped3 = AuditStore(audit_dir, max_memory_entries=3)
            self.assertEqual([e["seq"] for e in capped3.query()], [2, 3, 4])

    def test_permissions_0600_and_preserve_preexisting_dirs(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX permissions test")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            preexisting_parent = base / "existing_parent"
            preexisting_parent.mkdir(mode=0o755)
            os.chmod(preexisting_parent, 0o755)

            nested_audit_dir = preexisting_parent / "new_level" / "audit"
            day = datetime(2026, 12, 20, 1, 0, tzinfo=timezone.utc)
            store = AuditStore(nested_audit_dir, clock=lambda: day)
            store.append({"seq": 1, "decision": "allow"})

            # Pre-existing parent permissions MUST NOT be modified.
            self.assertEqual(stat.S_IMODE(preexisting_parent.stat().st_mode), 0o755)
            # Newly created directories MUST be 0o700.
            self.assertEqual(stat.S_IMODE((preexisting_parent / "new_level").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(nested_audit_dir.stat().st_mode), 0o700)

            daily_file = nested_audit_dir / "audit-2026-12-20.jsonl"
            self.assertEqual(stat.S_IMODE(daily_file.stat().st_mode), 0o600)

            # Pre-existing audit_dir owned by current user MUST be tightened to 0o700 (T17).
            preexisting_audit = base / "existing_audit"
            preexisting_audit.mkdir(mode=0o755)
            os.chmod(preexisting_audit, 0o755)
            store2 = AuditStore(preexisting_audit, clock=lambda: day)
            store2.append({"seq": 2, "decision": "allow"})
            self.assertEqual(stat.S_IMODE(preexisting_audit.stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((preexisting_audit / "audit-2026-12-20.jsonl").stat().st_mode),
                0o600,
            )

    def test_utc_daily_naming_and_retention_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_dir = Path(td) / "audit"
            # 2026-12-19 22:30-05:00 == 2026-12-20 03:30 UTC -> must use UTC date 2026-12-20.
            est = timezone(timedelta(hours=-5))
            now_holder = [datetime(2026, 12, 19, 22, 30, tzinfo=est)]

            store = AuditStore(audit_dir, retention_days=7, clock=lambda: now_holder[0])
            store.append({"seq": 1})
            self.assertTrue((audit_dir / "audit-2026-12-20.jsonl").is_file())
            self.assertFalse((audit_dir / "audit-2026-12-19.jsonl").exists())

            # Seed old, boundary, recent, and non-matching files.
            old_file = audit_dir / "audit-2026-12-12.jsonl"  # 8 days old (> 7) -> prune
            boundary_file = audit_dir / "audit-2026-12-13.jsonl"  # 7 days old -> keep
            recent_file = audit_dir / "audit-2026-12-19.jsonl"  # 1 day old -> keep
            unrelated = audit_dir / "notes.txt"
            malformed = audit_dir / "audit-not-a-date.jsonl"
            for p in (old_file, boundary_file, recent_file, unrelated, malformed):
                p.write_text('{"seq":0}\n', encoding="utf-8")

            # Explicit prune() removes only files older than retention_days.
            removed = store.prune()
            self.assertEqual(removed, 1)
            self.assertFalse(old_file.exists())
            self.assertTrue(boundary_file.exists())
            self.assertTrue(recent_file.exists())
            self.assertTrue(unrelated.exists())
            self.assertTrue(malformed.exists())

            # Day rollover to 2026-12-21 automatically prunes 2026-12-13 (now 8 days old).
            now_holder[0] = datetime(2026, 12, 21, 0, 5, tzinfo=timezone.utc)
            store.append({"seq": 2})
            self.assertTrue((audit_dir / "audit-2026-12-21.jsonl").is_file())
            self.assertFalse(boundary_file.exists())
            self.assertTrue(recent_file.exists())
            self.assertTrue((audit_dir / "audit-2026-12-20.jsonl").exists())

    def test_retention_disabled_when_non_positive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_dir = Path(td) / "audit"
            audit_dir.mkdir()
            ancient = audit_dir / "audit-2020-01-01.jsonl"
            ancient.write_text('{"seq": 1}\n', encoding="utf-8")

            day = [date(2026, 12, 20)]
            store = AuditStore(audit_dir, retention_days=0, clock=lambda: day[0])
            self.assertEqual(store.prune(), 0)
            self.assertTrue(ancient.exists())

            day[0] = date(2026, 12, 21)
            store.append({"seq": 2})
            self.assertTrue(ancient.exists())

    def test_query_filters_and_limit(self) -> None:
        store = AuditStore(None)
        records = [
            {
                "id": 1,
                "run_id": "run-1",
                "workflow": "triage",
                "lane": "dev",
                "decision": "allow",
                "grant_id": "g-100",
                "grant_name": "claude-dev",
                "provider": "linear",
                "tool": "linear__list_issues",
            },
            {
                "id": 2,
                "run_id": "run-1",
                "workflow": "triage",
                "lane": "dev",
                "decision": "deny",
                "grant_id": "g-100",
                "grant_name": "claude-dev",
                "provider": "linear",
                "tool": "linear__create_issue",
            },
            {
                "id": 3,
                "run_id": "run-2",
                "workflow": "review",
                "lane": "prod",
                "decision": "allow",
                "grant_id": "g-200",
                "grant_name": "codex-review",
                "provider": "github",
                "tool": "github__list_prs",
            },
            {
                "id": 4,
                "run_id": "run-2",
                "workflow": "review",
                "lane": "prod",
                "decision": "shadow",
                "grant_id": "g-200",
                "grant_name": "codex-review",
                "provider": "linear",
                "tool": "linear__list_teams",
            },
            {
                "id": 5,
                "run_id": "run-3",
                "workflow": "admin",
                "lane": "ops",
                "decision": "allow",
                "grant_id": "g-300",
                "grant_name": None,
                "provider": None,
                "tool": None,
            },
        ]
        for rec in records:
            store.append(rec)

        # Grant filter matches both grant_name and grant_id.
        self.assertEqual([e["id"] for e in store.query(grant="claude-dev")], [1, 2])
        self.assertEqual([e["id"] for e in store.query(grant="g-200")], [3, 4])
        self.assertEqual([e["id"] for e in store.query(grant="g-300")], [5])

        # Provider, decision, run_id, workflow, lane exact matches.
        self.assertEqual([e["id"] for e in store.query(provider="linear")], [1, 2, 4])
        self.assertEqual([e["id"] for e in store.query(decision="allow")], [1, 3, 5])
        self.assertEqual([e["id"] for e in store.query(run_id="run-2")], [3, 4])
        self.assertEqual([e["id"] for e in store.query(workflow="triage", lane="dev")], [1, 2])

        # Tool matching: exact (no accidental prefix match) and glob via fnmatchcase.
        self.assertEqual([e["id"] for e in store.query(tool="linear__list_issues")], [1])
        self.assertEqual([e["id"] for e in store.query(tool="linear__list")], [])
        self.assertEqual([e["id"] for e in store.query(tool="linear__list_*")], [1, 4])
        self.assertEqual([e["id"] for e in store.query(tool="*issue*")], [1, 2])
        self.assertEqual([e["id"] for e in store.query(tool="LINEAR__*")], [])

        # Combined filters + limit returns the LAST `limit` matching entries.
        self.assertEqual([e["id"] for e in store.query(provider="linear", limit=2)], [2, 4])
        self.assertEqual([e["id"] for e in store.query(decision="allow", limit=1)], [5])
        self.assertEqual([e["id"] for e in store.query(decision="allow", limit=0)], [1, 3, 5])

    def test_transient_disk_error_does_not_fail_caller(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_dir = Path(td) / "audit"
            day = date(2026, 12, 20)
            store = AuditStore(audit_dir, clock=lambda: day)

            with mock.patch("bouncer.audit_store.os.open", side_effect=OSError("disk full")):
                store.append({"seq": 1, "decision": "allow"})

            # Entry is still recorded in memory, and error telemetry is tracked.
            self.assertEqual([e["seq"] for e in store.query()], [1])
            stats = store.stats()
            self.assertEqual(stats["write_errors"], 1)
            self.assertIsNotNone(stats["last_write_error"])
            self.assertIn("disk full", stats["last_write_error"])

            # Subsequent healthy writes still succeed.
            store.append({"seq": 2, "decision": "allow"})
            store.flush()  # V3 follow-up: after a write error the store backs off; a flush writes now
            self.assertEqual([e["seq"] for e in store.query()], [1, 2])
            lines = (audit_dir / "audit-2026-12-20.jsonl").read_text(encoding="utf-8").splitlines()
            # V3: the entry whose write failed stays queued and is written (once) by the next write.
            self.assertEqual([json.loads(line)["seq"] for line in lines], [1, 2])

    def test_concurrent_multithread_append_stress(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_dir = Path(td) / "audit"
            day = date(2026, 12, 20)
            # Two store instances sharing the same directory exercise both
            # threading.Lock and fcntl.flock concurrently.
            store_a = AuditStore(audit_dir, max_memory_entries=2000, clock=lambda: day)
            store_b = AuditStore(audit_dir, max_memory_entries=2000, clock=lambda: day)

            num_threads = 8
            per_thread = 100
            barrier = threading.Barrier(num_threads)
            errors: list[BaseException] = []

            def worker(tid: int) -> None:
                target = store_a if tid % 2 == 0 else store_b
                try:
                    barrier.wait()
                    for seq in range(per_thread):
                        target.append(
                            {
                                "thread": tid,
                                "seq": seq,
                                "decision": "allow",
                                "provider": "linear",
                                "tool": f"linear__op_{tid}_{seq}",
                                "payload": "x" * 128,
                            }
                        )
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_threads)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            self.assertEqual(store_a.write_errors, 0)
            self.assertEqual(store_b.write_errors, 0)

            daily_file = audit_dir / "audit-2026-12-20.jsonl"
            raw_lines = daily_file.read_text(encoding="utf-8").splitlines()
            expected_total = num_threads * per_thread
            self.assertEqual(len(raw_lines), expected_total)

            seen: set[tuple[int, int]] = set()
            for line in raw_lines:
                parsed = json.loads(line)
                seen.add((parsed["thread"], parsed["seq"]))
            self.assertEqual(len(seen), expected_total)

            reloaded = AuditStore(audit_dir, max_memory_entries=2000, clock=lambda: day)
            self.assertEqual(reloaded.corrupt_lines, 0)
            self.assertEqual(len(reloaded), expected_total)


if __name__ == "__main__":
    unittest.main()
