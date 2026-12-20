"""Standalone on-disk rotating JSONL audit store (stdlib only).

Implements A5:
- Memory-only mode when `audit_dir` is `None` (zero disk I/O).
- Daily UTC JSONL rotation (`audit-YYYY-MM-DD.jsonl`) with `0o600` file
  permissions and `0o700` applied ONLY to directories newly created by
  `AuditStore` (never modifying pre-existing user directories).
- Thread-safe (`threading.Lock`) and cross-process-safe (`fcntl.flock`)
  append writes.
- Automatic startup reload of the newest `max_memory_entries` valid JSON
  records across existing `audit-*.jsonl` files in chronological order,
  gracefully skipping corrupt/truncated lines.
- Retention pruning on day rollover or explicit `prune()` call.
- Non-failing `append()` under transient disk errors, tracking `write_errors`
  and `last_write_error` for `/health` reporting.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
from collections import deque
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]


_AUDIT_FILENAME_RE = re.compile(r"^audit-(\d{4}-\d{2}-\d{2})\.jsonl$")


def _parse_audit_date(path: Path) -> date | None:
    """Return the UTC `date` encoded in `audit-YYYY-MM-DD.jsonl`, or `None`."""
    match = _AUDIT_FILENAME_RE.match(path.name)
    if match is None:
        return None
    try:
        return date.fromisoformat(match.group(1))
    except ValueError:
        return None


def _write_all(fd: int, payload: bytes) -> None:
    """Write every byte in `payload` to `fd`, handling partial POSIX writes."""
    view = memoryview(payload)
    written = 0
    total = len(payload)
    while written < total:
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("short write to audit log")
        written += count


def _tool_matches(entry_tool: Any, pattern: str) -> bool:
    """Return True if `entry_tool` matches `pattern` exactly or via `fnmatchcase`."""
    if not isinstance(entry_tool, str):
        return False
    return entry_tool == pattern or fnmatchcase(entry_tool, pattern)


class AuditStore:
    """Bounded in-memory audit ring buffer backed by rotating daily JSONL files."""

    def __init__(
        self,
        audit_dir: Path | str | None,
        *,
        retention_days: int = 30,
        max_memory_entries: int = 2000,
        clock: Callable[[], datetime | date] | None = None,
    ) -> None:
        self._audit_dir: Path | None = (
            Path(audit_dir).expanduser() if audit_dir is not None else None
        )
        self._retention_days: int = int(retention_days)
        self._max_memory_entries: int = max(1, int(max_memory_entries))
        self._clock: Callable[[], datetime | date] | None = clock

        self._lock = threading.Lock()
        self._entries: deque[dict[str, Any]] = deque(maxlen=self._max_memory_entries)
        self._write_errors: int = 0
        self._last_write_error: str | None = None
        self._corrupt_lines: int = 0
        self._last_write_date: date | None = None

        if self._audit_dir is not None:
            with self._lock:
                self._last_write_date = self._today_utc()
                try:
                    self._ensure_private_dir_locked()
                except OSError as exc:
                    self._record_write_error_locked(exc)
                self._load_existing_locked()

    @property
    def audit_dir(self) -> Path | None:
        return self._audit_dir

    @property
    def retention_days(self) -> int:
        return self._retention_days

    @property
    def max_memory_entries(self) -> int:
        return self._max_memory_entries

    @property
    def write_errors(self) -> int:
        with self._lock:
            return self._write_errors

    @property
    def last_write_error(self) -> str | None:
        with self._lock:
            return self._last_write_error

    @property
    def corrupt_lines(self) -> int:
        with self._lock:
            return self._corrupt_lines

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def _today_utc(self) -> date:
        if self._clock is not None:
            now = self._clock()
            if isinstance(now, datetime):
                if now.tzinfo is not None:
                    return now.astimezone(timezone.utc).date()
                return now.date()
            if isinstance(now, date):
                return now
        return datetime.now(timezone.utc).date()

    def _daily_file_path(self, day: date) -> Path:
        assert self._audit_dir is not None
        return self._audit_dir / f"audit-{day.isoformat()}.jsonl"

    def _record_write_error_locked(self, exc: BaseException) -> None:
        self._write_errors += 1
        detail = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
        self._last_write_error = f"{type(exc).__name__}: {detail}"

    def _ensure_private_dir_locked(self) -> None:
        if self._audit_dir is None or self._audit_dir.exists():
            return
        to_create: list[Path] = []
        cur = self._audit_dir
        while not cur.exists():
            to_create.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        self._audit_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        for created_dir in to_create:
            with contextlib.suppress(OSError):
                os.chmod(created_dir, 0o700)

    def _list_dated_files_locked(self) -> list[tuple[date, Path]]:
        if self._audit_dir is None or not self._audit_dir.exists():
            return []
        dated: list[tuple[date, Path]] = []
        try:
            entries = list(self._audit_dir.iterdir())
        except OSError:
            return []
        for path in entries:
            file_date = _parse_audit_date(path)
            if file_date is None:
                continue
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            dated.append((file_date, path))
        dated.sort(key=lambda item: (item[0], item[1].name))
        return dated

    def _read_jsonl_file_locked(self, path: Path) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        try:
            with path.open("rb") as fh:
                if fcntl is not None:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
                try:
                    for raw_line in fh:
                        stripped = raw_line.strip()
                        if not stripped:
                            continue
                        try:
                            parsed = json.loads(stripped.decode("utf-8"))
                        except (UnicodeDecodeError, ValueError):
                            self._corrupt_lines += 1
                            continue
                        if not isinstance(parsed, dict):
                            self._corrupt_lines += 1
                            continue
                        entries.append(parsed)
                finally:
                    if fcntl is not None:
                        with contextlib.suppress(OSError):
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            return []
        return entries

    def _load_existing_locked(self) -> None:
        dated_files = self._list_dated_files_locked()
        if not dated_files:
            return
        remaining = self._max_memory_entries
        chunks_newest_first: list[list[dict[str, Any]]] = []
        for _file_date, path in reversed(dated_files):
            if remaining <= 0:
                break
            file_entries = self._read_jsonl_file_locked(path)
            if not file_entries:
                continue
            if len(file_entries) >= remaining:
                chunks_newest_first.append(file_entries[-remaining:])
                remaining = 0
            else:
                chunks_newest_first.append(file_entries)
                remaining -= len(file_entries)
        for chunk in reversed(chunks_newest_first):
            self._entries.extend(chunk)

    def _prune_locked(self, today: date) -> int:
        if self._audit_dir is None or self._retention_days <= 0:
            return 0
        cutoff = today - timedelta(days=self._retention_days)
        removed = 0
        for file_date, path in self._list_dated_files_locked():
            if file_date < cutoff:
                try:
                    path.unlink()
                    removed += 1
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    self._record_write_error_locked(exc)
        return removed

    def prune(self, today: date | None = None) -> int:
        """Delete `audit-YYYY-MM-DD.jsonl` files older than `retention_days`.

        Returns the number of deleted files. No-op when `audit_dir` is `None`
        or `retention_days <= 0`.
        """
        with self._lock:
            ref_day = today if today is not None else self._today_utc()
            return self._prune_locked(ref_day)

    def append(self, entry: dict[str, Any]) -> None:
        """Record an audit entry in memory and (when enabled) append it to disk.

        Never raises on transient disk or serialization errors; errors are
        counted in `write_errors` and captured in `last_write_error`.
        """
        record = dict(entry)
        with self._lock:
            self._entries.append(record)
            if self._audit_dir is None:
                return
            try:
                serialized = json.dumps(
                    record,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    default=str,
                )
                payload = (serialized + "\n").encode("utf-8")
                self._ensure_private_dir_locked()
                today = self._today_utc()
                file_path = self._daily_file_path(today)
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
                if hasattr(os, "O_CLOEXEC"):
                    flags |= os.O_CLOEXEC
                fd = os.open(file_path, flags, 0o600)
                try:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_EX)
                    if (os.fstat(fd).st_mode & 0o777) != 0o600:
                        with contextlib.suppress(OSError):
                            os.fchmod(fd, 0o600)
                    _write_all(fd, payload)
                finally:
                    if fcntl is not None:
                        with contextlib.suppress(OSError):
                            fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)
                rolled_over = (
                    self._last_write_date is not None
                    and today != self._last_write_date
                )
                self._last_write_date = today
                if rolled_over:
                    self._prune_locked(today)
            except (OSError, TypeError, ValueError) as exc:
                self._record_write_error_locked(exc)

    def query(
        self,
        *,
        run_id: str | None = None,
        workflow: str | None = None,
        lane: str | None = None,
        decision: str | None = None,
        grant: str | None = None,
        provider: str | None = None,
        tool: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Filter in-memory audit entries and return up to the last `limit` matches."""
        with self._lock:
            entries = list(self._entries)

        if run_id:
            entries = [e for e in entries if e.get("run_id") == run_id]
        if workflow:
            entries = [e for e in entries if e.get("workflow") == workflow]
        if lane:
            entries = [e for e in entries if e.get("lane") == lane]
        if decision:
            entries = [e for e in entries if e.get("decision") == decision]
        if grant:
            entries = [
                e
                for e in entries
                if e.get("grant_name") == grant or e.get("grant_id") == grant
            ]
        if provider:
            entries = [e for e in entries if e.get("provider") == provider]
        if tool:
            entries = [e for e in entries if _tool_matches(e.get("tool"), tool)]
        if limit is not None and limit > 0:
            entries = entries[-limit:]
        return [dict(e) for e in entries]

    def stats(self) -> dict[str, Any]:
        """Return health and diagnostic statistics for the audit store."""
        with self._lock:
            return {
                "disk_enabled": self._audit_dir is not None,
                "audit_dir": str(self._audit_dir) if self._audit_dir is not None else None,
                "memory_count": len(self._entries),
                "write_errors": self._write_errors,
                "last_write_error": self._last_write_error,
                "retention_days": self._retention_days,
                "corrupt_lines": self._corrupt_lines,
            }


__all__ = ["AuditStore"]
