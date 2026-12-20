"""Standalone on-disk rotating JSONL audit store (stdlib only).

Implements A5 + T17 / F5 hardening:
- Memory-only mode when `audit_dir` is `None` (zero disk I/O).
- Daily UTC JSONL rotation (`audit-YYYY-MM-DD.jsonl`) with `0o600` file
  permissions, `O_NOFOLLOW` + `fstat` ownership/regular-file verification,
  and `0o700` enforcement on user-owned audit directories (refusing symlinks
  and foreign-owned directories).
- Per-entry argument truncation (`MAX_ARGUMENTS_BYTES = 4096` with SHA-256),
  total entry byte cap (`16 KiB`), per-grant denied rate limiting (`20/s`),
  and total folder byte cap (`200 MiB`, deleting oldest files first).
- Thread-safe (`threading.Lock`) and cross-process-safe non-blocking
  `fcntl.flock` with a bounded retry budget (`0.25s`) so an external lock
  never stalls `/health` or MCP calls.
- Tail-only startup reload (at most `4 MiB` from newest files) plus startup
  retention and size pruning.
- `escape_log_field()` helper neutralizing control and BiDi characters to
  prevent `bouncer.log` line forgery.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import stat
import threading
import time
import weakref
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


MAX_ARGUMENTS_BYTES = 4096
MAX_ENTRY_BYTES = 16 * 1024
DEFAULT_MAX_FOLDER_BYTES = 200 * 1024 * 1024
DEFAULT_MAX_DENIED_PER_GRANT_PER_SEC = 20
DEFAULT_FLOCK_TIMEOUT_S = 0.25
DEFAULT_MAX_STARTUP_READ_BYTES = 4 * 1024 * 1024

_AUDIT_FILENAME_RE = re.compile(r"^audit-(\d{4}-\d{2}-\d{2})\.jsonl$")
_DENIED_DECISIONS = frozenset({"deny", "denied", "blocked", "unauthorized", "reject", "rejected"})
# U13: every decision except these is rate-limited per grant ("" = internal entries without a decision).
_UNLIMITED_DECISIONS = frozenset({"allowed", "allow", ""})
DEFAULT_DAY_SHARE_DIVISOR = 8  # U13: today's file may use 1/8 of the folder cap before summaries replace entries
DEFAULT_SUMMARY_INTERVAL_S = 60.0
DEFAULT_LOCK_BACKOFF_S = 2.0
DEFAULT_HEALTH_ERROR_WINDOW_S = 60.0
_MAX_SUMMARY_KEYS = 32
_MAX_PENDING_ENTRIES = 512
_MAX_PENDING_BYTES = 1024 * 1024

_BIDI_CODEPOINTS = frozenset({
    0x061C,  # ARABIC LETTER MARK
    0x200E,  # LEFT-TO-RIGHT MARK
    0x200F,  # RIGHT-TO-LEFT MARK
    0x202A,  # LEFT-TO-RIGHT EMBEDDING
    0x202B,  # RIGHT-TO-LEFT EMBEDDING
    0x202C,  # POP DIRECTIONAL FORMATTING
    0x202D,  # LEFT-TO-RIGHT OVERRIDE
    0x202E,  # RIGHT-TO-LEFT OVERRIDE
    0x2066,  # LEFT-TO-RIGHT ISOLATE
    0x2067,  # RIGHT-TO-LEFT ISOLATE
    0x2068,  # FIRST STRONG ISOLATE
    0x2069,  # POP DIRECTIONAL ISOLATE
})
_LINE_SEP_CODEPOINTS = frozenset({0x0085, 0x2028, 0x2029})


def escape_log_field(value: Any, *, max_len: int = 256) -> str:
    """Escape control and BiDi characters so untrusted values cannot forge log lines (T17)."""
    if value is None:
        return ""
    text = str(value)
    out: list[str] = []
    limit = max(0, int(max_len))
    cur_len = 0
    for ch in text:
        code = ord(ch)
        if ch == "\r":
            piece = "\\r"
        elif ch == "\n":
            piece = "\\n"
        elif ch == "\t":
            piece = "\\t"
        elif code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            piece = f"\\x{code:02x}"
        elif code in _BIDI_CODEPOINTS or code in _LINE_SEP_CODEPOINTS:
            piece = f"\\u{code:04x}"
        else:
            piece = ch
        if limit and cur_len + len(piece) > limit:
            break
        out.append(piece)
        cur_len += len(piece)
    return "".join(out)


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


def _read_fd_bounded(fd: int, max_bytes: int) -> bytes:
    """Read up to `max_bytes` from raw file descriptor `fd`."""
    chunks: list[bytes] = []
    remaining = max_bytes
    while remaining > 0:
        data = os.read(fd, min(65536, remaining))
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _acquire_flock_with_timeout(fd: int, lock_op: int, timeout_s: float) -> bool:
    """Acquire a non-blocking `flock` with a bounded retry budget."""
    if fcntl is None:
        return True
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    sleep_s = 0.002
    while True:
        try:
            fcntl.flock(fd, lock_op | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            pass
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                raise
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(sleep_s, remaining))
        sleep_s = min(0.01, sleep_s * 1.5)


def _tool_matches(entry_tool: Any, pattern: str) -> bool:
    """Return True if `entry_tool` matches `pattern` exactly or via `fnmatchcase`."""
    if not isinstance(entry_tool, str):
        return False
    return entry_tool == pattern or fnmatchcase(entry_tool, pattern)


def _truncate_utf8(text: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def _cap_arguments(arguments: Any, max_bytes: int) -> Any:
    """Truncate serialized `arguments` to `<= max_bytes` bytes with a SHA-256 digest (F5)."""
    serialized = json.dumps(
        arguments,
        ensure_ascii=False,
        separators=(",", ":"),
        default=str,
    )
    raw = serialized.encode("utf-8")
    if len(raw) <= max_bytes:
        return arguments

    digest = hashlib.sha256(raw).hexdigest()
    preview = serialized[:3800]
    replacement: dict[str, Any] = {
        "_truncated": True,
        "preview": preview,
        "original_bytes": len(raw),
        "arguments_sha256": digest,
    }
    encoded = json.dumps(replacement, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > max_bytes:
        overhead = len(encoded) - len(preview.encode("utf-8"))
        # Account conservatively for JSON escaping expansion of preview characters.
        budget = max(0, max_bytes - overhead)
        preview = _truncate_utf8(preview, budget)
        replacement["preview"] = preview
        encoded = json.dumps(replacement, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        while len(encoded) > max_bytes and preview:
            excess = len(encoded) - max_bytes
            cut = max(1, min(len(preview), excess))
            preview = preview[:-cut]
            replacement["preview"] = preview
            encoded = json.dumps(
                replacement, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
    return replacement


def _serialize_capped_entry(
    record: dict[str, Any],
    *,
    max_arguments_bytes: int,
    max_entry_bytes: int,
) -> tuple[dict[str, Any], bytes]:
    """Normalize `record` to obey argument and total-entry byte caps, returning `(record, payload)`."""
    if "arguments" in record and record["arguments"] is not None:
        record["arguments"] = _cap_arguments(record["arguments"], max_arguments_bytes)

    def _encode(obj: dict[str, Any]) -> bytes:
        return (
            json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
        ).encode("utf-8")

    payload = _encode(record)
    if len(payload) <= max_entry_bytes:
        return record, payload

    orig_entry_bytes = len(payload)
    # Trim oversized string fields first.
    for key in list(record.keys()):
        val = record[key]
        if isinstance(val, str) and len(val.encode("utf-8")) > 512:
            record[key] = _truncate_utf8(val, 512) + "..."
    record["_entry_truncated"] = True
    record["_entry_original_bytes"] = orig_entry_bytes
    payload = _encode(record)
    if len(payload) <= max_entry_bytes:
        return record, payload

    # If still oversized (e.g., huge extra dict/list fields), keep core metadata + compact preview.
    core_keys = (
        "ts",
        "decision",
        "method",
        "tool",
        "provider",
        "owner",
        "workflow",
        "lane",
        "run_id",
        "grant_id",
        "grant_name",
        "last_seen_client",
        "mode",
        "latency_ms",
        "reason",
        "auth_method",
    )
    compact: dict[str, Any] = {}
    for k in core_keys:
        if k in record:
            v = record[k]
            if isinstance(v, str) and len(v.encode("utf-8")) > 256:
                v = _truncate_utf8(v, 256) + "..."
            compact[k] = v
    if "arguments" in record:
        compact["arguments"] = _cap_arguments(record["arguments"], min(1024, max_arguments_bytes))
    compact["_entry_truncated"] = True
    compact["_entry_original_bytes"] = orig_entry_bytes
    payload = _encode(compact)
    if len(payload) <= max_entry_bytes:
        return compact, payload

    # Ultimate minimal fallback guaranteed under `max_entry_bytes`.
    minimal: dict[str, Any] = {
        "ts": record.get("ts"),
        "decision": _truncate_utf8(str(record.get("decision") or ""), 64),
        "tool": _truncate_utf8(str(record.get("tool") or ""), 128),
        "grant_id": _truncate_utf8(str(record.get("grant_id") or ""), 128),
        "_entry_truncated": True,
        "_entry_original_bytes": orig_entry_bytes,
    }
    return minimal, _encode(minimal)


class AuditStore:
    """Bounded in-memory audit ring buffer backed by rotating daily JSONL files."""

    def __init__(
        self,
        audit_dir: Path | str | None,
        *,
        retention_days: int = 30,
        max_memory_entries: int = 2000,
        max_folder_bytes: int = DEFAULT_MAX_FOLDER_BYTES,
        max_arguments_bytes: int = MAX_ARGUMENTS_BYTES,
        max_entry_bytes: int = MAX_ENTRY_BYTES,
        max_denied_per_grant_per_sec: int = DEFAULT_MAX_DENIED_PER_GRANT_PER_SEC,
        flock_timeout_s: float = DEFAULT_FLOCK_TIMEOUT_S,
        max_startup_read_bytes: int = DEFAULT_MAX_STARTUP_READ_BYTES,
        clock: Callable[[], datetime | date] | None = None,
        max_day_bytes: int | None = None,
        summary_interval_s: float = DEFAULT_SUMMARY_INTERVAL_S,
        lock_backoff_s: float = DEFAULT_LOCK_BACKOFF_S,
        health_error_window_s: float = DEFAULT_HEALTH_ERROR_WINDOW_S,
        retry_interval_s: float = DEFAULT_LOCK_BACKOFF_S,
    ) -> None:
        self._audit_dir: Path | None = (
            Path(audit_dir).expanduser() if audit_dir is not None else None
        )
        self._retention_days: int = int(retention_days)
        self._max_memory_entries: int = max(1, int(max_memory_entries))
        self._max_folder_bytes: int = max(0, int(max_folder_bytes))
        self._max_arguments_bytes: int = max(256, int(max_arguments_bytes))
        self._max_entry_bytes: int = max(1024, int(max_entry_bytes))
        self._max_denied_per_grant_per_sec: int = max(0, int(max_denied_per_grant_per_sec))
        self._flock_timeout_s: float = max(0.01, float(flock_timeout_s))
        self._max_startup_read_bytes: int = max(4096, int(max_startup_read_bytes))
        self._clock: Callable[[], datetime | date] | None = clock

        # Lock hierarchy: _io_lock -> _lock (stats/query only take _lock, never blocked by disk I/O).
        self._io_lock = threading.Lock()
        self._lock = threading.Lock()
        self._entries: deque[dict[str, Any]] = deque(maxlen=self._max_memory_entries)
        self._write_errors: int = 0
        self._last_write_error: str | None = None
        self._corrupt_lines: int = 0
        self._suppressed_denied: int = 0
        self._denied_windows: dict[str, deque[float]] = {}
        self._last_write_date: date | None = None
        self._writes_since_size_check: int = 0
        self._bytes_since_size_check: int = 0
        # U13: per-day share of the folder cap, counted summaries, lock back-off, health on recent errors.
        if max_day_bytes is None:
            max_day_bytes = self._max_folder_bytes // DEFAULT_DAY_SHARE_DIVISOR
        self._max_day_bytes: int = max(0, int(max_day_bytes))
        self._summary_interval_s: float = max(0.0, float(summary_interval_s))
        self._lock_backoff_s: float = max(0.0, float(lock_backoff_s))
        self._health_error_window_s: float = max(0.0, float(health_error_window_s))
        self._summaries: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._last_summary_flush: float = time.monotonic()
        self._summarized_entries: int = 0
        self._lock_backoff_until: float = 0.0
        self._pending_payloads: list[bytes] = []
        self._pending_bytes: int = 0
        self._dropped_entries: int = 0
        # V3: entries that found the pending state full (one counter, written once the disk takes writes again),
        # what a write in progress has taken (for `stats`), and a failed write that left half a line behind.
        self._overflow: dict[str, Any] | None = None
        self._inflight_entries: int = 0
        self._inflight_counts: int = 0
        self._partial_line: bool = False
        self._last_error_mono: float | None = None
        self._last_success_mono: float | None = None
        self._sticky_error: bool = False
        # V3 follow-up: after a failed write, a one-shot timer retries what is pending without waiting for the
        # next decision (`retry_interval_s` <= 0 turns it off). Its delay doubles while retries keep failing.
        self._retry_interval_s: float = max(0.0, float(retry_interval_s))
        self._retry_timer: threading.Timer | None = None
        self._retry_failures: int = 0

        if self._audit_dir is not None:
            with self._io_lock:
                today = self._today_utc()
                self._last_write_date = today
                dir_ok = False
                try:
                    self._ensure_private_dir_locked()
                    dir_ok = True
                except OSError as exc:
                    with self._lock:
                        self._record_write_error_locked(exc)
                if dir_ok:
                    self._prune_locked(today)
                    self._prune_size_locked(today)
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
    def max_folder_bytes(self) -> int:
        return self._max_folder_bytes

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

    @property
    def suppressed_denied(self) -> int:
        with self._lock:
            return self._suppressed_denied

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
        self._last_error_mono = time.monotonic()

    def _healthy_locked(self) -> bool:
        """U13: healthy unless an error is recent and no write has succeeded since."""
        if self._last_error_mono is None:
            return True
        if self._last_success_mono is not None and self._last_success_mono >= self._last_error_mono:
            return True
        if self._sticky_error:
            return False
        if self._has_pending_locked():
            return False  # V3 follow-up: entries or counts are still only in memory since the failed write
        return (time.monotonic() - self._last_error_mono) > self._health_error_window_s

    def _has_pending_locked(self) -> bool:
        return bool(
            self._pending_payloads or self._overflow is not None or self._summaries
            or self._inflight_entries or self._inflight_counts
        )

    def _arm_retry_locked(self) -> None:
        """V3 follow-up: schedule one retry of the pending state (no-op if one is scheduled or nothing is pending)."""
        if self._retry_interval_s <= 0 or self._audit_dir is None or self._retry_timer is not None:
            return
        if not self._has_pending_locked():
            return
        delay = min(60.0, self._retry_interval_s * (2 ** min(self._retry_failures, 6)))
        delay = max(delay, self._lock_backoff_until - time.monotonic())
        timer = threading.Timer(delay, AuditStore._retry_from_timer, args=(weakref.ref(self),))
        timer.daemon = True
        timer.name = "bouncer-audit-retry"
        self._retry_timer = timer
        timer.start()

    @staticmethod
    def _retry_from_timer(ref: "weakref.ReferenceType[AuditStore]") -> None:
        store = ref()
        if store is None:
            return  # the store is gone; nothing to retry
        with store._lock:
            store._retry_timer = None
            if not store._has_pending_locked():
                return
            store._retry_failures += 1  # reset by a successful write
        store._write_to_disk(None, b"", force_summary=True, ignore_backoff=True)

    @property
    def healthy(self) -> bool:
        with self._lock:
            return self._healthy_locked()

    def _summarize_locked(self, record: dict[str, Any], why: str) -> None:
        """U13: count an entry that is not written on its own; flushed later as one summary line."""
        decision = str(record.get("decision") or "")[:64]
        grant_key = str(record.get("grant_id") or record.get("grant_name") or "_anonymous_")[:128]
        key = (grant_key, decision, why)
        agg = self._summaries.get(key)
        ts = record.get("ts")
        if not isinstance(ts, (int, float)):
            ts = time.time()
        if agg is None:
            if len(self._summaries) >= 4096:
                key = ("*", "*", why)
                agg = self._summaries.get(key)
            if agg is None:
                agg = {"count": 0, "first_ts": ts, "last_ts": ts, "tools": [],
                       "grant_name": record.get("grant_name") if key[0] != "*" else None}
                self._summaries[key] = agg
        agg["count"] += 1
        agg["last_ts"] = ts
        tool = record.get("tool")
        if isinstance(tool, str) and tool and len(agg["tools"]) < 5:
            short = _truncate_utf8(tool, 128)
            if short not in agg["tools"]:
                agg["tools"].append(short)
        self._summarized_entries += 1

    # V3 invariant: memory and disk tell the same story. Every decision given to `append` is counted
    # exactly once, in one of three places:
    #   (a) a full entry in the live view (`_entries`): on disk already, or waiting in `_pending_payloads`;
    #   (b) an unwritten count: `_summaries` (rate limit, day share) or `_overflow` (pending state full);
    #   (c) the `count` of a summary entry in the live view, which is put there only after its line was written.
    # Hence live totals + unwritten counts == decisions, and disk totals + pending entries + unwritten counts
    # == decisions; once a write succeeds with nothing left over, both equal the decisions made, and a restart
    # reads the same totals back (only what is still pending when the process dies is lost). An entry that the
    # day share turns into a count is never put in the live view as a full entry (choice: not shown, rather
    # than shown and marked). State taken for a write is given back unchanged when the write fails, and the
    # bytes the failed attempt appended are cut off again, so the retry neither loses nor duplicates anything.
    # Retention and folder-cap pruning and the live view's `max_memory_entries` window are outside this count.

    def _merge_summary_back_locked(self, key: tuple[str, str, str], agg: dict[str, Any]) -> None:
        """V3: return a count taken for a failed write to `_summaries` (same key bound as `_summarize_locked`)."""
        cur = self._summaries.get(key)
        if cur is None and len(self._summaries) >= 4096 and key[0] != "*":
            key = ("*", "*", key[2])
            cur = self._summaries.get(key)
        if cur is None:
            if key[0] == "*":
                agg = dict(agg, grant_name=None)
            self._summaries[key] = agg
            return
        cur["count"] += agg["count"]
        cur["first_ts"] = min(cur["first_ts"], agg["first_ts"])
        cur["last_ts"] = max(cur["last_ts"], agg["last_ts"])
        for tool in agg.get("tools") or []:
            if len(cur["tools"]) >= 5:
                break
            if tool not in cur["tools"]:
                cur["tools"].append(tool)

    def _count_overflow_locked(self, record: dict[str, Any] | None, count: int = 1) -> None:
        """V3: one counter for entries that found the pending state full; written as a summary line later."""
        ts = record.get("ts") if isinstance(record, dict) else None
        if not isinstance(ts, (int, float)):
            ts = time.time()
        if self._overflow is None:
            self._overflow = {"count": 0, "first_ts": ts, "last_ts": ts}
        self._overflow["count"] += count
        self._overflow["first_ts"] = min(self._overflow["first_ts"], ts)
        self._overflow["last_ts"] = max(self._overflow["last_ts"], ts)

    def _take_summaries_locked(
        self, *, force: bool, merge_all: bool
    ) -> list[tuple[dict[str, Any], list[tuple[tuple[str, str, str], dict[str, Any]]] | None, dict[str, Any] | None]]:
        """Detach the counts due now and return `(summary record, summary counts it covers, overflow it covers)`.

        At most `_MAX_SUMMARY_KEYS` + 2 records. The caller writes them and then commits (live view) or gives
        them back with `_give_back_locked` (V3: nothing is cleared before the bytes are on disk).
        """
        out: list[tuple[dict[str, Any], list[tuple[tuple[str, str, str], dict[str, Any]]] | None, dict[str, Any] | None]] = []
        if self._overflow is not None:
            ov = self._overflow
            self._overflow = None
            out.append(({
                "ts": time.time(), "decision": "summary", "summary_of": "*", "reason": "pending_overflow",
                "grant_id": None, "count": ov["count"], "first_ts": ov["first_ts"], "last_ts": ov["last_ts"],
            }, None, ov))
        if not self._summaries:
            return out
        now = time.monotonic()
        if not force and (now - self._last_summary_flush) < self._summary_interval_s:
            return out
        items = sorted(self._summaries.items(), key=lambda kv: kv[1]["count"], reverse=True)
        self._summaries = {}
        keep = [] if merge_all else items[:_MAX_SUMMARY_KEYS]
        rest = items if merge_all else items[_MAX_SUMMARY_KEYS:]
        for (grant_key, decision, why), agg in keep:
            out.append(({
                "ts": time.time(), "decision": "summary", "summary_of": decision, "reason": why,
                "grant_id": None if grant_key == "*" else grant_key, "grant_name": agg.get("grant_name"),
                "count": agg["count"], "first_ts": agg["first_ts"], "last_ts": agg["last_ts"],
                "tools": list(agg["tools"]),
            }, [((grant_key, decision, why), agg)], None))
        if rest:
            out.append(({
                "ts": time.time(), "decision": "summary", "summary_of": "*", "reason": "merged",
                "grant_id": None, "count": sum(a["count"] for _, a in rest),
                "grants": len({k[0] for k, _ in rest}),
                "first_ts": min(a["first_ts"] for _, a in rest),
                "last_ts": max(a["last_ts"] for _, a in rest),
            }, list(rest), None))
        return out

    def _give_back_locked(
        self,
        covers: list[tuple[tuple[str, str, str], dict[str, Any]]] | None,
        overflow: dict[str, Any] | None,
    ) -> None:
        """V3: a summary line was not written; its counts go back to the unwritten state."""
        for key, agg in covers or []:
            self._merge_summary_back_locked(key, agg)
        if overflow is not None:
            if self._overflow is None:
                self._overflow = overflow
            else:
                self._overflow["count"] += overflow["count"]
                self._overflow["first_ts"] = min(self._overflow["first_ts"], overflow["first_ts"])
                self._overflow["last_ts"] = max(self._overflow["last_ts"], overflow["last_ts"])

    def _flush_memory_summaries_locked(self, *, force: bool) -> None:
        """V3: memory-only mode has no file; due counts go straight into the live view as summary entries."""
        if not force and (time.monotonic() - self._last_summary_flush) < self._summary_interval_s:
            return
        taken = self._take_summaries_locked(force=True, merge_all=False)
        if taken:
            self._entries.extend(rec for rec, _covers, _ov in taken)
            self._last_summary_flush = time.monotonic()

    def _ensure_private_dir_locked(self) -> None:
        """Create/validate `audit_dir`: refuse symlinks/foreign owners and tighten user-owned dirs to `0o700`."""
        if self._audit_dir is None:
            return
        try:
            st = os.lstat(self._audit_dir)
        except FileNotFoundError:
            to_create: list[Path] = []
            cur = self._audit_dir
            while True:
                try:
                    os.lstat(cur)
                    break
                except FileNotFoundError:
                    to_create.append(cur)
                    if cur.parent == cur:
                        break
                    cur = cur.parent
            self._audit_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            for created_dir in to_create:
                with contextlib.suppress(OSError):
                    os.chmod(created_dir, 0o700)
            st = os.lstat(self._audit_dir)

        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"Audit directory must not be a symlink: {self._audit_dir}")
        if not stat.S_ISDIR(st.st_mode):
            raise NotADirectoryError(f"Audit path is not a directory: {self._audit_dir}")
        if hasattr(os, "geteuid"):
            euid = os.geteuid()
            if st.st_uid != euid:
                raise PermissionError(
                    f"Audit directory {self._audit_dir} is owned by uid {st.st_uid}, expected {euid}"
                )
            mode = stat.S_IMODE(st.st_mode)
            if (mode & 0o077) != 0:
                target_mode = (mode & 0o700) or 0o700
                os.chmod(self._audit_dir, target_mode)
                st = os.lstat(self._audit_dir)
                if stat.S_ISLNK(st.st_mode) or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                    raise PermissionError(
                        f"Failed to enforce private permissions on audit directory: {self._audit_dir}"
                    )

    def _list_dated_files_locked(self) -> list[tuple[date, Path]]:
        if self._audit_dir is None:
            return []
        try:
            dir_st = os.lstat(self._audit_dir)
            if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
                return []
            entries = list(self._audit_dir.iterdir())
        except OSError:
            return []
        dated: list[tuple[date, Path]] = []
        for path in entries:
            file_date = _parse_audit_date(path)
            if file_date is None:
                continue
            try:
                st = os.lstat(path)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
            except OSError:
                continue
            dated.append((file_date, path))
        dated.sort(key=lambda item: (item[0], item[1].name))
        return dated

    def _read_jsonl_tail_locked(
        self,
        path: Path,
        *,
        max_bytes: int,
    ) -> tuple[list[dict[str, Any]], int, int]:
        """Read up to the last `max_bytes` of a verified regular audit file.

        Returns `(entries, bytes_read, corrupt_count)`.
        """
        if max_bytes <= 0:
            return [], 0, 0
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            fd = os.open(path, flags)
        except OSError:
            return [], 0, 0

        entries: list[dict[str, Any]] = []
        corrupt = 0
        bytes_read = 0
        locked = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return [], 0, 0
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                return [], 0, 0
            if fcntl is not None:
                locked = _acquire_flock_with_timeout(fd, fcntl.LOCK_SH, self._flock_timeout_s)
                if not locked:
                    return [], 0, 0

            file_size = st.st_size
            if file_size <= 0:
                return [], 0, 0

            truncated_head = False
            if file_size > max_bytes:
                os.lseek(fd, file_size - max_bytes, os.SEEK_SET)
                raw = _read_fd_bounded(fd, max_bytes)
                truncated_head = True
            else:
                raw = _read_fd_bounded(fd, file_size)
            bytes_read = len(raw)

            if truncated_head:
                nl_idx = raw.find(b"\n")
                if nl_idx == -1:
                    return [], bytes_read, 0
                raw = raw[nl_idx + 1 :]

            for raw_line in raw.splitlines():
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    corrupt += 1
                    continue
                if not isinstance(parsed, dict):
                    corrupt += 1
                    continue
                entries.append(parsed)
        except OSError:
            return [], bytes_read, corrupt
        finally:
            if locked and fcntl is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)
        return entries, bytes_read, corrupt

    def _load_existing_locked(self) -> None:
        dated_files = self._list_dated_files_locked()
        if not dated_files:
            return
        remaining_entries = self._max_memory_entries
        remaining_bytes = self._max_startup_read_bytes
        chunks_newest_first: list[list[dict[str, Any]]] = []
        total_corrupt = 0
        for _file_date, path in reversed(dated_files):
            if remaining_entries <= 0 or remaining_bytes <= 0:
                break
            file_entries, read_bytes, corrupt = self._read_jsonl_tail_locked(
                path,
                max_bytes=remaining_bytes,
            )
            remaining_bytes -= read_bytes
            total_corrupt += corrupt
            if not file_entries:
                continue
            if len(file_entries) >= remaining_entries:
                chunks_newest_first.append(file_entries[-remaining_entries:])
                remaining_entries = 0
            else:
                chunks_newest_first.append(file_entries)
                remaining_entries -= len(file_entries)
        with self._lock:
            self._corrupt_lines += total_corrupt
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
                    with self._lock:
                        self._record_write_error_locked(exc)
        return removed

    def _prune_size_locked(self, today: date | None = None) -> int:
        """Delete oldest `audit-*.jsonl` files first when total folder bytes exceed `max_folder_bytes`."""
        if self._audit_dir is None or self._max_folder_bytes <= 0:
            return 0
        dated = self._list_dated_files_locked()
        if not dated:
            return 0
        sized: list[tuple[date, Path, int]] = []
        total = 0
        for file_date, path in dated:
            try:
                sz = os.lstat(path).st_size
            except OSError:
                continue
            sized.append((file_date, path, sz))
            total += sz

        if total <= self._max_folder_bytes:
            return 0

        removed = 0
        remaining_count = len(sized)
        for file_date, path, sz in sized:
            if total <= self._max_folder_bytes:
                break
            # Keep the active/newest file if it is the only file left for today.
            if remaining_count <= 1 and (today is None or file_date >= today):
                break
            try:
                path.unlink()
                removed += 1
                total -= sz
                remaining_count -= 1
            except FileNotFoundError:
                total -= sz
                remaining_count -= 1
            except OSError as exc:
                with self._lock:
                    self._record_write_error_locked(exc)
        return removed

    def prune(self, today: date | None = None) -> int:
        """Delete `audit-YYYY-MM-DD.jsonl` files older than `retention_days` or over `max_folder_bytes`.

        Returns the number of deleted files. No-op when `audit_dir` is `None`.
        """
        with self._io_lock:
            ref_day = today if today is not None else self._today_utc()
            removed = self._prune_locked(ref_day)
            removed += self._prune_size_locked(ref_day)
            return removed

    def _check_denied_rate_limit_locked(self, entry: dict[str, Any]) -> bool:
        """Return True if entry should be accepted, False if suppressed by per-grant denied rate limit."""
        limit = self._max_denied_per_grant_per_sec
        if limit <= 0:
            return True
        decision = str(entry.get("decision") or "").strip().lower()
        if decision in _UNLIMITED_DECISIONS:
            return True
        grant_key = str(entry.get("grant_id") or entry.get("grant_name") or "_anonymous_")
        now = time.monotonic()
        cutoff = now - 1.0
        window = self._denied_windows.get(grant_key)
        if window is None:
            # Bound map size against unbounded distinct grant IDs.
            if len(self._denied_windows) >= 1024:
                stale_keys = [
                    k for k, dq in self._denied_windows.items() if not dq or dq[-1] < cutoff
                ]
                for k in stale_keys:
                    self._denied_windows.pop(k, None)
                if len(self._denied_windows) >= 1024:
                    self._denied_windows.pop(next(iter(self._denied_windows)), None)
            window = deque()
            self._denied_windows[grant_key] = window
        while window and window[0] < cutoff:
            window.popleft()
        if len(window) >= limit:
            self._suppressed_denied += 1
            return False
        window.append(now)
        return True

    def append(self, entry: dict[str, Any]) -> None:
        """Record an audit entry in memory and (when enabled) append it to disk.

        Enforces per-grant rate limits on every decision except `allowed`, 4 KiB argument caps,
        16 KiB entry caps, a per-day share of the folder cap (counted summaries beyond it),
        `O_NOFOLLOW` + `fstat` ownership and single-link checks, and a bounded `0.25s`
        non-blocking `flock` followed by a short back-off. Never raises on transient disk or
        serialization errors; errors are tracked in `write_errors` and `last_write_error`.
        """
        raw_record = dict(entry)
        suppressed = False
        with self._lock:
            if not self._check_denied_rate_limit_locked(raw_record):
                self._summarize_locked(raw_record, "rate_limited")
                if self._audit_dir is None:
                    self._flush_memory_summaries_locked(force=False)
                    return
                flush_due = (time.monotonic() - self._last_summary_flush) >= self._summary_interval_s
                if not flush_due:
                    return
                suppressed = True

        record: dict[str, Any] | None = None
        payload = b""
        if not suppressed:
            try:
                record, payload = _serialize_capped_entry(
                    raw_record,
                    max_arguments_bytes=self._max_arguments_bytes,
                    max_entry_bytes=self._max_entry_bytes,
                )
            except (TypeError, ValueError) as exc:
                with self._lock:
                    self._record_write_error_locked(exc)
                    # V3: the decision is still counted (as a summary line) even though its entry cannot be encoded.
                    self._summarize_locked(raw_record, "unserializable")
                    if self._audit_dir is None:
                        self._flush_memory_summaries_locked(force=False)
                return

            if self._audit_dir is None:
                with self._lock:
                    self._entries.append(record)
                    self._flush_memory_summaries_locked(force=False)
                return

        # V3: the entry enters the live view inside the write path, once it is known whether it is written
        # (or queued) as a full entry or only counted in a summary because of the day share.
        self._write_to_disk(record, payload, force_summary=False)

    def flush(self) -> None:
        """Write pending summary counts and entries buffered during a lock back-off (U13)."""
        if self._audit_dir is None:
            with self._lock:
                self._flush_memory_summaries_locked(force=True)
            return
        self._write_to_disk(None, b"", force_summary=True, ignore_backoff=True)

    def _buffer_pending_locked(self, record: dict[str, Any] | None, payload: bytes) -> None:
        """Queue an entry that could not be written now; it shows in the live view and is written later.

        V3: the queue is bounded; past the bound the entry is only counted, in one overflow counter that
        is written as a summary line by the next successful write.
        """
        if not payload:
            return
        if (
            len(self._pending_payloads) >= _MAX_PENDING_ENTRIES
            or self._pending_bytes + len(payload) > _MAX_PENDING_BYTES
        ):
            self._dropped_entries += 1
            self._count_overflow_locked(record)
            return
        self._pending_payloads.append(payload)
        self._pending_bytes += len(payload)
        if record is not None:
            self._entries.append(record)

    def _write_to_disk(
        self,
        record: dict[str, Any] | None,
        payload: bytes,
        *,
        force_summary: bool,
        ignore_backoff: bool = False,
    ) -> None:
        with self._io_lock:
            # V3: `parts` holds what this attempt took from the pending state, one item per line group:
            # (bytes, pending payload or None, summary record or None, summary counts covered, overflow covered).
            # It is committed only after the bytes are written and given back intact otherwise.
            parts: list[tuple[bytes, bytes | None, dict[str, Any] | None, Any, Any]] | None = None
            queued = record is None  # nothing new to place
            unsound = False  # V9: a file-level integrity failure keeps audit health false until a write succeeds
            try:
                try:
                    self._ensure_private_dir_locked()
                except OSError:
                    unsound = True
                    raise
                if not ignore_backoff and time.monotonic() < self._lock_backoff_until:
                    # U13: the file was locked moments ago; do not burn another retry budget.
                    with self._lock:
                        self._buffer_pending_locked(record, payload)
                        queued = True
                        self._arm_retry_locked()
                    return
                today = self._today_utc()
                rolled_over = (
                    self._last_write_date is not None
                    and today != self._last_write_date
                )
                file_path = self._daily_file_path(today)
                flags = os.O_RDWR | os.O_CREAT | os.O_APPEND  # V3 follow-up: read access to check the last line
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                if hasattr(os, "O_CLOEXEC"):
                    flags |= os.O_CLOEXEC
                try:
                    fd = os.open(file_path, flags, 0o600)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:  # V9: `O_NOFOLLOW` refused a symlink in place of today's file
                        unsound = True
                    raise
                locked = False
                written_bytes = 0
                try:
                    try:
                        self._check_sound_file(fd, file_path)
                    except PermissionError:
                        unsound = True
                        raise
                    if fcntl is not None:
                        locked = _acquire_flock_with_timeout(
                            fd,
                            fcntl.LOCK_EX,
                            self._flock_timeout_s,
                        )
                        if not locked:
                            with self._lock:
                                self._lock_backoff_until = time.monotonic() + self._lock_backoff_s
                            raise TimeoutError("Timed out waiting for audit file lock")
                    # V9: check again under the lock (a link made between open and flock is caught here).
                    try:
                        st = self._check_sound_file(fd, file_path)
                    except PermissionError:
                        unsound = True
                        raise
                    if (st.st_mode & 0o777) != 0o600:
                        with contextlib.suppress(OSError):
                            os.fchmod(fd, 0o600)
                    start_size = st.st_size
                    size = start_size
                    lead = self._line_start_for_tail(fd, start_size)
                    with self._lock:
                        parts = []
                        if lead:
                            parts.append((lead, None, None, None, None))
                        for chunk in self._pending_payloads:
                            parts.append((chunk, chunk, None, None, None))
                            size += len(chunk)
                        taken_n, taken_b = len(self._pending_payloads), self._pending_bytes
                        self._inflight_entries = taken_n
                        self._pending_payloads = []
                        self._pending_bytes = 0
                        share = self._max_day_bytes
                        if record is not None:
                            if taken_n >= _MAX_PENDING_ENTRIES or taken_b + len(payload) > _MAX_PENDING_BYTES:
                                # V3 follow-up: the queue bound holds on this path too, so a failed write can give
                                # back at most the bound (nothing else adds to the queue while `_io_lock` is held).
                                self._dropped_entries += 1
                                self._count_overflow_locked(record)
                            elif share <= 0 or size < share:
                                parts.append((payload, payload, None, None, None))
                                size += len(payload)
                                self._inflight_entries += 1
                                self._entries.append(record)
                            else:
                                self._summarize_locked(record, "day_share_exceeded")
                            queued = True
                        for rec, covers, ov in self._take_summaries_locked(
                            force=force_summary or rolled_over,
                            merge_all=share > 0 and size >= 2 * share,
                        ):
                            line = (json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str)
                                    + "\n").encode("utf-8")
                            parts.append((line, None, rec, covers, ov))
                            self._inflight_counts += int(rec.get("count") or 0)
                    data = b"".join(p[0] for p in parts)
                    if data:
                        try:
                            _write_all(fd, data)
                        except OSError:
                            self._undo_partial_write(fd, start_size, parts)
                            raise
                    written_bytes = len(data)
                finally:
                    if locked and fcntl is not None:
                        with contextlib.suppress(OSError):
                            fcntl.flock(fd, fcntl.LOCK_UN)
                    with contextlib.suppress(OSError):
                        os.close(fd)
                with self._lock:
                    self._commit_parts_locked(parts or [])
                    parts = None
                    self._partial_line = False
                    self._last_success_mono = time.monotonic()
                    self._sticky_error = False
                    self._retry_failures = 0

                self._last_write_date = today
                if rolled_over:
                    self._prune_locked(today)
                    self._prune_size_locked(today)
                    self._writes_since_size_check = 0
                    self._bytes_since_size_check = 0
                elif self._max_folder_bytes > 0 and written_bytes:
                    self._writes_since_size_check += 1
                    self._bytes_since_size_check += written_bytes
                    size_check_threshold = min(1024 * 1024, max(4096, self._max_folder_bytes // 4))
                    if (
                        self._writes_since_size_check >= 64
                        or self._bytes_since_size_check >= size_check_threshold
                    ):
                        self._prune_size_locked(today)
                        self._writes_since_size_check = 0
                        self._bytes_since_size_check = 0
            except (OSError, TimeoutError, TypeError, ValueError) as exc:
                with self._lock:
                    # V3 follow-up: back off after any failed write (not only a lock time-out), so a full or broken
                    # disk costs later decisions one bounded queue append each instead of another write attempt.
                    self._lock_backoff_until = max(self._lock_backoff_until, time.monotonic() + self._lock_backoff_s)
                    if parts is not None:
                        self._give_back_parts_locked(parts)
                    if not queued:
                        self._buffer_pending_locked(record, payload)
                    if unsound:
                        self._sticky_error = True
                    self._record_write_error_locked(exc)
                    self._arm_retry_locked()

    @staticmethod
    def _check_sound_file(fd: int, file_path: Path) -> os.stat_result:
        """Refuse an audit file that is not a regular, single-link file owned by us (U13, V9)."""
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Audit file is not a regular file: {file_path}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise PermissionError(
                f"Audit file {file_path} is owned by uid {st.st_uid}, expected {os.geteuid()}"
            )
        if st.st_nlink > 1:
            # U13: a hard link would make us append to (and chmod) another file.
            raise PermissionError(
                f"Audit file {file_path} has {st.st_nlink} hard links; refusing to write"
            )
        return st

    @staticmethod
    def _line_start_for_tail(fd: int, size: int) -> bytes:
        """V3 follow-up: a newline if the file does not end in one, so new lines never join its last line.

        Such a last line was left by a failed write whose cut-back also failed, or by a crash. If it is an
        entry missing only its newline, it parses, so it counts as written (`_undo_partial_write` commits it)
        and the newline ends it. Otherwise it is a fragment of an entry that is still pending; a fragment is a
        proper prefix of a one-line JSON object and can never parse, before or after the newline, so the retried
        entry is not counted twice.
        """
        if size <= 0 or os.pread(fd, 1, size - 1) == b"\n":
            return b""
        return b"\n"

    def _undo_partial_write(
        self, fd: int, start_size: int, parts: list[tuple[bytes, bytes | None, dict[str, Any] | None, Any, Any]]
    ) -> None:
        """V3: after a failed write, cut the file back to where this attempt started (we hold its lock).

        When the cut itself fails, the items written in full are kept as written (removed from `parts` so
        they are committed, not retried) and the next write starts on a fresh line.
        """
        try:
            cur = os.fstat(fd).st_size
        except OSError:
            cur = None
        if cur is not None and cur <= start_size:
            return
        try:
            os.ftruncate(fd, start_size)
            return
        except OSError:
            pass
        if cur is None:
            return  # unknown: retry everything (a duplicate is better than a loss)
        done = cur - start_size
        offset = 0
        keep: list[tuple[bytes, bytes | None, dict[str, Any] | None, Any, Any]] = []
        written: list[tuple[bytes, bytes | None, dict[str, Any] | None, Any, Any]] = []
        for part in parts:
            # A line missing only its newline parses and counts as written (see `_line_start_for_tail`).
            if offset + len(part[0]) - (1 if part[0].endswith(b"\n") else 0) <= done:
                written.append(part)
            else:
                keep.append(part)
            offset += len(part[0])
        with self._lock:
            self._commit_parts_locked(written)
            self._partial_line = done != sum(len(p[0]) for p in written)
        parts[:] = keep

    def _commit_parts_locked(self, parts: list[tuple[bytes, bytes | None, dict[str, Any] | None, Any, Any]]) -> None:
        """V3: lines are on disk; summary lines now enter the live view (entries are there already)."""
        committed_summary = False
        for _data, chunk, rec, _covers, _ov in parts:
            if chunk is not None:
                self._inflight_entries -= 1
            if rec is not None:
                self._entries.append(rec)
                self._inflight_counts -= int(rec.get("count") or 0)
                committed_summary = True
        if committed_summary:
            self._last_summary_flush = time.monotonic()

    def _give_back_parts_locked(self, parts: list[tuple[bytes, bytes | None, dict[str, Any] | None, Any, Any]]) -> None:
        """V3: the write failed; entries go back to the front of the queue and counts back to the summaries."""
        chunks = [chunk for _data, chunk, _rec, _covers, _ov in parts if chunk is not None]
        self._pending_payloads[:0] = chunks
        self._pending_bytes += sum(len(c) for c in chunks)
        self._inflight_entries -= len(chunks)
        for _data, _chunk, rec, covers, ov in parts:
            if rec is not None:
                self._give_back_locked(covers, ov)
                self._inflight_counts -= int(rec.get("count") or 0)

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
                "suppressed_denied": self._suppressed_denied,
                "max_folder_bytes": self._max_folder_bytes,
                "max_day_bytes": self._max_day_bytes,
                "summarized_entries": self._summarized_entries,
                "dropped_entries": self._dropped_entries,
                # V3: what is not on disk yet (lost if the process dies now): queued full entries, and decisions
                # counted for summary lines not yet written.
                "pending_entries": len(self._pending_payloads) + self._inflight_entries,
                "pending_counts": (
                    sum(int(a["count"]) for a in self._summaries.values())
                    + (int(self._overflow["count"]) if self._overflow is not None else 0)
                    + self._inflight_counts
                ),
                "healthy": self._healthy_locked(),
            }


__all__ = [
    "AuditStore",
    "DEFAULT_FLOCK_TIMEOUT_S",
    "DEFAULT_MAX_DENIED_PER_GRANT_PER_SEC",
    "DEFAULT_MAX_FOLDER_BYTES",
    "DEFAULT_MAX_STARTUP_READ_BYTES",
    "MAX_ARGUMENTS_BYTES",
    "MAX_ENTRY_BYTES",
    "escape_log_field",
]
