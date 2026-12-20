"""Supervised stdio MCP upstream transport (pure Python 3.11+ stdlib only)."""

from __future__ import annotations

import collections
import contextlib
import json
import os
import queue
import re
import select
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .protocol import SecretRedactor

DEFAULT_PROTOCOL_VERSION = "2025-11-25"
# U18: versions a stdio child may answer with (stdio framing is the same in all of them).
SUPPORTED_STDIO_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_CLIENT_NAME = "bouncer"
DEFAULT_CLIENT_VERSION = __version__  # U23: one source for the version
DEFAULT_BASE_BACKOFF_S = 0.25
DEFAULT_MAX_BACKOFF_S = 5.0
DEFAULT_HEALTHY_RESET_S = 10.0
DEFAULT_STDERR_MAX_LINES = 20
DEFAULT_STDERR_MAX_BYTES = 4096
DEFAULT_SHUTDOWN_TIMEOUT_S = 1.0
MAX_TOOLS_LIST_PAGES = 10

SAFE_BASE_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "USER",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)

_SECRET_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*_(TOKEN|KEY)$")
_PROVIDER_PREFIX_RE = re.compile(r"[^A-Za-z0-9_-]+")
_MIN_LITERAL_SCRUB_LEN = 4
_NOTIFICATION_QUEUE_MAXSIZE = 1024
_REPLY_QUEUE_MAXSIZE = 32
_RAW_READ_CHUNK = 65536
_SELECT_POLL_S = 0.1
_NOTICE_WRITE_S = 1.0  # U2: bound for replies to server-sent requests and explicit cancels
_TIMEOUT_NOTICE_WRITE_S = 0.25  # U2: bound for the cancel notice sent after a call's own deadline


def _sanitize_cancel_reason(reason: Any) -> str | None:
    """Sanitize a cancellation reason string (strip control chars, cap length)."""
    if not isinstance(reason, str):
        return None
    cleaned = "".join(ch for ch in reason if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()
    if not cleaned:
        return None
    return cleaned[:256]


def _pgid_alive(pgid: int) -> bool:
    """Return True if any process in process group `pgid` is still alive."""
    if not hasattr(os, "killpg") or pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _signal_process_group(pgid: int, proc: subprocess.Popen[bytes], sig: int) -> None:
    """Best-effort signal the entire child process group, falling back to `proc`."""
    signaled_group = False
    if hasattr(os, "killpg") and pgid > 0:
        try:
            os.killpg(pgid, sig)
            signaled_group = True
        except ProcessLookupError:
            signaled_group = True
        except (PermissionError, OSError):
            signaled_group = False
    if not signaled_group and proc.poll() is None:
        with contextlib.suppress(ProcessLookupError, OSError):
            if sig == getattr(signal, "SIGKILL", 9):
                proc.kill()
            else:
                proc.terminate()


# U26: a descendant that calls setsid() leaves the child's process group, so killpg misses it.
# Best effort: before the first signal, list the child's descendants by walking parent ids from
# one `/bin/ps` call, and after the group is gone, kill those still alive with the same start
# time (so a reused pid is never hit). LIMIT: a descendant that has already detached to PID 1
# (its parent exited) before the snapshot is no longer a descendant and cannot be found; nor can
# one started after the snapshot. If `ps` is missing, slow or fails, nothing extra is killed.
_PS_PATH = "/bin/ps"
_PS_TIMEOUT_S = 1.0
_MAX_SWEEP_PIDS = 256


def _ps_table() -> dict[int, tuple[int, str]] | None:
    """Return {pid: (ppid, start_time)} from one bounded `ps` call, or None on any failure."""
    if not os.path.isfile(_PS_PATH):
        return None
    try:
        out = subprocess.run(
            [_PS_PATH, "-axo", "pid=,ppid=,lstart="],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            timeout=_PS_TIMEOUT_S,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    table: dict[int, tuple[int, str]] = {}
    for raw in out.decode("ascii", "replace").splitlines():
        parts = raw.split(None, 2)
        if len(parts) < 3:
            continue
        try:
            table[int(parts[0])] = (int(parts[1]), " ".join(parts[2].split()))
        except ValueError:
            continue
    return table or None


def _snapshot_descendants(root_pid: int) -> list[tuple[int, str]]:
    """Return [(pid, start_time)] of every live descendant of `root_pid` (best effort, bounded)."""
    if root_pid <= 1:
        return []
    table = _ps_table()
    if not table:
        return []
    children: dict[int, list[int]] = {}
    for pid, (ppid, _start) in table.items():
        children.setdefault(ppid, []).append(pid)
    found: list[tuple[int, str]] = []
    stack = list(children.get(root_pid, ()))
    seen = {root_pid}
    while stack and len(found) < _MAX_SWEEP_PIDS:
        pid = stack.pop()
        if pid in seen or pid <= 1:
            continue
        seen.add(pid)
        found.append((pid, table[pid][1]))
        stack.extend(children.get(pid, ()))
    return found


def _sweep_descendants(snapshot: list[tuple[int, str]] | None) -> None:
    """SIGKILL snapshot entries that are still alive with the same start time (U26)."""
    if not snapshot:
        return
    table = _ps_table()
    if not table:
        return
    my_pid = os.getpid()
    for pid, start in snapshot:
        cur = table.get(pid)
        if cur is None or cur[1] != start or pid in (my_pid, 1):
            continue
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.kill(pid, signal.SIGKILL)


_FRAME_EDGE_BYTES = 4096
_JSON_ID_VALUE = rb'(-?\d+|"(?:[^"\\]|\\.){0,256}")'
# U17: the top-level "id" as the first member (optionally after "jsonrpc") or as the last member.
_FRAME_HEAD_ID_RE = re.compile(
    rb'^\s*\{\s*(?:"jsonrpc"\s*:\s*"[^"]{0,16}"\s*,\s*)?"id"\s*:\s*' + _JSON_ID_VALUE
)
_FRAME_TAIL_ID_RE = re.compile(rb'[,{]\s*"id"\s*:\s*' + _JSON_ID_VALUE + rb'\s*\}\s*$')


def _oversized_frame_id(head: bytes, tail: bytes) -> Any:
    """Return the JSON-RPC id of an oversized frame from its first/last bytes, or None if unknown.

    V10: when the head and the tail both name a top-level "id" and they differ (a duplicate key), the frame
    is ambiguous and is attributed to no call, so it cannot fail another call's request.
    """
    found: list[Any] = []
    for regex, data in ((_FRAME_HEAD_ID_RE, head), (_FRAME_TAIL_ID_RE, tail)):
        if not data:
            continue
        match = regex.search(data)
        if match is None:
            continue
        try:
            value = json.loads(match.group(1).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(value, bool):
            continue
        found.append(value)
    if not found:
        return None
    if len(found) == 2 and (found[0] != found[1] or type(found[0]) is not type(found[1])):
        return None
    return found[0]


class StdioTransportError(RuntimeError):
    """Raised on stdio upstream transport, framing, handshake, or lifecycle failures."""

    def __init__(self, detail: str, status: int | None = None) -> None:
        super().__init__(detail)
        self.status: int | None = status
        self.detail: str = detail


@dataclass
class StdioUpstreamConfig:
    """Configuration for a single supervised stdio MCP child process."""

    provider: str
    command: str
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    timeout_s: float = 30.0
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    protocol_version: str = DEFAULT_PROTOCOL_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ValueError("StdioUpstreamConfig.provider must be a non-empty string")
        if not isinstance(self.command, str) or not self.command.strip():
            raise ValueError("StdioUpstreamConfig.command must be a non-empty string")
        if isinstance(self.args, list):
            self.args = tuple(self.args)
        elif not isinstance(self.args, tuple):
            self.args = tuple(self.args)
        if self.timeout_s <= 0:
            raise ValueError("StdioUpstreamConfig.timeout_s must be positive")
        if self.max_response_bytes <= 0:
            raise ValueError("StdioUpstreamConfig.max_response_bytes must be positive")
        if not isinstance(self.protocol_version, str) or not self.protocol_version.strip():
            raise ValueError("StdioUpstreamConfig.protocol_version must be a non-empty string")


@dataclass
class _PendingWaiter:
    generation: int
    event: threading.Event
    response: dict[str, Any] | None = None
    error: StdioTransportError | None = None


@dataclass
class _ProcState:
    generation: int
    proc: subprocess.Popen[bytes]
    pgid: int
    stdin: Any
    stdout: Any
    stderr: Any
    stdout_fd: int
    stderr_fd: int
    stop_event: threading.Event = field(default_factory=threading.Event)
    started_at: float | None = None
    initialized: bool = False
    stopping: bool = False
    crash_recorded: bool = False
    stdout_thread: threading.Thread | None = None
    stderr_thread: threading.Thread | None = None
    stdin_fd: int = -1
    # U26: descendants listed before the first signal; None until taken.
    descendants: list[tuple[int, str]] | None = None


def _snapshot_state_descendants(state: _ProcState) -> None:
    """Take the U26 descendant snapshot once, while the child is still alive to be their parent."""
    if state.descendants is None and state.proc.poll() is None:
        state.descendants = _snapshot_descendants(state.proc.pid)


class StdioMcpClient:
    """Supervised, thread-safe stdio MCP JSON-RPC 2.0 client for a single provider."""

    def __init__(
        self,
        config: StdioUpstreamConfig,
        *,
        secret_env: Mapping[str, str] | None = None,
        notification_callback: Callable[[dict[str, Any]], None] | None = None,
        client_name: str = DEFAULT_CLIENT_NAME,
        client_version: str = DEFAULT_CLIENT_VERSION,
        base_backoff_s: float = DEFAULT_BASE_BACKOFF_S,
        max_backoff_s: float = DEFAULT_MAX_BACKOFF_S,
        healthy_reset_s: float = DEFAULT_HEALTHY_RESET_S,
        stderr_max_lines: int = DEFAULT_STDERR_MAX_LINES,
        stderr_max_bytes: int = DEFAULT_STDERR_MAX_BYTES,
        shutdown_timeout_s: float = DEFAULT_SHUTDOWN_TIMEOUT_S,
    ) -> None:
        if base_backoff_s < 0:
            raise ValueError("base_backoff_s must be non-negative")
        if max_backoff_s < 0:
            raise ValueError("max_backoff_s must be non-negative")
        if healthy_reset_s < 0:
            raise ValueError("healthy_reset_s must be non-negative")
        if stderr_max_lines <= 0:
            raise ValueError("stderr_max_lines must be positive")
        if stderr_max_bytes <= 0:
            raise ValueError("stderr_max_bytes must be positive")
        if shutdown_timeout_s <= 0:
            raise ValueError("shutdown_timeout_s must be positive")

        self._config = config
        self._client_name = client_name
        self._client_version = client_version
        self._notification_callback = notification_callback
        self._base_backoff_s = float(base_backoff_s)
        self._max_backoff_s = float(max_backoff_s)
        self._healthy_reset_s = float(healthy_reset_s)
        self._stderr_max_lines = int(stderr_max_lines)
        self._stderr_max_bytes = int(stderr_max_bytes)
        self._shutdown_timeout_s = float(shutdown_timeout_s)

        # Lock hierarchy: _lifecycle_lock -> _state_lock -> _stderr_lock; _write_lock is leaf.
        self._lifecycle_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._stderr_lock = threading.Lock()

        self._closed = False
        self._closed_event = threading.Event()

        self._current: _ProcState | None = None
        self._generation = 0
        self._next_request_id = 0
        self._pending: dict[int, _PendingWaiter] = {}
        self._cancel_map: dict[tuple[str, Any], int] = {}

        self._launch_count = 0
        self._restart_count = 0
        self._consecutive_crashes = 0
        self._crash_timestamps: collections.deque[float] = collections.deque(maxlen=64)
        self._next_restart_at = 0.0
        self._last_error: str | None = None
        self._server_protocol_version: str | None = None

        self._secret_env: dict[str, str] = {}
        self._redactor = SecretRedactor(())
        self._short_secrets: tuple[str, ...] = ()

        self._stderr_lines: collections.deque[tuple[str, int]] = collections.deque()
        self._stderr_total_bytes = 0

        self._notif_queue: queue.Queue[dict[str, Any] | None] | None = None
        self._notif_thread: threading.Thread | None = None
        self._reply_queue: queue.Queue[tuple[_ProcState, dict[str, Any]] | None] | None = None
        self._reply_thread: threading.Thread | None = None

        self._owned_cwd: str | None = None
        self._owned_cwd_lock_fd: int | None = None  # U19: flock held while the private cwd is in use

        if secret_env:
            self.set_secrets(secret_env)
        else:
            self._rebuild_redactor_locked({})

    # ------------------------------------------------------------------
    # Context manager & configuration
    # ------------------------------------------------------------------

    def __enter__(self) -> StdioMcpClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @property
    def config(self) -> StdioUpstreamConfig:
        return self._config

    @property
    def server_protocol_version(self) -> str | None:
        with self._state_lock:
            return self._server_protocol_version

    def set_secrets(self, secret_env: Mapping[str, str]) -> None:
        """Update dynamic secret environment variables injected into the child process (T1).

        All keys MUST match `^[A-Z][A-Z0-9_]*_(TOKEN|KEY)$`.
        """
        cleaned: dict[str, str] = {}
        for k, v in secret_env.items():
            key = str(k)
            if not _SECRET_ENV_KEY_RE.match(key):
                raise ValueError(
                    f"Invalid secret environment variable name {key!r}: "
                    "must match ^[A-Z][A-Z0-9_]*_(TOKEN|KEY)$"
                )
            cleaned[key] = str(v)

        with self._state_lock:
            self._secret_env = cleaned
            self._rebuild_redactor_locked(cleaned)

    def _rebuild_redactor_locked(self, secret_env: Mapping[str, str]) -> None:
        # T18: Scrub both injected secret_env values and static config.env values from stderr/last_error.
        values = [
            v
            for v in (*self._config.env.values(), *secret_env.values())
            if isinstance(v, str) and v
        ]
        redactor = SecretRedactor(values)
        short = tuple(
            sorted(
                {v for v in values if _MIN_LITERAL_SCRUB_LEN <= len(v) < 8},
                key=len,
                reverse=True,
            )
        )
        with self._stderr_lock:
            self._redactor = redactor
            self._short_secrets = short
            if self._stderr_lines:
                rescanned: collections.deque[tuple[str, int]] = collections.deque()
                total = 0
                for line, _ in self._stderr_lines:
                    scrubbed = self._scrub_with(line, redactor, short)
                    b_len = len(scrubbed.encode("utf-8"))
                    rescanned.append((scrubbed, b_len))
                    total += b_len
                self._stderr_lines = rescanned
                self._stderr_total_bytes = total
        if self._last_error:
            self._last_error = self._scrub_with(self._last_error, redactor, short)

    def stderr_tail(self) -> list[str]:
        """Return a snapshot of the bounded, secret-scrubbed stderr ring buffer."""
        with self._stderr_lock:
            return [line for line, _ in self._stderr_lines]

    def health(self) -> dict[str, Any]:
        """Return health and supervision status for this stdio upstream."""
        with self._state_lock:
            state = self._current
            running = bool(
                state is not None
                and state.initialized
                and not state.stopping
                and state.proc.poll() is None
            )
            pid = state.proc.pid if (state is not None and state.proc.poll() is None) else None
            return {
                "running": running,
                "pid": pid,
                "restart_count": self._restart_count,
                "last_error": self._last_error,
                "protocol_version": self._server_protocol_version,
            }

    # ------------------------------------------------------------------
    # Secret scrubbing & environment / cwd isolation
    # ------------------------------------------------------------------

    @staticmethod
    def _scrub_with(text: str, redactor: SecretRedactor, short_secrets: tuple[str, ...]) -> str:
        if not text:
            return text
        out = redactor.redact_str(text)
        for sec in short_secrets:
            if sec in out:
                out = out.replace(sec, "[REDACTED]")
        return out

    def _scrub(self, text: str) -> str:
        with self._stderr_lock:
            redactor = self._redactor
            short = self._short_secrets
        return self._scrub_with(text, redactor, short)

    def _build_child_env(self) -> dict[str, str]:
        env: dict[str, str] = {}
        for key in SAFE_BASE_ENV_KEYS:
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        for key, val in self._config.env.items():
            env[str(key)] = str(val)
        with self._state_lock:
            for key, val in self._secret_env.items():
                env[key] = val
        return env

    def _resolve_child_cwd(self) -> str:
        """Return explicit `config.cwd` or a dedicated empty `0o700` private directory (T23)."""
        if self._config.cwd is not None:
            return self._config.cwd
        existing = self._owned_cwd
        if existing is not None:
            try:
                st = os.lstat(existing)
                if (
                    stat.S_ISDIR(st.st_mode)
                    and not stat.S_ISLNK(st.st_mode)
                    and (not hasattr(os, "geteuid") or st.st_uid == os.geteuid())
                ):
                    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                        os.chmod(existing, 0o700)
                    return existing
            except OSError:
                self._owned_cwd = None

        safe_provider = _PROVIDER_PREFIX_RE.sub("_", self._config.provider)[:32] or "upstream"
        private_dir = tempfile.mkdtemp(prefix=f"{_PRIVATE_CWD_PREFIX}{safe_provider}-")
        with contextlib.suppress(OSError):
            os.chmod(private_dir, 0o700)
        self._owned_cwd = private_dir
        self._lock_private_cwd(private_dir)
        return private_dir

    def _lock_private_cwd(self, private_dir: str) -> None:
        """Hold an flock on a marker in the private cwd so a start-up sweep knows it is in use (U19)."""
        import fcntl

        old_fd, self._owned_cwd_lock_fd = self._owned_cwd_lock_fd, None
        if old_fd is not None:
            with contextlib.suppress(OSError):
                os.close(old_fd)
        try:
            fd = os.open(
                os.path.join(private_dir, _PRIVATE_CWD_LOCK_NAME),
                os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
        except OSError:
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return
        self._owned_cwd_lock_fd = fd

    # ------------------------------------------------------------------
    # Notification & bounded server-request reply dispatchers
    # ------------------------------------------------------------------

    def _ensure_notification_dispatcher(self) -> None:
        if self._notification_callback is None:
            return
        with self._state_lock:
            if self._closed:
                return
            if self._notif_thread is not None and self._notif_thread.is_alive():
                return
            q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=_NOTIFICATION_QUEUE_MAXSIZE)
            self._notif_queue = q
            thread = threading.Thread(
                target=self._notification_worker,
                args=(q,),
                name=f"bouncer-stdio-notif-{self._config.provider}",
                daemon=True,
            )
            self._notif_thread = thread
            thread.start()

    def _notification_worker(self, q: queue.Queue[dict[str, Any] | None]) -> None:
        cb = self._notification_callback
        if cb is None:
            return
        while True:
            item = q.get()
            if item is None:
                return
            try:
                cb(item)
            except Exception as exc:
                scrubbed = self._scrub(f"notification callback error: {exc}")
                with self._state_lock:
                    self._last_error = scrubbed

    def _enqueue_notification(self, msg: dict[str, Any]) -> None:
        if self._notification_callback is None:
            return
        with self._state_lock:
            q = self._notif_queue
        if q is None:
            return
        try:
            q.put_nowait(msg)
        except queue.Full:
            # Drop oldest to keep reader thread completely non-blocking.
            with contextlib.suppress(queue.Empty):
                q.get_nowait()
            with contextlib.suppress(queue.Full):
                q.put_nowait(msg)

    def _ensure_reply_dispatcher(self) -> queue.Queue[tuple[_ProcState, dict[str, Any]] | None] | None:
        """Lazily start a single bounded worker for server-initiated JSON-RPC replies (T30)."""
        with self._state_lock:
            if self._closed:
                return None
            if (
                self._reply_queue is not None
                and self._reply_thread is not None
                and self._reply_thread.is_alive()
            ):
                return self._reply_queue
            q: queue.Queue[tuple[_ProcState, dict[str, Any]] | None] = queue.Queue(
                maxsize=_REPLY_QUEUE_MAXSIZE
            )
            self._reply_queue = q
            thread = threading.Thread(
                target=self._reply_worker,
                args=(q,),
                name=f"bouncer-stdio-reply-{self._config.provider}",
                daemon=True,
            )
            self._reply_thread = thread
            thread.start()
            return q

    def _reply_worker(
        self,
        q: queue.Queue[tuple[_ProcState, dict[str, Any]] | None],
    ) -> None:
        while True:
            item = q.get()
            if item is None:
                return
            state, reply = item
            if state.stopping or state.stop_event.is_set():
                continue
            with contextlib.suppress(StdioTransportError):
                self._write_json_line(state, reply, deadline=time.monotonic() + _NOTICE_WRITE_S)

    def _enqueue_server_reply(self, state: _ProcState, reply: dict[str, Any]) -> None:
        q = self._ensure_reply_dispatcher()
        if q is None:
            return
        with contextlib.suppress(queue.Full):
            q.put_nowait((state, reply))

    # ------------------------------------------------------------------
    # Lifecycle: start, handshake, backoff, crash recovery, close
    # ------------------------------------------------------------------

    def start(self, *, timeout_s: float | None = None) -> None:
        """Start the child process (if not running) and complete the MCP handshake."""
        effective_timeout = self._config.timeout_s if timeout_s is None else float(timeout_s)
        if effective_timeout <= 0:
            raise StdioTransportError(f"stdio upstream '{self._config.provider}' start timed out")
        deadline = time.monotonic() + effective_timeout
        self._ensure_running(deadline)

    def _ensure_running(self, deadline: float) -> _ProcState:
        with self._state_lock:
            if self._closed:
                raise StdioTransportError("stdio upstream client is closed")
            state = self._current
            if (
                state is not None
                and state.initialized
                and not state.stopping
                and state.proc.poll() is None
            ):
                return state

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' request timed out before start"
            )

        acquired = self._lifecycle_lock.acquire(timeout=max(0.001, remaining))
        if not acquired:
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' timed out waiting for process startup"
            )
        try:
            return self._start_locked(deadline)
        finally:
            self._lifecycle_lock.release()

    def _start_locked(self, deadline: float) -> _ProcState:
        dead_existing: _ProcState | None = None
        dead_waiters: list[_PendingWaiter] = []
        with self._state_lock:
            if self._closed:
                raise StdioTransportError("stdio upstream client is closed")
            existing = self._current
            if existing is not None:
                if (
                    existing.initialized
                    and not existing.stopping
                    and existing.proc.poll() is None
                ):
                    return existing
                if existing.proc.poll() is not None or existing.stopping:
                    if not existing.crash_recorded and not existing.stopping:
                        existing.crash_recorded = True
                        self._record_crash_locked(
                            started_at=existing.started_at,
                            error_msg="stdio upstream process exited unexpectedly",
                        )
                    existing.stopping = True
                    existing.stop_event.set()
                    self._current = None
                    dead_existing = existing
                    dead_waiters = self._pop_generation_waiters_locked(existing.generation)
            next_restart_at = self._next_restart_at

        if dead_waiters:
            self._fail_waiters(
                dead_waiters,
                StdioTransportError("stdio upstream process exited unexpectedly"),
            )
        if dead_existing is not None:
            self._terminate_process_unlocked(dead_existing, term_timeout_s=0.3)

        # Wait out any exponential restart backoff while respecting caller deadline & close().
        wait_s = next_restart_at - time.monotonic()
        if wait_s > 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' timed out during restart backoff"
                )
            sleep_for = min(wait_s, remaining)
            if self._closed_event.wait(timeout=sleep_for):
                raise StdioTransportError("stdio upstream client is closed")
            if time.monotonic() >= deadline and time.monotonic() < next_restart_at:
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' timed out during restart backoff"
                )

        with self._state_lock:
            if self._closed:
                raise StdioTransportError("stdio upstream client is closed")

        self._ensure_notification_dispatcher()

        cmd = self._config.command
        if os.sep not in cmd:
            resolved = shutil.which(cmd, path=os.environ.get("PATH", ""))
            if resolved is None:
                err_msg = self._scrub(
                    f"failed to start stdio upstream '{self._config.provider}': command '{cmd}' not found on host PATH"
                )
                with self._state_lock:
                    self._record_crash_locked(started_at=None, error_msg=err_msg)
                raise StdioTransportError(err_msg)
            cmd = resolved
        argv = [cmd, *self._config.args]
        child_env = self._build_child_env()
        try:
            child_cwd = self._resolve_child_cwd()
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                cwd=child_cwd,
                shell=False,
                start_new_session=True,
            )
        except (OSError, ValueError) as exc:
            # U18: Popen raises ValueError for e.g. an env name containing '=': report it as a provider error.
            err_msg = self._scrub(f"failed to start stdio upstream '{self._config.provider}': {exc}")
            with self._state_lock:
                self._record_crash_locked(started_at=None, error_msg=err_msg)
            raise StdioTransportError(err_msg) from exc

        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            self._terminate_proc_raw(proc)
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' did not expose stdio pipes"
            )

        stdout_fd = proc.stdout.fileno()
        stderr_fd = proc.stderr.fileno()
        stdin_fd = proc.stdin.fileno()
        if hasattr(os, "set_blocking"):
            # U2: stdin is written with os.write + select so a child that stops reading cannot block us.
            with contextlib.suppress(OSError):
                os.set_blocking(stdin_fd, False)
            with contextlib.suppress(OSError):
                os.set_blocking(stdout_fd, False)
            with contextlib.suppress(OSError):
                os.set_blocking(stderr_fd, False)

        with self._state_lock:
            if self._closed:
                self._terminate_proc_raw(proc)
                raise StdioTransportError("stdio upstream client is closed")
            self._generation += 1
            gen = self._generation
            if self._launch_count > 0:
                self._restart_count += 1
            self._launch_count += 1
            state = _ProcState(
                generation=gen,
                proc=proc,
                pgid=proc.pid,
                stdin=proc.stdin,
                stdout=proc.stdout,
                stderr=proc.stderr,
                stdout_fd=stdout_fd,
                stderr_fd=stderr_fd,
                stdin_fd=stdin_fd,
            )
            self._current = state

        stdout_thread = threading.Thread(
            target=self._stdout_reader_loop,
            args=(state,),
            name=f"bouncer-stdio-out-{self._config.provider}-{gen}",
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=self._stderr_drain_loop,
            args=(state,),
            name=f"bouncer-stdio-err-{self._config.provider}-{gen}",
            daemon=True,
        )
        state.stdout_thread = stdout_thread
        state.stderr_thread = stderr_thread
        stderr_thread.start()
        stdout_thread.start()

        try:
            self._run_handshake(state, deadline)
        except Exception as exc:
            err_detail = (
                exc.detail
                if isinstance(exc, StdioTransportError)
                else self._scrub(f"stdio upstream '{self._config.provider}' handshake failed: {exc}")
            )
            with self._state_lock:
                if not state.crash_recorded and not self._closed:
                    state.crash_recorded = True
                    self._record_crash_locked(started_at=None, error_msg=err_detail)
                state.stopping = True
                state.stop_event.set()
                if self._current is state:
                    self._current = None
                waiters = self._pop_generation_waiters_locked(state.generation)
            self._fail_waiters(waiters, StdioTransportError(err_detail))
            self._terminate_process_unlocked(state, term_timeout_s=min(self._shutdown_timeout_s, 0.3))
            if isinstance(exc, StdioTransportError):
                raise
            raise StdioTransportError(err_detail) from exc

        with self._state_lock:
            if self._closed or state.stopping or self._current is not state:
                raise StdioTransportError("stdio upstream client is closed")
            state.initialized = True
            state.started_at = time.monotonic()
            return state

    def _run_handshake(self, state: _ProcState, deadline: float) -> None:
        init_params: dict[str, Any] = {
            "protocolVersion": self._config.protocol_version,
            "capabilities": {},
            "clientInfo": {
                "name": self._client_name,
                "version": self._client_version,
            },
        }
        resp = self._send_rpc(state, "initialize", init_params, deadline)
        err = resp.get("error")
        if isinstance(err, dict):
            msg = self._scrub(str(err.get("message") or err))
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' initialize failed: {msg}"
            )
        result = resp.get("result")
        if not isinstance(result, dict):
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' returned invalid initialize result"
            )
        negotiated = result.get("protocolVersion")
        if "protocolVersion" in result and (
            not isinstance(negotiated, str)
            or negotiated.strip() not in (*SUPPORTED_STDIO_PROTOCOL_VERSIONS, self._config.protocol_version)
        ):
            # U18: refuse a child that speaks a protocol version Bouncer does not implement.
            raise StdioTransportError(
                self._scrub(
                    f"stdio upstream '{self._config.provider}' returned unsupported protocolVersion: "
                    f"{str(negotiated)[:64]!r}"
                )
            )
        proto = (
            negotiated.strip()
            if isinstance(negotiated, str) and negotiated.strip()
            else self._config.protocol_version
        )
        with self._state_lock:
            self._server_protocol_version = proto

        # Send notifications/initialized to complete MCP handshake.
        self._write_json_line(
            state,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            deadline=deadline,
        )

    def _record_crash_locked(self, *, started_at: float | None, error_msg: str | None) -> None:
        """Record a crash timestamp and compute exponential backoff (caller holds _state_lock)."""
        now = time.monotonic()
        self._crash_timestamps.append(now)
        if started_at is not None and (now - started_at) >= self._healthy_reset_s:
            self._consecutive_crashes = 1
        else:
            self._consecutive_crashes += 1
        delay = min(
            self._max_backoff_s,
            self._base_backoff_s * (2 ** (self._consecutive_crashes - 1)),
        )
        self._next_restart_at = now + delay
        if error_msg is not None:
            self._last_error = error_msg

    # ------------------------------------------------------------------
    # I/O: serialized stdin writes, raw fd select/read stdout & stderr
    # ------------------------------------------------------------------

    def _write_json_line(
        self,
        state: _ProcState,
        payload: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> None:
        """Write one frame to the child's stdin, bounded by `deadline` (U2).

        The lock wait and the write itself both end at `deadline`. Nothing written: only this
        write fails. A partial frame corrupts the stream, so the child is then restarted.
        """
        encoded = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        if deadline is None:
            deadline = time.monotonic() + self._config.timeout_s
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not self._write_lock.acquire(timeout=max(0.001, remaining)):
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' timed out waiting to write to the process"
            )
        written = 0
        timed_out = False
        try:
            if state.stopping or state.stop_event.is_set():
                raise StdioTransportError("stdio upstream process is stopping")
            fd = state.stdin_fd
            if fd < 0:
                fd = state.stdin.fileno()
            view = memoryview(encoded)
            total = len(encoded)
            while written < total:
                if state.stop_event.is_set():
                    raise StdioTransportError("stdio upstream process is stopping")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                try:
                    _, writable, _ = select.select([], [fd], [], min(remaining, _SELECT_POLL_S))
                except (OSError, ValueError) as exc:
                    raise StdioTransportError("stdio upstream process exited unexpectedly") from exc
                if not writable:
                    continue
                try:
                    written += os.write(fd, view[written:])
                except BlockingIOError:
                    continue
                except (BrokenPipeError, OSError, ValueError) as exc:
                    raise StdioTransportError(
                        "stdio upstream process exited unexpectedly"
                    ) from exc
        finally:
            self._write_lock.release()
        if timed_out:
            if written:
                self._abort_partial_write(state)
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' did not read its input in time; "
                    "process restarted"
                )
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' did not read its input in time"
            )

    def _abort_partial_write(self, state: _ProcState) -> None:
        """Retire a child whose stdin holds a partial frame (U2): fail its calls and kill its group."""
        err = StdioTransportError(
            f"stdio upstream '{self._config.provider}' did not read its input in time; process restarted"
        )
        with self._state_lock:
            already = state.stopping
            state.stopping = True
            state.stop_event.set()
            if self._current is state:
                self._current = None
            if not already and not state.crash_recorded and not self._closed:
                state.crash_recorded = True
                self._record_crash_locked(started_at=state.started_at, error_msg=err.detail)
            waiters = self._pop_generation_waiters_locked(state.generation)
        self._fail_waiters(waiters, err)
        if not already:
            _snapshot_state_descendants(state)
            _signal_process_group(state.pgid, state.proc, signal.SIGTERM)

    def _close_stdin_after_signal(self, state: _ProcState, *, lock_timeout_s: float = 1.0) -> None:
        """Close the child's stdin only after the group was signalled; never wait unbounded (U2)."""
        if self._write_lock.acquire(timeout=lock_timeout_s):
            try:
                with contextlib.suppress(OSError, ValueError):
                    state.stdin.close()
            finally:
                self._write_lock.release()

    @staticmethod
    def _drain_ready_nonblocking(fd: int, buf: bytearray, *, max_chunks: int = 16) -> bool:
        """Read immediately available non-blocking bytes into `buf`. Returns True if any bytes read."""
        got_any = False
        for _ in range(max_chunks):
            try:
                r, _, _ = select.select([fd], [], [], 0.0)
            except (OSError, ValueError):
                break
            if not r:
                break
            try:
                chunk = os.read(fd, _RAW_READ_CHUNK)
            except BlockingIOError:
                break
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            got_any = True
        return got_any

    def _stdout_reader_loop(self, state: _ProcState) -> None:
        stdout_fd = state.stdout_fd
        max_bytes = self._config.max_response_bytes
        drain_cap = max(max_bytes * 4, 16 * 1024 * 1024)
        buf = bytearray()
        discarding = False
        discarded_bytes = 0
        discard_idle_ticks = 0
        discard_head = b""
        discard_tail = b""

        try:
            while not state.stop_event.is_set():
                try:
                    readable, _, _ = select.select([stdout_fd], [], [], _SELECT_POLL_S)
                except (OSError, ValueError):
                    break

                if not readable:
                    if discarding:
                        discard_idle_ticks += 1
                        if discard_idle_ticks >= 5:
                            self._abort_oversized_stream(state, max_bytes)
                            break
                    if state.proc.poll() is not None:
                        if not discarding:
                            self._drain_ready_nonblocking(stdout_fd, buf)
                            self._flush_complete_lines(state, buf, max_bytes)
                            if buf:
                                line = bytes(buf[:-1] if buf.endswith(b"\r") else buf)
                                buf.clear()
                                if len(line) > max_bytes:
                                    self._handle_oversized_frame(
                                        state, max_bytes, line[:_FRAME_EDGE_BYTES], line[-_FRAME_EDGE_BYTES:]
                                    )
                                elif line.strip():
                                    self._dispatch_stdout_line(state, line)
                        break
                    continue

                try:
                    chunk = os.read(stdout_fd, _RAW_READ_CHUNK)
                except BlockingIOError:
                    continue
                except OSError:
                    break

                if not chunk:
                    if buf and not discarding:
                        line = bytes(buf[:-1] if buf.endswith(b"\r") else buf)
                        buf.clear()
                        if len(line) > max_bytes:
                            self._handle_oversized_frame(
                                state, max_bytes, line[:_FRAME_EDGE_BYTES], line[-_FRAME_EDGE_BYTES:]
                            )
                        elif line.strip():
                            self._dispatch_stdout_line(state, line)
                    break

                if discarding:
                    discard_idle_ticks = 0
                    nl = chunk.find(b"\n")
                    if nl != -1:
                        discarding = False
                        discarded_bytes = 0
                        end = chunk[:nl]
                        if end.endswith(b"\r"):
                            end = end[:-1]
                        discard_tail = (discard_tail + end)[-_FRAME_EDGE_BYTES:]
                        # Resync complete: fail the oversized frame's waiter AFTER draining past '\n'.
                        self._handle_oversized_frame(state, max_bytes, discard_head, discard_tail)
                        discard_head = discard_tail = b""
                        rest = chunk[nl + 1 :]
                        if rest:
                            buf.extend(rest)
                        else:
                            continue
                    else:
                        discarded_bytes += len(chunk)
                        discard_tail = (discard_tail + chunk)[-_FRAME_EDGE_BYTES:]
                        if discarded_bytes >= drain_cap:
                            self._abort_oversized_stream(state, max_bytes)
                            break
                        continue
                else:
                    buf.extend(chunk)

                # Extract complete newline-delimited frames; detect oversized lines cleanly.
                oversized_pending = self._flush_complete_lines(state, buf, max_bytes)
                if oversized_pending:
                    discarded_bytes = len(buf)
                    discard_head = bytes(buf[:_FRAME_EDGE_BYTES])
                    discard_tail = bytes(buf[-_FRAME_EDGE_BYTES:])
                    buf.clear()
                    discarding = True
                    discard_idle_ticks = 0
                    if discarded_bytes >= drain_cap:
                        self._abort_oversized_stream(state, max_bytes)
                        break
        finally:
            self._handle_process_exit(state)

    def _flush_complete_lines(
        self,
        state: _ProcState,
        buf: bytearray,
        max_bytes: int,
    ) -> bool:
        """Dispatch all complete lines in `buf`. Returns True if remaining partial line exceeds `max_bytes`."""
        while True:
            nl = buf.find(b"\n")
            if nl != -1:
                line_len = nl - 1 if (nl > 0 and buf[nl - 1] == 0x0D) else nl
                if line_len > max_bytes:
                    head = bytes(buf[:_FRAME_EDGE_BYTES])
                    tail = bytes(buf[max(0, line_len - _FRAME_EDGE_BYTES) : line_len])
                    del buf[: nl + 1]
                    self._handle_oversized_frame(state, max_bytes, head, tail)
                    continue
                line = bytes(buf[:line_len])
                del buf[: nl + 1]
                if line and line.strip():
                    self._dispatch_stdout_line(state, line)
                continue
            return len(buf) > max_bytes

    def _handle_oversized_frame(
        self,
        state: _ProcState,
        max_bytes: int,
        head: bytes = b"",
        tail: bytes = b"",
    ) -> None:
        """Fail only the call an oversized frame answers (U17); its id is read from the frame's ends."""
        err = StdioTransportError(
            f"stdio upstream '{self._config.provider}' response exceeded {max_bytes} byte limit"
        )
        msg_id = _oversized_frame_id(head, tail)
        waiter: _PendingWaiter | None = None
        with self._state_lock:
            self._last_error = err.detail
            if msg_id is not None:
                existing = self._pending.get(msg_id)
                if existing is not None and existing.generation == state.generation:
                    waiter = self._pending.pop(msg_id)
        if waiter is not None:
            self._fail_waiters([waiter], err)

    def _abort_oversized_stream(self, state: _ProcState, max_bytes: int) -> None:
        """Detach and terminate a child streaming unbounded oversized output before waking waiters (T30)."""
        err = StdioTransportError(
            f"stdio upstream '{self._config.provider}' response exceeded {max_bytes} byte limit"
        )
        with self._state_lock:
            state.stopping = True
            state.stop_event.set()
            if self._current is state:
                self._current = None
            self._last_error = err.detail
            waiters = self._pop_generation_waiters_locked(state.generation)
        self._fail_waiters(waiters, err)
        _snapshot_state_descendants(state)
        _signal_process_group(state.pgid, state.proc, signal.SIGTERM)

    def _dispatch_stdout_line(self, state: _ProcState, line: bytes) -> None:
        try:
            decoded = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            err_msg = self._scrub(
                f"stdio upstream '{self._config.provider}' emitted invalid JSON on stdout: {exc}"
            )
            with self._state_lock:
                self._last_error = err_msg
            return

        if not isinstance(decoded, dict):
            return

        has_id = "id" in decoded and decoded["id"] is not None
        has_method = isinstance(decoded.get("method"), str) and bool(decoded["method"])

        # JSON-RPC response to one of our requests.
        if has_id and not has_method:
            msg_id = decoded["id"]
            if isinstance(msg_id, bool):
                return
            waiter: _PendingWaiter | None = None
            with self._state_lock:
                existing = self._pending.get(msg_id)
                if existing is not None and existing.generation == state.generation:
                    waiter = self._pending.pop(msg_id)
            if waiter is not None:
                waiter.response = decoded
                waiter.event.set()
            return

        # Server notification (no id).
        if has_method and not has_id:
            self._enqueue_notification(decoded)
            return

        # Server-initiated request (both method and id): reply via bounded single worker (T30).
        if has_method and has_id:
            method = decoded["method"]
            req_id = decoded["id"]
            if method == "ping":
                reply: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "result": {}}
            else:
                reply = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": f"Method not supported by client: {method}",
                    },
                }
            self._enqueue_server_reply(state, reply)

    def _stderr_drain_loop(self, state: _ProcState) -> None:
        stderr_fd = state.stderr_fd
        max_line_bytes = max(self._stderr_max_bytes, 4096)
        buf = bytearray()
        discarding = False

        while not state.stop_event.is_set():
            try:
                readable, _, _ = select.select([stderr_fd], [], [], _SELECT_POLL_S)
            except (OSError, ValueError):
                break

            if not readable:
                if state.proc.poll() is not None:
                    self._drain_ready_nonblocking(stderr_fd, buf, max_chunks=4)
                    self._drain_stderr_buf(buf, max_line_bytes, discarding=discarding, flush_partial=True)
                    break
                continue

            try:
                chunk = os.read(stderr_fd, _RAW_READ_CHUNK)
            except BlockingIOError:
                continue
            except OSError:
                break

            if not chunk:
                self._drain_stderr_buf(buf, max_line_bytes, discarding=discarding, flush_partial=True)
                break

            if discarding:
                nl = chunk.find(b"\n")
                if nl == -1:
                    continue
                discarding = False
                chunk = chunk[nl + 1 :]
                if not chunk:
                    continue

            buf.extend(chunk)
            discarding = self._drain_stderr_buf(
                buf, max_line_bytes, discarding=False, flush_partial=False
            )

    def _drain_stderr_buf(
        self,
        buf: bytearray,
        max_line_bytes: int,
        *,
        discarding: bool,
        flush_partial: bool,
    ) -> bool:
        while True:
            nl = buf.find(b"\n")
            if nl != -1:
                raw_line = bytes(buf[:nl])
                del buf[: nl + 1]
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                self._append_stderr_line(text)
                continue
            if len(buf) >= max_line_bytes:
                raw_line = bytes(buf[:max_line_bytes])
                buf.clear()
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                self._append_stderr_line(text)
                return True
            if flush_partial and buf and not discarding:
                raw_line = bytes(buf)
                buf.clear()
                text = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                if text:
                    self._append_stderr_line(text)
            return discarding

    def _append_stderr_line(self, line: str) -> None:
        with self._stderr_lock:
            scrubbed = self._scrub_with(line, self._redactor, self._short_secrets)
            encoded = scrubbed.encode("utf-8")
            if len(encoded) > self._stderr_max_bytes:
                encoded = encoded[: self._stderr_max_bytes]
                scrubbed = encoded.decode("utf-8", errors="ignore")
                encoded = scrubbed.encode("utf-8")
            b_len = len(encoded)
            self._stderr_lines.append((scrubbed, b_len))
            self._stderr_total_bytes += b_len
            while (
                len(self._stderr_lines) > self._stderr_max_lines
                or self._stderr_total_bytes > self._stderr_max_bytes
            ) and self._stderr_lines:
                _, removed_len = self._stderr_lines.popleft()
                self._stderr_total_bytes -= removed_len

    def _handle_process_exit(self, state: _ProcState) -> None:
        unexpected = False
        waiters: list[_PendingWaiter] = []
        with self._state_lock:
            waiters = self._pop_generation_waiters_locked(state.generation)
            if not state.stopping and not self._closed:
                unexpected = True
                state.stopping = True
                state.stop_event.set()
                if self._current is state:
                    self._current = None
                if not state.crash_recorded:
                    state.crash_recorded = True
                    self._record_crash_locked(
                        started_at=state.started_at,
                        error_msg="stdio upstream process exited unexpectedly",
                    )

        if unexpected:
            self._fail_waiters(
                waiters,
                StdioTransportError("stdio upstream process exited unexpectedly"),
            )
            # Reap exited child and kill any lingering grandchildren in its process group (T9).
            # U2: signal the group first, so a writer stuck on a full pipe cannot delay the kill.
            rc_now = state.proc.poll()
            _snapshot_state_descendants(state)
            if rc_now is None or _pgid_alive(state.pgid):
                _signal_process_group(state.pgid, state.proc, signal.SIGTERM)
            self._close_stdin_after_signal(state)
            rc = self._reap_and_kill_group(state.pgid, state.proc)
            _sweep_descendants(state.descendants)
            if rc is None:
                rc = rc_now
            if state.stderr_thread is not None and state.stderr_thread is not threading.current_thread():
                state.stderr_thread.join(timeout=0.4)
            with contextlib.suppress(OSError, ValueError):
                state.stdout.close()
            if state.stderr_thread is None or not state.stderr_thread.is_alive():
                with contextlib.suppress(OSError, ValueError):
                    state.stderr.close()

            tail = self.stderr_tail()
            diag = f"stdio upstream process exited unexpectedly (exit code {rc})"
            if tail:
                diag = f"{diag}: {' | '.join(tail[-3:])}"
            with self._state_lock:
                self._last_error = self._scrub(diag)
        elif state.stopping and not self._closed:
            # Stopped due to e.g. oversized stream abort: ensure group is killed & reaped.
            _snapshot_state_descendants(state)
            _signal_process_group(state.pgid, state.proc, signal.SIGTERM)
            self._close_stdin_after_signal(state)
            self._reap_and_kill_group(state.pgid, state.proc)
            _sweep_descendants(state.descendants)
            if state.stderr_thread is not None and state.stderr_thread is not threading.current_thread():
                state.stderr_thread.join(timeout=0.4)
            with contextlib.suppress(OSError, ValueError):
                state.stdout.close()
            if state.stderr_thread is None or not state.stderr_thread.is_alive():
                with contextlib.suppress(OSError, ValueError):
                    state.stderr.close()

    @staticmethod
    def _reap_and_kill_group(
        pgid: int,
        proc: subprocess.Popen[bytes],
        *,
        term_timeout_s: float = 0.5,
    ) -> int | None:
        """Reap `proc` and ensure all processes in `pgid` are terminated (SIGTERM -> SIGKILL)."""
        rc = proc.poll()
        if rc is None or _pgid_alive(pgid):
            _signal_process_group(pgid, proc, signal.SIGTERM)
            deadline = time.monotonic() + max(0.05, term_timeout_s)
            while time.monotonic() < deadline:
                rc = proc.poll()
                if rc is not None and not _pgid_alive(pgid):
                    return rc
                time.sleep(0.02)
            rc = proc.poll()
            if rc is None or _pgid_alive(pgid):
                _signal_process_group(pgid, proc, signal.SIGKILL)
                with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                    rc = proc.wait(timeout=0.5)
                kill_deadline = time.monotonic() + 0.2
                while _pgid_alive(pgid) and time.monotonic() < kill_deadline:
                    time.sleep(0.02)
                if rc is None:
                    rc = proc.poll()
        else:
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                rc = proc.wait(timeout=0.2)
        return rc

    def _pop_generation_waiters_locked(self, generation: int) -> list[_PendingWaiter]:
        popped: list[_PendingWaiter] = []
        to_delete = [
            req_id for req_id, waiter in self._pending.items() if waiter.generation == generation
        ]
        deleted_set = set(to_delete)
        for req_id in to_delete:
            popped.append(self._pending.pop(req_id))
        if deleted_set and self._cancel_map:
            stale_cancel = [k for k, rid in self._cancel_map.items() if rid in deleted_set]
            for k in stale_cancel:
                self._cancel_map.pop(k, None)
        return popped

    @staticmethod
    def _fail_waiters(waiters: list[_PendingWaiter], err: StdioTransportError) -> None:
        for waiter in waiters:
            waiter.error = err
            waiter.event.set()

    def _terminate_proc_raw(self, proc: subprocess.Popen[bytes]) -> None:
        descendants = _snapshot_descendants(proc.pid) if proc.poll() is None else None  # U26
        if proc.stdin is not None:
            with contextlib.suppress(OSError, ValueError):
                proc.stdin.close()
        self._reap_and_kill_group(
            proc.pid,
            proc,
            term_timeout_s=min(self._shutdown_timeout_s, 1.0),
        )
        _sweep_descendants(descendants)
        if proc.stdout is not None:
            with contextlib.suppress(OSError, ValueError):
                proc.stdout.close()
        if proc.stderr is not None:
            with contextlib.suppress(OSError, ValueError):
                proc.stderr.close()

    def _terminate_process_unlocked(
        self,
        state: _ProcState,
        *,
        term_timeout_s: float | None = None,
    ) -> None:
        """Stop child process group (`SIGTERM -> <=1.0s -> SIGKILL`), stop reader threads, close fds (T9)."""
        state.stopping = True
        state.stop_event.set()

        # U2: signal the process group before taking the write lock, and bound the lock wait.
        _snapshot_state_descendants(state)
        if state.proc.poll() is None or _pgid_alive(state.pgid):
            _signal_process_group(state.pgid, state.proc, signal.SIGTERM)
        self._close_stdin_after_signal(state)

        effective_term = (
            min(self._shutdown_timeout_s, 1.0)
            if term_timeout_s is None
            else min(max(0.05, float(term_timeout_s)), 1.0)
        )
        self._reap_and_kill_group(state.pgid, state.proc, term_timeout_s=effective_term)
        _sweep_descendants(state.descendants)

        current_thread = threading.current_thread()
        if state.stdout_thread is not None and state.stdout_thread is not current_thread:
            state.stdout_thread.join(timeout=0.5)
        if state.stderr_thread is not None and state.stderr_thread is not current_thread:
            state.stderr_thread.join(timeout=0.5)

        if state.stdout_thread is None or not state.stdout_thread.is_alive():
            with contextlib.suppress(OSError, ValueError):
                state.stdout.close()
        if state.stderr_thread is None or not state.stderr_thread.is_alive():
            with contextlib.suppress(OSError, ValueError):
                state.stderr.close()

    _teardown_state = _terminate_process_unlocked

    def close(self) -> None:
        """Gracefully stop the child process group (`SIGTERM -> <=1s -> SIGKILL`), join threads, and clean up."""
        with self._state_lock:
            self._closed = True
            self._closed_event.set()
            state = self._current
            self._current = None
            if state is not None:
                state.stopping = True
                state.stop_event.set()
            waiters = list(self._pending.values())
            self._pending.clear()
            self._cancel_map.clear()
            notif_q = self._notif_queue
            notif_thread = self._notif_thread
            self._notif_queue = None
            self._notif_thread = None
            reply_q = self._reply_queue
            reply_thread = self._reply_thread
            self._reply_queue = None
            self._reply_thread = None

        self._fail_waiters(waiters, StdioTransportError("stdio upstream client closed"))

        if state is not None:
            self._terminate_process_unlocked(state)

        # Wait briefly for any concurrent start() to finish cleaning up its local proc.
        if self._lifecycle_lock.acquire(timeout=2.0):
            try:
                with self._state_lock:
                    extra_state = self._current
                    self._current = None
                    if extra_state is not None:
                        extra_state.stopping = True
                        extra_state.stop_event.set()
                if extra_state is not None:
                    self._terminate_process_unlocked(extra_state)
            finally:
                self._lifecycle_lock.release()

        for q_obj, thread_obj in ((notif_q, notif_thread), (reply_q, reply_thread)):
            if q_obj is not None:
                try:
                    q_obj.put_nowait(None)
                except queue.Full:
                    with contextlib.suppress(queue.Empty):
                        q_obj.get_nowait()
                    with contextlib.suppress(queue.Full):
                        q_obj.put_nowait(None)
                if thread_obj is not None and thread_obj is not threading.current_thread():
                    thread_obj.join(timeout=0.5)

        owned_cwd = self._owned_cwd
        self._owned_cwd = None
        if owned_cwd is not None:
            shutil.rmtree(owned_cwd, ignore_errors=True)
        lock_fd, self._owned_cwd_lock_fd = self._owned_cwd_lock_fd, None
        if lock_fd is not None:
            with contextlib.suppress(OSError):
                os.close(lock_fd)

    # ------------------------------------------------------------------
    # Public RPC API
    # ------------------------------------------------------------------

    def _send_rpc(
        self,
        state: _ProcState,
        method: str,
        params: dict[str, Any] | None,
        deadline: float,
        *,
        cancel_key: tuple[str, Any] | None = None,
    ) -> dict[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' request '{method}' timed out"
            )

        valid_cancel_key: tuple[str, Any] | None = None
        if cancel_key is not None:
            try:
                hash(cancel_key)
                valid_cancel_key = cancel_key
            except TypeError:
                valid_cancel_key = None

        waiter = _PendingWaiter(generation=state.generation, event=threading.Event())
        with self._state_lock:
            if self._closed:
                raise StdioTransportError("stdio upstream client is closed")
            if self._current is not state or state.stopping or state.proc.poll() is not None:
                raise StdioTransportError("stdio upstream process exited unexpectedly")
            self._next_request_id += 1
            req_id = self._next_request_id
            self._pending[req_id] = waiter
            if valid_cancel_key is not None:
                self._cancel_map[valid_cancel_key] = req_id

        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        try:
            try:
                self._write_json_line(state, payload, deadline=deadline)
            except StdioTransportError:
                with self._state_lock:
                    self._pending.pop(req_id, None)
                raise

            remaining = deadline - time.monotonic()
            if remaining <= 0 or not waiter.event.wait(timeout=remaining):
                with self._state_lock:
                    self._pending.pop(req_id, None)
                if waiter.error is not None:
                    raise waiter.error
                if waiter.response is not None:
                    return waiter.response
                # Automatically notify child of cancellation on Bouncer's own deadline (T7).
                if method != "initialize":
                    with contextlib.suppress(StdioTransportError, OSError):
                        self._write_json_line(
                            state,
                            {
                                "jsonrpc": "2.0",
                                "method": "notifications/cancelled",
                                "params": {
                                    "requestId": req_id,
                                    "reason": "Request timed out",
                                },
                            },
                            deadline=time.monotonic() + _TIMEOUT_NOTICE_WRITE_S,
                        )
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' request '{method}' timed out"
                )

            if waiter.error is not None:
                raise waiter.error
            if waiter.response is None:
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' returned empty response for '{method}'"
                )
            return waiter.response
        finally:
            if valid_cancel_key is not None:
                with self._state_lock:
                    if self._cancel_map.get(valid_cancel_key) == req_id:
                        self._cancel_map.pop(valid_cancel_key, None)

    def cancel_request(
        self,
        cancel_key: tuple[str, Any],
        reason: str | None = None,
    ) -> bool:
        """Cancel an in-flight request by `(grant_id, agent_request_id)` (T7).

        Rewrites `requestId` to the child's internal `rpc_id` and forwards only
        `requestId` (and sanitized `reason` if provided). Returns `False` and sends
        nothing if `cancel_key` is not currently mapped to an active in-flight call.
        """
        try:
            hash(cancel_key)
        except TypeError:
            return False

        with self._state_lock:
            if self._closed:
                return False
            child_rpc_id = self._cancel_map.get(cancel_key)
            if child_rpc_id is None:
                return False
            state = self._current
            if (
                state is None
                or not state.initialized
                or state.stopping
                or state.proc.poll() is not None
            ):
                return False
            waiter = self._pending.get(child_rpc_id)
            if waiter is None or waiter.generation != state.generation:
                return False

        params: dict[str, Any] = {"requestId": child_rpc_id}
        clean_reason = _sanitize_cancel_reason(reason)
        if clean_reason is not None:
            params["reason"] = clean_reason

        try:
            self._write_json_line(
                state,
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": params,
                },
                deadline=time.monotonic() + _NOTICE_WRITE_S,
            )
            return True
        except StdioTransportError:
            return False

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
        cancel_key: tuple[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send a JSON-RPC 2.0 request, enforcing total deadline across start/handshake + RPC wait.

        Returns the parsed JSON-RPC response dict (containing `"result"` or `"error"`).
        """
        effective_timeout = self._config.timeout_s if timeout_s is None else float(timeout_s)
        if effective_timeout <= 0:
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' request '{method}' timed out"
            )
        deadline = time.monotonic() + effective_timeout
        state = self._ensure_running(deadline)
        return self._send_rpc(state, method, params, deadline, cancel_key=cancel_key)

    def list_tools(self, *, timeout_s: float | None = None) -> list[dict[str, Any]]:
        """Fetch all tools via `tools/list`, following cursor pagination up to 10 pages."""
        effective_timeout = self._config.timeout_s if timeout_s is None else float(timeout_s)
        if effective_timeout <= 0:
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' tools/list timed out"
            )
        deadline = time.monotonic() + effective_timeout
        tools_all: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()

        for _ in range(MAX_TOOLS_LIST_PAGES):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' tools/list timed out"
                )
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            resp = self.request("tools/list", params, timeout_s=remaining)
            err = resp.get("error")
            if isinstance(err, dict):
                msg = self._scrub(str(err.get("message") or err))
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' tools/list failed: {msg}"
                )
            result = resp.get("result")
            if not isinstance(result, dict):
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' returned invalid tools/list response"
                )
            page_tools = result.get("tools")
            if not isinstance(page_tools, list):
                raise StdioTransportError(
                    f"stdio upstream '{self._config.provider}' returned non-list tools/list payload"
                )
            for tdef in page_tools:
                if isinstance(tdef, dict) and isinstance(tdef.get("name"), str) and tdef["name"]:
                    tools_all.append(tdef)
            next_cursor = result.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor:
                if next_cursor in seen_cursors:
                    break
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            else:
                break

        return tools_all

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_s: float | None = None,
        cancel_key: tuple[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send a `tools/call` request and return the JSON-RPC response dict."""
        return self.request(
            "tools/call",
            {"name": tool_name, "arguments": dict(arguments)},
            timeout_s=timeout_s,
            cancel_key=cancel_key,
        )

    def send_notification(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        """Send a JSON-RPC 2.0 notification (no id) to the active child process."""
        with self._state_lock:
            if self._closed:
                raise StdioTransportError("stdio upstream client is closed")
            state = self._current
            if (
                state is None
                or not state.initialized
                or state.stopping
                or state.proc.poll() is not None
            ):
                raise StdioTransportError("stdio upstream process is not running")

        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._write_json_line(state, payload)


_PRIVATE_CWD_PREFIX = "bouncer-stdio-"
_PRIVATE_CWD_LOCK_NAME = ".bouncer-stdio.lock"


def sweep_leaked_private_cwds(tmp_root: str | None = None) -> list[str]:
    """Remove private stdio cwd folders left by a crashed server (U19); returns the removed paths.

    Only `bouncer-stdio-*` folders in the temp folder that we own, that carry the lock marker,
    and whose marker lock is free (no live client holds it) are removed. Folders without the
    marker (made by older versions, possibly still in use) are left alone.
    """
    import fcntl

    root = tmp_root if tmp_root is not None else tempfile.gettempdir()
    removed: list[str] = []
    try:
        names = os.listdir(root)
    except OSError:
        return removed
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    for name in names:
        if not name.startswith(_PRIVATE_CWD_PREFIX):
            continue
        path = os.path.join(root, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode) or (euid is not None and st.st_uid != euid):
            continue
        try:
            fd = os.open(
                os.path.join(path, _PRIVATE_CWD_LOCK_NAME),
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            )
        except OSError:
            continue
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                continue
            shutil.rmtree(path, ignore_errors=True)
            if not os.path.lexists(path):
                removed.append(path)
        finally:
            os.close(fd)
    return removed


__all__ = [
    "DEFAULT_CLIENT_VERSION",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_PROTOCOL_VERSION",
    "SAFE_BASE_ENV_KEYS",
    "StdioMcpClient",
    "StdioTransportError",
    "StdioUpstreamConfig",
]
