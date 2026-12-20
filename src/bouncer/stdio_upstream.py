"""Supervised stdio MCP upstream transport (pure Python 3.11+ stdlib only)."""

from __future__ import annotations

import collections
import contextlib
import json
import os
import queue
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .protocol import SecretRedactor

DEFAULT_PROTOCOL_VERSION = "2025-11-25"
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_CLIENT_NAME = "bouncer"
DEFAULT_CLIENT_VERSION = "0.1.1"
DEFAULT_BASE_BACKOFF_S = 0.25
DEFAULT_MAX_BACKOFF_S = 5.0
DEFAULT_HEALTHY_RESET_S = 10.0
DEFAULT_STDERR_MAX_LINES = 20
DEFAULT_STDERR_MAX_BYTES = 4096
DEFAULT_SHUTDOWN_TIMEOUT_S = 2.0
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

_MIN_LITERAL_SCRUB_LEN = 4
_NOTIFICATION_QUEUE_MAXSIZE = 1024
_OVERSIZED_DRAIN_CHUNK = 65536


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
    stdin: Any
    stdout: Any
    stderr: Any
    started_at: float | None = None
    initialized: bool = False
    stopping: bool = False
    crash_recorded: bool = False
    stdout_thread: threading.Thread | None = None
    stderr_thread: threading.Thread | None = None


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

        if secret_env:
            self.set_secrets(secret_env)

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
        """Update dynamic secret environment variables injected into the child process."""
        cleaned = {str(k): str(v) for k, v in secret_env.items()}
        values = [v for v in cleaned.values() if isinstance(v, str) and v]
        redactor = SecretRedactor(values)
        short = tuple(
            sorted(
                {v for v in values if _MIN_LITERAL_SCRUB_LEN <= len(v) < 8},
                key=len,
                reverse=True,
            )
        )
        with self._state_lock:
            self._secret_env = cleaned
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
    # Secret scrubbing & environment isolation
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

    # ------------------------------------------------------------------
    # Notification dispatcher (never blocks stdout reader thread)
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
                if existing.proc.poll() is not None:
                    if not existing.crash_recorded and not existing.stopping:
                        existing.crash_recorded = True
                        self._record_crash_locked(
                            started_at=existing.started_at,
                            error_msg="stdio upstream process exited unexpectedly",
                        )
                    existing.stopping = True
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
            self._teardown_state(dead_existing)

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

        # Clear stale stderr ring buffer on fresh launch? Keep buffer bounded; fresh launch is cleaner.
        argv = [self._config.command, *self._config.args]
        child_env = self._build_child_env()
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                cwd=self._config.cwd,
                shell=False,
            )
        except OSError as exc:
            err_msg = self._scrub(f"failed to start stdio upstream '{self._config.provider}': {exc}")
            with self._state_lock:
                self._record_crash_locked(started_at=None, error_msg=err_msg)
            raise StdioTransportError(err_msg) from exc

        if proc.stdin is None or proc.stdout is None or proc.stderr is None:
            self._terminate_proc_raw(proc)
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' did not expose stdio pipes"
            )

        with self._state_lock:
            if self._closed:
                # Closed while Popen was in flight; clean up immediately.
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
                stdin=proc.stdin,
                stdout=proc.stdout,
                stderr=proc.stderr,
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
                if self._current is state:
                    self._current = None
                waiters = self._pop_generation_waiters_locked(state.generation)
            self._fail_waiters(waiters, StdioTransportError(err_detail))
            self._teardown_state(state)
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
    # I/O: serialized stdin writes, stdout reader thread, stderr drain
    # ------------------------------------------------------------------

    def _write_json_line(self, state: _ProcState, payload: dict[str, Any]) -> None:
        encoded = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        with self._write_lock:
            if state.stopping:
                raise StdioTransportError("stdio upstream process is stopping")
            try:
                state.stdin.write(encoded)
                state.stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                raise StdioTransportError(
                    "stdio upstream process exited unexpectedly"
                ) from exc

    def _stdout_reader_loop(self, state: _ProcState) -> None:
        stdout = state.stdout
        max_bytes = self._config.max_response_bytes
        read_limit = max_bytes + 2  # accommodates payload up to max_bytes + \r\n

        try:
            while True:
                try:
                    raw = stdout.readline(read_limit)
                except (OSError, ValueError):
                    break
                if not raw:
                    break

                if raw.endswith(b"\n"):
                    line = raw[:-1]
                    if line.endswith(b"\r"):
                        line = line[:-1]
                    if len(line) > max_bytes:
                        self._handle_oversized_frame(state, max_bytes)
                        continue
                elif len(raw) >= read_limit:
                    # Exceeded max_response_bytes without hitting newline.
                    self._handle_oversized_frame(state, max_bytes)
                    if not self._drain_oversized_line(stdout, max_bytes):
                        # Child is streaming unbounded non-newline data; kill it.
                        with contextlib.suppress(OSError):
                            state.proc.terminate()
                        break
                    continue
                else:
                    # Final partial line right before EOF.
                    line = raw[:-1] if raw.endswith(b"\r") else raw
                    if len(line) > max_bytes:
                        self._handle_oversized_frame(state, max_bytes)
                        continue

                if not line or not line.strip():
                    continue

                self._dispatch_stdout_line(state, line)
        finally:
            self._handle_process_exit(state)

    def _handle_oversized_frame(self, state: _ProcState, max_bytes: int) -> None:
        err = StdioTransportError(
            f"stdio upstream '{self._config.provider}' response exceeded {max_bytes} byte limit"
        )
        with self._state_lock:
            self._last_error = err.detail
            waiters = self._pop_generation_waiters_locked(state.generation)
        self._fail_waiters(waiters, err)

    @staticmethod
    def _drain_oversized_line(stdout: Any, max_bytes: int) -> bool:
        """Discard remainder of an oversized line until newline or cap. Returns True if resynced."""
        drain_cap = max(max_bytes * 4, 16 * 1024 * 1024)
        drained = 0
        while drained < drain_cap:
            try:
                chunk = stdout.readline(_OVERSIZED_DRAIN_CHUNK)
            except (OSError, ValueError):
                return False
            if not chunk:
                return False
            drained += len(chunk)
            if chunk.endswith(b"\n"):
                return True
        return False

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

        # Server-initiated request (both method and id): reply to ping cleanly off-band.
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
            threading.Thread(
                target=self._safe_reply,
                args=(state, reply),
                name=f"bouncer-stdio-reply-{self._config.provider}",
                daemon=True,
            ).start()

    def _safe_reply(self, state: _ProcState, reply: dict[str, Any]) -> None:
        with contextlib.suppress(StdioTransportError):
            self._write_json_line(state, reply)

    def _stderr_drain_loop(self, state: _ProcState) -> None:
        stderr = state.stderr
        max_line_read = max(self._stderr_max_bytes, 4096) + 2
        while True:
            try:
                raw = stderr.readline(max_line_read)
            except (OSError, ValueError):
                break
            if not raw:
                break
            # If a single stderr line exceeds our cap without newline, drain the rest cleanly.
            if not raw.endswith(b"\n") and len(raw) >= max_line_read:
                while True:
                    try:
                        extra = stderr.readline(_OVERSIZED_DRAIN_CHUNK)
                    except (OSError, ValueError):
                        extra = b""
                    if not extra or extra.endswith(b"\n"):
                        break
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            self._append_stderr_line(text)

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
            # Reap exited child (or terminate if it only closed stdout) to avoid zombies.
            rc = self._reap_after_eof(state.proc)
            with self._write_lock:
                with contextlib.suppress(OSError, ValueError):
                    state.stdin.close()
            if state.stderr_thread is not None and state.stderr_thread is not threading.current_thread():
                state.stderr_thread.join(timeout=0.3)
            with contextlib.suppress(OSError, ValueError):
                state.stdout.close()
            with contextlib.suppress(OSError, ValueError):
                state.stderr.close()

            tail = self.stderr_tail()
            diag = f"stdio upstream process exited unexpectedly (exit code {rc})"
            if tail:
                diag = f"{diag}: {' | '.join(tail[-3:])}"
            with self._state_lock:
                self._last_error = self._scrub(diag)

    @staticmethod
    def _reap_after_eof(proc: subprocess.Popen[bytes]) -> int | None:
        try:
            return proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
            try:
                return proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                    return proc.wait(timeout=1.0)
                return proc.poll()

    def _pop_generation_waiters_locked(self, generation: int) -> list[_PendingWaiter]:
        popped: list[_PendingWaiter] = []
        to_delete = [
            req_id for req_id, waiter in self._pending.items() if waiter.generation == generation
        ]
        for req_id in to_delete:
            popped.append(self._pending.pop(req_id))
        return popped

    @staticmethod
    def _fail_waiters(waiters: list[_PendingWaiter], err: StdioTransportError) -> None:
        for waiter in waiters:
            waiter.error = err
            waiter.event.set()

    def _terminate_proc_raw(self, proc: subprocess.Popen[bytes]) -> None:
        if proc.stdin is not None:
            with contextlib.suppress(OSError, ValueError):
                proc.stdin.close()
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
            try:
                proc.wait(timeout=self._shutdown_timeout_s)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                    proc.wait(timeout=2.0)
        else:
            with contextlib.suppress(OSError):
                proc.wait(timeout=1.0)
        if proc.stdout is not None:
            with contextlib.suppress(OSError, ValueError):
                proc.stdout.close()
        if proc.stderr is not None:
            with contextlib.suppress(OSError, ValueError):
                proc.stderr.close()

    def _teardown_state(self, state: _ProcState) -> None:
        with self._write_lock:
            with contextlib.suppress(OSError, ValueError):
                state.stdin.close()

        proc = state.proc
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
            try:
                proc.wait(timeout=self._shutdown_timeout_s)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                    proc.wait(timeout=2.0)
        else:
            with contextlib.suppress(OSError):
                proc.wait(timeout=1.0)

        current_thread = threading.current_thread()
        if state.stdout_thread is not None and state.stdout_thread is not current_thread:
            state.stdout_thread.join(timeout=2.0)
        if state.stderr_thread is not None and state.stderr_thread is not current_thread:
            state.stderr_thread.join(timeout=2.0)

        with contextlib.suppress(OSError, ValueError):
            state.stdout.close()
        with contextlib.suppress(OSError, ValueError):
            state.stderr.close()

    def close(self) -> None:
        """Gracefully stop the child process (stdin.close -> SIGTERM -> 2s -> SIGKILL) and join threads."""
        with self._state_lock:
            self._closed = True
            self._closed_event.set()
            state = self._current
            self._current = None
            if state is not None:
                state.stopping = True
            waiters = list(self._pending.values())
            self._pending.clear()
            notif_q = self._notif_queue
            notif_thread = self._notif_thread
            self._notif_queue = None
            self._notif_thread = None

        self._fail_waiters(waiters, StdioTransportError("stdio upstream client closed"))

        if state is not None:
            self._teardown_state(state)

        # Wait for any concurrent start() to finish cleaning up its local proc if it was mid-spawn.
        with self._lifecycle_lock:
            with self._state_lock:
                extra_state = self._current
                self._current = None
                if extra_state is not None:
                    extra_state.stopping = True
            if extra_state is not None:
                self._teardown_state(extra_state)

        if notif_q is not None:
            try:
                notif_q.put_nowait(None)
            except queue.Full:
                with contextlib.suppress(queue.Empty):
                    notif_q.get_nowait()
                with contextlib.suppress(queue.Full):
                    notif_q.put_nowait(None)
            if notif_thread is not None and notif_thread is not threading.current_thread():
                notif_thread.join(timeout=2.0)

    # ------------------------------------------------------------------
    # Public RPC API
    # ------------------------------------------------------------------

    def _send_rpc(
        self,
        state: _ProcState,
        method: str,
        params: dict[str, Any] | None,
        deadline: float,
    ) -> dict[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise StdioTransportError(
                f"stdio upstream '{self._config.provider}' request '{method}' timed out"
            )

        waiter = _PendingWaiter(generation=state.generation, event=threading.Event())
        with self._state_lock:
            if self._closed:
                raise StdioTransportError("stdio upstream client is closed")
            if self._current is not state or state.stopping or state.proc.poll() is not None:
                raise StdioTransportError("stdio upstream process exited unexpectedly")
            self._next_request_id += 1
            req_id = self._next_request_id
            self._pending[req_id] = waiter

        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            payload["params"] = params

        try:
            self._write_json_line(state, payload)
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

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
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
        return self._send_rpc(state, method, params, deadline)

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
    ) -> dict[str, Any]:
        """Send a `tools/call` request and return the JSON-RPC response dict."""
        return self.request(
            "tools/call",
            {"name": tool_name, "arguments": dict(arguments)},
            timeout_s=timeout_s,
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


__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_PROTOCOL_VERSION",
    "SAFE_BASE_ENV_KEYS",
    "StdioMcpClient",
    "StdioTransportError",
    "StdioUpstreamConfig",
]
