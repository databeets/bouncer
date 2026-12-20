"""Persistent named grant store (`0o600` JSON + `fcntl.flock` + atomic replace).

Implements A3 / D4, L2, and T5 / E3 / T33:
- Stores ONLY SHA-256 hashes of capability tokens (`token_hash`) — never raw tokens.
- Uses a sibling `.lock` file with `fcntl.flock` for safe concurrent access and
  atomic read-modify-write operations (`upsert`, `revoke`, `rotate`, `update_fields`,
  `update_last_seen`) shared by both the server and offline CLI.
- Enforces a server-lifetime owner lock (`bouncer-grants.owner.lock`) so an offline
  CLI with a mismatched socket path never silently mutates grants while a server owns
  the store.
- Never overwrites `revoked=True` back to `revoked=False`.
- Writes atomically via a same-directory temporary file with `0o600` permissions
  and `os.replace`, checking `O_NOFOLLOW` and owner UID on files and parent dirs.
- Only applies `chmod 0o700` to directories newly created by `GrantStore`, never
  mutating permissions on pre-existing parent directories.
"""

from __future__ import annotations

import contextlib
import errno
import json
import math
import os
import re
import stat
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")
_VALID_GRANT_MODES = frozenset({"readonly", "shadow", "live"})
_VALID_POLICY_RULE_MODES = frozenset({"readonly", "shadow", "live", "deny"})
_MAX_CLIENT_LABEL_LEN = 128
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_UNSET: Any = object()


class GrantStoreError(RuntimeError):
    """Raised when loading or saving persistent grants fails."""


class GrantStoreBusyError(GrantStoreError):
    """Raised when the grants file lock stays held past the retry budget (U5)."""


class GrantAlreadyRevokedError(ValueError):
    """Raised by `rotate`/`update_fields` when the record on disk is already revoked (U16).

    A `ValueError` subclass so existing callers keep working; the server catches it to
    mark the grant revoked in memory (a revoke written by someone else).
    """


class GrantStoreOwnedByServerError(GrantStoreError):
    """Raised when an offline mutation targets a store owned by a running Bouncer server (T5/E3)."""

    def __init__(
        self,
        message: str,
        *,
        pid: int | None = None,
        socket_path: str | None = None,
    ) -> None:
        super().__init__(message)
        self.pid = pid
        self.socket_path = socket_path


def sanitize_client_label(value: Any, *, max_len: int = _MAX_CLIENT_LABEL_LEN) -> str | None:
    """Strip ASCII control chars `[\\x00-\\x1f\\x7f]` and cap client label at 128 chars (R4)."""
    if not isinstance(value, str):
        return None
    cleaned = _CONTROL_CHAR_RE.sub("", value).strip()
    if not cleaned:
        return None
    return cleaned[: max(1, int(max_len))]


def _opt_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _req_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GrantStoreError(f"grant record missing required string field {field_name!r}")
    return value.strip()


def _req_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GrantStoreError(f"grant record invalid numeric field {field_name!r}")
    num = float(value)
    if not math.isfinite(num):
        raise GrantStoreError(f"grant record non-finite numeric field {field_name!r}")
    return num


def _opt_finite_float(value: Any, field_name: str) -> float | None:
    if value is None:
        return None
    return _req_finite_float(value, field_name)


def _str_list(value: Any, field_name: str, *, default: list[str] | None = None) -> list[str]:
    if value is None and default is not None:
        return list(default)
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise GrantStoreError(f"grant record invalid string list field {field_name!r}")
    return [v.strip() for v in value]


def _parse_policy_rules(value: Any) -> list[dict[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise GrantStoreError("grant record field 'policy_rules' must be a list")
    parsed: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise GrantStoreError("grant record policy rule must be a JSON object")
        match = _req_str(item.get("match"), "policy_rules[].match")
        mode = _req_str(item.get("mode"), "policy_rules[].mode")
        if mode not in _VALID_POLICY_RULE_MODES:
            raise GrantStoreError(
                f"grant record invalid policy_rules[].mode {mode!r}"
            )
        parsed.append({"match": match, "mode": mode})
    return parsed


@dataclass
class PersistentGrantRecord:
    """Serialized metadata for a persistent (named/lasting) capability grant."""

    grant_id: str
    name: str | None
    token_hash: str
    owner: str
    workflow: str
    lane: str
    mode: str
    allowed_tools: list[str] = field(default_factory=lambda: ["*"])
    allowed_providers: list[str] = field(default_factory=lambda: ["*"])
    policy_rules: list[dict[str, str]] = field(default_factory=list)
    created_at: float = 0.0
    expires_at: float | None = None
    revoked: bool = False
    last_seen_at: float | None = None
    last_seen_client: str | None = None
    run_id: str = ""
    token_masked: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "name": self.name,
            "token_hash": self.token_hash,
            "owner": self.owner,
            "workflow": self.workflow,
            "lane": self.lane,
            "mode": self.mode,
            "allowed_tools": list(self.allowed_tools),
            "allowed_providers": list(self.allowed_providers),
            "policy_rules": [dict(r) for r in self.policy_rules],
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked": bool(self.revoked),
            "last_seen_at": self.last_seen_at,
            "last_seen_client": sanitize_client_label(self.last_seen_client),
            "run_id": self.run_id,
            "token_masked": self.token_masked,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PersistentGrantRecord:
        if not isinstance(data, Mapping):
            raise GrantStoreError("grant record must be a JSON object")
        grant_id = _req_str(data.get("grant_id"), "grant_id")
        name = _opt_str(data.get("name"))
        token_hash = _req_str(data.get("token_hash"), "token_hash")
        owner = _req_str(data.get("owner"), "owner")
        workflow = _req_str(data.get("workflow"), "workflow")
        lane = _req_str(data.get("lane"), "lane")
        mode = _req_str(data.get("mode"), "mode")
        allowed_tools = _str_list(data.get("allowed_tools"), "allowed_tools")
        # R21: Distinguish explicit empty list `[]` (allows ZERO providers, fail-closed)
        # from omitted/None (defaults to `["*"]`).
        if "allowed_providers" not in data or data.get("allowed_providers") is None:
            allowed_providers = ["*"]
        else:
            allowed_providers = _str_list(data.get("allowed_providers"), "allowed_providers")
        policy_rules = _parse_policy_rules(data.get("policy_rules"))
        created_at = _req_finite_float(data.get("created_at"), "created_at")
        expires_at = _opt_finite_float(data.get("expires_at"), "expires_at")
        revoked = data.get("revoked", False)
        if not isinstance(revoked, bool):
            raise GrantStoreError("grant record field 'revoked' must be a boolean")
        last_seen_at = _opt_finite_float(data.get("last_seen_at"), "last_seen_at")
        last_seen_client = sanitize_client_label(data.get("last_seen_client"))
        run_id = _opt_str(data.get("run_id")) or name or grant_id
        token_masked = _opt_str(data.get("token_masked")) or ""
        return cls(
            grant_id=grant_id,
            name=name,
            token_hash=token_hash,
            owner=owner,
            workflow=workflow,
            lane=lane,
            mode=mode,
            allowed_tools=allowed_tools,
            allowed_providers=allowed_providers,
            policy_rules=policy_rules,
            created_at=created_at,
            expires_at=expires_at,
            revoked=revoked,
            last_seen_at=last_seen_at,
            last_seen_client=last_seen_client,
            run_id=run_id,
            token_masked=token_masked,
        )


def _clone_record(rec: PersistentGrantRecord) -> PersistentGrantRecord:
    return PersistentGrantRecord(
        grant_id=rec.grant_id,
        name=rec.name,
        token_hash=rec.token_hash,
        owner=rec.owner,
        workflow=rec.workflow,
        lane=rec.lane,
        mode=rec.mode,
        allowed_tools=list(rec.allowed_tools),
        allowed_providers=list(rec.allowed_providers),
        policy_rules=[dict(r) for r in rec.policy_rules],
        created_at=rec.created_at,
        expires_at=rec.expires_at,
        revoked=bool(rec.revoked),
        last_seen_at=rec.last_seen_at,
        last_seen_client=sanitize_client_label(rec.last_seen_client),
        run_id=rec.run_id,
        token_masked=rec.token_masked,
    )


class _UnparsedRecord:
    """A raw grant entry this version cannot parse, carried through writes unchanged (U4).

    Writes used to read the file strictly, so one malformed record (a hand edit, a
    file from another version) made every revoke, create and rotate fail.
    """

    __slots__ = ("raw",)

    def __init__(self, raw: Any) -> None:
        self.raw = raw

    @property
    def grant_id(self) -> Any:
        return self.raw.get("grant_id") if isinstance(self.raw, Mapping) else None

    @property
    def revoked(self) -> bool:
        return isinstance(self.raw, Mapping) and self.raw.get("revoked") is True


def find_active_record(
    records: Sequence[PersistentGrantRecord],
    identifier: str,
    *,
    now: float | None = None,
) -> PersistentGrantRecord | None:
    """Resolve a grant record by exact `grant_id` or unique active `name` (T5/T33).

    - Exact `grant_id` match wins immediately (even if expired or revoked, so callers
      explicitly addressing a grant ID can distinguish revoked/expired from not found).
    - Name lookup filters ONLY records where `not rec.revoked` and
      `(rec.expires_at is None or rec.expires_at > now)`.
    - Raises `ValueError` if more than one active record shares the same name.
    """
    if not isinstance(identifier, str) or not identifier:
        return None
    for rec in records:
        if rec.grant_id == identifier:
            return rec
    current = time.time() if now is None else float(now)
    active_matches = [
        rec
        for rec in records
        if rec.name == identifier
        and not rec.revoked
        and (rec.expires_at is None or rec.expires_at > current)
    ]
    if len(active_matches) > 1:
        raise ValueError(f"Ambiguous active grant name: {identifier!r}")
    if len(active_matches) == 1:
        return active_matches[0]
    return None


def _is_lock_contention(exc: OSError) -> bool:
    return isinstance(exc, BlockingIOError) or exc.errno in (
        errno.EAGAIN,
        errno.EACCES,
        getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
    )


def _read_owner_info_from_fd(fd: int) -> tuple[int | None, str | None]:
    raw_bytes = b""
    for attempt in range(4):
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            raw_bytes = os.read(fd, 8192)
        except OSError:
            return None, None
        if raw_bytes.strip() or attempt == 3:
            break
        time.sleep(0.005)
    if not raw_bytes.strip():
        return None, None
    try:
        parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except ValueError:
        return None, None
    if not isinstance(parsed, Mapping):
        return None, None
    raw_pid = parsed.get("pid")
    pid = raw_pid if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) else None
    raw_sock = parsed.get("socket_path")
    sock = raw_sock.strip() if isinstance(raw_sock, str) and raw_sock.strip() else None
    return pid, sock


class GrantStore:
    """Thread-safe and process-safe `0o600` JSON store for persistent grants."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path).expanduser()
        self._lock = threading.Lock()
        self._lock_path = Path(f"{self.path}.lock")
        self._owner_lock_path = (
            self.path.with_suffix(".owner.lock")
            if self.path.suffix
            else Path(f"{self.path}.owner.lock")
        )
        self._owner_lock_mutex = threading.Lock()
        self._owner_lock_fd: int | None = None
        self._owner_socket_path: str | None = None
        self.load_error: str | None = None
        # U16: called with the ids of records that are revoked on disk whenever a write reads
        # the file, so a server learns of revokes written by another process.
        self.revoked_observer: Any = None
        self._last_file_sig: tuple[int, int, int] | None = None

    @property
    def owner_lock_path(self) -> Path:
        """Path to the server-lifetime owner lock file (`bouncer-grants.owner.lock`)."""
        return self._owner_lock_path

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.release_owner_lock()

    def _check_parent_safety(self) -> None:
        parent = self.path.parent
        try:
            st = os.lstat(parent)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise GrantStoreError(
                f"failed to inspect grants directory {parent}: {exc.strerror or type(exc).__name__}"
            ) from None
        if stat.S_ISLNK(st.st_mode):
            raise GrantStoreError(f"refusing symlink grants directory {parent}")
        if not stat.S_ISDIR(st.st_mode):
            raise GrantStoreError(f"grants parent path is not a directory: {parent}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise GrantStoreError(
                f"grants directory {parent} is not owned by current user "
                f"(uid {st.st_uid} != {os.geteuid()})"
            )

    @staticmethod
    def _open_file_nofollow(path: Path, flags: int, mode: int = 0o600, *, single_link: bool = False) -> int:
        try:
            fd = os.open(path, flags | _O_NOFOLLOW, mode)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise GrantStoreError(f"refusing symlink file {path}") from None
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise GrantStoreError(f"refusing non-regular file {path}")
            if single_link and st.st_nlink > 1:
                # V10: a hard link to another file of the user's; writing through it would change that file.
                raise GrantStoreError(f"refusing hard-linked file {path} ({st.st_nlink} links)")
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise GrantStoreError(
                    f"file {path} is not owned by current user "
                    f"(uid {st.st_uid} != {os.geteuid()})"
                )
        except Exception:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        return fd

    def _format_owned_error(self, pid: int | None, socket_path: str | None) -> GrantStoreOwnedByServerError:
        pid_text = str(pid) if pid is not None else "unknown"
        sock_text = socket_path if socket_path else "unknown"
        msg = (
            f"Bouncer server (PID {pid_text}, socket {sock_text}) owns {self.path}; "
            f"connect via --socket-path {sock_text}"
        )
        return GrantStoreOwnedByServerError(msg, pid=pid, socket_path=socket_path)

    def _ensure_private_parent_locked(self) -> None:
        parent = self.path.parent
        if parent.exists() or parent.is_symlink():
            self._check_parent_safety()
            return
        to_create: list[Path] = []
        cur = parent
        while not cur.exists() and not cur.is_symlink():
            to_create.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        try:
            parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            for created_dir in to_create:
                with contextlib.suppress(OSError):
                    os.chmod(created_dir, 0o700)
        except OSError as exc:
            raise GrantStoreError(
                f"failed to prepare grants directory {parent}: {exc.strerror or type(exc).__name__}"
            ) from None
        self._check_parent_safety()

    _OWNER_LOCK_RETRY_S = 1.0

    def acquire_owner_lock(self, *, socket_path: str | os.PathLike[str] | None = None) -> None:
        """Acquire the server-lifetime owner lock (`bouncer-grants.owner.lock`) (T5/E3).

        Held by `BouncerCore` / `BouncerServer` for its entire lifetime so an offline CLI
        with a mismatched socket path cannot silently write to `bouncer-grants.json`.
        Raises `GrantStoreOwnedByServerError` if another server already holds the lock.
        """
        norm_sock = os.fspath(socket_path).strip() if socket_path is not None else None
        if norm_sock == "":
            norm_sock = None
        payload = (
            json.dumps(
                {"pid": os.getpid(), "socket_path": norm_sock},
                sort_keys=True,
                ensure_ascii=True,
            )
            + "\n"
        ).encode("utf-8")

        with self._owner_lock_mutex:
            if self._owner_lock_fd is not None:
                try:
                    os.ftruncate(self._owner_lock_fd, 0)
                    os.lseek(self._owner_lock_fd, 0, os.SEEK_SET)
                    os.write(self._owner_lock_fd, payload)
                    os.fsync(self._owner_lock_fd)
                    self._owner_socket_path = norm_sock
                except OSError as exc:
                    raise GrantStoreError(
                        f"failed to update owner lock {self._owner_lock_path}: "
                        f"{exc.strerror or type(exc).__name__}"
                    ) from None
                return

            self._ensure_private_parent_locked()
            fd: int | None = None
            try:
                fd = self._open_file_nofollow(
                    self._owner_lock_path,
                    os.O_CREAT | os.O_RDWR,
                    0o600,
                    single_link=True,
                )
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
                if fcntl is not None:
                    # U16: a CLI probe (`assert_no_running_server`) holds this lock for an
                    # instant; retry for about a second before reporting another owner.
                    deadline = time.monotonic() + self._OWNER_LOCK_RETRY_S
                    while True:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except OSError as exc:
                            if not _is_lock_contention(exc):
                                raise
                            if time.monotonic() >= deadline:
                                pid, sock = _read_owner_info_from_fd(fd)
                                raise self._format_owned_error(pid, sock) from None
                            time.sleep(0.02)
                os.ftruncate(fd, 0)
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, payload)
                os.fsync(fd)
                self._owner_lock_fd = fd
                self._owner_socket_path = norm_sock
                fd = None
            except GrantStoreError:
                raise
            except OSError as exc:
                raise GrantStoreError(
                    f"failed to acquire owner lock {self._owner_lock_path}: "
                    f"{exc.strerror or type(exc).__name__}"
                ) from None
            finally:
                if fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(fd)

    def release_owner_lock(self) -> None:
        """Release the server-lifetime owner lock if held by this `GrantStore`."""
        with self._owner_lock_mutex:
            fd = self._owner_lock_fd
            self._owner_lock_fd = None
            self._owner_socket_path = None
            if fd is None:
                return
            with contextlib.suppress(OSError):
                os.ftruncate(fd, 0)
            if fcntl is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)

    def ensure_owner_lock_current(self) -> bool:
        """U16: re-create and re-lock the owner lock if its path no longer names our descriptor.

        Deleting or renaming a fresh file over `bouncer-grants.owner.lock` used to let an
        offline CLI write the grants file while this server ran. Returns True when the lock
        had to be re-created.
        """
        with self._owner_lock_mutex:
            fd = self._owner_lock_fd
            if fd is None:
                return False
            try:
                fst = os.fstat(fd)
            except OSError:
                return False
            try:
                pst = os.lstat(self._owner_lock_path)
                if (pst.st_ino, pst.st_dev) == (fst.st_ino, fst.st_dev):
                    return False
            except FileNotFoundError:
                pst = None
            except OSError:
                return False
            self._warn(f"owner lock {self._owner_lock_path} was deleted or replaced; re-creating it")
            payload = (
                json.dumps(
                    {"pid": os.getpid(), "socket_path": self._owner_socket_path},
                    sort_keys=True,
                    ensure_ascii=True,
                )
                + "\n"
            ).encode("utf-8")
            new_fd: int | None = None
            try:
                if pst is not None and not stat.S_ISREG(pst.st_mode):
                    os.unlink(self._owner_lock_path)
                try:
                    new_fd = self._open_file_nofollow(
                        self._owner_lock_path, os.O_CREAT | os.O_RDWR, 0o600, single_link=True
                    )
                except GrantStoreError:
                    # A replacement we may not use (another owner, a symlink, a hard link to another
                    # file, V10): put ours in its place without writing through it.
                    os.unlink(self._owner_lock_path)
                    new_fd = self._open_file_nofollow(
                        self._owner_lock_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600, single_link=True
                    )
                with contextlib.suppress(OSError):
                    os.fchmod(new_fd, 0o600)
                if fcntl is not None:
                    deadline = time.monotonic() + 0.5
                    while True:
                        try:
                            fcntl.flock(new_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except OSError as exc:
                            if not _is_lock_contention(exc) or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.02)
                os.ftruncate(new_fd, 0)
                os.lseek(new_fd, 0, os.SEEK_SET)
                os.write(new_fd, payload)
                os.fsync(new_fd)
            except (OSError, GrantStoreError) as exc:
                if new_fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(new_fd)
                self._warn(f"could not re-create owner lock {self._owner_lock_path}: {exc}")
                return False
            self._owner_lock_fd = new_fd
            with contextlib.suppress(OSError):
                os.close(fd)
            return True

    def poll_external_changes(self) -> None:
        """U16: cheap periodic check for a server: owner lock still ours, revokes written by others.

        Re-creates a deleted or replaced owner lock, and when the grants file changed since the
        last look, reads it (short lock budget) and reports revoked ids to `revoked_observer`.
        """
        self.ensure_owner_lock_current()
        try:
            st = os.stat(self.path)
        except OSError:
            return
        sig = (st.st_ino, st.st_mtime_ns, st.st_size)
        if sig == self._last_file_sig:
            return
        try:
            with self._file_lock(exclusive=False, create_parent=False, timeout=0.2):
                self._read_entries_locked()
        except (GrantStoreError, OSError):
            return
        self._last_file_sig = sig

    def _report_revoked(self, entries: Sequence[PersistentGrantRecord | _UnparsedRecord]) -> None:
        observer = self.revoked_observer
        if observer is None:
            return
        ids = {e.grant_id for e in entries if e.revoked and isinstance(e.grant_id, str)}
        if ids:
            with contextlib.suppress(Exception):
                observer(ids)

    def assert_no_running_server(self) -> None:
        """Raise `GrantStoreOwnedByServerError` if a server currently owns this grant store (T5/E3)."""
        with self._owner_lock_mutex:
            if self._owner_lock_fd is not None:
                raise self._format_owned_error(os.getpid(), self._owner_socket_path)

        parent = self.path.parent
        if not parent.exists() and not parent.is_symlink():
            return
        self._check_parent_safety()

        fd: int | None = None
        try:
            fd = self._open_file_nofollow(self._owner_lock_path, os.O_RDONLY)
        except FileNotFoundError:
            return
        except GrantStoreError:
            raise
        except OSError as exc:
            raise GrantStoreError(
                f"failed to probe owner lock {self._owner_lock_path}: "
                f"{exc.strerror or type(exc).__name__}"
            ) from None

        try:
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    if _is_lock_contention(exc):
                        pid, sock = _read_owner_info_from_fd(fd)
                        raise self._format_owned_error(pid, sock) from None
                    raise GrantStoreError(
                        f"failed to probe owner lock {self._owner_lock_path}: "
                        f"{exc.strerror or type(exc).__name__}"
                    ) from None
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

    # U5: never wait on the grants file lock without a deadline. Another process of the same
    # user (a suspended CLI, a backup tool) holding `bouncer-grants.json.lock` used to block
    # this call forever, and with it every caller queued behind `self._lock`.
    lock_timeout_s: float = 2.0
    _LOCK_POLL_S = 0.02

    def _busy_error(self, budget: float) -> GrantStoreBusyError:
        return GrantStoreBusyError(
            f"grants file {self.path} is locked by another process or thread "
            f"(gave up after {budget:.1f} s); try again"
        )

    @contextlib.contextmanager
    def _file_lock(self, *, exclusive: bool, create_parent: bool, timeout: float | None = None) -> Any:
        budget = max(0.0, float(self.lock_timeout_s if timeout is None else timeout))
        deadline = time.monotonic() + budget
        if not self._lock.acquire(timeout=budget):
            raise self._busy_error(budget)
        try:
            if create_parent:
                self._ensure_private_parent_locked()
            else:
                if not self.path.parent.exists() and not self.path.parent.is_symlink():
                    yield
                    return
                self._check_parent_safety()
            fd: int | None = None
            try:
                fd = self._open_file_nofollow(
                    self._lock_path,
                    os.O_CREAT | os.O_RDWR,
                    0o600,
                )
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
                if fcntl is not None:
                    lock_op = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
                    while True:
                        try:
                            fcntl.flock(fd, lock_op)
                            break
                        except OSError as exc:
                            if not _is_lock_contention(exc):
                                raise
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                raise self._busy_error(budget) from None
                            time.sleep(min(self._LOCK_POLL_S, remaining))
                if self._owner_lock_fd is not None:
                    self.ensure_owner_lock_current()
            except GrantStoreError:
                if fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                raise
            except OSError as exc:
                if fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                raise GrantStoreError(
                    f"failed to lock grants file {self.path}: {exc.strerror or type(exc).__name__}"
                ) from None
            try:
                yield
            finally:
                if fcntl is not None:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(fd)
        finally:
            self._lock.release()

    @staticmethod
    def _warn(message: str) -> None:
        with contextlib.suppress(OSError):
            sys.stderr.write(f"[bouncer] warning: {message}\n")
            sys.stderr.flush()

    def _read_raw_text_locked(self) -> str | None:
        try:
            fd = self._open_file_nofollow(self.path, os.O_RDONLY)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            return handle.read()

    def _read_records_locked(self, *, resilient: bool = False) -> list[PersistentGrantRecord]:
        try:
            raw = self._read_raw_text_locked()
        except GrantStoreError:
            raise
        except OSError as exc:
            msg = f"failed to read grants file {self.path}: {exc.strerror or type(exc).__name__}"
            if resilient:
                self.load_error = msg
                self._warn(msg)
                return []
            raise GrantStoreError(msg) from None
        if raw is None or not raw.strip():
            if resilient:
                self.load_error = None
            return []
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            msg = f"grants file {self.path} contains invalid JSON ({type(exc).__name__})"
            if resilient:
                self.load_error = msg
                self._warn(msg)
                return []
            raise GrantStoreError(msg) from None
        if isinstance(parsed, Mapping):
            raw_list = parsed.get("grants", [])
        elif isinstance(parsed, list):
            raw_list = parsed
        else:
            msg = f"grants file {self.path} must contain a JSON object or list"
            if resilient:
                self.load_error = msg
                self._warn(msg)
                return []
            raise GrantStoreError(msg)
        if not isinstance(raw_list, list):
            msg = f"grants file {self.path} 'grants' field must be a list"
            if resilient:
                self.load_error = msg
                self._warn(msg)
                return []
            raise GrantStoreError(msg)

        records: list[PersistentGrantRecord] = []
        skipped_errors: list[str] = []
        for idx, item in enumerate(raw_list):
            try:
                records.append(PersistentGrantRecord.from_dict(item))
            except (GrantStoreError, ValueError, TypeError) as exc:
                if not resilient:
                    raise GrantStoreError(str(exc)) from None
                detail = f"record #{idx}: {exc}"
                skipped_errors.append(detail)
                self._warn(f"skipping malformed grant in {self.path} ({detail})")

        if resilient:
            if skipped_errors:
                self.load_error = (
                    f"skipped {len(skipped_errors)} malformed grant record(s): {skipped_errors[0]}"
                )
            else:
                self.load_error = None
        return records

    def _check_existing_target_safety_locked(self) -> None:
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise GrantStoreError(
                f"failed to inspect grants file {self.path}: {exc.strerror or type(exc).__name__}"
            ) from None
        if stat.S_ISLNK(st.st_mode):
            raise GrantStoreError(f"refusing symlink grants file {self.path}")
        if not stat.S_ISREG(st.st_mode):
            raise GrantStoreError(f"refusing non-regular grants file {self.path}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise GrantStoreError(
                f"grants file {self.path} is not owned by current user "
                f"(uid {st.st_uid} != {os.geteuid()})"
            )

    def _write_raw_dicts_locked(self, raw_dicts: Sequence[Any]) -> None:
        self._ensure_private_parent_locked()
        self._check_existing_target_safety_locked()
        payload = {
            "version": 1,
            "grants": list(raw_dicts),
        }
        serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                os.fchmod(tmp.fileno(), 0o600)
                tmp.write(serialized)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.path)
            tmp_path = None
        except OSError as exc:
            raise GrantStoreError(
                f"failed to write grants file {self.path}: {exc.strerror or type(exc).__name__}"
            ) from None
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink()

    def _write_records_locked(self, records: Sequence[PersistentGrantRecord]) -> None:
        self._write_raw_dicts_locked([rec.to_dict() for rec in records])

    def _read_entries_locked(self) -> list[PersistentGrantRecord | _UnparsedRecord]:
        """Read the file for a write: strict about the file, lenient per record (U4).

        A file that is not valid JSON (or not a list of grants) still fails, because
        nothing could be carried through safely. A single record this version cannot
        parse is kept as an `_UnparsedRecord` and written back byte-for-byte equivalent.
        """
        try:
            raw = self._read_raw_text_locked()
        except GrantStoreError:
            raise
        except OSError as exc:
            raise GrantStoreError(
                f"failed to read grants file {self.path}: {exc.strerror or type(exc).__name__}"
            ) from None
        if raw is None or not raw.strip():
            return []
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise GrantStoreError(
                f"grants file {self.path} contains invalid JSON ({type(exc).__name__})"
            ) from None
        if isinstance(parsed, Mapping):
            raw_list = parsed.get("grants", [])
        elif isinstance(parsed, list):
            raw_list = parsed
        else:
            raise GrantStoreError(f"grants file {self.path} must contain a JSON object or list")
        if not isinstance(raw_list, list):
            raise GrantStoreError(f"grants file {self.path} 'grants' field must be a list")
        entries: list[PersistentGrantRecord | _UnparsedRecord] = []
        for item in raw_list:
            try:
                entries.append(PersistentGrantRecord.from_dict(item))
            except (GrantStoreError, ValueError, TypeError):
                entries.append(_UnparsedRecord(item))
        self._report_revoked(entries)
        return entries

    @staticmethod
    def _parsed_records(
        entries: Sequence[PersistentGrantRecord | _UnparsedRecord],
    ) -> list[PersistentGrantRecord]:
        return [e for e in entries if isinstance(e, PersistentGrantRecord)]

    def _write_entries_locked(self, entries: Sequence[PersistentGrantRecord | _UnparsedRecord]) -> None:
        self._write_raw_dicts_locked(
            [e.to_dict() if isinstance(e, PersistentGrantRecord) else e.raw for e in entries]
        )

    def load_all(self) -> list[PersistentGrantRecord]:
        """Resiliently load all valid persistent grant records (R21).

        Malformed individual records are logged to stderr and skipped; an unreadable
        or corrupt JSON file logs a warning, sets `self.load_error`, and returns `[]`.
        """
        with self._file_lock(exclusive=False, create_parent=False):
            return self._read_records_locked(resilient=True)

    def save_all(self, records: Sequence[PersistentGrantRecord], *, offline: bool = False) -> None:
        """Atomically overwrite the grants file with `records`."""
        if offline:
            self.assert_no_running_server()
        with self._file_lock(exclusive=True, create_parent=True):
            if offline:
                self.assert_no_running_server()
            self._write_records_locked(records)
            self.load_error = None

    def upsert(
        self,
        record: PersistentGrantRecord,
        *,
        offline: bool = False,
    ) -> PersistentGrantRecord:
        """Atomically insert or replace the grant record matching `record.grant_id` (T5).

        Never writes `revoked=False` over an existing `revoked=True` record on disk.
        When `offline=True`, refuses to write if a running server holds the owner lock.
        """
        if offline:
            self.assert_no_running_server()
        with self._file_lock(exclusive=True, create_parent=True):
            if offline:
                self.assert_no_running_server()
            entries = self._read_entries_locked()
            to_write = _clone_record(record)
            replaced = False
            for idx, existing in enumerate(entries):
                if existing.grant_id == to_write.grant_id:
                    if existing.revoked and not to_write.revoked:
                        to_write.revoked = True
                    entries[idx] = to_write
                    replaced = True
                    break
            if not replaced:
                entries.append(to_write)
            self._write_entries_locked(entries)
            return _clone_record(to_write)

    def revoke(
        self,
        identifier: str,
        *,
        now: float | None = None,
        offline: bool = False,
    ) -> PersistentGrantRecord | None:
        """Atomically revoke a grant by exact `grant_id` or unique active `name` (T5/T33).

        Returns the updated `PersistentGrantRecord` (with its real `grant_id` and
        `revoked=True`), or `None` if no matching record exists.
        Raises `ValueError` if `identifier` matches multiple active records by name.
        """
        if offline:
            self.assert_no_running_server()
        with self._file_lock(exclusive=True, create_parent=False):
            if offline:
                self.assert_no_running_server()
            if not self.path.exists() and not self.path.is_symlink():
                return None
            entries = self._read_entries_locked()
            target = find_active_record(self._parsed_records(entries), identifier, now=now)
            if target is None:
                return None
            target.revoked = True
            self._write_entries_locked(entries)
            return _clone_record(target)

    def rotate(
        self,
        identifier: str,
        *,
        new_token_hash: str,
        new_token_masked: str | None = None,
        now: float | None = None,
        offline: bool = False,
    ) -> PersistentGrantRecord | None:
        """Atomically rotate a grant's `token_hash` under the exclusive store lock (T5/T33).

        Reloads disk state inside the lock so a concurrent `revoke` is never undone.
        Raises `ValueError` if the resolved grant is revoked, expired, or ambiguous.
        """
        cleaned_hash = _req_str(new_token_hash, "new_token_hash")
        if offline:
            self.assert_no_running_server()
        with self._file_lock(exclusive=True, create_parent=False):
            if offline:
                self.assert_no_running_server()
            if not self.path.exists() and not self.path.is_symlink():
                return None
            current = time.time() if now is None else float(now)
            entries = self._read_entries_locked()
            target = find_active_record(self._parsed_records(entries), identifier, now=current)
            if target is None:
                return None
            if target.revoked:
                raise GrantAlreadyRevokedError("Cannot rotate a revoked grant")
            if target.expires_at is not None and target.expires_at <= current:
                raise ValueError("Cannot rotate an expired grant")
            target.token_hash = cleaned_hash
            if new_token_masked is not None:
                target.token_masked = str(new_token_masked).strip()
            self._write_entries_locked(entries)
            return _clone_record(target)

    def update_fields(
        self,
        identifier: str,
        *,
        mode: Any = _UNSET,
        allowed_tools: Any = _UNSET,
        allowed_providers: Any = _UNSET,
        policy_rules: Any = _UNSET,
        now: float | None = None,
        offline: bool = False,
    ) -> PersistentGrantRecord | None:
        """Atomically update mutable policy fields of an active grant under the store lock (T5/T33).

        Reloads disk state inside the lock and refuses to modify or resurrect a revoked grant.
        Omitted or `None` keyword arguments leave the corresponding field unchanged.
        """
        new_mode: str | None = None
        if mode is not _UNSET and mode is not None:
            if not isinstance(mode, str) or mode.strip() not in _VALID_GRANT_MODES:
                raise ValueError("mode must be 'readonly', 'shadow', or 'live'")
            new_mode = mode.strip()

        new_allowed_tools: list[str] | None = None
        if allowed_tools is not _UNSET and allowed_tools is not None:
            if (
                isinstance(allowed_tools, (str, bytes))
                or not isinstance(allowed_tools, Sequence)
                or not all(isinstance(t, str) and t.strip() for t in allowed_tools)
            ):
                raise ValueError("allowed_tools must be a sequence of non-empty strings")
            new_allowed_tools = [t.strip() for t in allowed_tools]

        new_allowed_providers: list[str] | None = None
        if allowed_providers is not _UNSET and allowed_providers is not None:
            if (
                isinstance(allowed_providers, (str, bytes))
                or not isinstance(allowed_providers, Sequence)
                or not all(isinstance(p, str) and p.strip() for p in allowed_providers)
            ):
                raise ValueError("allowed_providers must be a sequence of non-empty strings")
            new_allowed_providers = [p.strip() for p in allowed_providers]

        new_policy_rules: list[dict[str, str]] | None = None
        if policy_rules is not _UNSET and policy_rules is not None:
            if isinstance(policy_rules, (str, bytes)) or not isinstance(policy_rules, Sequence):
                raise ValueError("policy_rules must be a sequence of {match, mode} rules")
            coerced_rules: list[Any] = []
            for item in policy_rules:
                to_dict = getattr(item, "to_dict", None)
                coerced_rules.append(to_dict() if callable(to_dict) else item)
            try:
                new_policy_rules = _parse_policy_rules(coerced_rules)
            except GrantStoreError as exc:
                raise ValueError(str(exc)) from None

        if offline:
            self.assert_no_running_server()
        with self._file_lock(exclusive=True, create_parent=False):
            if offline:
                self.assert_no_running_server()
            if not self.path.exists() and not self.path.is_symlink():
                return None
            current = time.time() if now is None else float(now)
            entries = self._read_entries_locked()
            target = find_active_record(self._parsed_records(entries), identifier, now=current)
            if target is None:
                return None
            if target.revoked:
                raise GrantAlreadyRevokedError("Cannot update a revoked grant")
            if new_mode is not None:
                target.mode = new_mode
            if new_allowed_tools is not None:
                target.allowed_tools = list(new_allowed_tools)
            if new_allowed_providers is not None:
                target.allowed_providers = list(new_allowed_providers)
            if new_policy_rules is not None:
                target.policy_rules = [dict(r) for r in new_policy_rules]
            self._write_entries_locked(entries)
            return _clone_record(target)

    def update_last_seen(
        self,
        grant_id: str,
        last_seen_at: float,
        last_seen_client: str | None = None,
        *,
        lock_timeout: float | None = None,
    ) -> bool:
        """Atomically update ONLY `last_seen_at`/`last_seen_client` on an active grant (R4/E3).

        Reloads the current file under the exclusive file lock and skips revoked or
        missing grants so concurrent `rotate` or `revoke` writes are never clobbered.
        """
        validated_ts = _req_finite_float(last_seen_at, "last_seen_at")
        sanitized_client = sanitize_client_label(last_seen_client)
        with self._file_lock(exclusive=True, create_parent=False, timeout=lock_timeout):
            try:
                raw = self._read_raw_text_locked()
            except GrantStoreError:
                raise
            except OSError as exc:
                raise GrantStoreError(
                    f"failed to read grants file {self.path}: {exc.strerror or type(exc).__name__}"
                ) from None
            if raw is None or not raw.strip():
                return False
            try:
                parsed = json.loads(raw)
            except ValueError as exc:
                raise GrantStoreError(
                    f"grants file {self.path} contains invalid JSON ({type(exc).__name__})"
                ) from None
            if isinstance(parsed, Mapping):
                raw_list = parsed.get("grants", [])
            elif isinstance(parsed, list):
                raw_list = parsed
            else:
                raise GrantStoreError(f"grants file {self.path} must contain a JSON object or list")
            if not isinstance(raw_list, list):
                raise GrantStoreError(f"grants file {self.path} 'grants' field must be a list")

            updated = False
            new_list: list[Any] = []
            for item in raw_list:
                if isinstance(item, Mapping) and item.get("grant_id") == grant_id:
                    if item.get("revoked", False) is True:
                        self._report_revoked([_UnparsedRecord(item)])
                        return False
                    patched = dict(item)
                    patched["last_seen_at"] = validated_ts
                    if sanitized_client is not None:
                        patched["last_seen_client"] = sanitized_client
                    new_list.append(patched)
                    updated = True
                else:
                    new_list.append(item)

            if not updated:
                return False
            self._write_raw_dicts_locked(new_list)
            return True

    def delete(self, grant_id: str, *, offline: bool = False) -> bool:
        """Delete the grant record matching `grant_id`. Returns True if removed."""
        if offline:
            self.assert_no_running_server()
        with self._file_lock(exclusive=True, create_parent=False):
            if offline:
                self.assert_no_running_server()
            if not self.path.exists() and not self.path.is_symlink():
                return False
            entries = self._read_entries_locked()
            kept = [
                e for e in entries if not (isinstance(e, PersistentGrantRecord) and e.grant_id == grant_id)
            ]
            if len(kept) == len(entries):
                return False
            self._write_entries_locked(kept)
            return True


__all__ = [
    "GrantAlreadyRevokedError",
    "GrantStore",
    "GrantStoreBusyError",
    "GrantStoreError",
    "GrantStoreOwnedByServerError",
    "PersistentGrantRecord",
    "find_active_record",
    "sanitize_client_label",
]
