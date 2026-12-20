"""Persistent named grant store (`0o600` JSON + `fcntl.flock` + atomic replace).

Implements A3 / D4 & L2:
- Stores ONLY SHA-256 hashes of capability tokens (`token_hash`) — never raw tokens.
- Uses a sibling `.lock` file with `fcntl.flock` for safe concurrent access.
- Writes atomically via a same-directory temporary file with `0o600` permissions
  and `os.replace`.
- Only applies `chmod 0o700` to directories newly created by `GrantStore`, never
  mutating permissions on pre-existing parent directories.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import sys
import tempfile
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")
_VALID_POLICY_RULE_MODES = frozenset({"readonly", "shadow", "live", "deny"})
_MAX_CLIENT_LABEL_LEN = 128


class GrantStoreError(RuntimeError):
    """Raised when loading or saving persistent grants fails."""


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


class GrantStore:
    """Thread-safe and process-safe `0o600` JSON store for persistent grants."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path).expanduser()
        self._lock = threading.Lock()
        self._lock_path = Path(f"{self.path}.lock")
        self.load_error: str | None = None

    def _ensure_private_parent_locked(self) -> None:
        parent = self.path.parent
        if parent.exists():
            return
        to_create: list[Path] = []
        cur = parent
        while not cur.exists():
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

    @contextlib.contextmanager
    def _file_lock(self, *, exclusive: bool, create_parent: bool) -> Any:
        with self._lock:
            if create_parent:
                self._ensure_private_parent_locked()
            elif not self.path.parent.exists():
                yield
                return
            fd: int | None = None
            try:
                fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                with contextlib.suppress(OSError):
                    os.chmod(self._lock_path, 0o600)
                if fcntl is not None:
                    lock_op = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
                    fcntl.flock(fd, lock_op)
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

    @staticmethod
    def _warn(message: str) -> None:
        with contextlib.suppress(OSError):
            sys.stderr.write(f"[bouncer] warning: {message}\n")
            sys.stderr.flush()

    def _read_records_locked(self, *, resilient: bool = False) -> list[PersistentGrantRecord]:
        if not self.path.exists():
            if resilient:
                self.load_error = None
            return []
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError as exc:
            msg = f"failed to read grants file {self.path}: {exc.strerror or type(exc).__name__}"
            if resilient:
                self.load_error = msg
                self._warn(msg)
                return []
            raise GrantStoreError(msg) from None
        if not raw.strip():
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

    def _write_raw_dicts_locked(self, raw_dicts: Sequence[Any]) -> None:
        self._ensure_private_parent_locked()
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
                os.chmod(tmp_path, 0o600)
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

    def load_all(self) -> list[PersistentGrantRecord]:
        """Resiliently load all valid persistent grant records (R21).

        Malformed individual records are logged to stderr and skipped; an unreadable
        or corrupt JSON file logs a warning, sets `self.load_error`, and returns `[]`.
        """
        with self._file_lock(exclusive=False, create_parent=False):
            return self._read_records_locked(resilient=True)

    def save_all(self, records: Sequence[PersistentGrantRecord]) -> None:
        """Atomically overwrite the grants file with `records`."""
        with self._file_lock(exclusive=True, create_parent=True):
            self._write_records_locked(records)
            self.load_error = None

    def upsert(self, record: PersistentGrantRecord) -> None:
        """Insert or replace the grant record matching `record.grant_id`."""
        with self._file_lock(exclusive=True, create_parent=True):
            records = self._read_records_locked(resilient=False)
            replaced = False
            for idx, existing in enumerate(records):
                if existing.grant_id == record.grant_id:
                    records[idx] = record
                    replaced = True
                    break
            if not replaced:
                records.append(record)
            self._write_records_locked(records)

    def update_last_seen(
        self,
        grant_id: str,
        last_seen_at: float,
        last_seen_client: str | None = None,
    ) -> bool:
        """Atomically update ONLY `last_seen_at`/`last_seen_client` on an active grant (R4/E3).

        Reloads the current file under the exclusive file lock and skips revoked or
        missing grants so concurrent `rotate` or `revoke` writes are never clobbered.
        """
        validated_ts = _req_finite_float(last_seen_at, "last_seen_at")
        sanitized_client = sanitize_client_label(last_seen_client)
        with self._file_lock(exclusive=True, create_parent=False):
            if not self.path.exists():
                return False
            try:
                raw = self.path.read_text(encoding="utf-8")
            except OSError as exc:
                raise GrantStoreError(
                    f"failed to read grants file {self.path}: {exc.strerror or type(exc).__name__}"
                ) from None
            if not raw.strip():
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

    def delete(self, grant_id: str) -> bool:
        """Delete the grant record matching `grant_id`. Returns True if removed."""
        with self._file_lock(exclusive=True, create_parent=False):
            if not self.path.exists():
                return False
            records = self._read_records_locked(resilient=False)
            kept = [r for r in records if r.grant_id != grant_id]
            if len(kept) == len(records):
                return False
            self._write_records_locked(kept)
            return True


__all__ = [
    "GrantStore",
    "GrantStoreError",
    "PersistentGrantRecord",
    "sanitize_client_label",
]
