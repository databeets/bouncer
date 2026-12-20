"""Command-line interface for bouncer — MCP Capability Gateway (pure Python stdlib)."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import getpass
import hashlib
import http.client
import importlib.metadata
import json
import math
import os
import plistlib
import re
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from .audit_store import AuditStore
from .config import (
    BouncerConfig,
    ProviderEntry,
    default_audit_dir,
    default_config_path,
    default_grants_path,
    default_refresh_lock_path,
    default_socket_path,
    default_state_dir,
    load_config,
    resolve_config_path,
    safe_url_for_display,
    save_config,
    validate_auth_header,
    validate_auth_scheme,
    validate_mcp_url,
    validate_provider_name,
    validate_stdio_secret_env_name,
)
from .grants_store import (
    GrantStore,
    GrantStoreError,
    GrantStoreOwnedByServerError,
    PersistentGrantRecord,
)
from .oauth import (
    DEFAULT_KEYCHAIN_SERVICE,
    InMemoryTokenStore,
    OAuthError,
    OAuthStoreError,
    OAuthStoreSaveError,
    OAuthTokenRecord,
    OAuthTokenStore,
    build_token_store,
    cross_process_lock,
    default_token_file,
    discard_recovery_files,
    import_recovery_file,
    refresh_lock_path_for,
    revoke_oauth_token,
    write_recovery_file,
    login_provider,
    refresh_token_ex,
    sanitize_secret_text,
)
from .policy import (
    VALID_GRANT_MODES,
    PolicyRule,
    effective_mode_summary,
    lint_policy_rules,
)
from .server import BouncerServer, ProviderConfig

_GRANT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_KEYCHAIN_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_ADMIN_RESPONSE_BYTES = 2 * 1024 * 1024
_LOOPBACK_UI_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_LAUNCH_AGENT_LABEL = "xyz.databeets.bouncer"
_BREW_LAUNCH_AGENT_LABEL = "sh.brew.bouncer"
_DEFAULT_SERVICE_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


def _add_store_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--token-store",
        choices=("auto", "keychain", "file"),
        default="auto",
        help="Credential store backend (default: auto -> keychain on macOS, 0600 file on Linux).",
    )
    parser.add_argument(
        "--keychain-service",
        default=DEFAULT_KEYCHAIN_SERVICE,
        help=f"macOS Keychain service name (default: {DEFAULT_KEYCHAIN_SERVICE}).",
    )
    parser.add_argument(
        "--token-file",
        default=None,
        help=f"Path for file token store (default: {default_token_file()}).",
    )


def _add_sub_config_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help=f"Path to bouncer.toml (default: {default_config_path()}).",
    )


def _add_socket_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--socket-path",
        default=argparse.SUPPRESS,
        help=f"Unix domain socket path for local IPC (default: $BOUNCER_SOCKET, bouncer.toml, or {default_socket_path()}).",
    )


def _add_grants_file_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--grants-file",
        default=None,
        help=f"Path to persistent named grants file (default: {default_grants_path()}).",
    )


def _build_store(args: argparse.Namespace) -> OAuthTokenStore:
    return build_token_store(
        args.token_store,
        keychain_service=args.keychain_service,
        token_file=args.token_file,
    )


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _mask_token(token: str) -> str:
    if token.startswith("cap_") and len(token) >= 12:
        return f"cap_…{token[-4:]}"
    if len(token) >= 12:
        return f"{token[:3]}…{token[-4:]}"
    return "…"


def _validate_grant_name(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError("Grant name must be a string.")
    cleaned = name.strip()
    if not cleaned or _GRANT_NAME_RE.fullmatch(cleaned) is None:
        raise ValueError(
            f"Invalid grant name {name!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$"
        )
    return cleaned


def _parse_provider_spec(raw: str) -> tuple[str, str]:
    if "=" not in raw:
        raise ValueError(f"Invalid --provider {raw!r}: expected <name>=<mcp_url>")
    name, url = raw.split("=", 1)
    return validate_provider_name(name), validate_mcp_url(url)


def _parse_allow_patterns(values: Sequence[str] | None, fallback: list[str] | None = None) -> list[str]:
    # Only an absent option falls back to the default; `--allow ""` used to grant `*`.
    if values is None:
        return list(fallback) if fallback else ["*"]
    return _parse_tool_patterns(values, option="--allow")


def _parse_tool_patterns(values: Sequence[str] | None, *, option: str = "--allow") -> list[str]:
    if values is None:
        return []
    patterns: list[str] = []
    for entry in values:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                patterns.append(cleaned)
    if not patterns:
        # A given but empty value is refused, never read as "no restriction" or "use the default".
        raise ValueError(f"{option} was given but holds no pattern; name at least one, or leave {option} out")
    return patterns


def _parse_allow_providers(values: Sequence[str] | None, fallback: list[str] | None = None) -> list[str]:
    if values is None:
        return list(fallback) if fallback else ["*"]
    providers: list[str] = []
    for entry in values:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                providers.append(cleaned)
    if not providers:
        raise ValueError("--allow-provider must specify at least one provider name or '*'")
    return providers


def _parse_policy_rules(values: Sequence[str] | None) -> list[dict[str, str]]:
    """Parse repeatable `--policy-rule "GLOB=MODE"` entries into `[{"match": ..., "mode": ...}]` (A4)."""
    if not values:
        return []
    rules: list[dict[str, str]] = []
    for raw in values:
        if not isinstance(raw, str) or "=" not in raw:
            raise ValueError(f"Invalid --policy-rule {raw!r}: expected GLOB=MODE (e.g. linear__*=live)")
        pattern, mode = raw.rsplit("=", 1)
        rule = PolicyRule(match=pattern, mode=mode)
        rules.append(rule.to_dict())
    return rules


def _parse_env_pairs(values: Sequence[str] | None) -> dict[str, str]:
    """Parse repeatable `--env KEY=VAL` entries for stdio providers (L1)."""
    if not values:
        return {}
    env: dict[str, str] = {}
    for raw in values:
        if not isinstance(raw, str) or "=" not in raw:
            raise ValueError(f"Invalid --env {raw!r}: expected KEY=VALUE")
        key, val = raw.split("=", 1)
        cleaned_key = key.strip()
        if not cleaned_key:
            raise ValueError(f"Invalid --env {raw!r}: environment variable name must be non-empty")
        env[cleaned_key] = val
    return env


def _parse_secret_env_pairs(values: Sequence[str] | None) -> dict[str, str]:
    """Parse repeatable `--secret-env VAR=ACCOUNT` entries for stdio providers (T1/T18)."""
    if not values:
        return {}
    secret_env: dict[str, str] = {}
    for raw in values:
        if not isinstance(raw, str) or "=" not in raw:
            raise ValueError(f"Invalid --secret-env {raw!r}: expected VAR=ACCOUNT")
        var, account = raw.split("=", 1)
        env_name = validate_stdio_secret_env_name(var, label="secret_env key")
        acct_name = account.strip()
        if not acct_name or _KEYCHAIN_ACCOUNT_RE.fullmatch(acct_name) is None:
            raise ValueError(
                f"Invalid --secret-env account name {account!r} for {env_name!r}: "
                "must be 1..128 chars matching [A-Za-z0-9._:-]+."
            )
        secret_env[env_name] = acct_name
    return secret_env


def _read_secret_from_clipboard(
    *,
    clear: bool = False,
    stdin_flag_hint: str = "--stdin",
) -> str:
    """Read a secret from the macOS clipboard via `pbpaste` without printing or logging it."""
    try:
        result = subprocess.run(
            ["pbpaste"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
    except FileNotFoundError:
        raise RuntimeError(
            f"Clipboard ingestion requires macOS 'pbpaste'; use {stdin_flag_hint} instead."
        ) from None
    except subprocess.TimeoutExpired:
        raise RuntimeError("Timed out reading secret from clipboard via 'pbpaste'.") from None
    except (subprocess.CalledProcessError, OSError) as exc:
        raise RuntimeError(
            f"Failed to read secret from clipboard via 'pbpaste' ({type(exc).__name__})."
        ) from None

    raw = result.stdout
    if clear:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(["pbcopy"], input="", text=True, timeout=5, check=False)

    secret = raw.rstrip("\r\n")
    if not secret or not secret.strip():
        raise ValueError("Clipboard is empty or contains only whitespace.")
    return secret


def _resolve_stdio_command(raw_command: str) -> str:
    """Resolve a stdio `--command` executable to an absolute path (T23; U19: not realpath, so Homebrew links survive upgrades)."""
    cleaned = raw_command.strip()
    if not cleaned:
        raise ValueError("--command must be non-empty when --transport is 'stdio'.")
    expanded = os.path.expanduser(cleaned)
    found = shutil.which(expanded)
    if not found:
        cand = Path(expanded)
        if os.sep in expanded and cand.is_file() and os.access(cand, os.X_OK):
            found = str(cand)
    if not found:
        raise ValueError(
            f"Could not resolve stdio command {cleaned!r} to an executable on PATH or filesystem."
        )
    return os.path.abspath(found)


def _resolve_refresh_lock_path(
    args: argparse.Namespace,
    *,
    cfg_path: Path | None = None,
    store: OAuthTokenStore | None = None,
    socket_path: Path | None = None,
    account: str | None = None,
) -> Path:
    """Resolve the refresh lock matching server placement so scratch runs stay isolated (T13/T31).

    U7: with `account`, returns the per-account lock from `oauth.refresh_lock_path_for`, the resolver the
    server uses too; the folder below is only the fallback for a store without its own lock folder.
    """
    if account is not None:
        fallback = _resolve_refresh_lock_path(args, cfg_path=cfg_path, store=None, socket_path=socket_path)
        per_account = refresh_lock_path_for(store, account, fallback_dir=fallback.parent)
        if per_account is not None:
            return per_account
    store_path = getattr(store, "path", None) if store is not None else None
    if store_path is not None and str(store_path).strip():
        return default_refresh_lock_path(base_dir=Path(store_path).expanduser().parent)
    if cfg_path is not None:
        return default_refresh_lock_path(base_dir=Path(cfg_path).expanduser().parent)
    explicit_cfg = getattr(args, "config", None)
    if explicit_cfg is not None and str(explicit_cfg).strip():
        return default_refresh_lock_path(base_dir=Path(str(explicit_cfg)).expanduser().parent)
    if socket_path is not None:
        return default_refresh_lock_path(base_dir=Path(socket_path).expanduser().parent)
    return default_refresh_lock_path()


def _resolve_grants_path(args: argparse.Namespace) -> Path:
    explicit = getattr(args, "grants_file", None)
    if explicit is not None and str(explicit).strip():
        return Path(str(explicit)).expanduser()
    return default_grants_path()


def _resolve_socket_path(
    args: argparse.Namespace,
    *,
    cfg: BouncerConfig | None = None,
) -> Path:
    """Resolve Unix domain socket path: `--socket-path` > `BOUNCER_SOCKET` > `bouncer.toml` > default."""
    explicit = getattr(args, "socket_path", None)
    if explicit is not None and str(explicit).strip():
        return Path(str(explicit)).expanduser()
    env_sock = os.environ.get("BOUNCER_SOCKET", "").strip()
    if env_sock:
        return Path(env_sock).expanduser()
    loaded_cfg = cfg
    if loaded_cfg is None:
        cfg_path = resolve_config_path(getattr(args, "config", None))
        loaded_cfg = load_config(cfg_path)
    if loaded_cfg.server.socket_path:
        return Path(loaded_cfg.server.socket_path).expanduser()
    return default_socket_path()


def _resolve_audit_dir(
    args: argparse.Namespace,
    *,
    cfg: BouncerConfig | None = None,
) -> Path:
    explicit = getattr(args, "audit_dir", None)
    if explicit is not None and str(explicit).strip():
        return Path(str(explicit)).expanduser()
    loaded_cfg = cfg
    if loaded_cfg is None:
        cfg_path = resolve_config_path(getattr(args, "config", None))
        loaded_cfg = load_config(cfg_path)
    if loaded_cfg.server.audit_dir:
        return Path(loaded_cfg.server.audit_dir).expanduser()
    return default_audit_dir()


def _resolve_display_base_url(
    args: argparse.Namespace,
    *,
    cfg: BouncerConfig | None = None,
) -> str:
    """Return display base URL (`http(s)://<host>:<port>`) from `bouncer.toml` defaults."""
    loaded_cfg = cfg
    if loaded_cfg is None:
        cfg_path = resolve_config_path(getattr(args, "config", None))
        loaded_cfg = load_config(cfg_path)
    host = loaded_cfg.server.host
    port = loaded_cfg.server.port
    scheme = "https" if (loaded_cfg.server.tls_cert and loaded_cfg.server.tls_key) else "http"
    stripped = host.strip("[]")
    connect_host = "127.0.0.1" if stripped in ("0.0.0.0", "::", "") else stripped
    display_host = f"[{connect_host}]" if ":" in connect_host else connect_host
    return f"{scheme}://{display_host}:{port}"


def _base_url_from_grant_response(
    data: dict[str, Any],
    *,
    fallback_base_url: str,
) -> str:
    masked_url = data.get("mcp_url_masked")
    if isinstance(masked_url, str) and "/mcp/" in masked_url:
        prefix = masked_url.split("/mcp/", 1)[0]
        if prefix.startswith(("http://", "https://")):
            return prefix.rstrip("/")
    return fallback_base_url.rstrip("/")


def _verify_unix_socket_path(socket_path: Path) -> None:
    """Verify socket parent dir and socket file ownership, type, non-symlink status, and mode (T3)."""
    from .server import _check_unix_socket_ancestors

    euid = os.geteuid()
    parent = socket_path.parent
    try:
        # U16: every folder above the socket folder, up to the home folder, must be real and not writable by others.
        _check_unix_socket_ancestors(parent)
    except OSError as exc:
        raise PermissionError(str(exc)) from None
    pstat = os.lstat(parent)
    if stat.S_ISLNK(pstat.st_mode):
        raise PermissionError(f"Refusing Unix socket in symlink parent directory: {parent}")
    if not stat.S_ISDIR(pstat.st_mode):
        raise PermissionError(f"Refusing Unix socket with non-directory parent: {parent}")

    sstat = os.lstat(socket_path)
    if pstat.st_uid != euid:
        raise PermissionError(
            f"Refusing Unix socket parent directory {parent} owned by UID {pstat.st_uid} (expected {euid})"
        )
    pmode = stat.S_IMODE(pstat.st_mode)
    if (pmode & 0o077) != 0:
        raise PermissionError(
            f"Refusing Unix socket parent directory {parent} with insecure mode {oct(pmode)} (expected 0o700)"
        )
    if stat.S_ISLNK(sstat.st_mode):
        raise PermissionError(f"Refusing symlink Unix socket path: {socket_path}")
    if not stat.S_ISSOCK(sstat.st_mode):
        raise PermissionError(f"Refusing non-socket path: {socket_path}")
    if sstat.st_uid != euid:
        raise PermissionError(
            f"Refusing Unix socket {socket_path} owned by UID {sstat.st_uid} (expected {euid})"
        )
    smode = stat.S_IMODE(sstat.st_mode)
    if (smode & 0o077) != 0:
        raise PermissionError(
            f"Refusing Unix socket {socket_path} with insecure mode {oct(smode)} (expected 0o600)"
        )


def _get_unix_peer_uid(sock: socket.socket) -> int:
    """Return the effective UID of the connected Unix domain socket peer (T3)."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
    except OSError:
        libc = None
    if libc is not None:
        getpeereid = getattr(libc, "getpeereid", None)
        if callable(getpeereid):
            getpeereid.argtypes = [
                ctypes.c_int,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint32),
            ]
            getpeereid.restype = ctypes.c_int
            euid = ctypes.c_uint32()
            egid = ctypes.c_uint32()
            rc = getpeereid(sock.fileno(), ctypes.byref(euid), ctypes.byref(egid))
            if rc != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
            return int(euid.value)

    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is not None:
        cred = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
        return int(uid)

    raise PermissionError("Cannot verify Unix socket peer UID on this platform.")


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Pure-stdlib HTTPConnection over a verified `AF_UNIX` stream socket (E2 / R5 / T3)."""

    def __init__(self, socket_path: Path | str, *, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(Path(socket_path).expanduser())

    def connect(self) -> None:
        _verify_unix_socket_path(Path(self._socket_path))
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._socket_path)
            peer_uid = _get_unix_peer_uid(sock)
            expected_uid = os.geteuid()
            if peer_uid != expected_uid:
                raise PermissionError(
                    f"Refusing Unix socket owned by peer UID {peer_uid} (expected {expected_uid})"
                )
        except BaseException:
            with contextlib.suppress(OSError):
                sock.close()
            raise
        self.sock = sock


def _unix_api_request(
    socket_path: Path | str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    """Send a single admin HTTP request over the local Unix domain socket (never TCP)."""
    headers: dict[str, str] = {
        "Accept": "application/json",
    }
    payload: bytes | None = None
    if body is not None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload))
    elif method.upper() in ("POST", "PATCH"):
        headers["Content-Length"] = "0"

    conn = _UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        conn.request(method.upper(), path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(_MAX_ADMIN_RESPONSE_BYTES + 1)
        if len(raw) > _MAX_ADMIN_RESPONSE_BYTES:
            raise RuntimeError("Admin response exceeded maximum allowed size.")
        if not raw.strip():
            return resp.status, {}
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return resp.status, {}
        return resp.status, parsed if isinstance(parsed, dict) else {"data": parsed}
    finally:
        conn.close()


def _try_running_server_request(
    socket_path: Path | str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]] | None:
    """Call the local running bouncer server over its verified Unix socket (E2 / R6 / T3).

    R6 strict fallback rule: returns `None` ONLY on `FileNotFoundError` or
    `ConnectionRefusedError` (no server listening on `socket_path`). On any
    timeout, broken pipe, HTTP error, permission error, or other `OSError`,
    raises `RuntimeError` so the CLI never silently mutates disk state while
    a server may be busy or a socket fails trust checks.
    """
    try:
        return _unix_api_request(socket_path, method, path, body, timeout=timeout)
    except (FileNotFoundError, ConnectionRefusedError):
        return None
    except (TimeoutError, http.client.HTTPException, OSError) as exc:
        raise RuntimeError(
            f"Error communicating with running bouncer server at {socket_path}: "
            f"{type(exc).__name__}: {exc}"
        ) from None


def _validate_ui_login_url(url: str) -> str:
    """Validate that a UI login URL targets loopback http(s) `/login?code=...` (R5 / T11)."""
    if not isinstance(url, str):
        raise RuntimeError("Server returned a non-string UI login URL.")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise RuntimeError("Server returned an invalid UI login URL.")
    try:
        parts = urlsplit(cleaned)
        port = parts.port
    except ValueError:
        raise RuntimeError("Server returned a malformed UI login URL.") from None
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    query_items = parse_qs(parts.query, keep_blank_values=True)
    if (
        scheme not in ("http", "https")
        or parts.username is not None
        or parts.password is not None
        or hostname not in _LOOPBACK_UI_HOSTS
        or port is None
        or parts.path != "/login"
        or parts.fragment
        or list(query_items.keys()) != ["code"]
        or len(query_items["code"]) != 1
        or not query_items["code"][0]
    ):
        raise RuntimeError(f"Refusing to open untrusted UI login URL: {cleaned!r}")
    return cleaned


def _write_recovery_token_file(
    account: str,
    record: OAuthTokenRecord,
    *,
    base_dir: Path,
) -> Path:
    """Write a `0o600` recovery JSON file in a `0o700` dir beside config/token store (T13).

    U9: the file is read back (`oauth.import_recovery_file`) at server start-up and before every refresh.
    """
    base = Path(base_dir).expanduser()
    if not base.exists() and not base.is_symlink():
        base.mkdir(parents=True, mode=0o700, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(base, 0o700)
    recovery_path = write_recovery_file(account, record, recovery_dir=base / "recovery")
    return recovery_path


def _save_record_with_retry(
    store: OAuthTokenStore,
    account: str,
    record: OAuthTokenRecord,
    *,
    recovery_base_dir: Path | None = None,
    max_retries: int = 2,
    retry_delays: Sequence[float] = (0.1, 0.25),
) -> tuple[bool, str | None, Path | None]:
    """Save `record` to `store`, retrying briefly and optionally writing a `0o600` recovery file (T13).

    Returns `(saved, save_error, recovery_path)`.
    """
    last_err: str | None = None
    attempts = max(1, 1 + int(max_retries))
    for attempt in range(attempts):
        try:
            store.save(account, record)
            return True, None, None
        except Exception as exc:
            last_err = sanitize_secret_text(
                str(exc) or type(exc).__name__,
                secrets_to_redact=(record.access_token, record.refresh_token, record.client_secret),
                scrub_b64_slices=True,
            )
            if attempt + 1 < attempts:
                delay = retry_delays[min(attempt, len(retry_delays) - 1)] if retry_delays else 0.0
                print(
                    f"WARNING: failed to save credential for '{account}' ({last_err}); "
                    f"retrying ({attempt + 1}/{attempts - 1})...",
                    file=sys.stderr,
                )
                if delay > 0:
                    time.sleep(delay)

    recovery_path: Path | None = None
    if recovery_base_dir is not None:
        try:
            recovery_path = _write_recovery_token_file(
                account,
                record,
                base_dir=recovery_base_dir,
            )
            print(
                f"WARNING: could not save credential for '{account}' ({last_err}); "
                f"wrote 0600 recovery file to {recovery_path}",
                file=sys.stderr,
            )
        except Exception as rec_exc:
            rec_err = sanitize_secret_text(
                str(rec_exc) or type(rec_exc).__name__,
                secrets_to_redact=(record.access_token, record.refresh_token, record.client_secret),
                scrub_b64_slices=True,
            )
            print(
                f"WARNING: failed to save credential for '{account}' ({last_err}) "
                f"AND failed to write recovery file ({rec_err}).",
                file=sys.stderr,
            )
    else:
        print(
            f"WARNING: failed to save credential for '{account}' after {attempts} attempt(s) ({last_err}).",
            file=sys.stderr,
        )
    return False, last_err, recovery_path


def _persist_new_login(
    store: OAuthTokenStore,
    account: str,
    record: OAuthTokenRecord,
    *,
    lock_path: Path,
    recovery_fallback: bool = True,
) -> tuple[OAuthTokenRecord, bool, str | None, Path | None]:
    """V2: save a new login (or a new static token) under the account lock.

    Its generation is 1 + the highest one in the stored record and in any recovery file of the account, and
    the recovery files it supersedes are deleted after the save, so a stale recovery file can never replace
    it, even if this process dies between the two steps. Returns `(record, saved, save_error, recovery_path)`.
    If the lock cannot be had in time, a new login goes to a recovery file (it outranks everything seen) and
    a static token is refused (`TimeoutError`); nothing is written to the store without the lock.
    """
    from dataclasses import replace as _replace

    from .oauth import new_login_generation

    rdir = lock_path.parent / "recovery"

    def warn(message: str) -> None:
        print(f"WARNING: {message}", file=sys.stderr)

    try:
        with cross_process_lock(lock_path):
            gen = new_login_generation(store, account, recovery_dir=rdir, min_generation=record.generation, warn=warn)
            record = _replace(record, generation=gen)
            saved, save_error, recovery_path = _save_record_with_retry(
                store, account, record, recovery_base_dir=lock_path.parent if recovery_fallback else None
            )
            if saved:
                discard_recovery_files(rdir, account, up_to_generation=gen, warn=warn)
            return record, saved, save_error, recovery_path
    except (TimeoutError, OAuthStoreError) as exc:  # the lock could not be had (in time); nothing was saved
        if not recovery_fallback:
            raise
        lock_problem = "timed out waiting for" if isinstance(exc, TimeoutError) else "could not open"
    gen = new_login_generation(store, account, recovery_dir=rdir, min_generation=record.generation, warn=warn)
    record = _replace(record, generation=gen)
    save_error = f"{lock_problem} the account lock {lock_path}"
    recovery_path: Path | None = None
    try:
        recovery_path = _write_recovery_token_file(account, record, base_dir=lock_path.parent)
        warn(f"could not save credential for '{account}' ({save_error}); wrote 0600 recovery file to {recovery_path}")
    except Exception as rec_exc:  # noqa: BLE001 - reported
        warn(
            f"could not save credential for '{account}' ({save_error}) AND failed to write a recovery file "
            f"({type(rec_exc).__name__})."
        )
    return record, False, save_error, recovery_path


def _persistent_record_public_view(
    rec: PersistentGrantRecord,
    *,
    now: float,
    base_url: str,
) -> dict[str, Any]:
    expires_in = None if rec.expires_at is None else max(0.0, round(rec.expires_at - now, 1))
    masked = rec.token_masked or "…"
    mcp_url_masked = f"{base_url.rstrip('/')}/mcp/{masked}"
    return {
        "grant_id": rec.grant_id,
        "name": rec.name,
        "persistent": True,
        "owner": rec.owner,
        "workflow": rec.workflow,
        "lane": rec.lane,
        "run_id": rec.run_id or rec.name or rec.grant_id,
        "allowed_tools": list(rec.allowed_tools),
        "allowed_providers": list(rec.allowed_providers),
        "policy_rules": [dict(r) for r in rec.policy_rules],
        "mode": rec.mode,
        "effective_mode": effective_mode_summary(rec.mode, rec.policy_rules),
        "policy_warnings": lint_policy_rules(
            rec.policy_rules,
            allowed_tools=rec.allowed_tools,
        ),
        "created_at": rec.created_at,
        "expires_at": rec.expires_at,
        "expires_in_seconds": expires_in,
        "revoked": rec.revoked,
        "last_seen_at": rec.last_seen_at,
        "last_seen_client": rec.last_seen_client,
        "mcp_url_masked": mcp_url_masked,
    }


def _emit_grant_policy_warnings(grants: Sequence[dict[str, Any]]) -> None:
    """Print concise stderr notes when `effective_mode` differs from base `mode` or rules warn (T20)."""
    for item in grants:
        if not isinstance(item, dict):
            continue
        label = str(item.get("name") or item.get("grant_id") or "grant")
        base_mode = item.get("mode")
        eff_mode = item.get("effective_mode")
        if isinstance(eff_mode, str) and isinstance(base_mode, str) and eff_mode != base_mode:
            print(
                f"WARNING: grant '{label}' effective_mode is '{eff_mode}' (base mode: '{base_mode}')",
                file=sys.stderr,
            )
        warnings = item.get("policy_warnings")
        if isinstance(warnings, list):
            for warn in warnings:
                if isinstance(warn, str) and warn:
                    print(f"WARNING: grant '{label}' policy: {warn}", file=sys.stderr)


def _sanitize_provider_urls_in_payload(data: dict[str, Any]) -> dict[str, Any]:
    """Ensure any provider URLs inside status/health payloads use `safe_url_for_display` (T18)."""
    out = dict(data)
    provs = out.get("providers")
    if isinstance(provs, list):
        clean_list: list[Any] = []
        for entry in provs:
            if isinstance(entry, dict) and isinstance(entry.get("url"), str):
                copied = dict(entry)
                copied["url"] = safe_url_for_display(entry["url"])
                clean_list.append(copied)
            else:
                clean_list.append(entry)
        out["providers"] = clean_list
    elif isinstance(provs, dict):
        clean_dict: dict[str, Any] = {}
        for k, entry in provs.items():
            if isinstance(entry, dict) and isinstance(entry.get("url"), str):
                copied = dict(entry)
                copied["url"] = safe_url_for_display(entry["url"])
                clean_dict[k] = copied
            elif isinstance(entry, str) and entry.startswith(("http://", "https://")):
                clean_dict[k] = safe_url_for_display(entry)
            else:
                clean_dict[k] = entry
        out["providers"] = clean_dict
    return out


# ------------------------------------------------------------------
# UI, Status, Reload, Audit commands (E2 / R5 / O2 / O3 / A5)
# ------------------------------------------------------------------


def _cmd_ui(args: argparse.Namespace) -> int:
    socket_path = _resolve_socket_path(args)
    resp = _try_running_server_request(
        socket_path,
        "POST",
        "/admin/ui/login-code",
        {},
        timeout=5.0,
    )
    if resp is None:
        print(
            f"Error: could not reach bouncer server at {socket_path}. Start 'bouncer serve' first.",
            file=sys.stderr,
        )
        return 1

    status, data = resp
    if status != 200 or not isinstance(data.get("login_url"), str) or not data["login_url"]:
        raw_err = str(data.get("error") or f"unexpected response (HTTP {status})")
        print(f"Error: failed to mint UI login link: {raw_err}", file=sys.stderr)
        return 1

    login_url = _validate_ui_login_url(data["login_url"])
    if args.no_browser:
        print(login_url)
    else:
        webbrowser.open(login_url)
        print("Opened bouncer UI in your browser.")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    socket_path = _resolve_socket_path(args)
    resp = _try_running_server_request(
        socket_path,
        "GET",
        "/health",
        None,
        timeout=5.0,
    )
    if resp is None:
        print(json.dumps({"status": "offline"}, indent=2))
        return 1

    status, data = resp
    if status != 200:
        raw_err = str(data.get("error") or f"unexpected health response (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    print(json.dumps(_sanitize_provider_urls_in_payload(data), indent=2))
    return 0


def _cmd_reload(args: argparse.Namespace) -> int:
    socket_path = _resolve_socket_path(args)
    resp = _try_running_server_request(
        socket_path,
        "POST",
        "/admin/reload",
        {},
        timeout=15.0,
    )
    if resp is None:
        print(
            f"Error: could not reach bouncer server at {socket_path}. Start 'bouncer serve' first.",
            file=sys.stderr,
        )
        return 1

    status, data = resp
    if status != 200:
        raw_err = str(data.get("error") or f"failed to reload config (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    print(json.dumps(data, indent=2))
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    limit = args.limit
    if limit is not None and limit <= 0:
        raise ValueError("--limit must be a positive integer.")

    params: dict[str, str] = {}
    if args.grant:
        params["grant"] = args.grant
    if args.provider:
        params["provider"] = args.provider
    if args.tool:
        params["tool"] = args.tool
    if args.decision:
        params["decision"] = args.decision
    if limit is not None:
        params["limit"] = str(limit)
    qs = f"?{urlencode(params)}" if params else ""

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    resp = _try_running_server_request(
        socket_path,
        "GET",
        f"/admin/audit{qs}",
        None,
        timeout=15.0,
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            print(json.dumps(data, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to query audit log (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    # Offline fallback: query AuditStore directly from disk without creating missing dirs.
    audit_dir = _resolve_audit_dir(args, cfg=cfg)
    if not audit_dir.exists():
        entries: list[dict[str, Any]] = []
    else:
        audit_store = AuditStore(audit_dir, max_memory_entries=max(2000, limit or 50))
        entries = audit_store.query(
            grant=args.grant,
            provider=args.provider,
            tool=args.tool,
            decision=args.decision,
            limit=limit,
        )
    print(json.dumps({"entries": entries, "audit_dir": str(audit_dir)}, indent=2))
    return 0


# ------------------------------------------------------------------
# Grant commands (A3 / A4 / D4 / E3)
# ------------------------------------------------------------------


def _cmd_grant_add(args: argparse.Namespace) -> int:
    if args.ttl is not None and args.no_expiry:
        print("Error: --ttl and --no-expiry cannot be used together.", file=sys.stderr)
        return 2

    name = _validate_grant_name(args.name)
    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    mode = args.mode if args.mode is not None else cfg.server.mode
    if mode not in VALID_GRANT_MODES:
        raise ValueError("mode must be 'readonly', 'shadow', or 'live'")
    owner = args.owner.strip() if isinstance(args.owner, str) and args.owner.strip() else cfg.server.owner
    allowed_tools = _parse_allow_patterns(args.allow, fallback=["*"])
    allowed_providers = _parse_allow_providers(args.allow_provider, fallback=["*"])
    policy_rules = _parse_policy_rules(args.policy_rule)

    ttl_seconds: float | None = None
    if args.ttl is not None:
        if not math.isfinite(args.ttl) or args.ttl <= 0:
            raise ValueError("--ttl must be a positive finite number of seconds")
        ttl_seconds = float(args.ttl)

    socket_path = _resolve_socket_path(args, cfg=cfg)
    fallback_base_url = _resolve_display_base_url(args, cfg=cfg)

    req_body: dict[str, Any] = {
        "name": name,
        "persistent": True,
        "mode": mode,
        "allowed_tools": allowed_tools,
        "allowed_providers": allowed_providers,
        "policy_rules": policy_rules,
        "ttl_seconds": ttl_seconds,
        "owner": owner,
    }
    resp = _try_running_server_request(
        socket_path,
        "POST",
        "/admin/grants",
        req_body,
    )
    if resp is not None:
        status, data = resp
        if status in (200, 201) and isinstance(data.get("token"), str):
            out = dict(data)
            base_url = _base_url_from_grant_response(data, fallback_base_url=fallback_base_url)
            out["mcp_url"] = f"{base_url}/mcp/{data['token']}"
            print(json.dumps(out, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to create grant (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    # Offline fallback (only when Unix socket is not listening): write directly to GrantStore.
    # U24: the same validation as the server's mint_grant (policy.validate_grant_spec).
    from .policy import validate_grant_spec

    spec = validate_grant_spec(
        name=name,
        mode=mode,
        allowed_tools=allowed_tools,
        allowed_providers=allowed_providers,
        policy_rules=policy_rules,
        ttl_seconds=ttl_seconds,
        known_providers=set(cfg.providers.keys()),
    )
    name = spec.name or name

    now = time.time()
    grants_path = _resolve_grants_path(args)
    grant_store = GrantStore(grants_path)
    grant_store.assert_no_running_server()
    existing_records = grant_store.load_all()
    for existing in existing_records:
        if existing.name == name and not existing.revoked:
            if existing.expires_at is None or now < existing.expires_at:
                raise ValueError(f"Active grant with name {name!r} already exists")

    raw_token = f"cap_{secrets.token_urlsafe(32)}"
    token_hash = _hash_token(raw_token)
    grant_id = f"gr_{secrets.token_hex(8)}"
    expires_at = None if ttl_seconds is None else (now + ttl_seconds)
    record = PersistentGrantRecord(
        grant_id=grant_id,
        name=name,
        token_hash=token_hash,
        owner=owner,
        workflow=name,
        lane=mode,
        mode=mode,
        allowed_tools=list(spec.allowed_tools),
        allowed_providers=list(spec.allowed_providers),
        policy_rules=[r.to_dict() for r in spec.policy_rules],
        created_at=now,
        expires_at=expires_at,
        revoked=False,
        run_id=name,
        token_masked=_mask_token(raw_token),
    )
    grant_store.upsert(record, offline=True)

    out = _persistent_record_public_view(record, now=now, base_url=fallback_base_url)
    out["token"] = raw_token
    out["mcp_url"] = f"{fallback_base_url}/mcp/{raw_token}"
    print(json.dumps(out, indent=2))
    return 0


def _cmd_grant_list(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    base_url = _resolve_display_base_url(args, cfg=cfg)

    resp = _try_running_server_request(
        socket_path,
        "GET",
        "/admin/grants",
        None,
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            items = data.get("grants")
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        rules = item.get("policy_rules") or []
                        if "effective_mode" not in item and isinstance(item.get("mode"), str):
                            item["effective_mode"] = effective_mode_summary(item["mode"], rules)
                        if "policy_warnings" not in item:
                            item["policy_warnings"] = lint_policy_rules(
                                rules,
                                allowed_tools=item.get("allowed_tools") or (),
                            )
                _emit_grant_policy_warnings(items)
            print(json.dumps(data, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to list grants (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    now = time.time()
    grants_path = _resolve_grants_path(args)
    records = GrantStore(grants_path).load_all()
    records.sort(key=lambda r: (r.revoked, -r.created_at))
    items = [_persistent_record_public_view(rec, now=now, base_url=base_url) for rec in records]
    _emit_grant_policy_warnings(items)
    print(json.dumps({"grants": items}, indent=2))
    return 0


def _cmd_grant_mode(args: argparse.Namespace) -> int:
    identifier = str(args.identifier).strip()
    if not identifier or "/" in identifier:
        raise ValueError("Invalid grant name or ID.")
    mode = str(args.mode).strip()
    if mode not in VALID_GRANT_MODES:
        raise ValueError("mode must be 'readonly', 'shadow', or 'live'")

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    base_url = _resolve_display_base_url(args, cfg=cfg)

    resp = _try_running_server_request(
        socket_path,
        "PATCH",
        f"/admin/grants/{quote(identifier, safe='')}",
        {"mode": mode},
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            print(json.dumps(data, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to update grant mode (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    now = time.time()
    grants_path = _resolve_grants_path(args)
    target = GrantStore(grants_path).update_fields(identifier, mode=mode, now=now, offline=True)
    if target is None:
        print(f"Error: grant '{identifier}' not found.", file=sys.stderr)
        return 1
    print(json.dumps(_persistent_record_public_view(target, now=now, base_url=base_url), indent=2))
    return 0


def _validate_offline_grant_update(
    cfg: Any,
    *,
    allowed_tools: list[str] | None,
    allowed_providers: list[str] | None,
    policy_rules: list[dict[str, str]] | None,
) -> tuple[list[str] | None, list[str] | None, list[dict[str, str]] | None]:
    """The offline `grant update`/`grant allow` path validates like the server (policy.validate_grant_spec parts)."""
    from .policy import (
        normalize_grant_allowed_providers,
        normalize_grant_allowed_tools,
        normalize_grant_policy_rules,
    )

    if allowed_tools is not None:
        allowed_tools = list(normalize_grant_allowed_tools(allowed_tools))
    if allowed_providers is not None:
        allowed_providers = list(
            normalize_grant_allowed_providers(allowed_providers, known_providers=set(cfg.providers.keys()))
        )
    if policy_rules is not None:
        policy_rules = [r.to_dict() for r in normalize_grant_policy_rules(policy_rules)]
    return allowed_tools, allowed_providers, policy_rules


def _cmd_grant_allow(args: argparse.Namespace) -> int:
    identifier = str(args.identifier).strip()
    if not identifier or "/" in identifier:
        raise ValueError("Invalid grant name or ID.")

    allowed_tools = _parse_tool_patterns(args.allow) if args.allow is not None else None
    allowed_providers = (
        _parse_allow_providers(args.allow_provider) if args.allow_provider is not None else None
    )
    if allowed_tools is None and allowed_providers is None:
        print("Error: provide --allow and/or --allow-provider.", file=sys.stderr)
        return 2

    patch_body: dict[str, Any] = {}
    if allowed_tools is not None:
        patch_body["allowed_tools"] = allowed_tools
    if allowed_providers is not None:
        patch_body["allowed_providers"] = allowed_providers

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    base_url = _resolve_display_base_url(args, cfg=cfg)

    resp = _try_running_server_request(
        socket_path,
        "PATCH",
        f"/admin/grants/{quote(identifier, safe='')}",
        patch_body,
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            print(json.dumps(data, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to update grant allowlist (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    allowed_tools, allowed_providers, _ = _validate_offline_grant_update(
        cfg, allowed_tools=allowed_tools, allowed_providers=allowed_providers, policy_rules=None
    )
    now = time.time()
    grants_path = _resolve_grants_path(args)
    target = GrantStore(grants_path).update_fields(
        identifier,
        allowed_tools=allowed_tools,
        allowed_providers=allowed_providers,
        now=now,
        offline=True,
    )
    if target is None:
        print(f"Error: grant '{identifier}' not found.", file=sys.stderr)
        return 1
    print(json.dumps(_persistent_record_public_view(target, now=now, base_url=base_url), indent=2))
    return 0


def _cmd_grant_update(args: argparse.Namespace) -> int:
    identifier = str(args.identifier).strip()
    if not identifier or "/" in identifier:
        raise ValueError("Invalid grant name or ID.")

    mode = str(args.mode).strip() if args.mode is not None else None
    if mode is not None and mode not in VALID_GRANT_MODES:
        raise ValueError("mode must be 'readonly', 'shadow', or 'live'")
    allowed_tools = _parse_tool_patterns(args.allow) if args.allow is not None else None
    allowed_providers = (
        _parse_allow_providers(args.allow_provider) if args.allow_provider is not None else None
    )
    policy_rules = _parse_policy_rules(args.policy_rule) if args.policy_rule is not None else None

    patch_body: dict[str, Any] = {}
    if mode is not None:
        patch_body["mode"] = mode
    if allowed_tools is not None:
        patch_body["allowed_tools"] = allowed_tools
    if allowed_providers is not None:
        patch_body["allowed_providers"] = allowed_providers
    if policy_rules is not None:
        patch_body["policy_rules"] = policy_rules

    if not patch_body:
        print(
            "Error: provide at least one of --mode, --allow, --allow-provider, or --policy-rule.",
            file=sys.stderr,
        )
        return 2

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    base_url = _resolve_display_base_url(args, cfg=cfg)

    resp = _try_running_server_request(
        socket_path,
        "PATCH",
        f"/admin/grants/{quote(identifier, safe='')}",
        patch_body,
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            print(json.dumps(data, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to update grant (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    allowed_tools, allowed_providers, policy_rules = _validate_offline_grant_update(
        cfg, allowed_tools=allowed_tools, allowed_providers=allowed_providers, policy_rules=policy_rules
    )
    now = time.time()
    grants_path = _resolve_grants_path(args)
    target = GrantStore(grants_path).update_fields(
        identifier,
        mode=mode,
        allowed_tools=allowed_tools,
        allowed_providers=allowed_providers,
        policy_rules=policy_rules,
        now=now,
        offline=True,
    )
    if target is None:
        print(f"Error: grant '{identifier}' not found.", file=sys.stderr)
        return 1
    print(json.dumps(_persistent_record_public_view(target, now=now, base_url=base_url), indent=2))
    return 0


def _cmd_grant_rotate(args: argparse.Namespace) -> int:
    identifier = str(args.identifier).strip()
    if not identifier or "/" in identifier:
        raise ValueError("Invalid grant name or ID.")

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    fallback_base_url = _resolve_display_base_url(args, cfg=cfg)

    resp = _try_running_server_request(
        socket_path,
        "POST",
        f"/admin/grants/{quote(identifier, safe='')}/rotate",
        {},
    )
    if resp is not None:
        status, data = resp
        if status == 200 and isinstance(data.get("token"), str):
            out = dict(data)
            base_url = _base_url_from_grant_response(data, fallback_base_url=fallback_base_url)
            out["mcp_url"] = f"{base_url}/mcp/{data['token']}"
            print(json.dumps(out, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to rotate grant (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    now = time.time()
    grants_path = _resolve_grants_path(args)
    new_token = f"cap_{secrets.token_urlsafe(32)}"
    target = GrantStore(grants_path).rotate(
        identifier,
        new_token_hash=_hash_token(new_token),
        new_token_masked=_mask_token(new_token),
        now=now,
        offline=True,
    )
    if target is None:
        print(f"Error: grant '{identifier}' not found.", file=sys.stderr)
        return 1

    out = _persistent_record_public_view(target, now=now, base_url=fallback_base_url)
    out["token"] = new_token
    out["mcp_url"] = f"{fallback_base_url}/mcp/{new_token}"
    print(json.dumps(out, indent=2))
    return 0


def _cmd_grant_revoke(args: argparse.Namespace) -> int:
    identifier = str(args.identifier).strip()
    if not identifier or "/" in identifier:
        raise ValueError("Invalid grant name or ID.")

    socket_path = _resolve_socket_path(args)
    resp = _try_running_server_request(
        socket_path,
        "DELETE",
        f"/admin/grants/{quote(identifier, safe='')}",
        None,
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            out = dict(data)
            out.setdefault("revoked", True)
            print(json.dumps(out, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to revoke grant (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    grants_path = _resolve_grants_path(args)
    revoked_rec = GrantStore(grants_path).revoke(identifier, offline=True)
    if revoked_rec is None:
        print(f"Error: grant '{identifier}' not found.", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "revoked": True,
                "grant_id": revoked_rec.grant_id,
                "name": revoked_rec.name,
            },
            indent=2,
        )
    )
    return 0


# ------------------------------------------------------------------
# Provider commands (L1 / R19 / R20 / E2)
# ------------------------------------------------------------------


def _cmd_provider_add(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.name)
    has_token_input = bool(args.token_stdin or args.token_clipboard)
    has_client_secret_input = bool(args.client_secret_stdin or args.client_secret_clipboard)
    if has_token_input and has_client_secret_input:
        print(
            "Error: static token flags and client-secret flags cannot be used together.",
            file=sys.stderr,
        )
        return 2
    if args.clear_clipboard and not (args.token_clipboard or args.client_secret_clipboard):
        print(
            "Error: --clear-clipboard requires --token-clipboard or --client-secret-clipboard.",
            file=sys.stderr,
        )
        return 2

    transport = str(args.transport).strip().lower()
    resolved_command: str | None = args.command
    if transport == "http":
        if not args.url:
            print("Error: --url is required when --transport is 'http'.", file=sys.stderr)
            return 2
        if args.secret_env:
            print("Error: --secret-env is only supported for --transport stdio.", file=sys.stderr)
            return 2
    elif transport == "stdio":
        if not args.command or not str(args.command).strip():
            print("Error: --command is required when --transport is 'stdio'.", file=sys.stderr)
            return 2
        if args.login:
            print("Error: --login is not supported for stdio providers.", file=sys.stderr)
            return 2
        try:
            resolved_command = _resolve_stdio_command(str(args.command))
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    auth_mode = args.auth
    if auth_mode is None:
        if transport == "stdio" or has_token_input:
            auth_mode = "static"
        else:
            auth_mode = "oauth"

    if has_token_input and auth_mode != "static":
        print("Error: --token-stdin / --token-clipboard requires --auth static.", file=sys.stderr)
        return 2
    if args.login and auth_mode != "oauth":
        print("Error: --login requires --auth oauth.", file=sys.stderr)
        return 2
    if has_client_secret_input and not args.login:
        print(
            "Error: --client-secret-stdin / --client-secret-clipboard requires --login "
            "(secrets are never written to bouncer.toml).",
            file=sys.stderr,
        )
        return 2

    env_map = _parse_env_pairs(args.env)
    secret_env_map = _parse_secret_env_pairs(args.secret_env)
    cmd_args = list(args.arg or [])

    entry = ProviderEntry(
        name=name,
        url=args.url or "",
        auth=auth_mode,
        client_id=args.client_id,
        scope=args.scope,
        resource=args.resource,
        auth_header=args.auth_header,
        auth_scheme=args.auth_scheme,
        read_tools=_parse_tool_patterns(args.read_tools, option="--read-tools"),
        write_tools=_parse_tool_patterns(args.write_tools, option="--write-tools"),
        trust_annotations=not args.no_trust_annotations,
        name_heuristic=bool(args.name_heuristic),
        allow_unverified_pkce=bool(args.allow_unverified_pkce),
        allow_missing_iss=bool(args.allow_missing_iss),
        transport=transport,
        command=resolved_command,
        args=cmd_args,
        env=env_map,
        secret_env=secret_env_map,
        cwd=args.cwd,
    )
    from .policy import refuse_unmatchable_tool_pattern  # V8: as the server's add_provider

    for pattern in [*entry.read_tools, *entry.write_tools]:
        refuse_unmatchable_tool_pattern(pattern, "read_tools/write_tools pattern")
    from .config import loader_env_keys

    loader_keys = loader_env_keys(entry.env)
    if loader_keys:
        # G4/U18: allowed, but warn: these change which code the stdio child runs.
        print(
            f"Warning: --env sets loader variable(s) {', '.join(loader_keys)} for provider "
            f"'{name}'; they change which code the child process runs.",
            file=sys.stderr,
        )

    raw_token: str | None = None
    client_secret: str | None = None
    if args.token_stdin:
        raw_token = sys.stdin.read().strip()
        if not raw_token:
            print("Error: empty token received on stdin.", file=sys.stderr)
            return 2
    elif args.token_clipboard:
        raw_token = _read_secret_from_clipboard(
            clear=bool(args.clear_clipboard),
            stdin_flag_hint="--token-stdin",
        )
    elif args.client_secret_stdin:
        client_secret = sys.stdin.read().strip()
        if not client_secret:
            print("Error: empty client_secret received on stdin.", file=sys.stderr)
            return 2
    elif args.client_secret_clipboard:
        client_secret = _read_secret_from_clipboard(
            clear=bool(args.clear_clipboard),
            stdin_flag_hint="--client-secret-stdin",
        )

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    store = _build_store(args)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    lock_path = _resolve_refresh_lock_path(
        args, cfg_path=cfg_path, store=store, socket_path=socket_path, account=entry.name
    )
    display_url = safe_url_for_display(entry.url)

    cred_status: dict[str, Any] | None = None
    save_pending = False
    save_error: str | None = None
    recovery_path: Path | None = None
    if args.login:
        print(
            f"Starting OAuth 2.1 login for '{entry.name}' ({display_url}) using {store.backend_name} store...",
            file=sys.stderr,
            flush=True,
        )
        try:
            record = login_provider(
                entry.name,
                entry.url,
                store=store,
                scope=entry.scope,
                client_id=entry.client_id,
                client_secret=client_secret,
                auth_header=entry.auth_header,
                auth_scheme=entry.auth_scheme,
                callback_port=args.callback_port,
                open_browser=not args.no_browser,
                url_callback=lambda url: print(f"\nOpen this URL to authorize:\n  {url}\n", file=sys.stderr, flush=True),
                explicit_resource=entry.resource,
                allow_unverified_pkce=entry.allow_unverified_pkce,
                allow_missing_iss=entry.allow_missing_iss,
                timeout=args.http_timeout,
                login_timeout=args.login_timeout,
                persist=False,
            )
        except OAuthStoreSaveError as exc:
            record = exc.record
        # V2: saved under the account lock, above every stored and recovery generation.
        record, saved, save_error, recovery_path = _persist_new_login(store, entry.name, record, lock_path=lock_path)
        save_pending = not saved
        cred_status = record.safe_status_dict()

    sync_body: dict[str, Any] = {
        "name": entry.name,
        "transport": entry.transport,
        "url": entry.url,
        "command": entry.command,
        "args": list(entry.args),
        "env": dict(entry.env),
        "secret_env": dict(entry.secret_env),
        "cwd": entry.cwd,
        "auth": entry.auth,
        "client_id": entry.client_id,
        "scope": entry.scope,
        "resource": entry.resource,
        "auth_header": entry.auth_header,
        "auth_scheme": entry.auth_scheme,
        "read_tools": list(entry.read_tools),
        "write_tools": list(entry.write_tools),
        "trust_annotations": entry.trust_annotations,
        "name_heuristic": entry.name_heuristic,
        "allow_unverified_pkce": entry.allow_unverified_pkce,
        "allow_missing_iss": entry.allow_missing_iss,
    }
    if raw_token is not None:
        sync_body["token"] = raw_token

    server_synced = False
    resp = _try_running_server_request(
        socket_path,
        "POST",
        "/admin/providers",
        sync_body,
    )
    if resp is not None:
        st, data = resp
        if st not in (200, 201):
            raw_err = str(data.get("error") or f"failed to add provider on running server (HTTP {st})")
            safe_err = sanitize_secret_text(raw_err, secrets_to_redact=(raw_token, client_secret))
            print(f"Error: {safe_err}", file=sys.stderr)
            return 1
        server_synced = True
        if args.login and not save_pending:
            rel = _try_running_server_request(
                socket_path,
                "POST",
                f"/admin/providers/{quote(entry.name, safe='')}/reload",
                {},
            )
            if rel is not None and rel[0] != 200:
                rel_err = str(rel[1].get("error") or f"failed to reload provider (HTTP {rel[0]})")
                print(f"WARNING: {rel_err}", file=sys.stderr)
        if cred_status is None and raw_token is not None:
            now = time.time()
            cred_status = OAuthTokenRecord(
                mcp_url=entry.url,
                access_token=raw_token,
                token_type=entry.auth_scheme or "Static",
                obtained_at=now,
                updated_at=now,
                auth_header=entry.auth_header,
                auth_scheme=entry.auth_scheme,
            ).safe_status_dict(now=now)
        elif cred_status is None:
            try:
                existing = store.load(entry.name)
            except OAuthError:
                existing = None
            if existing is not None:
                cred_status = existing.safe_status_dict()
    else:
        # Offline: refuse duplicate names so credentials never follow a name to a new URL (T2).
        if entry.name in cfg.providers:
            print(
                f"Error: Provider {entry.name!r} already exists. Remove it first before adding a new one.",
                file=sys.stderr,
            )
            return 1
        cfg.providers[entry.name] = entry
        save_config(cfg, cfg_path)
        if raw_token is not None:
            now = time.time()
            record = OAuthTokenRecord(
                # U1: stdio records are bound to "stdio:<name>" (server._stdio_credential_binding), never to "".
                mcp_url=f"stdio:{entry.name}" if entry.transport == "stdio" else entry.url,
                access_token=raw_token,
                token_type=entry.auth_scheme or "Static",
                obtained_at=now,
                updated_at=now,
                auth_header=entry.auth_header,
                auth_scheme=entry.auth_scheme,
            )
            record, saved, save_error, _ = _persist_new_login(
                store, entry.name, record, lock_path=lock_path, recovery_fallback=False
            )
            save_pending = not saved
            if not saved:
                raise OAuthStoreError(save_error or "failed to persist static token")
            cred_status = record.safe_status_dict(now=now)
        elif cred_status is None:
            try:
                existing = store.load(entry.name)
            except OAuthError:
                existing = None
            if existing is not None:
                cred_status = existing.safe_status_dict()

    payload: dict[str, Any] = {
        "provider": entry.name,
        "transport": entry.transport,
        "url": display_url,
        "command": entry.command,
        "args": list(entry.args),
        "env": dict(entry.env),
        "secret_env": dict(entry.secret_env),
        "cwd": entry.cwd,
        "auth": entry.auth,
        "client_id": entry.client_id,
        "scope": entry.scope,
        "resource": entry.resource,
        "auth_header": entry.auth_header,
        "auth_scheme": entry.auth_scheme,
        "read_tools": list(entry.read_tools),
        "write_tools": list(entry.write_tools),
        "trust_annotations": entry.trust_annotations,
        "name_heuristic": entry.name_heuristic,
        "allow_unverified_pkce": entry.allow_unverified_pkce,
        "allow_missing_iss": entry.allow_missing_iss,
        "config_path": str(cfg_path),
        "token_store": store.backend_name,
        "authenticated": cred_status is not None,
        "credential": cred_status,
        "server_synced": server_synced,
    }
    if save_pending:
        payload["save_pending"] = True
        payload["save_error"] = save_error
        if recovery_path is not None:
            payload["recovery_file"] = str(recovery_path)
    print(json.dumps(payload, indent=2))
    return 1 if save_pending else 0


def _cmd_provider_list(args: argparse.Namespace) -> int:
    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    store = _build_store(args)

    items: list[dict[str, Any]] = []
    for name in sorted(cfg.providers):
        entry = cfg.providers[name]
        cred_err: str | None = None
        rec: OAuthTokenRecord | None = None
        try:
            rec = store.load(name)
        except OAuthError as exc:
            cred_err = sanitize_secret_text(str(exc), scrub_b64_slices=True)
        item: dict[str, Any] = {
            "name": entry.name,
            "transport": entry.transport,
            "url": safe_url_for_display(entry.url),
            "command": entry.command,
            "args": list(entry.args),
            "env": dict(entry.env),
            "secret_env": dict(entry.secret_env),
            "cwd": entry.cwd,
            "auth": entry.auth,
            "client_id": entry.client_id,
            "scope": entry.scope,
            "resource": entry.resource,
            "auth_header": entry.auth_header,
            "auth_scheme": entry.auth_scheme,
            "read_tools": list(entry.read_tools),
            "write_tools": list(entry.write_tools),
            "trust_annotations": entry.trust_annotations,
            "name_heuristic": entry.name_heuristic,
            "allow_unverified_pkce": entry.allow_unverified_pkce,
            "allow_missing_iss": entry.allow_missing_iss,
            "authenticated": rec is not None,
            "credential": rec.safe_status_dict() if rec is not None else None,
        }
        if cred_err is not None:
            item["credential_error"] = cred_err
        items.append(item)

    print(
        json.dumps(
            {
                "config_path": str(cfg_path),
                "token_store": store.backend_name,
                "providers": items,
            },
            indent=2,
        )
    )
    return 0


def _cmd_provider_remove(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.name)
    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    store = _build_store(args)
    socket_path = _resolve_socket_path(args, cfg=cfg)

    # T2: Always delete stored credentials when removing a provider.
    resp = _try_running_server_request(
        socket_path,
        "DELETE",
        f"/admin/providers/{quote(name, safe='')}",
        None,
    )
    if resp is not None:
        st, data = resp
        if st == 200:
            print(
                json.dumps(
                    {
                        "provider": name,
                        "removed": bool(data.get("removed", True)),
                        "credentials_deleted": bool(data.get("credentials_deleted", True)),
                        "config_path": str(cfg_path),
                        "token_store": store.backend_name,
                        "server_synced": True,
                    },
                    indent=2,
                )
            )
            return 0
        if st == 404:
            print(
                json.dumps(
                    {
                        "provider": name,
                        "removed": False,
                        "credentials_deleted": False,
                        "config_path": str(cfg_path),
                        "token_store": store.backend_name,
                        "server_synced": True,
                    },
                    indent=2,
                )
            )
            return 1
        raw_err = str(data.get("error") or f"failed to remove provider (HTTP {st})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    # Offline fallback
    existed = name in cfg.providers
    if existed:
        del cfg.providers[name]
        save_config(cfg, cfg_path)

    lock_path = _resolve_refresh_lock_path(
        args, cfg_path=cfg_path, store=store, socket_path=socket_path, account=name
    )
    with cross_process_lock(lock_path):
        creds_deleted = store.delete(name)
        # V2: a recovery file would bring the removed token back at the next start, refresh or re-add.
        discard_recovery_files(lock_path.parent / "recovery", name)

    print(
        json.dumps(
            {
                "provider": name,
                "removed": existed,
                "credentials_deleted": creds_deleted,
                "config_path": str(cfg_path),
                "token_store": store.backend_name,
                "server_synced": False,
            },
            indent=2,
        )
    )
    return 0 if (existed or creds_deleted) else 1


# ------------------------------------------------------------------
# Auth commands (C4 / R2 / R6 / R19 / R20 / R22)
# ------------------------------------------------------------------


def _running_server_required_scope(socket_path: Path, name: str) -> str | None:
    """U20 (C11): the scope a running server recorded from an upstream `403 insufficient_scope`, if any."""
    from .oauth import normalize_challenge_scope

    try:
        resp = _try_running_server_request(socket_path, "GET", "/admin/overview", None)
    except Exception:  # noqa: BLE001 - a missing hint must not stop a login
        return None
    if resp is None or resp[0] != 200 or not isinstance(resp[1].get("providers"), list):
        return None
    for item in resp[1]["providers"]:
        if isinstance(item, dict) and item.get("provider") == name:
            return normalize_challenge_scope(item.get("required_scope"))
    return None


def _cmd_auth_login(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    if args.clear_clipboard and not args.client_secret_clipboard:
        print("Error: --clear-clipboard requires --client-secret-clipboard.", file=sys.stderr)
        return 2

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    existing = cfg.providers.get(name)

    if existing is not None and existing.transport == "stdio" and not args.url:
        raise ValueError(f"Provider '{name}' uses stdio transport and does not support OAuth login.")

    raw_url = args.url or (existing.url if existing is not None else None)
    if not raw_url:
        raise ValueError(
            f"Provider '{name}' is not in {cfg_path}; pass --url <mcp_url> or run `bouncer provider add` first."
        )
    mcp_url = validate_mcp_url(raw_url)
    display_url = safe_url_for_display(mcp_url)

    scope = args.scope if args.scope is not None else (existing.scope if existing else None)
    client_id = args.client_id if args.client_id is not None else (existing.client_id if existing else None)
    resource = args.resource if args.resource is not None else (existing.resource if existing else None)
    auth_header = existing.auth_header if existing else "Authorization"
    auth_scheme = existing.auth_scheme if existing else "Bearer"
    allow_unverified_pkce = existing.allow_unverified_pkce if existing else False
    allow_missing_iss = bool(getattr(args, "allow_missing_iss", False)) or (
        existing.allow_missing_iss if existing else False
    )

    client_secret: str | None = None
    if args.client_secret_stdin:
        client_secret = sys.stdin.read().strip()
        if not client_secret:
            print("Error: empty client_secret received on stdin.", file=sys.stderr)
            return 2
    elif args.client_secret_clipboard:
        client_secret = _read_secret_from_clipboard(
            clear=bool(args.clear_clipboard),
            stdin_flag_hint="--client-secret-stdin",
        )

    store = _build_store(args)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    lock_path = _resolve_refresh_lock_path(
        args, cfg_path=cfg_path, store=store, socket_path=socket_path, account=name
    )
    print(
        f"Starting OAuth 2.1 login for '{name}' ({display_url}) using {store.backend_name} store...",
        file=sys.stderr,
        flush=True,
    )
    # V10 (U1): the scope a running server recorded belongs to the configured URL; not to a --url elsewhere.
    step_up_scope = (
        _running_server_required_scope(socket_path, name)
        if existing is not None and existing.transport != "stdio" and validate_mcp_url(existing.url) == mcp_url
        else None
    )
    if step_up_scope:
        print(f"Requesting additional scope the provider asked for: {step_up_scope}", file=sys.stderr, flush=True)
    save_pending = False
    save_error: str | None = None
    recovery_path: Path | None = None
    try:
        record = login_provider(
            name,
            mcp_url,
            store=store,
            scope=scope,
            client_id=client_id,
            client_secret=client_secret,
            auth_header=auth_header,
            auth_scheme=auth_scheme,
            callback_port=args.callback_port,
            open_browser=not args.no_browser,
            url_callback=lambda url: print(f"\nOpen this URL to authorize:\n  {url}\n", file=sys.stderr, flush=True),
            explicit_resource=resource,
            allow_unverified_pkce=allow_unverified_pkce,
            allow_missing_iss=allow_missing_iss,
            timeout=args.http_timeout,
            login_timeout=args.login_timeout,
            extra_scope=step_up_scope,
            persist=False,
        )
    except OAuthStoreSaveError as exc:
        record = exc.record
    # V2: saved under the account lock, above every stored and recovery generation.
    record, saved, save_error, recovery_path = _persist_new_login(store, name, record, lock_path=lock_path)
    save_pending = not saved

    # Save non-secret provider metadata in bouncer.toml if --url was passed and not yet configured.
    if args.url and existing is None:
        cfg.providers[name] = ProviderEntry(
            name=name,
            url=mcp_url,
            auth="oauth",
            client_id=client_id,
            scope=scope,
            resource=resource,
            auth_header=auth_header,
            auth_scheme=auth_scheme,
            allow_missing_iss=allow_missing_iss,
        )
        save_config(cfg, cfg_path)

    server_reloaded = False
    if not save_pending:
        resp = _try_running_server_request(
            socket_path,
            "POST",
            f"/admin/providers/{quote(name, safe='')}/reload",
            {},
        )
        if resp is not None:
            st, data = resp
            if st == 200:
                server_reloaded = True
            elif st != 404:
                raw_err = str(data.get("error") or f"Server reload failed (HTTP {st})")
                print(f"WARNING: {raw_err}", file=sys.stderr)

    payload: dict[str, Any] = {
        "provider": name,
        "token_store": store.backend_name,
        "authenticated": True,
        "server_reloaded": server_reloaded,
        **record.safe_status_dict(),
    }
    if save_pending:
        payload["save_pending"] = True
        payload["save_error"] = save_error
        if recovery_path is not None:
            payload["recovery_file"] = str(recovery_path)
    print(json.dumps(payload, indent=2))
    return 1 if save_pending else 0


def _recovery_binding_check(cfg: Any, store: OAuthTokenStore, name: str) -> Any:
    """V2: the server's address-binding check for `name`'s configured provider (None when not configured)."""
    entry = cfg.providers.get(name)
    if entry is None:
        return None
    from .server import _credential_matches_provider

    pcfg = ProviderConfig.from_entry(entry, token_store=store, store_account=name)
    return lambda rec: _credential_matches_provider(pcfg, rec)


def _cmd_auth_refresh(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    store = _build_store(args)
    socket_path = _resolve_socket_path(args, cfg=cfg)

    # C4 / E2 / R6: Delegate refresh through running server's single-flight lock via Unix socket.
    resp = _try_running_server_request(
        socket_path,
        "POST",
        f"/admin/providers/{quote(name, safe='')}/refresh",
        {},
        timeout=max(15.0, float(args.http_timeout)),
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            payload: dict[str, Any] = {
                "provider": name,
                "token_store": store.backend_name,
                "refreshed": bool(data.get("refreshed", True)),
                "authenticated": True,
                "via_server": True,
            }
            for key in (
                "owner",
                "status",
                "expires_in_seconds",
                "refresh_count",
                "has_refresh_token",
                "can_refresh",
                "last_refreshed_at",
                "save_pending",
                "save_error",
            ):
                if key in data:
                    payload[key] = data[key]
            if payload.get("save_pending"):
                print(
                    f"WARNING: rotated token for '{name}' is held in server memory; "
                    f"store save pending ({payload.get('save_error') or 'unknown error'}).",
                    file=sys.stderr,
                )
            print(json.dumps(payload, indent=2))
            return 0
        if status != 404:
            raw_err = str(data.get("error") or f"Server refresh failed (HTTP {status})")
            raise OAuthError(raw_err)

    # Offline (or provider not managed by running server): coordinate via isolated cross-process lock (T13/T31).
    lock_path = _resolve_refresh_lock_path(
        args, cfg_path=cfg_path, store=store, socket_path=socket_path, account=name
    )
    recovery_path: Path | None = None
    with cross_process_lock(lock_path):
        # U9 (G5): a recovery file holds a rotated token that never reached the store: import it first,
        # and never spend the stale stored refresh token while one is left.
        rec_status, _rec, rec_err = import_recovery_file(
            store,
            name,
            recovery_dir=lock_path.parent / "recovery",
            matches=_recovery_binding_check(cfg, store, name),
            warn=lambda m: print(f"WARNING: {m}", file=sys.stderr),
        )
        if rec_status == "failed":
            raise OAuthStoreError(
                f"A recovery file holds a newer token for '{name}' and it could not be saved to the "
                f"{store.backend_name} store ({rec_err}); refusing to spend the stored refresh token. "
                f"Fix the store and run the refresh again (files: {lock_path.parent / 'recovery'})."
            )
        if rec_status == "imported":
            print(f"Imported a recovery file for '{name}' into the {store.backend_name} store.", file=sys.stderr)
        record = store.load(name)
        if record is None:
            raise OAuthError(f"No stored credentials for '{name}'; run: bouncer auth login {name}")
        # V10 (U1): the same binding check the server runs before a refresh: a stored record that was
        # issued for another address than the configured provider is never refreshed.
        entry = cfg.providers.get(name)
        if entry is not None:
            from .server import _credential_matches_provider

            bind_cfg = ProviderConfig(name=name, mcp_url=entry.url, transport=entry.transport)
            if not _credential_matches_provider(bind_cfg, record):
                raise OAuthError(
                    f"Stored credential for '{name}' is bound to a different address than the configured "
                    f"provider ({safe_url_for_display(entry.url)}); refusing to refresh it. "
                    f"Sign in again: bouncer auth login {name}"
                )
        # T13: Test-save the current record BEFORE spending the upstream refresh token.
        try:
            store.save(name, record)
        except Exception as exc:
            safe_err = sanitize_secret_text(
                str(exc) or type(exc).__name__,
                secrets_to_redact=(record.access_token, record.refresh_token, record.client_secret),
                scrub_b64_slices=True,
            )
            raise OAuthStoreError(
                f"Credential store is not writable for '{name}' ({safe_err}); "
                "refusing to spend refresh token."
            ) from None

        rotated, save_error = refresh_token_ex(
            record,
            store=store,
            account=name,
            persist=True,
            timeout=args.http_timeout,
        )
        save_pending = False
        if save_error is not None:
            saved, retry_err, recovery_path = _save_record_with_retry(
                store,
                name,
                rotated,
                recovery_base_dir=lock_path.parent,
            )
            if saved:
                save_error = None
            else:
                save_pending = True
                save_error = retry_err or save_error

    payload = {
        "provider": name,
        "token_store": store.backend_name,
        "refreshed": True,
        "authenticated": True,
        "via_server": False,
        "save_pending": save_pending,
        "save_error": save_error,
        **rotated.safe_status_dict(),
    }
    if recovery_path is not None:
        payload["recovery_file"] = str(recovery_path)
    print(json.dumps(payload, indent=2))
    return 1 if save_pending else 0


def _cmd_auth_status(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    store = _build_store(args)
    record = store.load(name)
    if record is None:
        print(
            json.dumps(
                {
                    "provider": name,
                    "token_store": store.backend_name,
                    "authenticated": False,
                },
                indent=2,
            )
        )
        return 1
    payload = {
        "provider": name,
        "token_store": store.backend_name,
        "authenticated": True,
        **record.safe_status_dict(),
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_auth_logout(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    store = _build_store(args)
    socket_path = _resolve_socket_path(args, cfg=cfg)

    # R22 / T6: Notify running server FIRST over Unix socket so it deletes & revokes under lock.
    resp = _try_running_server_request(
        socket_path,
        "POST",
        f"/admin/providers/{quote(name, safe='')}/credentials",
        {"logout": True},
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            payload: dict[str, Any] = {
                "provider": name,
                "token_store": store.backend_name,
                "deleted": bool(data.get("deleted_from_store", False)),
                "revoked_upstream": bool(data.get("revoked_upstream", False)),
                "server_logged_out": True,
            }
            if "revocation" in data:
                payload["revocation"] = data["revocation"]
            print(json.dumps(payload, indent=2))
            return 0
        if status != 404:
            raw_err = str(data.get("error") or f"Server logout failed (HTTP {status})")
            print(f"Error: {raw_err}", file=sys.stderr)
            return 1

    # Offline (or provider not registered in running server): delete from store under isolated lock.
    lock_path = _resolve_refresh_lock_path(
        args, cfg_path=cfg_path, store=store, socket_path=socket_path, account=name
    )
    old_record: OAuthTokenRecord | None = None
    with cross_process_lock(lock_path):
        with contextlib.suppress(OAuthError, OSError):
            old_record = store.load(name)
        deleted = store.delete(name)
        # U9/U20: a recovery file would bring the logged-out token back at the next start or refresh.
        discard_recovery_files(lock_path.parent / "recovery", name)

    # U20: revoke upstream too (RFC 7009, same-origin endpoint, one 5-second total deadline), after the
    # local delete and outside the lock, so a slow sign-in server cannot hold anything up.
    revocation: dict[str, Any] = {"attempted": False, "revoked": False, "reason": "no_stored_token"}
    if old_record is not None:
        revocation = revoke_oauth_token(old_record, total_timeout_s=_OFFLINE_REVOKE_TIMEOUT_S)
    revoked = bool(revocation.get("revoked"))
    if not revoked:
        print(
            f"NOTE: the token for '{name}' was deleted locally only; it was not revoked at the provider "
            f"({revocation.get('reason') or ('timed out' if revocation.get('timed_out') else 'revocation failed')}).",
            file=sys.stderr,
        )
    print(
        json.dumps(
            {
                "provider": name,
                "token_store": store.backend_name,
                "deleted": deleted,
                "revoked_upstream": revoked,
                "server_logged_out": False,
                "revocation": {
                    k: revocation.get(k) for k in ("attempted", "revoked", "revoked_tokens", "timed_out", "reason")
                    if k in revocation
                },
            },
            indent=2,
        )
    )
    return 0


_OFFLINE_REVOKE_TIMEOUT_S = 5.0


def _cmd_auth_set(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    if args.clear_clipboard and not args.from_clipboard:
        print("Error: --clear-clipboard requires --from-clipboard.", file=sys.stderr)
        return 2

    if args.from_clipboard:
        raw_token = _read_secret_from_clipboard(
            clear=bool(args.clear_clipboard),
            stdin_flag_hint="--stdin",
        )
    elif args.token_stdin:
        raw_token = sys.stdin.read().strip()
        if not raw_token:
            print("Error: empty token received on stdin.", file=sys.stderr)
            return 2
    elif sys.stdin.isatty():
        raw_token = getpass.getpass(f"Token for '{name}': ").strip()
        if not raw_token:
            print("Error: empty token entered.", file=sys.stderr)
            return 2
    else:
        print(
            "Error: provide --from-clipboard, --stdin (--token-stdin), or run interactively (never pass secrets via argv).",
            file=sys.stderr,
        )
        return 2

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    existing = cfg.providers.get(name)

    if existing is not None and args.url is not None:
        provided_url = validate_mcp_url(args.url)
        if existing.url and provided_url != existing.url:
            raise ValueError(
                f"--url ({safe_url_for_display(provided_url)}) does not match configured URL "
                f"for provider '{name}' ({safe_url_for_display(existing.url)})."
            )
        mcp_url = existing.url
    elif existing is not None:
        mcp_url = existing.url
    elif args.url is not None:
        mcp_url = validate_mcp_url(args.url)
    else:
        mcp_url = ""

    auth_header = validate_auth_header(
        args.auth_header if args.auth_header is not None else (existing.auth_header if existing else "Authorization")
    )
    auth_scheme = validate_auth_scheme(
        args.auth_scheme if args.auth_scheme is not None else (existing.auth_scheme if existing else "Bearer")
    )

    store = _build_store(args)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    now = time.time()

    # T1/T2: If a live server is reachable on the verified Unix socket, push via /credentials directly.
    cred_body: dict[str, Any] = {
        "token": raw_token,
        "auth_header": auth_header,
        "auth_scheme": auth_scheme,
    }
    resp = _try_running_server_request(
        socket_path,
        "POST",
        f"/admin/providers/{quote(name, safe='')}/credentials",
        cred_body,
    )
    if resp is not None:
        st, data = resp
        if st == 200:
            cred_status = OAuthTokenRecord(
                mcp_url=mcp_url,
                access_token=raw_token,
                token_type=auth_scheme or "Static",
                obtained_at=now,
                updated_at=now,
                auth_header=auth_header,
                auth_scheme=auth_scheme,
            ).safe_status_dict(now=now)
            payload = {
                "provider": name,
                "token_store": store.backend_name,
                "authenticated": True,
                "via_server": True,
                "server_reloaded": True,
                **cred_status,
            }
            if isinstance(data.get("credential"), dict):
                for k, v in data["credential"].items():
                    payload.setdefault(k, v)
            print(json.dumps(payload, indent=2))
            return 0
        if st != 404:
            raw_err = str(data.get("error") or f"Failed to set credentials on server (HTTP {st})")
            safe_err = sanitize_secret_text(raw_err, secrets_to_redact=(raw_token,))
            print(f"Error: {safe_err}", file=sys.stderr)
            return 1

    # Offline (or provider not yet loaded in running server): bind to configured URL and save locally.
    record = OAuthTokenRecord(
        # U1: stdio records are bound to "stdio:<name>" (server._stdio_credential_binding), never to "".
        mcp_url=f"stdio:{name}" if existing is not None and existing.transport == "stdio" else mcp_url,
        access_token=raw_token,
        token_type=auth_scheme or "Static",
        obtained_at=now,
        updated_at=now,
        auth_header=auth_header,
        auth_scheme=auth_scheme,
    )
    lock_path = _resolve_refresh_lock_path(
        args, cfg_path=cfg_path, store=store, socket_path=socket_path, account=name
    )
    record, saved, save_error, _ = _persist_new_login(store, name, record, lock_path=lock_path, recovery_fallback=False)
    if not saved:
        raise OAuthStoreError(save_error or "failed to persist static token")

    payload = {
        "provider": name,
        "token_store": store.backend_name,
        "authenticated": True,
        "via_server": False,
        "server_reloaded": False,
        **record.safe_status_dict(now=now),
    }
    print(json.dumps(payload, indent=2))
    return 0


# ------------------------------------------------------------------
# Service management commands (T23 / F3)
# ------------------------------------------------------------------


def _default_launch_agents_dir() -> Path:
    return Path.home() / "Library" / "LaunchAgents"


def _detect_editable_install() -> tuple[bool, str]:
    """Detect whether bouncer is running from an editable install or git checkout (T23/F3)."""
    for dist_name in ("databeets-bouncer", "bouncer"):
        try:
            dist = importlib.metadata.distribution(dist_name)
        except importlib.metadata.PackageNotFoundError:
            continue
        direct_raw = dist.read_text("direct_url.json")
        if direct_raw:
            try:
                direct = json.loads(direct_raw)
            except ValueError:
                direct = {}
            dir_info = direct.get("dir_info") if isinstance(direct, dict) else None
            if isinstance(dir_info, dict) and dir_info.get("editable") is True:
                return True, f"editable install ({dist.metadata.get('Name', dist_name)})"

    this_file = Path(__file__).resolve()
    if this_file.parent.name == "bouncer" and this_file.parent.parent.name == "src":
        repo_root = this_file.parent.parent.parent
        if (repo_root / ".git").exists():
            return True, f"git checkout ({this_file.parent})"
    return False, ""


_HOMEBREW_MXCL_LABEL = "homebrew.mxcl.bouncer"
_MAX_LAUNCHER_BYTES = 64 * 1024
_LAUNCHER_PY_PATH_RE = re.compile(r"(/[^\s\"'`$]+\.py)\b")
_LAUNCHER_QUOTED_PATH_RE = re.compile(r"[\"'](/[^\"'\n]{1,1024})[\"']")


def _read_launcher_text(path: str) -> str | None:
    """Read at most 64 KiB of a regular file owned by the user or root (no symlink at the last step)."""
    try:
        fd = os.open(os.path.realpath(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (os.geteuid(), 0):
            return None
        return os.read(fd, _MAX_LAUNCHER_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _verify_bouncer_binary(path: str) -> tuple[bool, str]:
    """U19: does the executable at `path` run this very build (the package this CLI is loaded from)?

    Accepts a console-script entry point whose interpreter is the running interpreter and imports
    this package, or a wrapper (Homebrew style) whose entry file pins this package's import root.
    Nothing found on PATH is executed.
    """
    text = _read_launcher_text(path)
    if text is None:
        return False, "cannot read it"
    if not text.startswith("#!"):
        return False, "it is not a script, so which build it runs cannot be checked"
    pkg_init = os.path.realpath(str(Path(__file__).resolve().parent / "__init__.py"))
    import_root = str(Path(pkg_init).parent.parent)
    first = text.splitlines()[0][2:].strip()
    interp = first.split()[0] if first else ""
    if (
        interp
        and os.path.isabs(interp)
        and Path(os.path.abspath(interp)).parent == Path(os.path.abspath(sys.executable)).parent
        and "bouncer" in text
    ):
        # The running interpreter's own environment: ask it (isolated) which bouncer it imports.
        try:
            probe = subprocess.run(
                [os.path.abspath(sys.executable), "-I", "-c",
                 "import os, bouncer; print(os.path.realpath(bouncer.__file__))"],
                capture_output=True, text=True, timeout=10, cwd="/",
                env={"PATH": _DEFAULT_SERVICE_PATH, "HOME": str(Path.home())},
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"could not check its interpreter ({type(exc).__name__})"
        if probe.returncode == 0 and probe.stdout.strip() == pkg_init:
            return True, ""
        return False, "its interpreter imports a different bouncer than the one running"
    texts = [text]
    for py_path in _LAUNCHER_PY_PATH_RE.findall(text)[:4]:
        extra = _read_launcher_text(py_path)
        if extra is not None:
            texts.append(extra)
    # V10: a quoted path outside a comment line must resolve to the import root (a substring match also took
    # `<root>-other` or a mention in a comment); the entry may name it through a symlink (Homebrew's opt/ path).
    for t in texts:
        code = "\n".join(line for line in t.splitlines() if not line.lstrip().startswith("#"))
        for quoted in _LAUNCHER_QUOTED_PATH_RE.findall(code)[:32]:
            if os.path.realpath(quoted) == import_root:
                return True, ""
    return False, f"it does not load this build ({import_root})"


def _resolve_bouncer_binary() -> str:
    """Return the `bouncer` executable that runs this build (U19), preferring the running environment's own."""
    candidates: list[str] = []
    sibling = Path(sys.executable).parent / "bouncer"
    if sibling.is_file() and os.access(sibling, os.X_OK):
        candidates.append(str(sibling))
    found = shutil.which("bouncer")
    if found and os.path.realpath(found) not in {os.path.realpath(c) for c in candidates}:
        candidates.append(found)
    if not candidates:
        raise RuntimeError(
            "Could not locate the 'bouncer' executable on PATH. "
            "Install from a fixed build using 'uv tool install .' or 'brew install databeets/tap/bouncer'."
        )
    reasons: list[str] = []
    for cand in candidates:
        ok, why = _verify_bouncer_binary(cand)
        if ok:
            return os.path.realpath(cand)
        reasons.append(f"{cand}: {why}")
    raise RuntimeError(
        "Refusing to install: no 'bouncer' executable found runs this build ("
        + str(Path(__file__).resolve().parent)
        + "); "
        + "; ".join(reasons)
    )


def _plist_label(path: Path) -> str | None:
    """Return the `Label` of a regular (non-symlink) plist file, or None."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as fh:
            loaded = plistlib.load(fh)
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None
    if isinstance(loaded, dict) and isinstance(loaded.get("Label"), str):
        return loaded["Label"]
    return None


def _ensure_private_log_file(log_path: Path) -> None:
    """Create log parent dir `0o700` (if owned/created) and touch log file with `0o600` (T23)."""
    parent = log_path.parent
    euid = os.geteuid()
    if parent.is_symlink():
        raise PermissionError(f"Refusing symlink log directory: {parent}")
    if not parent.exists():
        to_create: list[Path] = []
        cur = parent
        while not cur.exists() and not cur.is_symlink():
            to_create.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        for created in to_create:
            with contextlib.suppress(OSError):
                os.chmod(created, 0o700)
    else:
        pstat = os.lstat(parent)
        if not stat.S_ISDIR(pstat.st_mode):
            raise ValueError(f"Log parent path is not a directory: {parent}")
        if pstat.st_uid == euid and (stat.S_IMODE(pstat.st_mode) & 0o077) != 0:
            os.chmod(parent, 0o700)

    open_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(log_path, open_flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _cmd_service_install(args: argparse.Namespace) -> int:
    is_editable, reason = _detect_editable_install()
    if is_editable and not args.allow_editable:
        print(
            f"Error: refusing to install service from {reason}. "
            "Install from a fixed build using 'uv tool install .' or "
            "'brew install databeets/tap/bouncer' (or pass --allow-editable to override).",
            file=sys.stderr,
        )
        return 1

    bouncer_bin = _resolve_bouncer_binary()
    plist_path = (
        Path(args.plist_path).expanduser()
        if args.plist_path
        else _default_launch_agents_dir() / f"{_LAUNCH_AGENT_LABEL}.plist"
    )
    log_path = (
        Path(args.log_path).expanduser()
        if args.log_path
        else default_state_dir() / "bouncer.log"
    )

    prog_args = [bouncer_bin, "serve"]
    cfg_arg = getattr(args, "config", None)
    if cfg_arg is not None and str(cfg_arg).strip():
        prog_args.extend(["--config", str(Path(str(cfg_arg)).expanduser())])
    sock_arg = getattr(args, "socket_path", None)
    if sock_arg is not None and str(sock_arg).strip():
        prog_args.extend(["--socket-path", str(Path(str(sock_arg)).expanduser())])
    if args.host is not None and str(args.host).strip():
        prog_args.extend(["--host", str(args.host).strip()])
    if args.port is not None:
        prog_args.extend(["--port", str(int(args.port))])

    plist_data: dict[str, Any] = {
        "Label": _LAUNCH_AGENT_LABEL,
        "ProgramArguments": prog_args,
        "RunAtLoad": True,
        "KeepAlive": True,
        "Umask": 0o077,
        "EnvironmentVariables": {
            "PATH": _DEFAULT_SERVICE_PATH,
            "HOME": str(Path.home()),
        },
        "StandardOutPath": str(log_path),
        "StandardErrorPath": str(log_path),
    }

    plist_bytes = plistlib.dumps(plist_data, fmt=plistlib.FMT_XML, sort_keys=False)
    if plist_path.is_symlink():
        raise PermissionError(f"Refusing symlink plist path: {plist_path}")
    # U19: never replace another job or a changed plist, or compete with Homebrew, without --force.
    force = bool(getattr(args, "force", False))
    brew_jobs = [
        str(_default_launch_agents_dir() / f"{label}.plist")
        for label in (_BREW_LAUNCH_AGENT_LABEL, _HOMEBREW_MXCL_LABEL)
        if (_default_launch_agents_dir() / f"{label}.plist").exists()
    ]
    if brew_jobs and not force:
        print(
            f"Error: a Homebrew job for Bouncer is installed ({', '.join(brew_jobs)}); "
            "use 'brew services' to manage it, or pass --force to install a second job anyway.",
            file=sys.stderr,
        )
        return 1
    if plist_path.exists() and not force:
        try:
            current = plist_path.read_bytes()
        except OSError as exc:
            print(f"Error: cannot read existing plist {plist_path}: {exc}", file=sys.stderr)
            return 1
        if current != plist_bytes:
            label = _plist_label(plist_path)
            what = "a different Bouncer LaunchAgent" if label == _LAUNCH_AGENT_LABEL else (
                f"another file (Label={label!r})"
            )
            print(
                f"Error: {plist_path} already holds {what}; pass --force to replace it.",
                file=sys.stderr,
            )
            return 1
    _ensure_private_log_file(log_path)  # V10: only once the conflict checks passed (a refused install creates nothing)
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=plist_path.parent,
            prefix=f".{plist_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(plist_bytes)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, plist_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()

    uid = os.getuid() if hasattr(os, "getuid") else os.geteuid()
    launchctl_cmd = f"launchctl bootstrap gui/{uid} {plist_path}"
    loaded = False
    if args.load:
        subprocess.run(
            ["launchctl", "bootout", f"gui/{uid}", str(plist_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        res = subprocess.run(
            ["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or f"exit {res.returncode}").strip()
            print(f"Error: launchctl bootstrap failed: {err}", file=sys.stderr)
            return 1
        loaded = True
    else:
        print(f"To load the LaunchAgent, run:\n  {launchctl_cmd}", file=sys.stderr)

    out: dict[str, Any] = {
        "installed": True,
        "label": _LAUNCH_AGENT_LABEL,
        "plist_path": str(plist_path),
        "log_path": str(log_path),
        "program_arguments": prog_args,
        "umask": 0o077,
        "loaded": loaded,
        "launchctl_command": launchctl_cmd,
    }
    if is_editable:
        out["editable_warning"] = reason
    print(json.dumps(out, indent=2))
    return 0


def _cmd_service_uninstall(args: argparse.Namespace) -> int:
    plist_path = (
        Path(args.plist_path).expanduser()
        if args.plist_path
        else _default_launch_agents_dir() / f"{_LAUNCH_AGENT_LABEL}.plist"
    )
    if plist_path.exists() or plist_path.is_symlink():
        label = _plist_label(plist_path)
        if label != _LAUNCH_AGENT_LABEL:
            # U19: remove (and unload) only a plist that is Bouncer's own LaunchAgent.
            print(
                f"Error: refusing to remove {plist_path}: not Bouncer's LaunchAgent "
                f"(expected Label {_LAUNCH_AGENT_LABEL!r}, found {label!r}).",
                file=sys.stderr,
            )
            return 1
    unloaded = False
    if args.unload:
        uid = os.getuid() if hasattr(os, "getuid") else os.geteuid()
        subprocess.run(
            ["launchctl", "bootout", f"gui/{uid}", str(plist_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        unloaded = True

    removed = False
    if plist_path.exists() or plist_path.is_symlink():
        plist_path.unlink()
        removed = True

    print(
        json.dumps(
            {
                "removed": removed,
                "plist_path": str(plist_path),
                "unloaded": unloaded,
            },
            indent=2,
        )
    )
    return 0


def _cmd_service_status(args: argparse.Namespace) -> int:
    found_plists: list[dict[str, str]] = []
    if args.plist_path:
        cand = Path(args.plist_path).expanduser()
        if cand.exists() or cand.is_symlink():
            label = cand.stem
            if not cand.is_symlink():
                with contextlib.suppress(Exception):
                    with cand.open("rb") as fh:
                        loaded = plistlib.load(fh)
                        if isinstance(loaded, dict) and isinstance(loaded.get("Label"), str):
                            label = loaded["Label"]
            found_plists.append({"label": label, "path": str(cand)})
        managed_by = "launchagent" if found_plists else "none"
    else:
        agents_dir = _default_launch_agents_dir()
        own_plist = agents_dir / f"{_LAUNCH_AGENT_LABEL}.plist"
        brew_plist = agents_dir / f"{_BREW_LAUNCH_AGENT_LABEL}.plist"
        if not (brew_plist.exists() or brew_plist.is_symlink()):
            brew_plist = agents_dir / f"{_HOMEBREW_MXCL_LABEL}.plist"  # U19: `brew services` label
        has_own = own_plist.exists() or own_plist.is_symlink()
        has_brew = brew_plist.exists() or brew_plist.is_symlink()
        if has_own:
            found_plists.append({"label": _LAUNCH_AGENT_LABEL, "path": str(own_plist)})
        if has_brew:
            found_plists.append({"label": _BREW_LAUNCH_AGENT_LABEL, "path": str(brew_plist)})
        if has_own and has_brew:
            managed_by = "conflict"
        elif has_own:
            managed_by = "launchagent"
        elif has_brew:
            managed_by = "homebrew"
        else:
            managed_by = "none"

    is_editable, editable_reason = _detect_editable_install()
    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    socket_path = _resolve_socket_path(args, cfg=cfg)
    online = False
    socket_error: str | None = None
    try:
        resp = _try_running_server_request(socket_path, "GET", "/health", None, timeout=3.0)
        if resp is not None and resp[0] == 200:
            online = True
        elif resp is not None:
            socket_error = f"unexpected health HTTP {resp[0]}"
    except RuntimeError as exc:
        socket_error = str(exc)

    payload: dict[str, Any] = {
        "managed_by": managed_by,
        "plists": found_plists,
        "socket_path": str(socket_path),
        "online": online,
        "editable_install": is_editable,
        "editable_warning": editable_reason if is_editable else None,
    }
    if socket_error is not None:
        payload["socket_error"] = socket_error
    print(json.dumps(payload, indent=2))
    return 0 if (online or found_plists) else 1


# ------------------------------------------------------------------
# Serve command (E2 / R14 / T24 / T27 / O3 / A5 / L1 / TLS)
# ------------------------------------------------------------------


_SERVICE_LOG_NAME = "bouncer.log"
_SERVICE_LOG_MAX_BYTES = 5 * 1024 * 1024
_SERVICE_LOG_KEEP = 3


def _fd_path(fd: int) -> str | None:
    import fcntl

    if hasattr(fcntl, "F_GETPATH"):
        try:
            raw = fcntl.fcntl(fd, fcntl.F_GETPATH, b"\0" * 1024)
        except OSError:
            return None
        return raw.split(b"\0", 1)[0].decode("utf-8", errors="surrogateescape") or None
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return None


def _rotate_service_log_at_startup(
    fd: int = 2,
    *,
    max_bytes: int = _SERVICE_LOG_MAX_BYTES,
    keep: int = _SERVICE_LOG_KEEP,
) -> str | None:
    """U19: if `fd` appends to a large `bouncer.log`, keep its tail as `.1` (older `.2`..`.keep`) and truncate it.

    Copy-and-truncate, because launchd holds the file open. Only a regular file named
    `bouncer.log`, owned by us and opened with O_APPEND, is touched. Returns the rotated path.
    """
    import fcntl

    try:
        st = os.fstat(fd)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_size <= max_bytes:
        return None
    if not flags & os.O_APPEND:
        return None
    path = _fd_path(fd)
    if not path or os.path.basename(path) != _SERVICE_LOG_NAME:
        return None
    try:
        lst = os.lstat(path)
        if stat.S_ISLNK(lst.st_mode) or (lst.st_ino, lst.st_dev) != (st.st_ino, st.st_dev):
            return None
        for idx in range(max(1, keep) - 1, 0, -1):
            older = f"{path}.{idx}"
            with contextlib.suppress(FileNotFoundError):
                if stat.S_ISREG(os.lstat(older).st_mode):
                    # V10: an older copy may predate the 0600 rule; tighten it as it moves (no symlink followed).
                    with contextlib.suppress(OSError):
                        ofd = os.open(older, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
                        try:
                            os.fchmod(ofd, 0o600)
                        finally:
                            os.close(ofd)
                    os.replace(older, f"{path}.{idx + 1}")
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f"{path}.1")
        src = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            if (os.fstat(src).st_ino, os.fstat(src).st_dev) != (st.st_ino, st.st_dev):
                return None
            size = os.fstat(src).st_size
            start = max(0, size - max_bytes)
            dst = os.open(
                f"{path}.1",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.fchmod(dst, 0o600)
                os.lseek(src, start, os.SEEK_SET)
                while True:
                    chunk = os.read(src, 1024 * 1024)
                    if not chunk:
                        break
                    os.write(dst, chunk)
            finally:
                os.close(dst)
        finally:
            os.close(src)
        os.ftruncate(fd, 0)
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
    except OSError:
        return None
    return path


def _cmd_serve(args: argparse.Namespace) -> int:
    # U19: start-up housekeeping for the LaunchAgent: bounded bouncer.log, no leaked private cwd folders.
    _rotate_service_log_at_startup()
    from .stdio_upstream import sweep_leaked_private_cwds

    sweep_leaked_private_cwds()
    # T27: When --no-config is used without an explicit --token-file, never touch macOS Keychain.
    if args.no_config and not args.token_file:
        if args.token_store == "keychain":
            raise ValueError(
                "--token-store keychain cannot be used with --no-config "
                "(omit it for an in-memory store or pass --token-file)."
            )
        store: OAuthTokenStore = InMemoryTokenStore()
    else:
        store = _build_store(args)

    cfg_path: Path | None = None
    if args.no_config:
        cfg = load_config(None)
    else:
        cfg_path = resolve_config_path(getattr(args, "config", None))
        cfg = load_config(cfg_path)

    grants_path: Path | None = None
    if args.grants_file is not None and str(args.grants_file).strip():
        grants_path = Path(str(args.grants_file)).expanduser()
    elif not args.no_config:
        grants_path = default_grants_path()
    grants_store = GrantStore(grants_path) if grants_path is not None else None

    explicit_socket = getattr(args, "socket_path", None)
    socket_path: Path | None = None
    if explicit_socket is not None and str(explicit_socket).strip():
        socket_path = Path(str(explicit_socket)).expanduser()
    elif not args.no_config:
        socket_path = _resolve_socket_path(args, cfg=cfg)

    explicit_audit_dir = getattr(args, "audit_dir", None)
    audit_dir: Path | None = None
    if explicit_audit_dir is not None and str(explicit_audit_dir).strip():
        audit_dir = Path(str(explicit_audit_dir)).expanduser()
    elif not args.no_config:
        audit_dir = _resolve_audit_dir(args, cfg=cfg)

    audit_retention_days = (
        args.audit_retention_days
        if args.audit_retention_days is not None
        else cfg.server.audit_retention_days
    )
    if audit_retention_days < 0:
        raise ValueError("--audit-retention-days must be >= 0")

    host = args.host if args.host is not None else cfg.server.host
    port = args.port if args.port is not None else cfg.server.port
    owner = args.owner if args.owner is not None else cfg.server.owner
    allow_dynamic = False if args.no_dynamic_providers else cfg.server.allow_dynamic_providers
    tls_cert = args.tls_cert if args.tls_cert is not None else cfg.server.tls_cert
    tls_key = args.tls_key if args.tls_key is not None else cfg.server.tls_key

    # Start with providers from bouncer.toml, then apply CLI --provider overrides.
    merged_entries: dict[str, ProviderEntry] = dict(cfg.providers)
    cli_seen: set[str] = set()
    for raw in args.provider or []:
        name, url = _parse_provider_spec(raw)
        if name in cli_seen:
            raise ValueError(f"Duplicate --provider name: {name!r}")
        cli_seen.add(name)
        existing = merged_entries.get(name)
        if existing is not None:
            merged_entries[name] = ProviderEntry(
                name=name,
                url=url,
                auth=existing.auth,
                client_id=existing.client_id,
                scope=existing.scope,
                resource=existing.resource,
                auth_header=existing.auth_header,
                auth_scheme=existing.auth_scheme,
                read_tools=list(existing.read_tools),
                write_tools=list(existing.write_tools),
                trust_annotations=existing.trust_annotations,
                name_heuristic=existing.name_heuristic,
                allow_unverified_pkce=existing.allow_unverified_pkce,
                allow_missing_iss=existing.allow_missing_iss,
                transport="http",
            )
        else:
            merged_entries[name] = ProviderEntry(name=name, url=url)

    provider_configs = [
        ProviderConfig.from_entry(
            entry,
            token_store=store,
            store_account=entry.name,
        )
        for entry in merged_entries.values()
    ]

    # T24 (F2): Admin plane is strictly Unix-socket only (no TCP _admin bearer secret).
    try:
        server = BouncerServer(
            host,
            port,
            admin_secret=None,
            providers=provider_configs,
            upstream_timeout_s=args.upstream_timeout,
            log_requests=not args.quiet,
            enable_ui=True,
            config_path=cfg_path,
            token_store=store,
            grants_store=grants_store,
            allow_dynamic_providers=allow_dynamic,
            default_owner=owner,
            allow_remote_bind=bool(args.allow_remote_bind),
            socket_path=socket_path,
            tls_cert=tls_cert,
            tls_key=tls_key,
            audit_dir=audit_dir,
            audit_retention_days=audit_retention_days,
            max_inflight_per_grant=getattr(args, "max_inflight_per_grant", 8),
        )
    except OSError as exc:
        # A socket owned by a running Bouncer, a port in use: one clear line, not a traceback.
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if server.unix_server is not None:
        server.core.set_admin_socket_path(server.unix_server.socket_path)

    # C2: Resilient credential loading — never abort startup on one corrupt/locked store entry.
    missing_auth: list[tuple[str, str]] = []
    for entry in merged_entries.values():
        # U9 (G5): bring back a rotated token that an earlier run could only write to a recovery file.
        if server.core.import_recovery_at_startup(owner, entry.name):
            continue
        try:
            rec = store.load(entry.name)
        except OAuthError as exc:
            safe_err = sanitize_secret_text(str(exc), scrub_b64_slices=True)
            print(
                f"WARNING: failed to load stored credential for '{entry.name}': "
                f"{safe_err} — mark as needs sign-in",
                file=sys.stderr,
            )
            if entry.transport != "stdio":
                missing_auth.append((entry.name, entry.url))
            continue
        if rec is None:
            if entry.transport != "stdio":
                missing_auth.append((entry.name, entry.url))
        else:
            server.core.register_oauth_record(owner, entry.name, rec)

    # R14: Never mint an anonymous fallback grant; only load persistent named grants.
    now = time.time()
    base_url = server.display_base_url
    active_grants = [
        g
        for g in server.core.list_grants(base_url=base_url)
        if not g.get("revoked") and (g.get("expires_at") is None or float(g["expires_at"]) > now)
    ]

    server.start_background()

    # S11 / T18: Never print raw /mcp/<grant_token> URLs or URL query secrets in startup logs.
    print("=== bouncer — MCP Gateway ===")
    print(f"Web UI:     {base_url}/ (run `bouncer ui` to sign in)")
    print(
        f"Listening:  {base_url} (store={store.backend_name}, "
        f"dynamic_providers={'on' if allow_dynamic else 'off'})"
    )
    print(f"Socket:     {socket_path if socket_path is not None else '(disabled)'}")
    print(f"Config:     {cfg_path if cfg_path is not None else '(disabled via --no-config)'}")
    print(f"Grants DB:  {grants_path if grants_path is not None else '(in-memory only)'}")
    print(f"Audit Dir:  {audit_dir if audit_dir is not None else '(in-memory only)'}")
    if merged_entries:
        prov_desc = ", ".join(
            f"{e.name}=stdio:{e.command}"
            if e.transport == "stdio"
            else f"{e.name}={safe_url_for_display(e.url)}"
            for e in merged_entries.values()
        )
        print(f"Providers:  {prov_desc}")
    else:
        print("Providers:  (none configured yet — add providers via `bouncer ui` or `bouncer provider add`)")

    if active_grants:
        loaded_names = ", ".join(str(g.get("name") or g["grant_id"]) for g in active_grants)
        print(f"Grants:     {len(active_grants)} named grant(s) loaded ({loaded_names})")
    else:
        print("Grants:     0 active grants")
        print("No active grants. Create one with: bouncer grant add <name> --mode shadow")
        print("Open the Web UI with: bouncer ui")

    if missing_auth:
        print("\nWARNING — missing stored credentials for:", file=sys.stderr)
        for name, url in missing_auth:
            print(f"  bouncer auth login {name} --url {safe_url_for_display(url)}", file=sys.stderr)

    print("\nManage gateway (admin commands use the local Unix socket only):")
    print("  Open Web UI:      bouncer ui")
    print("  Create MCP grant: bouncer grant add <name> --mode shadow")
    print("  List MCP grants:  bouncer grant list")
    print("  Gateway status:   bouncer status")
    print("\nPress Ctrl-C to stop.", flush=True)

    stop_event = threading.Event()
    reload_event = threading.Event()
    wake_event = threading.Event()

    def _handle_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()
        wake_event.set()

    def _handle_sighup(_signum: int, _frame: Any) -> None:
        reload_event.set()
        wake_event.set()

    prev_sigterm = signal.signal(signal.SIGTERM, _handle_stop)
    prev_sigint = signal.signal(signal.SIGINT, _handle_stop)
    has_sighup = hasattr(signal, "SIGHUP")
    prev_sighup = signal.signal(signal.SIGHUP, _handle_sighup) if has_sighup else None
    try:
        while not stop_event.is_set():
            wake_event.wait(timeout=0.5)
            wake_event.clear()
            if reload_event.is_set() and not stop_event.is_set():
                reload_event.clear()
                try:
                    summary = server.core.reload_config(auth_method="sighup")
                    print(
                        f"[bouncer] reloaded config via SIGHUP "
                        f"(added={len(summary['added'])}, updated={len(summary['updated'])}, "
                        f"removed={len(summary['removed'])})",
                        file=sys.stderr,
                        flush=True,
                    )
                except Exception as exc:
                    safe_err = sanitize_secret_text(str(exc), scrub_b64_slices=True)
                    print(f"[bouncer] SIGHUP reload failed: {safe_err}", file=sys.stderr, flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
        if has_sighup and prev_sighup is not None:
            signal.signal(signal.SIGHUP, prev_sighup)
        server.shutdown()
        server.server_close()
        print("\nbouncer stopped.", file=sys.stderr, flush=True)
    return 0


def _positive_int_arg(raw: str) -> int:
    """argparse type for a positive integer (U6 --max-inflight-per-grant)."""
    try:
        value = int(raw)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected a positive integer, got {raw!r}") from None
    if value < 1:
        raise argparse.ArgumentTypeError(f"expected a positive integer, got {raw!r}")
    return value


def build_parser() -> argparse.ArgumentParser:
    from . import __version__

    cfg_default = default_config_path()
    sock_default = default_socket_path()
    audit_default = default_audit_dir()
    state_default = default_state_dir()

    parser = argparse.ArgumentParser(
        prog="bouncer",
        description="Capability-enforcing MCP gateway (pure Python stdlib).",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--config",
        default=None,
        help=f"Path to bouncer.toml (default: {cfg_default}).",
    )
    parser.add_argument(
        "--socket-path",
        default=None,
        help=f"Unix domain socket path for local IPC (default: $BOUNCER_SOCKET, bouncer.toml, or {sock_default}).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ui
    ui_p = sub.add_parser("ui", help="Open an authenticated Web UI session via a single-use login link.")
    ui_p.add_argument(
        "--no-browser",
        action="store_true",
        help="Print the single-use login URL instead of opening the system browser.",
    )
    _add_socket_arg(ui_p)
    _add_sub_config_arg(ui_p)
    ui_p.set_defaults(func=_cmd_ui)

    # status (O2)
    status_p = sub.add_parser("status", help="Query running bouncer server health over the local Unix socket.")
    _add_socket_arg(status_p)
    _add_sub_config_arg(status_p)
    status_p.set_defaults(func=_cmd_status)

    # reload (O3)
    reload_p = sub.add_parser("reload", help="Live-reload bouncer.toml on the running server without dropping credentials.")
    _add_socket_arg(reload_p)
    _add_sub_config_arg(reload_p)
    reload_p.set_defaults(func=_cmd_reload)

    # audit (A5)
    audit_p = sub.add_parser("audit", help="Query recent audit log entries from the running server or on-disk JSONL store.")
    audit_p.add_argument("--grant", default=None, help="Filter by grant name or grant_id.")
    audit_p.add_argument("--provider", default=None, help="Filter by provider name.")
    audit_p.add_argument("--tool", default=None, help="Filter by exposed tool name or glob pattern.")
    audit_p.add_argument("--decision", default=None, help="Filter by decision (allowed, shadowed, denied, needs_auth, error, summary).")
    audit_p.add_argument("--limit", type=int, default=50, help="Maximum number of entries to return (default: 50).")
    audit_p.add_argument(
        "--audit-dir",
        default=None,
        help=f"Audit log directory for offline queries (default from bouncer.toml or {audit_default}).",
    )
    _add_socket_arg(audit_p)
    _add_sub_config_arg(audit_p)
    audit_p.set_defaults(func=_cmd_audit)

    # grant
    grant_parser = sub.add_parser("grant", help="Manage named persistent MCP capability grants.")
    grant_sub = grant_parser.add_subparsers(dest="grant_command", required=True)

    g_add = grant_sub.add_parser("add", help="Create a named persistent capability grant (shows token once).")
    g_add.add_argument("name", help="Grant name (e.g. claude-code, opencode-ro).")
    g_add.add_argument(
        "--mode",
        choices=("readonly", "shadow", "live"),
        default=None,
        help="Grant mode: readonly blocks writes; shadow intercepts writes; live forwards writes.",
    )
    g_add.add_argument(
        "--allow",
        action="append",
        default=None,
        help='Comma-separated allowed tool patterns (repeatable), e.g. "linear__list_*,linear__get_*".',
    )
    g_add.add_argument(
        "--allow-provider",
        action="append",
        default=None,
        metavar="PROVIDER",
        help='Comma-separated allowed provider names (repeatable), e.g. "linear" or "linear,github" (default: "*").',
    )
    g_add.add_argument(
        "--policy-rule",
        action="append",
        default=None,
        metavar="GLOB=MODE",
        help='Per-tool policy rule override (repeatable, first-match-wins), e.g. "linear__*=live" or "slack__*=readonly".',
    )
    g_add.add_argument("--ttl", type=float, default=None, help="Optional grant TTL in seconds (default: no expiry).")
    g_add.add_argument(
        "--no-expiry",
        action="store_true",
        help="Explicitly create a non-expiring named grant (default behavior for `grant add`).",
    )
    g_add.add_argument("--owner", default=None, help="Owner label bound to the grant (default from bouncer.toml or local).")
    _add_socket_arg(g_add)
    _add_grants_file_arg(g_add)
    _add_sub_config_arg(g_add)
    g_add.set_defaults(func=_cmd_grant_add)

    g_list = grant_sub.add_parser("list", help="List grants without revealing raw capability tokens.")
    _add_socket_arg(g_list)
    _add_grants_file_arg(g_list)
    _add_sub_config_arg(g_list)
    g_list.set_defaults(func=_cmd_grant_list)

    g_mode = grant_sub.add_parser("mode", help="Switch a grant's enforcement mode (readonly, shadow, or live).")
    g_mode.add_argument("identifier", metavar="NAME_OR_ID", help="Grant name or grant_id to update.")
    g_mode.add_argument("mode", choices=("readonly", "shadow", "live"), help="New enforcement mode.")
    _add_socket_arg(g_mode)
    _add_grants_file_arg(g_mode)
    _add_sub_config_arg(g_mode)
    g_mode.set_defaults(func=_cmd_grant_mode)

    g_allow = grant_sub.add_parser("allow", help="Update a grant's allowed tools or providers.")
    g_allow.add_argument("identifier", metavar="NAME_OR_ID", help="Grant name or grant_id to update.")
    g_allow.add_argument(
        "--allow",
        action="append",
        default=None,
        help='Comma-separated allowed tool patterns (repeatable), e.g. "linear__list_*,linear__get_*".',
    )
    g_allow.add_argument(
        "--allow-provider",
        action="append",
        default=None,
        metavar="PROVIDER",
        help='Comma-separated allowed provider names (repeatable), e.g. "linear" or "linear,github".',
    )
    _add_socket_arg(g_allow)
    _add_grants_file_arg(g_allow)
    _add_sub_config_arg(g_allow)
    g_allow.set_defaults(func=_cmd_grant_allow)

    g_update = grant_sub.add_parser("update", help="Update a grant's mode, allowlists, and/or policy rules.")
    g_update.add_argument("identifier", metavar="NAME_OR_ID", help="Grant name or grant_id to update.")
    g_update.add_argument(
        "--mode",
        choices=("readonly", "shadow", "live"),
        default=None,
        help="New base enforcement mode.",
    )
    g_update.add_argument(
        "--allow",
        action="append",
        default=None,
        help="Comma-separated allowed tool patterns (repeatable).",
    )
    g_update.add_argument(
        "--allow-provider",
        action="append",
        default=None,
        metavar="PROVIDER",
        help="Comma-separated allowed provider names (repeatable).",
    )
    g_update.add_argument(
        "--policy-rule",
        action="append",
        default=None,
        metavar="GLOB=MODE",
        help="Per-tool policy rule override (repeatable, first-match-wins).",
    )
    _add_socket_arg(g_update)
    _add_grants_file_arg(g_update)
    _add_sub_config_arg(g_update)
    g_update.set_defaults(func=_cmd_grant_update)

    g_rotate = grant_sub.add_parser("rotate", help="Rotate a grant's capability token (shows new token once).")
    g_rotate.add_argument("identifier", metavar="NAME_OR_ID", help="Grant name or grant_id to rotate.")
    _add_socket_arg(g_rotate)
    _add_grants_file_arg(g_rotate)
    _add_sub_config_arg(g_rotate)
    g_rotate.set_defaults(func=_cmd_grant_rotate)

    g_revoke = grant_sub.add_parser("revoke", help="Revoke a grant by name or grant_id.")
    g_revoke.add_argument("identifier", metavar="NAME_OR_ID", help="Grant name or grant_id to revoke.")
    _add_socket_arg(g_revoke)
    _add_grants_file_arg(g_revoke)
    _add_sub_config_arg(g_revoke)
    g_revoke.set_defaults(func=_cmd_grant_revoke)

    # provider
    prov_parser = sub.add_parser("provider", help="Manage upstream MCP providers in bouncer.toml.")
    prov_sub = prov_parser.add_subparsers(dest="provider_command", required=True)

    p_add = prov_sub.add_parser("add", help="Add a new upstream MCP provider.", allow_abbrev=False)
    p_add.add_argument("name", help="Provider identifier (e.g. linear, github, slack).")
    p_add.add_argument(
        "--transport",
        choices=("http", "stdio"),
        default="http",
        help="Upstream MCP transport: http (default) or stdio (local subprocess).",
    )
    p_add.add_argument(
        "--url",
        default=None,
        help="Upstream MCP server URL (required for --transport http; https://..., or http://127.0.0.1:... for local).",
    )
    p_add.add_argument(
        "--command",
        default=None,
        help="Subprocess executable for --transport stdio (resolved to absolute path).",
    )
    p_add.add_argument(
        "--arg",
        action="append",
        default=None,
        metavar="ARG",
        help="Command argument for --transport stdio (repeatable).",
    )
    p_add.add_argument(
        "--env",
        action="append",
        default=None,
        metavar="KEY=VAL",
        help="Non-secret environment variable for --transport stdio (repeatable).",
    )
    p_add.add_argument(
        "--secret-env",
        action="append",
        default=None,
        metavar="VAR=ACCOUNT",
        help="Inject stored secret from Keychain/token-store account into stdio env var (*_TOKEN / *_KEY; repeatable).",
    )
    p_add.add_argument(
        "--cwd",
        default=None,
        help="Working directory for --transport stdio.",
    )
    p_add.add_argument(
        "--auth",
        choices=("oauth", "static"),
        default=None,
        help="Authentication mode: oauth (default for http) or static (default for stdio / --token-*).",
    )
    p_add.add_argument("--client-id", default=None, help="Pre-registered OAuth client ID (skip RFC 7591 DCR).")
    p_cs_group = p_add.add_mutually_exclusive_group()
    p_cs_group.add_argument(
        "--client-secret-stdin",
        action="store_true",
        help="Read OAuth client secret from stdin (requires --login).",
    )
    p_cs_group.add_argument(
        "--client-secret-clipboard",
        action="store_true",
        help="Read OAuth client secret from macOS clipboard via pbpaste (requires --login).",
    )
    p_add.add_argument("--scope", default=None, help='OAuth scope string (e.g. "read write").')
    p_add.add_argument("--resource", default=None, help="Explicit RFC 8707 resource parameter override.")
    p_add.add_argument("--auth-header", default="Authorization", help="HTTP header for upstream credentials (default: Authorization).")
    p_add.add_argument("--auth-scheme", default="Bearer", help="Credential prefix scheme (default: Bearer; use '' for raw API keys).")
    p_add.add_argument(
        "--read-tools",
        action="append",
        default=None,
        help='Comma-separated glob patterns always classified as read-only (repeatable), e.g. "list_*,get_*".',
    )
    p_add.add_argument(
        "--write-tools",
        action="append",
        default=None,
        help='Comma-separated glob patterns always classified as write/mutating (repeatable), e.g. "delete_*,create_*".',
    )
    p_add.add_argument(
        "--no-trust-annotations",
        action="store_true",
        help="Do not trust upstream MCP readOnlyHint annotations (fail closed unless matched by --read-tools).",
    )
    p_add.add_argument(
        "--name-heuristic",
        action="store_true",
        help="Opt in to conservative read-only tool name-prefix heuristics as fallback.",
    )
    p_add.add_argument(
        "--allow-unverified-pkce",
        action="store_true",
        help="Allow OAuth login even if server metadata omits code_challenge_methods_supported.",
    )
    p_add.add_argument(
        "--allow-missing-iss",
        action="store_true",
        help="Allow OAuth callbacks omitting RFC 9207 'iss' even when AS metadata advertises it.",
    )
    p_add.add_argument("--login", action="store_true", help="Immediately run interactive OAuth 2.1 browser login.")
    p_tok_group = p_add.add_mutually_exclusive_group()
    p_tok_group.add_argument(
        "--token-stdin",
        action="store_true",
        help="Read static bearer token / API key from stdin into Keychain/file store.",
    )
    p_tok_group.add_argument(
        "--token-clipboard",
        action="store_true",
        help="Read static bearer token / API key from macOS clipboard via pbpaste into Keychain/file store.",
    )
    p_add.add_argument(
        "--clear-clipboard",
        action="store_true",
        help="Clear macOS clipboard immediately after reading a secret with --token-clipboard or --client-secret-clipboard.",
    )
    p_add.add_argument("--no-browser", action="store_true", help="Do not auto-open the system browser during --login.")
    p_add.add_argument("--callback-port", type=int, default=0, help="Loopback callback port for --login (0 = ephemeral).")
    p_add.add_argument("--http-timeout", type=float, default=15.0, help="HTTP timeout in seconds.")
    p_add.add_argument("--login-timeout", type=float, default=180.0, help="Browser callback timeout in seconds.")
    _add_socket_arg(p_add)
    _add_sub_config_arg(p_add)
    _add_store_args(p_add)
    p_add.set_defaults(func=_cmd_provider_add)

    p_list = prov_sub.add_parser("list", help="List configured providers and non-secret credential status.")
    _add_sub_config_arg(p_list)
    _add_store_args(p_list)
    p_list.set_defaults(func=_cmd_provider_list)

    p_rm = prov_sub.add_parser("remove", help="Remove a provider from bouncer.toml and delete its stored credentials.")
    p_rm.add_argument("name", help="Provider identifier to remove.")
    _add_socket_arg(p_rm)
    _add_sub_config_arg(p_rm)
    _add_store_args(p_rm)
    p_rm.set_defaults(func=_cmd_provider_remove)

    # auth
    auth_parser = sub.add_parser("auth", help="Manage OAuth 2.1 or static bearer/API-key credentials.")
    auth_sub = auth_parser.add_subparsers(dest="auth_command", required=True)

    login_p = auth_sub.add_parser(
        "login",
        help="Run OAuth 2.1 + PKCE + DCR browser login for an upstream MCP server.",
        allow_abbrev=False,
    )
    login_p.add_argument("provider", help="Provider account label (e.g. linear, slack).")
    login_p.add_argument(
        "--url",
        default=None,
        help="Remote MCP server URL (optional if provider is already configured in bouncer.toml).",
    )
    login_p.add_argument("--scope", default=None, help='OAuth scope string (e.g. "read write").')
    login_p.add_argument("--client-id", default=None, help="Pre-registered OAuth client ID (skip DCR).")
    login_cs_group = login_p.add_mutually_exclusive_group()
    login_cs_group.add_argument(
        "--client-secret-stdin",
        action="store_true",
        help="Read OAuth client secret from stdin (never pass secrets via argv).",
    )
    login_cs_group.add_argument(
        "--client-secret-clipboard",
        action="store_true",
        help="Read OAuth client secret from macOS clipboard via pbpaste.",
    )
    login_p.add_argument(
        "--clear-clipboard",
        action="store_true",
        help="Clear macOS clipboard immediately after reading --client-secret-clipboard.",
    )
    login_p.add_argument("--resource", default=None, help="Explicit RFC 8707 resource parameter override.")
    login_p.add_argument(
        "--allow-missing-iss",
        action="store_true",
        help="Allow OAuth callbacks omitting RFC 9207 'iss' even when AS metadata advertises it.",
    )
    login_p.add_argument("--callback-port", type=int, default=0, help="Loopback callback port (0 = ephemeral).")
    login_p.add_argument("--no-browser", action="store_true", help="Do not auto-open the system browser.")
    login_p.add_argument("--http-timeout", type=float, default=15.0, help="HTTP timeout in seconds.")
    login_p.add_argument("--login-timeout", type=float, default=180.0, help="Browser callback timeout in seconds.")
    _add_socket_arg(login_p)
    _add_sub_config_arg(login_p)
    _add_store_args(login_p)
    login_p.set_defaults(func=_cmd_auth_login)

    refresh_p = auth_sub.add_parser("refresh", help="Refresh a stored OAuth 2.1 token and persist rotation.")
    refresh_p.add_argument("provider", help="Provider account label.")
    refresh_p.add_argument("--http-timeout", type=float, default=15.0, help="HTTP timeout in seconds.")
    _add_socket_arg(refresh_p)
    _add_sub_config_arg(refresh_p)
    _add_store_args(refresh_p)
    refresh_p.set_defaults(func=_cmd_auth_refresh)

    status_p = auth_sub.add_parser("status", help="Show non-secret credential status for a provider.")
    status_p.add_argument("provider", help="Provider account label.")
    _add_sub_config_arg(status_p)
    _add_store_args(status_p)
    status_p.set_defaults(func=_cmd_auth_status)

    logout_p = auth_sub.add_parser("logout", help="Revoke (best-effort) and delete stored credentials for a provider.")
    logout_p.add_argument("provider", help="Provider account label.")
    _add_socket_arg(logout_p)
    _add_sub_config_arg(logout_p)
    _add_store_args(logout_p)
    logout_p.set_defaults(func=_cmd_auth_logout)

    set_p = auth_sub.add_parser("set", help="Store a static bearer token or API key (clipboard, stdin, or prompt).")
    set_p.add_argument("provider", help="Provider account label.")
    set_src_group = set_p.add_mutually_exclusive_group()
    set_src_group.add_argument(
        "--from-clipboard",
        action="store_true",
        help="Read bearer token / API key from macOS clipboard via pbpaste.",
    )
    set_src_group.add_argument(
        "--token-stdin",
        "--stdin",
        dest="token_stdin",
        action="store_true",
        help="Read bearer token / API key from stdin.",
    )
    set_p.add_argument(
        "--clear-clipboard",
        action="store_true",
        help="Clear macOS clipboard immediately after reading --from-clipboard.",
    )
    set_p.add_argument("--url", default=None, help="Optional MCP server URL associated with this token.")
    set_p.add_argument("--auth-header", default=None, help="HTTP header name (default: Authorization or provider config).")
    set_p.add_argument("--auth-scheme", default=None, help="Header scheme prefix (default: Bearer; use '' for raw API key).")
    _add_socket_arg(set_p)
    _add_sub_config_arg(set_p)
    _add_store_args(set_p)
    set_p.set_defaults(func=_cmd_auth_set)

    # service (T23 / F3)
    svc_parser = sub.add_parser("service", help="Install, uninstall, or inspect the macOS LaunchAgent service.")
    svc_sub = svc_parser.add_subparsers(dest="service_command", required=True)

    svc_install = svc_sub.add_parser("install", help="Write a hardened macOS LaunchAgent plist for bouncer serve.")
    svc_install.add_argument(
        "--plist-path",
        default=None,
        help=f"LaunchAgent plist path (default: {_default_launch_agents_dir() / f'{_LAUNCH_AGENT_LABEL}.plist'}).",
    )
    svc_install.add_argument(
        "--log-path",
        default=None,
        help=f"Log file path (default: {state_default / 'bouncer.log'}).",
    )
    svc_install.add_argument("--host", default=None, help="Optional --host flag passed to bouncer serve.")
    svc_install.add_argument("--port", type=int, default=None, help="Optional --port flag passed to bouncer serve.")
    svc_install.add_argument(
        "--load",
        action="store_true",
        help="Run launchctl bootstrap immediately after writing the plist (default: print command only).",
    )
    svc_install.add_argument(
        "--allow-editable",
        action="store_true",
        help="Allow installing from an editable checkout (for development/testing only).",
    )
    svc_install.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing, different plist and install even when a Homebrew job exists.",
    )
    _add_socket_arg(svc_install)
    _add_sub_config_arg(svc_install)
    svc_install.set_defaults(func=_cmd_service_install)

    svc_uninstall = svc_sub.add_parser("uninstall", help="Remove the macOS LaunchAgent plist.")
    svc_uninstall.add_argument(
        "--plist-path",
        default=None,
        help=f"LaunchAgent plist path (default: {_default_launch_agents_dir() / f'{_LAUNCH_AGENT_LABEL}.plist'}).",
    )
    svc_uninstall.add_argument(
        "--unload",
        action="store_true",
        help="Run launchctl bootout before removing the plist.",
    )
    svc_uninstall.set_defaults(func=_cmd_service_uninstall)

    svc_status = svc_sub.add_parser("status", help="Inspect LaunchAgent management, install mode, and socket reachability.")
    svc_status.add_argument(
        "--plist-path",
        default=None,
        help="Optional custom LaunchAgent plist path to inspect.",
    )
    _add_socket_arg(svc_status)
    _add_sub_config_arg(svc_status)
    svc_status.set_defaults(func=_cmd_service_status)

    # serve
    serve_p = sub.add_parser("serve", help="Run the capability-enforcing MCP gateway server.")
    serve_p.add_argument(
        "--provider",
        action="append",
        default=[],
        metavar="NAME=MCP_URL",
        help="Optional upstream MCP server mapping (repeatable), e.g. --provider linear=https://mcp.linear.app/mcp.",
    )
    serve_p.add_argument("--host", default=None, help="Listen host (default from bouncer.toml or 127.0.0.1).")
    serve_p.add_argument("--port", type=int, default=None, help="Listen port (default from bouncer.toml or 8090).")
    serve_p.add_argument("--tls-cert", default=None, help="Path to TLS certificate PEM file (requires --tls-key).")
    serve_p.add_argument("--tls-key", default=None, help="Path to TLS private key PEM file (requires --tls-cert).")
    serve_p.add_argument(
        "--audit-dir",
        default=None,
        help=f"Directory for rotating JSONL audit logs (default from bouncer.toml or {audit_default}; disabled with --no-config).",
    )
    serve_p.add_argument(
        "--audit-retention-days",
        type=int,
        default=None,
        help="Number of days to retain daily JSONL audit files (default from bouncer.toml or 30; 0 disables pruning).",
    )
    serve_p.add_argument("--owner", default=None, help="Owner label bound to grants (default from bouncer.toml or local).")
    serve_p.add_argument("--upstream-timeout", type=float, default=30.0, help="Upstream HTTP timeout in seconds.")
    serve_p.add_argument(
        "--max-inflight-per-grant",
        type=_positive_int_arg,
        default=8,
        help="Maximum POST /mcp calls one grant may have in flight; more get HTTP 429 (default: 8).",
    )
    serve_p.add_argument("--quiet", action="store_true", help="Disable per-request stderr log lines.")
    serve_p.add_argument(
        "--no-config",
        action="store_true",
        help="Do not load/save bouncer.toml (uses in-memory token store unless --token-file is set, and disables default socket/grants/audit paths unless explicitly set).",
    )
    serve_p.add_argument(
        "--no-dynamic-providers",
        action="store_true",
        help="Disable POST/DELETE /admin/providers runtime provider management.",
    )
    serve_p.add_argument(
        "--allow-remote-bind",
        action="store_true",
        help="Allow binding to a non-loopback address (loopback is enforced by default).",
    )
    _add_socket_arg(serve_p)
    _add_grants_file_arg(serve_p)
    _add_sub_config_arg(serve_p)
    _add_store_args(serve_p)
    serve_p.set_defaults(func=_cmd_serve)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (GrantStoreOwnedByServerError, OAuthError, GrantStoreError, ValueError, RuntimeError, PermissionError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


__all__ = [
    "_UnixHTTPConnection",
    "_detect_editable_install",
    "_read_secret_from_clipboard",
    "_try_running_server_request",
    "_validate_ui_login_url",
    "_verify_unix_socket_path",
    "build_parser",
    "main",
]
