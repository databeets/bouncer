"""Command-line interface for bouncer — MCP Capability Gateway (pure Python stdlib)."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import math
import os
import re
import secrets
import signal
import socket
import sys
import threading
import time
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from .audit_store import AuditStore
from .config import (
    DEFAULT_CONFIG_PATH,
    BouncerConfig,
    ProviderEntry,
    default_audit_dir,
    default_grants_path,
    default_refresh_lock_path,
    default_socket_path,
    load_config,
    resolve_config_path,
    save_config,
    validate_auth_header,
    validate_auth_scheme,
    validate_mcp_url,
    validate_provider_name,
)
from .grants_store import GrantStore, GrantStoreError, PersistentGrantRecord
from .oauth import (
    DEFAULT_KEYCHAIN_SERVICE,
    DEFAULT_TOKEN_FILE,
    OAuthError,
    OAuthStoreError,
    OAuthStoreSaveError,
    OAuthTokenRecord,
    OAuthTokenStore,
    build_token_store,
    cross_process_lock,
    login_provider,
    refresh_token_ex,
    sanitize_secret_text,
)
from .policy import VALID_GRANT_MODES, PolicyRule
from .server import BouncerServer, ProviderConfig

_GRANT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MAX_ADMIN_RESPONSE_BYTES = 2 * 1024 * 1024
_LOOPBACK_UI_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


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
        help=f"Path for file token store (default: {DEFAULT_TOKEN_FILE}).",
    )


def _add_sub_config_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help=f"Path to bouncer.toml (default: $BOUNCER_CONFIG or {DEFAULT_CONFIG_PATH}).",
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
    if not values:
        return list(fallback) if fallback else ["*"]
    patterns: list[str] = []
    for entry in values:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                patterns.append(cleaned)
    return patterns or ["*"]


def _parse_tool_patterns(values: Sequence[str] | None) -> list[str]:
    if not values:
        return []
    patterns: list[str] = []
    for entry in values:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                patterns.append(cleaned)
    return patterns


def _parse_allow_providers(values: Sequence[str] | None, fallback: list[str] | None = None) -> list[str]:
    if not values:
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


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Pure-stdlib HTTPConnection over an `AF_UNIX` stream socket (E2 / R5)."""

    def __init__(self, socket_path: Path | str, *, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(Path(socket_path).expanduser())

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._socket_path)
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
    """Call the local running bouncer server over its Unix socket (E2 / R6).

    R6 strict fallback rule: returns `None` ONLY on `FileNotFoundError` or
    `ConnectionRefusedError` (no server listening on `socket_path`). On any
    timeout, broken pipe, HTTP error, permission error, or other `OSError`,
    raises `RuntimeError` so the CLI never silently mutates disk state while
    a server may be busy.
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
    """Validate that a UI login URL targets loopback http(s) with an explicit port (R5)."""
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
    if (
        scheme not in ("http", "https")
        or parts.username is not None
        or parts.password is not None
        or hostname not in _LOOPBACK_UI_HOSTS
        or port is None
    ):
        raise RuntimeError(f"Refusing to open non-loopback UI login URL: {cleaned!r}")
    return cleaned


def _save_record_with_retry(
    store: OAuthTokenStore,
    account: str,
    record: OAuthTokenRecord,
) -> tuple[bool, str | None]:
    """Save `record` to `store`, warning and retrying once on store failure (R2).

    Returns `(saved, save_error)`.
    """
    try:
        store.save(account, record)
        return True, None
    except Exception as exc:
        first_err = sanitize_secret_text(
            str(exc) or type(exc).__name__,
            secrets_to_redact=(record.access_token, record.refresh_token, record.client_secret),
            scrub_b64_slices=True,
        )
        print(
            f"WARNING: failed to save credential for '{account}' ({first_err}); retrying once...",
            file=sys.stderr,
        )
        try:
            store.save(account, record)
            return True, None
        except Exception as exc2:
            second_err = sanitize_secret_text(
                str(exc2) or type(exc2).__name__,
                secrets_to_redact=(record.access_token, record.refresh_token, record.client_secret),
                scrub_b64_slices=True,
            )
            print(
                f"WARNING: retry to save credential for '{account}' also failed ({second_err}).",
                file=sys.stderr,
            )
            return False, second_err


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
        "created_at": rec.created_at,
        "expires_at": rec.expires_at,
        "expires_in_seconds": expires_in,
        "revoked": rec.revoked,
        "last_seen_at": rec.last_seen_at,
        "last_seen_client": rec.last_seen_client,
        "mcp_url_masked": mcp_url_masked,
    }


def _find_grant_record(
    records: Sequence[PersistentGrantRecord],
    identifier: str,
) -> PersistentGrantRecord | None:
    for rec in records:
        if rec.grant_id == identifier:
            return rec
    revoked_match: PersistentGrantRecord | None = None
    for rec in records:
        if rec.name == identifier:
            if not rec.revoked:
                return rec
            revoked_match = rec
    return revoked_match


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

    print(json.dumps(data, indent=2))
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
    if "*" in allowed_providers:
        normalized_providers = ["*"]
    else:
        normalized_providers = []
        seen_p: set[str] = set()
        for p in allowed_providers:
            cleaned_p = validate_provider_name(p)
            if cleaned_p not in seen_p:
                seen_p.add(cleaned_p)
                normalized_providers.append(cleaned_p)

    now = time.time()
    grants_path = _resolve_grants_path(args)
    grant_store = GrantStore(grants_path)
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
        allowed_tools=list(allowed_tools),
        allowed_providers=normalized_providers,
        policy_rules=policy_rules,
        created_at=now,
        expires_at=expires_at,
        revoked=False,
        run_id=name,
        token_masked=_mask_token(raw_token),
    )
    grant_store.upsert(record)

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
    grant_store = GrantStore(grants_path)
    records = grant_store.load_all()
    target = _find_grant_record(records, identifier)
    if target is None:
        print(f"Error: grant '{identifier}' not found.", file=sys.stderr)
        return 1
    if target.revoked:
        raise ValueError("Cannot update mode of a revoked grant")

    target.mode = mode
    grant_store.upsert(target)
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
    grant_store = GrantStore(grants_path)
    records = grant_store.load_all()
    target = _find_grant_record(records, identifier)
    if target is None:
        print(f"Error: grant '{identifier}' not found.", file=sys.stderr)
        return 1
    if target.revoked:
        raise ValueError("Cannot rotate a revoked grant")

    new_token = f"cap_{secrets.token_urlsafe(32)}"
    target.token_hash = _hash_token(new_token)
    target.token_masked = _mask_token(new_token)
    grant_store.upsert(target)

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
            print(json.dumps(data, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to revoke grant (HTTP {status})")
        print(f"Error: {raw_err}", file=sys.stderr)
        return 1

    grants_path = _resolve_grants_path(args)
    grant_store = GrantStore(grants_path)
    records = grant_store.load_all()
    target = _find_grant_record(records, identifier)
    if target is None:
        print(f"Error: grant '{identifier}' not found.", file=sys.stderr)
        return 1

    target.revoked = True
    grant_store.upsert(target)
    print(
        json.dumps(
            {
                "revoked": True,
                "grant_id": target.grant_id,
                "name": target.name,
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
    if args.token_stdin and args.client_secret_stdin:
        print("Error: --token-stdin and --client-secret-stdin cannot be used together.", file=sys.stderr)
        return 2

    transport = str(args.transport).strip().lower()
    if transport == "http":
        if not args.url:
            print("Error: --url is required when --transport is 'http'.", file=sys.stderr)
            return 2
    elif transport == "stdio":
        if not args.command or not str(args.command).strip():
            print("Error: --command is required when --transport is 'stdio'.", file=sys.stderr)
            return 2
        if args.login:
            print("Error: --login is not supported for stdio providers.", file=sys.stderr)
            return 2

    auth_mode = args.auth
    if auth_mode is None:
        if transport == "stdio" or args.token_stdin:
            auth_mode = "static"
        else:
            auth_mode = "oauth"

    if args.token_stdin and auth_mode != "static":
        print("Error: --token-stdin requires --auth static.", file=sys.stderr)
        return 2
    if args.login and auth_mode != "oauth":
        print("Error: --login requires --auth oauth.", file=sys.stderr)
        return 2
    if args.client_secret_stdin and not args.login:
        print(
            "Error: --client-secret-stdin requires --login (secrets are never written to bouncer.toml).",
            file=sys.stderr,
        )
        return 2

    env_map = _parse_env_pairs(args.env)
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
        read_tools=_parse_tool_patterns(args.read_tools),
        write_tools=_parse_tool_patterns(args.write_tools),
        trust_annotations=not args.no_trust_annotations,
        name_heuristic=bool(args.name_heuristic),
        allow_unverified_pkce=bool(args.allow_unverified_pkce),
        allow_missing_iss=bool(args.allow_missing_iss),
        transport=transport,
        command=args.command,
        args=cmd_args,
        env=env_map,
        cwd=args.cwd,
    )

    raw_token: str | None = None
    client_secret: str | None = None
    if args.token_stdin:
        raw_token = sys.stdin.read().strip()
        if not raw_token:
            print("Error: empty token received on stdin.", file=sys.stderr)
            return 2
    elif args.client_secret_stdin:
        client_secret = sys.stdin.read().strip()
        if not client_secret:
            print("Error: empty client_secret received on stdin.", file=sys.stderr)
            return 2

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    store = _build_store(args)
    socket_path = _resolve_socket_path(args, cfg=cfg)

    cred_status: dict[str, Any] | None = None
    save_pending = False
    save_error: str | None = None
    if args.login:
        print(
            f"Starting OAuth 2.1 login for '{entry.name}' ({entry.url}) using {store.backend_name} store...",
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
            )
        except OAuthStoreSaveError as exc:
            record = exc.record
            saved, save_error = _save_record_with_retry(store, entry.name, record)
            save_pending = not saved
        cred_status = record.safe_status_dict()

    sync_body: dict[str, Any] = {
        "name": entry.name,
        "transport": entry.transport,
        "url": entry.url,
        "command": entry.command,
        "args": list(entry.args),
        "env": dict(entry.env),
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
        # Offline: persist config & optional static token directly.
        cfg.providers[entry.name] = entry
        save_config(cfg, cfg_path)
        if raw_token is not None:
            now = time.time()
            record = OAuthTokenRecord(
                mcp_url=entry.url,
                access_token=raw_token,
                token_type=entry.auth_scheme or "Static",
                obtained_at=now,
                updated_at=now,
                auth_header=entry.auth_header,
                auth_scheme=entry.auth_scheme,
            )
            saved, save_error = _save_record_with_retry(store, entry.name, record)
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
        "url": entry.url,
        "command": entry.command,
        "args": list(entry.args),
        "env": dict(entry.env),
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
            "url": entry.url,
            "command": entry.command,
            "args": list(entry.args),
            "env": dict(entry.env),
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

    qs = "?keep_credentials=1" if args.keep_credentials else ""
    resp = _try_running_server_request(
        socket_path,
        "DELETE",
        f"/admin/providers/{quote(name, safe='')}{qs}",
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
                        "credentials_deleted": bool(data.get("credentials_deleted", not args.keep_credentials)),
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

    creds_deleted = False
    if not args.keep_credentials:
        with cross_process_lock(default_refresh_lock_path()):
            creds_deleted = store.delete(name)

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


def _cmd_auth_login(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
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

    store = _build_store(args)
    print(
        f"Starting OAuth 2.1 login for '{name}' ({mcp_url}) using {store.backend_name} store...",
        file=sys.stderr,
        flush=True,
    )
    save_pending = False
    save_error: str | None = None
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
        )
    except OAuthStoreSaveError as exc:
        record = exc.record
        saved, save_error = _save_record_with_retry(store, name, record)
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
        socket_path = _resolve_socket_path(args, cfg=cfg)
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
    print(json.dumps(payload, indent=2))
    return 1 if save_pending else 0


def _cmd_auth_refresh(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    store = _build_store(args)
    socket_path = _resolve_socket_path(args)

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

    # Offline (or provider not managed by running server): coordinate via cross-process lock (R6) + R2 retry.
    with cross_process_lock(default_refresh_lock_path()):
        record = store.load(name)
        if record is None:
            raise OAuthError(f"No stored credentials for '{name}'; run: bouncer auth login {name}")
        rotated, save_error = refresh_token_ex(
            record,
            store=store,
            account=name,
            persist=True,
            timeout=args.http_timeout,
        )
        save_pending = False
        if save_error is not None:
            print(
                f"WARNING: failed to persist rotated token for '{name}' ({save_error}); retrying once...",
                file=sys.stderr,
            )
            try:
                store.save(name, rotated)
                save_error = None
            except Exception as exc:
                save_pending = True
                save_error = sanitize_secret_text(
                    str(exc) or type(exc).__name__,
                    secrets_to_redact=(
                        rotated.access_token,
                        rotated.refresh_token,
                        rotated.client_secret,
                    ),
                    scrub_b64_slices=True,
                )
                print(
                    f"WARNING: retry to persist rotated token for '{name}' also failed ({save_error}). "
                    "Tokens were rotated upstream but could not be saved to the credential store.",
                    file=sys.stderr,
                )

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
    store = _build_store(args)
    socket_path = _resolve_socket_path(args)

    # R22: Notify running server FIRST over Unix socket so it revokes & deletes atomically under lock.
    resp = _try_running_server_request(
        socket_path,
        "POST",
        f"/admin/providers/{quote(name, safe='')}/credentials",
        {"logout": True},
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            print(
                json.dumps(
                    {
                        "provider": name,
                        "token_store": store.backend_name,
                        "deleted": bool(data.get("deleted_from_store", False)),
                        "revoked_upstream": bool(data.get("revoked_upstream", False)),
                        "server_logged_out": True,
                    },
                    indent=2,
                )
            )
            return 0
        if status != 404:
            raw_err = str(data.get("error") or f"Server logout failed (HTTP {status})")
            print(f"Error: {raw_err}", file=sys.stderr)
            return 1

    # Offline (or provider not registered in running server): delete from store under lock.
    with cross_process_lock(default_refresh_lock_path()):
        deleted = store.delete(name)

    print(
        json.dumps(
            {
                "provider": name,
                "token_store": store.backend_name,
                "deleted": deleted,
                "server_logged_out": False,
            },
            indent=2,
        )
    )
    return 0


def _cmd_auth_set(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    if not args.token_stdin:
        print("Error: --token-stdin is required (never pass secrets via argv).", file=sys.stderr)
        return 2
    raw_token = sys.stdin.read().strip()
    if not raw_token:
        print("Error: empty token received on stdin.", file=sys.stderr)
        return 2

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    existing = cfg.providers.get(name)

    raw_url = args.url if args.url is not None else (existing.url if existing else None)
    mcp_url = validate_mcp_url(raw_url) if raw_url else ""
    auth_header = validate_auth_header(
        args.auth_header if args.auth_header is not None else (existing.auth_header if existing else "Authorization")
    )
    auth_scheme = validate_auth_scheme(
        args.auth_scheme if args.auth_scheme is not None else (existing.auth_scheme if existing else "Bearer")
    )

    store = _build_store(args)
    now = time.time()
    record = OAuthTokenRecord(
        mcp_url=mcp_url,
        access_token=raw_token,
        token_type=auth_scheme or "Static",
        obtained_at=now,
        updated_at=now,
        auth_header=auth_header,
        auth_scheme=auth_scheme,
    )
    saved, save_error = _save_record_with_retry(store, name, record)
    if not saved:
        raise OAuthStoreError(save_error or "failed to persist static token")

    server_reloaded = False
    socket_path = _resolve_socket_path(args, cfg=cfg)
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

    payload = {
        "provider": name,
        "token_store": store.backend_name,
        "authenticated": True,
        "server_reloaded": server_reloaded,
        **record.safe_status_dict(now=now),
    }
    print(json.dumps(payload, indent=2))
    return 0


# ------------------------------------------------------------------
# Serve command (E2 / R14 / R19 / O3 / A5 / L1 / TLS)
# ------------------------------------------------------------------


def _resolve_serve_admin_secret(store: OAuthTokenStore, *, no_config: bool) -> str:
    """Resolve admin secret for `bouncer serve` without crashing if store `_admin` is unreadable (R19)."""
    if no_config:
        return f"adm_{secrets.token_urlsafe(32)}"
    try:
        loaded = store.load_raw_secret("_admin")
        if isinstance(loaded, str) and len(loaded) >= 16:
            return loaded
        generated = f"adm_{secrets.token_urlsafe(32)}"
        store.save_raw_secret("_admin", generated)
        return generated
    except OAuthError as exc:
        safe_err = sanitize_secret_text(str(exc), scrub_b64_slices=True)
        print(
            f"WARNING: could not access stored admin secret ({safe_err}); "
            "using ephemeral admin secret (local CLI uses Unix socket).",
            file=sys.stderr,
        )
        return f"adm_{secrets.token_urlsafe(32)}"


def _cmd_serve(args: argparse.Namespace) -> int:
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
        ProviderConfig(
            name=entry.name,
            mcp_url=entry.url,
            client_id=entry.client_id,
            token_store=store,
            store_account=entry.name,
            auth_mode=entry.auth,
            scope=entry.scope,
            resource=entry.resource,
            auth_header=entry.auth_header,
            auth_scheme=entry.auth_scheme,
            read_tools=tuple(entry.read_tools),
            write_tools=tuple(entry.write_tools),
            trust_annotations=entry.trust_annotations,
            name_heuristic=entry.name_heuristic,
            allow_unverified_pkce=entry.allow_unverified_pkce,
            allow_missing_iss=entry.allow_missing_iss,
            transport=entry.transport,
            command=entry.command,
            args=tuple(entry.args),
            env=dict(entry.env),
            cwd=entry.cwd,
        )
        for entry in merged_entries.values()
    ]

    admin_secret = _resolve_serve_admin_secret(store, no_config=bool(args.no_config))
    server = BouncerServer(
        host,
        port,
        admin_secret=admin_secret,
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
    )

    # C2: Resilient credential loading — never abort startup on one corrupt/locked store entry.
    missing_auth: list[tuple[str, str]] = []
    for entry in merged_entries.values():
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

    # S11: Never print admin_secret or raw /mcp/<grant_token> URLs in startup logs.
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
            f"{e.name}=stdio:{e.command}" if e.transport == "stdio" else f"{e.name}={e.url}"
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
            print(f"  bouncer auth login {name} --url {url}", file=sys.stderr)

    print("\nManage gateway (tokens and admin secrets are never printed in startup logs):")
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


def build_parser() -> argparse.ArgumentParser:
    from . import __version__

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
        help=f"Path to bouncer.toml (default: $BOUNCER_CONFIG or {DEFAULT_CONFIG_PATH}).",
    )
    parser.add_argument(
        "--socket-path",
        default=None,
        help=f"Unix domain socket path for local IPC (default: $BOUNCER_SOCKET, bouncer.toml, or {default_socket_path()}).",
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
    audit_p.add_argument("--decision", default=None, help="Filter by decision (allowed, shadowed, denied, needs_auth, error).")
    audit_p.add_argument("--limit", type=int, default=50, help="Maximum number of entries to return (default: 50).")
    audit_p.add_argument(
        "--audit-dir",
        default=None,
        help=f"Audit log directory for offline queries (default from bouncer.toml or {default_audit_dir()}).",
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

    p_add = prov_sub.add_parser("add", help="Add or update an upstream MCP provider.", allow_abbrev=False)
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
        help="Subprocess executable for --transport stdio (required for stdio).",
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
        "--cwd",
        default=None,
        help="Working directory for --transport stdio.",
    )
    p_add.add_argument(
        "--auth",
        choices=("oauth", "static"),
        default=None,
        help="Authentication mode: oauth (default for http) or static (default for stdio / --token-stdin).",
    )
    p_add.add_argument("--client-id", default=None, help="Pre-registered OAuth client ID (skip RFC 7591 DCR).")
    p_add.add_argument("--client-secret-stdin", action="store_true", help="Read OAuth client secret from stdin (requires --login).")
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
    p_add.add_argument("--token-stdin", action="store_true", help="Read static bearer token / API key from stdin into Keychain/file store.")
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

    p_rm = prov_sub.add_parser("remove", help="Remove a provider from bouncer.toml and optionally delete credentials.")
    p_rm.add_argument("name", help="Provider identifier to remove.")
    p_rm.add_argument(
        "--keep-credentials",
        action="store_true",
        help="Keep stored credentials in Keychain / file token store.",
    )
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
    login_p.add_argument("--client-secret-stdin", action="store_true", help="Read OAuth client secret from stdin (never pass secrets via argv).")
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

    set_p = auth_sub.add_parser("set", help="Store a static bearer token or API key read from stdin.")
    set_p.add_argument("provider", help="Provider account label.")
    set_p.add_argument("--token-stdin", action="store_true", help="Read bearer token / API key from stdin.")
    set_p.add_argument("--url", default=None, help="Optional MCP server URL associated with this token.")
    set_p.add_argument("--auth-header", default=None, help="HTTP header name (default: Authorization or provider config).")
    set_p.add_argument("--auth-scheme", default=None, help="Header scheme prefix (default: Bearer; use '' for raw API key).")
    _add_socket_arg(set_p)
    _add_sub_config_arg(set_p)
    _add_store_args(set_p)
    set_p.set_defaults(func=_cmd_auth_set)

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
        help=f"Directory for rotating JSONL audit logs (default from bouncer.toml or {default_audit_dir()}; disabled with --no-config).",
    )
    serve_p.add_argument(
        "--audit-retention-days",
        type=int,
        default=None,
        help="Number of days to retain daily JSONL audit files (default from bouncer.toml or 30; 0 disables pruning).",
    )
    serve_p.add_argument("--owner", default=None, help="Owner label bound to grants (default from bouncer.toml or local).")
    serve_p.add_argument("--upstream-timeout", type=float, default=30.0, help="Upstream HTTP timeout in seconds.")
    serve_p.add_argument("--quiet", action="store_true", help="Disable per-request stderr log lines.")
    serve_p.add_argument(
        "--no-config",
        action="store_true",
        help="Do not load/save bouncer.toml (uses ephemeral admin secret and disables default socket/grants/audit paths unless explicitly set).",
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
    except (OAuthError, GrantStoreError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


__all__ = [
    "_UnixHTTPConnection",
    "_try_running_server_request",
    "_validate_ui_login_url",
    "build_parser",
    "main",
]
