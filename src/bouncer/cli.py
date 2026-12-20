"""Command-line interface for bouncer — MCP Capability Gateway (pure Python stdlib)."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import re
import secrets
import signal
import sys
import threading
import time
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .config import (
    DEFAULT_CONFIG_PATH,
    ProviderEntry,
    default_grants_path,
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
    OAuthTokenRecord,
    OAuthTokenStore,
    build_token_store,
    login_provider,
    refresh_token,
    sanitize_secret_text,
)
from .policy import VALID_GRANT_MODES
from .server import BouncerServer, ProviderConfig

_GRANT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MAX_ADMIN_RESPONSE_BYTES = 2 * 1024 * 1024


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


def _add_server_target_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--host",
        default=None,
        help="Running bouncer server host (default from bouncer.toml or 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Running bouncer server port (default from bouncer.toml or 8090).",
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


def _resolve_grants_path(args: argparse.Namespace) -> Path:
    explicit = getattr(args, "grants_file", None)
    if explicit is not None and str(explicit).strip():
        return Path(str(explicit)).expanduser()
    return default_grants_path()


def _resolve_server_target(args: argparse.Namespace) -> tuple[str, int, str]:
    """Return `(connect_host, port, display_base_url)` from CLI flags or bouncer.toml."""
    explicit_host = getattr(args, "host", None)
    explicit_port = getattr(args, "port", None)
    if explicit_host is not None and explicit_port is not None:
        host = str(explicit_host).strip()
        port = int(explicit_port)
    else:
        cfg_path = resolve_config_path(getattr(args, "config", None))
        cfg = load_config(cfg_path)
        host = str(explicit_host).strip() if explicit_host is not None else cfg.server.host
        port = int(explicit_port) if explicit_port is not None else cfg.server.port

    stripped = host.strip("[]")
    connect_host = "127.0.0.1" if stripped in ("0.0.0.0", "::", "") else stripped
    display_host = f"[{connect_host}]" if ":" in connect_host else connect_host
    return connect_host, port, f"http://{display_host}:{port}"


def _load_admin_secret(store: OAuthTokenStore) -> str | None:
    try:
        loaded = store.load_raw_secret("_admin")
    except OAuthError:
        return None
    if isinstance(loaded, str) and len(loaded) >= 16:
        return loaded
    return None


def _load_or_create_admin_secret(store: OAuthTokenStore) -> str:
    """Load the persisted local admin secret from `store`, creating one if absent."""
    loaded = store.load_raw_secret("_admin")
    if isinstance(loaded, str) and len(loaded) >= 16:
        return loaded
    generated = f"adm_{secrets.token_urlsafe(32)}"
    store.save_raw_secret("_admin", generated)
    return generated


def _admin_api_request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    *,
    admin_secret: str,
    timeout: float = 3.0,
) -> tuple[int, dict[str, Any]]:
    """Send a single loopback admin request without following redirects."""
    stripped = host.strip("[]")
    connect_host = "127.0.0.1" if stripped in ("0.0.0.0", "::", "") else stripped
    headers: dict[str, str] = {
        "Authorization": f"Bearer {admin_secret}",
        "Accept": "application/json",
    }
    payload: bytes | None = None
    if body is not None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload))
    elif method.upper() in ("POST", "PATCH"):
        headers["Content-Length"] = "0"

    conn = http.client.HTTPConnection(connect_host, port, timeout=timeout)
    try:
        conn.request(method.upper(), path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(_MAX_ADMIN_RESPONSE_BYTES + 1)
        if len(raw) > _MAX_ADMIN_RESPONSE_BYTES:
            raise OSError("Admin response exceeded maximum allowed size.")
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
    host: str,
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    admin_secret: str | None = None,
    *,
    timeout: float = 3.0,
) -> tuple[int, dict[str, Any]] | None:
    """Call the local running bouncer server if reachable and authenticated; else return None."""
    if not admin_secret:
        return None
    try:
        return _admin_api_request(
            host,
            port,
            method,
            path,
            body,
            admin_secret=admin_secret,
            timeout=timeout,
        )
    except (ConnectionRefusedError, TimeoutError, OSError, http.client.HTTPException):
        return None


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
# UI command (S1 / D1)
# ------------------------------------------------------------------


def _cmd_ui(args: argparse.Namespace) -> int:
    store = _build_store(args)
    admin_secret = _load_admin_secret(store)
    if not admin_secret:
        print("No admin secret found. Start 'bouncer serve' first.", file=sys.stderr)
        return 1

    connect_host, port, base_url = _resolve_server_target(args)
    try:
        status, data = _admin_api_request(
            connect_host,
            port,
            "POST",
            "/admin/ui/login-code",
            {},
            admin_secret=admin_secret,
            timeout=3.0,
        )
    except (ConnectionRefusedError, TimeoutError, OSError, http.client.HTTPException):
        print(
            f"Error: could not reach bouncer server at {base_url}. Start 'bouncer serve' first.",
            file=sys.stderr,
        )
        return 1

    if status != 200 or not isinstance(data.get("login_url"), str) or not data["login_url"]:
        raw_err = str(data.get("error") or f"unexpected response (HTTP {status})")
        safe_err = sanitize_secret_text(raw_err, secrets_to_redact=(admin_secret,))
        print(f"Error: failed to mint UI login link: {safe_err}", file=sys.stderr)
        return 1

    login_url = data["login_url"]
    if args.no_browser:
        print(login_url)
    else:
        webbrowser.open(login_url)
        print("Opened bouncer UI in your browser.")
    return 0


# ------------------------------------------------------------------
# Grant commands (A3 / D4)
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

    ttl_seconds: float | None = None
    if args.ttl is not None:
        if not math.isfinite(args.ttl) or args.ttl <= 0:
            raise ValueError("--ttl must be a positive finite number of seconds")
        ttl_seconds = float(args.ttl)

    store = _build_store(args)
    admin_secret = _load_admin_secret(store)
    connect_host, port, base_url = _resolve_server_target(args)

    req_body: dict[str, Any] = {
        "name": name,
        "persistent": True,
        "mode": mode,
        "allowed_tools": allowed_tools,
        "allowed_providers": allowed_providers,
        "ttl_seconds": ttl_seconds,
        "owner": owner,
    }
    resp = _try_running_server_request(
        connect_host,
        port,
        "POST",
        "/admin/grants",
        req_body,
        admin_secret,
    )
    if resp is not None:
        status, data = resp
        if status in (200, 201) and isinstance(data.get("token"), str):
            out = dict(data)
            out["mcp_url"] = f"{base_url}/mcp/{data['token']}"
            print(json.dumps(out, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to create grant (HTTP {status})")
        safe_err = sanitize_secret_text(raw_err, secrets_to_redact=(admin_secret,))
        print(f"Error: {safe_err}", file=sys.stderr)
        return 1

    # Offline fallback: create PersistentGrantRecord directly in GrantStore (SHA-256 hash only).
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
        created_at=now,
        expires_at=expires_at,
        revoked=False,
        run_id=name,
        token_masked=_mask_token(raw_token),
    )
    grant_store.upsert(record)

    out = _persistent_record_public_view(record, now=now, base_url=base_url)
    out["token"] = raw_token
    out["mcp_url"] = f"{base_url}/mcp/{raw_token}"
    print(json.dumps(out, indent=2))
    return 0


def _cmd_grant_list(args: argparse.Namespace) -> int:
    store = _build_store(args)
    admin_secret = _load_admin_secret(store)
    connect_host, port, base_url = _resolve_server_target(args)

    resp = _try_running_server_request(
        connect_host,
        port,
        "GET",
        "/admin/grants",
        None,
        admin_secret,
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            print(json.dumps(data, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to list grants (HTTP {status})")
        safe_err = sanitize_secret_text(raw_err, secrets_to_redact=(admin_secret,))
        print(f"Error: {safe_err}", file=sys.stderr)
        return 1

    now = time.time()
    grants_path = _resolve_grants_path(args)
    records = GrantStore(grants_path).load_all()
    records.sort(key=lambda r: (r.revoked, -r.created_at))
    items = [_persistent_record_public_view(rec, now=now, base_url=base_url) for rec in records]
    print(json.dumps({"grants": items}, indent=2))
    return 0


def _cmd_grant_rotate(args: argparse.Namespace) -> int:
    identifier = str(args.identifier).strip()
    if not identifier or "/" in identifier:
        raise ValueError("Invalid grant name or ID.")

    store = _build_store(args)
    admin_secret = _load_admin_secret(store)
    connect_host, port, base_url = _resolve_server_target(args)

    resp = _try_running_server_request(
        connect_host,
        port,
        "POST",
        f"/admin/grants/{quote(identifier, safe='')}/rotate",
        {},
        admin_secret,
    )
    if resp is not None:
        status, data = resp
        if status == 200 and isinstance(data.get("token"), str):
            out = dict(data)
            out["mcp_url"] = f"{base_url}/mcp/{data['token']}"
            print(json.dumps(out, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to rotate grant (HTTP {status})")
        safe_err = sanitize_secret_text(raw_err, secrets_to_redact=(admin_secret,))
        print(f"Error: {safe_err}", file=sys.stderr)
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

    out = _persistent_record_public_view(target, now=now, base_url=base_url)
    out["token"] = new_token
    out["mcp_url"] = f"{base_url}/mcp/{new_token}"
    print(json.dumps(out, indent=2))
    return 0


def _cmd_grant_revoke(args: argparse.Namespace) -> int:
    identifier = str(args.identifier).strip()
    if not identifier or "/" in identifier:
        raise ValueError("Invalid grant name or ID.")

    store = _build_store(args)
    admin_secret = _load_admin_secret(store)
    connect_host, port, _ = _resolve_server_target(args)

    resp = _try_running_server_request(
        connect_host,
        port,
        "DELETE",
        f"/admin/grants/{quote(identifier, safe='')}",
        None,
        admin_secret,
    )
    if resp is not None:
        status, data = resp
        if status == 200:
            print(json.dumps(data, indent=2))
            return 0
        raw_err = str(data.get("error") or f"failed to revoke grant (HTTP {status})")
        safe_err = sanitize_secret_text(raw_err, secrets_to_redact=(admin_secret,))
        print(f"Error: {safe_err}", file=sys.stderr)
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
# Provider commands
# ------------------------------------------------------------------


def _cmd_provider_add(args: argparse.Namespace) -> int:
    if args.token_stdin and args.client_secret_stdin:
        print("Error: --token-stdin and --client-secret-stdin cannot be used together.", file=sys.stderr)
        return 2

    auth_mode = args.auth
    if auth_mode is None:
        auth_mode = "static" if args.token_stdin else "oauth"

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

    cfg_path = resolve_config_path(getattr(args, "config", None))
    entry = ProviderEntry(
        name=args.name,
        url=args.url,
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
    )

    store = _build_store(args)

    cfg = load_config(cfg_path)
    cfg.providers[entry.name] = entry
    save_config(cfg, cfg_path)

    cred_status: dict[str, Any] | None = None
    cred_updated = False
    if args.token_stdin:
        raw_token = sys.stdin.read().strip()
        if not raw_token:
            print("Error: empty token received on stdin.", file=sys.stderr)
            return 2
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
        store.save(entry.name, record)
        cred_status = record.safe_status_dict(now=now)
        cred_updated = True
    elif args.login:
        client_secret: str | None = None
        if args.client_secret_stdin:
            client_secret = sys.stdin.read().strip()
            if not client_secret:
                print("Error: empty client_secret received on stdin.", file=sys.stderr)
                return 2
        print(
            f"Starting OAuth 2.1 login for '{entry.name}' ({entry.url}) using {store.backend_name} store...",
            file=sys.stderr,
            flush=True,
        )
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
            timeout=args.http_timeout,
            login_timeout=args.login_timeout,
        )
        cred_status = record.safe_status_dict()
        cred_updated = True
    else:
        try:
            existing = store.load(entry.name)
        except OAuthError:
            existing = None
        if existing is not None:
            cred_status = existing.safe_status_dict()

    server_synced = False
    admin_secret = _load_admin_secret(store)
    if admin_secret:
        connect_host, port, _ = _resolve_server_target(args)
        sync_body: dict[str, Any] = {
            "name": entry.name,
            "url": entry.url,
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
        }
        resp = _try_running_server_request(
            connect_host,
            port,
            "POST",
            "/admin/providers",
            sync_body,
            admin_secret,
        )
        if resp is not None:
            st, _ = resp
            if st in (200, 201):
                server_synced = True
            if cred_updated and st in (200, 201, 403):
                rel = _try_running_server_request(
                    connect_host,
                    port,
                    "POST",
                    f"/admin/providers/{quote(entry.name, safe='')}/reload",
                    {},
                    admin_secret,
                )
                if rel is not None and rel[0] == 200:
                    server_synced = True

    payload = {
        "provider": entry.name,
        "url": entry.url,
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
        "config_path": str(cfg_path),
        "token_store": store.backend_name,
        "authenticated": cred_status is not None,
        "credential": cred_status,
        "server_synced": server_synced,
    }
    print(json.dumps(payload, indent=2))
    return 0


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
            "url": entry.url,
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
    existed = name in cfg.providers
    if existed:
        del cfg.providers[name]
        save_config(cfg, cfg_path)

    store = _build_store(args)
    creds_deleted = False
    if not args.keep_credentials:
        creds_deleted = store.delete(name)

    server_synced = False
    server_removed = False
    admin_secret = _load_admin_secret(store)
    if admin_secret:
        connect_host, port, _ = _resolve_server_target(args)
        qs = "?keep_credentials=1" if args.keep_credentials else ""
        resp = _try_running_server_request(
            connect_host,
            port,
            "DELETE",
            f"/admin/providers/{quote(name, safe='')}{qs}",
            None,
            admin_secret,
        )
        if resp is not None and resp[0] == 200:
            server_synced = True
            server_removed = bool(resp[1].get("removed", True))

    removed_any = existed or server_removed
    print(
        json.dumps(
            {
                "provider": name,
                "removed": removed_any,
                "credentials_deleted": creds_deleted,
                "config_path": str(cfg_path),
                "token_store": store.backend_name,
                "server_synced": server_synced,
            },
            indent=2,
        )
    )
    return 0 if (removed_any or creds_deleted) else 1


# ------------------------------------------------------------------
# Auth commands (C4 coordination + S11 no secrets in argv)
# ------------------------------------------------------------------


def _cmd_auth_login(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    existing = cfg.providers.get(name)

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
        timeout=args.http_timeout,
        login_timeout=args.login_timeout,
    )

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
        )
        save_config(cfg, cfg_path)

    server_reloaded = False
    admin_secret = _load_admin_secret(store)
    if admin_secret:
        connect_host, port, _ = _resolve_server_target(args)
        resp = _try_running_server_request(
            connect_host,
            port,
            "POST",
            f"/admin/providers/{quote(name, safe='')}/reload",
            {},
            admin_secret,
        )
        if resp is not None and resp[0] == 200:
            server_reloaded = True

    payload = {
        "provider": name,
        "token_store": store.backend_name,
        "authenticated": True,
        "server_reloaded": server_reloaded,
        **record.safe_status_dict(),
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_auth_refresh(args: argparse.Namespace) -> int:
    name = validate_provider_name(args.provider)
    store = _build_store(args)

    # C4: If a local bouncer server is running, delegate refresh through its single-flight lock.
    admin_secret = _load_admin_secret(store)
    if admin_secret:
        connect_host, port, _ = _resolve_server_target(args)
        resp = _try_running_server_request(
            connect_host,
            port,
            "POST",
            f"/admin/providers/{quote(name, safe='')}/refresh",
            {},
            admin_secret,
            timeout=max(3.0, float(args.http_timeout)),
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
                print(json.dumps(payload, indent=2))
                return 0
            if status != 404:
                raw_err = str(data.get("error") or f"Server refresh failed (HTTP {status})")
                safe_err = sanitize_secret_text(raw_err, secrets_to_redact=(admin_secret,))
                raise OAuthError(safe_err)

    record = store.load(name)
    if record is None:
        raise OAuthError(f"No stored credentials for '{name}'; run: bouncer auth login {name}")
    rotated = refresh_token(
        record,
        store=store,
        account=name,
        timeout=args.http_timeout,
    )
    payload = {
        "provider": name,
        "token_store": store.backend_name,
        "refreshed": True,
        "authenticated": True,
        "via_server": False,
        **rotated.safe_status_dict(),
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_auth_status(args: argparse.Namespace) -> int:
    store = _build_store(args)
    record = store.load(args.provider)
    if record is None:
        print(
            json.dumps(
                {
                    "provider": args.provider,
                    "token_store": store.backend_name,
                    "authenticated": False,
                },
                indent=2,
            )
        )
        return 1
    payload = {
        "provider": args.provider,
        "token_store": store.backend_name,
        "authenticated": True,
        **record.safe_status_dict(),
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_auth_logout(args: argparse.Namespace) -> int:
    store = _build_store(args)
    deleted = store.delete(args.provider)

    server_logged_out = False
    admin_secret = _load_admin_secret(store)
    if admin_secret:
        connect_host, port, _ = _resolve_server_target(args)
        resp = _try_running_server_request(
            connect_host,
            port,
            "POST",
            f"/admin/providers/{quote(args.provider, safe='')}/credentials",
            {"logout": True},
            admin_secret,
        )
        if resp is not None and resp[0] == 200:
            server_logged_out = True

    print(
        json.dumps(
            {
                "provider": args.provider,
                "token_store": store.backend_name,
                "deleted": deleted,
                "server_logged_out": server_logged_out,
            },
            indent=2,
        )
    )
    return 0


def _cmd_auth_set(args: argparse.Namespace) -> int:
    if not args.token_stdin:
        print("Error: --token-stdin is required (never pass secrets via argv).", file=sys.stderr)
        return 2
    raw_token = sys.stdin.read().strip()
    if not raw_token:
        print("Error: empty token received on stdin.", file=sys.stderr)
        return 2

    cfg_path = resolve_config_path(getattr(args, "config", None))
    cfg = load_config(cfg_path)
    existing = cfg.providers.get(args.provider)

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
    store.save(args.provider, record)

    server_reloaded = False
    admin_secret = _load_admin_secret(store)
    if admin_secret:
        connect_host, port, _ = _resolve_server_target(args)
        resp = _try_running_server_request(
            connect_host,
            port,
            "POST",
            f"/admin/providers/{quote(args.provider, safe='')}/reload",
            {},
            admin_secret,
        )
        if resp is not None and resp[0] == 200:
            server_reloaded = True

    payload = {
        "provider": args.provider,
        "token_store": store.backend_name,
        "authenticated": True,
        "server_reloaded": server_reloaded,
        **record.safe_status_dict(now=now),
    }
    print(json.dumps(payload, indent=2))
    return 0


# ------------------------------------------------------------------
# Serve command (S1, S11, C2, A3, D2)
# ------------------------------------------------------------------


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

    host = args.host if args.host is not None else cfg.server.host
    port = args.port if args.port is not None else cfg.server.port
    owner = args.owner if args.owner is not None else cfg.server.owner
    mode = args.mode if args.mode is not None else cfg.server.mode
    ttl = args.ttl if args.ttl is not None else cfg.server.ttl
    allowed_tools = _parse_allow_patterns(args.allow, fallback=cfg.server.allow)
    allowed_providers = _parse_allow_providers(args.allow_provider, fallback=cfg.server.allow_providers)
    allow_dynamic = False if args.no_dynamic_providers else cfg.server.allow_dynamic_providers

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
        )
        for entry in merged_entries.values()
    ]

    # S1: Persist `_admin` secret in the credential store unless --no-config is set.
    admin_secret = (
        f"adm_{secrets.token_urlsafe(32)}"
        if args.no_config
        else _load_or_create_admin_secret(store)
    )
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
            missing_auth.append((entry.name, entry.url))
            continue
        if rec is None:
            missing_auth.append((entry.name, entry.url))
        else:
            server.core.register_oauth_record(owner, entry.name, rec)

    # A3: Skip minting an anonymous grant when persistent named grants already exist
    # (unless --grant-token was explicitly requested).
    existing_persistent = [
        g
        for g in server.core.list_grants(base_url=server.display_base_url)
        if g.get("persistent") and not g.get("revoked")
    ]
    initial_grant: dict[str, Any] | None = None
    if args.grant_token is not None or not existing_persistent:
        run_id = f"serve-{int(time.time())}"
        try:
            initial_grant = server.core.mint_grant(
                owner=owner,
                workflow=args.workflow,
                lane=args.lane,
                run_id=run_id,
                allowed_tools=allowed_tools,
                allowed_providers=allowed_providers,
                mode=mode,
                ttl_seconds=ttl,
                token=args.grant_token,
                base_url=server.display_base_url,
            )
        except Exception:
            server.server_close()
            raise

    base_url = server.display_base_url
    server.start_background()

    # S11: Never print admin_secret or raw /mcp/<grant_token> URLs in startup logs.
    print("=== bouncer — MCP Gateway ===")
    print(f"Web UI:     {base_url}/ (run `bouncer ui` to sign in)")
    print(
        f"Listening:  {base_url} (store={store.backend_name}, mode={mode}, ttl={int(ttl)}s, "
        f"dynamic_providers={'on' if allow_dynamic else 'off'})"
    )
    print(f"Config:     {cfg_path if cfg_path is not None else '(disabled via --no-config)'}")
    print(f"Grants DB:  {grants_path if grants_path is not None else '(in-memory only)'}")
    if merged_entries:
        print(f"Providers:  {', '.join(f'{e.name}={e.url}' for e in merged_entries.values())}")
    else:
        print("Providers:  (none configured yet — add providers via `bouncer ui` or `bouncer provider add`)")

    if existing_persistent and initial_grant is None:
        loaded_names = ", ".join(str(g.get("name") or g["grant_id"]) for g in existing_persistent)
        print(f"Grants:     {len(existing_persistent)} persistent grant(s) loaded ({loaded_names})")
    elif initial_grant is not None:
        print(f"Allowlist:  {', '.join(allowed_tools)}")
        if initial_grant["allowed_providers"] != ["*"]:
            print(f"Grant providers: {', '.join(initial_grant['allowed_providers'])}")
        print(
            f"Grant ID:   {initial_grant['grant_id']} "
            f"(owner={owner}, wf={args.workflow}, lane={args.lane}, url={initial_grant['mcp_url_masked']})"
        )

    if missing_auth:
        print("\nWARNING — missing stored credentials for:", file=sys.stderr)
        for name, url in missing_auth:
            print(f"  bouncer auth login {name} --url {url}", file=sys.stderr)

    print("\nManage gateway (tokens and admin secrets are never printed in startup logs):")
    print("  Open Web UI:      bouncer ui")
    print("  Create MCP grant: bouncer grant add <name> --mode readonly")
    print("  List MCP grants:  bouncer grant list")
    print("\nPress Ctrl-C to stop.", flush=True)

    stop_event = threading.Event()

    def _handle_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    prev_sigterm = signal.signal(signal.SIGTERM, _handle_stop)
    prev_sigint = signal.signal(signal.SIGINT, _handle_stop)
    try:
        while not stop_event.is_set():
            stop_event.wait(timeout=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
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
    sub = parser.add_subparsers(dest="command", required=True)

    # ui
    ui_p = sub.add_parser("ui", help="Open an authenticated Web UI session via a single-use login link.")
    _add_server_target_args(ui_p)
    ui_p.add_argument(
        "--no-browser",
        action="store_true",
        help="Print the single-use login URL instead of opening the system browser.",
    )
    _add_sub_config_arg(ui_p)
    _add_store_args(ui_p)
    ui_p.set_defaults(func=_cmd_ui)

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
    g_add.add_argument("--ttl", type=float, default=None, help="Optional grant TTL in seconds (default: no expiry).")
    g_add.add_argument(
        "--no-expiry",
        action="store_true",
        help="Explicitly create a non-expiring named grant (default behavior for `grant add`).",
    )
    g_add.add_argument("--owner", default=None, help="Owner label bound to the grant (default from bouncer.toml or local).")
    _add_server_target_args(g_add)
    _add_grants_file_arg(g_add)
    _add_sub_config_arg(g_add)
    _add_store_args(g_add)
    g_add.set_defaults(func=_cmd_grant_add)

    g_list = grant_sub.add_parser("list", help="List grants without revealing raw capability tokens.")
    _add_server_target_args(g_list)
    _add_grants_file_arg(g_list)
    _add_sub_config_arg(g_list)
    _add_store_args(g_list)
    g_list.set_defaults(func=_cmd_grant_list)

    g_rotate = grant_sub.add_parser("rotate", help="Rotate a grant's capability token (shows new token once).")
    g_rotate.add_argument("identifier", metavar="NAME_OR_ID", help="Grant name or grant_id to rotate.")
    _add_server_target_args(g_rotate)
    _add_grants_file_arg(g_rotate)
    _add_sub_config_arg(g_rotate)
    _add_store_args(g_rotate)
    g_rotate.set_defaults(func=_cmd_grant_rotate)

    g_revoke = grant_sub.add_parser("revoke", help="Revoke a grant by name or grant_id.")
    g_revoke.add_argument("identifier", metavar="NAME_OR_ID", help="Grant name or grant_id to revoke.")
    _add_server_target_args(g_revoke)
    _add_grants_file_arg(g_revoke)
    _add_sub_config_arg(g_revoke)
    _add_store_args(g_revoke)
    g_revoke.set_defaults(func=_cmd_grant_revoke)

    # provider
    prov_parser = sub.add_parser("provider", help="Manage upstream MCP providers in bouncer.toml.")
    prov_sub = prov_parser.add_subparsers(dest="provider_command", required=True)

    p_add = prov_sub.add_parser("add", help="Add or update an upstream MCP provider.", allow_abbrev=False)
    p_add.add_argument("name", help="Provider identifier (e.g. linear, github, slack).")
    p_add.add_argument("--url", required=True, help="Upstream MCP server URL (https://..., or http://127.0.0.1:... for local).")
    p_add.add_argument(
        "--auth",
        choices=("oauth", "static"),
        default=None,
        help="Authentication mode: oauth (default) or static (auto-selected when --token-stdin is set).",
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
    p_add.add_argument("--login", action="store_true", help="Immediately run interactive OAuth 2.1 browser login.")
    p_add.add_argument("--token-stdin", action="store_true", help="Read static bearer token / API key from stdin into Keychain/file store.")
    p_add.add_argument("--no-browser", action="store_true", help="Do not auto-open the system browser during --login.")
    p_add.add_argument("--callback-port", type=int, default=0, help="Loopback callback port for --login (0 = ephemeral).")
    p_add.add_argument("--http-timeout", type=float, default=15.0, help="HTTP timeout in seconds.")
    p_add.add_argument("--login-timeout", type=float, default=180.0, help="Browser callback timeout in seconds.")
    _add_server_target_args(p_add)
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
    _add_server_target_args(p_rm)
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
    login_p.add_argument("--callback-port", type=int, default=0, help="Loopback callback port (0 = ephemeral).")
    login_p.add_argument("--no-browser", action="store_true", help="Do not auto-open the system browser.")
    login_p.add_argument("--http-timeout", type=float, default=15.0, help="HTTP timeout in seconds.")
    login_p.add_argument("--login-timeout", type=float, default=180.0, help="Browser callback timeout in seconds.")
    _add_server_target_args(login_p)
    _add_sub_config_arg(login_p)
    _add_store_args(login_p)
    login_p.set_defaults(func=_cmd_auth_login)

    refresh_p = auth_sub.add_parser("refresh", help="Refresh a stored OAuth 2.1 token and persist rotation.")
    refresh_p.add_argument("provider", help="Provider account label.")
    refresh_p.add_argument("--http-timeout", type=float, default=15.0, help="HTTP timeout in seconds.")
    _add_server_target_args(refresh_p)
    _add_sub_config_arg(refresh_p)
    _add_store_args(refresh_p)
    refresh_p.set_defaults(func=_cmd_auth_refresh)

    status_p = auth_sub.add_parser("status", help="Show non-secret credential status for a provider.")
    status_p.add_argument("provider", help="Provider account label.")
    _add_sub_config_arg(status_p)
    _add_store_args(status_p)
    status_p.set_defaults(func=_cmd_auth_status)

    logout_p = auth_sub.add_parser("logout", help="Delete stored credentials for a provider.")
    logout_p.add_argument("provider", help="Provider account label.")
    _add_server_target_args(logout_p)
    _add_sub_config_arg(logout_p)
    _add_store_args(logout_p)
    logout_p.set_defaults(func=_cmd_auth_logout)

    set_p = auth_sub.add_parser("set", help="Store a static bearer token or API key read from stdin.")
    set_p.add_argument("provider", help="Provider account label.")
    set_p.add_argument("--token-stdin", action="store_true", help="Read bearer token / API key from stdin.")
    set_p.add_argument("--url", default=None, help="Optional MCP server URL associated with this token.")
    set_p.add_argument("--auth-header", default=None, help="HTTP header name (default: Authorization or provider config).")
    set_p.add_argument("--auth-scheme", default=None, help="Header scheme prefix (default: Bearer; use '' for raw API key).")
    _add_server_target_args(set_p)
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
    serve_p.add_argument(
        "--mode",
        choices=("readonly", "shadow", "live"),
        default=None,
        help="Grant mode: readonly blocks writes; shadow intercepts writes; live forwards writes (default: shadow).",
    )
    serve_p.add_argument(
        "--grant-token",
        default=None,
        help="Reuse an existing capability token for the initial grant (keeps the same /mcp/<token> URL across restarts).",
    )
    serve_p.add_argument(
        "--allow",
        action="append",
        default=None,
        help='Comma-separated allowed tool patterns (repeatable), e.g. "linear__list_*,linear__get_*".',
    )
    serve_p.add_argument(
        "--allow-provider",
        action="append",
        default=None,
        metavar="PROVIDER",
        help='Comma-separated allowed provider names (repeatable), e.g. "linear" or "linear,github" (default: "*").',
    )
    serve_p.add_argument("--ttl", type=float, default=None, help="Initial ephemeral grant TTL in seconds (default: 3600).")
    serve_p.add_argument("--owner", default=None, help="Owner label bound to grants (default: local).")
    serve_p.add_argument("--workflow", default="interactive", help="Workflow label for audit logs.")
    serve_p.add_argument("--lane", default="proxy", help="Lane label for audit logs.")
    serve_p.add_argument("--upstream-timeout", type=float, default=30.0, help="Upstream HTTP timeout in seconds.")
    serve_p.add_argument("--quiet", action="store_true", help="Disable per-request stderr log lines.")
    serve_p.add_argument("--no-config", action="store_true", help="Do not load or save bouncer.toml (uses ephemeral admin secret and in-memory grants unless --grants-file is set).")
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
    except (OAuthError, GrantStoreError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


__all__ = ["build_parser", "main"]
