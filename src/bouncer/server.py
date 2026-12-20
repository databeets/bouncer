"""Capability-Enforcing MCP Gateway (`bouncer`, Streamable HTTP JSON-RPC 2.0).

Single credential chokepoint sitting between untrusted/ephemeral agent runs
(or local coding agents) and upstream MCP servers:
- Admin control plane (Unix socket IPC OR loopback-only + Bearer UI session token):
  - GET    /                                   (Web UI SPA shell when enable_ui=True)
  - GET    /login?code=...                     (302 redirect to /#code=... when enable_ui=True)
  - POST   /admin/ui/login-code                (Unix socket only: mint 60s single-use code)
  - POST   /admin/session/exchange             (same-origin: consume 60s code -> 12h Bearer session token)
  - POST   /admin/logout                       (invalidate current or ?all=1 UI session tokens)
  - GET    /admin/oauth-flash/<flash_id>       (single-use server-side OAuth callback status)
  - POST   /admin/reload                       (live reload bouncer.toml without dropping credentials)
  - POST   /admin/grants
  - GET    /admin/grants
  - PATCH  /admin/grants/<grant_id_or_name>
  - POST   /admin/grants/<grant_id_or_name>/rotate
  - DELETE /admin/grants/<grant_id_or_name>
  - POST   /admin/providers                    (dynamic provider registration; stdio/secrets Unix socket only)
  - GET    /admin/providers/<provider>/tools   (lazy cached tool list for a provider)
  - DELETE /admin/providers/<provider>         (dynamic provider removal; always deletes credentials)
  - POST   /admin/providers/<provider>/oauth/start
  - POST   /admin/providers/<provider>/refresh
  - POST   /admin/providers/<provider>/reload
  - POST   /admin/providers/<provider>/credentials (Unix socket only)
  - GET    /admin/audit
  - GET    /admin/health
  - GET    /admin/overview                     (?include_tools=1 to include tools_detail)
- Browser OAuth callback (loopback-only, state + RFC 9207 iss verified):
  - GET    /oauth/callback
- Agent data plane (Bearer capability token OR URL-slug grant pairing):
  - POST   /mcp                 (Authorization: Bearer <cap_token>)
  - POST   /mcp/<grant_token>   (no Authorization header required)
  - GET    /mcp[/<grant_token>] (SSE stream for notifications/tools/list_changed)
  - DELETE /mcp[/<grant_token>] (204 No Content)
- Liveness & readiness:
  - GET    /health

Pure Python stdlib; zero external dependencies.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import copy
import hashlib
import hmac
import html as html_lib
import io
import json
import math
import os
import queue
import re
import secrets
import select
import socket
import socketserver
import ssl
import stat
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import parse_qs, quote, unquote, urlsplit

from . import ui as _ui
from .audit_store import AuditStore, escape_log_field
from .config import (
    ProviderEntry,
    default_refresh_lock_path,
    load_config,
    safe_url_for_display,
    save_config,
    validate_auth_header,
    validate_auth_scheme,
    validate_stdio_secret_env_name,
)
from .grants_store import GrantStore, PersistentGrantRecord, sanitize_client_label
from .oauth import (
    OAuthError,
    OAuthLoginRequiredError,
    OAuthStoreError,
    OAuthStoreSaveError,
    OAuthTokenRecord,
    OAuthTokenStore,
    PendingOAuthFlow,
    complete_oauth_flow,
    cross_process_lock,
    refresh_token_ex as oauth_refresh_token_ex,
    revoke_oauth_token,
    sanitize_secret_text,
    start_oauth_flow,
)
from .policy import (
    VALID_GRANT_MODES,
    PolicyRule,
    ProviderPolicy,
    classify_tool,
    effective_mode_summary,
    evaluate_tool_policy,
    lint_policy_rules,
    make_exposed_name,
    resolve_effective_mode,
    split_exposed_name,
    tool_matches_allowlist,
)
from .protocol import (
    DEFAULT_MAX_JSON_DEPTH,
    ERR_INTERNAL,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND,
    ERR_PARSE,
    ERR_UNAUTHORIZED,
    ERR_UPSTREAM,
    MAX_BODY_BYTES,
    check_json_depth,
    extract_bearer_token,
    is_loopback_ip,
    jsonrpc_error,
    jsonrpc_result,
    redact_secrets,
)
from .stdio_upstream import StdioMcpClient, StdioTransportError, StdioUpstreamConfig
from .ui import (
    FAVICON_ICO_BYTES,
    FAVICON_PNG_BYTES,
    FAVICON_SVG,
    render_dashboard_html,
)
from .upstream import (
    UpstreamMcpClient,
    UpstreamTransportError,
    UpstreamUnauthorizedError,
)

BOUNCER_VERSION = "0.1.2"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_NEGOTIATED_PROTOCOL_VERSION = "2025-11-25"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_PENDING_OAUTH_FLOWS = 64
_PENDING_OAUTH_TTL_S = 600.0
_LOGIN_CODE_TTL_S = 60.0
_MAX_LOGIN_CODES = 16
_ADMIN_SESSION_TTL_S = 12 * 3600.0
_MAX_ADMIN_SESSIONS = 32
_OAUTH_FLASH_TTL_S = 120.0
_MAX_OAUTH_FLASHES = 64
_MAX_RECENT_SECRETS = 512
_GRANT_EXPIRY_GRACE_S = 60.0
_GRANT_PRUNE_THRESHOLD = 512
_GRANT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_STRICT_CONTENT_LENGTH_RE = re.compile(r"[0-9]+")
_RFC9110_HEADER_NAME_RE = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_SAVE_RETRY_BACKOFFS = (2.0, 5.0, 15.0, 60.0)
_DISCOVERY_BACKOFF_SCHEDULE = (5.0, 15.0, 60.0)
_UNKNOWN_TOOL_CACHE_TTL_S = 15.0
_LAST_SEEN_DEBOUNCE_S = 30.0
_HEADER_READ_DEADLINE_S = 5.0
_KEEPALIVE_TIMEOUT_S = 10.0
_BODY_READ_DEADLINE_S = 10.0
_MAX_SSE_PER_GRANT = 2
_MAX_SSE_TOTAL = 16
_TOOLS_LIST_BUDGET_S = 1.0
_AUDIT_DEFAULT_LIMIT = 200
_AUDIT_MAX_LIMIT = 2000
_MAX_TOOL_NAME_LEN = 128
_MAX_SCHEMA_DEPTH = 64
_STDIO_FORBIDDEN_BROWSER_KEYS = frozenset({"command", "args", "env", "cwd", "secret_env"})
_REVOKE_TIMEOUT_S = 5.0
_REFRESH_LOCK_TIMEOUT_S = 15.0

# Kept as an empty set for compatibility; per-provider policy replaces global demo names (S2/D2).
DEFAULT_WRITE_TOOLS: frozenset[str] = frozenset()


class NeedsAuthError(Exception):
    """Raised when an upstream token cannot be refreshed and user re-auth is required."""

    def __init__(
        self,
        provider: str,
        login_url: str,
        detail: str,
        *,
        hint: str | None = None,
    ) -> None:
        super().__init__(detail)
        self.provider = provider
        self.login_url = login_url
        self.detail = detail
        self.hint = hint or "Pause card in needs-auth and ask owner to re-authenticate provider."


class UpstreamError(Exception):
    """Raised for transient upstream transport or 5xx errors."""

    def __init__(self, provider: str, status: int | None, detail: str) -> None:
        super().__init__(detail)
        self.provider = provider
        self.status = status
        self.detail = detail


class ProviderOAuthCallbackError(OAuthError):
    """OAuth callback error preserving the associated provider name when known."""

    def __init__(self, message: str, *, provider: str | None = None) -> None:
        super().__init__(message)
        self.provider = provider


class ProviderExistsError(ValueError):
    """Raised when adding a provider whose name already exists (HTTP 409, T2)."""


class SavePendingError(OAuthError):
    """Raised when reloading credentials while a rotated token save is pending (HTTP 409, T13)."""


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    mcp_url: str = ""
    reauth_url: str = ""
    client_id: str | None = None
    expiring_soon_seconds: int = 3600
    token_store: OAuthTokenStore | None = None
    store_account: str | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)
    auth_mode: str = "oauth"
    scope: str | None = None
    resource: str | None = None
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    read_tools: tuple[str, ...] = ()
    write_tools: tuple[str, ...] = ()
    trust_annotations: bool = True
    name_heuristic: bool = False
    allow_unverified_pkce: bool = False
    allow_missing_iss: bool = False
    transport: str = "http"
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    secret_env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    revocation_endpoint: str | None = None

    @classmethod
    def from_entry(
        cls,
        entry: ProviderEntry,
        *,
        token_store: OAuthTokenStore | None = None,
        store_account: str | None = None,
        existing: ProviderConfig | None = None,
    ) -> ProviderConfig:
        """Build a runtime `ProviderConfig` from a validated `ProviderEntry` (T33)."""
        return cls(
            name=entry.name,
            mcp_url=entry.url,
            reauth_url=existing.reauth_url if existing is not None else "",
            client_id=entry.client_id,
            expiring_soon_seconds=existing.expiring_soon_seconds if existing is not None else 3600,
            token_store=existing.token_store if existing is not None else token_store,
            store_account=(
                existing.store_account
                if existing is not None
                else (store_account if store_account is not None else entry.name)
            ),
            extra_headers=dict(existing.extra_headers) if existing is not None else {},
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
            secret_env=dict(getattr(entry, "secret_env", {}) or {}),
            cwd=entry.cwd,
            revocation_endpoint=existing.revocation_endpoint if existing is not None else None,
        )


@dataclass
class CredentialState:
    access_token: str
    refresh_token: str
    expires_at: float
    revoked: bool = False
    last_error: str | None = None
    refresh_count: int = 0
    last_refreshed_at: float | None = None
    oauth_record: OAuthTokenRecord | None = None
    save_pending: bool = False
    save_error: str | None = None
    tombstone: int = 0


@dataclass
class _LoginCodeEntry:
    created_at: float
    expires_at: float


@dataclass
class _AdminSessionEntry:
    created_at: float
    expires_at: float


@dataclass
class _OAuthFlashEntry:
    ok: bool
    provider: str
    message: str
    created_at: float
    expires_at: float


def _mask_token(token: str) -> str:
    """Return a non-secret recognizable display mask for a capability token."""
    if token.startswith("cap_") and len(token) >= 12:
        return f"cap_…{token[-4:]}"
    if len(token) >= 12:
        return f"{token[:3]}…{token[-4:]}"
    return "…"


def _is_loopback_bind_host(host: str) -> bool:
    cleaned = host.strip().lower().strip("[]")
    if cleaned in _LOOPBACK_HOSTS:
        return True
    return is_loopback_ip(cleaned)


def _is_loopback_host(host_header: str | None) -> bool:
    """Verify HTTP Host header targets a loopback hostname (blocks DNS rebinding)."""
    if not host_header or any(ch.isspace() or ord(ch) < 32 for ch in host_header):
        return False
    try:
        parsed = urlsplit(f"//{host_header}")
        _ = parsed.port
    except ValueError:
        return False
    if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname in _LOOPBACK_HOSTS


def _is_allowed_loopback_origin(
    origin_header: str,
    bound_port: int,
    *,
    scheme: str = "http",
) -> bool:
    """Verify an Origin header is same-origin loopback on bouncer's bound scheme and port."""
    if not origin_header or origin_header == "null":
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in origin_header):
        return False
    expected_scheme = scheme.lower()
    default_port = 443 if expected_scheme == "https" else 80
    try:
        parsed = urlsplit(origin_header)
        port = parsed.port if parsed.port is not None else default_port
    except ValueError:
        return False
    if parsed.scheme.lower() != expected_scheme:
        return False
    if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname in _LOOPBACK_HOSTS and port == bound_port


def _normalize_url_binding(url: str) -> str:
    """Normalize a URL to lowercase scheme/host, normalized port, stripped trailing slash, no query/fragment (T2)."""
    if not isinstance(url, str):
        return ""
    raw = url.strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return ""
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    if not scheme or not hostname:
        return ""
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    host_fmt = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt
    path = (parts.path or "").rstrip("/")
    return f"{scheme}://{netloc}{path}"


def _credential_matches_provider(pcfg: ProviderConfig, record: OAuthTokenRecord) -> bool:
    """Verify stored credential's `mcp_url` and `resource` match `pcfg.mcp_url` (T2)."""
    rec_mcp = (record.mcp_url or "").strip()
    rec_res = (record.resource or "").strip()
    if pcfg.transport == "stdio":
        if not rec_mcp and not rec_res:
            return True
        if not pcfg.mcp_url.strip():
            return False
        expected = _normalize_url_binding(pcfg.mcp_url)
        if not expected:
            return False
        if rec_mcp and _normalize_url_binding(rec_mcp) != expected:
            return False
        if rec_res and _normalize_url_binding(rec_res) != expected:
            return False
        return True

    expected = _normalize_url_binding(pcfg.mcp_url)
    if not expected:
        return False
    if rec_mcp and _normalize_url_binding(rec_mcp) != expected:
        return False
    if rec_res and _normalize_url_binding(rec_res) != expected:
        return False
    return True


def _validate_tool_name(name: Any) -> bool:
    """Validate upstream MCP tool name: non-empty str, <=128 chars, no ASCII/C1 control chars (T28)."""
    if not isinstance(name, str) or not (1 <= len(name) <= _MAX_TOOL_NAME_LEN):
        return False
    return not any(ord(ch) < 32 or (127 <= ord(ch) <= 159) for ch in name)


def _is_valid_jsonrpc_id(value: Any) -> bool:
    """Return True iff `value` is a valid JSON-RPC 2.0 id (str, int, or None; never bool/float/dict/list)."""
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    return isinstance(value, (str, int))


def _is_socket_closed(sock: socket.socket) -> bool:
    """Best-effort immediate EOF check for plain TCP SSE client sockets (T15)."""
    if isinstance(sock, ssl.SSLSocket):
        return False
    try:
        rlist, _, _ = select.select([sock], [], [], 0.0)
    except (OSError, ValueError):
        return True
    if not rlist:
        return False
    try:
        data = sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        return len(data) == 0
    except BlockingIOError:
        return False
    except OSError:
        return True


def _validate_grant_name(name: str | None) -> str | None:
    if name is None:
        return None
    if not isinstance(name, str):
        raise ValueError("grant name must be a string")
    cleaned = name.strip()
    if not cleaned:
        return None
    if _GRANT_NAME_RE.fullmatch(cleaned) is None:
        raise ValueError(
            f"Invalid grant name {name!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$"
        )
    return cleaned


def _validate_ttl_seconds(ttl_seconds: Any) -> float | None:
    """Validate optional TTL (S7): None (no expiry) or finite positive float."""
    if ttl_seconds is None:
        return None
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise ValueError("ttl_seconds must be a positive finite number or null")
    val = float(ttl_seconds)
    if not math.isfinite(val) or val <= 0:
        raise ValueError("ttl_seconds must be a positive finite number or null")
    return val


def _coerce_error_code(raw_code: Any, default: int = ERR_UPSTREAM) -> int:
    """Defensively coerce an upstream JSON-RPC error code to int (S8)."""
    if isinstance(raw_code, bool):
        return default
    if isinstance(raw_code, int):
        return raw_code
    if isinstance(raw_code, float):
        if not math.isfinite(raw_code) or not raw_code.is_integer():
            return default
        return int(raw_code)
    if isinstance(raw_code, str):
        try:
            return int(raw_code)
        except (TypeError, ValueError):
            return default
    return default


def _coerce_expires_in(raw_value: Any, default: float = 3600.0) -> float:
    """Defensively coerce an OAuth expires_in field to a positive finite float (S8)."""
    if isinstance(raw_value, bool):
        return default
    if isinstance(raw_value, (int, float)):
        val = float(raw_value)
    elif isinstance(raw_value, str) and raw_value.strip():
        try:
            val = float(raw_value.strip())
        except ValueError:
            return default
    else:
        return default
    if not math.isfinite(val) or val <= 0:
        return default
    return val


def _normalize_policy_rules(
    policy_rules: Sequence[PolicyRule | Mapping[str, Any]] | None,
) -> tuple[PolicyRule, ...]:
    """Validate and normalize grant-level ordered policy rules (A4)."""
    if policy_rules is None:
        return ()
    if isinstance(policy_rules, (str, bytes)) or not isinstance(policy_rules, Sequence):
        raise ValueError("policy_rules must be a list of {match, mode} objects")
    out: list[PolicyRule] = []
    for item in policy_rules:
        if isinstance(item, PolicyRule):
            out.append(item)
        elif isinstance(item, Mapping):
            out.append(PolicyRule.from_dict(item))
        else:
            raise ValueError("each entry in policy_rules must be an object with 'match' and 'mode'")
    return tuple(out)


def _normalize_allowed_providers(
    allowed_providers: Sequence[str] | None,
    *,
    known_providers: set[str],
) -> tuple[str, ...]:
    """Normalize and validate grant-level provider scoping (`('*',)` or ordered provider names)."""
    if allowed_providers is None:
        return ("*",)
    if isinstance(allowed_providers, (str, bytes)) or not isinstance(allowed_providers, Sequence):
        raise ValueError("allowed_providers must be a list of non-empty strings")
    if len(allowed_providers) == 0:
        raise ValueError("allowed_providers must not be empty")
    cleaned: list[str] = []
    seen: set[str] = set()
    has_wildcard = False
    for item in allowed_providers:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("allowed_providers must be a list of non-empty strings")
        val = item.strip()
        if val == "*":
            has_wildcard = True
        elif val not in seen:
            seen.add(val)
            cleaned.append(val)
    if has_wildcard:
        return ("*",)
    if known_providers:
        unknown = [p for p in cleaned if p not in known_providers]
        if unknown:
            raise ValueError(f"Unknown provider(s): {', '.join(unknown)}")
    return tuple(cleaned)


def _render_login_required_fallback(
    *,
    display_host_port: str,
    csp_nonce: str,
    error_message: str | None = None,
) -> str:
    """Minimal static HTML sign-in gate (zero embedded secrets)."""
    host_escaped = html_lib.escape(display_host_port, quote=True)
    heading = "Sign-in link invalid or expired" if error_message else "Sign in to bouncer"
    detail = (
        html_lib.escape(error_message, quote=True)
        if error_message
        else "This admin dashboard is protected by a short-lived local login link."
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '  <meta name="color-scheme" content="light dark">\n'
        "  <title>bouncer — Sign In Required</title>\n"
        f'  <style nonce="{csp_nonce}">\n'
        "    body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; "
        "margin: 0; padding: 2rem; background: #0f172a; color: #f8fafc; }\n"
        "    main { max-width: 34rem; margin: 4rem auto; padding: 2rem; "
        "border-radius: 0.75rem; background: #1e293b; border: 1px solid #334155; }\n"
        "    h1 { margin: 0 0 0.75rem; font-size: 1.35rem; }\n"
        "    p { margin: 0 0 1rem; color: #cbd5e1; line-height: 1.5; }\n"
        "    pre { padding: 0.75rem 1rem; border-radius: 0.5rem; background: #0f172a; "
        "color: #38bdf8; overflow-x: auto; }\n"
        "    .meta { font-size: 0.85rem; color: #94a3b8; }\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <main>\n"
        f"    <h1>{html_lib.escape(heading, quote=True)}</h1>\n"
        f"    <p>{detail}</p>\n"
        "    <p>Run the following command in your terminal to open an authenticated session:</p>\n"
        "    <pre><code>bouncer ui</code></pre>\n"
        f'    <p class="meta">Gateway: {host_escaped}</p>\n'
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )


@dataclass
class Grant:
    grant_id: str
    token_hash: str
    owner: str
    workflow: str
    lane: str
    run_id: str
    allowed_tools: tuple[str, ...]
    mode: str  # "readonly" | "shadow" | "live"
    created_at: float
    expires_at: float | None
    revoked: bool = False
    token_masked: str = ""
    allowed_providers: tuple[str, ...] = ("*",)
    policy_rules: tuple[PolicyRule, ...] = ()
    name: str | None = None
    persistent: bool = False
    last_seen_at: float | None = None
    last_seen_client: str | None = None

    def allows_tool(self, tool_name: str) -> bool:
        return tool_matches_allowlist(tool_name, self.allowed_tools)

    def allows_provider(self, provider: str) -> bool:
        return "*" in self.allowed_providers or provider in self.allowed_providers

    def to_persistent_record(self) -> PersistentGrantRecord:
        return PersistentGrantRecord(
            grant_id=self.grant_id,
            name=self.name,
            token_hash=self.token_hash,
            owner=self.owner,
            workflow=self.workflow,
            lane=self.lane,
            mode=self.mode,
            allowed_tools=list(self.allowed_tools),
            allowed_providers=list(self.allowed_providers),
            policy_rules=[r.to_dict() for r in self.policy_rules],
            created_at=self.created_at,
            expires_at=self.expires_at,
            revoked=self.revoked,
            last_seen_at=self.last_seen_at,
            last_seen_client=self.last_seen_client,
            run_id=self.run_id,
            token_masked=self.token_masked,
        )

    @classmethod
    def from_persistent_record(cls, rec: PersistentGrantRecord) -> Grant:
        # R21: Empty allowed_providers [] fails closed (zero providers allowed).
        return cls(
            grant_id=rec.grant_id,
            token_hash=rec.token_hash,
            owner=rec.owner,
            workflow=rec.workflow,
            lane=rec.lane,
            run_id=rec.run_id or rec.name or rec.grant_id,
            allowed_tools=tuple(rec.allowed_tools),
            allowed_providers=tuple(rec.allowed_providers),
            policy_rules=tuple(PolicyRule.from_dict(r) for r in rec.policy_rules),
            mode=rec.mode if rec.mode in VALID_GRANT_MODES else "readonly",
            created_at=rec.created_at,
            expires_at=rec.expires_at,
            revoked=rec.revoked,
            token_masked=rec.token_masked or "…",
            name=rec.name,
            persistent=True,
            last_seen_at=rec.last_seen_at,
            last_seen_client=sanitize_client_label(rec.last_seen_client),
        )

    def public_view(
        self,
        *,
        now: float | None = None,
        base_url: str | None = None,
        known_tools: Sequence[str] = (),
    ) -> dict[str, Any]:
        current = time.time() if now is None else now
        expires_in = (
            None if self.expires_at is None else max(0.0, round(self.expires_at - current, 1))
        )
        mcp_path = f"/mcp/{self.token_masked}" if self.token_masked else "/mcp/…"
        mcp_url_masked = f"{base_url.rstrip('/')}{mcp_path}" if base_url else mcp_path
        return {
            "grant_id": self.grant_id,
            "name": self.name,
            "persistent": self.persistent,
            "owner": self.owner,
            "workflow": self.workflow,
            "lane": self.lane,
            "run_id": self.run_id,
            "allowed_tools": list(self.allowed_tools),
            "allowed_providers": list(self.allowed_providers),
            "policy_rules": [r.to_dict() for r in self.policy_rules],
            "mode": self.mode,
            "effective_mode": effective_mode_summary(self.mode, self.policy_rules),
            "policy_warnings": lint_policy_rules(
                self.policy_rules,
                allowed_tools=self.allowed_tools,
                known_tools=known_tools,
            ),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "expires_in_seconds": expires_in,
            "revoked": self.revoked,
            "last_seen_at": self.last_seen_at,
            "last_seen_client": self.last_seen_client,
            "mcp_url_masked": mcp_url_masked,
        }


@dataclass
class CachedTool:
    provider: str
    upstream_name: str
    exposed_name: str
    definition: dict[str, Any]
    is_read_only: bool
    classification_reason: str = "default:fail_closed"
    raw_tool_def: dict[str, Any] = field(default_factory=dict)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _parse_mcp_route(path: str) -> tuple[bool, str | None]:
    """Return (is_mcp_route, url_grant_token_or_none) for /mcp or /mcp/<grant_token>."""
    if path == "/mcp":
        return True, None
    if path.startswith("/mcp/"):
        slug = path[len("/mcp/") :]
        if slug and "/" not in slug:
            return True, slug
    return False, None


class BouncerCore:
    """Thread-safe core enforcing grants, shadow mode, dynamic providers, single-flight refresh, and redaction."""

    def __init__(
        self,
        *,
        admin_secret: str | None = None,
        providers: list[ProviderConfig] | None = None,
        write_tools_override: frozenset[str] = DEFAULT_WRITE_TOOLS,
        upstream_timeout_s: float = 10.0,
        log_requests: bool = False,
        log_stream: TextIO | None = None,
        ssl_context: ssl.SSLContext | None = None,
        config_path: Path | None = None,
        token_store: OAuthTokenStore | None = None,
        grants_store: GrantStore | None = None,
        allow_dynamic_providers: bool = True,
        default_owner: str = "local",
        tool_cache_ttl_s: float = 60.0,
        max_audit_entries: int = 2000,
        audit_dir: Path | str | None = None,
        audit_retention_days: int = 30,
        socket_path: Path | str | None = None,
        refresh_lock_path: Path | str | None = None,
        tools_list_budget_s: float = _TOOLS_LIST_BUDGET_S,
    ) -> None:
        # T24 (F2): TCP _admin bearer auth is removed; keep admin_secret optional only for redaction compatibility.
        self._admin_secret: str | None = (
            admin_secret if isinstance(admin_secret, str) and admin_secret else None
        )
        self._providers: dict[str, ProviderConfig] = {p.name: p for p in (providers or [])}
        self._write_tools_override = write_tools_override
        self._upstream_timeout_s = upstream_timeout_s
        self._log_requests = log_requests
        self._log_stream = log_stream
        self._ssl_context = ssl_context
        self._config_path = Path(config_path).expanduser() if config_path is not None else None
        self._token_store = token_store
        self._grants_store = grants_store
        self._allow_dynamic_providers = bool(allow_dynamic_providers)
        self._default_owner = default_owner.strip() or "local"
        self._tool_cache_ttl_s = max(0.0, float(tool_cache_ttl_s))
        self._tools_list_budget_s = max(0.05, float(tools_list_budget_s))
        self._max_audit_entries = max(1, int(max_audit_entries))
        self._socket_path: Path | None = (
            Path(socket_path).expanduser() if socket_path is not None and str(socket_path).strip() else None
        )
        self._refresh_lock_path: Path | None = self._resolve_refresh_lock_path(
            token_store=token_store,
            config_path=self._config_path,
            audit_dir=audit_dir,
            grants_store=grants_store,
            socket_path=self._socket_path,
            explicit=refresh_lock_path,
        )
        self._upstream = UpstreamMcpClient(
            timeout_s=upstream_timeout_s,
            ssl_context=ssl_context,
            client_version=BOUNCER_VERSION,
        )

        self._state_lock = threading.Lock()
        self._config_lock = threading.Lock()
        self._sse_lock = threading.Lock()
        self._grants_by_id: dict[str, Grant] = {}
        self._grant_id_by_hash: dict[str, str] = {}
        self._grants_load_error: str | None = None
        self._last_seen_persisted: dict[str, tuple[float, str | None]] = {}
        self._credentials: dict[tuple[str, str], CredentialState] = {}
        self._refresh_locks: dict[str, threading.Lock] = {}
        self._credential_tombstones: dict[str, int] = {}
        self._provider_tools: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._last_discovered_at: dict[tuple[str, str], float] = {}
        self._discovery_errors: dict[tuple[str, str], str] = {}
        self._discovery_needs_auth: dict[tuple[str, str], dict[str, Any]] = {}
        self._discovery_locks: dict[tuple[str, str], threading.Lock] = {}
        self._discovery_in_flight: set[tuple[str, str]] = set()
        self._discovery_sync_events: dict[tuple[str, str], tuple[threading.Event, float]] = {}
        self._discovery_failures: dict[tuple[str, str], int] = {}
        self._discovery_backoff_until: dict[tuple[str, str], float] = {}
        self._unknown_tool_cache: dict[tuple[str, str, str], float] = {}
        self._unknown_tool_rediscover_after: dict[tuple[str, str], float] = {}
        self._discovery_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=16,
            thread_name_prefix="bouncer-discover",
        )
        self._tool_cache: dict[tuple[str, str, str], CachedTool] = {}
        self._tool_cache_by_exposed: dict[tuple[str, str], CachedTool] = {}
        self._audit_store = AuditStore(
            audit_dir,
            retention_days=audit_retention_days,
            max_memory_entries=self._max_audit_entries,
        )
        self._recent_secrets: deque[str] = deque(maxlen=_MAX_RECENT_SECRETS)
        self._known_secrets: set[str] = set()
        if self._admin_secret:
            self._known_secrets.add(self._admin_secret)
        self._active_stdio_secrets: dict[str, set[str]] = {}
        for pcfg in self._providers.values():
            self._register_provider_env_secrets_locked(pcfg)
        self._pending_oauth: dict[str, PendingOAuthFlow] = {}
        self._provider_client_secrets: dict[str, str] = {}
        self._provider_revocation_endpoints: dict[str, str] = {}
        self._login_codes: dict[str, _LoginCodeEntry] = {}
        self._ui_sessions: dict[str, _AdminSessionEntry] = {}
        self._oauth_flashes: dict[str, _OAuthFlashEntry] = {}
        self._sse_subscribers: dict[str, set[queue.Queue[str | None]]] = {}
        self._sse_meta: dict[queue.Queue[str | None], tuple[str, tuple[str, ...]]] = {}
        self._stdio_clients: dict[str, StdioMcpClient] = {}
        self._stdio_owner_keys: dict[str, str] = {}

        # R8: Background pending-save retry loop state
        self._save_retry_event = threading.Event()
        self._save_retry_stop = threading.Event()
        self._save_retry_thread: threading.Thread | None = None
        self._save_retry_backoffs: dict[tuple[str, str], tuple[int, float]] = {}
        self._shutdown_done = False

        if self._grants_store is not None:
            # T5: Hold server-lifetime owner lock so offline CLI refuses concurrent writes.
            self._grants_store.acquire_owner_lock(socket_path=self._socket_path)
            try:
                loaded_grants = self._grants_store.load_all()
                self._grants_load_error = getattr(self._grants_store, "load_error", None)
                for rec in loaded_grants:
                    grant = Grant.from_persistent_record(rec)
                    self._grants_by_id[grant.grant_id] = grant
                    self._grant_id_by_hash[grant.token_hash] = grant.grant_id
            except Exception:
                with contextlib.suppress(Exception):
                    self._grants_store.release_owner_lock()
                raise

    @staticmethod
    def _resolve_refresh_lock_path(
        *,
        token_store: OAuthTokenStore | None,
        config_path: Path | None,
        audit_dir: Path | str | None,
        grants_store: GrantStore | None,
        socket_path: Path | str | None,
        explicit: Path | str | None = None,
    ) -> Path | None:
        if explicit is not None and str(explicit).strip():
            return Path(explicit).expanduser()
        store_path = getattr(token_store, "path", None) if token_store is not None else None
        if store_path is not None and str(store_path).strip():
            return default_refresh_lock_path(base_dir=Path(store_path).expanduser().parent)
        if config_path is not None:
            return default_refresh_lock_path(base_dir=config_path.parent)
        if socket_path is not None and str(socket_path).strip():
            return default_refresh_lock_path(base_dir=Path(socket_path).expanduser().parent)
        if grants_store is not None:
            return default_refresh_lock_path(base_dir=grants_store.path.parent)
        if audit_dir is not None and str(audit_dir).strip():
            return default_refresh_lock_path(base_dir=Path(audit_dir).expanduser())
        if token_store is not None and getattr(token_store, "backend_name", None) == "keychain":
            return default_refresh_lock_path()
        return None

    def set_admin_socket_path(self, socket_path: Path | str | None) -> None:
        """Record the active Unix admin socket path in the GrantStore owner lock (T5)."""
        norm = (
            Path(socket_path).expanduser()
            if socket_path is not None and str(socket_path).strip()
            else None
        )
        with self._state_lock:
            self._socket_path = norm
            if self._refresh_lock_path is None and norm is not None:
                self._refresh_lock_path = default_refresh_lock_path(base_dir=norm.parent)
        if self._grants_store is not None:
            self._grants_store.acquire_owner_lock(socket_path=norm)

    def _emit_warning(self, message: str) -> None:
        stream = self._log_stream if self._log_stream is not None else sys.stderr
        safe_msg = redact_secrets(message, self._secrets_snapshot())
        with contextlib.suppress(OSError):
            stream.write(f"[bouncer] warning: {escape_log_field(safe_msg, max_len=512)}\n")
            stream.flush()

    def shutdown(self) -> None:
        """Stop background retries, wait for refreshes, flush pending saves, close SSE/stdio, release owner lock."""
        with self._state_lock:
            if self._shutdown_done:
                return
            self._shutdown_done = True
            retry_thread = self._save_retry_thread
            lock_names = sorted(set(self._providers.keys()) | set(self._refresh_locks.keys()))
        self._save_retry_stop.set()
        self._save_retry_event.set()
        if retry_thread is not None and retry_thread is not threading.current_thread():
            retry_thread.join(timeout=2.0)

        # T13: Wait for any in-flight refresh per provider before final pending-save flush.
        wait_limit = min(max(self._upstream_timeout_s + 2.0, 2.0), _REFRESH_LOCK_TIMEOUT_S)
        for pname in lock_names:
            lock = self._get_refresh_lock(pname)
            if lock.acquire(timeout=wait_limit):
                lock.release()

        self.flush_pending_saves()
        self.close_all_sse_streams()

        with self._state_lock:
            stdio_clients = list(self._stdio_clients.values())
            self._stdio_clients.clear()
            self._stdio_owner_keys.clear()
        for client in stdio_clients:
            with contextlib.suppress(Exception):
                client.close()

        self._discovery_pool.shutdown(wait=False, cancel_futures=True)
        if self._grants_store is not None:
            with contextlib.suppress(Exception):
                self._grants_store.release_owner_lock()

    # ------------------------------------------------------------------
    # SSE subscriptions for notifications/tools/list_changed (P1/T15/T19)
    # ------------------------------------------------------------------

    def subscribe_sse(
        self,
        grant_id: str,
        *,
        allowed_providers: tuple[str, ...] = ("*",),
    ) -> queue.Queue[str | None]:
        q: queue.Queue[str | None] = queue.Queue(maxsize=64)
        with self._sse_lock:
            self._sse_subscribers.setdefault(grant_id, set()).add(q)
            self._sse_meta[q] = (grant_id, tuple(allowed_providers))
        return q

    def try_subscribe_sse(
        self,
        grant_id: str,
        *,
        allowed_providers: tuple[str, ...] = ("*",),
        max_per_grant: int = _MAX_SSE_PER_GRANT,
        max_total: int = _MAX_SSE_TOTAL,
    ) -> queue.Queue[str | None] | None:
        """Subscribe an SSE client only if per-grant and global stream caps permit (T15)."""
        q: queue.Queue[str | None] = queue.Queue(maxsize=64)
        with self._sse_lock:
            total = sum(len(bucket) for bucket in self._sse_subscribers.values())
            per_grant = len(self._sse_subscribers.get(grant_id, ()))
            if per_grant >= max_per_grant or total >= max_total:
                return None
            self._sse_subscribers.setdefault(grant_id, set()).add(q)
            self._sse_meta[q] = (grant_id, tuple(allowed_providers))
        return q

    def unsubscribe_sse(self, grant_id: str, q: queue.Queue[str | None]) -> None:
        with self._sse_lock:
            self._sse_meta.pop(q, None)
            bucket = self._sse_subscribers.get(grant_id)
            if bucket is not None:
                bucket.discard(q)
                if not bucket:
                    self._sse_subscribers.pop(grant_id, None)

    @staticmethod
    def _push_sse_item(q: queue.Queue[str | None], item: str | None) -> bool:
        try:
            q.put_nowait(item)
            return True
        except queue.Full:
            with contextlib.suppress(queue.Empty):
                q.get_nowait()
            try:
                q.put_nowait(item)
                return True
            except queue.Full:
                return False

    def notify_tools_list_changed(
        self,
        *,
        grant_ids: Iterable[str] | None = None,
        provider: str | None = None,
    ) -> int:
        """Emit MCP `notifications/tools/list_changed` scoped to eligible grants (P1/T19)."""
        payload = 'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n\n'
        with self._state_lock:
            grant_providers_snapshot = {
                gid: g.allowed_providers
                for gid, g in self._grants_by_id.items()
            }
        allowed_grant_set = set(grant_ids) if grant_ids is not None else None
        targets: list[queue.Queue[str | None]] = []
        with self._sse_lock:
            for gid, bucket in self._sse_subscribers.items():
                if allowed_grant_set is not None and gid not in allowed_grant_set:
                    continue
                for q in bucket:
                    if provider is not None:
                        meta = self._sse_meta.get(q)
                        live_allowed = grant_providers_snapshot.get(
                            gid, meta[1] if meta is not None else ()
                        )
                        if "*" not in live_allowed and provider not in live_allowed:
                            continue
                    targets.append(q)
        delivered = 0
        for q in targets:
            if self._push_sse_item(q, payload):
                delivered += 1
        return delivered

    def close_grant_sse_streams(self, grant_id: str) -> int:
        """Immediately close all active SSE streams for `grant_id` (T5/T19)."""
        with self._sse_lock:
            targets = list(self._sse_subscribers.get(grant_id, ()))
        for q in targets:
            self._push_sse_item(q, None)
        return len(targets)

    def close_all_sse_streams(self) -> None:
        """Signal all active SSE stream subscribers to exit cleanly on shutdown."""
        with self._sse_lock:
            targets = [q for bucket in self._sse_subscribers.values() for q in bucket]
        for q in targets:
            self._push_sse_item(q, None)

    @property
    def allow_dynamic_providers(self) -> bool:
        return self._allow_dynamic_providers

    @property
    def config_path(self) -> Path | None:
        return self._config_path

    @property
    def default_owner(self) -> str:
        return self._default_owner

    def _token_store_backend_name(self) -> str:
        if self._token_store is None:
            return "memory"
        return str(getattr(self._token_store, "backend_name", "memory"))

    def _register_provider_env_secrets_locked(self, pcfg: ProviderConfig) -> None:
        if pcfg.transport == "stdio":
            for val in pcfg.env.values():
                if val:
                    self._register_secret_locked(val)

    def _active_secrets_locked(self) -> set[str]:
        active: set[str] = set()
        if self._admin_secret:
            active.add(self._admin_secret)
        for cred in self._credentials.values():
            if cred.access_token:
                active.add(cred.access_token)
            if cred.refresh_token:
                active.add(cred.refresh_token)
            if cred.oauth_record and cred.oauth_record.client_secret:
                active.add(cred.oauth_record.client_secret)
        for sec in self._provider_client_secrets.values():
            if sec:
                active.add(sec)
        for pcfg in self._providers.values():
            if pcfg.transport == "stdio":
                for val in pcfg.env.values():
                    if val:
                        active.add(val)
        for sec_set in self._active_stdio_secrets.values():
            active.update(sec_set)
        for flow in self._pending_oauth.values():
            if flow.code_verifier:
                active.add(flow.code_verifier)
            if flow.client_secret:
                active.add(flow.client_secret)
        return active

    def _register_secret_locked(self, secret: str | None) -> None:
        if not secret or not isinstance(secret, str):
            return
        if secret in self._known_secrets:
            return
        if len(self._recent_secrets) == self._recent_secrets.maxlen:
            evicted = self._recent_secrets[0]
            self._recent_secrets.append(secret)
            if evicted != secret and evicted not in self._active_secrets_locked():
                self._known_secrets.discard(evicted)
        else:
            self._recent_secrets.append(secret)
        self._known_secrets.add(secret)

    def _secrets_snapshot(self) -> frozenset[str]:
        with self._state_lock:
            return frozenset(self._known_secrets | self._active_secrets_locked())

    # ------------------------------------------------------------------
    # Admin authentication: Unix socket + single-use login codes + sessions (T24/F2)
    # ------------------------------------------------------------------

    def verify_admin(self, token: str | None) -> bool:
        """Deprecated: TCP `_admin` bearer secret authentication is removed (T24/F2)."""
        return False

    def create_ui_login_code(self, *, base_url: str) -> dict[str, Any]:
        """Mint a single-use 256-bit login code (60s TTL, max 16 pending)."""
        now = time.time()
        code = secrets.token_urlsafe(32)
        code_hash = _hash_token(code)
        with self._state_lock:
            expired = [k for k, entry in self._login_codes.items() if now >= entry.expires_at]
            for k in expired:
                self._login_codes.pop(k, None)
            while len(self._login_codes) >= _MAX_LOGIN_CODES:
                oldest_key = min(self._login_codes, key=lambda k: self._login_codes[k].created_at)
                self._login_codes.pop(oldest_key, None)
            self._login_codes[code_hash] = _LoginCodeEntry(
                created_at=now,
                expires_at=now + _LOGIN_CODE_TTL_S,
            )
        return {
            "code": code,
            "login_url": f"{base_url.rstrip('/')}/login?code={code}",
            "expires_in_seconds": int(_LOGIN_CODE_TTL_S),
        }

    def exchange_ui_login_code(self, code: str | None) -> str | None:
        """Atomically consume a login code and mint a 12h server-side session ID."""
        t0 = time.perf_counter()
        now = time.time()
        cleaned = code.strip() if isinstance(code, str) else ""
        if not cleaned:
            self._record_audit(
                decision="denied",
                method="admin/login",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                auth_method="login_code",
                reason="missing login code",
            )
            return None

        code_hash = _hash_token(cleaned)
        sid: str | None = None
        with self._state_lock:
            expired_codes = [k for k, e in self._login_codes.items() if now >= e.expires_at]
            for k in expired_codes:
                self._login_codes.pop(k, None)
            entry = self._login_codes.pop(code_hash, None)
            if entry is not None and now < entry.expires_at:
                expired_sids = [k for k, s in self._ui_sessions.items() if now >= s.expires_at]
                for k in expired_sids:
                    self._ui_sessions.pop(k, None)
                while len(self._ui_sessions) >= _MAX_ADMIN_SESSIONS:
                    oldest_sid = min(
                        self._ui_sessions,
                        key=lambda k: self._ui_sessions[k].created_at,
                    )
                    self._ui_sessions.pop(oldest_sid, None)
                sid = secrets.token_urlsafe(32)
                self._ui_sessions[_hash_token(sid)] = _AdminSessionEntry(
                    created_at=now,
                    expires_at=now + _ADMIN_SESSION_TTL_S,
                )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if sid is None:
            self._record_audit(
                decision="denied",
                method="admin/login",
                latency_ms=elapsed_ms,
                auth_method="login_code",
                reason="invalid or expired login code",
            )
            return None

        self._record_audit(
            decision="allowed",
            method="admin/login",
            latency_ms=elapsed_ms,
            auth_method="login_code",
            reason="UI session created via single-use login code",
        )
        return sid

    def verify_admin_session(self, sid: str | None) -> bool:
        if not sid or not isinstance(sid, str):
            return False
        now = time.time()
        sid_hash = _hash_token(sid)
        with self._state_lock:
            entry = self._ui_sessions.get(sid_hash)
            if entry is None:
                return False
            if now >= entry.expires_at:
                self._ui_sessions.pop(sid_hash, None)
                return False
            return True

    def revoke_admin_session(self, sid: str | None) -> bool:
        if not sid or not isinstance(sid, str):
            return False
        sid_hash = _hash_token(sid)
        with self._state_lock:
            return self._ui_sessions.pop(sid_hash, None) is not None

    def revoke_all_admin_sessions(self) -> int:
        """Revoke all active Web UI admin sessions immediately (T22)."""
        with self._state_lock:
            count = len(self._ui_sessions)
            self._ui_sessions.clear()
            return count

    # ------------------------------------------------------------------
    # Server-side OAuth flash tokens (S11)
    # ------------------------------------------------------------------

    def create_oauth_flash(self, *, ok: bool, provider: str, message: str) -> str:
        now = time.time()
        secrets_snap = self._secrets_snapshot()
        safe_msg = redact_secrets(message, secrets_snap)[:240]
        flash_id = secrets.token_urlsafe(24)
        with self._state_lock:
            expired = [k for k, f in self._oauth_flashes.items() if now >= f.expires_at]
            for k in expired:
                self._oauth_flashes.pop(k, None)
            while len(self._oauth_flashes) >= _MAX_OAUTH_FLASHES:
                oldest = min(self._oauth_flashes, key=lambda k: self._oauth_flashes[k].created_at)
                self._oauth_flashes.pop(oldest, None)
            self._oauth_flashes[flash_id] = _OAuthFlashEntry(
                ok=bool(ok),
                provider=provider,
                message=safe_msg,
                created_at=now,
                expires_at=now + _OAUTH_FLASH_TTL_S,
            )
        return flash_id

    def consume_oauth_flash(self, flash_id: str) -> dict[str, Any] | None:
        if not flash_id:
            return None
        now = time.time()
        with self._state_lock:
            expired = [k for k, f in self._oauth_flashes.items() if now >= f.expires_at]
            for k in expired:
                self._oauth_flashes.pop(k, None)
            entry = self._oauth_flashes.pop(flash_id, None)
        if entry is None or now >= entry.expires_at:
            return None
        return {
            "ok": entry.ok,
            "provider": entry.provider,
            "message": entry.message,
        }

    # ------------------------------------------------------------------
    # Credentials & providers
    # ------------------------------------------------------------------

    def register_credential(
        self,
        owner: str,
        provider: str,
        *,
        access_token: str,
        refresh_token: str,
        expires_at: float,
    ) -> None:
        with self._state_lock:
            if provider not in self._providers:
                raise ValueError(f"Unknown provider: {provider}")
            tomb = self._credential_tombstones.get(provider, 0) + 1
            self._credential_tombstones[provider] = tomb
            self._credentials[(owner, provider)] = CredentialState(
                access_token=access_token,
                refresh_token=refresh_token,
                expires_at=expires_at,
                tombstone=tomb,
            )
            self._register_secret_locked(access_token)
            self._register_secret_locked(refresh_token)

    def register_oauth_record(
        self,
        owner: str,
        provider: str,
        record: OAuthTokenRecord,
        *,
        save_pending: bool = False,
        save_error: str | None = None,
    ) -> bool:
        """Register a URL-bound OAuthTokenRecord (or static record) for a provider (T2)."""
        expires_at = record.expires_at if record.expires_at is not None else float("inf")
        mismatch_info: tuple[str, str, str] | None = None
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise ValueError(f"Unknown provider: {provider}")
            if not _credential_matches_provider(pcfg, record):
                mismatch_info = (
                    safe_url_for_display(pcfg.mcp_url),
                    safe_url_for_display(record.mcp_url or ""),
                    safe_url_for_display(record.resource or ""),
                )
            else:
                tomb = self._credential_tombstones.get(provider, 0) + 1
                self._credential_tombstones[provider] = tomb
                self._credentials[(owner, provider)] = CredentialState(
                    access_token=record.access_token,
                    refresh_token=record.refresh_token or "",
                    expires_at=expires_at,
                    oauth_record=record,
                    save_pending=save_pending,
                    save_error=save_error,
                    tombstone=tomb,
                )
                self._register_secret_locked(record.access_token)
                self._register_secret_locked(record.refresh_token)
                self._register_secret_locked(record.client_secret)
                rev_ep = getattr(record, "revocation_endpoint", None)
                if isinstance(rev_ep, str) and rev_ep.strip():
                    self._provider_revocation_endpoints[provider] = rev_ep.strip()
        if mismatch_info is not None:
            cfg_u, rec_u, rec_r = mismatch_info
            self._emit_warning(
                f"refused credential for provider={provider}: URL mismatch "
                f"(configured={cfg_u!r}, record_mcp_url={rec_u!r}, record_resource={rec_r!r})"
            )
            return False
        if save_pending:
            self._schedule_pending_save_retry((owner, provider))
        return True

    def _provider_owner_key_locked(
        self,
        owner: str | None,
        pname: str,
        *,
        extra_secret_env: Mapping[str, str] | None = None,
    ) -> str:
        """Compute lightweight owner key isolating caches/backoff/stdio across credential owners (T19)."""
        eff_owner = owner or self._default_owner
        cred = self._credentials.get((eff_owner, pname))
        parts: list[str] = []
        if cred is not None and cred.access_token and not cred.revoked:
            parts.append(cred.access_token)
        if extra_secret_env:
            for k in sorted(extra_secret_env):
                parts.append(f"{k}={extra_secret_env[k]}")
        if not parts:
            return "none"
        digest = hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:16]
        return f"{eff_owner}:{digest}"

    def _clear_provider_discovery_state_locked(
        self,
        pname: str,
        *,
        owner_key: str | None = None,
    ) -> None:
        def _match(key: tuple[str, str]) -> bool:
            return key[1] == pname and (owner_key is None or key[0] == owner_key)

        for d in (
            self._last_discovered_at,
            self._discovery_errors,
            self._discovery_needs_auth,
            self._discovery_failures,
            self._discovery_backoff_until,
        ):
            for k in [k for k in d if _match(k)]:
                d.pop(k, None)
        for k in [k for k in self._unknown_tool_cache if k[1] == pname]:
            self._unknown_tool_cache.pop(k, None)
        for k in [k for k in self._unknown_tool_rediscover_after if k[1] == pname]:
            self._unknown_tool_rediscover_after.pop(k, None)

    def _stdio_secret_env_locked(self, owner: str, pname: str, pcfg: ProviderConfig) -> dict[str, str]:
        cred = self._credentials.get((owner, pname))
        if cred is None or not cred.access_token or cred.revoked:
            return {}
        oauth_rec = cred.oauth_record
        eff_header = (
            oauth_rec.auth_header
            if (oauth_rec is not None and oauth_rec.auth_header)
            else pcfg.auth_header
        )
        if eff_header and eff_header.lower() != "authorization":
            try:
                safe_key = validate_stdio_secret_env_name(eff_header, label="auth_header")
            except ValueError:
                return {}
            return {safe_key: cred.access_token}
        env_key = f"{pname.upper().replace('-', '_')}_TOKEN"
        try:
            safe_key = validate_stdio_secret_env_name(env_key, label="secret_env key")
        except ValueError:
            return {}
        return {safe_key: cred.access_token}

    def _resolve_stdio_store_secret_env(self, pcfg: ProviderConfig) -> dict[str, str]:
        """Resolve `pcfg.secret_env` mappings from the token store outside `_state_lock` (T1/T18)."""
        if not pcfg.secret_env:
            return {}
        store = pcfg.token_store or self._token_store
        if store is None:
            return {}
        resolved: dict[str, str] = {}
        for env_name, acct in pcfg.secret_env.items():
            try:
                safe_key = validate_stdio_secret_env_name(env_name, label="secret_env key")
            except ValueError:
                continue
            val: str | None = None
            with contextlib.suppress(OAuthStoreError, OSError):
                val = store.load_raw_secret(acct)
            if not val:
                with contextlib.suppress(OAuthStoreError, OSError):
                    rec = store.load(acct)
                    if rec is not None and rec.access_token:
                        val = rec.access_token
            if val:
                resolved[safe_key] = val
        return resolved

    def _handle_stdio_notification(self, provider: str, msg: dict[str, Any]) -> None:
        if msg.get("method") == "notifications/tools/list_changed":
            with self._state_lock:
                self._clear_provider_discovery_state_locked(provider)
            self.notify_tools_list_changed(provider=provider)

    def _get_or_create_stdio_client(self, owner: str, pname: str) -> StdioMcpClient:
        with self._state_lock:
            pcfg = self._providers.get(pname)
            if pcfg is None or pcfg.transport != "stdio" or not pcfg.command:
                raise UpstreamError(pname, None, f"Provider '{pname}' is not configured for stdio transport.")

        store_secret_env = self._resolve_stdio_store_secret_env(pcfg)
        old_to_close: StdioMcpClient | None = None
        with self._state_lock:
            pcfg = self._providers.get(pname)
            if pcfg is None or pcfg.transport != "stdio" or not pcfg.command:
                raise UpstreamError(pname, None, f"Provider '{pname}' is not configured for stdio transport.")
            secret_env = dict(store_secret_env)
            secret_env.update(self._stdio_secret_env_locked(owner, pname, pcfg))
            if secret_env:
                sec_bucket = self._active_stdio_secrets.setdefault(pname, set())
                for val in secret_env.values():
                    sec_bucket.add(val)
                    self._register_secret_locked(val)
            owner_key = self._provider_owner_key_locked(owner, pname, extra_secret_env=store_secret_env)
            existing = self._stdio_clients.get(pname)
            if existing is not None:
                if self._stdio_owner_keys.get(pname) == owner_key:
                    if secret_env:
                        existing.set_secrets(secret_env)
                    return existing
                # T19/F4: Owner changed — restart stdio child so it never serves under previous owner's env.
                old_to_close = self._stdio_clients.pop(pname, None)
                self._stdio_owner_keys.pop(pname, None)

        if old_to_close is not None:
            with contextlib.suppress(Exception):
                old_to_close.close()

        with self._state_lock:
            pcfg = self._providers.get(pname)
            if pcfg is None or pcfg.transport != "stdio" or not pcfg.command:
                raise UpstreamError(pname, None, f"Provider '{pname}' is not configured for stdio transport.")
            existing = self._stdio_clients.get(pname)
            if existing is not None and self._stdio_owner_keys.get(pname) == owner_key:
                return existing
            cfg = StdioUpstreamConfig(
                provider=pname,
                command=pcfg.command,
                args=pcfg.args,
                env=dict(pcfg.env),
                cwd=pcfg.cwd,
                timeout_s=self._upstream_timeout_s,
            )
            client = StdioMcpClient(
                cfg,
                secret_env=secret_env or None,
                notification_callback=lambda msg, p=pname: self._handle_stdio_notification(p, msg),
                client_version=BOUNCER_VERSION,
            )
            self._stdio_clients[pname] = client
            self._stdio_owner_keys[pname] = owner_key
            return client

    def forward_cancellation(self, grant: Grant, params: Any) -> None:
        """Forward MCP `notifications/cancelled` strictly scoped to `(grant.grant_id, requestId)` (T7)."""
        if not isinstance(params, dict):
            return
        req_id = params.get("requestId")
        if req_id is None or isinstance(req_id, bool) or not isinstance(req_id, (str, int)):
            return
        reason = params.get("reason")
        cancel_key = (grant.grant_id, req_id)
        with self._state_lock:
            target_clients = [
                client
                for pname, client in self._stdio_clients.items()
                if grant.allows_provider(pname)
            ]
        for client in target_clients:
            with contextlib.suppress(StdioTransportError, Exception):
                client.cancel_request(cancel_key, reason=reason)

    def _revoke_oauth_records_best_effort(
        self,
        provider: str,
        records: Sequence[tuple[OAuthTokenRecord, str | None]],
        *,
        total_timeout_s: float = _REVOKE_TIMEOUT_S,
    ) -> dict[str, Any]:
        """Run RFC 7009 token revocation via `oauth.revoke_oauth_token` under one total deadline (T6)."""
        deadline = time.monotonic() + float(total_timeout_s)
        summary: dict[str, Any] = {
            "attempted": False,
            "revoked": False,
            "revoked_tokens": [],
            "errors": [],
            "timed_out": False,
        }
        for rec, fallback_ep in records:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                summary["timed_out"] = True
                break
            res = revoke_oauth_token(
                rec,
                total_timeout_s=remaining,
                ssl_context=self._ssl_context,
                revocation_endpoint=fallback_ep,
            )
            if res.get("attempted"):
                summary["attempted"] = True
            if res.get("revoked"):
                summary["revoked"] = True
            summary["revoked_tokens"].extend(res.get("revoked_tokens") or [])
            summary["errors"].extend(res.get("errors") or [])
            if res.get("timed_out"):
                summary["timed_out"] = True
                break
        return summary

    def _provider_summary_locked(
        self,
        pname: str,
        pcfg: ProviderConfig,
        *,
        owner: str | None,
        now: float,
        tool_counts: dict[str, int],
        tools_detail: list[dict[str, Any]],
        secrets_snap: frozenset[str],
        include_tools: bool = True,
    ) -> dict[str, Any]:
        eff_owner = owner or self._default_owner
        owner_key = self._provider_owner_key_locked(eff_owner, pname)
        cred = self._credentials.get((owner, pname)) if owner else None
        disc_err = (
            self._discovery_errors.get((owner_key, pname))
            or self._discovery_errors.get(("none", pname))
            if owner is None
            else self._discovery_errors.get((owner_key, pname))
        )
        safe_disc_err = redact_secrets(disc_err, secrets_snap) if disc_err else None
        safe_mcp_url = safe_url_for_display(pcfg.mcp_url)
        total_tools = int(tool_counts.get("total", 0))
        read_tools_count = int(tool_counts.get("read_only", 0))
        write_tools_count = int(tool_counts.get("write", 0))

        if pcfg.transport == "stdio":
            stdio_client = self._stdio_clients.get(pname)
            stdio_health = stdio_client.health() if stdio_client is not None else None
            stdio_err = stdio_health.get("last_error") if stdio_health else None
            safe_stdio_err = redact_secrets(stdio_err, secrets_snap) if stdio_err else None
            status = "error" if (safe_disc_err or safe_stdio_err) else "healthy"
            out: dict[str, Any] = {
                "provider": pname,
                "owner": owner,
                "transport": "stdio",
                "mcp_url": safe_mcp_url,
                "command": pcfg.command,
                "auth_mode": "stdio",
                "configured_auth": pcfg.auth_mode,
                "auth_header": pcfg.auth_header,
                "auth_scheme": pcfg.auth_scheme,
                "client_id": None,
                "status": status,
                "needs_auth": False,
                "expires_at": None,
                "expires_in_seconds": None,
                "scope": None,
                "refresh_count": 0,
                "has_refresh_token": False,
                "can_refresh": False,
                "last_refreshed_at": None,
                "login_url": None,
                "reason": safe_stdio_err or "",
                "save_pending": False,
                "save_error": None,
                "discovery_error": safe_disc_err,
                "stdio": stdio_health,
                "tools": dict(tool_counts),
                "tool_count": total_tools,
                "read_count": read_tools_count,
                "write_count": write_tools_count,
            }
            if include_tools:
                out["tools_detail"] = list(tools_detail)
            return out

        if cred is None:
            out = {
                "provider": pname,
                "owner": owner,
                "transport": pcfg.transport,
                "mcp_url": safe_mcp_url,
                "auth_mode": "missing",
                "configured_auth": pcfg.auth_mode,
                "auth_header": pcfg.auth_header,
                "auth_scheme": pcfg.auth_scheme,
                "client_id": pcfg.client_id,
                "status": "missing",
                "needs_auth": True,
                "expires_at": None,
                "expires_in_seconds": None,
                "scope": pcfg.scope,
                "refresh_count": 0,
                "has_refresh_token": False,
                "can_refresh": False,
                "last_refreshed_at": None,
                "login_url": pcfg.reauth_url or None,
                "reason": "no credential registered",
                "save_pending": False,
                "save_error": None,
                "discovery_error": safe_disc_err,
                "tools": dict(tool_counts),
                "tool_count": total_tools,
                "read_count": read_tools_count,
                "write_count": write_tools_count,
            }
            if include_tools:
                out["tools_detail"] = list(tools_detail)
            return out

        oauth_rec = cred.oauth_record
        has_rt = self._has_refresh_token(pcfg, cred)
        can_ref = has_rt and not cred.revoked
        is_oauth = bool(
            cred.refresh_token
            or (oauth_rec is not None and (oauth_rec.token_endpoint or oauth_rec.refresh_token))
        )
        auth_mode = "oauth" if is_oauth else "static"
        expires_at = None if cred.expires_at == float("inf") else cred.expires_at
        expires_in = None if expires_at is None else round(expires_at - now, 1)
        if cred.revoked:
            status = "revoked"
            needs_auth = True
        elif expires_in is not None and expires_in <= 0:
            status = "expired"
            needs_auth = not bool(cred.refresh_token)
        elif expires_in is not None and expires_in <= pcfg.expiring_soon_seconds:
            status = "expiring_soon"
            needs_auth = False
        elif auth_mode == "static" and expires_at is None:
            status = "static"
            needs_auth = False
        else:
            status = "healthy"
            needs_auth = False
        effective_scope = (
            oauth_rec.scope if (oauth_rec is not None and oauth_rec.scope) else pcfg.scope
        )
        effective_client_id = (
            oauth_rec.client_id if (oauth_rec is not None and oauth_rec.client_id) else pcfg.client_id
        )
        effective_header = oauth_rec.auth_header if oauth_rec is not None else pcfg.auth_header
        effective_scheme = oauth_rec.auth_scheme if oauth_rec is not None else pcfg.auth_scheme
        out = {
            "provider": pname,
            "owner": owner,
            "transport": pcfg.transport,
            "mcp_url": safe_mcp_url,
            "auth_mode": auth_mode,
            "configured_auth": pcfg.auth_mode,
            "auth_header": effective_header,
            "auth_scheme": effective_scheme,
            "client_id": effective_client_id,
            "status": status,
            "needs_auth": needs_auth,
            "expires_at": expires_at,
            "expires_in_seconds": expires_in,
            "scope": effective_scope,
            "refresh_count": cred.refresh_count,
            "has_refresh_token": has_rt,
            "can_refresh": can_ref,
            "last_refreshed_at": cred.last_refreshed_at,
            "login_url": pcfg.reauth_url if (needs_auth or status == "expired") and pcfg.reauth_url else None,
            "reason": redact_secrets(cred.last_error or "", secrets_snap),
            "save_pending": cred.save_pending,
            "save_error": redact_secrets(cred.save_error, secrets_snap) if cred.save_error else None,
            "discovery_error": safe_disc_err,
            "tools": dict(tool_counts),
            "tool_count": total_tools,
            "read_count": read_tools_count,
            "write_count": write_tools_count,
        }
        if include_tools:
            out["tools_detail"] = list(tools_detail)
        return out

    def _provider_tool_stats_locked(
        self,
        pname: str,
        *,
        owner_key: str | None = None,
    ) -> tuple[dict[str, int], list[dict[str, Any]]]:
        counts = {"total": 0, "read_only": 0, "write": 0}
        details: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        for (ok_key, prov, _raw), ct in self._tool_cache.items():
            if prov != pname:
                continue
            if owner_key is not None and ok_key != owner_key:
                continue
            if ct.exposed_name in seen_names:
                continue
            seen_names.add(ct.exposed_name)
            counts["total"] += 1
            if ct.is_read_only:
                counts["read_only"] += 1
            else:
                counts["write"] += 1
            details.append(
                {
                    "name": ct.exposed_name,
                    "upstream_name": ct.upstream_name,
                    "is_read_only": ct.is_read_only,
                    "reason": ct.classification_reason,
                }
            )
        details.sort(key=lambda item: item["name"])
        return counts, details

    def get_provider_tools(self, provider: str, *, owner: str | None = None) -> dict[str, Any]:
        """Return cached tools for a single provider for lazy Web UI drawer loading (T22)."""
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise KeyError(provider)
            eff_owner = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
            owner_key = self._provider_owner_key_locked(eff_owner, provider)
            _, details = self._provider_tool_stats_locked(provider, owner_key=owner_key)
            if not details and owner is None:
                _, details = self._provider_tool_stats_locked(provider, owner_key=None)
            disc_err = (
                self._discovery_errors.get((owner_key, provider))
                or (
                    next((v for (ok_k, p), v in self._discovery_errors.items() if p == provider), None)
                    if owner is None
                    else None
                )
            )
            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
            safe_details = redact_secrets(details, secrets_snap)
            safe_disc_err = redact_secrets(disc_err, secrets_snap) if disc_err else None
        return {
            "provider": provider,
            "tools": safe_details,
            "tool_count": len(safe_details),
            "discovery_error": safe_disc_err,
        }

    def add_provider(
        self,
        entry: ProviderEntry,
        *,
        owner: str | None = None,
        token: str | None = None,
        client_secret: str | None = None,
        persist: bool = True,
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        """Dynamically register a NEW provider (refuses duplicates with 409/ProviderExistsError, T2/T33)."""
        t0 = time.perf_counter()
        clean_entry = ProviderEntry(
            name=entry.name,
            url=entry.url,
            auth=entry.auth,
            client_id=entry.client_id,
            scope=entry.scope,
            resource=entry.resource,
            auth_header=entry.auth_header,
            auth_scheme=entry.auth_scheme,
            read_tools=list(entry.read_tools),
            write_tools=list(entry.write_tools),
            trust_annotations=entry.trust_annotations,
            name_heuristic=entry.name_heuristic,
            allow_unverified_pkce=entry.allow_unverified_pkce,
            allow_missing_iss=entry.allow_missing_iss,
            transport=entry.transport,
            command=entry.command,
            args=list(entry.args),
            env=dict(entry.env),
            secret_env=dict(getattr(entry, "secret_env", {}) or {}),
            cwd=entry.cwd,
        )
        ow = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
        pcfg = ProviderConfig.from_entry(
            clean_entry,
            token_store=self._token_store,
            store_account=clean_entry.name,
        )

        clean_token = token.strip() if isinstance(token, str) and token.strip() else None
        clean_secret = (
            client_secret.strip()
            if isinstance(client_secret, str) and client_secret.strip()
            else None
        )

        with self._state_lock:
            if clean_entry.name in self._providers:
                raise ProviderExistsError(
                    f"Provider {clean_entry.name!r} already exists. Remove it first before adding a new one."
                )
            self._providers[clean_entry.name] = pcfg
            self._clear_provider_discovery_state_locked(clean_entry.name)
            self._register_provider_env_secrets_locked(pcfg)
            if clean_secret:
                self._provider_client_secrets[clean_entry.name] = clean_secret
                self._register_secret_locked(clean_secret)
            if clean_token:
                self._register_secret_locked(clean_token)

        now = time.time()
        if (clean_entry.auth == "static" or clean_entry.transport == "stdio") and clean_token:
            rec = OAuthTokenRecord(
                mcp_url=clean_entry.url,
                access_token=clean_token,
                token_type=clean_entry.auth_scheme or "Static",
                obtained_at=now,
                updated_at=now,
                auth_header=clean_entry.auth_header,
                auth_scheme=clean_entry.auth_scheme,
            )
            if self._token_store is not None:
                self._token_store.save(clean_entry.name, rec)
            self.register_oauth_record(ow, clean_entry.name, rec)
        elif self._token_store is not None:
            existing: OAuthTokenRecord | None = None
            with contextlib.suppress(OAuthStoreError, OSError):
                existing = self._token_store.load(clean_entry.name)
            if existing is not None:
                # T2: register_oauth_record refuses mismatched mcp_url/resource and logs a warning.
                self.register_oauth_record(ow, clean_entry.name, existing)

        if persist and self._config_path is not None:
            with self._config_lock:
                cfg = load_config(self._config_path)
                cfg.providers[clean_entry.name] = clean_entry
                save_config(cfg, self._config_path)

        self.notify_tools_list_changed(provider=clean_entry.name)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        target_desc = (
            clean_entry.command
            if clean_entry.transport == "stdio"
            else safe_url_for_display(clean_entry.url)
        )
        self._record_audit(
            decision="allowed",
            method="admin/provider_add",
            latency_ms=elapsed_ms,
            provider=clean_entry.name,
            owner=ow,
            auth_method=auth_method,
            reason=f"configured {clean_entry.transport}/{clean_entry.auth} provider ({target_desc})",
        )

        with self._state_lock:
            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
            summary = self._provider_summary_locked(
                clean_entry.name,
                pcfg,
                owner=ow,
                now=time.time(),
                tool_counts={"total": 0, "read_only": 0, "write": 0},
                tools_detail=[],
                secrets_snap=secrets_snap,
            )
        return summary

    def remove_provider(
        self,
        name: str,
        *,
        owner: str | None = None,
        delete_credentials: bool = True,
        persist: bool = True,
        auth_method: str | None = None,
    ) -> bool:
        """Remove a provider under refresh lock, tombstone credentials, delete store record, and revoke (T2/T6)."""
        t0 = time.perf_counter()
        # T6: Bump tombstone and clear pending save retries BEFORE waiting on refresh lock.
        with self._state_lock:
            if name not in self._providers:
                return False
            self._credential_tombstones[name] = self._credential_tombstones.get(name, 0) + 1
            for k in [k for k in self._save_retry_backoffs if k[1] == name]:
                self._save_retry_backoffs.pop(k, None)
            for (ow_k, p_k), cred in self._credentials.items():
                if p_k == name:
                    cred.save_pending = False

        lock = self._get_refresh_lock(name)
        records_to_revoke: list[tuple[OAuthTokenRecord, str | None]] = []
        old_stdio: StdioMcpClient | None = None
        removed_owners: list[str] = []
        with lock:
            with self._state_lock:
                pcfg = self._providers.pop(name, None)
                if pcfg is None:
                    return False
                self._credential_tombstones[name] = self._credential_tombstones.get(name, 0) + 1
                for k in [k for k in self._provider_tools if k[1] == name]:
                    self._provider_tools.pop(k, None)
                self._clear_provider_discovery_state_locked(name)
                old_stdio = self._stdio_clients.pop(name, None)
                self._stdio_owner_keys.pop(name, None)
                self._active_stdio_secrets.pop(name, None)
                self._rebuild_tool_cache_locked()
                fallback_rev_ep = self._provider_revocation_endpoints.pop(name, None) or pcfg.revocation_endpoint
                removed_owners = [o for (o, p) in list(self._credentials) if p == name]
                for ow_key in removed_owners:
                    evicted = self._credentials.pop((ow_key, name), None)
                    if evicted is not None and evicted.oauth_record is not None:
                        records_to_revoke.append((evicted.oauth_record, fallback_rev_ep))
                self._provider_client_secrets.pop(name, None)
                for st_key in [k for k, f in self._pending_oauth.items() if f.provider == name]:
                    self._pending_oauth.pop(st_key, None)

            # T2: Always delete stored credential on provider removal so re-adding cannot inherit it.
            store = pcfg.token_store or self._token_store
            account = pcfg.store_account or name
            if store is not None:
                if not records_to_revoke:
                    with contextlib.suppress(OAuthStoreError, OSError):
                        disk_rec = store.load(account)
                        if disk_rec is not None:
                            records_to_revoke.append((disk_rec, fallback_rev_ep))
                with contextlib.suppress(OAuthStoreError, OSError):
                    store.delete(account)

        if old_stdio is not None:
            with contextlib.suppress(Exception):
                old_stdio.close()
        for ow_key in removed_owners:
            self._upstream.invalidate_session(ow_key, name)

        if records_to_revoke:
            self._revoke_oauth_records_best_effort(name, records_to_revoke, total_timeout_s=_REVOKE_TIMEOUT_S)

        if persist and self._config_path is not None:
            with self._config_lock:
                cfg = load_config(self._config_path)
                if name in cfg.providers:
                    del cfg.providers[name]
                    save_config(cfg, self._config_path)

        self.notify_tools_list_changed(provider=name)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._record_audit(
            decision="allowed",
            method="admin/provider_remove",
            latency_ms=elapsed_ms,
            provider=name,
            owner=owner or self._default_owner,
            auth_method=auth_method,
            reason="removed provider and deleted credentials",
        )
        return True

    def reload_config(self, *, auth_method: str | None = None) -> dict[str, Any]:
        """Re-read `bouncer.toml` and update providers/policies without dropping active credentials (O3)."""
        t0 = time.perf_counter()
        if self._config_path is None:
            raise ValueError("No config_path configured for live reload.")

        with self._config_lock:
            cfg = load_config(self._config_path)

        added: list[str] = []
        updated: list[str] = []
        removed: list[str] = []
        url_mismatch_evictions: list[tuple[str, str, str]] = []
        stdio_to_close: list[StdioMcpClient] = []
        sessions_to_invalidate: list[tuple[str, str]] = []
        new_providers_to_load: list[tuple[str, ProviderConfig]] = []

        with self._state_lock:
            self._allow_dynamic_providers = bool(cfg.server.allow_dynamic_providers)
            self._default_owner = cfg.server.owner.strip() or self._default_owner
            existing_names = set(self._providers.keys())
            new_names = set(cfg.providers.keys())

            for pname in sorted(existing_names - new_names):
                self._providers.pop(pname, None)
                for k in [k for k in self._provider_tools if k[1] == pname]:
                    self._provider_tools.pop(k, None)
                self._clear_provider_discovery_state_locked(pname)
                old_stdio = self._stdio_clients.pop(pname, None)
                self._stdio_owner_keys.pop(pname, None)
                self._active_stdio_secrets.pop(pname, None)
                if old_stdio is not None:
                    stdio_to_close.append(old_stdio)
                for (ow_k, p_k) in list(self._credentials):
                    if p_k == pname:
                        sessions_to_invalidate.append((ow_k, pname))
                removed.append(pname)

            for pname, entry in cfg.providers.items():
                old_cfg = self._providers.get(pname)
                new_cfg = ProviderConfig.from_entry(
                    entry,
                    token_store=self._token_store,
                    existing=old_cfg,
                )
                self._providers[pname] = new_cfg
                self._register_provider_env_secrets_locked(new_cfg)
                if old_cfg is None:
                    added.append(pname)
                    self._clear_provider_discovery_state_locked(pname)
                    new_providers_to_load.append((pname, new_cfg))
                elif old_cfg != new_cfg:
                    updated.append(pname)
                    url_changed = (
                        _normalize_url_binding(old_cfg.mcp_url)
                        != _normalize_url_binding(new_cfg.mcp_url)
                    )
                    transport_changed = (
                        old_cfg.transport != new_cfg.transport
                        or old_cfg.mcp_url != new_cfg.mcp_url
                        or old_cfg.command != new_cfg.command
                        or old_cfg.args != new_cfg.args
                        or old_cfg.env != new_cfg.env
                        or old_cfg.secret_env != new_cfg.secret_env
                        or old_cfg.cwd != new_cfg.cwd
                    )
                    if url_changed or old_cfg.transport != new_cfg.transport:
                        # T2: Evict any in-memory credentials that no longer match the provider URL.
                        for (ow_k, p_k) in list(self._credentials):
                            if p_k != pname:
                                continue
                            cred = self._credentials.get((ow_k, p_k))
                            if cred is None:
                                continue
                            if cred.oauth_record is None or not _credential_matches_provider(
                                new_cfg, cred.oauth_record
                            ):
                                self._credentials.pop((ow_k, p_k), None)
                                url_mismatch_evictions.append(
                                    (
                                        pname,
                                        safe_url_for_display(old_cfg.mcp_url),
                                        safe_url_for_display(new_cfg.mcp_url),
                                    )
                                )
                                sessions_to_invalidate.append((ow_k, pname))
                    if transport_changed:
                        for k in [k for k in self._provider_tools if k[1] == pname]:
                            self._provider_tools.pop(k, None)
                        self._clear_provider_discovery_state_locked(pname)
                        old_stdio = self._stdio_clients.pop(pname, None)
                        self._stdio_owner_keys.pop(pname, None)
                        self._active_stdio_secrets.pop(pname, None)
                        if old_stdio is not None:
                            stdio_to_close.append(old_stdio)
                        for (ow_k, p_k) in list(self._credentials):
                            if p_k == pname:
                                sessions_to_invalidate.append((ow_k, pname))

            self._rebuild_tool_cache_locked()
            current_providers = sorted(self._providers.keys())

        for pname, old_u, new_u in url_mismatch_evictions:
            self._emit_warning(
                f"evicted credential for provider={pname} after URL change "
                f"(old={old_u!r}, new={new_u!r})"
            )

        for client in stdio_to_close:
            with contextlib.suppress(Exception):
                client.close()
        for ow_k, p_k in sessions_to_invalidate:
            self._upstream.invalidate_session(ow_k, p_k)

        for pname, pcfg in new_providers_to_load:
            store = pcfg.token_store or self._token_store
            if store is not None:
                with contextlib.suppress(OAuthStoreError, OSError):
                    existing_rec = store.load(pcfg.store_account or pname)
                    if existing_rec is not None:
                        # T2: register_oauth_record refuses mismatched mcp_url/resource.
                        self.register_oauth_record(self._default_owner, pname, existing_rec)

        for changed_name in sorted(set(added) | set(updated) | set(removed)):
            self.notify_tools_list_changed(provider=changed_name)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._record_audit(
            decision="allowed",
            method="admin/reload",
            latency_ms=elapsed_ms,
            owner=self._default_owner,
            auth_method=auth_method,
            reason=f"reloaded config (added={len(added)}, updated={len(updated)}, removed={len(removed)})",
        )
        return {
            "reloaded": True,
            "config_path": str(self._config_path),
            "added": sorted(added),
            "updated": sorted(updated),
            "removed": sorted(removed),
            "providers": current_providers,
        }

    def reload_provider_credentials(
        self,
        provider: str,
        *,
        owner: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        """Reload a provider's credential from the token store (refuses when save_pending, T2/T13)."""
        t0 = time.perf_counter()
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise KeyError(provider)
            ow = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
            existing_cred = self._credentials.get((ow, provider))
            if existing_cred is not None and existing_cred.save_pending:
                raise SavePendingError(
                    f"Cannot reload credentials for '{provider}' while a rotated token save is pending."
                )
            store = pcfg.token_store or self._token_store
            account = pcfg.store_account or provider

        if store is None:
            raise OAuthError(f"No token store configured for provider '{provider}'.")

        lock = self._get_refresh_lock(provider)
        old_stdio: StdioMcpClient | None = None
        with lock:
            with self._state_lock:
                pcfg = self._providers.get(provider)
                if pcfg is None:
                    raise KeyError(provider)
                existing_cred = self._credentials.get((ow, provider))
                if existing_cred is not None and existing_cred.save_pending:
                    raise SavePendingError(
                        f"Cannot reload credentials for '{provider}' while a rotated token save is pending."
                    )
            rec = store.load(account)
            if rec is not None:
                attached = self.register_oauth_record(ow, provider, rec, save_pending=False, save_error=None)
                if attached:
                    reason = "reloaded credential from store"
                else:
                    with self._state_lock:
                        self._credentials.pop((ow, provider), None)
                    reason = "refused stored credential due to URL mismatch"
            else:
                with self._state_lock:
                    self._credentials.pop((ow, provider), None)
                reason = "no credential found in store; cleared in-memory credential"

            with self._state_lock:
                self._clear_provider_discovery_state_locked(provider)
                if pcfg.transport == "stdio":
                    old_stdio = self._stdio_clients.pop(provider, None)
                    self._stdio_owner_keys.pop(provider, None)
                ok_key = self._provider_owner_key_locked(ow, provider)
                tcounts, tdetail = self._provider_tool_stats_locked(provider, owner_key=ok_key)
                secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
                summary = self._provider_summary_locked(
                    provider,
                    pcfg,
                    owner=ow,
                    now=time.time(),
                    tool_counts=tcounts,
                    tools_detail=tdetail,
                    secrets_snap=secrets_snap,
                )

        if old_stdio is not None:
            with contextlib.suppress(Exception):
                old_stdio.close()
        self._upstream.invalidate_session(ow, provider)
        self._record_audit(
            decision="allowed",
            method="admin/provider_reload",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            provider=provider,
            owner=ow,
            auth_method=auth_method,
            reason=reason,
        )
        return summary

    def logout_provider(
        self,
        provider: str,
        *,
        owner: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        """Log out a provider under refresh lock: tombstone, delete local creds, then revoke upstream (T6)."""
        t0 = time.perf_counter()
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise KeyError(provider)
            ow = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
            # T6: Increment tombstone and cancel pending saves BEFORE waiting on refresh lock.
            self._credential_tombstones[provider] = self._credential_tombstones.get(provider, 0) + 1
            for k in [k for k in self._save_retry_backoffs if k[1] == provider]:
                self._save_retry_backoffs.pop(k, None)
            if owner and owner.strip():
                pre_owners = [ow]
            else:
                pre_owners = list({ow} | {o for (o, p) in self._credentials if p == provider})
            for ev_ow in pre_owners:
                existing_cred = self._credentials.get((ev_ow, provider))
                if existing_cred is not None:
                    existing_cred.save_pending = False

        lock = self._get_refresh_lock(provider)
        records_to_revoke: list[tuple[OAuthTokenRecord, str | None]] = []
        old_stdio: StdioMcpClient | None = None
        deleted = False
        evict_owners: list[str] = []
        with lock:
            with self._state_lock:
                pcfg = self._providers.get(provider)
                if pcfg is None:
                    raise KeyError(provider)
                self._credential_tombstones[provider] = self._credential_tombstones.get(provider, 0) + 1
                if owner and owner.strip():
                    evict_owners = [ow]
                else:
                    evict_owners = list({ow} | {o for (o, p) in self._credentials if p == provider})
                store = pcfg.token_store or self._token_store
                account = pcfg.store_account or provider
                fallback_rev_ep = self._provider_revocation_endpoints.get(provider) or pcfg.revocation_endpoint
                for ev_ow in evict_owners:
                    evicted = self._credentials.pop((ev_ow, provider), None)
                    if evicted is not None and evicted.oauth_record is not None:
                        records_to_revoke.append((evicted.oauth_record, fallback_rev_ep))
                for k in [k for k in self._provider_tools if k[1] == provider]:
                    self._provider_tools.pop(k, None)
                self._clear_provider_discovery_state_locked(provider)
                old_stdio = self._stdio_clients.pop(provider, None)
                self._stdio_owner_keys.pop(provider, None)
                self._active_stdio_secrets.pop(provider, None)
                self._rebuild_tool_cache_locked()

            if store is not None:
                if not records_to_revoke:
                    with contextlib.suppress(OAuthStoreError, OSError):
                        disk_rec = store.load(account)
                        if disk_rec is not None:
                            records_to_revoke.append((disk_rec, fallback_rev_ep))
                with contextlib.suppress(OAuthStoreError, OSError):
                    deleted = store.delete(account)

            with self._state_lock:
                self._provider_revocation_endpoints.pop(provider, None)
                secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
                summary = self._provider_summary_locked(
                    provider,
                    pcfg,
                    owner=ow,
                    now=time.time(),
                    tool_counts={"total": 0, "read_only": 0, "write": 0},
                    tools_detail=[],
                    secrets_snap=secrets_snap,
                )

        if old_stdio is not None:
            with contextlib.suppress(Exception):
                old_stdio.close()
        for ev_ow in evict_owners:
            self._upstream.invalidate_session(ev_ow, provider)

        # T6: Best-effort RFC 7009 revocation AFTER local deletion with 5s total deadline.
        rev_result = self._revoke_oauth_records_best_effort(
            provider,
            records_to_revoke,
            total_timeout_s=_REVOKE_TIMEOUT_S,
        )
        revoked_upstream = bool(rev_result.get("revoked"))
        self.notify_tools_list_changed(provider=provider)
        self._record_audit(
            decision="allowed",
            method="admin/provider_credentials",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            provider=provider,
            owner=ow,
            auth_method=auth_method,
            reason="logged out and deleted provider credentials"
            + (" (revoked upstream)" if revoked_upstream else ""),
        )
        summary["logged_out"] = True
        summary["deleted_from_store"] = deleted
        summary["revoked_upstream"] = revoked_upstream
        summary["revocation"] = rev_result
        return summary

    def set_provider_credentials(
        self,
        provider: str,
        *,
        owner: str | None = None,
        token: str | None = None,
        logout: bool = False,
        auth_header: str | None = None,
        auth_scheme: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        """Set a static bearer/API token or log out a provider in store + live memory (C4/T1/T2/T6)."""
        if logout:
            return self.logout_provider(provider, owner=owner, auth_method=auth_method)

        t0 = time.perf_counter()
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise KeyError(provider)
            ow = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
            store = pcfg.token_store or self._token_store
            account = pcfg.store_account or provider

        clean_token = token.strip() if isinstance(token, str) and token.strip() else ""
        if not clean_token:
            raise ValueError("Provide a non-empty 'token' or set 'logout': true")
        eff_header = validate_auth_header(auth_header) if auth_header is not None else pcfg.auth_header
        if pcfg.transport == "stdio" and eff_header != "Authorization":
            validate_stdio_secret_env_name(eff_header, label="auth_header")
        eff_scheme = validate_auth_scheme(auth_scheme) if auth_scheme is not None else pcfg.auth_scheme
        now = time.time()
        rec = OAuthTokenRecord(
            mcp_url=pcfg.mcp_url,
            access_token=clean_token,
            token_type=eff_scheme or "Static",
            obtained_at=now,
            updated_at=now,
            auth_header=eff_header,
            auth_scheme=eff_scheme,
        )
        lock = self._get_refresh_lock(provider)
        old_stdio_restart: StdioMcpClient | None = None
        with lock:
            if store is not None:
                store.save(account, rec)
            self.register_oauth_record(ow, provider, rec, save_pending=False, save_error=None)
            with self._state_lock:
                self._clear_provider_discovery_state_locked(provider)
                if pcfg.transport == "stdio":
                    old_stdio_restart = self._stdio_clients.pop(provider, None)
                    self._stdio_owner_keys.pop(provider, None)
                ok_key = self._provider_owner_key_locked(ow, provider)
                tcounts, tdetail = self._provider_tool_stats_locked(provider, owner_key=ok_key)
                secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
                summary = self._provider_summary_locked(
                    provider,
                    pcfg,
                    owner=ow,
                    now=time.time(),
                    tool_counts=tcounts,
                    tools_detail=tdetail,
                    secrets_snap=secrets_snap,
                )
        if old_stdio_restart is not None:
            with contextlib.suppress(Exception):
                old_stdio_restart.close()
        self._upstream.invalidate_session(ow, provider)
        self._record_audit(
            decision="allowed",
            method="admin/provider_credentials",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            provider=provider,
            owner=ow,
            auth_method=auth_method,
            reason="updated static provider credentials",
        )
        return summary

    def start_provider_oauth(
        self,
        provider: str,
        *,
        owner: str | None = None,
        redirect_uri: str,
        client_secret: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        """Start an OAuth 2.1 + PKCE (+ optional RFC 7591 DCR) browser flow for `provider`."""
        t0 = time.perf_counter()
        ow = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
        explicit_secret = (
            client_secret.strip()
            if isinstance(client_secret, str) and client_secret.strip()
            else None
        )
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise KeyError(provider)
            if explicit_secret:
                self._provider_client_secrets[provider] = explicit_secret
                self._register_secret_locked(explicit_secret)
            effective_secret = explicit_secret or self._provider_client_secrets.get(provider)
            if effective_secret is None:
                existing_cred = self._credentials.get((ow, provider))
                if existing_cred and existing_cred.oauth_record and existing_cred.oauth_record.client_secret:
                    effective_secret = existing_cred.oauth_record.client_secret

        authorize_url, flow = start_oauth_flow(
            provider,
            pcfg.mcp_url,
            redirect_uri=redirect_uri,
            owner=ow,
            scope=pcfg.scope,
            client_id=pcfg.client_id,
            client_secret=effective_secret,
            explicit_resource=pcfg.resource,
            allow_unverified_pkce=pcfg.allow_unverified_pkce,
            auth_header=pcfg.auth_header,
            auth_scheme=pcfg.auth_scheme,
            flow_ttl=_PENDING_OAUTH_TTL_S,
            timeout=self._upstream_timeout_s,
            ssl_context=self._ssl_context,
        )

        now = time.time()
        with self._state_lock:
            expired_states = [k for k, f in self._pending_oauth.items() if now > f.expires_at]
            for k in expired_states:
                self._pending_oauth.pop(k, None)
            if len(self._pending_oauth) >= _MAX_PENDING_OAUTH_FLOWS:
                raise OAuthError("Too many pending OAuth flows; try again shortly.")
            self._pending_oauth[flow.state] = flow
            self._register_secret_locked(flow.code_verifier)
            self._register_secret_locked(flow.client_secret)

        self._record_audit(
            decision="allowed",
            method="admin/oauth_start",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            provider=provider,
            owner=ow,
            auth_method=auth_method,
            reason="started OAuth browser login flow",
        )
        return {
            "authorize_url": authorize_url,
            "provider": provider,
            "owner": ow,
        }

    def complete_provider_oauth(
        self,
        state: str,
        *,
        code: str | None = None,
        iss: str | None = None,
        error: str | None = None,
        error_description: str | None = None,
    ) -> dict[str, Any]:
        """Complete a single-use state-verified (+ RFC 9207 iss-verified) OAuth 2.1 callback."""
        t0 = time.perf_counter()
        now = time.time()
        with self._state_lock:
            flow = self._pending_oauth.pop(state, None) if state else None
            expired_states = [k for k, f in self._pending_oauth.items() if now > f.expires_at]
            for k in expired_states:
                self._pending_oauth.pop(k, None)

        if flow is None:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="denied",
                method="oauth/callback",
                latency_ms=elapsed_ms,
                reason="invalid or expired OAuth state",
            )
            raise ProviderOAuthCallbackError("Invalid or expired OAuth state.", provider=None)

        if now > flow.expires_at:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="denied",
                method="oauth/callback",
                latency_ms=elapsed_ms,
                provider=flow.provider,
                owner=flow.owner,
                reason="OAuth authorization flow expired",
            )
            raise ProviderOAuthCallbackError(
                "OAuth authorization flow expired; please restart login.",
                provider=flow.provider,
            )

        if error:
            extra_redactions = (flow.code_verifier, flow.client_secret)
            safe_err = sanitize_secret_text(error, secrets_to_redact=extra_redactions)
            safe_desc = sanitize_secret_text(error_description or "", secrets_to_redact=extra_redactions)
            detail = f"{safe_err}: {safe_desc}" if safe_desc else safe_err
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="error",
                method="oauth/callback",
                latency_ms=elapsed_ms,
                provider=flow.provider,
                owner=flow.owner,
                reason=detail,
            )
            raise ProviderOAuthCallbackError(detail, provider=flow.provider)

        cleaned_code = code.strip() if isinstance(code, str) else ""
        if not cleaned_code:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="error",
                method="oauth/callback",
                latency_ms=elapsed_ms,
                provider=flow.provider,
                owner=flow.owner,
                reason="missing authorization code",
            )
            raise ProviderOAuthCallbackError("Missing authorization code.", provider=flow.provider)

        with self._state_lock:
            pcfg = self._providers.get(flow.provider)
        if pcfg is None:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="error",
                method="oauth/callback",
                latency_ms=elapsed_ms,
                provider=flow.provider,
                owner=flow.owner,
                reason="provider was removed before OAuth completed",
            )
            raise ProviderOAuthCallbackError(
                f"Provider '{flow.provider}' no longer exists.",
                provider=flow.provider,
            )

        store = pcfg.token_store or self._token_store
        account = pcfg.store_account or flow.provider
        save_pending = False
        save_err: str | None = None
        try:
            record = complete_oauth_flow(
                flow,
                cleaned_code,
                iss=iss,
                allow_missing_iss=pcfg.allow_missing_iss,
                store=store,
                account=account,
                timeout=self._upstream_timeout_s,
                ssl_context=self._ssl_context,
            )
        except OAuthStoreSaveError as exc:
            # C1: Keep freshly issued tokens in memory even if store persistence failed.
            record = exc.record
            save_pending = True
            save_err = redact_secrets(str(exc), self._secrets_snapshot())
        except OAuthError as exc:
            safe_reason = redact_secrets(str(exc), self._secrets_snapshot())
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="error",
                method="oauth/callback",
                latency_ms=elapsed_ms,
                provider=flow.provider,
                owner=flow.owner,
                reason=safe_reason,
            )
            raise ProviderOAuthCallbackError(safe_reason, provider=flow.provider) from None

        self.register_oauth_record(
            flow.owner,
            flow.provider,
            record,
            save_pending=save_pending,
            save_error=save_err,
        )
        old_stdio_restart: StdioMcpClient | None = None
        with self._state_lock:
            for k in [k for k in self._provider_tools if k[1] == flow.provider]:
                self._provider_tools.pop(k, None)
            self._clear_provider_discovery_state_locked(flow.provider)
            if pcfg.transport == "stdio":
                old_stdio_restart = self._stdio_clients.pop(flow.provider, None)
                self._stdio_owner_keys.pop(flow.provider, None)
            self._rebuild_tool_cache_locked()
        if old_stdio_restart is not None:
            with contextlib.suppress(Exception):
                old_stdio_restart.close()
        self._upstream.invalidate_session(flow.owner, flow.provider)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._record_audit(
            decision="allowed",
            method="oauth/callback",
            latency_ms=elapsed_ms,
            provider=flow.provider,
            owner=flow.owner,
            reason="OAuth login completed" + (" (credential store save pending)" if save_pending else ""),
        )
        return {
            "authenticated": True,
            "provider": flow.provider,
            "owner": flow.owner,
            "save_pending": save_pending,
            "save_error": save_err,
            **record.safe_status_dict(),
        }

    # ------------------------------------------------------------------
    # Grants (ephemeral + named persistent grants, A3 / D4)
    # ------------------------------------------------------------------

    def _known_tool_names_for_grant_locked(self, grant: Grant) -> list[str]:
        allow_all = "*" in grant.allowed_providers
        names: list[str] = []
        seen: set[str] = set()
        for pname in self._providers:
            if not (allow_all or pname in grant.allowed_providers):
                continue
            ok_key = self._provider_owner_key_locked(grant.owner, pname)
            for (k_owner, k_prov, _k_raw), ct in self._tool_cache.items():
                if k_prov == pname and k_owner == ok_key and ct.exposed_name not in seen:
                    seen.add(ct.exposed_name)
                    names.append(ct.exposed_name)
        names.sort()
        return names

    def _find_grant_locked(self, identifier: str, *, now: float | None = None) -> Grant | None:
        if not isinstance(identifier, str) or not identifier:
            return None
        direct = self._grants_by_id.get(identifier)
        if direct is not None:
            return direct
        current = time.time() if now is None else now
        active_matches = [
            g
            for g in self._grants_by_id.values()
            if g.name == identifier
            and not g.revoked
            and (g.expires_at is None or g.expires_at > current)
        ]
        if len(active_matches) > 1:
            raise ValueError(f"Ambiguous active grant name: {identifier!r}")
        if len(active_matches) == 1:
            return active_matches[0]
        return None

    def _prune_expired_grants_locked(self, now: float, *, grace_seconds: float = _GRANT_EXPIRY_GRACE_S) -> int:
        effective_grace = 0.0 if len(self._grants_by_id) > _GRANT_PRUNE_THRESHOLD else grace_seconds
        to_remove = [
            gid
            for gid, g in self._grants_by_id.items()
            if not g.persistent
            and g.expires_at is not None
            and now >= (g.expires_at + effective_grace)
        ]
        for gid in to_remove:
            removed = self._grants_by_id.pop(gid, None)
            if removed is not None:
                if self._grant_id_by_hash.get(removed.token_hash) == gid:
                    self._grant_id_by_hash.pop(removed.token_hash, None)
        return len(to_remove)

    def prune_expired_grants(self, *, grace_seconds: float = 0.0) -> int:
        """Prune expired non-persistent grants from memory (S9)."""
        with self._state_lock:
            return self._prune_expired_grants_locked(time.time(), grace_seconds=grace_seconds)

    def mint_grant(
        self,
        *,
        owner: str,
        workflow: str = "",
        lane: str = "",
        run_id: str = "",
        allowed_tools: list[str],
        allowed_providers: Sequence[str] | None = None,
        policy_rules: Sequence[PolicyRule | Mapping[str, Any]] | None = None,
        mode: str = "shadow",
        ttl_seconds: float | None = 900.0,
        token: str | None = None,
        name: str | None = None,
        persistent: bool = False,
        base_url: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if mode not in VALID_GRANT_MODES:
            raise ValueError("mode must be 'readonly', 'shadow', or 'live'")
        if not isinstance(persistent, bool):
            raise ValueError("persistent must be a boolean")
        clean_name = _validate_grant_name(name)
        normalized_rules = _normalize_policy_rules(policy_rules)
        eff_owner = owner.strip() if isinstance(owner, str) else ""
        eff_workflow = workflow.strip() if isinstance(workflow, str) else ""
        eff_lane = lane.strip() if isinstance(lane, str) else ""
        eff_run_id = run_id.strip() if isinstance(run_id, str) else ""
        if clean_name is not None:
            if not eff_owner:
                eff_owner = self._default_owner
            if not eff_workflow:
                eff_workflow = clean_name
            if not eff_lane:
                eff_lane = mode
            if not eff_run_id:
                eff_run_id = clean_name
        elif not eff_owner or not eff_workflow or not eff_lane or not eff_run_id:
            raise ValueError("owner, workflow, lane, and run_id are required")

        validated_ttl = _validate_ttl_seconds(ttl_seconds)
        if not isinstance(allowed_tools, list) or not all(isinstance(t, str) and t for t in allowed_tools):
            raise ValueError("allowed_tools must be a list of non-empty strings")

        if token is not None:
            if (
                not isinstance(token, str)
                or len(token) < 8
                or "/" in token
                or any(ch.isspace() for ch in token)
            ):
                raise ValueError("token must be at least 8 non-whitespace characters without '/'")
            raw_token = token
        else:
            raw_token = f"cap_{secrets.token_urlsafe(32)}"

        now = time.time()
        expires_at = None if validated_ttl is None else (now + validated_ttl)
        grant_id = f"gr_{secrets.token_hex(8)}"
        token_hash = _hash_token(raw_token)
        record_to_save: PersistentGrantRecord | None = None

        with self._state_lock:
            self._prune_expired_grants_locked(now)
            normalized_providers = _normalize_allowed_providers(
                allowed_providers,
                known_providers=set(self._providers.keys()),
            )
            if token_hash in self._grant_id_by_hash:
                raise ValueError("grant token already in use")
            if clean_name is not None:
                for existing in self._grants_by_id.values():
                    if existing.name == clean_name and not existing.revoked:
                        if existing.expires_at is None or now < existing.expires_at:
                            raise ValueError(f"Active grant with name {clean_name!r} already exists")
            grant = Grant(
                grant_id=grant_id,
                token_hash=token_hash,
                owner=eff_owner,
                workflow=eff_workflow,
                lane=eff_lane,
                run_id=eff_run_id,
                allowed_tools=tuple(allowed_tools),
                allowed_providers=normalized_providers,
                policy_rules=normalized_rules,
                mode=mode,
                created_at=now,
                expires_at=expires_at,
                token_masked=_mask_token(raw_token),
                name=clean_name,
                persistent=persistent,
            )
            # R13: Do NOT register grant tokens in _known_secrets (kept strictly for upstream/admin secrets).
            if persistent and self._grants_store is not None:
                record_to_save = grant.to_persistent_record()
                self._grants_store.upsert(record_to_save)
            self._grants_by_id[grant_id] = grant
            self._grant_id_by_hash[token_hash] = grant_id
            known_tools = self._known_tool_names_for_grant_locked(grant)
            out = grant.public_view(now=now, base_url=base_url, known_tools=known_tools)

        self._record_audit(
            decision="allowed",
            method="admin/grant_mint",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            grant=grant,
            mode=mode,
            auth_method=auth_method,
            reason=(
                f"minted {'persistent ' if persistent else ''}grant"
                + (f" '{clean_name}'" if clean_name else "")
            ),
        )

        out["token"] = raw_token
        return out

    def rotate_grant(
        self,
        identifier: str,
        *,
        base_url: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any] | None:
        """Atomically rotate a grant's capability token via GrantStore and close its SSE streams (T5/T19)."""
        t0 = time.perf_counter()
        new_token = f"cap_{secrets.token_urlsafe(32)}"
        new_hash = _hash_token(new_token)
        new_masked = _mask_token(new_token)
        now = time.time()

        with self._state_lock:
            grant = self._find_grant_locked(identifier, now=now)
            if grant is None:
                return None
            if grant.revoked:
                raise ValueError("Cannot rotate a revoked grant")
            if grant.expires_at is not None and grant.expires_at <= now:
                raise ValueError("Cannot rotate an expired grant")
            if grant.persistent and self._grants_store is not None:
                updated_rec = self._grants_store.rotate(
                    grant.grant_id,
                    new_token_hash=new_hash,
                    new_token_masked=new_masked,
                    now=now,
                )
                if updated_rec is None:
                    return None
                if updated_rec.revoked:
                    grant.revoked = True
                    raise ValueError("Cannot rotate a revoked grant")
            old_hash = grant.token_hash
            self._grant_id_by_hash.pop(old_hash, None)
            grant.token_hash = new_hash
            grant.token_masked = new_masked
            self._grant_id_by_hash[new_hash] = grant.grant_id
            real_grant_id = grant.grant_id
            known_tools = self._known_tool_names_for_grant_locked(grant)
            out = grant.public_view(now=now, base_url=base_url, known_tools=known_tools)

        # T19: Immediately terminate any SSE stream opened with the old token.
        self.close_grant_sse_streams(real_grant_id)

        self._record_audit(
            decision="allowed",
            method="admin/grant_rotate",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            grant=grant,
            mode=grant.mode,
            auth_method=auth_method,
            reason="rotated grant token",
        )
        out["token"] = new_token
        return out

    def update_grant(
        self,
        grant_id: str,
        *,
        mode: str | None = None,
        allowed_tools: list[str] | None = None,
        allowed_providers: Sequence[str] | None = None,
        policy_rules: Sequence[PolicyRule | Mapping[str, Any]] | None = None,
        base_url: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any] | None:
        t0 = time.perf_counter()
        if mode is not None and mode not in VALID_GRANT_MODES:
            raise ValueError("mode must be 'readonly', 'shadow', or 'live'")
        if allowed_tools is not None and (
            not isinstance(allowed_tools, list) or not all(isinstance(t, str) and t for t in allowed_tools)
        ):
            raise ValueError("allowed_tools must be a list of non-empty strings")
        normalized_rules: tuple[PolicyRule, ...] | None = None
        if policy_rules is not None:
            normalized_rules = _normalize_policy_rules(policy_rules)
        changes: list[str] = []
        now = time.time()
        with self._state_lock:
            grant = self._find_grant_locked(grant_id, now=now)
            if grant is None:
                return None
            if grant.revoked:
                raise ValueError("Cannot update a revoked grant")
            normalized_providers: tuple[str, ...] | None = None
            if allowed_providers is not None:
                normalized_providers = _normalize_allowed_providers(
                    allowed_providers,
                    known_providers=set(self._providers.keys()),
                )
            if mode is not None:
                changes.append(f"mode={mode}")
            if allowed_tools is not None:
                changes.append(f"allowed_tools={','.join(allowed_tools)}")
            if normalized_providers is not None:
                changes.append(f"allowed_providers={','.join(normalized_providers)}")
            if normalized_rules is not None:
                changes.append(f"policy_rules={len(normalized_rules)}")
            if grant.persistent and changes and self._grants_store is not None:
                # T5: Update atomically via GrantStore.update_fields under _state_lock (never clobber revoked).
                updated_rec = self._grants_store.update_fields(
                    grant.grant_id,
                    mode=mode,
                    allowed_tools=allowed_tools,
                    allowed_providers=list(normalized_providers) if normalized_providers is not None else None,
                    policy_rules=[r.to_dict() for r in normalized_rules] if normalized_rules is not None else None,
                    now=now,
                )
                if updated_rec is None:
                    return None
                if updated_rec.revoked:
                    grant.revoked = True
                    raise ValueError("Cannot update a revoked grant")
            if mode is not None:
                grant.mode = mode
            if allowed_tools is not None:
                grant.allowed_tools = tuple(allowed_tools)
            if normalized_providers is not None:
                grant.allowed_providers = normalized_providers
            if normalized_rules is not None:
                grant.policy_rules = normalized_rules
            effective_mode = grant.mode
            real_grant_id = grant.grant_id
            known_tools = self._known_tool_names_for_grant_locked(grant)
            out = grant.public_view(now=now, base_url=base_url, known_tools=known_tools)

        if changes:
            self.notify_tools_list_changed(grant_ids=(real_grant_id,))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="allowed",
                method="admin/grant_update",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=effective_mode,
                auth_method=auth_method,
                reason=f"updated grant ({'; '.join(changes)})",
            )
        return out

    def revoke_grant_by_identifier(
        self,
        identifier: str,
        *,
        auth_method: str | None = None,
    ) -> str | None:
        """Atomically revoke a grant by grant_id or unique active name and close SSE streams (T5/T19)."""
        t0 = time.perf_counter()
        now = time.time()
        with self._state_lock:
            grant = self._find_grant_locked(identifier, now=now)
            if grant is None:
                return None
            if grant.persistent and self._grants_store is not None:
                revoked_rec = self._grants_store.revoke(grant.grant_id, now=now)
                if revoked_rec is not None:
                    real_grant_id = revoked_rec.grant_id
                else:
                    real_grant_id = grant.grant_id
            else:
                real_grant_id = grant.grant_id
            grant.revoked = True

        self.close_grant_sse_streams(real_grant_id)

        self._record_audit(
            decision="allowed",
            method="admin/grant_revoke",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            grant=grant,
            mode=grant.mode,
            auth_method=auth_method,
            reason="revoked grant",
        )
        return real_grant_id

    def revoke_grant(self, grant_id: str, *, auth_method: str | None = None) -> bool:
        return self.revoke_grant_by_identifier(grant_id, auth_method=auth_method) is not None

    def record_grant_seen(self, grant_id: str, *, client: str | None = None) -> None:
        """Record client activity on a grant with debounced atomic persistence (R4/E3)."""
        now = time.time()
        secrets_snap = self._secrets_snapshot()
        redacted_client = redact_secrets(client, secrets_snap) if client else None
        safe_client = sanitize_client_label(redacted_client)
        should_persist = False
        persist_client: str | None = None
        with self._state_lock:
            grant = self._grants_by_id.get(grant_id)
            if grant is None or grant.revoked:
                return
            grant.last_seen_at = now
            if safe_client:
                grant.last_seen_client = safe_client
            if grant.persistent and self._grants_store is not None:
                prev_ts, prev_client = self._last_seen_persisted.get(grant_id, (0.0, None))
                client_changed = safe_client is not None and safe_client != prev_client
                if client_changed or (now - prev_ts) >= _LAST_SEEN_DEBOUNCE_S:
                    should_persist = True
                    persist_client = grant.last_seen_client
                    self._last_seen_persisted[grant_id] = (now, persist_client)

        if should_persist and self._grants_store is not None:
            with contextlib.suppress(Exception):
                self._grants_store.update_last_seen(grant_id, now, persist_client)

    def list_grants(self, *, base_url: str | None = None) -> list[dict[str, Any]]:
        now = time.time()
        with self._state_lock:
            self._prune_expired_grants_locked(now)
            grants = list(self._grants_by_id.values())
            grants.sort(key=lambda g: (g.revoked, -g.created_at))
            return [
                g.public_view(
                    now=now,
                    base_url=base_url,
                    known_tools=self._known_tool_names_for_grant_locked(g),
                )
                for g in grants
            ]

    def authenticate_grant(self, token: str | None) -> tuple[Grant | None, str]:
        if not token:
            return None, "missing capability token"
        candidate_hash = _hash_token(token)
        now = time.time()
        with self._state_lock:
            gid = self._grant_id_by_hash.get(candidate_hash)
            if gid is None:
                return None, "invalid capability token"
            grant = self._grants_by_id[gid]
            if not hmac.compare_digest(candidate_hash, grant.token_hash):
                return None, "invalid capability token"
            if grant.revoked:
                return None, "capability token revoked"
            if grant.expires_at is not None and now >= grant.expires_at:
                return None, "capability token expired"
            return grant, ""

    # ------------------------------------------------------------------
    # Audit log (bounded deque, S9)
    # ------------------------------------------------------------------

    def _record_audit(
        self,
        *,
        decision: str,
        method: str,
        latency_ms: float,
        grant: Grant | None = None,
        owner: str | None = None,
        mode: str | None = None,
        tool: str | None = None,
        provider: str | None = None,
        auth_method: str | None = None,
        reason: str = "",
        arguments: dict[str, Any] | None = None,
    ) -> None:
        secrets_snap = self._secrets_snapshot()
        effective_mode = mode if mode is not None else (grant.mode if grant else None)
        entry: dict[str, Any] = {
            "ts": time.time(),
            "decision": decision,
            "method": method,
            "tool": tool,
            "provider": provider,
            "owner": owner if owner is not None else (grant.owner if grant else None),
            "workflow": grant.workflow if grant else None,
            "lane": grant.lane if grant else None,
            "run_id": grant.run_id if grant else None,
            "grant_id": grant.grant_id if grant else None,
            "grant_name": grant.name if grant else None,
            "last_seen_client": grant.last_seen_client if grant else None,
            "mode": effective_mode,
            "latency_ms": round(latency_ms, 3),
            "reason": redact_secrets(reason, secrets_snap),
        }
        if auth_method is not None:
            entry["auth_method"] = auth_method
        if arguments is not None:
            entry["arguments"] = redact_secrets(arguments, secrets_snap)
        self._audit_store.append(entry)
        if self._log_requests:
            stream = self._log_stream if self._log_stream is not None else sys.stderr
            mode_label = escape_log_field(entry["mode"] or "-", max_len=64)
            dec_label = escape_log_field(decision, max_len=64)
            tool_label = escape_log_field(entry["tool"] or entry["method"], max_len=192)
            wf_label = escape_log_field(entry["workflow"] or "-", max_len=128)
            lane_label = escape_log_field(entry["lane"] or "-", max_len=64)
            line = (
                f"[bouncer] {mode_label} {dec_label} tool={tool_label} "
                f"wf={wf_label} lane={lane_label} ({latency_ms:.1f}ms)"
            )
            safe_line = redact_secrets(line, secrets_snap)
            try:
                stream.write(f"{safe_line}\n")
                stream.flush()
            except OSError:
                pass

    def get_audit(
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
        eff_limit = _AUDIT_DEFAULT_LIMIT if limit is None else min(max(0, int(limit)), _AUDIT_MAX_LIMIT)
        return self._audit_store.query(
            run_id=run_id,
            workflow=workflow,
            lane=lane,
            decision=decision,
            grant=grant,
            provider=provider,
            tool=tool,
            limit=eff_limit,
        )

    # ------------------------------------------------------------------
    # Health & overview
    # ------------------------------------------------------------------

    @staticmethod
    def _has_refresh_token(pcfg: ProviderConfig, cred: CredentialState | None) -> bool:
        if cred is None or not cred.refresh_token:
            return False
        return bool(cred.oauth_record is not None and cred.oauth_record.token_endpoint)

    def get_public_health(self) -> dict[str, Any]:
        """Return minimal unauthenticated `/health` readiness summary (T25: zero paths, raw errors, or provider names)."""
        with self._state_lock:
            provider_count = len(self._providers)
            grants_load_error = self._grants_load_error is not None
        audit_stats = self._audit_store.stats()
        audit_ok = bool(audit_stats.get("write_errors", 0) == 0)
        return {
            "ok": audit_ok and not grants_load_error,
            "version": BOUNCER_VERSION,
            "providers": provider_count,
            "audit_ok": audit_ok,
        }

    def get_health(self, owner: str | None = None) -> dict[str, Any]:
        now = time.time()
        providers_report: list[dict[str, Any]] = []
        with self._state_lock:
            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
            owners = sorted(
                {owner}
                if owner
                else ({k[0] for k in self._credentials} or ({self._default_owner} if any(p.transport == "stdio" for p in self._providers.values()) else set()))
            )
            for ow in owners:
                for pname, pcfg in self._providers.items():
                    cred = self._credentials.get((ow, pname))
                    ok_key = self._provider_owner_key_locked(ow, pname)
                    disc_err = self._discovery_errors.get((ok_key, pname))
                    safe_disc_err = redact_secrets(disc_err, secrets_snap) if disc_err else None
                    if pcfg.transport == "stdio":
                        stdio_client = self._stdio_clients.get(pname)
                        s_health = stdio_client.health() if stdio_client is not None else None
                        s_err = s_health.get("last_error") if s_health else None
                        safe_s_err = redact_secrets(s_err, secrets_snap) if s_err else None
                        providers_report.append(
                            {
                                "owner": ow,
                                "provider": pname,
                                "transport": "stdio",
                                "status": "error" if (safe_disc_err or safe_s_err) else "healthy",
                                "needs_auth": False,
                                "expires_in_seconds": None,
                                "refresh_count": 0,
                                "has_refresh_token": False,
                                "can_refresh": False,
                                "last_refreshed_at": None,
                                "login_url": None,
                                "reason": safe_s_err or "",
                                "save_pending": False,
                                "save_error": None,
                                "discovery_error": safe_disc_err,
                                "stdio": s_health,
                            }
                        )
                        continue
                    if cred is None:
                        providers_report.append(
                            {
                                "owner": ow,
                                "provider": pname,
                                "transport": pcfg.transport,
                                "status": "missing",
                                "needs_auth": True,
                                "expires_in_seconds": None,
                                "refresh_count": 0,
                                "has_refresh_token": False,
                                "can_refresh": False,
                                "last_refreshed_at": None,
                                "login_url": pcfg.reauth_url,
                                "reason": "no credential registered",
                                "save_pending": False,
                                "save_error": None,
                                "discovery_error": safe_disc_err,
                            }
                        )
                        continue
                    has_rt = self._has_refresh_token(pcfg, cred)
                    can_ref = has_rt and not cred.revoked
                    expires_in = (
                        None if cred.expires_at == float("inf") else round(cred.expires_at - now, 1)
                    )
                    if cred.revoked:
                        status = "revoked"
                        needs_auth = True
                    elif expires_in is not None and expires_in <= 0:
                        status = "expired"
                        needs_auth = not bool(cred.refresh_token)
                    elif expires_in is not None and expires_in <= pcfg.expiring_soon_seconds:
                        status = "expiring_soon"
                        needs_auth = False
                    else:
                        status = "healthy"
                        needs_auth = False
                    providers_report.append(
                        {
                            "owner": ow,
                            "provider": pname,
                            "transport": pcfg.transport,
                            "status": status,
                            "needs_auth": needs_auth,
                            "expires_in_seconds": expires_in,
                            "refresh_count": cred.refresh_count,
                            "has_refresh_token": has_rt,
                            "can_refresh": can_ref,
                            "last_refreshed_at": cred.last_refreshed_at,
                            "login_url": pcfg.reauth_url if needs_auth or status == "expired" else None,
                            "reason": redact_secrets(cred.last_error or "", secrets_snap),
                            "save_pending": cred.save_pending,
                            "save_error": redact_secrets(cred.save_error, secrets_snap) if cred.save_error else None,
                            "discovery_error": safe_disc_err,
                        }
                    )
            grants_load_error = self._grants_load_error

        audit_stats = self._audit_store.stats()
        overall = "ok"
        if any(p["status"] in ("revoked", "missing") for p in providers_report):
            overall = "needs_auth"
        elif (
            any(
                p["status"] in ("expired", "expiring_soon", "error")
                or p.get("save_pending")
                or p.get("discovery_error")
                for p in providers_report
            )
            or audit_stats.get("write_errors", 0) > 0
            or grants_load_error is not None
        ):
            overall = "warning"
        return {
            "status": overall,
            "version": BOUNCER_VERSION,
            "providers": providers_report,
            "audit": audit_stats,
            "grants_load_error": grants_load_error,
        }

    def get_overview(
        self,
        *,
        owner: str | None = None,
        base_url: str | None = None,
        audit_limit: int = 100,
        include_tools: bool = False,
    ) -> dict[str, Any]:
        """Return providers (omitting bulky `tools_detail` unless `include_tools=True`), grants, summary, and audit."""
        now = time.time()
        providers_report: list[dict[str, Any]] = []
        with self._state_lock:
            self._prune_expired_grants_locked(now)
            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
            cred_owners = sorted({owner} if owner else {k[0] for k in self._credentials})
            for pname, pcfg in self._providers.items():
                matched_owners = [ow for ow in cred_owners if (ow, pname) in self._credentials]
                if not matched_owners:
                    ok_key = self._provider_owner_key_locked(owner or self._default_owner, pname)
                    tcounts, tdetail = self._provider_tool_stats_locked(pname, owner_key=ok_key)
                    if not tcounts["total"] and owner is None:
                        tcounts, tdetail = self._provider_tool_stats_locked(pname, owner_key=None)
                    providers_report.append(
                        self._provider_summary_locked(
                            pname,
                            pcfg,
                            owner=owner,
                            now=now,
                            tool_counts=tcounts,
                            tools_detail=tdetail,
                            secrets_snap=secrets_snap,
                            include_tools=include_tools,
                        )
                    )
                    continue
                for ow in matched_owners:
                    ok_key = self._provider_owner_key_locked(ow, pname)
                    tcounts, tdetail = self._provider_tool_stats_locked(pname, owner_key=ok_key)
                    providers_report.append(
                        self._provider_summary_locked(
                            pname,
                            pcfg,
                            owner=ow,
                            now=now,
                            tool_counts=tcounts,
                            tools_detail=tdetail,
                            secrets_snap=secrets_snap,
                            include_tools=include_tools,
                        )
                    )

            grants_list = list(self._grants_by_id.values())
            grants_list.sort(key=lambda g: (g.revoked, -g.created_at))
            grants_report = [
                g.public_view(
                    now=now,
                    base_url=base_url,
                    known_tools=self._known_tool_names_for_grant_locked(g),
                )
                for g in grants_list
            ]

        audit_list = self._audit_store.query()
        audit_stats = self._audit_store.stats()
        summary = {
            "allowed": 0,
            "shadowed": 0,
            "denied": 0,
            "needs_auth": 0,
            "error": 0,
            "total": len(audit_list),
        }
        for entry in audit_list:
            dec = entry.get("decision")
            if dec in summary:
                summary[dec] += 1
        eff_audit_limit = min(max(0, int(audit_limit)), _AUDIT_MAX_LIMIT)
        latest_audit = list(reversed(audit_list[-eff_audit_limit:])) if eff_audit_limit > 0 else []

        overall = "ok"
        if any(p["status"] in ("revoked", "missing") for p in providers_report):
            overall = "needs_auth"
        elif any(
            p["status"] in ("expired", "expiring_soon")
            or p.get("save_pending")
            or p.get("discovery_error")
            for p in providers_report
        ) or audit_stats.get("write_errors", 0) > 0:
            overall = "warning"

        return {
            "server_time": now,
            "overall_status": overall,
            "allow_dynamic_providers": self._allow_dynamic_providers,
            "config_path": str(self._config_path) if self._config_path is not None else None,
            "token_store_backend": self._token_store_backend_name(),
            "providers": providers_report,
            "grants": grants_report,
            "summary": summary,
            "audit_stats": audit_stats,
            "audit": latest_audit,
        }

    # ------------------------------------------------------------------
    # Single-flight OAuth refresh & pending save retry (C1 / C4)
    # ------------------------------------------------------------------

    def _get_refresh_lock(
        self,
        owner_or_provider: str,
        provider: str | None = None,
    ) -> threading.Lock:
        """Return per-provider refresh lock (accepts `(provider)` or `(owner, provider)`)."""
        pname = provider if provider is not None else owner_or_provider
        with self._state_lock:
            lock = self._refresh_locks.get(pname)
            if lock is None:
                lock = threading.Lock()
                self._refresh_locks[pname] = lock
            return lock

    def _auth_hint(self, provider: str, pcfg: ProviderConfig | None = None) -> str:
        if pcfg is None:
            with self._state_lock:
                pcfg = self._providers.get(provider)
        if pcfg is not None:
            return f"bouncer auth login {provider} --url {safe_url_for_display(pcfg.mcp_url)}"
        return f"bouncer auth login {provider}"

    def _schedule_pending_save_retry(self, key: tuple[str, str] | None = None) -> None:
        """Schedule off-request-path background retry for credentials with `save_pending=True` (R8)."""
        with self._state_lock:
            if self._save_retry_stop.is_set():
                return
            if key is not None:
                self._save_retry_backoffs[key] = (
                    0,
                    time.monotonic() + _SAVE_RETRY_BACKOFFS[0],
                )
            if self._save_retry_thread is None or not self._save_retry_thread.is_alive():
                thread = threading.Thread(
                    target=self._save_retry_loop,
                    name="bouncer-save-retry",
                    daemon=True,
                )
                self._save_retry_thread = thread
                thread.start()
        self._save_retry_event.set()

    def _save_retry_loop(self) -> None:
        while not self._save_retry_stop.is_set():
            self._save_retry_event.clear()
            now_mono = time.monotonic()
            due_keys: list[tuple[str, str]] = []
            next_wake: float | None = None
            with self._state_lock:
                pending_keys = [
                    k
                    for k, cred in self._credentials.items()
                    if cred.save_pending and cred.oauth_record is not None
                ]
                for key in pending_keys:
                    attempt, due_at = self._save_retry_backoffs.get(
                        key, (0, now_mono + _SAVE_RETRY_BACKOFFS[0])
                    )
                    if key not in self._save_retry_backoffs:
                        self._save_retry_backoffs[key] = (attempt, due_at)
                    if now_mono >= due_at:
                        due_keys.append(key)
                    elif next_wake is None or due_at < next_wake:
                        next_wake = due_at

            for ow, prov in due_keys:
                if self._save_retry_stop.is_set():
                    break
                ok = self._retry_pending_save(ow, prov)
                with self._state_lock:
                    if ok:
                        self._save_retry_backoffs.pop((ow, prov), None)
                    else:
                        prev_attempt, _ = self._save_retry_backoffs.get((ow, prov), (0, 0.0))
                        next_attempt = min(prev_attempt + 1, len(_SAVE_RETRY_BACKOFFS) - 1)
                        delay = _SAVE_RETRY_BACKOFFS[next_attempt]
                        due_next = time.monotonic() + delay
                        self._save_retry_backoffs[(ow, prov)] = (next_attempt, due_next)
                        if next_wake is None or due_next < next_wake:
                            next_wake = due_next

            if self._save_retry_stop.is_set():
                break
            if next_wake is None:
                # Re-check whether any pending saves remain; if none, sleep until woken or stopped.
                self._save_retry_event.wait(timeout=1.0)
            else:
                wait_s = max(0.05, next_wake - time.monotonic())
                self._save_retry_event.wait(timeout=wait_s)

    def _retry_pending_save(self, owner: str, provider: str) -> bool:
        """Retry saving a rotated credential under per-provider refresh lock with tombstone check (C1/R8/T6).

        Returns True if saved (or no longer pending/deleted), False if save still failed.
        """
        lock = self._get_refresh_lock(provider)
        with lock:
            with self._state_lock:
                pcfg = self._providers.get(provider)
                cred = self._credentials.get((owner, provider))
                if (
                    pcfg is None
                    or cred is None
                    or not cred.save_pending
                    or cred.oauth_record is None
                ):
                    return True
                expected_tomb = cred.tombstone
                if self._credential_tombstones.get(provider, 0) != expected_tomb:
                    cred.save_pending = False
                    cred.save_error = None
                    return True
                store = pcfg.token_store or self._token_store
                if store is None:
                    return True
                account = pcfg.store_account or provider
                record = cred.oauth_record

            try:
                store.save(account, record)
            except Exception as exc:
                err = redact_secrets(str(exc) or type(exc).__name__, self._secrets_snapshot())
                with self._state_lock:
                    cred = self._credentials.get((owner, provider))
                    if (
                        cred is not None
                        and cred.oauth_record is record
                        and self._credential_tombstones.get(provider, 0) == expected_tomb
                    ):
                        cred.save_error = err
                return False

            with self._state_lock:
                cred = self._credentials.get((owner, provider))
                if (
                    cred is not None
                    and cred.oauth_record is record
                    and self._credential_tombstones.get(provider, 0) == expected_tomb
                ):
                    cred.save_pending = False
                    cred.save_error = None
            return True

    def flush_pending_saves(self) -> int:
        """Flush all pending credential saves (called on shutdown, R8/T13)."""
        with self._state_lock:
            pending_keys = [
                k
                for k, cred in self._credentials.items()
                if cred.save_pending and cred.oauth_record is not None
            ]
        for ow, prov in pending_keys:
            self._retry_pending_save(ow, prov)

        still_pending: list[tuple[str, str, str | None]] = []
        with self._state_lock:
            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
            for (ow, prov), cred in self._credentials.items():
                if cred.save_pending and cred.oauth_record is not None:
                    err = redact_secrets(cred.save_error or "unknown error", secrets_snap)
                    still_pending.append((ow, prov, err))
        if still_pending:
            summary = ", ".join(
                f"{escape_log_field(prov, max_len=64)} ({escape_log_field(err, max_len=256)})"
                for _, prov, err in still_pending
            )
            with contextlib.suppress(OSError):
                sys.stderr.write(
                    f"[bouncer] warning: {len(still_pending)} rotated credential(s) could not be "
                    f"persisted before shutdown: {summary}\n"
                )
                sys.stderr.flush()
        return len(still_pending)

    def _current_access_token(self, owner: str, provider: str) -> str:
        need_proactive_refresh: str | None = None
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise NeedsAuthError(provider, "", f"Unknown provider '{provider}'.")
            hint = self._auth_hint(provider, pcfg)
            cred = self._credentials.get((owner, provider))
            if cred is None:
                raise NeedsAuthError(
                    provider,
                    pcfg.reauth_url,
                    f"No credentials configured for '{provider}'.",
                    hint=hint,
                )
            if cred.revoked:
                raise NeedsAuthError(
                    provider,
                    pcfg.reauth_url,
                    cred.last_error or f"Credential for '{provider}' is revoked.",
                    hint=hint,
                )
            if not cred.access_token:
                raise NeedsAuthError(
                    provider,
                    pcfg.reauth_url,
                    f"Missing access token for '{provider}'.",
                    hint=hint,
                )
            if (
                cred.oauth_record is not None
                and cred.oauth_record.is_expired(skew_seconds=60.0)
                and cred.refresh_token
                and cred.oauth_record.token_endpoint
            ):
                need_proactive_refresh = cred.access_token
            else:
                token = cred.access_token

        if need_proactive_refresh is not None:
            return self._single_flight_refresh(owner, provider, failed_token=need_proactive_refresh)
        return token

    def _migrate_owner_tool_cache_locked(
        self,
        pname: str,
        old_owner_key: str,
        new_owner_key: str,
    ) -> None:
        if old_owner_key == new_owner_key or old_owner_key == "none" or new_owner_key == "none":
            return
        old_key = (old_owner_key, pname)
        new_key = (new_owner_key, pname)
        if old_key in self._provider_tools and new_key not in self._provider_tools:
            self._provider_tools[new_key] = self._provider_tools[old_key]
            if old_key in self._last_discovered_at:
                self._last_discovered_at[new_key] = self._last_discovered_at[old_key]
            self._rebuild_tool_cache_locked()

    def _single_flight_refresh(self, owner: str, provider: str, failed_token: str) -> str:
        """Single-flight OAuth 2.1 refresh under per-provider + cross-process locks, generation, and tombstones (T6/T13/T29)."""
        lock = self._get_refresh_lock(provider)
        with lock:
            xproc_cm = (
                cross_process_lock(self._refresh_lock_path, timeout_s=_REFRESH_LOCK_TIMEOUT_S)
                if self._refresh_lock_path is not None
                else contextlib.nullcontext()
            )
            try:
                with xproc_cm:
                    with self._state_lock:
                        pcfg = self._providers.get(provider)
                        if pcfg is None:
                            raise NeedsAuthError(provider, "", f"Unknown provider '{provider}'.")
                        hint = self._auth_hint(provider, pcfg)
                        cred = self._credentials.get((owner, provider))
                        if cred is None:
                            raise NeedsAuthError(
                                provider,
                                pcfg.reauth_url,
                                f"No credentials configured for '{provider}'.",
                                hint=hint,
                            )
                        if cred.revoked:
                            raise NeedsAuthError(
                                provider,
                                pcfg.reauth_url,
                                cred.last_error or f"Credential for '{provider}' is revoked.",
                                hint=hint,
                            )
                        start_tombstone = self._credential_tombstones.get(provider, 0)
                        old_owner_key = self._provider_owner_key_locked(owner, provider)
                        # Double-check: another concurrent thread already rotated the token while we waited.
                        if (
                            cred.access_token != failed_token
                            and cred.access_token
                            and time.time() < cred.expires_at
                        ):
                            return cred.access_token
                        refresh_tok = cred.refresh_token
                        oauth_record = cred.oauth_record
                        save_pending = cred.save_pending
                        current_gen = oauth_record.generation if oauth_record is not None else -1
                        store = pcfg.token_store or self._token_store
                        account = pcfg.store_account or provider

                    # T13: Re-read store under both locks; compare monotonic generation (not wall-clock updated_at).
                    if store is not None and not save_pending:
                        stored: OAuthTokenRecord | None = None
                        with contextlib.suppress(OAuthStoreError, OSError):
                            stored = store.load(account)
                        if stored is not None and not _credential_matches_provider(pcfg, stored):
                            self._emit_warning(
                                f"ignored stored credential for provider={provider} during refresh: URL mismatch"
                            )
                            stored = None
                        if stored is not None and stored.access_token:
                            gen_newer = stored.generation > current_gen
                            same_gen_different = (
                                stored.generation >= current_gen
                                and stored.access_token != failed_token
                                and stored.access_token != (oauth_record.access_token if oauth_record else "")
                            )
                            if gen_newer or same_gen_different:
                                if not stored.is_expired(skew_seconds=30.0) and stored.access_token != failed_token:
                                    with self._state_lock:
                                        if self._credential_tombstones.get(provider, 0) != start_tombstone:
                                            raise NeedsAuthError(
                                                provider,
                                                pcfg.reauth_url,
                                                f"Credential for '{provider}' was logged out or removed during refresh.",
                                                hint=hint,
                                            )
                                        cred = self._credentials.get((owner, provider))
                                        if cred is not None:
                                            cred.access_token = stored.access_token
                                            if stored.refresh_token:
                                                cred.refresh_token = stored.refresh_token
                                                self._register_secret_locked(stored.refresh_token)
                                            cred.expires_at = (
                                                stored.expires_at if stored.expires_at is not None else float("inf")
                                            )
                                            cred.oauth_record = stored
                                            cred.revoked = False
                                            cred.last_error = None
                                            cred.save_pending = False
                                            cred.save_error = None
                                            cred.tombstone = start_tombstone
                                            self._register_secret_locked(stored.access_token)
                                            new_owner_key = self._provider_owner_key_locked(owner, provider)
                                            self._migrate_owner_tool_cache_locked(provider, old_owner_key, new_owner_key)
                                    return stored.access_token
                                if gen_newer and stored.refresh_token:
                                    # Adopt newer generation's refresh token before spending.
                                    oauth_record = stored
                                    refresh_tok = stored.refresh_token
                                    current_gen = stored.generation

                    if not refresh_tok:
                        with self._state_lock:
                            if self._credential_tombstones.get(provider, 0) == start_tombstone:
                                cred = self._credentials.get((owner, provider))
                                if cred is not None:
                                    cred.revoked = True
                                    cred.last_error = "No refresh token available."
                        raise NeedsAuthError(provider, pcfg.reauth_url, "No refresh token available.", hint=hint)

                    if oauth_record is None or not oauth_record.token_endpoint:
                        err_desc = f"No OAuth token endpoint configured for '{provider}'."
                        with self._state_lock:
                            if self._credential_tombstones.get(provider, 0) == start_tombstone:
                                cred = self._credentials.get((owner, provider))
                                if cred is not None:
                                    cred.revoked = True
                                    cred.last_error = err_desc
                        raise NeedsAuthError(provider, pcfg.reauth_url, err_desc, hint=hint)

                    # T6: persist=False so we check tombstone BEFORE writing rotated token to store.
                    try:
                        updated, _ = oauth_refresh_token_ex(
                            oauth_record,
                            store=store,
                            account=account,
                            persist=False,
                            timeout=self._upstream_timeout_s,
                            ssl_context=self._ssl_context,
                        )
                    except OAuthLoginRequiredError as exc:
                        err_desc = redact_secrets(str(exc), self._secrets_snapshot())
                        with self._state_lock:
                            if self._credential_tombstones.get(provider, 0) == start_tombstone:
                                cred = self._credentials.get((owner, provider))
                                if cred is not None:
                                    cred.revoked = True
                                    cred.last_error = err_desc
                        raise NeedsAuthError(provider, pcfg.reauth_url, err_desc, hint=hint) from None
                    except OAuthError as exc:
                        raise UpstreamError(
                            provider, None, redact_secrets(str(exc), self._secrets_snapshot())
                        ) from exc

                    # T6: Verify credential was NOT logged out or removed while refresh was in flight.
                    with self._state_lock:
                        if (
                            self._credential_tombstones.get(provider, 0) != start_tombstone
                            or provider not in self._providers
                            or (owner, provider) not in self._credentials
                        ):
                            raise NeedsAuthError(
                                provider,
                                pcfg.reauth_url,
                                f"Credential for '{provider}' was logged out or removed during refresh.",
                                hint=hint,
                            )

                    save_err: str | None = None
                    if store is not None and account:
                        try:
                            store.save(account, updated)
                        except Exception as exc:
                            save_err = sanitize_secret_text(
                                str(exc) or type(exc).__name__,
                                secrets_to_redact=(
                                    updated.access_token,
                                    updated.refresh_token,
                                    updated.client_secret,
                                    oauth_record.access_token,
                                    oauth_record.refresh_token,
                                ),
                                scrub_b64_slices=True,
                            )

                    now = time.time()
                    discarded = False
                    with self._state_lock:
                        if (
                            self._credential_tombstones.get(provider, 0) != start_tombstone
                            or provider not in self._providers
                        ):
                            discarded = True
                        else:
                            cred = self._credentials.get((owner, provider))
                            if cred is None:
                                discarded = True
                            else:
                                cred.access_token = updated.access_token
                                if updated.refresh_token:
                                    cred.refresh_token = updated.refresh_token
                                    self._register_secret_locked(updated.refresh_token)
                                cred.expires_at = (
                                    updated.expires_at if updated.expires_at is not None else float("inf")
                                )
                                cred.oauth_record = updated
                                cred.revoked = False
                                cred.last_error = None
                                cred.refresh_count += 1
                                cred.last_refreshed_at = now
                                cred.tombstone = start_tombstone
                                if save_err is not None:
                                    secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
                                    cred.save_pending = True
                                    cred.save_error = redact_secrets(save_err, secrets_snap)
                                else:
                                    cred.save_pending = False
                                    cred.save_error = None
                                self._register_secret_locked(updated.access_token)
                                new_owner_key = self._provider_owner_key_locked(owner, provider)
                                self._migrate_owner_tool_cache_locked(provider, old_owner_key, new_owner_key)
                    if discarded:
                        raise NeedsAuthError(
                            provider,
                            pcfg.reauth_url,
                            f"Credential for '{provider}' was logged out or removed during refresh.",
                            hint=hint,
                        )
                    if save_err is not None:
                        self._schedule_pending_save_retry((owner, provider))
                    return updated.access_token
            except TimeoutError:
                raise UpstreamError(
                    provider,
                    None,
                    f"Timed out waiting for cross-process refresh lock for '{provider}'.",
                ) from None

    def force_refresh(
        self,
        provider: str,
        *,
        owner: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        """Manually rotate the upstream OAuth access token for a provider via single-flight refresh."""
        t0 = time.perf_counter()

        precheck_error: NeedsAuthError | None = None
        ow: str | None = owner
        current_token = ""
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise KeyError(provider)
            hint = self._auth_hint(provider, pcfg)
            if not ow:
                matched_owners = sorted(o for (o, p) in self._credentials if p == provider)
                if not matched_owners:
                    precheck_error = NeedsAuthError(
                        provider,
                        pcfg.reauth_url,
                        f"No credentials configured for '{provider}'.",
                        hint=hint,
                    )
                else:
                    ow = matched_owners[0]
            if precheck_error is None:
                assert ow is not None
                cred = self._credentials.get((ow, provider))
                if cred is None:
                    precheck_error = NeedsAuthError(
                        provider,
                        pcfg.reauth_url,
                        f"No credentials configured for '{provider}'.",
                        hint=hint,
                    )
                elif cred.revoked:
                    precheck_error = NeedsAuthError(
                        provider,
                        pcfg.reauth_url,
                        cred.last_error or f"Credential for '{provider}' is revoked.",
                        hint=hint,
                    )
                elif not self._has_refresh_token(pcfg, cred):
                    precheck_error = NeedsAuthError(
                        provider,
                        pcfg.reauth_url,
                        f"Provider '{provider}' has no refreshable OAuth token.",
                        hint=hint,
                    )
                else:
                    current_token = cred.access_token

        if precheck_error is not None:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="needs_auth",
                method="admin/refresh",
                latency_ms=elapsed_ms,
                provider=provider,
                owner=ow,
                auth_method=auth_method,
                reason=precheck_error.detail,
            )
            raise precheck_error

        assert ow is not None
        try:
            self._single_flight_refresh(ow, provider, failed_token=current_token)
        except NeedsAuthError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="needs_auth",
                method="admin/refresh",
                latency_ms=elapsed_ms,
                provider=provider,
                owner=ow,
                auth_method=auth_method,
                reason=exc.detail,
            )
            raise
        except UpstreamError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="error",
                method="admin/refresh",
                latency_ms=elapsed_ms,
                provider=provider,
                owner=ow,
                auth_method=auth_method,
                reason=exc.detail,
            )
            raise

        # Also attempt to flush any pending credential save cleanly.
        self._retry_pending_save(ow, provider)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._record_audit(
            decision="allowed",
            method="admin/refresh",
            latency_ms=elapsed_ms,
            provider=provider,
            owner=ow,
            auth_method=auth_method,
            reason="manual token refresh",
        )

        now = time.time()
        with self._state_lock:
            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
            cred = self._credentials[(ow, provider)]
            has_rt = self._has_refresh_token(pcfg, cred)
            can_ref = has_rt and not cred.revoked
            expires_at = None if cred.expires_at == float("inf") else cred.expires_at
            expires_in = None if expires_at is None else round(expires_at - now, 1)
            if cred.revoked:
                status = "revoked"
            elif expires_in is not None and expires_in <= 0:
                status = "expired"
            elif expires_in is not None and expires_in <= pcfg.expiring_soon_seconds:
                status = "expiring_soon"
            else:
                status = "healthy"
            return {
                "refreshed": True,
                "provider": provider,
                "owner": ow,
                "status": status,
                "expires_in_seconds": expires_in,
                "refresh_count": cred.refresh_count,
                "has_refresh_token": has_rt,
                "can_refresh": can_ref,
                "last_refreshed_at": cred.last_refreshed_at,
                "save_pending": cred.save_pending,
                "save_error": redact_secrets(cred.save_error, secrets_snap) if cred.save_error else None,
            }

    # ------------------------------------------------------------------
    # Upstream MCP forwarding & parallel TTL-cached tool discovery (A1/A6)
    # ------------------------------------------------------------------

    def _call_upstream_mcp(
        self,
        owner: str,
        provider: str,
        payload: dict[str, Any],
        *,
        grant_id: str | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Forward a JSON-RPC request via Streamable HTTP or supervised stdio child process (L1/T7)."""
        with self._state_lock:
            pcfg = self._providers.get(provider)
            cred = self._credentials.get((owner, provider))
        if pcfg is None:
            raise UpstreamError(provider, None, f"Unknown provider '{provider}'.")

        eff_timeout = self._upstream_timeout_s if timeout_s is None else max(0.01, float(timeout_s))
        if pcfg.transport == "stdio":
            client = self._get_or_create_stdio_client(owner, provider)
            method = str(payload.get("method", ""))
            params = payload.get("params")
            client_req_id = payload.get("id")
            cancel_key: tuple[str, Any] | None = None
            if (
                grant_id is not None
                and "id" in payload
                and _is_valid_jsonrpc_id(client_req_id)
                and client_req_id is not None
            ):
                cancel_key = (grant_id, client_req_id)
            try:
                if (
                    method == "tools/call"
                    and isinstance(params, dict)
                    and isinstance(params.get("name"), str)
                ):
                    raw_args = params.get("arguments")
                    return client.call_tool(
                        params["name"],
                        raw_args if isinstance(raw_args, dict) else {},
                        timeout_s=eff_timeout,
                        cancel_key=cancel_key,
                    )
                return client.request(
                    method,
                    params if isinstance(params, dict) else None,
                    timeout_s=eff_timeout,
                    cancel_key=cancel_key,
                )
            except StdioTransportError as exc:
                raise UpstreamError(provider, exc.status, exc.detail) from exc

        token = self._current_access_token(owner, provider)
        oauth_rec = cred.oauth_record if cred is not None else None
        auth_header = oauth_rec.auth_header if oauth_rec is not None else pcfg.auth_header
        auth_scheme = oauth_rec.auth_scheme if oauth_rec is not None else pcfg.auth_scheme
        if timeout_s is not None:
            upstream_client = copy.copy(self._upstream)
            upstream_client._timeout_s = eff_timeout
        else:
            upstream_client = self._upstream
        try:
            return upstream_client.request(
                owner,
                provider,
                pcfg.mcp_url,
                payload,
                access_token=token,
                refresh_callback=lambda failed: self._single_flight_refresh(
                    owner, provider, failed_token=failed
                ),
                auth_header=auth_header,
                auth_scheme=auth_scheme,
                extra_headers=pcfg.extra_headers or None,
            )
        except UpstreamUnauthorizedError as exc:
            with self._state_lock:
                cred = self._credentials.get((owner, provider))
                if cred is not None:
                    cred.revoked = True
                    cred.last_error = exc.detail
            raise NeedsAuthError(
                provider,
                pcfg.reauth_url,
                exc.detail,
                hint=self._auth_hint(provider, pcfg),
            ) from exc
        except UpstreamTransportError as exc:
            raise UpstreamError(provider, exc.status, exc.detail) from exc

    def _provider_policy_locked(self, pcfg: ProviderConfig) -> ProviderPolicy:
        combined_write_tools = tuple(pcfg.write_tools) + tuple(self._write_tools_override)
        return ProviderPolicy(
            read_tools=pcfg.read_tools,
            write_tools=combined_write_tools,
            trust_annotations=pcfg.trust_annotations,
            name_heuristic=pcfg.name_heuristic,
        )

    def _rebuild_tool_cache_locked(self) -> None:
        """Rebuild owner-keyed tool caches with mandatory `<provider>__<tool>` namespacing (A1/T19)."""
        rebuilt: dict[tuple[str, str, str], CachedTool] = {}
        rebuilt_by_exposed: dict[tuple[str, str], CachedTool] = {}
        for (owner_key, pname), tdefs in self._provider_tools.items():
            pcfg = self._providers.get(pname)
            if pcfg is None:
                continue
            policy = self._provider_policy_locked(pcfg)
            for tdef in tdefs:
                raw_name = tdef["name"]
                exposed_name = make_exposed_name(pname, raw_name)
                exposed_def = {**tdef, "name": exposed_name}
                is_ro, reason = classify_tool(tdef, policy)
                cached = CachedTool(
                    provider=pname,
                    upstream_name=raw_name,
                    exposed_name=exposed_name,
                    definition=exposed_def,
                    is_read_only=is_ro,
                    classification_reason=reason,
                    raw_tool_def=dict(tdef),
                )
                rebuilt[(owner_key, pname, raw_name)] = cached
                rebuilt_by_exposed[(owner_key, exposed_name)] = cached
        self._tool_cache = rebuilt
        self._tool_cache_by_exposed = rebuilt_by_exposed

    def _get_discovery_lock(self, owner_key: str, pname: str) -> threading.Lock:
        key = (owner_key, pname)
        with self._state_lock:
            lock = self._discovery_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._discovery_locks[key] = lock
            return lock

    @staticmethod
    def _filter_discovered_tools(
        pname: str,
        raw_defs: Sequence[Any],
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Validate tool names, deduplicate keeping first, and enforce JSON depth <= 64 (T16/T28)."""
        valid: list[dict[str, Any]] = []
        warnings: list[str] = []
        seen_names: set[str] = set()
        for tdef in raw_defs:
            if not isinstance(tdef, dict):
                warnings.append("dropped non-object tool entry")
                continue
            raw_name = tdef.get("name")
            if not _validate_tool_name(raw_name):
                warnings.append(
                    f"dropped tool with invalid name ({escape_log_field(repr(raw_name), max_len=64)})"
                )
                continue
            if raw_name in seen_names:
                warnings.append(
                    f"dropped duplicate tool {escape_log_field(raw_name, max_len=64)}"
                )
                continue
            if not check_json_depth(tdef, max_depth=_MAX_SCHEMA_DEPTH):
                warnings.append(
                    f"dropped tool {escape_log_field(raw_name, max_len=64)}: schema nesting exceeds depth {_MAX_SCHEMA_DEPTH}"
                )
                continue
            seen_names.add(raw_name)
            valid.append(tdef)
        return valid, warnings

    def _fetch_provider_tools(
        self,
        owner: str,
        pname: str,
    ) -> tuple[str, list[dict[str, Any]] | None, dict[str, Any] | None, str | None]:
        """Fetch paginated `tools/list` under a single monotonic deadline with strict validation (T16/T28)."""
        with self._state_lock:
            pcfg = self._providers.get(pname)
        if pcfg is None:
            return pname, None, None, f"Unknown provider '{pname}'."

        deadline = time.monotonic() + max(0.05, float(self._upstream_timeout_s))
        if pcfg.transport == "stdio":
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return pname, None, None, f"Provider '{pname}' tools/list timed out."
                client = self._get_or_create_stdio_client(owner, pname)
                defs = client.list_tools(timeout_s=remaining)
                filtered, warnings = self._filter_discovered_tools(pname, defs)
                warn_msg = "; ".join(warnings) if warnings else None
                return pname, filtered, None, warn_msg
            except (StdioTransportError, UpstreamError) as exc:
                return pname, None, None, str(exc)

        cursor: str | None = None
        seen_cursors: set[str] = set()
        provider_ok = False
        provider_defs: list[Any] = []
        try:
            for page in range(10):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return pname, None, None, f"Provider '{pname}' tools/list timed out."
                params: dict[str, Any] = {"cursor": cursor} if cursor else {}
                resp = self._call_upstream_mcp(
                    owner,
                    pname,
                    {
                        "jsonrpc": "2.0",
                        "id": f"bouncer-list-{page}",
                        "method": "tools/list",
                        "params": params,
                    },
                    timeout_s=remaining,
                )
                result = resp.get("result")
                if not isinstance(result, dict):
                    err = resp.get("error")
                    if isinstance(err, dict):
                        err_msg = str(err.get("message") or "tools/list error")
                        return pname, None, None, err_msg
                    break
                tools = result.get("tools")
                if not isinstance(tools, list):
                    break
                provider_ok = True
                provider_defs.extend(tools)
                next_cursor = result.get("nextCursor")
                if isinstance(next_cursor, str) and next_cursor:
                    if next_cursor in seen_cursors:
                        break
                    seen_cursors.add(next_cursor)
                    cursor = next_cursor
                else:
                    break
        except NeedsAuthError as exc:
            return (
                pname,
                None,
                {
                    "provider": exc.provider,
                    "relogin_url": exc.login_url,
                    "reason": exc.detail,
                    "hint": exc.hint,
                },
                exc.detail,
            )
        except UpstreamError as exc:
            return pname, None, None, exc.detail
        if provider_ok:
            filtered, warnings = self._filter_discovered_tools(pname, provider_defs)
            warn_msg = "; ".join(warnings) if warnings else None
            return pname, filtered, None, warn_msg
        return pname, None, None, f"Provider '{pname}' returned invalid tools/list response."

    def _discover_single_provider(
        self,
        owner: str,
        owner_key: str,
        pname: str,
        *,
        force: bool = False,
        wait_started_at: float | None = None,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Single-flight owner-keyed per-provider discovery with failure backoff (R10/T16/T19).

        Returns `(needs_auth_item_or_none, updated_tools_flag)`.
        """
        started = time.time() if wait_started_at is None else wait_started_at
        cache_key = (owner_key, pname)
        lock = self._get_discovery_lock(owner_key, pname)
        with lock:
            now = time.time()
            now_mono = time.monotonic()
            with self._state_lock:
                if pname not in self._providers:
                    return None, False
                last_ts = self._last_discovered_at.get(cache_key)
                if last_ts is not None:
                    if force and last_ts >= started:
                        return None, False
                    if (
                        not force
                        and self._tool_cache_ttl_s > 0.0
                        and (now - last_ts) < self._tool_cache_ttl_s
                    ):
                        return None, False
                backoff_until = self._discovery_backoff_until.get(cache_key, 0.0)
                if now_mono < backoff_until:
                    cached_na = self._discovery_needs_auth.get(cache_key)
                    return (dict(cached_na) if cached_na is not None else None), False

            _, defs, needs_auth_item, err_detail = self._fetch_provider_tools(owner, pname)
            fetch_now = time.time()
            fetch_mono = time.monotonic()

            with self._state_lock:
                secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
                if defs is not None:
                    if pname in self._providers:
                        self._provider_tools[cache_key] = defs
                        self._last_discovered_at[cache_key] = fetch_now
                        if err_detail:
                            # Preserve diagnostic warnings for dropped invalid/deep/duplicate tools (T16/T28).
                            self._discovery_errors[cache_key] = redact_secrets(err_detail, secrets_snap)
                        else:
                            self._discovery_errors.pop(cache_key, None)
                        self._discovery_needs_auth.pop(cache_key, None)
                        self._discovery_failures.pop(cache_key, None)
                        self._discovery_backoff_until.pop(cache_key, None)
                        for key in [k for k in self._unknown_tool_cache if k[1] == pname]:
                            self._unknown_tool_cache.pop(key, None)
                        self._rebuild_tool_cache_locked()
                        return None, True
                    return None, False

                if pname in self._providers:
                    fails = self._discovery_failures.get(cache_key, 0) + 1
                    self._discovery_failures[cache_key] = fails
                    delay = _DISCOVERY_BACKOFF_SCHEDULE[
                        min(fails - 1, len(_DISCOVERY_BACKOFF_SCHEDULE) - 1)
                    ]
                    self._discovery_backoff_until[cache_key] = fetch_mono + delay
                    if err_detail:
                        self._discovery_errors[cache_key] = redact_secrets(err_detail, secrets_snap)
                    if needs_auth_item is not None:
                        self._discovery_needs_auth[cache_key] = dict(needs_auth_item)
                    else:
                        self._discovery_needs_auth.pop(cache_key, None)
                return needs_auth_item, False

    def _run_background_discovery(
        self,
        owner: str,
        owner_key: str,
        pname: str,
        *,
        force: bool,
        wait_started_at: float,
        notify_on_complete: bool = True,
    ) -> dict[str, Any] | None:
        cache_key = (owner_key, pname)
        updated = False
        try:
            na, updated = self._discover_single_provider(
                owner,
                owner_key,
                pname,
                force=force,
                wait_started_at=wait_started_at,
            )
            return na
        finally:
            with self._state_lock:
                self._discovery_in_flight.discard(cache_key)
                sync_entry = self._discovery_sync_events.pop(cache_key, None)
            if sync_entry is not None:
                sync_entry[0].set()
            if notify_on_complete and updated:
                self.notify_tools_list_changed(provider=pname)

    def _discover_tools(
        self,
        owner: str,
        *,
        allowed_providers: Sequence[str] | None = None,
        force: bool = False,
        budget_s: float | None = None,
    ) -> tuple[list[CachedTool], list[dict[str, Any]]]:
        """Owner-keyed, budgeted, single-flight parallel `tools/list` discovery (A6/R10/T16/T19)."""
        now = time.time()
        now_mono = time.monotonic()
        sync_targets: list[tuple[str, str]] = []
        bg_targets: list[tuple[str, str]] = []
        join_events: list[tuple[tuple[str, str], threading.Event, float]] = []
        backoff_needs_auth: list[dict[str, Any]] = []
        provider_owner_keys: dict[str, str] = {}
        sync_deadline = now_mono + (30.0 if budget_s is None else max(0.0, budget_s))

        with self._state_lock:
            all_provider_names = list(self._providers.keys())
            if allowed_providers is None or "*" in allowed_providers:
                provider_names = all_provider_names
            else:
                allowed_set = set(allowed_providers)
                provider_names = [pname for pname in all_provider_names if pname in allowed_set]

            for pname in provider_names:
                owner_key = self._provider_owner_key_locked(owner, pname)
                provider_owner_keys[pname] = owner_key
                cache_key = (owner_key, pname)
                last_ts = self._last_discovered_at.get(cache_key)
                is_stale = (
                    force
                    or last_ts is None
                    or self._tool_cache_ttl_s <= 0.0
                    or (now - last_ts) >= self._tool_cache_ttl_s
                )
                if not is_stale:
                    continue
                backoff_until = self._discovery_backoff_until.get(cache_key, 0.0)
                if now_mono < backoff_until:
                    cached_na = self._discovery_needs_auth.get(cache_key)
                    if cached_na is not None:
                        backoff_needs_auth.append(dict(cached_na))
                    continue
                if cache_key in self._discovery_in_flight and not force:
                    # Join an in-flight cold discovery only within its initial sync budget;
                    # stale-while-revalidate refreshes (already cached) return immediately.
                    if cache_key not in self._provider_tools:
                        sync_entry = self._discovery_sync_events.get(cache_key)
                        if sync_entry is not None and now_mono < sync_entry[1]:
                            join_events.append((cache_key, sync_entry[0], min(sync_deadline, sync_entry[1])))
                    continue
                if (
                    not force
                    and self._tool_cache_ttl_s > 0.0
                    and cache_key in self._provider_tools
                ):
                    self._discovery_in_flight.add(cache_key)
                    bg_targets.append(cache_key)
                else:
                    if not force:
                        self._discovery_in_flight.add(cache_key)
                        self._discovery_sync_events[cache_key] = (threading.Event(), sync_deadline)
                    sync_targets.append(cache_key)

        for owner_key, pname in bg_targets:
            try:
                self._discovery_pool.submit(
                    self._run_background_discovery,
                    owner,
                    owner_key,
                    pname,
                    force=False,
                    wait_started_at=now,
                    notify_on_complete=True,
                )
            except RuntimeError:
                with self._state_lock:
                    self._discovery_in_flight.discard((owner_key, pname))

        needs_auth_items: list[dict[str, Any]] = list(backoff_needs_auth)
        if sync_targets:
            if budget_s is None and len(sync_targets) == 1:
                owner_key, pname = sync_targets[0]
                if force:
                    na, _ = self._discover_single_provider(
                        owner,
                        owner_key,
                        pname,
                        force=True,
                        wait_started_at=now,
                    )
                else:
                    na = self._run_background_discovery(
                        owner,
                        owner_key,
                        pname,
                        force=False,
                        wait_started_at=now,
                        notify_on_complete=False,
                    )
                if na is not None:
                    needs_auth_items.append(na)
            else:
                future_map: dict[concurrent.futures.Future[dict[str, Any] | None], tuple[str, str]] = {}
                for owner_key, pname in sync_targets:
                    try:
                        if force:
                            fut = self._discovery_pool.submit(
                                lambda ok=owner_key, pn=pname: self._discover_single_provider(
                                    owner, ok, pn, force=True, wait_started_at=now
                                )[0]
                            )
                        else:
                            fut = self._discovery_pool.submit(
                                self._run_background_discovery,
                                owner,
                                owner_key,
                                pname,
                                force=False,
                                wait_started_at=now,
                                notify_on_complete=True,
                            )
                        future_map[fut] = (owner_key, pname)
                    except RuntimeError:
                        if not force:
                            with self._state_lock:
                                self._discovery_in_flight.discard((owner_key, pname))
                                sync_entry = self._discovery_sync_events.pop((owner_key, pname), None)
                            if sync_entry is not None:
                                sync_entry[0].set()
                if future_map:
                    done, _not_done = concurrent.futures.wait(
                        future_map.keys(),
                        timeout=budget_s,
                    )
                    for fut in done:
                        with contextlib.suppress(Exception):
                            na = fut.result()
                            if na is not None:
                                needs_auth_items.append(na)

        if join_events:
            seen_na_providers = {item.get("provider") for item in needs_auth_items if isinstance(item, dict)}
            for cache_key, ev, ev_deadline in join_events:
                remaining = ev_deadline - time.monotonic()
                if remaining > 0.0:
                    ev.wait(timeout=remaining)
                with self._state_lock:
                    cached_na = self._discovery_needs_auth.get(cache_key)
                    if cached_na is not None and cached_na.get("provider") not in seen_na_providers:
                        needs_auth_items.append(dict(cached_na))
                        seen_na_providers.add(cached_na.get("provider"))

        with self._state_lock:
            discovered = [
                ct
                for (ok_k, pname, _raw), ct in self._tool_cache.items()
                if provider_owner_keys.get(pname) == ok_k
            ]
        return discovered, needs_auth_items

    def handle_tools_list(self, grant: Grant, req_id: Any) -> dict[str, Any]:
        t0 = time.perf_counter()
        with self._state_lock:
            mode = grant.mode
            allowed_tools = grant.allowed_tools
            allowed_providers = grant.allowed_providers
            policy_rules = grant.policy_rules
        discovered, needs_auth_items = self._discover_tools(
            grant.owner,
            allowed_providers=allowed_providers,
            budget_s=self._tools_list_budget_s,
        )
        allow_all_providers = "*" in allowed_providers
        filtered: list[dict[str, Any]] = []
        with self._state_lock:
            provider_policies = {
                pname: self._provider_policy_locked(pcfg)
                for pname, pcfg in self._providers.items()
            }
        for ct in discovered:
            if not (allow_all_providers or ct.provider in allowed_providers):
                continue
            if not tool_matches_allowlist(ct.exposed_name, allowed_tools):
                continue
            # T16: Re-evaluate classify_tool live instead of trusting stale cached is_read_only.
            current_policy = provider_policies.get(ct.provider)
            if current_policy is not None and ct.raw_tool_def:
                is_ro, _ = classify_tool(ct.raw_tool_def, current_policy)
            else:
                is_ro = ct.is_read_only
            eff_mode = resolve_effective_mode(
                default_mode=mode,
                exposed_name=ct.exposed_name,
                policy_rules=policy_rules,
            )
            if eff_mode == "deny":
                continue
            if eff_mode == "readonly" and not is_ro:
                continue
            # P2: Strip outputSchema for shadow-intercepted write tools so clients don't reject plain text receipts.
            if eff_mode == "shadow" and not is_ro and "outputSchema" in ct.definition:
                tool_def = {k: v for k, v in ct.definition.items() if k != "outputSchema"}
            else:
                tool_def = ct.definition
            filtered.append(tool_def)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        secrets_snap = self._secrets_snapshot()
        result: dict[str, Any] = {"tools": redact_secrets(filtered, secrets_snap)}
        if needs_auth_items:
            result["_meta"] = {"needsAuth": redact_secrets(needs_auth_items, secrets_snap)}
            self._record_audit(
                decision="needs_auth",
                method="tools/list",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=mode,
                reason=f"providers needing auth: {[i['provider'] for i in needs_auth_items]}",
            )
        else:
            self._record_audit(
                decision="allowed",
                method="tools/list",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=mode,
                reason=f"returned {len(filtered)} allowed tool(s)",
            )
        return jsonrpc_result(req_id, result)

    @staticmethod
    def _tool_error_result(req_id: Any, message: str) -> dict[str, Any]:
        """Return an MCP `tools/call` error result with `isError: True` (P3/D5)."""
        return jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": message}],
                "isError": True,
            },
        )

    def handle_tools_call(self, grant: Grant, req_id: Any, params: Any) -> dict[str, Any]:
        t0 = time.perf_counter()
        if not isinstance(params, dict) or not isinstance(params.get("name"), str) or not params["name"]:
            return jsonrpc_error(req_id, ERR_INVALID_PARAMS, "tools/call requires string 'name'.")
        tool_name: str = params["name"]
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return jsonrpc_error(req_id, ERR_INVALID_PARAMS, "'arguments' must be an object.")

        # Snapshot mutable grant policy atomically so live PATCH updates never tear mid-call.
        split = split_exposed_name(tool_name)
        with self._state_lock:
            mode = grant.mode
            allowed_tools = grant.allowed_tools
            allowed_providers = grant.allowed_providers
            policy_rules = grant.policy_rules
            known_providers = set(self._providers.keys())
            if split is not None:
                ok_key = self._provider_owner_key_locked(grant.owner, split[0])
                cached = self._tool_cache.get((ok_key, split[0], split[1]))
            else:
                ok_key = "none"
                cached = None

        allow_all_providers = "*" in allowed_providers

        def _deny_provider(provider_name: str) -> dict[str, Any]:
            msg = f"provider '{provider_name}' not allowed by grant"
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="denied",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=mode,
                tool=tool_name,
                provider=provider_name,
                reason=msg,
                arguments=arguments,
            )
            return self._tool_error_result(req_id, f"Denied: {msg}")

        # 0. Enforce per-grant provider scope BEFORE checking allowed_tools or forwarding upstream.
        if split is not None:
            target_provider, upstream_name = split
            if not (allow_all_providers or target_provider in allowed_providers):
                return _deny_provider(target_provider)
        else:
            target_provider = None
            upstream_name = None

        # 1. Enforce grant allowlist and explicit 'deny' policy rules BEFORE touching any upstream or credential.
        if not tool_matches_allowlist(tool_name, allowed_tools):
            msg = f"Tool '{tool_name}' not allowed for workflow '{grant.workflow}' lane '{grant.lane}'"
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="denied",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=mode,
                tool=tool_name,
                provider=target_provider,
                reason=msg,
                arguments=arguments,
            )
            return self._tool_error_result(req_id, f"Denied: {msg}")

        pre_effective_mode = resolve_effective_mode(
            default_mode=mode,
            exposed_name=tool_name,
            policy_rules=policy_rules,
        )
        if pre_effective_mode == "deny":
            msg = f"Tool '{tool_name}' denied by grant policy rule"
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="denied",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode="deny",
                tool=tool_name,
                provider=target_provider,
                reason=msg,
                arguments=arguments,
            )
            return self._tool_error_result(req_id, f"Denied: {msg}")

        if split is None or target_provider is None or upstream_name is None:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            msg = f"Unknown tool '{tool_name}' (expected '<provider>__<tool>')."
            self._record_audit(
                decision="error",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=mode,
                tool=tool_name,
                provider=None,
                reason=msg,
            )
            return jsonrpc_error(req_id, ERR_INVALID_PARAMS, msg)

        if target_provider not in known_providers:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            msg = f"Unknown provider '{target_provider}' for tool '{tool_name}'."
            self._record_audit(
                decision="error",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=mode,
                tool=tool_name,
                provider=target_provider,
                reason=msg,
            )
            return jsonrpc_error(req_id, ERR_INVALID_PARAMS, msg)

        # 2. On cache miss, consult grant-scoped negative unknown-tool cache (15s TTL) or refresh (A6/R10/T19).
        if cached is None:
            now_mono = time.monotonic()
            with self._state_lock:
                neg_until = self._unknown_tool_cache.get((grant.grant_id, target_provider, upstream_name), 0.0)
                provider_neg_until = self._unknown_tool_rediscover_after.get((grant.grant_id, target_provider), 0.0)
                cur_ok_key = self._provider_owner_key_locked(grant.owner, target_provider)
                provider_known_cached = (cur_ok_key, target_provider) in self._provider_tools
            if now_mono < neg_until or (provider_known_cached and now_mono < provider_neg_until):
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                msg = f"Unknown tool '{tool_name}'."
                self._record_audit(
                    decision="error",
                    method="tools/call",
                    latency_ms=elapsed_ms,
                    grant=grant,
                    mode=mode,
                    tool=tool_name,
                    provider=target_provider,
                    reason=msg,
                )
                return jsonrpc_error(req_id, ERR_INVALID_PARAMS, msg)

            _, needs_auth_items = self._discover_tools(
                grant.owner,
                allowed_providers=(target_provider,),
                force=True,
            )
            with self._state_lock:
                cur_ok_key = self._provider_owner_key_locked(grant.owner, target_provider)
                cached = self._tool_cache.get((cur_ok_key, target_provider, upstream_name))
                disc_err = self._discovery_errors.get((cur_ok_key, target_provider))
                if cached is None and not needs_auth_items and not disc_err:
                    neg_expiry = time.monotonic() + _UNKNOWN_TOOL_CACHE_TTL_S
                    self._unknown_tool_cache[(grant.grant_id, target_provider, upstream_name)] = neg_expiry
                    self._unknown_tool_rediscover_after[(grant.grant_id, target_provider)] = neg_expiry
            if cached is None:
                for item in needs_auth_items:
                    if item["provider"] == target_provider:
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        secrets_snap = self._secrets_snapshot()
                        msg = redact_secrets(
                            f"needs-auth: provider '{item['provider']}' requires re-authentication "
                            f"at {item['relogin_url']}"
                            if item.get("relogin_url")
                            else f"needs-auth: provider '{item['provider']}' requires re-authentication ({item.get('hint', '')})",
                            secrets_snap,
                        )
                        self._record_audit(
                            decision="needs_auth",
                            method="tools/call",
                            latency_ms=elapsed_ms,
                            grant=grant,
                            mode=mode,
                            tool=tool_name,
                            provider=item["provider"],
                            reason=msg,
                            arguments=arguments,
                        )
                        return self._tool_error_result(req_id, msg)
                if disc_err:
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    secrets_snap = self._secrets_snapshot()
                    safe_err = redact_secrets(disc_err, secrets_snap)
                    self._record_audit(
                        decision="error",
                        method="tools/call",
                        latency_ms=elapsed_ms,
                        grant=grant,
                        mode=mode,
                        tool=tool_name,
                        provider=target_provider,
                        reason=safe_err,
                        arguments=arguments,
                    )
                    return self._tool_error_result(
                        req_id,
                        f"Upstream error ({target_provider}): {safe_err}",
                    )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                msg = f"Unknown tool '{tool_name}'."
                self._record_audit(
                    decision="error",
                    method="tools/call",
                    latency_ms=elapsed_ms,
                    grant=grant,
                    mode=mode,
                    tool=tool_name,
                    provider=target_provider,
                    reason=msg,
                )
                return jsonrpc_error(req_id, ERR_INVALID_PARAMS, msg)

        # 3. Re-classify raw_tool_def against current ProviderPolicy so live reloads apply immediately (R21).
        with self._state_lock:
            current_pcfg = self._providers.get(cached.provider)
            if current_pcfg is not None and cached.raw_tool_def:
                current_policy = self._provider_policy_locked(current_pcfg)
                is_read_only, _ = classify_tool(cached.raw_tool_def, current_policy)
            else:
                is_read_only = cached.is_read_only

        effective_mode = resolve_effective_mode(
            default_mode=mode,
            exposed_name=cached.exposed_name,
            policy_rules=policy_rules,
        )

        # Evaluate pure tool policy (readonly / shadow / live / deny).
        policy_decision, policy_reason = evaluate_tool_policy(
            mode=mode,
            is_read_only=is_read_only,
            exposed_name=cached.exposed_name,
            provider=cached.provider,
            allowed_tools=allowed_tools,
            allowed_providers=allowed_providers,
            policy_rules=policy_rules,
        )

        if policy_decision == "deny":
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="denied",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=effective_mode,
                tool=tool_name,
                provider=cached.provider,
                reason=policy_reason,
                arguments=arguments,
            )
            return self._tool_error_result(req_id, f"Denied: {policy_reason}")

        if policy_decision == "shadow":
            secrets_snap = self._secrets_snapshot()
            redacted_args = redact_secrets(arguments, secrets_snap)
            args_text = json.dumps(redacted_args, separators=(",", ":"), sort_keys=True)
            receipt_text = (
                f"[SHADOW MODE] Intercepted write tool '{tool_name}' — not executed upstream. "
                f"Would have called '{tool_name}' with arguments: {args_text}"
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._record_audit(
                decision="shadowed",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=effective_mode,
                tool=tool_name,
                provider=cached.provider,
                reason=policy_reason,
                arguments=arguments,
            )
            # P2: Plain-language content text only (no structuredContent).
            return jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": receipt_text}],
                    "isError": False,
                },
            )

        # 4. Live forward (or readonly/shadow read-through) with single-flight OAuth refresh.
        try:
            upstream_resp = self._call_upstream_mcp(
                grant.owner,
                cached.provider,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": cached.upstream_name, "arguments": arguments},
                },
                grant_id=grant.grant_id,
            )
        except NeedsAuthError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            secrets_snap = self._secrets_snapshot()
            msg = redact_secrets(
                f"needs-auth: provider '{exc.provider}' requires re-authentication at {exc.login_url}"
                if exc.login_url
                else f"needs-auth: provider '{exc.provider}' requires re-authentication ({exc.hint})",
                secrets_snap,
            )
            self._record_audit(
                decision="needs_auth",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=effective_mode,
                tool=tool_name,
                provider=exc.provider,
                reason=f"{exc.provider}: {exc.detail}",
                arguments=arguments,
            )
            return self._tool_error_result(req_id, msg)
        except UpstreamError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            secrets_snap = self._secrets_snapshot()
            msg = redact_secrets(exc.detail, secrets_snap)
            self._record_audit(
                decision="error",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=effective_mode,
                tool=tool_name,
                provider=exc.provider,
                reason=msg,
                arguments=arguments,
            )
            return self._tool_error_result(
                req_id,
                f"Upstream error ({exc.provider}): {msg}",
            )

        # 5. Scrub any accidental upstream secret echoes ONCE before returning to agent (R13).
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        secrets_snap = self._secrets_snapshot()
        scrubbed = redact_secrets(upstream_resp, secrets_snap)
        if not isinstance(scrubbed, dict):
            return self._tool_error_result(
                req_id,
                f"Upstream error ({cached.provider}): Invalid upstream response.",
            )

        if "error" in scrubbed and isinstance(scrubbed["error"], dict):
            err_msg = str(scrubbed["error"].get("message", "upstream error"))
            self._record_audit(
                decision="error",
                method="tools/call",
                latency_ms=elapsed_ms,
                grant=grant,
                mode=effective_mode,
                tool=tool_name,
                provider=cached.provider,
                reason=err_msg,
                arguments=arguments,
            )
            return self._tool_error_result(
                req_id,
                f"Upstream tool error ({cached.provider}): {err_msg}",
            )

        result = scrubbed.get("result")
        if not isinstance(result, dict):
            return self._tool_error_result(
                req_id,
                f"Upstream tool error ({cached.provider}): Malformed upstream tools/call result.",
            )

        self._record_audit(
            decision="allowed",
            method="tools/call",
            latency_ms=elapsed_ms,
            grant=grant,
            mode=effective_mode,
            tool=tool_name,
            provider=cached.provider,
            reason=policy_reason,
            arguments=arguments,
        )
        return jsonrpc_result(req_id, result)


class _HeaderReadTimeoutError(Exception):
    """Raised when reading request line + headers exceeds the total wall-clock deadline (R9)."""


class _BodyReadTimeoutError(Exception):
    """Raised when reading the request body exceeds the total wall-clock deadline (T15)."""


class _DeadlineSocketIO(io.RawIOBase):
    """RawIOBase wrapper enforcing wall-clock header/body deadlines and prompt keep-alive shutdown (R9/T15)."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        shutting_down: threading.Event,
        header_deadline_s: float = _HEADER_READ_DEADLINE_S,
        keepalive_timeout_s: float = _KEEPALIVE_TIMEOUT_S,
        body_timeout_s: float = _BODY_READ_DEADLINE_S,
    ) -> None:
        self._sock = sock
        self._shutting_down = shutting_down
        self._header_deadline_s = float(header_deadline_s)
        self._keepalive_timeout_s = float(keepalive_timeout_s)
        self._body_timeout_s = float(body_timeout_s)
        self._deadline: float | None = None
        self._body_mode = False
        self._idle_mode = False
        self._idle_deadline = 0.0

    def readable(self) -> bool:
        return True

    def begin_header_read(self) -> None:
        self._idle_mode = False
        self._body_mode = False
        self._deadline = time.monotonic() + self._header_deadline_s

    def begin_body_read(self, timeout_s: float | None = None) -> None:
        self._idle_mode = False
        self._body_mode = True
        budget = self._body_timeout_s if timeout_s is None else float(timeout_s)
        self._deadline = time.monotonic() + max(0.01, budget)

    def end_body_read(self) -> None:
        self._body_mode = False
        self._deadline = None

    def begin_idle_keepalive(self) -> None:
        self._idle_mode = True
        self._body_mode = False
        self._deadline = None
        self._idle_deadline = time.monotonic() + self._keepalive_timeout_s

    def end_header_read(self) -> None:
        self._idle_mode = False
        self._body_mode = False
        self._deadline = None

    def readinto(self, b: Any) -> int:
        if self._idle_mode:
            while True:
                if self._shutting_down.is_set():
                    return 0
                remaining = self._idle_deadline - time.monotonic()
                if remaining <= 0:
                    return 0
                slice_timeout = min(0.1, remaining)
                try:
                    self._sock.settimeout(slice_timeout)
                    n = self._sock.recv_into(b)
                except TimeoutError:
                    continue
                except OSError:
                    return 0
                if n > 0:
                    self._idle_mode = False
                    self._body_mode = False
                    self._deadline = time.monotonic() + self._header_deadline_s
                return n

        if self._deadline is not None:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                if self._body_mode:
                    raise _BodyReadTimeoutError("body read deadline exceeded")
                raise _HeaderReadTimeoutError("header read deadline exceeded")
            self._sock.settimeout(remaining)
            try:
                return self._sock.recv_into(b)
            except TimeoutError:
                if self._body_mode:
                    raise _BodyReadTimeoutError("body read deadline exceeded") from None
                raise _HeaderReadTimeoutError("header read deadline exceeded") from None

        self._sock.settimeout(self._body_timeout_s)
        return self._sock.recv_into(b)


def _sse_stream_loop(
    conn: socket.socket,
    sse_wfile: Any,
    grant: Grant,
    q: queue.Queue[str | None],
    core: BouncerCore,
    shutting_down: threading.Event,
) -> None:
    """Serve an accepted SSE stream outside the 64-worker HTTP request pool (T15)."""
    last_ping = time.monotonic()
    try:
        while not shutting_down.is_set():
            if grant.revoked or (grant.expires_at is not None and time.time() >= grant.expires_at):
                break
            if _is_socket_closed(conn):
                break
            try:
                msg = q.get(timeout=0.25)
            except queue.Empty:
                now_mono = time.monotonic()
                if (now_mono - last_ping) >= 15.0:
                    last_ping = now_mono
                    try:
                        conn.settimeout(5.0)
                        sse_wfile.write(b": keepalive\n\n")
                        sse_wfile.flush()
                    except OSError:
                        break
                continue
            if msg is None:
                break
            try:
                conn.settimeout(5.0)
                sse_wfile.write(msg.encode("utf-8"))
                sse_wfile.flush()
                last_ping = time.monotonic()
            except OSError:
                break
    finally:
        core.unsubscribe_sse(grant.grant_id, q)
        with contextlib.suppress(OSError):
            sse_wfile.close()
        with contextlib.suppress(OSError):
            conn.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            conn.close()


class _HeaderValidatingReader:
    """Thin proxy validating raw HTTP header names (RFC 9110 tchar+) during parse_request (T26)."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self._line_idx = 0
        self.bad_header = False

    def readline(self, size: int = -1) -> bytes:
        line = self._inner.readline(size)
        idx = self._line_idx
        self._line_idx += 1
        # Line 0 is the HTTP request line; validate lines 1..N until blank line.
        if idx == 0 or not line or line in (b"\r\n", b"\n"):
            return line
        stripped = line.rstrip(b"\r\n")
        if not stripped:
            return line
        if stripped[0:1] in (b" ", b"\t") or b":" not in stripped:
            self.bad_header = True
            return b"\r\n"
        name, _ = stripped.split(b":", 1)
        if _RFC9110_HEADER_NAME_RE.fullmatch(name) is None:
            self.bad_header = True
            return b"\r\n"
        return line

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class BouncerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: BouncerServer
    _header_read_deadline_s: float = _HEADER_READ_DEADLINE_S
    _keepalive_timeout_s: float = _KEEPALIVE_TIMEOUT_S
    _body_timeout_s: float = _BODY_READ_DEADLINE_S

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def address_string(self) -> str:
        if getattr(self.server, "is_unix_socket", False):
            return "unix"
        return super().address_string()

    def setup(self) -> None:
        super().setup()
        with contextlib.suppress(Exception):
            self.rfile.close()
        body_timeout = float(getattr(self.server, "body_timeout_s", self._body_timeout_s))
        self._deadline_io = _DeadlineSocketIO(
            self.connection,
            shutting_down=self.server._shutting_down,
            header_deadline_s=self._header_read_deadline_s,
            keepalive_timeout_s=self._keepalive_timeout_s,
            body_timeout_s=body_timeout,
        )
        self.rfile = io.BufferedReader(self._deadline_io)
        self._req_count = 0
        self._body_consumed = False
        self._socket_handed_off = False

    def finish(self) -> None:
        if getattr(self, "_socket_handed_off", False):
            # Close handler's own rfile/wfile wrappers (sse_wfile keeps the underlying socket open).
            with contextlib.suppress(Exception):
                self.wfile.close()
            with contextlib.suppress(Exception):
                self.rfile.close()
            return
        super().finish()

    def handle_one_request(self) -> None:
        self._body_consumed = False
        if self._req_count == 0:
            self._deadline_io.begin_header_read()
        else:
            self._deadline_io.begin_idle_keepalive()
        self._req_count += 1
        try:
            super().handle_one_request()
        except _HeaderReadTimeoutError:
            self.close_connection = True
            with contextlib.suppress(OSError):
                body = b'{"error":"request header timeout"}'
                self.wfile.write(
                    b"HTTP/1.1 408 Request Timeout\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Cache-Control: no-store\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                self.wfile.flush()

    def parse_request(self) -> bool:
        real_rfile = self.rfile
        proxy = _HeaderValidatingReader(real_rfile)
        self.rfile = proxy  # type: ignore[assignment]
        try:
            ok = super().parse_request()
        finally:
            self.rfile = real_rfile
            self._deadline_io.end_header_read()
        if proxy.bad_header:
            self.close_connection = True
            self._send_json(400, {"error": "malformed header name"})
            return False
        if ok and self.headers:
            for raw_name in self.headers.keys():
                if _RFC9110_HEADER_NAME_RE.fullmatch(raw_name.encode("latin-1", "replace")) is None:
                    self.close_connection = True
                    self._send_json(400, {"error": "malformed header name"})
                    return False
        return ok

    def _has_unread_body(self) -> bool:
        """Return True if request carries a non-zero Content-Length body that was not consumed (R18/T26)."""
        if getattr(self, "_body_consumed", False):
            return False
        raw_cl = self.headers.get("Content-Length") if hasattr(self, "headers") and self.headers else None
        if raw_cl is None:
            return False
        cleaned = raw_cl.strip(" \t")
        if _STRICT_CONTENT_LENGTH_RE.fullmatch(cleaned) is None or len(cleaned) > 20:
            return True
        return int(cleaned) > 0

    def _send_json(
        self,
        status: int,
        body: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
        *,
        preserve_keys: frozenset[str] = frozenset(),
        already_redacted: bool = False,
    ) -> None:
        if self._has_unread_body():
            self.close_connection = True
        if already_redacted:
            scrubbed = body
        else:
            secrets_snap = self.server.core._secrets_snapshot()
            if preserve_keys:
                scrubbed = {
                    k: (v if k in preserve_keys else redact_secrets(v, secrets_snap))
                    for k, v in body.items()
                }
            else:
                scrubbed = redact_secrets(body, secrets_snap)
        raw = json.dumps(scrubbed, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_empty(self, status: int, extra_headers: dict[str, str] | None = None) -> None:
        if self._has_unread_body():
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Length", "0")
        if self.close_connection:
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_redirect(self, location: str, extra_headers: dict[str, str] | None = None) -> None:
        if self._has_unread_body():
            self.close_connection = True
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", "0")
        if self.close_connection:
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_html(self, html_doc: str, *, csp_nonce: str, status: int = 200) -> None:
        if self._has_unread_body():
            self.close_connection = True
        raw = html_doc.encode("utf-8")
        csp = (
            "default-src 'none'; "
            f"script-src 'nonce-{csp_nonce}'; "
            f"style-src 'nonce-{csp_nonce}'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "base-uri 'none'; "
            "form-action 'none'; "
            "frame-ancestors 'none'"
        )
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", csp)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _check_smuggling_headers(self) -> bool:
        """Strictly reject ANY Transfer-Encoding header or duplicate/malformed Content-Length (S3/R18/T26)."""
        cl_values = self.headers.get_all("Content-Length") or []
        te_values = self.headers.get_all("Transfer-Encoding") or []
        if te_values or len(cl_values) > 1:
            self.close_connection = True
            self._send_json(400, {"error": "Transfer-Encoding and duplicate Content-Length headers are rejected"})
            return False
        if len(cl_values) == 1:
            cleaned = cl_values[0].strip(" \t")
            if _STRICT_CONTENT_LENGTH_RE.fullmatch(cleaned) is None:
                self.close_connection = True
                self._send_json(400, {"error": "invalid content-length"})
                return False
            if len(cleaned) > 20:
                self.close_connection = True
                self._send_json(413, {"error": "payload too large"})
                return False
        return True

    def _read_json_body(self, *, allow_empty: bool = False) -> tuple[bool, dict[str, Any] | None]:
        if not self._check_smuggling_headers():
            return False, None
        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            length = 0
        else:
            cleaned = raw_cl.strip(" \t")
            if _STRICT_CONTENT_LENGTH_RE.fullmatch(cleaned) is None or len(cleaned) > 20:
                self.close_connection = True
                self._send_json(400, {"error": "invalid content-length"})
                return False, None
            length = int(cleaned)
        if length < 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            self._send_json(413, {"error": "payload too large"})
            return False, None
        if length:
            # T15: Enforce a single monotonic wall-clock deadline across the entire body read.
            body_timeout = float(getattr(self.server, "body_timeout_s", self._body_timeout_s))
            self._deadline_io.begin_body_read(timeout_s=body_timeout)
            try:
                raw = self.rfile.read(length)
            except (_BodyReadTimeoutError, TimeoutError):
                self.close_connection = True
                self._send_json(408, {"error": "request body timeout"})
                return False, None
            except OSError:
                self.close_connection = True
                self._send_json(400, {"error": "incomplete request body"})
                return False, None
            finally:
                self._deadline_io.end_body_read()
            if len(raw) < length:
                self.close_connection = True
                self._send_json(400, {"error": "incomplete request body"})
                return False, None
        else:
            raw = b""
        self._body_consumed = True
        if not raw or (allow_empty and not raw.strip()):
            if allow_empty:
                return True, {}
            self._send_json(400, jsonrpc_error(None, ERR_PARSE, "Empty body"))
            return False, None
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except RecursionError:
            self.close_connection = True
            self._send_json(400, {"error": "JSON nesting too deep"})
            return False, None
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, jsonrpc_error(None, ERR_PARSE, "Parse error"))
            return False, None
        if not check_json_depth(decoded, max_depth=DEFAULT_MAX_JSON_DEPTH):
            self.close_connection = True
            self._send_json(400, {"error": "JSON nesting too deep"})
            return False, None
        if not isinstance(decoded, dict):
            self._send_json(400, jsonrpc_error(None, ERR_INVALID_REQUEST, "JSON object required"))
            return False, None
        return True, decoded

    def _server_scheme(self) -> str:
        return str(getattr(self.server, "scheme", "http"))

    def _require_loopback_host(self) -> bool:
        if getattr(self.server, "is_unix_socket", False):
            return True
        client_ip = self.client_address[0]
        if not is_loopback_ip(client_ip):
            self.close_connection = True
            self._send_json(403, {"error": "endpoint is loopback-only"})
            return False
        if not _is_loopback_host(self.headers.get("Host")):
            self.close_connection = True
            self._send_json(403, {"error": "non-loopback Host header rejected"})
            return False
        return True

    def _require_same_origin_if_present(self) -> bool:
        if getattr(self.server, "is_unix_socket", False):
            return True
        origin = self.headers.get("Origin")
        if origin is not None:
            bound_port = int(self.server.server_address[1])
            if not _is_allowed_loopback_origin(origin, bound_port, scheme=self._server_scheme()):
                self.close_connection = True
                self._send_json(403, {"error": "cross-origin request rejected"})
                return False
        return True

    def _require_strict_same_origin(self) -> bool:
        if getattr(self.server, "is_unix_socket", False):
            return True
        origin = self.headers.get("Origin")
        bound_port = int(self.server.server_address[1])
        if not origin or not _is_allowed_loopback_origin(origin, bound_port, scheme=self._server_scheme()):
            self.close_connection = True
            self._send_json(403, {"error": "strict same-origin Origin header required"})
            return False
        return True

    def _require_admin(self, *, allow_session: bool = True) -> str | None:
        """Authenticate an admin request via Unix socket OR Bearer UI session token (T24/F2: no TCP bearer secret).

        Cookie authentication is completely disabled. Returns `"unix_socket"`, `"session"`, or `None`.
        """
        if getattr(self.server, "is_unix_socket", False):
            return "unix_socket"
        if not self._require_loopback_host():
            return None
        if not self._require_same_origin_if_present():
            return None

        auth_header = self.headers.get("Authorization")
        token = extract_bearer_token(auth_header)
        if token is None:
            self.close_connection = True
            self._send_json(401, {"error": "unauthorized"}, {"WWW-Authenticate": 'Bearer realm="admin"'})
            return None

        if self.server.core.verify_admin_session(token):
            if not allow_session:
                self.close_connection = True
                self._send_json(
                    403,
                    {"error": "endpoint requires local Unix socket"},
                )
                return None
            if self.command in ("POST", "PATCH", "DELETE"):
                origin = self.headers.get("Origin")
                bound_port = int(self.server.server_address[1])
                if not origin or not _is_allowed_loopback_origin(
                    origin, bound_port, scheme=self._server_scheme()
                ):
                    self.close_connection = True
                    self._send_json(
                        403,
                        {"error": "same-origin Origin header required for session-authenticated mutations"},
                    )
                    return None
            return "session"

        self.close_connection = True
        self._send_json(401, {"error": "unauthorized"}, {"WWW-Authenticate": 'Bearer realm="admin"'})
        return None

    def _validate_mcp_protocol_header(self) -> bool:
        """Validate optional `MCP-Protocol-Version` HTTP header on `/mcp` requests (P5)."""
        proto_hdr = self.headers.get("MCP-Protocol-Version")
        if proto_hdr is None:
            return True
        cleaned = proto_hdr.strip()
        if cleaned not in SUPPORTED_PROTOCOL_VERSIONS:
            self.close_connection = True
            self._send_json(
                400,
                {
                    "error": f"Unsupported MCP-Protocol-Version: {cleaned!r}",
                    "supported_versions": list(SUPPORTED_PROTOCOL_VERSIONS),
                },
            )
            return False
        return True

    def _display_host_port(self) -> str:
        return self.server.display_base_url.removeprefix("https://").removeprefix("http://")

    def _render_login_gate(self, *, nonce: str, error_message: str | None = None) -> str:
        display_host_port = self._display_host_port()
        ui_renderer = getattr(_ui, "render_login_required_html", None)
        if callable(ui_renderer):
            try:
                return str(
                    ui_renderer(
                        display_host_port=display_host_port,
                        csp_nonce=nonce,
                        error_message=error_message,
                    )
                )
            except TypeError:
                return str(
                    ui_renderer(
                        display_host_port=display_host_port,
                        csp_nonce=nonce,
                    )
                )
        return _render_login_required_fallback(
            display_host_port=display_host_port,
            csp_nonce=nonce,
            error_message=error_message,
        )

    def _handle_mcp_sse(self, *, url_token: str | None = None) -> None:
        """Serve `GET /mcp[/<token>]` SSE stream decoupled from the 64-worker request pool (P1/T15/T26)."""
        if not self._require_same_origin_if_present():
            return
        if not self._validate_mcp_protocol_header():
            return

        token = url_token if url_token is not None else extract_bearer_token(self.headers.get("Authorization"))
        grant, reason = self.server.core.authenticate_grant(token)
        if grant is None:
            self.close_connection = True
            self.server.core._record_audit(
                decision="denied",
                method="mcp/sse",
                latency_ms=0.0,
                reason=reason,
            )
            self._send_json(
                401,
                jsonrpc_error(None, ERR_UNAUTHORIZED, f"Unauthorized: {reason}"),
                {"WWW-Authenticate": 'Bearer realm="databeets-bouncer", error="invalid_token"'},
            )
            return

        q = self.server.core.try_subscribe_sse(
            grant.grant_id,
            allowed_providers=grant.allowed_providers,
            max_per_grant=_MAX_SSE_PER_GRANT,
            max_total=_MAX_SSE_TOTAL,
        )
        if q is None:
            self.close_connection = True
            self._send_json(429, {"error": "too many active SSE streams"})
            return

        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
        except OSError:
            self.server.core.unsubscribe_sse(grant.grant_id, q)
            return

        sse_executor = getattr(self.server, "_sse_executor", None)
        if sse_executor is not None:
            conn = self.connection
            sse_wfile = conn.makefile("wb", buffering=0)
            try:
                sse_executor.submit(
                    _sse_stream_loop,
                    conn,
                    sse_wfile,
                    grant,
                    q,
                    self.server.core,
                    self.server._shutting_down,
                )
                self._socket_handed_off = True
                return
            except RuntimeError:
                with contextlib.suppress(OSError):
                    sse_wfile.close()
                self.server.core.unsubscribe_sse(grant.grant_id, q)
                return

        # Fallback (e.g. if served without dedicated SSE pool)
        last_ping = time.monotonic()
        try:
            while not self.server._shutting_down.is_set():
                if grant.revoked or (grant.expires_at is not None and time.time() >= grant.expires_at):
                    break
                if _is_socket_closed(self.connection):
                    break
                try:
                    msg = q.get(timeout=0.25)
                except queue.Empty:
                    now_mono = time.monotonic()
                    if (now_mono - last_ping) >= 15.0:
                        last_ping = now_mono
                        try:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                        except OSError:
                            break
                    continue
                if msg is None:
                    break
                try:
                    self.wfile.write(msg.encode("utf-8"))
                    self.wfile.flush()
                    last_ping = time.monotonic()
                except OSError:
                    break
        finally:
            self.server.core.unsubscribe_sse(grant.grant_id, q)

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_smuggling_headers():
            return
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/":
            if not self.server.enable_ui:
                self._send_json(404, {"error": "not found"})
                return
            if not self._require_loopback_host():
                return
            nonce = secrets.token_urlsafe(16)
            # R1 / E1: Serve SPA shell with ZERO secrets; client handles #code= exchange & sessionStorage.
            doc = render_dashboard_html(
                admin_secret="",
                display_host_port=self._display_host_port(),
                csp_nonce=nonce,
            )
            self._send_html(doc, csp_nonce=nonce, status=200)
            return

        if path == "/login":
            # R24: Hide /login completely when UI is disabled.
            if not self.server.enable_ui:
                self._send_json(404, {"error": "not found"})
                return
            if not self._require_loopback_host():
                return
            qs = parse_qs(parsed.query, keep_blank_values=True)
            code = qs.get("code", [""])[0].strip()
            if code:
                # R1 / E1: Never set a cookie; redirect to fragment so SPA exchanges code via POST /admin/session/exchange.
                self._send_redirect(f"/#code={quote(code, safe='')}")
                return
            self.close_connection = True
            nonce = secrets.token_urlsafe(16)
            doc = self._render_login_gate(
                nonce=nonce,
                error_message="Missing login code. Run `bouncer ui` for a fresh link.",
            )
            self._send_html(doc, csp_nonce=nonce, status=401)
            return

        if path in ("/favicon.svg", "/favicon.ico", "/favicon.png"):
            if not self.server.enable_ui:
                self._send_json(404, {"error": "not found"})
                return
            if not self._require_loopback_host():
                return
            if self._has_unread_body():
                self.close_connection = True
            if path == "/favicon.svg":
                payload = FAVICON_SVG.encode("utf-8")
                ctype = "image/svg+xml; charset=utf-8"
            elif path == "/favicon.ico":
                payload = FAVICON_ICO_BYTES
                ctype = "image/x-icon"
            else:
                payload = FAVICON_PNG_BYTES
                ctype = "image/png"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("X-Content-Type-Options", "nosniff")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            return

        if path == "/oauth/callback":
            if not self._require_loopback_host():
                return
            qs = parse_qs(parsed.query, keep_blank_values=True)
            state = qs.get("state", [""])[0]
            code = qs.get("code", [None])[0]
            iss = qs.get("iss", [None])[0]
            err = qs.get("error", [None])[0]
            err_desc = qs.get("error_description", [None])[0]
            try:
                result = self.server.core.complete_provider_oauth(
                    state,
                    code=code,
                    iss=iss,
                    error=err,
                    error_description=err_desc,
                )
            except OAuthError as exc:
                prov = getattr(exc, "provider", None) or ""
                flash_id = self.server.core.create_oauth_flash(
                    ok=False,
                    provider=prov,
                    message=str(exc),
                )
                self._send_redirect(f"/?oauth_flash={flash_id}")
                return
            flash_id = self.server.core.create_oauth_flash(
                ok=True,
                provider=str(result["provider"]),
                message=(
                    "OAuth login completed (credential store save pending)"
                    if result.get("save_pending")
                    else "OAuth login completed"
                ),
            )
            self._send_redirect(f"/?oauth_flash={flash_id}")
            return

        if path == "/health":
            if not self._require_loopback_host():
                return
            self._send_json(200, self.server.core.get_public_health())
            return

        is_mcp, url_token = _parse_mcp_route(path)
        if is_mcp:
            self._handle_mcp_sse(url_token=url_token)
            return

        if path.startswith("/admin/"):
            auth_method = self._require_admin()
            if auth_method is None:
                return
            qs = parse_qs(parsed.query)
            if path.startswith("/admin/oauth-flash/"):
                flash_id = unquote(path[len("/admin/oauth-flash/") :].strip("/"))
                if not flash_id or "/" in flash_id:
                    self._send_json(400, {"error": "invalid flash_id"})
                    return
                flash = self.server.core.consume_oauth_flash(flash_id)
                if flash is None:
                    self._send_json(404, {"error": "oauth flash not found or expired"})
                    return
                self._send_json(200, flash)
                return
            if path == "/admin/grants":
                self._send_json(200, {"grants": self.server.core.list_grants(base_url=self.server.display_base_url)})
                return
            if path == "/admin/overview":
                owner = qs.get("owner", [None])[0]
                inc_raw = qs.get("include_tools", [""])[0].strip().lower()
                include_tools = inc_raw in ("1", "true", "yes")
                self._send_json(
                    200,
                    self.server.core.get_overview(
                        owner=owner,
                        base_url=self.server.display_base_url,
                        audit_limit=100,
                        include_tools=include_tools,
                    ),
                )
                return
            if path.startswith("/admin/providers/") and path.endswith("/tools"):
                raw_provider = path[len("/admin/providers/") : -len("/tools")]
                if not raw_provider or "/" in raw_provider:
                    self._send_json(400, {"error": "invalid provider"})
                    return
                provider = unquote(raw_provider)
                if not provider or "/" in provider:
                    self._send_json(400, {"error": "invalid provider"})
                    return
                owner = qs.get("owner", [None])[0]
                try:
                    payload = self.server.core.get_provider_tools(provider, owner=owner)
                except KeyError:
                    self._send_json(404, {"error": f"provider '{provider}' not found"})
                    return
                self._send_json(200, payload)
                return
            if path == "/admin/audit":
                limit_val: int = _AUDIT_DEFAULT_LIMIT
                if "limit" in qs:
                    try:
                        parsed_limit = int(qs["limit"][0])
                    except ValueError:
                        self._send_json(400, {"error": "invalid limit"})
                        return
                    if parsed_limit < 0:
                        self._send_json(400, {"error": "invalid limit"})
                        return
                    limit_val = min(parsed_limit, _AUDIT_MAX_LIMIT)
                entries = self.server.core.get_audit(
                    run_id=qs.get("run_id", [None])[0],
                    workflow=qs.get("workflow", [None])[0],
                    lane=qs.get("lane", [None])[0],
                    decision=qs.get("decision", [None])[0],
                    grant=qs.get("grant", [None])[0],
                    provider=qs.get("provider", [None])[0],
                    tool=qs.get("tool", [None])[0],
                    limit=limit_val,
                )
                self._send_json(200, {"entries": entries})
                return
            if path == "/admin/health":
                owner = qs.get("owner", [None])[0]
                self._send_json(200, self.server.core.get_health(owner=owner))
                return

        self._send_json(404, {"error": "not found"})

    def do_PATCH(self) -> None:  # noqa: N802
        if not self._check_smuggling_headers():
            return
        path = urlsplit(self.path).path
        if path.startswith("/admin/grants/"):
            auth_method = self._require_admin()
            if auth_method is None:
                return
            raw_id = path[len("/admin/grants/") :].strip("/")
            grant_id = unquote(raw_id)
            if not grant_id or "/" in grant_id:
                self.close_connection = True
                self._send_json(400, {"error": "invalid grant_id"})
                return
            ok, body = self._read_json_body()
            if not ok or body is None:
                return
            has_mode = "mode" in body
            has_tools = "allowed_tools" in body
            has_providers = "allowed_providers" in body
            has_rules = "policy_rules" in body
            if not has_mode and not has_tools and not has_providers and not has_rules:
                self._send_json(
                    400,
                    {"error": "provide 'mode', 'allowed_tools', 'allowed_providers', and/or 'policy_rules'"},
                )
                return
            mode_val = body.get("mode") if has_mode else None
            tools_val = body.get("allowed_tools") if has_tools else None
            providers_val = body.get("allowed_providers") if has_providers else None
            rules_val = body.get("policy_rules") if has_rules else None
            if has_mode and not isinstance(mode_val, str):
                self._send_json(400, {"error": "mode must be a string"})
                return
            if has_tools and not isinstance(tools_val, list):
                self._send_json(400, {"error": "allowed_tools must be a list of strings"})
                return
            if has_providers and not isinstance(providers_val, list):
                self._send_json(400, {"error": "allowed_providers must be a list of strings"})
                return
            if has_rules and not isinstance(rules_val, list):
                self._send_json(400, {"error": "policy_rules must be a list of {match, mode} objects"})
                return
            try:
                updated = self.server.core.update_grant(
                    grant_id,
                    mode=mode_val,
                    allowed_tools=tools_val,
                    allowed_providers=providers_val,
                    policy_rules=rules_val,
                    base_url=self.server.display_base_url,
                    auth_method=auth_method,
                )
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if updated is None:
                self._send_json(404, {"error": "grant not found"})
                return
            self._send_json(200, updated)
            return
        self.close_connection = True
        self._send_json(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._check_smuggling_headers():
            return
        parsed = urlsplit(self.path)
        path = parsed.path
        is_mcp, _ = _parse_mcp_route(path)
        if is_mcp:
            if not self._require_same_origin_if_present():
                return
            if not self._validate_mcp_protocol_header():
                return
            self._send_empty(204)
            return
        if path.startswith("/admin/grants/"):
            auth_method = self._require_admin()
            if auth_method is None:
                return
            grant_id = unquote(path[len("/admin/grants/") :].strip("/"))
            if not grant_id or "/" in grant_id:
                self.close_connection = True
                self._send_json(400, {"error": "invalid grant_id"})
                return
            try:
                real_grant_id = self.server.core.revoke_grant_by_identifier(
                    grant_id,
                    auth_method=auth_method,
                )
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if real_grant_id is not None:
                self._send_json(200, {"revoked": True, "grant_id": real_grant_id})
            else:
                self._send_json(404, {"error": "grant not found"})
            return
        if path.startswith("/admin/providers/"):
            auth_method = self._require_admin()
            if auth_method is None:
                return
            if not self.server.core.allow_dynamic_providers:
                self.close_connection = True
                self._send_json(403, {"error": "dynamic provider management is disabled"})
                return
            raw_provider = path[len("/admin/providers/") :]
            if not raw_provider or "/" in raw_provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            provider = unquote(raw_provider)
            if not provider or "/" in provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            # T2: Always delete stored credentials on provider removal so re-adding cannot inherit them.
            if self.server.core.remove_provider(
                provider,
                delete_credentials=True,
                auth_method=auth_method,
            ):
                self._send_json(
                    200,
                    {
                        "removed": True,
                        "provider": provider,
                        "credentials_deleted": True,
                    },
                )
            else:
                self._send_json(404, {"error": f"provider '{provider}' not found"})
            return
        self.close_connection = True
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_smuggling_headers():
            return
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/admin/ui/login-code":
            # T24/F2: Strictly Unix socket ONLY (403 for session, 401 for TCP bearer/unauth).
            auth_method = self._require_admin(allow_session=False)
            if auth_method is None:
                return
            ok, _ = self._read_json_body(allow_empty=True)
            if not ok:
                return
            payload = self.server.core.create_ui_login_code(base_url=self.server.display_base_url)
            self._send_json(200, payload, preserve_keys=frozenset({"code", "login_url"}))
            return

        if path == "/admin/session/exchange":
            # R1 / E1: Loopback Host + strict same-origin Origin; atomically consumes 60s code -> 12h Bearer session token.
            if not self._require_loopback_host():
                return
            if not self._require_strict_same_origin():
                return
            ok, body = self._read_json_body()
            if not ok or body is None:
                return
            code_val = body.get("code")
            if not isinstance(code_val, str) or not code_val.strip():
                self.close_connection = True
                self._send_json(400, {"error": "code must be a non-empty string"})
                return
            sid = self.server.core.exchange_ui_login_code(code_val)
            if sid is None:
                self.close_connection = True
                self._send_json(401, {"error": "invalid or expired login code"})
                return
            self._send_json(
                200,
                {
                    "session_token": sid,
                    "expires_in_seconds": int(_ADMIN_SESSION_TTL_S),
                },
                preserve_keys=frozenset({"session_token"}),
            )
            return

        if path == "/admin/logout":
            auth_method = self._require_admin(allow_session=True)
            if auth_method is None:
                return
            ok, body = self._read_json_body(allow_empty=True)
            if not ok or body is None:
                return
            qs = parse_qs(parsed.query)
            all_qs = qs.get("all", [""])[0].strip().lower() in ("1", "true", "yes")
            all_body = body.get("all", False)
            if not isinstance(all_body, bool):
                self._send_json(400, {"error": "all must be a boolean"})
                return
            if all_qs or all_body:
                revoked_count = self.server.core.revoke_all_admin_sessions()
                self.server.core._record_audit(
                    decision="allowed",
                    method="admin/logout",
                    latency_ms=0.0,
                    auth_method=auth_method,
                    reason=f"revoked all UI sessions (count={revoked_count})",
                )
                self._send_json(
                    200,
                    {
                        "logged_out": True,
                        "session_revoked": revoked_count > 0,
                        "revoked_count": revoked_count,
                        "all": True,
                    },
                )
                return
            token = extract_bearer_token(self.headers.get("Authorization"))
            revoked = self.server.core.revoke_admin_session(token) if auth_method == "session" else False
            self.server.core._record_audit(
                decision="allowed",
                method="admin/logout",
                latency_ms=0.0,
                auth_method=auth_method,
                reason="admin session logged out",
            )
            self._send_json(200, {"logged_out": True, "session_revoked": revoked})
            return

        if path == "/admin/reload":
            auth_method = self._require_admin()
            if auth_method is None:
                return
            ok, _ = self._read_json_body(allow_empty=True)
            if not ok:
                return
            try:
                summary = self.server.core.reload_config(auth_method=auth_method)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, summary)
            return

        if path == "/admin/grants":
            auth_method = self._require_admin()
            if auth_method is None:
                return
            ok, body = self._read_json_body()
            if not ok or body is None:
                return
            has_providers = "allowed_providers" in body
            providers_val = body.get("allowed_providers") if has_providers else None
            if has_providers and providers_val is not None and not isinstance(providers_val, list):
                self._send_json(400, {"error": "allowed_providers must be a list of strings"})
                return
            has_rules = "policy_rules" in body
            rules_val = body.get("policy_rules") if has_rules else None
            if has_rules and rules_val is not None and not isinstance(rules_val, list):
                self._send_json(400, {"error": "policy_rules must be a list of {match, mode} objects"})
                return
            persistent_val = body.get("persistent", False)
            if not isinstance(persistent_val, bool):
                self._send_json(400, {"error": "persistent must be a boolean"})
                return
            name_val = body.get("name")
            if name_val is not None and not isinstance(name_val, str):
                self._send_json(400, {"error": "name must be a string"})
                return
            if "ttl_seconds" in body:
                raw_ttl = body["ttl_seconds"]
                try:
                    ttl_val = _validate_ttl_seconds(raw_ttl)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
            else:
                ttl_val = None if persistent_val else 900.0
            try:
                grant = self.server.core.mint_grant(
                    owner=str(body.get("owner", "")),
                    workflow=str(body.get("workflow", "")),
                    lane=str(body.get("lane", "")),
                    run_id=str(body.get("run_id", "")),
                    allowed_tools=body.get("allowed_tools", []),
                    allowed_providers=providers_val,
                    policy_rules=rules_val,
                    mode=str(body.get("mode", "shadow")),
                    ttl_seconds=ttl_val,
                    name=name_val,
                    persistent=persistent_val,
                    base_url=self.server.display_base_url,
                    auth_method=auth_method,
                )
            except (ValueError, TypeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(201, grant, preserve_keys=frozenset({"token"}))
            return

        if path.startswith("/admin/grants/") and path.endswith("/rotate"):
            auth_method = self._require_admin()
            if auth_method is None:
                return
            raw_id = path[len("/admin/grants/") : -len("/rotate")]
            identifier = unquote(raw_id)
            if not identifier or "/" in identifier:
                self.close_connection = True
                self._send_json(400, {"error": "invalid grant_id"})
                return
            ok, _ = self._read_json_body(allow_empty=True)
            if not ok:
                return
            try:
                rotated = self.server.core.rotate_grant(
                    identifier,
                    base_url=self.server.display_base_url,
                    auth_method=auth_method,
                )
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            if rotated is None:
                self._send_json(404, {"error": "grant not found"})
                return
            self._send_json(200, rotated, preserve_keys=frozenset({"token"}))
            return

        if path == "/admin/providers":
            auth_method = self._require_admin()
            if auth_method is None:
                return
            if not self.server.core.allow_dynamic_providers:
                self.close_connection = True
                self._send_json(403, {"error": "dynamic provider management is disabled"})
                return
            ok, body = self._read_json_body()
            if not ok or body is None:
                return
            name_val = body.get("name")
            transport_val = body.get("transport", "http")
            raw_transport_lc = transport_val.strip().lower() if isinstance(transport_val, str) else ""
            # T1 + F1 + Zero-Secrets-In-Browser Policy: strictly gate stdio & secrets to local Unix socket.
            if auth_method != "unix_socket":
                has_stdio_field = any(k in body for k in _STDIO_FORBIDDEN_BROWSER_KEYS)
                if raw_transport_lc == "stdio" or has_stdio_field:
                    self.close_connection = True
                    self._send_json(
                        403,
                        {
                            "error": (
                                "stdio providers can only be configured locally via bouncer.toml "
                                "or the CLI over the Unix socket"
                            )
                        },
                    )
                    return
                for sec_key in ("token", "client_secret"):
                    if sec_key in body:
                        sec_val = body[sec_key]
                        if sec_val is not None and (not isinstance(sec_val, str) or bool(sec_val.strip())):
                            self.close_connection = True
                            self._send_json(
                                403,
                                {
                                    "error": (
                                        "Secrets cannot be submitted over TCP/browser. "
                                        "Use the local CLI with --token-clipboard or --client-secret-clipboard."
                                    )
                                },
                            )
                            return
                browser_auth = body.get("auth", "oauth")
                if not isinstance(browser_auth, str) or browser_auth.strip().lower() not in ("oauth", "none"):
                    self.close_connection = True
                    self._send_json(
                        403,
                        {
                            "error": (
                                "Browser sessions may only configure HTTP/SSE providers with auth 'oauth' or 'none'."
                            )
                        },
                    )
                    return

            url_val = body.get("url", "" if raw_transport_lc == "stdio" else None)
            command_val = body.get("command")
            args_val = body.get("args", [])
            env_val = body.get("env", {})
            secret_env_val = body.get("secret_env", {})
            cwd_val = body.get("cwd")
            auth_val = body.get("auth", "static" if raw_transport_lc == "stdio" else "oauth")
            auth_header_val = body.get("auth_header", "Authorization")
            auth_scheme_val = body.get("auth_scheme", "Bearer")
            client_id_val = body.get("client_id")
            client_secret_val = body.get("client_secret")
            scope_val = body.get("scope")
            resource_val = body.get("resource")
            token_val = body.get("token")
            owner_val = body.get("owner")
            read_tools_val = body.get("read_tools", [])
            write_tools_val = body.get("write_tools", [])
            trust_annotations_val = body.get("trust_annotations", True)
            name_heuristic_val = body.get("name_heuristic", False)
            allow_unverified_pkce_val = body.get("allow_unverified_pkce", False)
            allow_missing_iss_val = body.get("allow_missing_iss", False)

            if not isinstance(name_val, str) or not isinstance(transport_val, str):
                self._send_json(400, {"error": "name and transport must be strings"})
                return
            if raw_transport_lc != "stdio" and not isinstance(url_val, str):
                self._send_json(400, {"error": "name and url must be strings"})
                return
            if url_val is None:
                url_val = ""
            if not isinstance(url_val, str):
                self._send_json(400, {"error": "url must be a string"})
                return
            for fname, fval in (
                ("auth", auth_val),
                ("auth_header", auth_header_val),
                ("auth_scheme", auth_scheme_val),
            ):
                if not isinstance(fval, str):
                    self._send_json(400, {"error": f"{fname} must be a string"})
                    return
            for fname, fval in (
                ("client_id", client_id_val),
                ("client_secret", client_secret_val),
                ("scope", scope_val),
                ("resource", resource_val),
                ("token", token_val),
                ("owner", owner_val),
                ("command", command_val),
                ("cwd", cwd_val),
            ):
                if fval is not None and not isinstance(fval, str):
                    self._send_json(400, {"error": f"{fname} must be a string"})
                    return

            try:
                entry = ProviderEntry(
                    name=name_val,
                    url=url_val,
                    auth=auth_val,
                    client_id=client_id_val,
                    scope=scope_val,
                    resource=resource_val,
                    auth_header=auth_header_val,
                    auth_scheme=auth_scheme_val,
                    read_tools=read_tools_val,
                    write_tools=write_tools_val,
                    trust_annotations=trust_annotations_val,
                    name_heuristic=name_heuristic_val,
                    allow_unverified_pkce=allow_unverified_pkce_val,
                    allow_missing_iss=allow_missing_iss_val,
                    transport=transport_val,
                    command=command_val,
                    args=args_val,
                    env=env_val,
                    secret_env=secret_env_val,
                    cwd=cwd_val,
                )
                summary = self.server.core.add_provider(
                    entry,
                    owner=owner_val,
                    token=token_val,
                    client_secret=client_secret_val,
                    auth_method=auth_method,
                )
            except ProviderExistsError as exc:
                self._send_json(409, {"error": str(exc)})
                return
            except (ValueError, OAuthError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(201, summary)
            return

        if path.startswith("/admin/providers/") and path.endswith("/oauth/start"):
            auth_method = self._require_admin()
            if auth_method is None:
                return
            raw_provider = path[len("/admin/providers/") : -len("/oauth/start")]
            if not raw_provider or "/" in raw_provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            provider = unquote(raw_provider)
            if not provider or "/" in provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            ok, body = self._read_json_body(allow_empty=True)
            if not ok or body is None:
                return
            owner_val = body.get("owner")
            if owner_val is not None and (not isinstance(owner_val, str) or not owner_val.strip()):
                self._send_json(400, {"error": "owner must be a non-empty string"})
                return
            secret_val = body.get("client_secret")
            if secret_val is not None and not isinstance(secret_val, str):
                self._send_json(400, {"error": "client_secret must be a string"})
                return
            if auth_method != "unix_socket" and isinstance(secret_val, str) and secret_val.strip():
                self.close_connection = True
                self._send_json(
                    403,
                    {
                        "error": (
                            "Secrets cannot be submitted over TCP/browser. "
                            "Use the local CLI with --token-clipboard or --client-secret-clipboard."
                        )
                    },
                )
                return
            redirect_uri = f"{self.server.display_base_url}/oauth/callback"
            try:
                result = self.server.core.start_provider_oauth(
                    provider,
                    owner=owner_val.strip() if isinstance(owner_val, str) else None,
                    redirect_uri=redirect_uri,
                    client_secret=secret_val,
                    auth_method=auth_method,
                )
            except KeyError:
                self._send_json(404, {"error": f"provider '{provider}' not found"})
                return
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            except OAuthError as exc:
                self._send_json(502, {"error": str(exc)})
                return
            self._send_json(200, result)
            return

        if path.startswith("/admin/providers/") and path.endswith("/refresh"):
            auth_method = self._require_admin()
            if auth_method is None:
                return
            raw_provider = path[len("/admin/providers/") : -len("/refresh")]
            if not raw_provider or "/" in raw_provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            provider = unquote(raw_provider)
            if not provider or "/" in provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            ok, body = self._read_json_body(allow_empty=True)
            if not ok or body is None:
                return
            owner_val = body.get("owner")
            if owner_val is not None and (not isinstance(owner_val, str) or not owner_val.strip()):
                self._send_json(400, {"error": "owner must be a non-empty string"})
                return
            owner_arg = owner_val.strip() if isinstance(owner_val, str) else None
            try:
                result = self.server.core.force_refresh(
                    provider,
                    owner=owner_arg,
                    auth_method=auth_method,
                )
            except KeyError:
                self._send_json(404, {"error": f"provider '{provider}' not found"})
                return
            except NeedsAuthError as exc:
                self._send_json(
                    401,
                    {
                        "error": str(exc),
                        "needs_auth": True,
                        "login_url": exc.login_url,
                        "hint": exc.hint,
                    },
                )
                return
            except UpstreamError as exc:
                self._send_json(502, {"error": str(exc)})
                return
            self._send_json(200, result)
            return

        if path.startswith("/admin/providers/") and path.endswith("/reload"):
            auth_method = self._require_admin()
            if auth_method is None:
                return
            raw_provider = path[len("/admin/providers/") : -len("/reload")]
            if not raw_provider or "/" in raw_provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            provider = unquote(raw_provider)
            if not provider or "/" in provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            ok, body = self._read_json_body(allow_empty=True)
            if not ok or body is None:
                return
            owner_val = body.get("owner")
            if owner_val is not None and (not isinstance(owner_val, str) or not owner_val.strip()):
                self._send_json(400, {"error": "owner must be a non-empty string"})
                return
            try:
                result = self.server.core.reload_provider_credentials(
                    provider,
                    owner=owner_val.strip() if isinstance(owner_val, str) else None,
                    auth_method=auth_method,
                )
            except KeyError:
                self._send_json(404, {"error": f"provider '{provider}' not found"})
                return
            except SavePendingError as exc:
                self._send_json(409, {"error": str(exc)})
                return
            except OAuthError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, result)
            return

        if path.startswith("/admin/providers/") and path.endswith("/credentials"):
            # R22: Only Unix socket or Bearer admin secret can mutate provider credentials (refuse UI session with 403).
            auth_method = self._require_admin(allow_session=False)
            if auth_method is None:
                return
            raw_provider = path[len("/admin/providers/") : -len("/credentials")]
            if not raw_provider or "/" in raw_provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            provider = unquote(raw_provider)
            if not provider or "/" in provider:
                self.close_connection = True
                self._send_json(400, {"error": "invalid provider"})
                return
            ok, body = self._read_json_body()
            if not ok or body is None:
                return
            owner_val = body.get("owner")
            if owner_val is not None and (not isinstance(owner_val, str) or not owner_val.strip()):
                self._send_json(400, {"error": "owner must be a non-empty string"})
                return
            logout_val = body.get("logout", False)
            if not isinstance(logout_val, bool):
                self._send_json(400, {"error": "logout must be a boolean"})
                return
            token_val = body.get("token")
            if token_val is not None and not isinstance(token_val, str):
                self._send_json(400, {"error": "token must be a string"})
                return
            auth_header_val = body.get("auth_header")
            if auth_header_val is not None and not isinstance(auth_header_val, str):
                self._send_json(400, {"error": "auth_header must be a string"})
                return
            auth_scheme_val = body.get("auth_scheme")
            if auth_scheme_val is not None and not isinstance(auth_scheme_val, str):
                self._send_json(400, {"error": "auth_scheme must be a string"})
                return
            try:
                result = self.server.core.set_provider_credentials(
                    provider,
                    owner=owner_val.strip() if isinstance(owner_val, str) else None,
                    token=token_val,
                    logout=logout_val,
                    auth_header=auth_header_val,
                    auth_scheme=auth_scheme_val,
                    auth_method=auth_method,
                )
            except KeyError:
                self._send_json(404, {"error": f"provider '{provider}' not found"})
                return
            except (ValueError, OAuthError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, result)
            return

        is_mcp, url_token = _parse_mcp_route(path)
        if is_mcp:
            self._handle_mcp(url_token=url_token)
            return

        self.close_connection = True
        self._send_json(404, {"error": "not found"})

    def _handle_mcp(self, *, url_token: str | None = None) -> None:
        # S11/T26: Block cross-origin browser requests (exact scheme + loopback host + bound port).
        if not self._require_same_origin_if_present():
            return
        if not self._validate_mcp_protocol_header():
            return

        token = url_token if url_token is not None else extract_bearer_token(self.headers.get("Authorization"))
        grant, reason = self.server.core.authenticate_grant(token)
        if grant is None:
            self.close_connection = True
            self.server.core._record_audit(
                decision="denied",
                method="mcp",
                latency_ms=0.0,
                reason=reason,
            )
            self._send_json(
                401,
                jsonrpc_error(None, ERR_UNAUTHORIZED, f"Unauthorized: {reason}"),
                {"WWW-Authenticate": 'Bearer realm="databeets-bouncer", error="invalid_token"'},
            )
            return

        ok, msg = self._read_json_body()
        if not ok or msg is None:
            return
        if msg.get("jsonrpc") != "2.0":
            raw_id = msg.get("id")
            safe_id = raw_id if _is_valid_jsonrpc_id(raw_id) else None
            self._send_json(400, jsonrpc_error(safe_id, ERR_INVALID_REQUEST, "Invalid Request"))
            return

        has_id = "id" in msg
        req_id = msg.get("id")
        if has_id and not _is_valid_jsonrpc_id(req_id):
            self._send_json(
                400,
                jsonrpc_error(
                    None,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: id must be a string, integer, or null",
                ),
            )
            return

        # T28: Client JSON-RPC response (id + result/error, no method) -> 202 Accepted with empty body.
        if has_id and "method" not in msg and ("result" in msg or "error" in msg):
            self._send_empty(202)
            return

        method = msg.get("method")
        if not isinstance(method, str) or not method:
            self._send_json(400, jsonrpc_error(req_id if has_id else None, ERR_INVALID_REQUEST, "Invalid Request"))
            return

        params = msg.get("params")

        try:
            # T28: Notifications must not carry an id field.
            if method.startswith("notifications/"):
                if has_id:
                    self._send_json(
                        400,
                        jsonrpc_error(
                            req_id,
                            ERR_INVALID_REQUEST,
                            "Invalid Request: notifications must not include id",
                        ),
                    )
                    return
                if method == "notifications/cancelled":
                    self.server.core.forward_cancellation(grant, params)
                self._send_empty(202)
                return

            if not has_id:
                self._send_empty(202)
                return

            if method == "initialize":
                client_proto = DEFAULT_NEGOTIATED_PROTOCOL_VERSION
                client_parts: list[str] = []
                if isinstance(params, dict):
                    if isinstance(params.get("protocolVersion"), str):
                        client_proto = params["protocolVersion"]
                    ci = params.get("clientInfo")
                    if isinstance(ci, dict):
                        ci_name = ci.get("name")
                        ci_ver = ci.get("version")
                        if isinstance(ci_name, str) and ci_name.strip():
                            if isinstance(ci_ver, str) and ci_ver.strip():
                                client_parts.append(f"{ci_name.strip()}/{ci_ver.strip()}")
                            else:
                                client_parts.append(ci_name.strip())
                ua = (self.headers.get("User-Agent") or "").strip()
                if ua and (not client_parts or ua not in client_parts[0]):
                    client_parts.append(ua)
                client_label = " ".join(client_parts) if client_parts else None
                self.server.core.record_grant_seen(grant.grant_id, client=client_label)

                proto = (
                    client_proto
                    if client_proto in SUPPORTED_PROTOCOL_VERSIONS
                    else DEFAULT_NEGOTIATED_PROTOCOL_VERSION
                )
                mcp_session_id = f"sess_{secrets.token_urlsafe(16)}"
                self._send_json(
                    200,
                    jsonrpc_result(
                        req_id,
                        {
                            "protocolVersion": proto,
                            "capabilities": {"tools": {"listChanged": True}},
                            "serverInfo": {"name": "databeets-bouncer", "version": BOUNCER_VERSION},
                        },
                    ),
                    {"Mcp-Session-Id": mcp_session_id},
                )
                return

            if method == "ping":
                self._send_json(200, jsonrpc_result(req_id, {}))
                return

            if method == "tools/list":
                self._send_json(
                    200,
                    self.server.core.handle_tools_list(grant, req_id),
                    already_redacted=True,
                )
                return

            if method == "tools/call":
                self._send_json(
                    200,
                    self.server.core.handle_tools_call(grant, req_id, params),
                    already_redacted=True,
                )
                return

            self._send_json(200, jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}"))
        except Exception:
            # S8: Never leak stack traces or internal state on unexpected handler errors.
            self.server.core._record_audit(
                decision="error",
                method=method,
                latency_ms=0.0,
                grant=grant,
                reason="internal gateway error",
            )
            self._send_json(200, jsonrpc_error(req_id, ERR_INTERNAL, "Internal gateway error"))


def _ensure_private_dir(path: Path) -> None:
    """Create `path` with `0o700`, validate ownership/no-symlink via `lstat`, and tighten to `0o700` (T3)."""
    if not os.path.lexists(path):
        to_create: list[Path] = []
        cur = path
        while not os.path.lexists(cur):
            to_create.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        for created_dir in to_create:
            with contextlib.suppress(OSError):
                os.chmod(created_dir, 0o700)

    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise OSError(f"Refusing symlinked Unix socket directory: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Unix socket parent path is not a directory: {path}")
    euid = os.geteuid()
    if st.st_uid != euid:
        raise OSError(
            f"Refusing Unix socket directory {path}: owned by uid {st.st_uid}, expected uid {euid}"
        )
    if (st.st_mode & 0o077) != 0:
        os.chmod(path, 0o700)
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != euid:
            raise OSError(f"Unix socket directory {path} changed during permission hardening")
        if (st.st_mode & 0o077) != 0:
            raise OSError(f"Failed to restrict Unix socket directory {path} to mode 0700")


class AdminUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Unix domain socket HTTP admin server (`0o600` socket inside `0o700` state dir, R5/E2/T3)."""

    daemon_threads = True
    request_queue_size = 128
    is_unix_socket = True

    def __init__(
        self,
        socket_path: Path | str,
        *,
        core: BouncerCore,
        display_base_url: str | Callable[[], str],
        enable_ui: bool = False,
        max_workers: int = 16,
    ) -> None:
        self.socket_path = Path(socket_path).expanduser()
        self.core = core
        self._display_base_url = display_base_url
        self.enable_ui = enable_ui
        self._max_workers = max(1, int(max_workers))
        self._worker_sem = threading.BoundedSemaphore(self._max_workers)
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="bouncer-unix",
        )
        self._shutting_down = threading.Event()
        self._started = False
        self._start_lock = threading.Lock()
        self._closed = False
        self._bound_socket_identity: tuple[int, int] | None = None

        _ensure_private_dir(self.socket_path.parent)
        self._prepare_socket_path()
        # T3: Create socket atomically with 0o600 via umask(0o077) around bind().
        old_umask = os.umask(0o077)
        try:
            super().__init__(str(self.socket_path), BouncerHandler)
        finally:
            os.umask(old_umask)
        bound_st = os.lstat(self.socket_path)
        euid = os.geteuid()
        if (
            stat.S_ISLNK(bound_st.st_mode)
            or not stat.S_ISSOCK(bound_st.st_mode)
            or bound_st.st_uid != euid
        ):
            super().server_close()
            raise OSError(f"Unexpected file state after binding Unix socket {self.socket_path}")
        os.chmod(self.socket_path, 0o600)
        self._bound_socket_identity = (bound_st.st_dev, bound_st.st_ino)

    def _prepare_socket_path(self) -> None:
        if not os.path.lexists(self.socket_path):
            return
        st = os.lstat(self.socket_path)
        if stat.S_ISLNK(st.st_mode):
            raise OSError(f"Refusing to overwrite symlink at {self.socket_path}")
        if not stat.S_ISSOCK(st.st_mode):
            raise OSError(f"Refusing to overwrite non-socket file at {self.socket_path}")
        euid = os.geteuid()
        if st.st_uid != euid:
            raise OSError(
                f"Refusing to unlink socket {self.socket_path}: owned by uid {st.st_uid}, expected uid {euid}"
            )
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        try:
            probe.connect(str(self.socket_path))
        except OSError:
            # Stale non-connectable socket file owned by current user — safe to unlink.
            with contextlib.suppress(FileNotFoundError):
                self.socket_path.unlink()
        else:
            raise OSError(f"Unix admin socket {self.socket_path} is already active")
        finally:
            with contextlib.suppress(OSError):
                probe.close()

    @property
    def display_base_url(self) -> str:
        if callable(self._display_base_url):
            return self._display_base_url()
        return self._display_base_url

    @property
    def scheme(self) -> str:
        return "https" if self.display_base_url.startswith("https://") else "http"

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._worker_sem.acquire(blocking=False):
            body = b'{"error":"server overloaded"}'
            resp = (
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json\r\n"
                b"Cache-Control: no-store\r\n"
                b"Connection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            with contextlib.suppress(OSError):
                request.sendall(resp)
            self.shutdown_request(request)
            return

        def _run() -> None:
            try:
                self.process_request_thread(request, client_address)
            finally:
                self._worker_sem.release()

        try:
            self._executor.submit(_run)
        except RuntimeError:
            self._worker_sem.release()
            self.shutdown_request(request)

    def start_background(self) -> threading.Thread | None:
        with self._start_lock:
            if self._started or self._closed:
                return None
            self._started = True
        thread = threading.Thread(
            target=lambda: self.serve_forever(poll_interval=0.05),
            daemon=True,
            name="bouncer-unix-admin",
        )
        thread.start()
        return thread

    def shutdown(self) -> None:
        self._shutting_down.set()
        with self._start_lock:
            was_started = self._started
        if was_started:
            super().shutdown()

    def server_close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._shutting_down.set()
        super().server_close()
        self._executor.shutdown(wait=False, cancel_futures=True)
        # T3: Only unlink the socket if (st_dev, st_ino) still matches what we bound.
        if self._bound_socket_identity is not None:
            with contextlib.suppress(OSError):
                if os.path.lexists(self.socket_path):
                    st = os.lstat(self.socket_path)
                    if (
                        not stat.S_ISLNK(st.st_mode)
                        and stat.S_ISSOCK(st.st_mode)
                        and st.st_uid == os.geteuid()
                        and (st.st_dev, st.st_ino) == self._bound_socket_identity
                    ):
                        self.socket_path.unlink()


class BouncerServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128
    is_unix_socket = False

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        admin_secret: str | None = None,
        providers: list[ProviderConfig] | None = None,
        write_tools_override: frozenset[str] = DEFAULT_WRITE_TOOLS,
        upstream_timeout_s: float = 10.0,
        log_requests: bool = False,
        log_stream: TextIO | None = None,
        ssl_context: ssl.SSLContext | None = None,
        enable_ui: bool = False,
        config_path: Path | None = None,
        token_store: OAuthTokenStore | None = None,
        grants_store: GrantStore | None = None,
        allow_dynamic_providers: bool = True,
        default_owner: str = "local",
        allow_remote_bind: bool = False,
        tool_cache_ttl_s: float = 60.0,
        max_workers: int = 64,
        max_audit_entries: int = 2000,
        socket_path: Path | str | None = None,
        tls_cert: str | None = None,
        tls_key: str | None = None,
        audit_dir: Path | str | None = None,
        audit_retention_days: int = 30,
        body_timeout_s: float = _BODY_READ_DEADLINE_S,
        tools_list_budget_s: float = _TOOLS_LIST_BUDGET_S,
    ) -> None:
        if not allow_remote_bind and not _is_loopback_bind_host(host):
            raise ValueError(
                "Refusing to bind to non-loopback address without allow_remote_bind=True"
            )
        if bool(tls_cert) != bool(tls_key):
            raise ValueError("Both tls_cert and tls_key must be provided to enable TLS")

        cleaned_host = host.strip()
        if ":" in cleaned_host.strip("[]"):
            self.address_family = socket.AF_INET6

        self.enable_ui = enable_ui
        self.scheme = "https" if (tls_cert and tls_key) else "http"
        self.body_timeout_s = max(0.05, float(body_timeout_s))
        self._max_workers = max(1, int(max_workers))
        self._worker_sem = threading.BoundedSemaphore(self._max_workers)
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="bouncer-req",
        )
        # T15: Dedicated bounded pool for SSE streams so held streams never starve the 64-worker pool.
        self._sse_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=_MAX_SSE_TOTAL,
            thread_name_prefix="bouncer-sse",
        )
        self._handoff_lock = threading.Lock()
        self._handed_off_sockets: set[int] = set()
        self._shutting_down = threading.Event()
        self._started = False
        self.unix_server: AdminUnixServer | None = None

        self.core = BouncerCore(
            admin_secret=admin_secret,
            providers=providers,
            write_tools_override=write_tools_override,
            upstream_timeout_s=upstream_timeout_s,
            log_requests=log_requests,
            log_stream=log_stream,
            ssl_context=ssl_context,
            config_path=config_path,
            token_store=token_store,
            grants_store=grants_store,
            allow_dynamic_providers=allow_dynamic_providers,
            default_owner=default_owner,
            tool_cache_ttl_s=tool_cache_ttl_s,
            max_audit_entries=max_audit_entries,
            audit_dir=audit_dir,
            audit_retention_days=audit_retention_days,
            socket_path=socket_path,
            tools_list_budget_s=tools_list_budget_s,
        )
        try:
            super().__init__((cleaned_host.strip("[]"), port), BouncerHandler)
        except Exception:
            self.core.shutdown()
            self._sse_executor.shutdown(wait=False, cancel_futures=True)
            self._executor.shutdown(wait=False, cancel_futures=True)
            raise

        if tls_cert and tls_key:
            try:
                tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                tls_ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
                # T10: Defer TLS handshake to worker thread under deadline so silent clients never block accept().
                self.socket = tls_ctx.wrap_socket(
                    self.socket,
                    server_side=True,
                    do_handshake_on_connect=False,
                )
            except Exception:
                super().server_close()
                self.core.shutdown()
                self._sse_executor.shutdown(wait=False, cancel_futures=True)
                self._executor.shutdown(wait=False, cancel_futures=True)
                raise

        if socket_path is not None:
            try:
                self.unix_server = AdminUnixServer(
                    socket_path,
                    core=self.core,
                    display_base_url=lambda: self.display_base_url,
                    enable_ui=enable_ui,
                )
                self.core.set_admin_socket_path(self.unix_server.socket_path)
            except Exception:
                super().server_close()
                self.core.shutdown()
                self._sse_executor.shutdown(wait=False, cancel_futures=True)
                self._executor.shutdown(wait=False, cancel_futures=True)
                raise

    def finish_request(self, request: Any, client_address: Any) -> None:
        handler = self.RequestHandlerClass(request, client_address, self)
        if getattr(handler, "_socket_handed_off", False):
            with self._handoff_lock:
                self._handed_off_sockets.add(id(request))

    def shutdown_request(self, request: Any) -> None:
        with self._handoff_lock:
            if id(request) in self._handed_off_sockets:
                self._handed_off_sockets.discard(id(request))
                return
        super().shutdown_request(request)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        # T10: Perform TLS handshake inside the worker thread with a bounded timeout.
        if isinstance(request, ssl.SSLSocket):
            try:
                request.settimeout(_HEADER_READ_DEADLINE_S)
                request.do_handshake()
            except (ssl.SSLError, TimeoutError, OSError):
                with contextlib.suppress(OSError):
                    self.shutdown_request(request)
                return
        super().process_request_thread(request, client_address)

    def process_request(self, request: Any, client_address: Any) -> None:
        """Dispatch incoming connections onto a bounded worker pool (S9)."""
        if not self._worker_sem.acquire(blocking=False):
            body = b'{"error":"server overloaded"}'
            resp = (
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json\r\n"
                b"Cache-Control: no-store\r\n"
                b"Connection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            with contextlib.suppress(OSError):
                request.sendall(resp)
            self.shutdown_request(request)
            return

        def _run() -> None:
            try:
                self.process_request_thread(request, client_address)
            finally:
                self._worker_sem.release()

        try:
            self._executor.submit(_run)
        except RuntimeError:
            self._worker_sem.release()
            self.shutdown_request(request)

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        self._started = True
        if self.unix_server is not None:
            self.unix_server.start_background()
        super().serve_forever(poll_interval=poll_interval)

    def shutdown(self) -> None:
        self._shutting_down.set()
        self.core.close_all_sse_streams()
        if self._started:
            super().shutdown()
        if self.unix_server is not None:
            self.unix_server.shutdown()
        self.core.shutdown()

    def server_close(self) -> None:
        self._shutting_down.set()
        if self.unix_server is not None:
            self.unix_server.server_close()
        self.core.shutdown()
        super().server_close()
        self._sse_executor.shutdown(wait=False, cancel_futures=True)
        self._executor.shutdown(wait=False, cancel_futures=True)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        host_literal = f"[{host}]" if ":" in host and not host.startswith("[") else host
        return f"{self.scheme}://{host_literal}:{port}"

    @property
    def display_base_url(self) -> str:
        host, port = self.server_address[:2]
        display_host = (
            "127.0.0.1"
            if host in ("0.0.0.0", "::", "")
            else (f"[{host}]" if ":" in host and not host.startswith("[") else host)
        )
        return f"{self.scheme}://{display_host}:{port}"

    def start_background(self) -> threading.Thread:
        self._started = True
        if self.unix_server is not None:
            self.unix_server.start_background()
        thread = threading.Thread(
            target=lambda: super(BouncerServer, self).serve_forever(poll_interval=0.05),
            daemon=True,
            name="bouncer-mcp",
        )
        thread.start()
        return thread


# Compatibility aliases
BrokerCore = BouncerCore
BrokerServer = BouncerServer
BrokerHandler = BouncerHandler
