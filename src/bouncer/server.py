"""Capability-Enforcing MCP Gateway (`bouncer`, Streamable HTTP JSON-RPC 2.0).

Single credential chokepoint sitting between untrusted/ephemeral agent runs
(or local coding agents) and upstream MCP servers:
- Admin control plane (Unix socket IPC OR loopback-only + Bearer admin secret / UI session token):
  - GET    /                                   (Web UI SPA shell when enable_ui=True)
  - GET    /login?code=...                     (302 redirect to /#code=... when enable_ui=True)
  - POST   /admin/ui/login-code                (Unix socket / Bearer admin only: mint 60s single-use code)
  - POST   /admin/session/exchange             (same-origin: consume 60s code -> 12h Bearer session token)
  - POST   /admin/logout                       (invalidate current UI session token)
  - GET    /admin/oauth-flash/<flash_id>       (single-use server-side OAuth callback status)
  - POST   /admin/reload                       (live reload bouncer.toml without dropping credentials)
  - POST   /admin/grants
  - GET    /admin/grants
  - PATCH  /admin/grants/<grant_id_or_name>
  - POST   /admin/grants/<grant_id_or_name>/rotate
  - DELETE /admin/grants/<grant_id_or_name>
  - POST   /admin/providers                    (dynamic provider registration: http or stdio)
  - DELETE /admin/providers/<provider>         (dynamic provider removal)
  - POST   /admin/providers/<provider>/oauth/start
  - POST   /admin/providers/<provider>/refresh
  - POST   /admin/providers/<provider>/reload
  - POST   /admin/providers/<provider>/credentials (Unix socket / Bearer admin only)
  - GET    /admin/audit
  - GET    /admin/health
  - GET    /admin/overview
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

import base64
import concurrent.futures
import contextlib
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
import urllib.request
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

from . import ui as _ui
from .audit_store import AuditStore
from .config import (
    ProviderEntry,
    is_loopback_url,
    load_config,
    save_config,
    validate_auth_header,
    validate_auth_scheme,
    validate_discovered_url,
)
from .grants_store import GrantStore, PersistentGrantRecord, sanitize_client_label
from .oauth import (
    DEFAULT_USER_AGENT,
    OAuthError,
    OAuthLoginRequiredError,
    OAuthStoreError,
    OAuthStoreSaveError,
    OAuthTokenRecord,
    OAuthTokenStore,
    PendingOAuthFlow,
    _urlopen as _oauth_urlopen,
    complete_oauth_flow,
    refresh_token_ex as oauth_refresh_token_ex,
    sanitize_secret_text,
    start_oauth_flow,
)
from .policy import (
    VALID_GRANT_MODES,
    PolicyRule,
    ProviderPolicy,
    classify_tool,
    evaluate_tool_policy,
    make_exposed_name,
    resolve_effective_mode,
    split_exposed_name,
    tool_matches_allowlist,
)
from .protocol import (
    DEFAULT_PROTOCOL_VERSION,
    ERR_INTERNAL,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND,
    ERR_NEEDS_AUTH,
    ERR_PARSE,
    ERR_TOOL_DENIED,
    ERR_UNAUTHORIZED,
    ERR_UPSTREAM,
    MAX_BODY_BYTES,
    extract_bearer_token,
    http_form_post,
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

BOUNCER_VERSION = "0.1.1"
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
_SAVE_RETRY_BACKOFFS = (2.0, 5.0, 15.0, 60.0)
_DISCOVERY_BACKOFF_SCHEDULE = (5.0, 15.0, 60.0)
_UNKNOWN_TOOL_CACHE_TTL_S = 15.0
_LAST_SEEN_DEBOUNCE_S = 30.0
_HEADER_READ_DEADLINE_S = 5.0
_KEEPALIVE_TIMEOUT_S = 10.0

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


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    mcp_url: str = ""
    token_url: str = ""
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
    cwd: str | None = None
    revocation_endpoint: str | None = None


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


def _is_loopback_origin(origin_header: str) -> bool:
    """Verify an Origin header on /mcp targets a loopback host (any port, http/https)."""
    if not origin_header or origin_header == "null":
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in origin_header):
        return False
    try:
        parsed = urlsplit(origin_header)
        _ = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname in _LOOPBACK_HOSTS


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

    def public_view(self, *, now: float | None = None, base_url: str | None = None) -> dict[str, Any]:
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
    ) -> None:
        resolved_admin_secret = self._resolve_admin_secret(admin_secret, token_store)
        if not resolved_admin_secret or len(resolved_admin_secret) < 16:
            raise ValueError("admin_secret must be at least 16 characters")
        self._admin_secret = resolved_admin_secret
        self._admin_secret_hash = _hash_token(resolved_admin_secret)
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
        self._max_audit_entries = max(1, int(max_audit_entries))
        self._upstream = UpstreamMcpClient(
            timeout_s=upstream_timeout_s,
            ssl_context=ssl_context,
        )

        self._state_lock = threading.Lock()
        self._config_lock = threading.Lock()
        self._sse_lock = threading.Lock()
        self._grants_by_id: dict[str, Grant] = {}
        self._grant_id_by_hash: dict[str, str] = {}
        self._grants_load_error: str | None = None
        self._last_seen_persisted: dict[str, tuple[float, str | None]] = {}
        self._credentials: dict[tuple[str, str], CredentialState] = {}
        self._refresh_locks: dict[tuple[str, str], threading.Lock] = {}
        self._provider_tools: dict[str, list[dict[str, Any]]] = {}
        self._last_discovered_at: dict[str, float] = {}
        self._discovery_errors: dict[str, str] = {}
        self._discovery_needs_auth: dict[str, dict[str, Any]] = {}
        self._discovery_locks: dict[str, threading.Lock] = {}
        self._discovery_in_flight: set[str] = set()
        self._discovery_failures: dict[str, int] = {}
        self._discovery_backoff_until: dict[str, float] = {}
        self._unknown_tool_cache: dict[tuple[str, str], float] = {}
        self._unknown_tool_rediscover_after: dict[str, float] = {}
        self._discovery_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=8,
            thread_name_prefix="bouncer-discover",
        )
        self._tool_cache: dict[tuple[str, str], CachedTool] = {}
        self._tool_cache_by_exposed: dict[str, CachedTool] = {}
        self._audit_store = AuditStore(
            audit_dir,
            retention_days=audit_retention_days,
            max_memory_entries=self._max_audit_entries,
        )
        self._recent_secrets: deque[str] = deque(maxlen=_MAX_RECENT_SECRETS)
        self._known_secrets: set[str] = {resolved_admin_secret}
        self._pending_oauth: dict[str, PendingOAuthFlow] = {}
        self._provider_client_secrets: dict[str, str] = {}
        self._provider_revocation_endpoints: dict[str, str] = {}
        self._login_codes: dict[str, _LoginCodeEntry] = {}
        self._ui_sessions: dict[str, _AdminSessionEntry] = {}
        self._oauth_flashes: dict[str, _OAuthFlashEntry] = {}
        self._sse_subscribers: dict[str, set[queue.Queue[str | None]]] = {}
        self._stdio_clients: dict[str, StdioMcpClient] = {}
        self._inflight_stdio_requests: dict[Any, str] = {}

        # R8: Background pending-save retry loop state
        self._save_retry_event = threading.Event()
        self._save_retry_stop = threading.Event()
        self._save_retry_thread: threading.Thread | None = None
        self._save_retry_backoffs: dict[tuple[str, str], tuple[int, float]] = {}
        self._shutdown_done = False

        if self._grants_store is not None:
            loaded_grants = self._grants_store.load_all()
            self._grants_load_error = getattr(self._grants_store, "load_error", None)
            for rec in loaded_grants:
                grant = Grant.from_persistent_record(rec)
                self._grants_by_id[grant.grant_id] = grant
                self._grant_id_by_hash[grant.token_hash] = grant.grant_id

    def shutdown(self) -> None:
        """Stop background retries, flush pending credential saves, close SSE & stdio upstreams."""
        with self._state_lock:
            if self._shutdown_done:
                return
            self._shutdown_done = True
            retry_thread = self._save_retry_thread
        self._save_retry_stop.set()
        self._save_retry_event.set()
        if retry_thread is not None and retry_thread is not threading.current_thread():
            retry_thread.join(timeout=2.0)

        self.flush_pending_saves()
        self.close_all_sse_streams()

        with self._state_lock:
            stdio_clients = list(self._stdio_clients.values())
            self._stdio_clients.clear()
            self._inflight_stdio_requests.clear()
        for client in stdio_clients:
            with contextlib.suppress(Exception):
                client.close()

        self._discovery_pool.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------
    # SSE subscriptions for notifications/tools/list_changed (P1)
    # ------------------------------------------------------------------

    def subscribe_sse(self, grant_id: str) -> queue.Queue[str | None]:
        q: queue.Queue[str | None] = queue.Queue(maxsize=64)
        with self._sse_lock:
            self._sse_subscribers.setdefault(grant_id, set()).add(q)
        return q

    def unsubscribe_sse(self, grant_id: str, q: queue.Queue[str | None]) -> None:
        with self._sse_lock:
            bucket = self._sse_subscribers.get(grant_id)
            if bucket is not None:
                bucket.discard(q)
                if not bucket:
                    self._sse_subscribers.pop(grant_id, None)

    def notify_tools_list_changed(self, *, grant_ids: Iterable[str] | None = None) -> int:
        """Emit MCP `notifications/tools/list_changed` to subscribed SSE clients (P1)."""
        payload = 'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n\n'
        with self._sse_lock:
            if grant_ids is None:
                targets = [q for bucket in self._sse_subscribers.values() for q in bucket]
            else:
                targets = []
                for gid in grant_ids:
                    bucket = self._sse_subscribers.get(gid)
                    if bucket:
                        targets.extend(bucket)
        delivered = 0
        for q in targets:
            try:
                q.put_nowait(payload)
                delivered += 1
            except queue.Full:
                with contextlib.suppress(queue.Empty):
                    q.get_nowait()
                with contextlib.suppress(queue.Full):
                    q.put_nowait(payload)
                    delivered += 1
        return delivered

    def close_all_sse_streams(self) -> None:
        """Signal all active SSE stream subscribers to exit cleanly on shutdown."""
        with self._sse_lock:
            targets = [q for bucket in self._sse_subscribers.values() for q in bucket]
        for q in targets:
            try:
                q.put_nowait(None)
            except queue.Full:
                with contextlib.suppress(queue.Empty):
                    q.get_nowait()
                with contextlib.suppress(queue.Full):
                    q.put_nowait(None)

    @staticmethod
    def _resolve_admin_secret(
        admin_secret: str | None,
        token_store: OAuthTokenStore | None,
    ) -> str:
        if admin_secret is not None:
            return admin_secret
        if token_store is not None:
            loaded = token_store.load_raw_secret("_admin")
            if loaded and len(loaded) >= 16:
                return loaded
            generated = f"adm_{secrets.token_urlsafe(32)}"
            token_store.save_raw_secret("_admin", generated)
            return generated
        return f"adm_{secrets.token_urlsafe(32)}"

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

    def _active_secrets_locked(self) -> set[str]:
        active: set[str] = {self._admin_secret}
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
    # Admin authentication: Bearer secret, single-use login codes, sessions
    # ------------------------------------------------------------------

    def verify_admin(self, token: str | None) -> bool:
        if not token:
            return False
        return hmac.compare_digest(_hash_token(token), self._admin_secret_hash)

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
            self._credentials[(owner, provider)] = CredentialState(
                access_token=access_token,
                refresh_token=refresh_token,
                expires_at=expires_at,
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
    ) -> None:
        """Register a stored OAuthTokenRecord (or static bearer/API-key record) for a provider."""
        expires_at = record.expires_at if record.expires_at is not None else float("inf")
        with self._state_lock:
            if provider not in self._providers:
                raise ValueError(f"Unknown provider: {provider}")
            self._credentials[(owner, provider)] = CredentialState(
                access_token=record.access_token,
                refresh_token=record.refresh_token or "",
                expires_at=expires_at,
                oauth_record=record,
                save_pending=save_pending,
                save_error=save_error,
            )
            self._register_secret_locked(record.access_token)
            self._register_secret_locked(record.refresh_token)
            self._register_secret_locked(record.client_secret)
            rev_ep = getattr(record, "revocation_endpoint", None)
            if isinstance(rev_ep, str) and rev_ep.strip():
                self._provider_revocation_endpoints[provider] = rev_ep.strip()
        if save_pending:
            self._schedule_pending_save_retry((owner, provider))

    def _clear_provider_discovery_state_locked(self, pname: str) -> None:
        self._last_discovered_at.pop(pname, None)
        self._discovery_errors.pop(pname, None)
        self._discovery_needs_auth.pop(pname, None)
        self._discovery_failures.pop(pname, None)
        self._discovery_backoff_until.pop(pname, None)
        for key in [k for k in self._unknown_tool_cache if k[0] == pname]:
            self._unknown_tool_cache.pop(key, None)
        self._unknown_tool_rediscover_after.pop(pname, None)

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
            return {eff_header: cred.access_token}
        env_key = f"{pname.upper().replace('-', '_')}_TOKEN"
        return {env_key: cred.access_token}

    def _handle_stdio_notification(self, provider: str, msg: dict[str, Any]) -> None:
        if msg.get("method") == "notifications/tools/list_changed":
            with self._state_lock:
                self._clear_provider_discovery_state_locked(provider)
            self.notify_tools_list_changed()

    def _get_or_create_stdio_client(self, owner: str, pname: str) -> StdioMcpClient:
        with self._state_lock:
            pcfg = self._providers.get(pname)
            if pcfg is None or pcfg.transport != "stdio" or not pcfg.command:
                raise UpstreamError(pname, None, f"Provider '{pname}' is not configured for stdio transport.")
            secret_env = self._stdio_secret_env_locked(owner, pname, pcfg)
            existing = self._stdio_clients.get(pname)
            if existing is not None:
                if secret_env:
                    existing.set_secrets(secret_env)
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
            return client

    def forward_cancellation(self, grant: Grant, params: Any) -> None:
        """Forward MCP `notifications/cancelled` to active stdio upstreams (P4)."""
        if not isinstance(params, dict):
            return
        req_id = params.get("requestId")
        with self._state_lock:
            target_clients: list[StdioMcpClient] = []
            mapped_provider = self._inflight_stdio_requests.get(req_id) if req_id is not None else None
            if mapped_provider is not None and grant.allows_provider(mapped_provider):
                client = self._stdio_clients.get(mapped_provider)
                if client is not None:
                    target_clients.append(client)
            else:
                for pname, client in self._stdio_clients.items():
                    if grant.allows_provider(pname):
                        target_clients.append(client)
        for client in target_clients:
            with contextlib.suppress(StdioTransportError, Exception):
                client.send_notification("notifications/cancelled", params)

    def _best_effort_revoke_oauth_record(
        self,
        provider: str,
        pcfg: ProviderConfig,
        cred: CredentialState | None,
    ) -> bool:
        """Best-effort RFC 7009 token revocation on logout/removal via non-redirecting validated HTTP (C14)."""
        if cred is None:
            return False
        oauth_rec = cred.oauth_record
        rev_ep = (
            getattr(oauth_rec, "revocation_endpoint", None)
            or self._provider_revocation_endpoints.get(provider)
            or pcfg.revocation_endpoint
        )
        if not isinstance(rev_ep, str) or not rev_ep.strip():
            return False
        rev_ep = rev_ep.strip()
        ref_mcp_url = pcfg.mcp_url or (oauth_rec.mcp_url if oauth_rec is not None else "")
        allow_loopback = is_loopback_url(ref_mcp_url)
        try:
            validated_url = validate_discovered_url(rev_ep, allow_loopback=allow_loopback)
        except ValueError:
            return False

        client_id = (oauth_rec.client_id if oauth_rec is not None else None) or pcfg.client_id
        client_secret = oauth_rec.client_secret if oauth_rec is not None else None
        auth_method = (
            oauth_rec.token_endpoint_auth_method
            if (oauth_rec is not None and oauth_rec.token_endpoint_auth_method)
            else ("client_secret_post" if client_secret is not None else "none")
        )
        tokens_to_revoke: list[tuple[str, str]] = []
        if cred.refresh_token:
            tokens_to_revoke.append((cred.refresh_token, "refresh_token"))
        if cred.access_token:
            tokens_to_revoke.append((cred.access_token, "access_token"))
        if not tokens_to_revoke:
            return False

        revoked_any = False
        for tok, hint in tokens_to_revoke:
            form_params: dict[str, str] = {"token": tok, "token_type_hint": hint}
            req_headers = {
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": DEFAULT_USER_AGENT,
            }
            if (
                auth_method == "client_secret_basic"
                and client_id is not None
                and client_secret is not None
            ):
                creds_str = f"{quote(client_id, safe='')}:{quote(client_secret, safe='')}"
                req_headers["Authorization"] = "Basic " + base64.b64encode(
                    creds_str.encode("ascii")
                ).decode("ascii")
            elif auth_method == "client_secret_post":
                if client_id:
                    form_params["client_id"] = client_id
                if client_secret is not None:
                    form_params["client_secret"] = client_secret
            else:
                if client_id:
                    form_params["client_id"] = client_id

            req = urllib.request.Request(
                validated_url,
                data=urlencode(form_params).encode("ascii"),
                headers=req_headers,
                method="POST",
            )
            try:
                with _oauth_urlopen(
                    req,
                    timeout=min(5.0, self._upstream_timeout_s),
                    ssl_context=self._ssl_context,
                    allow_loopback=allow_loopback,
                ) as resp:
                    status = getattr(resp, "status", 200)
                    with contextlib.suppress(OSError):
                        resp.read(4096)
                    if 200 <= status < 300:
                        revoked_any = True
            except Exception:
                continue
        return revoked_any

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
    ) -> dict[str, Any]:
        cred = self._credentials.get((owner, pname)) if owner else None
        disc_err = self._discovery_errors.get(pname)
        safe_disc_err = redact_secrets(disc_err, secrets_snap) if disc_err else None

        if pcfg.transport == "stdio":
            stdio_client = self._stdio_clients.get(pname)
            stdio_health = stdio_client.health() if stdio_client is not None else None
            stdio_err = stdio_health.get("last_error") if stdio_health else None
            safe_stdio_err = redact_secrets(stdio_err, secrets_snap) if stdio_err else None
            status = "error" if (safe_disc_err or safe_stdio_err) else "healthy"
            return {
                "provider": pname,
                "owner": owner,
                "transport": "stdio",
                "mcp_url": pcfg.mcp_url,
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
                "tools_detail": list(tools_detail),
            }

        if cred is None:
            return {
                "provider": pname,
                "owner": owner,
                "transport": pcfg.transport,
                "mcp_url": pcfg.mcp_url,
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
                "tools_detail": list(tools_detail),
            }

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
        return {
            "provider": pname,
            "owner": owner,
            "transport": pcfg.transport,
            "mcp_url": pcfg.mcp_url,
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
            "tools_detail": list(tools_detail),
        }

    def _provider_tool_stats_locked(
        self,
        pname: str,
    ) -> tuple[dict[str, int], list[dict[str, Any]]]:
        counts = {"total": 0, "read_only": 0, "write": 0}
        details: list[dict[str, Any]] = []
        for ct in self._tool_cache.values():
            if ct.provider != pname:
                continue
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
        """Dynamically register or update a provider, saving non-secret config to TOML and secrets to store."""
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
            cwd=entry.cwd,
        )
        ow = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
        pcfg = ProviderConfig(
            name=clean_entry.name,
            mcp_url=clean_entry.url,
            client_id=clean_entry.client_id,
            token_store=self._token_store,
            store_account=clean_entry.name,
            auth_mode=clean_entry.auth,
            scope=clean_entry.scope,
            resource=clean_entry.resource,
            auth_header=clean_entry.auth_header,
            auth_scheme=clean_entry.auth_scheme,
            read_tools=tuple(clean_entry.read_tools),
            write_tools=tuple(clean_entry.write_tools),
            trust_annotations=clean_entry.trust_annotations,
            name_heuristic=clean_entry.name_heuristic,
            allow_unverified_pkce=clean_entry.allow_unverified_pkce,
            allow_missing_iss=clean_entry.allow_missing_iss,
            transport=clean_entry.transport,
            command=clean_entry.command,
            args=tuple(clean_entry.args),
            env=dict(clean_entry.env),
            cwd=clean_entry.cwd,
        )

        clean_token = token.strip() if isinstance(token, str) and token.strip() else None
        clean_secret = (
            client_secret.strip()
            if isinstance(client_secret, str) and client_secret.strip()
            else None
        )

        old_stdio: StdioMcpClient | None = None
        with self._state_lock:
            self._providers[clean_entry.name] = pcfg
            self._provider_tools.pop(clean_entry.name, None)
            self._clear_provider_discovery_state_locked(clean_entry.name)
            old_stdio = self._stdio_clients.pop(clean_entry.name, None)
            self._rebuild_tool_cache_locked()
            owners_to_invalidate = {ow} | {
                o for (o, p) in self._credentials if p == clean_entry.name
            }
            if clean_secret:
                self._provider_client_secrets[clean_entry.name] = clean_secret
                self._register_secret_locked(clean_secret)
            if clean_token:
                self._register_secret_locked(clean_token)

        if old_stdio is not None:
            with contextlib.suppress(Exception):
                old_stdio.close()
        for inv_owner in owners_to_invalidate:
            self._upstream.invalidate_session(inv_owner, clean_entry.name)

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
            with self._state_lock:
                has_mem_cred = (ow, clean_entry.name) in self._credentials
            if not has_mem_cred:
                existing = self._token_store.load(clean_entry.name)
                if existing is not None:
                    self.register_oauth_record(ow, clean_entry.name, existing)

        if persist and self._config_path is not None:
            with self._config_lock:
                cfg = load_config(self._config_path)
                cfg.providers[clean_entry.name] = clean_entry
                save_config(cfg, self._config_path)

        self.notify_tools_list_changed()

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        target_desc = clean_entry.command if clean_entry.transport == "stdio" else clean_entry.url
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
        """Remove a provider from runtime state, optional credential store, and bouncer.toml."""
        t0 = time.perf_counter()
        old_stdio: StdioMcpClient | None = None
        removed_creds: list[CredentialState] = []
        with self._state_lock:
            pcfg = self._providers.pop(name, None)
            if pcfg is None:
                return False
            self._provider_tools.pop(name, None)
            self._clear_provider_discovery_state_locked(name)
            old_stdio = self._stdio_clients.pop(name, None)
            self._rebuild_tool_cache_locked()
            removed_owners = [o for (o, p) in list(self._credentials) if p == name]
            for ow_key in removed_owners:
                evicted = self._credentials.pop((ow_key, name), None)
                if evicted is not None:
                    removed_creds.append(evicted)
            self._provider_client_secrets.pop(name, None)
            for st_key in [k for k, f in self._pending_oauth.items() if f.provider == name]:
                self._pending_oauth.pop(st_key, None)

        if old_stdio is not None:
            with contextlib.suppress(Exception):
                old_stdio.close()
        for ow_key in removed_owners:
            self._upstream.invalidate_session(ow_key, name)

        if delete_credentials:
            for cred in removed_creds:
                self._best_effort_revoke_oauth_record(name, pcfg, cred)
            store = pcfg.token_store or self._token_store
            if store is not None:
                store.delete(pcfg.store_account or name)
            with self._state_lock:
                self._provider_revocation_endpoints.pop(name, None)

        if persist and self._config_path is not None:
            with self._config_lock:
                cfg = load_config(self._config_path)
                if name in cfg.providers:
                    del cfg.providers[name]
                    save_config(cfg, self._config_path)

        self.notify_tools_list_changed()

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self._record_audit(
            decision="allowed",
            method="admin/provider_remove",
            latency_ms=elapsed_ms,
            provider=name,
            owner=owner or self._default_owner,
            auth_method=auth_method,
            reason="removed provider" + (" and deleted credentials" if delete_credentials else " (kept credentials)"),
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
                self._provider_tools.pop(pname, None)
                self._clear_provider_discovery_state_locked(pname)
                old_stdio = self._stdio_clients.pop(pname, None)
                if old_stdio is not None:
                    stdio_to_close.append(old_stdio)
                for (ow_k, p_k) in list(self._credentials):
                    if p_k == pname:
                        sessions_to_invalidate.append((ow_k, pname))
                removed.append(pname)

            for pname, entry in cfg.providers.items():
                old_cfg = self._providers.get(pname)
                new_cfg = ProviderConfig(
                    name=entry.name,
                    mcp_url=entry.url,
                    token_url=old_cfg.token_url if old_cfg is not None else "",
                    reauth_url=old_cfg.reauth_url if old_cfg is not None else "",
                    client_id=entry.client_id,
                    expiring_soon_seconds=old_cfg.expiring_soon_seconds if old_cfg is not None else 3600,
                    token_store=old_cfg.token_store if old_cfg is not None else self._token_store,
                    store_account=old_cfg.store_account if old_cfg is not None else entry.name,
                    extra_headers=dict(old_cfg.extra_headers) if old_cfg is not None else {},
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
                    revocation_endpoint=old_cfg.revocation_endpoint if old_cfg is not None else None,
                )
                self._providers[pname] = new_cfg
                if old_cfg is None:
                    added.append(pname)
                    self._clear_provider_discovery_state_locked(pname)
                    new_providers_to_load.append((pname, new_cfg))
                elif old_cfg != new_cfg:
                    updated.append(pname)
                    transport_changed = (
                        old_cfg.transport != new_cfg.transport
                        or old_cfg.mcp_url != new_cfg.mcp_url
                        or old_cfg.command != new_cfg.command
                        or old_cfg.args != new_cfg.args
                        or old_cfg.env != new_cfg.env
                        or old_cfg.cwd != new_cfg.cwd
                    )
                    if transport_changed:
                        self._provider_tools.pop(pname, None)
                        self._clear_provider_discovery_state_locked(pname)
                        old_stdio = self._stdio_clients.pop(pname, None)
                        if old_stdio is not None:
                            stdio_to_close.append(old_stdio)
                        for (ow_k, p_k) in list(self._credentials):
                            if p_k == pname:
                                sessions_to_invalidate.append((ow_k, pname))

            self._rebuild_tool_cache_locked()
            current_providers = sorted(self._providers.keys())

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
                        self.register_oauth_record(self._default_owner, pname, existing_rec)

        if added or updated or removed:
            self.notify_tools_list_changed()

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
        """Reload a provider's credential from the token store into live memory (C4)."""
        t0 = time.perf_counter()
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise KeyError(provider)
            ow = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
            store = pcfg.token_store or self._token_store
            account = pcfg.store_account or provider

        if store is None:
            raise OAuthError(f"No token store configured for provider '{provider}'.")

        rec = store.load(account)
        if rec is not None:
            self.register_oauth_record(ow, provider, rec, save_pending=False, save_error=None)
            reason = "reloaded credential from store"
        else:
            with self._state_lock:
                self._credentials.pop((ow, provider), None)
            reason = "no credential found in store; cleared in-memory credential"

        with self._state_lock:
            self._clear_provider_discovery_state_locked(provider)
            tcounts, tdetail = self._provider_tool_stats_locked(provider)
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
        """Set a static bearer/API token or log out a provider in store + live memory (C4)."""
        t0 = time.perf_counter()
        with self._state_lock:
            pcfg = self._providers.get(provider)
            if pcfg is None:
                raise KeyError(provider)
            ow = owner.strip() if isinstance(owner, str) and owner.strip() else self._default_owner
            store = pcfg.token_store or self._token_store
            account = pcfg.store_account or provider

        if logout:
            creds_to_revoke: list[CredentialState] = []
            old_stdio: StdioMcpClient | None = None
            with self._state_lock:
                if owner and owner.strip():
                    evict_owners = [ow]
                else:
                    evict_owners = list({ow} | {o for (o, p) in self._credentials if p == provider})
                for ev_ow in evict_owners:
                    existing_cred = self._credentials.get((ev_ow, provider))
                    if existing_cred is not None:
                        creds_to_revoke.append(existing_cred)

            # C14: Best-effort RFC 7009 revocation before deleting credentials locally.
            revoked_upstream = False
            for cred_item in creds_to_revoke:
                if self._best_effort_revoke_oauth_record(provider, pcfg, cred_item):
                    revoked_upstream = True

            deleted = False
            if store is not None:
                deleted = store.delete(account)
            with self._state_lock:
                for ev_ow in evict_owners:
                    self._credentials.pop((ev_ow, provider), None)
                self._provider_tools.pop(provider, None)
                self._clear_provider_discovery_state_locked(provider)
                old_stdio = self._stdio_clients.pop(provider, None)
                self._rebuild_tool_cache_locked()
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
            return summary

        clean_token = token.strip() if isinstance(token, str) and token.strip() else ""
        if not clean_token:
            raise ValueError("Provide a non-empty 'token' or set 'logout': true")
        eff_header = validate_auth_header(auth_header) if auth_header is not None else pcfg.auth_header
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
        if store is not None:
            store.save(account, rec)
        self.register_oauth_record(ow, provider, rec, save_pending=False, save_error=None)
        old_stdio_restart: StdioMcpClient | None = None
        with self._state_lock:
            self._clear_provider_discovery_state_locked(provider)
            if pcfg.transport == "stdio":
                old_stdio_restart = self._stdio_clients.pop(provider, None)
            tcounts, tdetail = self._provider_tool_stats_locked(provider)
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
        with self._state_lock:
            self._provider_tools.pop(flow.provider, None)
            self._clear_provider_discovery_state_locked(flow.provider)
            self._rebuild_tool_cache_locked()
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

    def _find_grant_locked(self, identifier: str, *, now: float | None = None) -> Grant | None:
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
            self._grants_by_id[grant_id] = grant
            self._grant_id_by_hash[token_hash] = grant_id
            # R13: Do NOT register grant tokens in _known_secrets (kept strictly for upstream/admin secrets).
            if persistent:
                record_to_save = grant.to_persistent_record()

        if record_to_save is not None and self._grants_store is not None:
            try:
                self._grants_store.upsert(record_to_save)
            except Exception:
                with self._state_lock:
                    self._grants_by_id.pop(grant_id, None)
                    self._grant_id_by_hash.pop(token_hash, None)
                raise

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

        out = grant.public_view(now=now, base_url=base_url)
        out["token"] = raw_token
        return out

    def rotate_grant(
        self,
        identifier: str,
        *,
        base_url: str | None = None,
        auth_method: str | None = None,
    ) -> dict[str, Any] | None:
        """Rotate a grant's capability token (by grant_id or name), returning the new raw token once."""
        t0 = time.perf_counter()
        new_token = f"cap_{secrets.token_urlsafe(32)}"
        new_hash = _hash_token(new_token)
        now = time.time()
        record_to_save: PersistentGrantRecord | None = None
        old_hash = ""
        old_masked = ""

        with self._state_lock:
            grant = self._find_grant_locked(identifier, now=now)
            if grant is None:
                return None
            if grant.revoked:
                raise ValueError("Cannot rotate a revoked grant")
            old_hash = grant.token_hash
            old_masked = grant.token_masked
            self._grant_id_by_hash.pop(old_hash, None)
            grant.token_hash = new_hash
            grant.token_masked = _mask_token(new_token)
            self._grant_id_by_hash[new_hash] = grant.grant_id
            # R13: Do NOT register grant tokens in _known_secrets.
            if grant.persistent:
                record_to_save = grant.to_persistent_record()
            out = grant.public_view(now=now, base_url=base_url)

        if record_to_save is not None and self._grants_store is not None:
            try:
                self._grants_store.upsert(record_to_save)
            except Exception:
                with self._state_lock:
                    self._grant_id_by_hash.pop(new_hash, None)
                    grant.token_hash = old_hash
                    grant.token_masked = old_masked
                    self._grant_id_by_hash[old_hash] = grant.grant_id
                raise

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
        record_to_save: PersistentGrantRecord | None = None
        now = time.time()
        with self._state_lock:
            grant = self._find_grant_locked(grant_id, now=now)
            if grant is None:
                return None
            normalized_providers: tuple[str, ...] | None = None
            if allowed_providers is not None:
                normalized_providers = _normalize_allowed_providers(
                    allowed_providers,
                    known_providers=set(self._providers.keys()),
                )
            if mode is not None:
                grant.mode = mode
                changes.append(f"mode={mode}")
            if allowed_tools is not None:
                grant.allowed_tools = tuple(allowed_tools)
                changes.append(f"allowed_tools={','.join(allowed_tools)}")
            if normalized_providers is not None:
                grant.allowed_providers = normalized_providers
                changes.append(f"allowed_providers={','.join(normalized_providers)}")
            if normalized_rules is not None:
                grant.policy_rules = normalized_rules
                changes.append(f"policy_rules={len(normalized_rules)}")
            effective_mode = grant.mode
            real_grant_id = grant.grant_id
            if grant.persistent and changes:
                record_to_save = grant.to_persistent_record()
            out = grant.public_view(now=now, base_url=base_url)

        if record_to_save is not None and self._grants_store is not None:
            self._grants_store.upsert(record_to_save)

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
        """Revoke a grant by grant_id or active name and return its real `grant_id`, or `None` (R3)."""
        t0 = time.perf_counter()
        now = time.time()
        record_to_save: PersistentGrantRecord | None = None
        with self._state_lock:
            grant = self._find_grant_locked(identifier, now=now)
            if grant is None:
                return None
            grant.revoked = True
            real_grant_id = grant.grant_id
            if grant.persistent:
                record_to_save = grant.to_persistent_record()

        if record_to_save is not None and self._grants_store is not None:
            self._grants_store.upsert(record_to_save)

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
            return [g.public_view(now=now, base_url=base_url) for g in grants]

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
            mode_label = entry["mode"] or "-"
            tool_label = entry["tool"] or entry["method"]
            wf_label = entry["workflow"] or "-"
            lane_label = entry["lane"] or "-"
            line = (
                f"[bouncer] {mode_label} {decision} tool={tool_label} "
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
        return self._audit_store.query(
            run_id=run_id,
            workflow=workflow,
            lane=lane,
            decision=decision,
            grant=grant,
            provider=provider,
            tool=tool,
            limit=limit,
        )

    # ------------------------------------------------------------------
    # Health & overview
    # ------------------------------------------------------------------

    @staticmethod
    def _has_refresh_token(pcfg: ProviderConfig, cred: CredentialState | None) -> bool:
        if cred is None or not cred.refresh_token:
            return False
        return bool(
            (cred.oauth_record is not None and cred.oauth_record.token_endpoint)
            or pcfg.token_url
        )

    def get_public_health(self) -> dict[str, Any]:
        """Return unauthenticated `/health` readiness summary (O2, zero secrets)."""
        now = time.time()
        providers_summary: list[dict[str, Any]] = []
        with self._state_lock:
            tool_counts: dict[str, int] = {pname: 0 for pname in self._providers}
            for ct in self._tool_cache.values():
                if ct.provider in tool_counts:
                    tool_counts[ct.provider] += 1
            for pname, pcfg in sorted(self._providers.items()):
                disc_err = bool(self._discovery_errors.get(pname))
                if pcfg.transport == "stdio":
                    stdio_client = self._stdio_clients.get(pname)
                    s_health = stdio_client.health() if stdio_client is not None else None
                    has_err = disc_err or bool(s_health and s_health.get("last_error"))
                    providers_summary.append(
                        {
                            "provider": pname,
                            "transport": "stdio",
                            "status": "error" if has_err else "healthy",
                            "needs_auth": False,
                            "tools_count": tool_counts.get(pname, 0),
                            "running": bool(s_health and s_health.get("running")),
                            "restart_count": int(s_health["restart_count"]) if s_health else 0,
                        }
                    )
                    continue
                matched_creds = [
                    cred for (ow, p), cred in self._credentials.items() if p == pname
                ]
                if not matched_creds:
                    providers_summary.append(
                        {
                            "provider": pname,
                            "transport": pcfg.transport,
                            "status": "missing",
                            "needs_auth": True,
                            "tools_count": tool_counts.get(pname, 0),
                            "save_pending": False,
                            "has_discovery_error": disc_err,
                        }
                    )
                    continue
                # Pick default_owner cred if present, else first registered owner.
                cred = self._credentials.get((self._default_owner, pname)) or matched_creds[0]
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
                providers_summary.append(
                    {
                        "provider": pname,
                        "transport": pcfg.transport,
                        "status": status,
                        "needs_auth": needs_auth,
                        "tools_count": tool_counts.get(pname, 0),
                        "save_pending": cred.save_pending,
                        "has_discovery_error": disc_err,
                    }
                )
            grants_load_error = self._grants_load_error

        audit_stats = self._audit_store.stats()
        overall = "ok"
        if any(p["status"] in ("revoked", "missing") for p in providers_summary):
            overall = "needs_auth"
        elif (
            any(
                p["status"] in ("expired", "expiring_soon", "error")
                or p.get("save_pending")
                or p.get("has_discovery_error")
                for p in providers_summary
            )
            or audit_stats.get("write_errors", 0) > 0
            or grants_load_error is not None
        ):
            overall = "warning"
        return {
            "status": overall,
            "version": BOUNCER_VERSION,
            "providers": providers_summary,
            "audit": audit_stats,
            "grants_load_error": grants_load_error,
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
                    disc_err = self._discovery_errors.get(pname)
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
    ) -> dict[str, Any]:
        """Return providers, cached tool details, grants, summary counters, and newest audit entries."""
        now = time.time()
        providers_report: list[dict[str, Any]] = []
        with self._state_lock:
            self._prune_expired_grants_locked(now)
            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
            tool_counts: dict[str, dict[str, int]] = {
                pname: {"total": 0, "read_only": 0, "write": 0} for pname in self._providers
            }
            tools_detail_by_provider: dict[str, list[dict[str, Any]]] = {
                pname: [] for pname in self._providers
            }
            for ct in self._tool_cache.values():
                bucket = tool_counts.get(ct.provider)
                if bucket is not None:
                    bucket["total"] += 1
                    if ct.is_read_only:
                        bucket["read_only"] += 1
                    else:
                        bucket["write"] += 1
                detail_list = tools_detail_by_provider.get(ct.provider)
                if detail_list is not None:
                    detail_list.append(
                        {
                            "name": ct.exposed_name,
                            "upstream_name": ct.upstream_name,
                            "is_read_only": ct.is_read_only,
                            "reason": ct.classification_reason,
                        }
                    )
            for detail_list in tools_detail_by_provider.values():
                detail_list.sort(key=lambda item: item["name"])

            cred_owners = sorted({owner} if owner else {k[0] for k in self._credentials})
            for pname, pcfg in self._providers.items():
                matched_owners = [ow for ow in cred_owners if (ow, pname) in self._credentials]
                tcounts = dict(tool_counts.get(pname, {"total": 0, "read_only": 0, "write": 0}))
                tdetail = list(tools_detail_by_provider.get(pname, []))
                if not matched_owners:
                    providers_report.append(
                        self._provider_summary_locked(
                            pname,
                            pcfg,
                            owner=owner,
                            now=now,
                            tool_counts=tcounts,
                            tools_detail=tdetail,
                            secrets_snap=secrets_snap,
                        )
                    )
                    continue
                for ow in matched_owners:
                    providers_report.append(
                        self._provider_summary_locked(
                            pname,
                            pcfg,
                            owner=ow,
                            now=now,
                            tool_counts=tcounts,
                            tools_detail=tdetail,
                            secrets_snap=secrets_snap,
                        )
                    )

            grants_list = list(self._grants_by_id.values())
            grants_list.sort(key=lambda g: (g.revoked, -g.created_at))
            grants_report = [g.public_view(now=now, base_url=base_url) for g in grants_list]

        audit_list = self._audit_store.query()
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
        latest_audit = list(reversed(audit_list[-audit_limit:])) if audit_limit > 0 else []

        overall = "ok"
        if any(p["status"] in ("revoked", "missing") for p in providers_report):
            overall = "needs_auth"
        elif any(
            p["status"] in ("expired", "expiring_soon")
            or p.get("save_pending")
            or p.get("discovery_error")
            for p in providers_report
        ):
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
            "audit": latest_audit,
        }

    # ------------------------------------------------------------------
    # Single-flight OAuth refresh & pending save retry (C1 / C4)
    # ------------------------------------------------------------------

    def _get_refresh_lock(self, owner: str, provider: str) -> threading.Lock:
        key = (owner, provider)
        with self._state_lock:
            lock = self._refresh_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._refresh_locks[key] = lock
            return lock

    def _auth_hint(self, provider: str, pcfg: ProviderConfig | None = None) -> str:
        if pcfg is None:
            with self._state_lock:
                pcfg = self._providers.get(provider)
        if pcfg is not None:
            return f"bouncer auth login {provider} --url {pcfg.mcp_url}"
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
        """Retry saving a rotated credential under per-(owner, provider) refresh lock (C1/R8).

        Returns True if saved (or no longer pending), False if save still failed.
        """
        lock = self._get_refresh_lock(owner, provider)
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
                    if cred is not None and cred.oauth_record is record:
                        cred.save_error = err
                return False

            with self._state_lock:
                cred = self._credentials.get((owner, provider))
                if cred is not None and cred.oauth_record is record:
                    cred.save_pending = False
                    cred.save_error = None
            return True

    def flush_pending_saves(self) -> int:
        """Flush all pending credential saves (called on shutdown, R8).

        Returns the count of credentials that still could not be persisted.
        """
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
            summary = ", ".join(f"{prov} ({err})" for _, prov, err in still_pending)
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

    def _single_flight_refresh(self, owner: str, provider: str, failed_token: str) -> str:
        """Guarantee at most one OAuth refresh-token rotation across concurrent 401 callers (C1/C4/R2)."""
        lock = self._get_refresh_lock(owner, provider)
        with lock:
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
                current_updated_at = (
                    oauth_record.updated_at
                    if (oauth_record is not None and oauth_record.updated_at is not None)
                    else 0.0
                )
                store = pcfg.token_store or self._token_store
                account = pcfg.store_account or provider

            # C4 + R2: Before spending a single-use refresh token, check if the shared store
            # already has a strictly NEWER non-expired token (e.g., refreshed by CLI).
            # NEVER adopt from store if `cred.save_pending` is True (our in-memory token is newer!).
            if store is not None and not save_pending:
                stored: OAuthTokenRecord | None = None
                with contextlib.suppress(OAuthStoreError, OSError):
                    stored = store.load(account)
                if (
                    stored is not None
                    and stored.access_token
                    and stored.access_token != failed_token
                    and not stored.is_expired(skew_seconds=30.0)
                    and stored.updated_at is not None
                    and stored.updated_at > current_updated_at
                ):
                    with self._state_lock:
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
                        self._register_secret_locked(stored.access_token)
                    return stored.access_token

            if not refresh_tok:
                with self._state_lock:
                    cred = self._credentials.get((owner, provider))
                    if cred is not None:
                        cred.revoked = True
                        cred.last_error = "No refresh token available."
                raise NeedsAuthError(provider, pcfg.reauth_url, "No refresh token available.", hint=hint)

            # Real OAuth 2.1 token record refresh (C1: update memory FIRST, tolerate save failure).
            if oauth_record is not None and oauth_record.token_endpoint:
                try:
                    updated, save_err = oauth_refresh_token_ex(
                        oauth_record,
                        store=store,
                        account=account,
                        timeout=self._upstream_timeout_s,
                        ssl_context=self._ssl_context,
                    )
                except OAuthLoginRequiredError as exc:
                    err_desc = redact_secrets(str(exc), self._secrets_snapshot())
                    with self._state_lock:
                        cred = self._credentials.get((owner, provider))
                        if cred is not None:
                            cred.revoked = True
                            cred.last_error = err_desc
                    raise NeedsAuthError(provider, pcfg.reauth_url, err_desc, hint=hint) from None
                except OAuthError as exc:
                    raise UpstreamError(provider, None, redact_secrets(str(exc), self._secrets_snapshot())) from exc

                now = time.time()
                with self._state_lock:
                    cred = self._credentials.get((owner, provider))
                    if cred is not None:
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
                        if save_err is not None:
                            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
                            cred.save_pending = True
                            cred.save_error = redact_secrets(save_err, secrets_snap)
                        else:
                            cred.save_pending = False
                            cred.save_error = None
                    self._register_secret_locked(updated.access_token)
                if save_err is not None:
                    self._schedule_pending_save_retry((owner, provider))
                return updated.access_token

            if not pcfg.token_url:
                err_desc = f"No OAuth token endpoint configured for '{provider}'."
                with self._state_lock:
                    cred = self._credentials.get((owner, provider))
                    if cred is not None:
                        cred.revoked = True
                        cred.last_error = err_desc
                raise NeedsAuthError(provider, pcfg.reauth_url, err_desc, hint=hint)

            try:
                status, body = http_form_post(
                    pcfg.token_url,
                    {
                        "grant_type": "refresh_token",
                        "refresh_token": refresh_tok,
                        "client_id": pcfg.client_id or "databeets-bouncer",
                        "provider": provider,
                    },
                    timeout=self._upstream_timeout_s,
                )
            except OSError as exc:
                raise UpstreamError(provider, None, f"Token endpoint unreachable: {exc}") from exc

            if status == 200 and body and isinstance(body.get("access_token"), str):
                new_access = body["access_token"]
                new_refresh = body.get("refresh_token")
                expires_in = _coerce_expires_in(body.get("expires_in", 3600))
                now = time.time()
                with self._state_lock:
                    cred = self._credentials.get((owner, provider))
                    if cred is not None:
                        cred.access_token = new_access
                        if isinstance(new_refresh, str) and new_refresh:
                            cred.refresh_token = new_refresh
                            self._register_secret_locked(new_refresh)
                        cred.expires_at = now + expires_in
                        cred.revoked = False
                        cred.last_error = None
                        cred.refresh_count += 1
                        cred.last_refreshed_at = now
                    self._register_secret_locked(new_access)
                return new_access

            if status in (400, 401, 403):
                err_desc = "Refresh token rejected; re-authentication required."
                if body and isinstance(body.get("error_description"), str):
                    err_desc = body["error_description"]
                elif body and isinstance(body.get("error"), str):
                    err_desc = body["error"]
                err_desc = redact_secrets(err_desc, self._secrets_snapshot())
                with self._state_lock:
                    cred = self._credentials.get((owner, provider))
                    if cred is not None:
                        cred.revoked = True
                        cred.last_error = err_desc
                raise NeedsAuthError(provider, pcfg.reauth_url, err_desc, hint=hint)

            raise UpstreamError(provider, status, f"OAuth refresh returned HTTP {status}.")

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
    ) -> dict[str, Any]:
        """Forward a JSON-RPC request via Streamable HTTP or supervised stdio child process (L1)."""
        with self._state_lock:
            pcfg = self._providers.get(provider)
            cred = self._credentials.get((owner, provider))
        if pcfg is None:
            raise UpstreamError(provider, None, f"Unknown provider '{provider}'.")

        if pcfg.transport == "stdio":
            client = self._get_or_create_stdio_client(owner, provider)
            method = str(payload.get("method", ""))
            params = payload.get("params")
            client_req_id = payload.get("id")
            if client_req_id is not None:
                with self._state_lock:
                    self._inflight_stdio_requests[client_req_id] = provider
            try:
                return client.request(
                    method,
                    params if isinstance(params, dict) else None,
                    timeout_s=self._upstream_timeout_s,
                )
            except StdioTransportError as exc:
                raise UpstreamError(provider, exc.status, exc.detail) from exc
            finally:
                if client_req_id is not None:
                    with self._state_lock:
                        if self._inflight_stdio_requests.get(client_req_id) == provider:
                            self._inflight_stdio_requests.pop(client_req_id, None)

        token = self._current_access_token(owner, provider)
        oauth_rec = cred.oauth_record if cred is not None else None
        auth_header = oauth_rec.auth_header if oauth_rec is not None else pcfg.auth_header
        auth_scheme = oauth_rec.auth_scheme if oauth_rec is not None else pcfg.auth_scheme
        try:
            return self._upstream.request(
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
        """Rebuild tool caches with mandatory `<provider>__<tool>` namespacing (A1/D3) and per-provider classification (S2/D2)."""
        rebuilt: dict[tuple[str, str], CachedTool] = {}
        rebuilt_by_exposed: dict[str, CachedTool] = {}
        for pname, pcfg in self._providers.items():
            policy = self._provider_policy_locked(pcfg)
            for tdef in self._provider_tools.get(pname, ()):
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
                rebuilt[(pname, raw_name)] = cached
                rebuilt_by_exposed[exposed_name] = cached
        self._tool_cache = rebuilt
        self._tool_cache_by_exposed = rebuilt_by_exposed

    def _get_discovery_lock(self, pname: str) -> threading.Lock:
        with self._state_lock:
            lock = self._discovery_locks.get(pname)
            if lock is None:
                lock = threading.Lock()
                self._discovery_locks[pname] = lock
            return lock

    def _fetch_provider_tools(
        self,
        owner: str,
        pname: str,
    ) -> tuple[str, list[dict[str, Any]] | None, dict[str, Any] | None, str | None]:
        """Fetch paginated `tools/list` from a single HTTP or stdio provider."""
        with self._state_lock:
            pcfg = self._providers.get(pname)
        if pcfg is None:
            return pname, None, None, f"Unknown provider '{pname}'."

        if pcfg.transport == "stdio":
            try:
                client = self._get_or_create_stdio_client(owner, pname)
                defs = client.list_tools(timeout_s=self._upstream_timeout_s)
                return pname, defs, None, None
            except (StdioTransportError, UpstreamError) as exc:
                return pname, None, None, str(exc)

        cursor: str | None = None
        provider_ok = False
        provider_defs: list[dict[str, Any]] = []
        try:
            for page in range(10):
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
                for tdef in tools:
                    if isinstance(tdef, dict) and isinstance(tdef.get("name"), str) and tdef["name"]:
                        provider_defs.append(tdef)
                next_cursor = result.get("nextCursor")
                if isinstance(next_cursor, str) and next_cursor:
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
            return pname, provider_defs, None, None
        return pname, None, None, f"Provider '{pname}' returned invalid tools/list response."

    def _discover_single_provider(
        self,
        owner: str,
        pname: str,
        *,
        force: bool = False,
        wait_started_at: float | None = None,
    ) -> dict[str, Any] | None:
        """Single-flight per-provider discovery with failure backoff (R10).

        Returns a `needs_auth_item` dict if the provider requires auth, else `None`.
        """
        started = time.time() if wait_started_at is None else wait_started_at
        lock = self._get_discovery_lock(pname)
        with lock:
            now = time.time()
            now_mono = time.monotonic()
            with self._state_lock:
                if pname not in self._providers:
                    return None
                last_ts = self._last_discovered_at.get(pname)
                # Another concurrent caller just refreshed this provider while we waited.
                if last_ts is not None:
                    if force and last_ts >= started:
                        return None
                    if (
                        not force
                        and self._tool_cache_ttl_s > 0.0
                        and (now - last_ts) < self._tool_cache_ttl_s
                    ):
                        return None
                # Respect failure backoff window (5s -> 15s -> 60s).
                backoff_until = self._discovery_backoff_until.get(pname, 0.0)
                if now_mono < backoff_until:
                    cached_na = self._discovery_needs_auth.get(pname)
                    return dict(cached_na) if cached_na is not None else None

            _, defs, needs_auth_item, err_detail = self._fetch_provider_tools(owner, pname)
            fetch_now = time.time()
            fetch_mono = time.monotonic()

            with self._state_lock:
                secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
                if defs is not None:
                    if pname in self._providers:
                        self._provider_tools[pname] = defs
                        self._last_discovered_at[pname] = fetch_now
                        self._discovery_errors.pop(pname, None)
                        self._discovery_needs_auth.pop(pname, None)
                        self._discovery_failures.pop(pname, None)
                        self._discovery_backoff_until.pop(pname, None)
                        for key in [k for k in self._unknown_tool_cache if k[0] == pname]:
                            self._unknown_tool_cache.pop(key, None)
                        self._rebuild_tool_cache_locked()
                    return None

                # Failure path: record exponential backoff (5s -> 15s -> 60s) and retain stale tools.
                if pname in self._providers:
                    fails = self._discovery_failures.get(pname, 0) + 1
                    self._discovery_failures[pname] = fails
                    delay = _DISCOVERY_BACKOFF_SCHEDULE[
                        min(fails - 1, len(_DISCOVERY_BACKOFF_SCHEDULE) - 1)
                    ]
                    self._discovery_backoff_until[pname] = fetch_mono + delay
                    if err_detail:
                        self._discovery_errors[pname] = redact_secrets(err_detail, secrets_snap)
                    if needs_auth_item is not None:
                        self._discovery_needs_auth[pname] = dict(needs_auth_item)
                    else:
                        self._discovery_needs_auth.pop(pname, None)
                return needs_auth_item

    def _background_refresh_provider(self, owner: str, pname: str) -> None:
        try:
            self._discover_single_provider(owner, pname, force=False)
        finally:
            with self._state_lock:
                self._discovery_in_flight.discard(pname)

    def _discover_tools(
        self,
        owner: str,
        *,
        allowed_providers: Sequence[str] | None = None,
        force: bool = False,
    ) -> tuple[list[CachedTool], list[dict[str, Any]]]:
        """Single-flight TTL-cached parallel `tools/list` discovery with backoff & background refresh (A6/R10)."""
        now = time.time()
        now_mono = time.monotonic()
        sync_providers: list[str] = []
        bg_providers: list[str] = []
        backoff_needs_auth: list[dict[str, Any]] = []

        with self._state_lock:
            all_provider_names = list(self._providers.keys())
            if allowed_providers is None or "*" in allowed_providers:
                provider_names = all_provider_names
            else:
                allowed_set = set(allowed_providers)
                provider_names = [pname for pname in all_provider_names if pname in allowed_set]

            for pname in provider_names:
                last_ts = self._last_discovered_at.get(pname)
                is_stale = (
                    force
                    or last_ts is None
                    or self._tool_cache_ttl_s <= 0.0
                    or (now - last_ts) >= self._tool_cache_ttl_s
                )
                if not is_stale:
                    continue
                backoff_until = self._discovery_backoff_until.get(pname, 0.0)
                if now_mono < backoff_until:
                    cached_na = self._discovery_needs_auth.get(pname)
                    if cached_na is not None:
                        backoff_needs_auth.append(dict(cached_na))
                    continue
                # Stale-while-revalidate: serve existing cached tools immediately & refresh in background.
                if (
                    not force
                    and self._tool_cache_ttl_s > 0.0
                    and pname in self._provider_tools
                ):
                    if pname not in self._discovery_in_flight:
                        self._discovery_in_flight.add(pname)
                        bg_providers.append(pname)
                else:
                    sync_providers.append(pname)

        for pname in bg_providers:
            try:
                self._discovery_pool.submit(self._background_refresh_provider, owner, pname)
            except RuntimeError:
                with self._state_lock:
                    self._discovery_in_flight.discard(pname)

        needs_auth_items: list[dict[str, Any]] = list(backoff_needs_auth)
        if len(sync_providers) == 1:
            na = self._discover_single_provider(
                owner,
                sync_providers[0],
                force=force,
                wait_started_at=now,
            )
            if na is not None:
                needs_auth_items.append(na)
        elif len(sync_providers) > 1:
            futures = [
                self._discovery_pool.submit(
                    self._discover_single_provider,
                    owner,
                    pname,
                    force=force,
                    wait_started_at=now,
                )
                for pname in sync_providers
            ]
            for fut in futures:
                na = fut.result()
                if na is not None:
                    needs_auth_items.append(na)

        provider_set = set(provider_names)
        with self._state_lock:
            discovered = [
                ct
                for ct in self._tool_cache.values()
                if ct.provider in provider_set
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
        )
        allow_all_providers = "*" in allowed_providers
        filtered: list[dict[str, Any]] = []
        for ct in discovered:
            if not (allow_all_providers or ct.provider in allowed_providers):
                continue
            if not tool_matches_allowlist(ct.exposed_name, allowed_tools):
                continue
            eff_mode = resolve_effective_mode(
                default_mode=mode,
                exposed_name=ct.exposed_name,
                policy_rules=policy_rules,
            )
            if eff_mode == "deny":
                continue
            if eff_mode == "readonly" and not ct.is_read_only:
                continue
            # P2: Strip outputSchema for shadow-intercepted write tools so clients don't reject plain text receipts.
            if eff_mode == "shadow" and not ct.is_read_only and "outputSchema" in ct.definition:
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
            cached = self._tool_cache.get(split) if split is not None else None
            known_providers = set(self._providers.keys())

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

        # 2. On cache miss, consult negative unknown-tool cache (15s TTL) or refresh target provider (A6/R10).
        if cached is None:
            now_mono = time.monotonic()
            with self._state_lock:
                neg_until = self._unknown_tool_cache.get((target_provider, upstream_name), 0.0)
                provider_neg_until = self._unknown_tool_rediscover_after.get(target_provider, 0.0)
                provider_known_cached = target_provider in self._provider_tools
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
                cached = self._tool_cache.get((target_provider, upstream_name))
                disc_err = self._discovery_errors.get(target_provider)
                if cached is None and not needs_auth_items and not disc_err:
                    neg_expiry = time.monotonic() + _UNKNOWN_TOOL_CACHE_TTL_S
                    self._unknown_tool_cache[(target_provider, upstream_name)] = neg_expiry
                    self._unknown_tool_rediscover_after[target_provider] = neg_expiry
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


class _DeadlineSocketIO(io.RawIOBase):
    """RawIOBase wrapper enforcing a strict wall-clock header deadline and prompt keep-alive shutdown (R9)."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        shutting_down: threading.Event,
        header_deadline_s: float = _HEADER_READ_DEADLINE_S,
        keepalive_timeout_s: float = _KEEPALIVE_TIMEOUT_S,
        body_timeout_s: float = 10.0,
    ) -> None:
        self._sock = sock
        self._shutting_down = shutting_down
        self._header_deadline_s = float(header_deadline_s)
        self._keepalive_timeout_s = float(keepalive_timeout_s)
        self._body_timeout_s = float(body_timeout_s)
        self._deadline: float | None = None
        self._idle_mode = False
        self._idle_deadline = 0.0

    def readable(self) -> bool:
        return True

    def begin_header_read(self) -> None:
        self._idle_mode = False
        self._deadline = time.monotonic() + self._header_deadline_s

    def begin_idle_keepalive(self) -> None:
        self._idle_mode = True
        self._deadline = None
        self._idle_deadline = time.monotonic() + self._keepalive_timeout_s

    def end_header_read(self) -> None:
        self._idle_mode = False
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
                    self._deadline = time.monotonic() + self._header_deadline_s
                return n

        if self._deadline is not None:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise _HeaderReadTimeoutError("header read deadline exceeded")
            self._sock.settimeout(remaining)
            try:
                return self._sock.recv_into(b)
            except TimeoutError:
                raise _HeaderReadTimeoutError("header read deadline exceeded") from None

        self._sock.settimeout(self._body_timeout_s)
        return self._sock.recv_into(b)


class BouncerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: BouncerServer
    _header_read_deadline_s: float = _HEADER_READ_DEADLINE_S
    _keepalive_timeout_s: float = _KEEPALIVE_TIMEOUT_S
    _body_timeout_s: float = 10.0

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def address_string(self) -> str:
        if getattr(self.server, "is_unix_socket", False):
            return "unix"
        return super().address_string()

    def setup(self) -> None:
        super().setup()
        # Replace default makefile rfile with deadline-enforcing BufferedReader (R9).
        with contextlib.suppress(Exception):
            self.rfile.close()
        self._deadline_io = _DeadlineSocketIO(
            self.connection,
            shutting_down=self.server._shutting_down,
            header_deadline_s=self._header_read_deadline_s,
            keepalive_timeout_s=self._keepalive_timeout_s,
            body_timeout_s=self._body_timeout_s,
        )
        self.rfile = io.BufferedReader(self._deadline_io)
        self._req_count = 0
        self._body_consumed = False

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
        ok = super().parse_request()
        self._deadline_io.end_header_read()
        return ok

    def _has_unread_body(self) -> bool:
        """Return True if request carries a non-zero Content-Length body that was not consumed (R18)."""
        if getattr(self, "_body_consumed", False):
            return False
        raw_cl = self.headers.get("Content-Length") if hasattr(self, "headers") and self.headers else None
        if raw_cl is None:
            return False
        try:
            return int(raw_cl) > 0
        except ValueError:
            return True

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
        """Strictly reject ANY Transfer-Encoding header or duplicate/invalid Content-Length (S3/R18)."""
        cl_values = self.headers.get_all("Content-Length") or []
        te_values = self.headers.get_all("Transfer-Encoding") or []
        if te_values or len(cl_values) > 1:
            self.close_connection = True
            self._send_json(400, {"error": "Transfer-Encoding and duplicate Content-Length headers are rejected"})
            return False
        if len(cl_values) == 1:
            try:
                parsed_cl = int(cl_values[0].strip())
                if parsed_cl < 0:
                    raise ValueError("negative content-length")
            except ValueError:
                self.close_connection = True
                self._send_json(400, {"error": "invalid content-length"})
                return False
        return True

    def _read_json_body(self, *, allow_empty: bool = False) -> tuple[bool, dict[str, Any] | None]:
        if not self._check_smuggling_headers():
            return False, None
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.close_connection = True
            self._send_json(400, {"error": "invalid content-length"})
            return False, None
        if length < 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            self._send_json(413, {"error": "payload too large"})
            return False, None
        raw = self.rfile.read(length) if length else b""
        self._body_consumed = True
        if not raw or (allow_empty and not raw.strip()):
            if allow_empty:
                return True, {}
            self._send_json(400, jsonrpc_error(None, ERR_PARSE, "Empty body"))
            return False, None
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, jsonrpc_error(None, ERR_PARSE, "Parse error"))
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
        """Authenticate an admin request via Unix socket, Bearer admin secret, or Bearer UI session (R1/E1/E2/R22).

        Cookie authentication is completely disabled (cookie-only requests always receive 401).
        Returns `"unix_socket"`, `"bearer"`, `"session"`, or `None` (having already sent an error response).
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

        if self.server.core.verify_admin(token):
            return "bearer"

        if self.server.core.verify_admin_session(token):
            if not allow_session:
                self.close_connection = True
                self._send_json(
                    403,
                    {"error": "endpoint requires bearer admin secret or Unix socket"},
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
        """Serve `GET /mcp[/<token>]` SSE stream for `notifications/tools/list_changed` (P1)."""
        origin = self.headers.get("Origin")
        if origin is not None and not _is_loopback_origin(origin):
            self.close_connection = True
            self._send_json(403, {"error": "cross-origin /mcp request rejected"})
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
            return

        q = self.server.core.subscribe_sse(grant.grant_id)
        last_ping = time.monotonic()
        try:
            while not self.server._shutting_down.is_set():
                if grant.revoked or (grant.expires_at is not None and time.time() >= grant.expires_at):
                    break
                try:
                    msg = q.get(timeout=0.5)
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
                self._send_json(
                    200,
                    self.server.core.get_overview(
                        owner=owner,
                        base_url=self.server.display_base_url,
                        audit_limit=100,
                    ),
                )
                return
            if path == "/admin/audit":
                limit_val: int | None = None
                if "limit" in qs:
                    try:
                        limit_val = int(qs["limit"][0])
                    except ValueError:
                        self._send_json(400, {"error": "invalid limit"})
                        return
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
            origin = self.headers.get("Origin")
            if origin is not None and not _is_loopback_origin(origin):
                self.close_connection = True
                self._send_json(403, {"error": "cross-origin /mcp request rejected"})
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
            qs = parse_qs(parsed.query)
            keep_raw = qs.get("keep_credentials", [""])[0].strip().lower()
            keep_creds = keep_raw in ("1", "true", "yes")
            if self.server.core.remove_provider(
                provider,
                delete_credentials=not keep_creds,
                auth_method=auth_method,
            ):
                self._send_json(
                    200,
                    {
                        "removed": True,
                        "provider": provider,
                        "credentials_deleted": not keep_creds,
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
        path = urlsplit(self.path).path

        if path == "/admin/ui/login-code":
            # R22: Only Unix socket or Bearer admin secret can mint login codes (refuse UI session with 403).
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
            ok, _ = self._read_json_body(allow_empty=True)
            if not ok:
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
            url_val = body.get("url", "" if transport_val == "stdio" else None)
            command_val = body.get("command")
            args_val = body.get("args", [])
            env_val = body.get("env", {})
            cwd_val = body.get("cwd")
            auth_val = body.get("auth", "static" if transport_val == "stdio" else "oauth")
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
            if transport_val.strip().lower() != "stdio" and not isinstance(url_val, str):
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
                    cwd=cwd_val,
                )
                summary = self.server.core.add_provider(
                    entry,
                    owner=owner_val,
                    token=token_val,
                    client_secret=client_secret_val,
                    auth_method=auth_method,
                )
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
        # S11: Block cross-origin browser requests to /mcp.
        origin = self.headers.get("Origin")
        if origin is not None and not _is_loopback_origin(origin):
            self.close_connection = True
            self._send_json(403, {"error": "cross-origin /mcp request rejected"})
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
        if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            self._send_json(400, jsonrpc_error(msg.get("id"), ERR_INVALID_REQUEST, "Invalid Request"))
            return

        method: str = msg["method"]
        req_id = msg.get("id")
        params = msg.get("params")

        try:
            # Notifications carry no id; forward notifications/cancelled to stdio upstreams (P4) and reply 202.
            if "id" not in msg or method.startswith("notifications/"):
                if method == "notifications/cancelled":
                    self.server.core.forward_cancellation(grant, params)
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
    """Create `path` (and missing parents) with `0o700` ONLY on newly created directories."""
    if path.exists():
        return
    to_create: list[Path] = []
    cur = path
    while not cur.exists():
        to_create.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    for created_dir in to_create:
        with contextlib.suppress(OSError):
            os.chmod(created_dir, 0o700)


class AdminUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Unix domain socket HTTP admin server (`0o600` socket inside `0o700` state dir, R5/E2)."""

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

        _ensure_private_dir(self.socket_path.parent)
        self._prepare_socket_path()
        super().__init__(str(self.socket_path), BouncerHandler)
        os.chmod(self.socket_path, 0o600)

    def _prepare_socket_path(self) -> None:
        if not os.path.lexists(self.socket_path):
            return
        st = os.lstat(self.socket_path)
        if not stat.S_ISSOCK(st.st_mode):
            raise OSError(f"Refusing to overwrite non-socket file at {self.socket_path}")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        try:
            probe.connect(str(self.socket_path))
        except OSError:
            # Stale non-connectable socket file — safe to unlink.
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
        with contextlib.suppress(OSError):
            if os.path.lexists(self.socket_path):
                st = os.lstat(self.socket_path)
                if stat.S_ISSOCK(st.st_mode):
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
        self._max_workers = max(1, int(max_workers))
        self._worker_sem = threading.BoundedSemaphore(self._max_workers)
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="bouncer-req",
        )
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
        )
        super().__init__((cleaned_host.strip("[]"), port), BouncerHandler)

        if tls_cert and tls_key:
            try:
                tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                tls_ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
                self.socket = tls_ctx.wrap_socket(self.socket, server_side=True)
            except Exception:
                super().server_close()
                self.core.shutdown()
                raise

        if socket_path is not None:
            try:
                self.unix_server = AdminUnixServer(
                    socket_path,
                    core=self.core,
                    display_base_url=lambda: self.display_base_url,
                    enable_ui=enable_ui,
                )
            except Exception:
                super().server_close()
                self.core.shutdown()
                raise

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
