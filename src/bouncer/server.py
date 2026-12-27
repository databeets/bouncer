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
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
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
from .grants_store import (
    GrantAlreadyRevokedError,
    GrantStore,
    GrantStoreBusyError,
    GrantStoreError,
    PersistentGrantRecord,
    sanitize_client_label,
)
from .oauth import (
    REFRESH_LOCK_TIMEOUT_S,
    OAuthError,
    OAuthLoginRequiredError,
    OAuthStoreError,
    OAuthStoreSaveError,
    OAuthTokenRecord,
    OAuthTokenStore,
    PendingOAuthFlow,
    _lock_account_tag,
    _record_supersedes,
    complete_oauth_flow,
    cross_process_lock,
    discard_recovery_files,
    import_recovery_file,
    refresh_lock_path_for,
    write_recovery_file,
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
    UpstreamInsufficientScopeError,
    UpstreamMcpClient,
    UpstreamTransportError,
    UpstreamUnauthorizedError,
)

from . import __version__ as _package_version  # U23: one source for the version

BOUNCER_VERSION = _package_version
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
# U7: total (not per provider) time shutdown waits for refreshes in flight; the refresh locks themselves
# wait `BouncerCore._refresh_lock_timeout_s`, which is longer than the token-endpoint deadline.
_REFRESH_LOCK_TIMEOUT_S = 15.0
_SAVE_RETRY_LOCK_TIMEOUT_S = 5.0  # U7: lock wait of one pending-save retry (also used by the shutdown flush)
_STARTUP_RECOVERY_LOCK_TIMEOUT_S = 10.0  # U9: lock wait of the start-up recovery import per provider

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


class StepUpRequiredError(NeedsAuthError):
    """NeedsAuthError for an upstream `403 insufficient_scope` (U20/C11)."""


class ProviderOAuthCallbackError(OAuthError):
    """OAuth callback error preserving the associated provider name when known."""

    def __init__(self, message: str, *, provider: str | None = None) -> None:
        super().__init__(message)
        self.provider = provider


class ProviderExistsError(ValueError):
    """Raised when adding a provider whose name already exists (HTTP 409, T2)."""


class SavePendingError(OAuthError):
    """Raised when reloading credentials while a rotated token save is pending (HTTP 409, T13)."""


class _AccountLockUnavailable(TimeoutError):
    """V2/V5: an account lock could not be had within its deadline (nothing was changed)."""


class ProviderBusyError(RuntimeError):
    """Raised when an admin change could not get a provider's refresh lock in time (HTTP 503; nothing changed)."""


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
            command=(
                _resolve_stdio_command_abs(entry.command) if entry.transport == "stdio" else entry.command
            ),
            args=tuple(entry.args),
            env=dict(entry.env),
            secret_env=dict(getattr(entry, "secret_env", {}) or {}),
            cwd=entry.cwd,
            revocation_endpoint=existing.revocation_endpoint if existing is not None else None,
        )


def _resolve_stdio_command_abs(command: str | None) -> str | None:
    """U19: resolve a stdio command to `abspath(which(cmd))` (not realpath); unresolvable stays as given."""
    if not command:
        return command
    import shutil

    found = shutil.which(os.path.expanduser(command))
    return os.path.abspath(found) if found else command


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
    # U1: `_provider_credential_binding` of the provider this credential was registered for; checked before any send.
    binding: str = ""
    # U20 (C11): set by an upstream `403 insufficient_scope`: the scope the next sign-in must add ("" if the
    # challenge named none). Cleared by a sign-in, which registers a new CredentialState.
    step_up_scope: str | None = None
    # V2: the pending save is a new login: it is saved above everything stored, never replaced by the store.
    pending_login: bool = False


def _step_up_reason(scope: str | None) -> str:
    return f"needs sign-in with more scope ({scope})" if scope else "needs sign-in with more scope"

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


def _stdio_credential_binding(name: str) -> str:
    """Binding written into the `mcp_url` of a stdio provider's stored record (U1); never a valid http URL."""
    return f"stdio:{name}"


def _provider_credential_binding(pcfg: ProviderConfig) -> str:
    """The address a credential registered for `pcfg` is bound to (U1): `stdio:<name>` or the normalized URL."""
    if pcfg.transport == "stdio":
        return _stdio_credential_binding(pcfg.name)
    return _normalize_url_binding(pcfg.mcp_url)


def _credential_matches_provider(pcfg: ProviderConfig, record: OAuthTokenRecord) -> bool:
    """Verify stored credential's `mcp_url` matches `pcfg.mcp_url` and its `resource` covers it (T2, P1).

    U1: for an http provider a record with no binding at all matches nothing, and a `stdio:<name>`
    binding matches only the stdio provider of that name. A stdio record written before U1 (empty
    binding) still attaches to the stdio provider of that name, so existing set-ups keep working.
    """
    rec_mcp = (record.mcp_url or "").strip()
    rec_res = (record.resource or "").strip()
    if pcfg.transport == "stdio":
        if not rec_mcp and not rec_res:
            return True
        if rec_mcp == _stdio_credential_binding(pcfg.name) and not rec_res:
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

    # P1: one rule, shared with `discover_oauth`: the record's own URL equals the provider URL and its
    # `resource` covers it (same origin, the URL or a whole-segment parent path). Empty bindings match nothing.
    from .oauth import record_bound_to_mcp_url

    return record_bound_to_mcp_url(record, pcfg.mcp_url)


def _signed_in_later(other: OAuthTokenRecord, login: OAuthTokenRecord) -> bool:
    """V2: `other` comes from a sign-in made at or after `login`'s (a refresh keeps `obtained_at`); equal: True."""
    return bool(other.access_token) and other.access_token != login.access_token and (
        (other.obtained_at or 0.0) >= (login.obtained_at or 0.0)
    )


_TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+")


def _validate_tool_name(name: Any) -> bool:
    """Validate upstream MCP tool name: 1..128 chars of `[A-Za-z0-9_.-]` (T28/U21, MCP tool naming)."""
    if not isinstance(name, str) or not (1 <= len(name) <= _MAX_TOOL_NAME_LEN):
        return False
    return _TOOL_NAME_RE.fullmatch(name) is not None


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


def _refuse_invisible(value: str, what: str) -> None:
    """U18: refuse invisible and direction-changing characters with a 400-worthy ValueError."""
    from .config import refuse_invisible_chars

    refuse_invisible_chars(value, what)


def _validate_grant_name(name: str | None) -> str | None:
    # U24: shared with the offline `bouncer grant add` path.
    from .policy import validate_grant_name

    return validate_grant_name(name)


def _validate_ttl_seconds(ttl_seconds: Any) -> float | None:
    """Validate optional TTL (S7): None (no expiry) or finite positive float."""
    from .policy import validate_grant_ttl  # U24: shared with the offline CLI

    return validate_grant_ttl(ttl_seconds)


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
    from .policy import normalize_grant_policy_rules  # U24: shared with the offline CLI

    return normalize_grant_policy_rules(policy_rules)


def _normalize_allowed_providers(
    allowed_providers: Sequence[str] | None,
    *,
    known_providers: set[str],
) -> tuple[str, ...]:
    """Normalize and validate grant-level provider scoping (`('*',)` or ordered provider names)."""
    from .policy import normalize_grant_allowed_providers  # U24: shared with the offline CLI

    return normalize_grant_allowed_providers(allowed_providers, known_providers=known_providers)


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


class _KnownToolsIndex:
    """Tool names per `(owner_key, provider)` for one tool-cache generation, with a memo of sorted unions (U11)."""

    __slots__ = ("source", "size", "names", "_unions", "_lock")

    def __init__(self, source: Mapping[Any, Any], names: dict[tuple[str, str], tuple[str, ...]]) -> None:
        self.source = source
        self.size = len(source)
        self.names = names
        self._unions: dict[tuple[tuple[str, str], ...], tuple[str, ...]] = {}
        self._lock = threading.Lock()

    def union_sorted(self, parts: tuple[tuple[str, str], ...]) -> list[str]:
        with self._lock:
            hit = self._unions.get(parts)
        if hit is None:
            merged: set[str] = set()
            for key in parts:
                merged.update(self.names.get(key, ()))
            hit = tuple(sorted(merged))
            with self._lock:
                if len(self._unions) >= 256:
                    self._unions.clear()
                self._unions[parts] = hit
        return list(hit)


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
        # U7: a waiter outlasts a holder, which keeps a refresh lock for at most one token deadline plus a save.
        self._refresh_lock_timeout_s = max(REFRESH_LOCK_TIMEOUT_S, float(upstream_timeout_s) + 30.0)
        # An admin change (logout, removal, reload, set token) waits for a refresh in progress: twice the
        # refresh's own lock wait, so it gives up only when a holder is stuck, never behind a slow refresh.
        self._admin_refresh_lock_timeout_s = 2.0 * self._refresh_lock_timeout_s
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
        self._explicit_refresh_lock_path: Path | None = (
            Path(refresh_lock_path).expanduser()
            if refresh_lock_path is not None and str(refresh_lock_path).strip()
            else None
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
        self._grant_mutation_lock = threading.Lock()
        self._pending_store_revokes: set[str] = set()
        self._mcp_ended_sessions: dict[str, dict[str, None]] = {}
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
        self._evicted_ui_sessions: dict[str, float] = {}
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
            # U16: learn of revokes written by another process, and keep the owner lock ours.
            # Weak references only, so a core dropped without shutdown() still releases its
            # owner lock as before.
            import weakref

            core_ref = weakref.ref(self)

            def _observer(ids: set[str]) -> None:
                core = core_ref()
                if core is not None:
                    core._adopt_store_revokes(ids)

            self._grants_store.revoked_observer = _observer
            self._grants_watch_stop = threading.Event()
            self._grants_watch_thread = threading.Thread(
                target=BouncerCore._grants_watch_loop,
                args=(core_ref, self._grants_watch_stop),
                name="bouncer-grants-watch",
                daemon=True,
            )
            self._grants_watch_thread.start()
            self._warn_unmatchable_grant_patterns(list(self._grants_by_id.values()))
        self._warn_unmatchable_provider_patterns(list(self._providers.values()))

    @staticmethod
    def _unmatchable_pattern_warning(pattern: str, what: str) -> str | None:
        """V8: short load-time text for a pattern no tool name can match (key facts first: logs cap at 512)."""
        import unicodedata

        from .config import shown_with_escapes
        from .policy import unmatchable_pattern_char

        found = unmatchable_pattern_char(pattern)
        if found is None:
            return None
        ch = found[0]
        return (
            f"{what} matches nothing: it contains U+{ord(ch):04X} ({unicodedata.name(ch, 'unnamed')}), "
            f"which no tool name can contain: {shown_with_escapes(pattern)}"
        )

    def _warn_unmatchable_grant_patterns(self, grants: Sequence[Grant]) -> None:
        """V8: a grant saved by an earlier version may hold a pattern no tool name can match.

        It still loads (validate on change, warn on load); each such pattern is named once here.
        """
        for grant in grants:
            if grant.revoked:
                continue
            checks = [(p, "allowed_tools pattern") for p in grant.allowed_tools]
            checks += [(r.match, f"policy rule ({r.mode})") for r in grant.policy_rules]
            for pattern, what in checks:
                problem = self._unmatchable_pattern_warning(pattern, what)
                if problem is not None:
                    self._emit_warning(
                        f"grant {grant.name or grant.grant_id!r} ({grant.grant_id}): {problem}; "
                        "loaded as saved, fix it with `bouncer grant update`"
                    )

    def _warn_unmatchable_provider_patterns(self, providers: Sequence[Any]) -> None:
        """V8: the same for a provider's `read_tools`/`write_tools` read from bouncer.toml."""
        for pcfg in providers:
            for field_name in ("read_tools", "write_tools"):
                for pattern in getattr(pcfg, field_name, ()) or ():
                    problem = self._unmatchable_pattern_warning(str(pattern), f"{field_name} pattern")
                    if problem is not None:
                        self._emit_warning(f"provider {pcfg.name!r}: {problem}; loaded as saved")

    _GRANTS_WATCH_INTERVAL_S = 1.0

    @staticmethod
    def _grants_watch_loop(core_ref: Any, stop: threading.Event) -> None:
        while not stop.wait(BouncerCore._GRANTS_WATCH_INTERVAL_S):
            core = core_ref()
            store = core._grants_store if core is not None else None
            del core
            if store is None:
                return
            with contextlib.suppress(Exception):
                store.poll_external_changes()
            del store

    def _adopt_store_revokes(self, grant_ids: set[str]) -> None:
        """U16: mark grants revoked in memory when the grants file says so (never un-revokes)."""
        newly: list[str] = []
        with self._state_lock:
            for gid in grant_ids:
                grant = self._grants_by_id.get(gid)
                if grant is not None and grant.persistent and not grant.revoked:
                    grant.revoked = True
                    newly.append(gid)
        for gid in newly:
            with contextlib.suppress(Exception):
                self.close_grant_sse_streams(gid)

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

    def _refresh_lock_file(
        self, provider: str, *, store: OAuthTokenStore | None = None, account: str | None = None
    ) -> Path | None:
        """U7: the per-account cross-process refresh lock for `provider` (same resolver as the CLI)."""
        with self._state_lock:
            pcfg = self._providers.get(provider)
            store = store or (pcfg.token_store if pcfg is not None else None) or self._token_store
            account = account or (pcfg.store_account if pcfg is not None else None) or provider
            base = self._refresh_lock_path
        if self._explicit_refresh_lock_path is not None:
            p = self._explicit_refresh_lock_path
            return p.with_name(f"{p.stem}.{_lock_account_tag(account)}{p.suffix or '.lock'}")
        return refresh_lock_path_for(store, account, fallback_dir=base.parent if base is not None else None)

    def _recovery_dir(
        self, provider: str, *, store: OAuthTokenStore | None = None, account: str | None = None
    ) -> Path | None:
        """U9: the provider's `recovery/` folder, next to its refresh lock (the CLI uses the same one)."""
        lock_file = self._refresh_lock_file(provider, store=store, account=account)
        return lock_file.parent / "recovery" if lock_file is not None else None

    def import_recovery_at_startup(self, owner: str, provider: str) -> bool:
        """U9 (G5): import the newest recovery file into the store before credentials are loaded.

        Returns True when the recovered record was registered here (the store refused it: it stays in
        memory with a pending save and the file is kept); False when the caller should load the store.
        """
        with self._state_lock:
            pcfg = self._providers.get(provider)
            store = (pcfg.token_store if pcfg is not None else None) or self._token_store
            account = (pcfg.store_account if pcfg is not None else None) or provider
        rdir = self._recovery_dir(provider)
        if store is None or rdir is None:
            return False
        try:
            # A lock file that cannot be opened is reported and the in-process lock alone is held (as for
            # admin changes); only a lock held by another process past the deadline skips the import.
            with self._account_lock(
                provider, _STARTUP_RECOVERY_LOCK_TIMEOUT_S, store=store, account=account, xproc_required=False
            ):
                status, rec, err = import_recovery_file(
                    store,
                    account,
                    recovery_dir=rdir,
                    # V2: the binding check a stored record gets; a record bound elsewhere is deleted.
                    matches=(lambda r: _credential_matches_provider(pcfg, r)) if pcfg is not None else None,
                    warn=self._emit_warning,
                )
        except (TimeoutError, OAuthStoreError) as exc:  # _AccountLockUnavailable is a TimeoutError
            self._emit_warning(f"could not check recovery files for provider={provider}: {type(exc).__name__}")
            return False
        if status == "imported":
            self._emit_warning(f"imported a recovery file for provider={provider} into the token store")
        if status == "failed" and rec is not None:
            self._emit_warning(
                f"a recovery file for provider={provider} could not be saved to the token store ({err}); "
                "keeping it in memory and retrying"
            )
            return self.register_oauth_record(owner, provider, rec, save_pending=True, save_error=err)
        return False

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
        # U7: one total deadline for all providers, not one wait per provider one after another.
        wait_limit = min(max(self._upstream_timeout_s + 2.0, 2.0), _REFRESH_LOCK_TIMEOUT_S)
        wait_deadline = time.monotonic() + wait_limit
        for pname in lock_names:
            lock = self._get_refresh_lock(pname)
            if lock.acquire(timeout=max(0.0, wait_deadline - time.monotonic())):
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
        with contextlib.suppress(Exception):
            self._audit_store.flush()  # U13: write counted summaries still held in memory

        self._discovery_pool.shutdown(wait=False, cancel_futures=True)
        if self._grants_store is not None:
            self._flush_pending_store_revokes_at_shutdown()  # V10: while the owner lock is still ours
            watch_stop = getattr(self, "_grants_watch_stop", None)
            if watch_stop is not None:
                watch_stop.set()
                self._grants_watch_thread.join(timeout=2.0)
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
        evicted_count = 0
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
                    # Remember (bounded) who was pushed out, so that tab can be told why it lost access.
                    self._evicted_ui_sessions[oldest_sid] = now
                    evicted_count += 1
                    while len(self._evicted_ui_sessions) > 64:
                        self._evicted_ui_sessions.pop(next(iter(self._evicted_ui_sessions)), None)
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

        for _ in range(evicted_count):
            self._record_audit(
                decision="allowed",
                method="admin/session_evicted",
                latency_ms=0.0,
                auth_method="login_code",
                reason=f"oldest UI session evicted: {_MAX_ADMIN_SESSIONS}-session limit reached",
            )
        self._record_audit(
            decision="allowed",
            method="admin/login",
            latency_ms=elapsed_ms,
            auth_method="login_code",
            reason="UI session created via single-use login code",
        )
        return sid

    def ui_session_was_evicted(self, sid: str | None) -> bool:
        """True when this (now invalid) session token was pushed out by the session limit."""
        if not sid or not isinstance(sid, str):
            return False
        with self._state_lock:
            return _hash_token(sid) in self._evicted_ui_sessions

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
            self._evicted_ui_sessions.clear()
            return count

    def cancel_pending_login_codes(self) -> int:
        """Drop every unused login code (used by "sign out everywhere")."""
        with self._state_lock:
            count = len(self._login_codes)
            self._login_codes.clear()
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
                binding=_provider_credential_binding(self._providers[provider]),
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
        pending_login: bool = False,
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
                prev = self._credentials.get((owner, provider))
                self._credentials[(owner, provider)] = CredentialState(
                    access_token=record.access_token,
                    refresh_token=record.refresh_token or "",
                    expires_at=expires_at,
                    oauth_record=record,
                    save_pending=save_pending,
                    save_error=save_error,
                    pending_login=save_pending and pending_login,
                    tombstone=tomb,
                    binding=_provider_credential_binding(pcfg),
                    # U20 (C11): a reload of the same token keeps the step-up state; a new sign-in clears it.
                    step_up_scope=(
                        prev.step_up_scope
                        if prev is not None and prev.access_token == record.access_token
                        else None
                    ),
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

    @staticmethod
    def _credential_bound_to(pcfg: ProviderConfig, cred: CredentialState) -> bool:
        """U1: True only if `cred` was registered for `pcfg`'s current address and its record still matches."""
        if not cred.binding or cred.binding != _provider_credential_binding(pcfg):
            return False
        return cred.oauth_record is None or _credential_matches_provider(pcfg, cred.oauth_record)

    def _stdio_secret_env_locked(self, owner: str, pname: str, pcfg: ProviderConfig) -> dict[str, str]:
        cred = self._credentials.get((owner, pname))
        if cred is None or not cred.access_token or cred.revoked:
            return {}
        if not self._credential_bound_to(pcfg, cred):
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
            # A stored token record first (`bouncer auth set`, an OAuth login): the Keychain store returns
            # a record's whole JSON text from `load_raw_secret`, which must never reach the child.
            val: str | None = None
            with contextlib.suppress(OAuthStoreError, OSError, ValueError, TypeError):
                rec = store.load(acct)
                if rec is not None and rec.access_token:
                    val = rec.access_token
            if not val:
                with contextlib.suppress(OAuthStoreError, OSError):
                    val = store.load_raw_secret(acct)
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
            from .config import loader_env_keys

            loader_keys = loader_env_keys(pcfg.env)
        if loader_keys:
            # G4/U18: allowed (only the owner can set env), but say so once per child start.
            self._emit_warning(
                f"stdio provider={pname} env sets loader variable(s) {', '.join(loader_keys)}; "
                "they change which code the child runs"
            )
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
        if cred.step_up_scope is not None and not cred.revoked:
            status, needs_auth = "needs_scope", True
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
            "reason": redact_secrets(
                _step_up_reason(cred.step_up_scope) if status == "needs_scope" else (cred.last_error or ""),
                secrets_snap,
            ),
            "required_scope": cred.step_up_scope or None,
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
        for ok_key, ct in self._tool_cache_by_provider_locked().get(pname, ()):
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

    def _tool_cache_by_provider_locked(self) -> dict[str, list[tuple[str, CachedTool]]]:
        """Tool-cache entries grouped by provider, in cache order; rebuilt when the cache changes (U11).

        `_tool_cache` is only ever replaced (by `_rebuild_tool_cache_locked`), never changed in place,
        so identity plus size detects a change, as in `_known_tools_index_locked`.
        """
        cache = self._tool_cache
        memo = getattr(self, "_tool_cache_by_provider_memo", None)
        if memo is not None and memo[0] is cache and memo[1] == len(cache):
            return memo[2]
        grouped: dict[str, list[tuple[str, CachedTool]]] = {}
        for (ok_key, prov, _raw), ct in cache.items():
            grouped.setdefault(prov, []).append((ok_key, ct))
        self._tool_cache_by_provider_memo = (cache, len(cache), grouped)
        return grouped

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

    def _drop_stale_credentials_locked(
        self, name: str, removed_pcfg: ProviderConfig | None = None
    ) -> list[tuple[str, ProviderConfig, OAuthTokenRecord]]:
        """U1: pop every in-memory credential for `name`, bump its tombstone and drop pending save retries.

        Returns the rotated records whose save was still pending, so the caller can persist them outside the lock.
        """
        self._credential_tombstones[name] = self._credential_tombstones.get(name, 0) + 1
        for k in [k for k in self._save_retry_backoffs if k[1] == name]:
            self._save_retry_backoffs.pop(k, None)
        pending: list[tuple[str, ProviderConfig, OAuthTokenRecord]] = []
        for key in [k for k in self._credentials if k[1] == name]:
            cred = self._credentials.pop(key, None)
            if cred is not None and cred.save_pending and cred.oauth_record is not None:
                # `removed_pcfg` is the config the record belonged to; it is only used to find the store account.
                if removed_pcfg is not None:
                    pending.append((key[0], removed_pcfg, cred.oauth_record))
        return pending

    def _persist_dropped_pending_saves(
        self, pending: list[tuple[str, ProviderConfig, OAuthTokenRecord]]
    ) -> None:
        """U1/U9/V2: save a rotated record whose provider a reload removed (called with no lock held).

        Under the account lock (one bounded wait for all), and only if it supersedes the stored record; when
        the save fails or the lock is busy it goes to a recovery file instead (imported later only if newer).
        """
        deadline = time.monotonic() + _SAVE_RETRY_LOCK_TIMEOUT_S
        for _owner, pcfg, record in pending:
            store = pcfg.token_store or self._token_store
            if store is None:
                continue
            account = pcfg.store_account or pcfg.name
            rdir = self._recovery_dir(pcfg.name, store=store, account=account)
            problem: str | None = None
            try:
                with self._account_lock(
                    pcfg.name, max(0.05, deadline - time.monotonic()), store=store, account=account
                ):
                    try:
                        stored = store.load(account)
                        if stored is not None and not _record_supersedes(record, stored):
                            continue  # the store already holds something at least as new
                        store.save(account, record)
                    except Exception as exc:  # noqa: BLE001 - reported, never raised out of reload
                        problem = f"save failed ({type(exc).__name__})"
                    else:
                        discard_recovery_files(rdir, account, up_to_generation=record.generation, warn=self._emit_warning)
                        continue
                    self._write_dropped_recovery_file(pcfg.name, account, record, rdir, problem)
                    continue
            except _AccountLockUnavailable:
                problem = "its account lock is busy"
            self._write_dropped_recovery_file(pcfg.name, account, record, rdir, problem)

    def _write_dropped_recovery_file(
        self, name: str, account: str, record: OAuthTokenRecord, rdir: Path | None, problem: str | None
    ) -> None:
        if rdir is None:
            self._emit_warning(f"could not persist the rotated credential of removed provider={name}: {problem}")
            return
        try:
            write_recovery_file(account, record, recovery_dir=rdir)
        except Exception as exc:  # noqa: BLE001 - reported
            self._emit_warning(
                f"could not persist the rotated credential of removed provider={name}: {problem}; "
                f"recovery file failed ({type(exc).__name__})"
            )
            return
        self._emit_warning(
            f"the rotated credential of removed provider={name} went to a recovery file ({problem})"
        )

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
        from .policy import refuse_unmatchable_tool_pattern  # V8: validate on change

        for field_name in ("read_tools", "write_tools"):
            for pattern in getattr(entry, field_name, None) or ():
                if isinstance(pattern, str):
                    refuse_unmatchable_tool_pattern(pattern, f"{field_name} pattern")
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
            command=(
                # U19: pin a socket-added stdio command to an absolute path, as the CLI does.
                _resolve_stdio_command_abs(entry.command) if entry.transport == "stdio" else entry.command
            ),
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

        if persist and self._config_path is not None:
            # U14: validate bouncer.toml (owner, mode, symlink, syntax) before registering anything in memory,
            # so a refused file cannot leave the provider live after a 400.
            with self._config_lock:
                load_config(self._config_path)

        with self._state_lock:
            if clean_entry.name in self._providers:
                raise ProviderExistsError(
                    f"Provider {clean_entry.name!r} already exists. Remove it first before adding a new one."
                )
            self._providers[clean_entry.name] = pcfg
            self._drop_stale_credentials_locked(clean_entry.name)
            self._clear_provider_discovery_state_locked(clean_entry.name)
            self._register_provider_env_secrets_locked(pcfg)
            if clean_secret:
                self._provider_client_secrets[clean_entry.name] = clean_secret
                self._register_secret_locked(clean_secret)
            if clean_token:
                self._register_secret_locked(clean_token)

        try:
            self._add_provider_persist(clean_entry, ow=ow, clean_token=clean_token, persist=persist)
        except ProviderBusyError:
            # The account lock was busy, so this call wrote nothing to the store: undo only what it did in
            # memory and leave the store and the recovery files to whoever holds the lock.
            self._rollback_add_provider(clean_entry.name, pcfg, delete_token=False)
            raise
        except BaseException:
            # A failed token or config save must not leave the provider half-added (live in memory,
            # its token in the store): undo what this call did and let the caller report the error.
            # The token record is deleted whenever this call wrote (or tried to write) one: the account
            # belongs to a provider that is not configured, so nothing of value can be lost.
            wrote_token = (clean_entry.auth == "static" or clean_entry.transport == "stdio") and bool(clean_token)
            self._rollback_add_provider(clean_entry.name, pcfg, delete_token=wrote_token)
            raise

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

    def _add_provider_persist(
        self, clean_entry: ProviderEntry, *, ow: str, clean_token: str | None, persist: bool
    ) -> None:
        """The store and config writes of `add_provider` (no lock held)."""
        now = time.time()
        if (clean_entry.auth == "static" or clean_entry.transport == "stdio") and clean_token:
            rec = OAuthTokenRecord(
                mcp_url=(
                    _stdio_credential_binding(clean_entry.name)
                    if clean_entry.transport == "stdio"
                    else clean_entry.url
                ),
                access_token=clean_token,
                token_type=clean_entry.auth_scheme or "Static",
                obtained_at=now,
                updated_at=now,
                auth_header=clean_entry.auth_header,
                auth_scheme=clean_entry.auth_scheme,
            )
            # V2: saved under the account lock, above any stored or leftover recovery generation.
            with self._admin_refresh_lock(clean_entry.name):
                rec = self._save_new_credential_locked(clean_entry.name, self._token_store, clean_entry.name, rec)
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

    def _rollback_add_provider(self, name: str, pcfg: ProviderConfig, *, delete_token: bool) -> None:
        """Undo a failed `add_provider`: drop the provider, its credential, discovery state, client secret and saved token."""
        with self._state_lock:
            if self._providers.get(name) is pcfg:
                self._providers.pop(name, None)
            self._drop_stale_credentials_locked(name)
            self._clear_provider_discovery_state_locked(name)
            self._provider_client_secrets.pop(name, None)
            for k in [k for k in self._provider_tools if k[1] == name]:
                self._provider_tools.pop(k, None)
            old_stdio = self._stdio_clients.pop(name, None)
            self._stdio_owner_keys.pop(name, None)
            self._active_stdio_secrets.pop(name, None)
            self._rebuild_tool_cache_locked()
        if old_stdio is not None:
            with contextlib.suppress(Exception):
                old_stdio.close()
        if delete_token:
            store = pcfg.token_store or self._token_store
            if store is not None:
                try:
                    # Under the account lock, like every other delete of a credential.
                    with self._admin_refresh_lock(name):
                        store.delete(pcfg.store_account or name)
                        # V2: no recovery file may bring a token of this account back.
                        discard_recovery_files(
                            self._recovery_dir(name, store=store, account=pcfg.store_account or name),
                            pcfg.store_account or name,
                            warn=self._emit_warning,
                        )
                except Exception as exc:  # noqa: BLE001 - reported; the original error is re-raised
                    self._emit_warning(
                        f"provider {name!r} was not added, but its token could not be deleted from the store "
                        f"({type(exc).__name__}); remove it with `bouncer auth logout {name}`"
                    )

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
        if persist and self._config_path is not None:
            # U14: refuse before deleting anything if bouncer.toml cannot be loaded (raises ValueError).
            with self._config_lock:
                load_config(self._config_path)
        # V5: nothing changes before the account lock is held, so a removal that gives up waiting (503)
        # leaves no trace; the tombstone is bumped when it commits, under the lock every save also holds.
        with self._state_lock:
            if name not in self._providers:
                return False

        lock = self._get_refresh_lock(name)
        records_to_revoke: list[tuple[OAuthTokenRecord, str | None]] = []
        old_stdio: StdioMcpClient | None = None
        removed_owners: list[str] = []
        with self._admin_refresh_lock(name, lock):
            with self._state_lock:
                pcfg = self._providers.pop(name, None)
                if pcfg is None:
                    return False
                self._credential_tombstones[name] = self._credential_tombstones.get(name, 0) + 1
                for k in [k for k in self._save_retry_backoffs if k[1] == name]:
                    self._save_retry_backoffs.pop(k, None)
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
                with contextlib.suppress(OSError):
                    discard_recovery_files(
                        self._recovery_dir(name, store=store, account=account), account, warn=self._emit_warning
                    )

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
        self._warn_unmatchable_provider_patterns(list(cfg.providers.values()))  # V8: warn on load

        added: list[str] = []
        updated: list[str] = []
        removed: list[str] = []
        url_mismatch_evictions: list[tuple[str, str, str]] = []
        stdio_to_close: list[StdioMcpClient] = []
        sessions_to_invalidate: list[tuple[str, str]] = []
        new_providers_to_load: list[tuple[str, ProviderConfig]] = []
        removed_pending_saves: list[tuple[str, ProviderConfig, OAuthTokenRecord]] = []

        with self._state_lock:
            self._allow_dynamic_providers = bool(cfg.server.allow_dynamic_providers)
            self._default_owner = cfg.server.owner.strip() or self._default_owner
            existing_names = set(self._providers.keys())
            new_names = set(cfg.providers.keys())

            for pname in sorted(existing_names - new_names):
                removed_pcfg = self._providers.pop(pname, None)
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
                # U1: a removed provider keeps no credential in memory, so a later add cannot inherit it.
                removed_pending_saves.extend(self._drop_stale_credentials_locked(pname, removed_pcfg))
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
                        # U18: the stdio token is injected under auth_header's name; restart on change.
                        or (new_cfg.transport == "stdio" and old_cfg.auth_header != new_cfg.auth_header)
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
        self._persist_dropped_pending_saves(removed_pending_saves)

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
        with self._admin_refresh_lock(provider, lock):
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
            # V5: nothing changes before the account lock is held, so a logout that gives up waiting (503)
            # leaves no trace; the tombstone is bumped when it commits, under the lock every save also holds.

        lock = self._get_refresh_lock(provider)
        records_to_revoke: list[tuple[OAuthTokenRecord, str | None]] = []
        old_stdio: StdioMcpClient | None = None
        deleted = False
        evict_owners: list[str] = []
        with self._admin_refresh_lock(provider, lock):
            with self._state_lock:
                pcfg = self._providers.get(provider)
                if pcfg is None:
                    raise KeyError(provider)
                self._credential_tombstones[provider] = self._credential_tombstones.get(provider, 0) + 1
                if owner and owner.strip():
                    evict_owners = [ow]
                else:
                    evict_owners = list({ow} | {o for (o, p) in self._credentials if p == provider})
                for k in [k for k in self._save_retry_backoffs if k[1] == provider and k[0] in evict_owners]:
                    self._save_retry_backoffs.pop(k, None)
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
                # U9/U20: a recovery file would bring the logged-out token back at the next start or refresh.
                with contextlib.suppress(OSError):
                    discard_recovery_files(
                        self._recovery_dir(provider, store=store, account=account), account, warn=self._emit_warning
                    )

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
            mcp_url=_stdio_credential_binding(provider) if pcfg.transport == "stdio" else pcfg.mcp_url,
            access_token=clean_token,
            token_type=eff_scheme or "Static",
            obtained_at=now,
            updated_at=now,
            auth_header=eff_header,
            auth_scheme=eff_scheme,
        )
        lock = self._get_refresh_lock(provider)
        old_stdio_restart: StdioMcpClient | None = None
        with self._admin_refresh_lock(provider, lock):
            # V2: a new static token outranks every stored and recovery generation of the account.
            rec = self._save_new_credential_locked(provider, store, account, rec)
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
            existing_cred = self._credentials.get((ow, provider))
            # V10 (U1): nothing from a credential bound to another address (its client secret, its
            # step-up scope, its registered client) is carried into a sign-in at this provider's URL.
            if existing_cred is not None and not self._credential_bound_to(pcfg, existing_cred):
                existing_cred = None
            if effective_secret is None:
                if existing_cred and existing_cred.oauth_record and existing_cred.oauth_record.client_secret:
                    effective_secret = existing_cred.oauth_record.client_secret
            step_up_scope = existing_cred.step_up_scope if existing_cred is not None else None
            # U20 (C10): reuse the client registered at the last login (only if bound to this provider).
            registered_client = (
                existing_cred.oauth_record
                if existing_cred is not None
                and existing_cred.oauth_record is not None
                and self._credential_bound_to(pcfg, existing_cred)
                else None
            )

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
            registered_client=registered_client,
            extra_scope=step_up_scope or None,  # U20 (C11): configured scope plus what the upstream asked for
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

    def _save_new_credential_locked(
        self, provider: str, store: OAuthTokenStore | None, account: str, record: OAuthTokenRecord, *, min_generation: int = 0
    ) -> OAuthTokenRecord:
        """V2: give a new login or static token the generation 1 + the highest stored or recovery one, save it,
        then delete the recovery files it supersedes. The caller holds the account lock. Raises the save error."""
        from dataclasses import replace

        from .oauth import new_login_generation

        rdir = self._recovery_dir(provider, store=store, account=account)
        gen = new_login_generation(
            store, account, recovery_dir=rdir, min_generation=max(min_generation, record.generation), warn=self._emit_warning
        )
        record = replace(record, generation=gen)
        if store is not None:
            store.save(account, record)
            discard_recovery_files(rdir, account, up_to_generation=gen, warn=self._emit_warning)
        return record

    def _persist_new_login(
        self, owner: str, provider: str, record: OAuthTokenRecord, *, min_generation: int
    ) -> tuple[OAuthTokenRecord, bool, str | None]:
        """V2: save and register a new OAuth login under the account lock (bounded wait like a refresh).

        Returns `(record, save_pending, save_error)`. If the lock cannot be had in time, the login is kept in
        memory with a pending save (retried under the lock later) and a generation above everything seen.
        """
        from dataclasses import replace

        from .oauth import new_login_generation

        with self._state_lock:
            pcfg = self._providers.get(provider)
        if pcfg is None:
            raise ProviderOAuthCallbackError(f"Provider '{provider}' no longer exists.", provider=provider)
        store = pcfg.token_store or self._token_store
        account = pcfg.store_account or provider
        try:
            # A lock file that cannot be opened is reported and the in-process lock alone is held, as for the
            # admin changes; only a lock held by another process past the deadline defers the save.
            with self._account_lock(
                provider, self._refresh_lock_timeout_s, store=store, account=account, xproc_required=False
            ):
                with self._state_lock:
                    cur = self._providers.get(provider)
                if cur is None:
                    raise ProviderOAuthCallbackError(f"Provider '{provider}' no longer exists.", provider=provider)
                if not _credential_matches_provider(cur, record):
                    raise ProviderOAuthCallbackError(
                        f"The address of provider '{provider}' changed during sign-in; sign in again.", provider=provider
                    )
                save_err: str | None = None
                try:
                    record = self._save_new_credential_locked(
                        provider, store, account, record, min_generation=min_generation
                    )
                except Exception as exc:  # noqa: BLE001 - C1: kept in memory, retried
                    save_err = redact_secrets(
                        sanitize_secret_text(
                            str(exc) or type(exc).__name__,
                            secrets_to_redact=(record.access_token, record.refresh_token, record.client_secret),
                            scrub_b64_slices=True,
                        ),
                        self._secrets_snapshot(),
                    )
                self.register_oauth_record(
                    owner, provider, record, save_pending=save_err is not None, save_error=save_err, pending_login=True
                )
                return record, save_err is not None, save_err
        except _AccountLockUnavailable as exc:
            record = replace(
                record,
                generation=new_login_generation(
                    store,
                    account,
                    recovery_dir=self._recovery_dir(provider, store=store, account=account),
                    min_generation=max(min_generation, record.generation),
                    warn=self._emit_warning,
                ),
            )
            save_err = f"credential store save deferred: {exc}"
            self.register_oauth_record(
                owner, provider, record, save_pending=True, save_error=save_err, pending_login=True
            )
            return record, True, save_err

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

        save_pending = False
        save_err: str | None = None
        with self._state_lock:
            mem_cred = self._credentials.get((flow.owner, flow.provider))
            mem_gen = mem_cred.oauth_record.generation if mem_cred is not None and mem_cred.oauth_record else -1
        try:
            # V2: exchange the code without saving; the save happens below under the account lock.
            record = complete_oauth_flow(
                flow,
                cleaned_code,
                iss=iss,
                allow_missing_iss=pcfg.allow_missing_iss,
                store=None,
                timeout=self._upstream_timeout_s,
                ssl_context=self._ssl_context,
            )
            # U9: a new login supersedes the stored and the in-memory record (and every recovery file).
            record, save_pending, save_err = self._persist_new_login(
                flow.owner, flow.provider, record, min_generation=mem_gen + 1
            )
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

    def _known_tools_index_locked(self) -> _KnownToolsIndex:
        """Exposed tool names grouped by `(owner_key, provider)`, rebuilt only when the tool cache changes (U11).

        `_rebuild_tool_cache_locked` replaces `_tool_cache` with a new dict, so identity plus size detects a
        change. The index is never changed after it is built (only its result memo grows), so it can be read
        outside `_state_lock`.
        """
        cache = self._tool_cache
        memo = getattr(self, "_known_tools_index_memo", None)
        if memo is not None and memo.source is cache and memo.size == len(cache):
            return memo
        grouped: dict[tuple[str, str], list[str]] = {}
        for (k_owner, k_prov, _k_raw), ct in cache.items():
            grouped.setdefault((k_owner, k_prov), []).append(ct.exposed_name)
        memo = _KnownToolsIndex(cache, {k: tuple(v) for k, v in grouped.items()})
        self._known_tools_index_memo = memo
        return memo

    @staticmethod
    def _known_tool_names_from_index(
        grant: Grant,
        provider_names: Iterable[str],
        owner_key_for: Callable[[str], str],
        index: _KnownToolsIndex,
    ) -> list[str]:
        allow_all = "*" in grant.allowed_providers
        parts: list[tuple[str, str]] = []
        for pname in provider_names:
            if not (allow_all or pname in grant.allowed_providers):
                continue
            key = (owner_key_for(pname), pname)
            if key in index.names:
                parts.append(key)
        return index.union_sorted(tuple(parts))

    def _known_tool_names_for_grant_locked(self, grant: Grant) -> list[str]:
        return self._known_tool_names_from_index(
            grant,
            self._providers,
            lambda pname: self._provider_owner_key_locked(grant.owner, pname),
            self._known_tools_index_locked(),
        )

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
            self._mcp_ended_sessions.pop(gid, None)
            if removed is not None:
                if self._grant_id_by_hash.get(removed.token_hash) == gid:
                    self._grant_id_by_hash.pop(removed.token_hash, None)
        return len(to_remove)

    def prune_expired_grants(self, *, grace_seconds: float = 0.0) -> int:
        """Prune expired non-persistent grants from memory (S9)."""
        with self._state_lock:
            return self._prune_expired_grants_locked(time.time(), grace_seconds=grace_seconds)

    # U5: grant changes (mint, rotate, update) are serialized by `_grant_mutation_lock`, and
    # the grants file is written outside `_state_lock`, so a grants file lock held by another
    # process never blocks authentication, other grants' calls or /health. Revokes skip this
    # lock: they mark the grant revoked in memory at once and write the file afterwards.
    _GRANT_MUTATION_TIMEOUT_S = 6.0

    def _serialized_grant_change(method: Any) -> Any:  # type: ignore[misc]  # noqa: N805
        def wrapper(self: BouncerCore, *args: Any, **kwargs: Any) -> Any:
            if not self._grant_mutation_lock.acquire(timeout=self._GRANT_MUTATION_TIMEOUT_S):
                raise GrantStoreBusyError("another grant change is still in progress; try again")
            try:
                self._flush_pending_store_revokes()
                return method(self, *args, **kwargs)
            finally:
                self._grant_mutation_lock.release()

        wrapper.__name__ = method.__name__
        wrapper.__doc__ = method.__doc__
        return wrapper

    def _flush_pending_store_revokes(self) -> bool:
        """Retry writing revokes whose earlier file write failed (U4/U5); never un-revokes.

        Never called under `_state_lock`; each store write is bounded by the store's lock budget.
        Returns True when no revoke is left unwritten.
        """
        if self._grants_store is None:
            return True
        with self._state_lock:
            pending = sorted(self._pending_store_revokes)
        for gid in pending:
            try:
                self._grants_store.revoke(gid)
            except (GrantStoreError, ValueError, OSError):
                return False
            with self._state_lock:
                self._pending_store_revokes.discard(gid)
        return True

    # V10: at shutdown, retry unwritten revokes for at most this long (plus one store lock budget).
    _PENDING_REVOKE_SHUTDOWN_WAIT_S = 2.0

    def _flush_pending_store_revokes_at_shutdown(self) -> None:
        """V10: a revoke whose file write failed must not be lost silently when the server stops."""
        if self._grants_store is None:
            return
        deadline = time.monotonic() + self._PENDING_REVOKE_SHUTDOWN_WAIT_S
        while True:
            try:
                done = self._flush_pending_store_revokes()
            except Exception:  # noqa: BLE001 - never let this abort the rest of shutdown()
                done = False
            if done or time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        with self._state_lock:
            left = sorted(self._pending_store_revokes)
        if left:
            self._emit_warning(
                "REVOKE NOT SAVED: grant(s) " + ", ".join(left) + " were revoked in this server, but the "
                "revoke could not be written to the grants file before shutdown; they will be VALID AGAIN "
                "when Bouncer restarts. Revoke them again (`bouncer grant revoke <id>`) once the grants "
                "file is writable."
            )

    @_serialized_grant_change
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
        if not isinstance(persistent, bool):
            raise ValueError("persistent must be a boolean")
        # U24: one validation shared with the offline `bouncer grant add` path (policy.validate_grant_spec).
        from .policy import validate_grant_spec

        with self._state_lock:
            known_providers = set(self._providers.keys())
        spec = validate_grant_spec(
            name=name,
            mode=mode,
            allowed_tools=allowed_tools,
            allowed_providers=allowed_providers,
            policy_rules=policy_rules,
            ttl_seconds=ttl_seconds,
            known_providers=known_providers,
        )
        clean_name = spec.name
        normalized_rules = spec.policy_rules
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

        validated_ttl = spec.ttl_seconds
        allowed_tools = list(spec.allowed_tools)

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
            normalized_providers = spec.allowed_providers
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
        # U5: file I/O outside _state_lock; the name and token checks above stay valid because
        # every grant change holds _grant_mutation_lock (see _serialized_grant_change).
        if record_to_save is not None and self._grants_store is not None:
            self._grants_store.upsert(record_to_save)
        with self._state_lock:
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

    @_serialized_grant_change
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
            write_store = grant.persistent and self._grants_store is not None
        if write_store and self._grants_store is not None:
            # U5: file I/O outside _state_lock.
            try:
                updated_rec = self._grants_store.rotate(
                    grant.grant_id,
                    new_token_hash=new_hash,
                    new_token_masked=new_masked,
                    now=now,
                )
            except GrantAlreadyRevokedError:
                # U16: revoked on disk by someone else; refuse the token here too.
                with self._state_lock:
                    grant.revoked = True
                raise
            if updated_rec is None:
                return None
            if updated_rec.revoked:
                with self._state_lock:
                    grant.revoked = True
                raise ValueError("Cannot rotate a revoked grant")
        with self._state_lock:
            if grant.revoked:
                # A revoke that landed while the file was being written wins (R4/T5).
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

    @_serialized_grant_change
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
        if allowed_tools is not None:
            from .policy import normalize_grant_allowed_tools  # shared with the offline CLI update path

            allowed_tools = list(normalize_grant_allowed_tools(allowed_tools))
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
            write_store = grant.persistent and bool(changes) and self._grants_store is not None
        if write_store and self._grants_store is not None:
            # T5: Update atomically via GrantStore.update_fields (never clobber revoked).
            # U5: file I/O outside _state_lock.
            try:
                updated_rec = self._grants_store.update_fields(
                    grant.grant_id,
                    mode=mode,
                    allowed_tools=allowed_tools,
                    allowed_providers=list(normalized_providers) if normalized_providers is not None else None,
                    policy_rules=[r.to_dict() for r in normalized_rules] if normalized_rules is not None else None,
                    now=now,
                )
            except GrantAlreadyRevokedError:
                # U16: revoked on disk by someone else; refuse the token here too.
                with self._state_lock:
                    grant.revoked = True
                raise
            if updated_rec is None:
                return None
            if updated_rec.revoked:
                with self._state_lock:
                    grant.revoked = True
                raise ValueError("Cannot update a revoked grant")
        with self._state_lock:
            if grant.revoked:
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
        store_error: GrantStoreError | None = None
        with self._state_lock:
            grant = self._find_grant_locked(identifier, now=now)
            if grant is None:
                return None
            # U4: refuse the token in memory first, so a failed file write can never leave it working.
            grant.revoked = True
            real_grant_id = grant.grant_id
            write_store = grant.persistent and self._grants_store is not None
        if write_store and self._grants_store is not None:
            # U5: file I/O outside _state_lock.
            try:
                self._grants_store.revoke(real_grant_id, now=now)
            except GrantStoreError as exc:
                store_error = exc
                with self._state_lock:
                    self._pending_store_revokes.add(real_grant_id)
            else:
                # V10: a revoke is also a grant change: write earlier revokes still waiting.
                self._flush_pending_store_revokes()

        self.close_grant_sse_streams(real_grant_id)

        self._record_audit(
            decision="allowed" if store_error is None else "error",
            method="admin/grant_revoke",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            grant=grant,
            mode=grant.mode,
            auth_method=auth_method,
            reason="revoked grant" if store_error is None else f"revoked grant in memory; saving failed: {store_error}",
        )
        if store_error is not None:
            raise GrantStoreError(
                f"grant {real_grant_id} is revoked in this server, but saving the revoke to the "
                f"grants file failed ({store_error}); it may be valid again after a restart"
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
                # U5: this runs on the request thread; never wait long for the file lock.
                self._grants_store.update_last_seen(grant_id, now, persist_client, lock_timeout=0.1)

    def list_grants(self, *, base_url: str | None = None) -> list[dict[str, Any]]:
        now = time.time()
        # U11: take a cheap snapshot under the lock; build the views (the costly part) outside it.
        with self._state_lock:
            self._prune_expired_grants_locked(now)
            grants = list(self._grants_by_id.values())
            provider_names = list(self._providers)
            index = self._known_tools_index_locked()
            owner_keys: dict[tuple[str, str], str] = {}
            for grant_owner in {g.owner for g in grants}:
                for pname in provider_names:
                    owner_keys[(grant_owner, pname)] = self._provider_owner_key_locked(grant_owner, pname)
        grants.sort(key=lambda g: (g.revoked, -g.created_at))
        known_memo: dict[tuple[str, tuple[str, ...]], list[str]] = {}
        views: list[dict[str, Any]] = []
        for g in grants:
            memo_key = (g.owner, tuple(g.allowed_providers))
            known = known_memo.get(memo_key)
            if known is None:
                known = self._known_tool_names_from_index(
                    g,
                    provider_names,
                    lambda pname, ow=g.owner: owner_keys[(ow, pname)],
                    index,
                )
                known_memo[memo_key] = known
            views.append(g.public_view(now=now, base_url=base_url, known_tools=list(known)))
        return views

    # U21: MCP session ids verify without server memory, so they survive a Bouncer restart.
    # An id is `sess_<nonce>.<mac>`, the MAC a truncated HMAC-SHA256 over a fixed label and the
    # nonce, keyed with the grant's token hash. It verifies for that grant only, and stops
    # verifying when the token is rotated. A request carrying an id that does not verify gets
    # 404 (MCP spec), so the client starts a new session with `initialize`. The grant token stays
    # the access control; a session id grants nothing by itself.
    _MCP_SESSION_MAC_LABEL = b"databeets-bouncer/mcp-session/v1\x00"
    _MCP_SESSION_MAC_BYTES = 18
    _MAX_ENDED_MCP_SESSIONS_PER_GRANT = 256

    @classmethod
    def _mcp_session_mac(cls, token_hash: str, nonce: str) -> str:
        import base64

        digest = hmac.new(
            token_hash.encode("utf-8"),
            cls._MCP_SESSION_MAC_LABEL + nonce.encode("utf-8"),
            hashlib.sha256,
        ).digest()[: cls._MCP_SESSION_MAC_BYTES]
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    def _grant_token_hash(self, grant: Grant) -> str:
        with self._state_lock:
            return grant.token_hash

    def issue_mcp_session_id(self, grant: Grant) -> str:
        nonce = secrets.token_urlsafe(16)
        return f"sess_{nonce}.{self._mcp_session_mac(self._grant_token_hash(grant), nonce)}"

    def _mcp_session_verifies(self, grant: Grant, session_id: str) -> bool:
        if not isinstance(session_id, str) or not session_id.startswith("sess_") or len(session_id) > 128:
            return False
        nonce, sep, mac = session_id[len("sess_") :].rpartition(".")
        if not sep or not nonce or not mac or not mac.isascii():
            return False
        expected = self._mcp_session_mac(self._grant_token_hash(grant), nonce)
        return hmac.compare_digest(mac, expected)

    def mcp_session_known(self, grant: Grant, session_id: str) -> bool:
        if not self._mcp_session_verifies(grant, session_id):
            return False
        with self._state_lock:
            return session_id not in self._mcp_ended_sessions.get(grant.grant_id, {})

    def end_mcp_session(self, grant: Grant, session_id: str) -> bool:
        """End a session (DELETE /mcp). Returns False if the id does not verify for `grant`.

        The ended set lives in memory only: an ended id verifies again after a restart. That is
        harmless, because a session carries no server state; it only names a conversation.
        """
        if not self._mcp_session_verifies(grant, session_id):
            return False
        with self._state_lock:
            ended = self._mcp_ended_sessions.setdefault(grant.grant_id, {})
            ended[session_id] = None
            while len(ended) > self._MAX_ENDED_MCP_SESSIONS_PER_GRANT:
                ended.pop(next(iter(ended)))
        return True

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
        audit_ok = bool(audit_stats.get("healthy", audit_stats.get("write_errors", 0) == 0))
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
                    if cred.step_up_scope is not None and not cred.revoked:
                        status, needs_auth = "needs_scope", True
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
                            "reason": redact_secrets(
                                _step_up_reason(cred.step_up_scope)
                                if status == "needs_scope"
                                else (cred.last_error or ""),
                                secrets_snap,
                            ),
                            "required_scope": cred.step_up_scope or None,
                            "save_pending": cred.save_pending,
                            "save_error": redact_secrets(cred.save_error, secrets_snap) if cred.save_error else None,
                            "discovery_error": safe_disc_err,
                        }
                    )
            grants_load_error = self._grants_load_error

        audit_stats = self._audit_store.stats()
        overall = "ok"
        if any(p["status"] in ("revoked", "missing", "needs_scope") for p in providers_report):
            overall = "needs_auth"
        elif (
            any(
                p["status"] in ("expired", "expiring_soon", "error")
                or p.get("save_pending")
                or p.get("discovery_error")
                for p in providers_report
            )
            or not audit_stats.get("healthy", audit_stats.get("write_errors", 0) == 0)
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
        if any(p["status"] in ("revoked", "missing", "needs_scope") for p in providers_report):
            overall = "needs_auth"
        elif any(
            p["status"] in ("expired", "expiring_soon")
            or p.get("save_pending")
            or p.get("discovery_error")
            for p in providers_report
        ) or not audit_stats.get("healthy", audit_stats.get("write_errors", 0) == 0):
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

    # Account lock (V2/V5). Lock order: the per-provider refresh lock (`_refresh_locks[p]`) first, then the
    # account's cross-process lock (`oauth.cross_process_lock`: its in-process thread lock, then the flock),
    # then `_state_lock` only for short in-memory updates (never store, file or network I/O under it). Every
    # save or delete of an account's credential holds the first two: refresh, pending-save retry, login, set
    # token, provider add with a token, logout, removal, credential reload, a reload's dropped pending saves.
    # Start-up recovery import holds the cross-process lock (nothing else runs yet). Tombstones are bumped
    # only by a change that commits (under the account lock, or by a reload that drops the provider), never
    # before a wait, so a logout or removal that gives up waiting (503) leaves no trace.
    @contextlib.contextmanager
    def _account_lock(
        self,
        provider: str,
        timeout_s: float,
        *,
        store: OAuthTokenStore | None = None,
        account: str | None = None,
        xproc_required: bool = True,
    ) -> Iterator[None]:
        """Hold `provider`'s refresh lock and its account's cross-process lock within one deadline.

        Raises `_AccountLockUnavailable` when the deadline passes (or, with `xproc_required`, when the lock
        file cannot be opened); nothing has been changed by then. Without `xproc_required` a lock file that
        cannot be opened is reported and the in-process lock alone is held.
        """
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        lock = self._get_refresh_lock(provider)
        if not lock.acquire(timeout=max(0.0, float(timeout_s))):
            raise _AccountLockUnavailable(f"timed out after {timeout_s:g} s waiting for the refresh lock of '{provider}'")
        with contextlib.ExitStack() as held:
            held.callback(lock.release)
            lock_file = self._refresh_lock_file(provider, store=store, account=account)
            if lock_file is not None:
                remaining = deadline - time.monotonic()
                try:
                    if remaining <= 0:
                        raise TimeoutError
                    held.enter_context(cross_process_lock(lock_file, timeout_s=remaining))
                except TimeoutError:
                    raise _AccountLockUnavailable(
                        f"timed out after {timeout_s:g} s waiting for the account lock of '{provider}'"
                    ) from None
                except OAuthStoreError as exc:
                    if xproc_required:
                        raise _AccountLockUnavailable(str(exc)) from None
                    self._emit_warning(
                        f"could not open the account lock file of provider={provider} ({exc}); "
                        "holding the in-process lock only"
                    )
            yield

    @contextlib.contextmanager
    def _admin_refresh_lock(self, provider: str, lock: threading.Lock | None = None) -> Iterator[None]:
        """Hold `provider`'s account lock for an admin change, or raise ProviderBusyError after a deadline.

        `lock` is accepted for compatibility; the provider's own refresh lock is always the one taken.
        """
        budget = self._admin_refresh_lock_timeout_s
        with contextlib.ExitStack() as held:
            try:
                held.enter_context(self._account_lock(provider, budget, xproc_required=False))
            except _AccountLockUnavailable:
                raise ProviderBusyError(
                    f"Provider '{provider}' is busy: a token refresh has held its lock for more than {budget:g} s. "
                    "Nothing was changed; try again."
                ) from None
            yield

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
        # U7: short bounded waits (this also runs at shutdown); a busy lock just means "try again later",
        # and at shutdown the record then goes to a recovery file.
        if not lock.acquire(timeout=_SAVE_RETRY_LOCK_TIMEOUT_S):
            return False
        with contextlib.ExitStack() as held:
            held.callback(lock.release)
            lock_file = self._refresh_lock_file(provider)
            if lock_file is not None:
                try:
                    held.enter_context(cross_process_lock(lock_file, timeout_s=_SAVE_RETRY_LOCK_TIMEOUT_S))
                except TimeoutError:
                    return False
                except OAuthStoreError as exc:
                    # V2: as for admin changes and logins: report it and go on under the in-process lock.
                    self._emit_warning(
                        f"could not open the account lock file of provider={provider} ({exc}); "
                        "holding the in-process lock only"
                    )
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
                is_login = cred.pending_login

            newer_sign_in = False
            if is_login:
                # A sign-in made later elsewhere (e.g. `bouncer auth login` while this save waited) wins over
                # this deferred one: bring a later one from a recovery file into the store, then adopt it.
                from .oauth import _recovery_files_for

                rdir_now = self._recovery_dir(provider)
                if any(
                    _signed_in_later(r, record) and _credential_matches_provider(pcfg, r)
                    for r, _s, _p in _recovery_files_for(rdir_now, account, warn=self._emit_warning)
                ):
                    status, _r, _e = import_recovery_file(
                        store, account, recovery_dir=rdir_now,
                        matches=lambda r: _credential_matches_provider(pcfg, r), warn=self._emit_warning,
                    )
                    if status == "failed":
                        return False
                stored_now: OAuthTokenRecord | None = None
                with contextlib.suppress(Exception):
                    stored_now = store.load(account)
                newer_sign_in = (
                    stored_now is not None
                    and _signed_in_later(stored_now, record)
                    and _credential_matches_provider(pcfg, stored_now)
                )

            if is_login and not newer_sign_in:
                # V2: a deferred login is never replaced by the stored record (which may be a refresh of the
                # old login with the same generation): it is saved above everything stored or recovered.
                from dataclasses import replace

                from .oauth import new_login_generation

                gen = new_login_generation(
                    store,
                    account,
                    recovery_dir=self._recovery_dir(provider),
                    min_generation=record.generation,
                    warn=self._emit_warning,
                )
                to_save = replace(record, generation=gen) if gen != record.generation else record
                try:
                    store.save(account, to_save)
                except Exception as exc:  # noqa: BLE001 - retried later
                    err = redact_secrets(str(exc) or type(exc).__name__, self._secrets_snapshot())
                    with self._state_lock:
                        cred = self._credentials.get((owner, provider))
                        if cred is not None and cred.oauth_record is record:
                            cred.save_error = err
                    return False
                with self._state_lock:
                    cred = self._credentials.get((owner, provider))
                    if (
                        cred is not None
                        and cred.oauth_record is record
                        and self._credential_tombstones.get(provider, 0) == expected_tomb
                    ):
                        cred.oauth_record = to_save
                        cred.save_pending = False
                        cred.save_error = None
                        cred.pending_login = False
                with contextlib.suppress(OSError):
                    discard_recovery_files(
                        self._recovery_dir(provider), account, up_to_generation=gen, warn=self._emit_warning
                    )
                return True

            # U9: compare before overwriting: a newer record written by another process (a new login,
            # a CLI refresh) wins over this pending one, which is then dropped from memory in its favour.
            stored: OAuthTokenRecord | None = None
            with contextlib.suppress(Exception):
                stored = store.load(account)
            if (
                stored is not None
                and stored.access_token
                and (newer_sign_in or _record_supersedes(stored, record))
                and _credential_matches_provider(pcfg, stored)
            ):
                with self._state_lock:
                    cred = self._credentials.get((owner, provider))
                    if (
                        cred is not None
                        and cred.oauth_record is record
                        and self._credential_tombstones.get(provider, 0) == expected_tomb
                    ):
                        cred.access_token = stored.access_token
                        cred.refresh_token = stored.refresh_token or ""
                        cred.expires_at = stored.expires_at if stored.expires_at is not None else float("inf")
                        cred.oauth_record = stored
                        cred.revoked = False
                        cred.last_error = None
                        cred.save_pending = False
                        cred.save_error = None
                        cred.pending_login = False
                        self._register_secret_locked(stored.access_token)
                        self._register_secret_locked(stored.refresh_token)
                self._emit_warning(
                    f"kept the newer stored credential for provider={provider} instead of a pending older one"
                )
                return True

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
            # U9: an older recovery file for this account is now superseded by what was saved.
            with contextlib.suppress(OSError):
                discard_recovery_files(
                    self._recovery_dir(provider), account, up_to_generation=record.generation, warn=self._emit_warning
                )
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
        to_recover: list[tuple[str, str, str, OAuthTokenRecord]] = []
        with self._state_lock:
            secrets_snap = frozenset(self._known_secrets | self._active_secrets_locked())
            for (ow, prov), cred in self._credentials.items():
                if cred.save_pending and cred.oauth_record is not None:
                    err = redact_secrets(cred.save_error or "unknown error", secrets_snap)
                    still_pending.append((ow, prov, err))
                    pcfg = self._providers.get(prov)
                    to_recover.append((ow, prov, (pcfg.store_account if pcfg else None) or prov, cred.oauth_record))
        # U9 (G5): the rotated token must survive the exit: write a 0600 recovery file that the next
        # start-up (or the next refresh, server or CLI) imports into the store.
        recovery_notes: list[str] = []
        for ow, prov, account, record in to_recover:
            rdir = self._recovery_dir(prov)
            if rdir is None:
                recovery_notes.append(f"{escape_log_field(prov, max_len=64)}: no recovery folder (token lost)")
                continue
            try:
                to_write = record
                with self._state_lock:
                    cred = self._credentials.get((ow, prov))
                    is_login = cred is not None and cred.pending_login
                    pcfg_now = self._providers.get(prov)
                store_now = (pcfg_now.token_store if pcfg_now else None) or self._token_store
                if is_login and store_now is not None:
                    stored_now: OAuthTokenRecord | None = None
                    with contextlib.suppress(Exception):
                        stored_now = store_now.load(account)
                    if (
                        stored_now is not None
                        and _signed_in_later(stored_now, record)
                        and pcfg_now is not None
                        and _credential_matches_provider(pcfg_now, stored_now)
                    ):
                        # A later sign-in is already stored: this older deferred one must not outrank it.
                        recovery_notes.append(f"{escape_log_field(prov, max_len=64)}: a newer sign-in is stored")
                        continue
                if is_login:
                    # V2: a deferred login must outrank whatever the store holds when it is imported.
                    from dataclasses import replace

                    from .oauth import new_login_generation

                    gen = new_login_generation(
                        store_now,
                        account,
                        recovery_dir=rdir,
                        min_generation=record.generation,
                        warn=self._emit_warning,
                    )
                    to_write = replace(record, generation=gen)
                path = write_recovery_file(account, to_write, recovery_dir=rdir)
                # V2: a logout or removal that committed meanwhile already deleted this account's files;
                # take this one back too, or it would bring the token back at the next start.
                with self._state_lock:
                    cred = self._credentials.get((ow, prov))
                    gone = cred is None or cred.oauth_record is not record or not cred.save_pending
                if gone:
                    with contextlib.suppress(OSError):
                        path.unlink()
                    recovery_notes.append(f"{escape_log_field(prov, max_len=64)}: logged out or saved meanwhile")
                    continue
                recovery_notes.append(f"{escape_log_field(prov, max_len=64)}: wrote recovery file {path}")
            except Exception as exc:  # noqa: BLE001 - reported below
                recovery_notes.append(
                    f"{escape_log_field(prov, max_len=64)}: recovery file failed ({type(exc).__name__})"
                )
        if still_pending:
            summary = ", ".join(
                f"{escape_log_field(prov, max_len=64)} ({escape_log_field(err, max_len=256)})"
                for _, prov, err in still_pending
            )
            with contextlib.suppress(OSError):
                sys.stderr.write(
                    f"[bouncer] warning: {len(still_pending)} rotated credential(s) could not be "
                    f"persisted before shutdown: {summary}; " + "; ".join(recovery_notes) + "\n"
                )
                sys.stderr.flush()
        return len(still_pending)

    def _current_access_token(self, owner: str, provider: str, *, target_url: str | None = None) -> str:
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
            # U1: never send a credential to an address it was not registered for.
            if not self._credential_bound_to(pcfg, cred) or (
                target_url is not None
                and _normalize_url_binding(target_url) != _normalize_url_binding(pcfg.mcp_url)
            ):
                raise NeedsAuthError(
                    provider,
                    pcfg.reauth_url,
                    f"Stored credential for '{provider}' is bound to a different address; sign in again.",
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
        if old_key in self._provider_tools:
            # U17: move, not copy; the old key belongs to a token that no longer exists, and
            # keeping it grew the cache with every token refresh.
            old_tools = self._provider_tools.pop(old_key)
            old_ts = self._last_discovered_at.pop(old_key, None)
            if new_key not in self._provider_tools:
                self._provider_tools[new_key] = old_tools
                if old_ts is not None:
                    self._last_discovered_at[new_key] = old_ts
            for per_key in (
                self._discovery_errors,
                self._discovery_needs_auth,
                self._discovery_failures,
                self._discovery_backoff_until,
            ):
                per_key.pop(old_key, None)
            old_lock = self._discovery_locks.get(old_key)
            if old_lock is not None and not old_lock.locked():
                self._discovery_locks.pop(old_key, None)
            self._rebuild_tool_cache_locked()

    def _single_flight_refresh(
        self, owner: str, provider: str, failed_token: str, *, target_url: str | None = None
    ) -> str:
        """Single-flight OAuth 2.1 refresh under per-provider + cross-process locks, generation, and tombstones (T6/T13/T29)."""
        lock = self._get_refresh_lock(provider)
        # U7: the per-provider lock has a deadline too; a timed-out wait fails this call only.
        if not lock.acquire(timeout=self._refresh_lock_timeout_s):
            raise UpstreamError(provider, None, f"Timed out waiting for the refresh of '{provider}' in progress.")
        with contextlib.ExitStack() as held:
            held.callback(lock.release)
            lock_file = self._refresh_lock_file(provider)
            xproc_cm = (
                cross_process_lock(lock_file, timeout_s=self._refresh_lock_timeout_s)
                if lock_file is not None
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
                        if not self._credential_bound_to(pcfg, cred) or (
                            target_url is not None
                            and _normalize_url_binding(target_url) != _normalize_url_binding(pcfg.mcp_url)
                        ):
                            # U1: never refresh (or return) a credential bound to another address.
                            raise NeedsAuthError(
                                provider,
                                pcfg.reauth_url,
                                f"Stored credential for '{provider}' is bound to a different address; sign in again.",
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

                    # U9 (G5): first bring a recovery file's newer token into the store; never spend a stale one.
                    if store is not None and not save_pending:
                        rec_status, _rec, rec_err = import_recovery_file(
                            store,
                            account,
                            recovery_dir=self._recovery_dir(provider),
                            matches=lambda r: _credential_matches_provider(pcfg, r),  # V2
                            warn=self._emit_warning,
                        )
                        if rec_status == "failed":
                            raise UpstreamError(
                                provider,
                                None,
                                f"A recovery file holds a newer token for '{provider}' that could not be saved "
                                f"({rec_err}); refusing to spend the stored refresh token.",
                            )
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
                                    cred.pending_login = False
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
            cred = self._credentials.get((ow, provider))
            if cred is None:
                # V5: a logout or removal committed right after the refresh (it revoked the rotated token).
                raise NeedsAuthError(
                    provider, pcfg.reauth_url, f"Credential for '{provider}' was logged out or removed.", hint=hint
                )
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

        token = self._current_access_token(owner, provider, target_url=pcfg.mcp_url)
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
                    owner, provider, failed_token=failed, target_url=pcfg.mcp_url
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
        except UpstreamInsufficientScopeError as exc:
            if pcfg.auth_mode != "oauth":
                raise UpstreamError(provider, exc.status, exc.detail) from exc
            # U20 (C11): record "needs sign-in with scope X"; no retry, no browser. Only the validated scope
            # string comes from the challenge; the sign-in still goes to the provider's own discovered server.
            with self._state_lock:
                cred = self._credentials.get((owner, provider))
                if cred is not None:
                    cred.step_up_scope = exc.scope or ""
            raise StepUpRequiredError(
                provider,
                pcfg.reauth_url,
                f"{exc.detail} The owner must sign in to '{provider}' again with more scope"
                + (f" ({exc.scope})." if exc.scope else "."),
                hint=f"bouncer auth login {provider}",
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
            if len(make_exposed_name(pname, raw_name)) > _MAX_TOOL_NAME_LEN:
                # U21: the prefixed name clients see must stay within the 128-character limit.
                warnings.append(
                    f"dropped tool {escape_log_field(raw_name, max_len=64)}: exposed name "
                    f"'{pname}__…' exceeds {_MAX_TOOL_NAME_LEN} characters"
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

            try:
                _, defs, needs_auth_item, err_detail = self._fetch_provider_tools(owner, pname)
            except Exception as exc:  # noqa: BLE001
                # A bug inside Bouncer while handling tools/list is a failed discovery like any
                # other: it gets the same back-off, so a tool whose discovery crashes cannot make
                # every call send another tools/list upstream.
                defs, needs_auth_item = None, None
                err_detail = f"tools/list could not be processed (internal error: {type(exc).__name__})"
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

    class _DiscoveryBudgetGate:
        """U17: a discovery started inside a tools/list budget notifies only if it ends after it.

        Ending inside the budget means its tools are already in that tools/list reply, so a
        `list_changed` would be spurious.
        """

        def __init__(self) -> None:
            self._lock = threading.Lock()
            self._caller_waiting = True

        def should_notify(self) -> bool:
            with self._lock:
                return not self._caller_waiting

        def close(self) -> None:
            with self._lock:
                self._caller_waiting = False

    def _run_background_discovery(
        self,
        owner: str,
        owner_key: str,
        pname: str,
        *,
        force: bool,
        wait_started_at: float,
        notify_on_complete: bool = True,
        budget_gate: _DiscoveryBudgetGate | None = None,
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
            if updated and (budget_gate.should_notify() if budget_gate is not None else notify_on_complete):
                self.notify_tools_list_changed(provider=pname)

    @staticmethod
    def _allowlist_may_cover_provider(pname: str, allowed_tools: Sequence[str]) -> bool:
        """U12: conservatively, can any pattern in `allowed_tools` match a `<pname>__...` tool?"""
        prefix = f"{pname}__".lower()
        for pattern in allowed_tools:
            pat = str(pattern).strip().lower()
            cut = min((i for i in (pat.find("*"), pat.find("?"), pat.find("[")) if i >= 0), default=-1)
            if cut < 0:
                if pat.startswith(prefix):
                    return True
                continue
            literal = pat[:cut]
            if prefix.startswith(literal) or literal.startswith(prefix):
                return True
        return False

    def _discover_tools(
        self,
        owner: str,
        *,
        allowed_providers: Sequence[str] | None = None,
        force: bool = False,
        budget_s: float | None = None,
        allowed_tools: Sequence[str] | None = None,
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
            if allowed_tools is not None:
                # U12: never start (or restart for another owner) a stdio child the grant cannot use.
                provider_names = [
                    pname
                    for pname in provider_names
                    if self._providers[pname].transport != "stdio"
                    or self._allowlist_may_cover_provider(pname, allowed_tools)
                ]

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
                budget_gate = BouncerCore._DiscoveryBudgetGate()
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
                                budget_gate=budget_gate,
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
                    # From here on a discovery that ends must announce itself with list_changed.
                    budget_gate.close()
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
            allowed_tools=allowed_tools,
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

    def _refresh_stale_cached_tool(
        self, owner: str, cached: CachedTool, *, verified_since: float | None = None
    ) -> tuple[CachedTool | None, str | None]:
        """U17/V4: return `(definition, unverified_reason)` for `cached`, refreshing it if past the TTL.

        The definition is None when a successful refresh shows the tool is gone. When the
        classification is past its lifetime and cannot be re-verified now (tools/list error,
        timeout, needs-auth, back-off, provider gone), the cached definition is returned with a
        reason string: the caller must then treat the tool as a write, never trust its expired
        read-only label. The back-off is respected (no extra tools/list), so a broken tools/list
        costs at most one attempt per back-off step per provider and owner.
        """
        pname = cached.provider
        with self._state_lock:
            ok_key = self._provider_owner_key_locked(owner, pname)
            last_ts = self._last_discovered_at.get((ok_key, pname))
        now = time.time()
        if last_ts is not None and self._tool_cache_ttl_s > 0.0 and (now - last_ts) < self._tool_cache_ttl_s:
            return cached, None
        if last_ts is not None and verified_since is not None and last_ts >= verified_since:
            return cached, None  # refreshed by this call's own miss-path discovery
        crashed = False
        try:
            self._discover_single_provider(owner, ok_key, pname, force=True, wait_started_at=now)
        except Exception:
            crashed = True
        with self._state_lock:
            cur_key = self._provider_owner_key_locked(owner, pname)
            new_ts = self._last_discovered_at.get((cur_key, pname))
            if new_ts is not None and new_ts >= now:
                return self._tool_cache.get((cur_key, pname, cached.upstream_name)), None
            # The attempt's state is kept under the key it started with; the key changes when the
            # attempt itself drops the credential (a 401), so look under both.
            keys = [(cur_key, pname), (ok_key, pname)]
            errs = [self._discovery_errors[k] for k in keys if k in self._discovery_errors]
            if crashed:
                why = "the refresh failed inside Bouncer"
            elif any(k in self._discovery_needs_auth for k in keys):
                why = "the provider needs re-authentication"
            elif any(time.monotonic() < self._discovery_backoff_until.get(k, 0.0) for k in keys):
                why = (f"tools/list failed: {errs[0]}" if errs else "tools/list failed") + "; it is retried after a back-off"
            elif pname not in self._providers:
                why = "the provider is no longer configured"
            else:
                why = "tools/list did not answer"
        return cached, why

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
        unverified_why: str | None = None
        verified_since: float | None = None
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

            verified_since = time.time()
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
        # U17: a cached definition older than the TTL is refreshed (bounded by the upstream
        # timeout, single-flight, backoff respected) before it is classified, so a tool the
        # upstream re-labelled as destructive is not forwarded under its old class.
        # V4: this also covers a definition found only after the miss-path discovery (owner
        # key moved meanwhile) when that discovery did not succeed: it is not trusted either.
        refreshed, unverified_why = self._refresh_stale_cached_tool(
            grant.owner, cached, verified_since=verified_since
        )
        if refreshed is None:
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
                reason=msg + " (removed upstream)",
            )
            return jsonrpc_error(req_id, ERR_INVALID_PARAMS, msg)
        cached = refreshed

        # 3. Re-classify raw_tool_def against current ProviderPolicy so live reloads apply immediately (R21).
        with self._state_lock:
            current_pcfg = self._providers.get(cached.provider)
            if current_pcfg is not None and cached.raw_tool_def:
                current_policy = self._provider_policy_locked(current_pcfg)
                is_read_only, _ = classify_tool(cached.raw_tool_def, current_policy)
            else:
                is_read_only = cached.is_read_only
        # V4: an expired read-only label that could not be re-verified is not trusted: the call
        # is a write for every read/write decision (readonly refuses, shadow intercepts, policy
        # rules see a write); live is unaffected. The note tells the owner why.
        stale_note = ""
        if unverified_why is not None and is_read_only:
            is_read_only = False
            stale_note = (
                f"treated as a write because its read-only classification could not be refreshed ({unverified_why})"
            )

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
        if stale_note and policy_decision in ("deny", "shadow"):
            policy_reason = redact_secrets(f"{policy_reason}; {stale_note}", self._secrets_snapshot())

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
            if stale_note:
                receipt_text += f"\nNote: '{tool_name}' was {stale_note}."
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
                f"needs-auth: {exc.detail} The call was not retried; ask the owner to run `{exc.hint}`."
                if isinstance(exc, StepUpRequiredError)
                else f"needs-auth: provider '{exc.provider}' requires re-authentication at {exc.login_url}"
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


_DEFAULT_MAX_INFLIGHT_PER_GRANT = 8
_ERR_TOO_MANY_INFLIGHT = -32000  # JSON-RPC implementation-defined server error (U6)


class _PerGrantInflightLimiter:
    """Counts `POST /mcp` requests in flight per grant so one grant cannot hold the whole worker pool (U6)."""

    def __init__(self, limit: int) -> None:
        self.limit = max(1, int(limit))
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {}

    def try_acquire(self, key: str) -> bool:
        with self._lock:
            current = self._counts.get(key, 0)
            if current >= self.limit:
                return False
            self._counts[key] = current + 1
            return True

    def release(self, key: str) -> None:
        with self._lock:
            current = self._counts.get(key, 0)
            if current <= 1:
                self._counts.pop(key, None)
            else:
                self._counts[key] = current - 1

    def in_flight(self, key: str) -> int:
        with self._lock:
            return self._counts.get(key, 0)


# V1: discarding an unread body after an early reply costs a worker at most this much wall-clock time, and at
# most this many workers wait on it at once (one semaphore shared by the TCP server and the Unix socket).
_DRAIN_BUDGET_S = 0.25
_MAX_CONCURRENT_DRAINS = 4
# V1: `POST /admin/session/exchange` reads its body before any authentication; keep that read short.
_EXCHANGE_MAX_BODY_BYTES = 4096
_EXCHANGE_BODY_DEADLINE_S = 2.0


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
        self._body_read_started = False
        self._drain_pending = False
        self._grant_slot: str | None = None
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
                    b"X-Content-Type-Options: nosniff\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                self.wfile.flush()
        finally:
            # U6: release the per-grant slot on every exit path (errors, client disconnects).
            slot = self._grant_slot
            if slot is not None:
                self._grant_slot = None
                limiter = getattr(self.server, "_grant_inflight", None)
                if limiter is not None:
                    limiter.release(slot)
            # U14/V1: an early reply left a declared body unread; drop it now that the reply is sent (bounded).
            if self._drain_pending:
                with contextlib.suppress(Exception):
                    self._drain_unread_body()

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
            self._body_read_started = True  # U14: framing is broken; do not drain a "body".
            self._send_json(400, {"error": "malformed header name"})
            return False
        if ok and self.headers:
            for raw_name in self.headers.keys():
                if _RFC9110_HEADER_NAME_RE.fullmatch(raw_name.encode("latin-1", "replace")) is None:
                    self.close_connection = True
                    self._send_json(400, {"error": "malformed header name"})
                    return False
            if len(self.headers.get_all("Host") or []) > 1:
                # U16: with two Host headers the first would decide every Host check; refuse the request.
                self.close_connection = True
                self._send_json(400, {"error": "multiple Host headers"})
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

    def _mark_unread_body(self) -> None:
        """Before an early reply: close after it, and discard the unread declared body once it is sent (U14/V1)."""
        if not self._has_unread_body():
            return
        self.close_connection = True
        if getattr(self, "_body_read_started", False):
            return
        self._drain_pending = True

    def _drain_unread_body(self) -> None:
        """Discard an unread declared body after an early reply has been sent, then let the connection close.

        U14: closing with the body still arriving makes the peer's body write fail with a broken pipe (or a
        reset) in place of the JSON error, so the body is read and dropped first. V1: this runs after the
        reply (the client has its answer at once and no wait can delay it), the write side is shut so the
        client sees the end of the reply, and the wait is bounded: at most `_DRAIN_BUDGET_S` of wall-clock
        time in total, independent of the body deadline, and at most `_MAX_CONCURRENT_DRAINS` workers
        waiting at once across both listeners. Without a free slot only bytes that have already arrived are
        dropped, with no wait. Skipped when the framing is ambiguous, the body is over `MAX_BODY_BYTES`,
        or a body read was already attempted.
        """
        if not getattr(self, "_drain_pending", False):
            return
        self._drain_pending = False
        if getattr(self, "_socket_handed_off", False) or not self._has_unread_body():
            return
        if getattr(self, "_body_read_started", False):
            return
        self._body_read_started = True
        if self.headers.get_all("Transfer-Encoding") or len(self.headers.get_all("Content-Length") or []) != 1:
            return
        cleaned = (self.headers.get("Content-Length") or "").strip(" \t")
        if _STRICT_CONTENT_LENGTH_RE.fullmatch(cleaned) is None or len(cleaned) > 20:
            return
        remaining = int(cleaned)
        if remaining > MAX_BODY_BYTES:
            return
        conn = self.connection
        if not isinstance(conn, ssl.SSLSocket):
            # Half-close: the client reads the whole reply and its end now. (SSLSocket.shutdown would drop
            # the TLS state, so a TLS client gets the end of the reply when the connection closes.)
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_WR)
        slots = getattr(self.server, "_drain_slots", None)
        if slots is None or not slots.acquire(blocking=False):
            # No slot: drop what is already in the socket buffer without waiting, then close.
            with contextlib.suppress(OSError, ValueError):
                conn.settimeout(0.0)
                while remaining > 0:
                    chunk = conn.recv(min(remaining, 65536))
                    if not chunk:
                        return
                    remaining -= len(chunk)
            return
        try:
            # One monotonic deadline across every read (bytes already buffered are returned without a wait).
            self._deadline_io.begin_body_read(timeout_s=_DRAIN_BUDGET_S)
            try:
                while remaining > 0:
                    chunk = self.rfile.read1(min(remaining, 65536))
                    if not chunk:
                        return
                    remaining -= len(chunk)
            except (_BodyReadTimeoutError, OSError, ValueError):
                return
            finally:
                self._deadline_io.end_body_read()
        finally:
            slots.release()
        self._body_consumed = True

    def _send_json(
        self,
        status: int,
        body: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
        *,
        preserve_keys: frozenset[str] = frozenset(),
        already_redacted: bool = False,
    ) -> None:
        self._mark_unread_body()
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
        self.send_header("X-Content-Type-Options", "nosniff")  # U21
        if self.close_connection:
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _send_grant_store_error(self, exc: Exception, extra: dict[str, Any] | None = None) -> None:
        """A JSON 500 for a grants-file error: the reply names the file only, the server log keeps the full path."""
        msg = str(exc)
        store = self.server.core._grants_store
        if store is not None:
            full = str(store.path)
            if full in msg:
                self.server.core._emit_warning(f"grant store error: {msg}")
                msg = msg.replace(full, store.path.name)
        self._send_json(500, {"error": f"grant store error: {msg}", **(extra or {})})

    def _send_empty(self, status: int, extra_headers: dict[str, str] | None = None) -> None:
        self._mark_unread_body()
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.close_connection:
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()

    def _send_redirect(self, location: str, extra_headers: dict[str, str] | None = None) -> None:
        self._mark_unread_body()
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
        self._mark_unread_body()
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

    def _read_json_body(
        self, *, allow_empty: bool = False, max_bytes: int = MAX_BODY_BYTES, timeout_s: float | None = None
    ) -> tuple[bool, dict[str, Any] | None]:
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
        if length < 0 or length > min(max_bytes, MAX_BODY_BYTES):
            self.close_connection = True
            self._send_json(413, {"error": "payload too large"})
            return False, None
        if length:
            self._body_read_started = True  # U14: never re-drain after a failed or partial body read.
            # T15: Enforce a single monotonic wall-clock deadline across the entire body read.
            body_timeout = float(getattr(self.server, "body_timeout_s", self._body_timeout_s))
            if timeout_s is not None:
                body_timeout = min(body_timeout, timeout_s)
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
        if self.server.core.ui_session_was_evicted(token):
            self._send_json(
                401,
                {
                    "error": f"session replaced: more than {_MAX_ADMIN_SESSIONS} sessions were opened and this was the oldest",
                    "reason": "session_evicted",
                },
                {"WWW-Authenticate": 'Bearer realm="admin"'},
            )
            return None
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

        if not self._mcp_session_ok(grant, None):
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
        self.send_header("X-Content-Type-Options", "nosniff")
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
            except GrantStoreError as exc:
                self._send_grant_store_error(exc)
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
        is_mcp, url_token = _parse_mcp_route(path)
        if is_mcp:
            if not self._require_same_origin_if_present():
                return
            if not self._validate_mcp_protocol_header():
                return
            # U21: ending a session needs a valid grant token, like every other /mcp method.
            token = url_token if url_token is not None else extract_bearer_token(self.headers.get("Authorization"))
            grant, reason = self.server.core.authenticate_grant(token)
            if grant is None:
                self.close_connection = True
                self.server.core._record_audit(decision="denied", method="mcp/delete", latency_ms=0.0, reason=reason)
                self._send_json(
                    401,
                    jsonrpc_error(None, ERR_UNAUTHORIZED, f"Unauthorized: {reason}"),
                    {"WWW-Authenticate": 'Bearer realm="databeets-bouncer", error="invalid_token"'},
                )
                return
            session_id = (self.headers.get("Mcp-Session-Id") or "").strip()
            if session_id and not self.server.core.end_mcp_session(grant, session_id):
                self._send_json(404, jsonrpc_error(None, ERR_INVALID_REQUEST, "Unknown or expired Mcp-Session-Id"))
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
            except GrantStoreError as exc:
                self._send_grant_store_error(exc, {"revoked_in_memory": True})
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
            try:
                removed = self.server.core.remove_provider(
                    provider,
                    delete_credentials=True,
                    auth_method=auth_method,
                )
            except ProviderBusyError as exc:
                self._send_json(503, {"error": str(exc)}, {"Retry-After": "5"})
                return
            except ValueError as exc:
                # U14: a refused bouncer.toml answers 400 instead of escaping the handler with no response.
                self._send_json(400, {"error": str(exc)})
                return
            if removed:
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
            # V1 (neighbouring route): the only body read before authentication; the body is a short JSON
            # object sent at once by the Web UI, so cap its size and wait (a trickled body held a worker 10 s).
            ok, body = self._read_json_body(
                max_bytes=_EXCHANGE_MAX_BODY_BYTES, timeout_s=_EXCHANGE_BODY_DEADLINE_S
            )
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
                # Codes first: a code exchanged after this point fails, one exchanged before it is revoked below.
                cancelled_codes = self.server.core.cancel_pending_login_codes()
                revoked_count = self.server.core.revoke_all_admin_sessions()
                self.server.core._record_audit(
                    decision="allowed",
                    method="admin/logout",
                    latency_ms=0.0,
                    auth_method=auth_method,
                    reason=f"revoked all UI sessions (count={revoked_count}, login codes cancelled={cancelled_codes})",
                )
                self._send_json(
                    200,
                    {
                        "logged_out": True,
                        "session_revoked": revoked_count > 0,
                        "revoked_count": revoked_count,
                        "login_codes_cancelled": cancelled_codes,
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
            except GrantStoreError as exc:
                self._send_grant_store_error(exc)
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
            except GrantStoreError as exc:
                self._send_grant_store_error(exc)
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
            except ProviderBusyError as exc:
                self._send_json(503, {"error": str(exc)}, {"Retry-After": "5"})
                return
            except (OAuthStoreError, OSError) as exc:
                # V6: before the OAuthError clause, which would otherwise catch OAuthStoreError (a subclass).
                # add_provider rolled back; the full error (with paths) goes to the server log only.
                self.server.core._emit_warning(f"provider add failed and was rolled back: {exc}")
                self._send_json(
                    500,
                    {"error": f"could not save the provider ({type(exc).__name__}); nothing was added, see the server log"},
                )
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
            except ProviderBusyError as exc:
                self._send_json(503, {"error": str(exc)}, {"Retry-After": "5"})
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
            except ProviderBusyError as exc:
                self._send_json(503, {"error": str(exc)}, {"Retry-After": "5"})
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

    def _mcp_session_ok(self, grant: Grant, req_id: Any) -> bool:
        """U21: a request carrying an `Mcp-Session-Id` Bouncer did not issue gets 404 (MCP spec)."""
        session_id = (self.headers.get("Mcp-Session-Id") or "").strip()
        if not session_id or self.server.core.mcp_session_known(grant, session_id):
            return True
        self._send_json(
            404,
            jsonrpc_error(
                req_id,
                ERR_INVALID_REQUEST,
                "Unknown or expired Mcp-Session-Id; send initialize without it to start a new session",
            ),
        )
        return False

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

        # U6: cap this grant's calls in flight before reading the body; released in handle_one_request.
        limiter = getattr(self.server, "_grant_inflight", None)
        if limiter is not None:
            if not limiter.try_acquire(grant.grant_id):
                self.close_connection = True
                self._send_json(
                    429,
                    jsonrpc_error(
                        None,
                        _ERR_TOO_MANY_INFLIGHT,
                        f"Too many concurrent requests for this grant (limit {limiter.limit}); retry shortly",
                    ),
                    {"Retry-After": "1"},
                )
                # Audited after the reply is sent (no I/O before it, none under the limiter's lock); the
                # per-grant rate limit for non-allowed decisions turns a flood into counted summary lines.
                try:
                    self.server.core._record_audit(
                        decision="denied",
                        method="mcp (refused before the body was read)",
                        latency_ms=0.0,
                        grant=grant,
                        reason=f"too many calls in flight for this grant (limit {limiter.limit})",
                    )
                except Exception:  # noqa: BLE001 - the refusal has been answered; never fail on the audit
                    pass
                return
            self._grant_slot = grant.grant_id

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

        if method != "initialize" and not self._mcp_session_ok(grant, req_id if has_id else None):
            return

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
                mcp_session_id = self.server.core.issue_mcp_session_id(grant)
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
                # U21: every provider's tools go out in one reply and Bouncer never sends `nextCursor`,
                # so no cursor a client can send is valid. Absent, null and "" mean "from the start".
                cursor = params.get("cursor") if isinstance(params, dict) else None
                if cursor is not None and cursor != "":
                    self._send_json(
                        200,
                        jsonrpc_error(
                            req_id,
                            ERR_INVALID_PARAMS,
                            "Invalid params: unknown cursor. Bouncer returns all tools in one tools/list "
                            "reply and never issues a nextCursor; call tools/list without a cursor.",
                        ),
                    )
                    return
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


def _check_unix_socket_ancestors(directory: Path) -> None:
    """Refuse a socket folder reached through a symlink or a folder others can write to (U16).

    Walks the lexical path from the socket folder's parent upwards. Every component must be a real folder
    (not a symlink), owned by the current user or root, and not group- or world-writable (root-owned sticky
    folders such as `/private/tmp` are allowed). The walk ends at the user's home folder, which is checked
    through its own symlink if it has one, or, outside the home folder, at the first root-owned component
    (system folders such as `/tmp`, `/var` or `/private/tmp`). The socket folder itself is checked by the caller.
    """
    euid = os.geteuid()
    if ".." in Path(os.fspath(directory)).parts:
        # V8: `abspath` collapses `link/..` lexically while the kernel follows the link first, so the walk
        # below would check folders the kernel never uses. Refuse such paths instead of resolving them.
        raise OSError(f"Refusing Unix socket path with a '..' component: {os.fspath(directory)}")
    absdir = Path(os.path.abspath(os.fspath(directory)))
    home = Path(os.path.abspath(os.path.expanduser("~")))
    for comp in absdir.parents:
        if comp == home:
            st = os.stat(comp)
            if st.st_uid not in (euid, 0) or (stat.S_IMODE(st.st_mode) & 0o022) != 0:
                raise OSError(
                    f"Refusing Unix socket below home folder {comp}: owned by uid {st.st_uid} with mode "
                    f"{oct(stat.S_IMODE(st.st_mode))} (must be yours and not group- or world-writable)"
                )
            return
        st = os.lstat(comp)
        if st.st_uid == 0 and home not in comp.parents:
            # Root-owned system folder outside the home folder (e.g. /tmp -> /private/tmp): trusted, stop here.
            return
        if stat.S_ISLNK(st.st_mode):
            raise OSError(f"Refusing Unix socket path through symlinked folder: {comp}")
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"Unix socket path component is not a directory: {comp}")
        if st.st_uid not in (euid, 0):
            raise OSError(f"Refusing Unix socket path through folder {comp} owned by uid {st.st_uid}")
        mode = stat.S_IMODE(st.st_mode)
        if (mode & 0o022) != 0 and not (st.st_uid == 0 and (st.st_mode & stat.S_ISVTX)):
            raise OSError(
                f"Refusing Unix socket path through group- or world-writable folder {comp} (mode {oct(mode)})"
            )


def _ensure_private_dir(path: Path) -> None:
    """Create `path` with `0o700`, validate ownership/no-symlink via `lstat`, and tighten to `0o700` (T3)."""
    _check_unix_socket_ancestors(path)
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


_SOCKET_LOCK_TIMEOUT_S = 1.0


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
        grant_inflight: _PerGrantInflightLimiter | None = None,
        drain_slots: threading.BoundedSemaphore | None = None,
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
        # U6: shared with the TCP server so a grant's limit covers both listeners.
        self._grant_inflight = grant_inflight or _PerGrantInflightLimiter(_DEFAULT_MAX_INFLIGHT_PER_GRANT)
        # V1: shared with the TCP server so at most `_MAX_CONCURRENT_DRAINS` workers drain across both.
        self._drain_slots = drain_slots or threading.BoundedSemaphore(_MAX_CONCURRENT_DRAINS)
        self._shutting_down = threading.Event()
        self._started = False
        self._start_lock = threading.Lock()
        self._closed = False
        self._bound_socket_identity: tuple[int, int] | None = None

        self._socket_lock_fd: int | None = None

        _ensure_private_dir(self.socket_path.parent)
        self._acquire_socket_lock()
        try:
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
        except BaseException:
            self._release_socket_lock()
            raise

    def _acquire_socket_lock(self) -> None:
        """Own the socket path through an `flock`ed `<socket>.lock` beside it, with a deadline (U16).

        A live Bouncer keeps the lock until it closes, even while its listener is not accepting, so a second
        instance refuses instead of unlinking a socket that only looks stale. The kernel drops the lock when
        the owning process dies, so a crash never leaves the path blocked.
        """
        import fcntl

        lock_path = Path(f"{self.socket_path}.lock")
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(lock_path, flags, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                raise OSError(f"Refusing Unix socket lock file {lock_path}: not a regular file owned by you")
            deadline = time.monotonic() + _SOCKET_LOCK_TIMEOUT_S
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise OSError(
                            f"Unix admin socket {self.socket_path} is owned by another running Bouncer "
                            f"(lock {lock_path} is held)"
                        ) from None
                    time.sleep(0.05)
        except BaseException:
            os.close(fd)
            raise
        self._socket_lock_fd = fd

    def _release_socket_lock(self) -> None:
        fd = self._socket_lock_fd
        self._socket_lock_fd = None
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)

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
                b"X-Content-Type-Options: nosniff\r\n"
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
        self._release_socket_lock()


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
        max_inflight_per_grant: int = _DEFAULT_MAX_INFLIGHT_PER_GRANT,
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
        # U6: per-grant cap on POST /mcp calls in flight (checked before the body is read).
        self._grant_inflight = _PerGrantInflightLimiter(max_inflight_per_grant)
        self._drain_slots = threading.BoundedSemaphore(_MAX_CONCURRENT_DRAINS)  # V1: shared with the Unix socket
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
                    grant_inflight=self._grant_inflight,
                    drain_slots=self._drain_slots,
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
            if isinstance(request, ssl.SSLSocket):
                # V1 (neighbouring route): writing to a TLS socket here would run the handshake on the accept
                # thread with no timeout, so one silent client would stop the listener. Close instead.
                self.shutdown_request(request)
                return
            body = b'{"error":"server overloaded"}'
            resp = (
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json\r\n"
                b"Cache-Control: no-store\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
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
