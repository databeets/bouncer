"""Pure-stdlib OAuth 2.1 + PKCE + RFC 7591 DCR + Keychain/File token store.

Zero external dependencies (Python 3.11+ stdlib only):
- RFC 9728 Protected Resource Metadata discovery (+ WWW-Authenticate parsing)
- RFC 8414 / OIDC Authorization Server Metadata discovery
- RFC 7591 Dynamic Client Registration (public PKCE client by default)
- RFC 7636 PKCE (S256) + shared start/complete flow primitives for CLI and Web UI
- RFC 8707 `resource` parameter propagation when advertised
- macOS Keychain storage via `/usr/bin/security -i` stdin-only writes (`b64:`)
- Private `0o600` JSON file fallback on Linux / `--token-store file`
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import errno
import hashlib
import hmac
import html
import http.client
import io
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import parse_qs, parse_qsl, quote, urlencode, urlsplit, urlunsplit

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from . import __version__  # U23: one source for the version
from .config import (
    is_loopback_url,
    resolve_and_validate_host,
    validate_discovered_url,
    validate_keychain_service,
    validate_mcp_url,
)

_is_loopback_url = is_loopback_url

DEFAULT_KEYCHAIN_SERVICE = "databeets.bouncer"
DEFAULT_USER_AGENT = f"databeets-bouncer/{__version__}"


def default_token_file() -> Path:
    """Resolve the default 0600 file token store path honoring XDG_CONFIG_HOME."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "databeets" / "bouncer-tokens.json"
    return Path.home() / ".config" / "databeets" / "bouncer-tokens.json"


DEFAULT_TOKEN_FILE = default_token_file()

_MAX_HTTP_BYTES = 2 * 1024 * 1024
_KEYCHAIN_SAFE_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_KEYCHAIN_PATH_SAFE_RE = re.compile(r"^[^\s\x00-\x1f\x7f\"']+$")
_KEYCHAIN_CHUNK_SIZE = 2048
MAX_KEYCHAIN_CHUNKS = 256
_KEYCHAIN_CHUNK_PREFIX = "chunked:v1:"
_KEYCHAIN_CHUNK_V2_PREFIX = "chunked:v2:"
_KEYCHAIN_VER_RE = re.compile(r"^[0-9a-f]{1,32}$")
_KEYCHAIN_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_KEYCHAIN_B64_TOKEN_RE = re.compile(r"(?:raw)?b64:[A-Za-z0-9_+/=-]{8,}")
_TCHAR_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]$")
_TERMINAL_REFRESH_ERROR_CODES = frozenset(
    {
        "invalid_grant",
        "invalid_token",
        "invalid_client",
        "unauthorized_client",
        "access_denied",
    }
)


class OAuthError(RuntimeError):
    """Base error for OAuth discovery, DCR, login, refresh, or storage failures."""


class OAuthDiscoveryError(OAuthError):
    """Raised when RFC 9728 / RFC 8414 / OIDC metadata discovery fails."""


class OAuthStoreError(OAuthError):
    """Raised when reading, writing, or deleting stored tokens fails."""


class OAuthStoreSaveError(OAuthStoreError):
    """Raised when newly issued/rotated tokens could not be persisted to the store.

    Carries `.record` so callers can retain freshly issued credentials in memory
    and retry saving instead of dropping rotated tokens.
    """

    def __init__(self, message: str, *, record: OAuthTokenRecord) -> None:
        super().__init__(message)
        self.record = record


class OAuthLoginRequiredError(OAuthError):
    """Raised when no usable token exists or refresh failed unrecoverably."""


def default_ssl_context() -> ssl.SSLContext:
    """Return a default verified TLS SSLContext."""
    return ssl.create_default_context()


def _b64_alignment_variants(secret: str) -> list[str]:
    """Return all 3 byte-alignment base64 core substrings (urlsafe & standard) of `secret`."""
    raw = secret.encode("utf-8")
    if not raw:
        return []
    variants: list[str] = []
    for encoder in (base64.urlsafe_b64encode, base64.b64encode):
        for pad_len in (0, 1, 2):
            padded = (b"\x00" * pad_len) + raw
            encoded = encoder(padded).decode("ascii").rstrip("=")
            start = (0, 2, 3)[pad_len]
            rem = len(padded) % 3
            end = len(encoded) - 1 if rem != 0 else len(encoded)
            if end > start:
                core = encoded[start:end]
                if len(core) >= 8:
                    variants.append(core)
            if pad_len == 0 and len(encoded) >= 8:
                variants.append(encoded)
    return variants


def _scrub_secret_slices(
    text: str,
    sensitive_blobs: Iterable[str],
    *,
    min_slice: int = 8,
) -> str:
    """Replace any substring in `text` (len >= min_slice) appearing in `sensitive_blobs`."""
    if len(text) < min_slice:
        return text
    grams: set[str] = set()
    for blob in sensitive_blobs:
        if not blob or len(blob) < min_slice:
            continue
        for idx in range(len(blob) - min_slice + 1):
            grams.add(blob[idx : idx + min_slice])
    if not grams:
        return text

    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if i + min_slice <= n and text[i : i + min_slice] in grams:
            j = i + min_slice
            while j < n and text[j - min_slice + 1 : j + 1] in grams:
                j += 1
            out.append("<redacted>")
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def sanitize_secret_text(
    text: str,
    *,
    secrets_to_redact: Iterable[str | None] = (),
    extra_b64_blobs: Iterable[str | None] = (),
    scrub_b64_slices: bool = False,
    max_length: int = 500,
) -> str:
    """Replace any non-empty secret substrings (and optional b64 slices) with `<redacted>`."""
    cleaned = str(text)
    candidates: set[str] = set()
    slice_blobs: list[str] = []
    for item in secrets_to_redact:
        if not isinstance(item, str) or not item.strip():
            continue
        candidates.add(item)
        stripped = item.strip()
        candidates.add(stripped)
        encoded = quote(item, safe="")
        if encoded and encoded != item:
            candidates.add(encoded)
        if scrub_b64_slices:
            slice_blobs.append(item)
            slice_blobs.extend(_b64_alignment_variants(item))

    if scrub_b64_slices:
        for blob in extra_b64_blobs:
            if isinstance(blob, str) and len(blob) >= 8:
                slice_blobs.append(blob)

    for sec in sorted(candidates, key=len, reverse=True):
        cleaned = cleaned.replace(sec, "<redacted>")

    if scrub_b64_slices:
        cleaned = _KEYCHAIN_B64_TOKEN_RE.sub("<redacted>", cleaned)
        if slice_blobs:
            cleaned = _scrub_secret_slices(cleaned, slice_blobs, min_slice=8)

    if max_length > 0 and len(cleaned) > max_length:
        return cleaned[: max_length - 3] + "..." if max_length > 3 else cleaned[:max_length]
    return cleaned


def _is_http_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc) and bool(parts.hostname)


def _format_netloc(scheme: str, parts: Any) -> str:
    hostname = (parts.hostname or "").lower()
    port = parts.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    return f"{host_part}:{port}" if port is not None else host_part


def normalize_mcp_url(url: str) -> str:
    """Canonicalize an HTTP(S) MCP URL (lowercase scheme/host, no default port/fragment)."""
    raw = url.strip()
    try:
        parts = urlsplit(raw)
        _ = parts.port
    except ValueError as exc:
        raise OAuthDiscoveryError(f"invalid MCP URL {url!r}: {exc}") from None

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.netloc or not parts.hostname:
        raise OAuthDiscoveryError(f"invalid MCP URL {url!r}: must be http:// or https://")
    if parts.username or parts.password:
        raise OAuthDiscoveryError("MCP URL must not include embedded credentials")

    netloc = _format_netloc(scheme, parts)
    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def _is_tchar(ch: str) -> bool:
    return bool(_TCHAR_RE.match(ch))


def _parse_www_authenticate_header(header: str) -> dict[str, str]:
    n = len(header)
    i = 0
    current_scheme: str | None = None
    at_boundary = True
    params: dict[str, str] = {}

    while i < n:
        while i < n and (header[i].isspace() or header[i] == ","):
            if header[i] == ",":
                at_boundary = True
            i += 1
        if i >= n:
            break

        if not _is_tchar(header[i]):
            while i < n and header[i] != ",":
                i += 1
            continue

        start = i
        while i < n and _is_tchar(header[i]):
            i += 1
        token = header[start:i]

        while i < n and header[i].isspace():
            i += 1

        if i < n and header[i] == "=":
            val_pos = i + 1
            while val_pos < n and header[val_pos].isspace():
                val_pos += 1
            if val_pos >= n or header[val_pos] in (",", "=") or (
                header[val_pos] != '"' and not _is_tchar(header[val_pos])
            ):
                while i < n and header[i] != ",":
                    i += 1
                at_boundary = False
                continue

            i = val_pos
            if header[i] == '"':
                i += 1
                buf: list[str] = []
                while i < n:
                    ch = header[i]
                    if ch == "\\" and i + 1 < n:
                        buf.append(header[i + 1])
                        i += 2
                    elif ch == '"':
                        i += 1
                        break
                    else:
                        buf.append(ch)
                        i += 1
                value = "".join(buf)
            else:
                vstart = i
                while i < n and _is_tchar(header[i]):
                    i += 1
                value = header[vstart:i]

            if current_scheme == "bearer":
                params[token.lower()] = value
            at_boundary = False
        elif at_boundary:
            current_scheme = token.lower()
            at_boundary = False
        else:
            while i < n and header[i] != ",":
                i += 1

    return params


def parse_www_authenticate(header_values: Sequence[str] | str) -> dict[str, str]:
    """Parse Bearer challenge parameters across one or more `WWW-Authenticate` headers."""
    values = [header_values] if isinstance(header_values, str) else list(header_values)
    result: dict[str, str] = {}
    for header in values:
        if not isinstance(header, str) or not header.strip():
            continue
        result.update(_parse_www_authenticate_header(header))
    return result


def generate_pkce_pair() -> tuple[str, str]:
    """Generate an RFC 7636 PKCE `(code_verifier, code_challenge)` pair using S256."""
    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return code_verifier, code_challenge


@dataclass(frozen=True)
class OAuthProtectedResourceMetadata:
    """RFC 9728 OAuth 2.0 Protected Resource Metadata."""

    resource: str | None = None
    authorization_servers: tuple[str, ...] = ()
    scopes_supported: tuple[str, ...] = ()


@dataclass(frozen=True)
class OAuthServerMetadata:
    """RFC 8414 / OIDC OAuth Authorization Server Metadata."""

    issuer: str | None
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str | None = None
    revocation_endpoint: str | None = None
    code_challenge_methods_supported: tuple[str, ...] = ()
    token_endpoint_auth_methods_supported: tuple[str, ...] = ()
    grant_types_supported: tuple[str, ...] = ()
    scopes_supported: tuple[str, ...] = ()
    resource: str | None = None
    authorization_response_iss_parameter_supported: bool = False


@dataclass(frozen=True)
class OAuthDiscoveryResult:
    """Discovered MCP OAuth protected resource and authorization server metadata."""

    mcp_url: str
    resource: str | None
    protected_resource: OAuthProtectedResourceMetadata | None
    server: OAuthServerMetadata
    www_authenticate_scope: str | None = None


@dataclass(frozen=True)
class PendingOAuthFlow:
    """In-flight OAuth 2.1 + PKCE authorization state awaiting browser callback."""

    state: str
    provider: str
    owner: str
    mcp_url: str
    code_verifier: str
    redirect_uri: str
    token_endpoint: str
    client_id: str
    client_secret: str | None
    resource: str | None
    scope: str | None
    created_at: float
    expires_at: float
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    token_endpoint_auth_method: str = "none"
    issuer: str | None = None
    expected_issuer: str | None = None
    require_iss_param: bool = False
    revocation_endpoint: str | None = None

    def __repr__(self) -> str:
        return (
            "PendingOAuthFlow("
            f"provider={self.provider!r}, "
            f"owner={self.owner!r}, "
            f"mcp_url={self.mcp_url!r}, "
            f"redirect_uri={self.redirect_uri!r}, "
            f"client_id={self.client_id!r}, "
            f"code_verifier='<redacted>', "
            f"client_secret={'<redacted>' if self.client_secret else None!r}, "
            f"expires_at={self.expires_at!r}"
            ")"
        )


def _opt_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _opt_finite_float(value: Any, field_name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OAuthStoreError(f"invalid numeric field {field_name!r} in stored token record")
    num = float(value)
    if not math.isfinite(num):
        raise OAuthStoreError(f"non-finite numeric field {field_name!r} in stored token record")
    return num


def _opt_nonneg_int(value: Any, field_name: str, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise OAuthStoreError(f"invalid integer field {field_name!r} in stored token record")
    return value


@dataclass(frozen=True)
class OAuthTokenRecord:
    """Stored OAuth 2.1 (or static bearer/API-key) credential bundle for a provider."""

    mcp_url: str
    access_token: str
    token_type: str = "Bearer"
    expires_at: float | None = None
    refresh_token: str | None = None
    scope: str | None = None
    issuer: str | None = None
    token_endpoint: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    token_endpoint_auth_method: str | None = None
    resource: str | None = None
    obtained_at: float | None = None
    updated_at: float | None = None
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    revocation_endpoint: str | None = None
    generation: int = 0
    # The redirect URI `client_id` was last used with at the authorization server (for a client made by
    # dynamic registration: the one it was registered for). None in records written before v0.1.3.
    redirect_uri: str | None = None

    def __repr__(self) -> str:
        return (
            "OAuthTokenRecord("
            f"mcp_url={self.mcp_url!r}, "
            f"token_type={self.token_type!r}, "
            f"auth_header={self.auth_header!r}, "
            f"auth_scheme={self.auth_scheme!r}, "
            f"access_token={'<redacted>' if self.access_token else None!r}, "
            f"refresh_token={'<redacted>' if self.refresh_token else None!r}, "
            f"client_secret={'<redacted>' if self.client_secret else None!r}, "
            f"expires_at={self.expires_at!r}, "
            f"scope={self.scope!r}, "
            f"issuer={self.issuer!r}, "
            f"client_id={self.client_id!r}, "
            f"resource={self.resource!r}, "
            f"revocation_endpoint={self.revocation_endpoint!r}, "
            f"generation={self.generation!r}"
            ")"
        )

    def is_expired(self, now: float | None = None, skew_seconds: float = 60.0) -> bool:
        """Return True if `expires_at` is set and within `skew_seconds` of `now`."""
        if self.expires_at is None:
            return False
        current = time.time() if now is None else now
        return current >= (self.expires_at - max(0.0, skew_seconds))

    def to_dict(self) -> dict[str, Any]:
        return {
            "mcp_url": self.mcp_url,
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_at": self.expires_at,
            "refresh_token": self.refresh_token,
            "scope": self.scope,
            "issuer": self.issuer,
            "token_endpoint": self.token_endpoint,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "token_endpoint_auth_method": self.token_endpoint_auth_method,
            "resource": self.resource,
            "obtained_at": self.obtained_at,
            "updated_at": self.updated_at,
            "auth_header": self.auth_header,
            "auth_scheme": self.auth_scheme,
            "revocation_endpoint": self.revocation_endpoint,
            "generation": self.generation,
            "redirect_uri": self.redirect_uri,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OAuthTokenRecord:
        if not isinstance(data, Mapping):
            raise OAuthStoreError("stored token payload must be a JSON object")
        access_token = _opt_str(data.get("access_token"))
        if not access_token:
            raise OAuthStoreError("stored token payload is missing access_token")
        raw_scheme = data.get("auth_scheme")
        auth_scheme = raw_scheme.strip() if isinstance(raw_scheme, str) else "Bearer"
        return cls(
            mcp_url=_opt_str(data.get("mcp_url")) or "",
            access_token=access_token,
            token_type=_opt_str(data.get("token_type")) or "Bearer",
            expires_at=_opt_finite_float(data.get("expires_at"), "expires_at"),
            refresh_token=_opt_str(data.get("refresh_token")),
            scope=_opt_str(data.get("scope")),
            issuer=_opt_str(data.get("issuer")),
            token_endpoint=_opt_str(data.get("token_endpoint")),
            client_id=_opt_str(data.get("client_id")),
            client_secret=_opt_str(data.get("client_secret")),
            token_endpoint_auth_method=_opt_str(data.get("token_endpoint_auth_method")),
            resource=_opt_str(data.get("resource")),
            obtained_at=_opt_finite_float(data.get("obtained_at"), "obtained_at"),
            updated_at=_opt_finite_float(data.get("updated_at"), "updated_at"),
            auth_header=_opt_str(data.get("auth_header")) or "Authorization",
            auth_scheme=auth_scheme,
            revocation_endpoint=_opt_str(data.get("revocation_endpoint")),
            generation=_opt_nonneg_int(data.get("generation"), "generation", default=0),
            redirect_uri=_opt_str(data.get("redirect_uri")),
        )

    def safe_status_dict(self, now: float | None = None) -> dict[str, Any]:
        """Return non-secret status metadata suitable for CLI output, logs, and JSON."""
        current = time.time() if now is None else now
        expires_in_seconds = (
            max(0.0, round(self.expires_at - current, 3)) if self.expires_at is not None else None
        )
        return {
            "mcp_url": self.mcp_url or None,
            "auth_mode": "oauth" if (self.token_endpoint or self.refresh_token) else "static",
            "token_type": self.token_type,
            "auth_header": self.auth_header,
            "auth_scheme": self.auth_scheme,
            "has_access_token": bool(self.access_token),
            "has_refresh_token": bool(self.refresh_token),
            "has_client_secret": bool(self.client_secret),
            "expired": self.is_expired(now=current),
            "expires_at": self.expires_at,
            "expires_in_seconds": expires_in_seconds,
            "scope": self.scope,
            "issuer": self.issuer,
            "token_endpoint": self.token_endpoint,
            "revocation_endpoint": self.revocation_endpoint,
            "generation": self.generation,
            "client_id": self.client_id,
            "token_endpoint_auth_method": self.token_endpoint_auth_method,
            "resource": self.resource,
            "obtained_at": self.obtained_at,
            "updated_at": self.updated_at,
        }


@runtime_checkable
class OAuthTokenStore(Protocol):
    """Protocol implemented by persistent or in-memory token stores."""

    backend_name: str

    def load(self, account: str) -> OAuthTokenRecord | None: ...

    def save(self, account: str, record: OAuthTokenRecord) -> None: ...

    def delete(self, account: str) -> bool: ...

    def load_raw_secret(self, account: str) -> str | None: ...

    def save_raw_secret(self, account: str, secret_str: str) -> None: ...

    def delete_raw_secret(self, account: str) -> bool: ...


def _validate_keychain_identifier(value: str, label: str) -> str:
    if label == "service":
        try:
            validate_keychain_service(value)
        except ValueError as exc:
            raise OAuthStoreError(str(exc)) from None
    if not isinstance(value, str) or not value or _KEYCHAIN_SAFE_RE.fullmatch(value) is None:
        raise OAuthStoreError(f"invalid Keychain {label}: must match [A-Za-z0-9._:-]+")
    if len(value) > 128:
        raise OAuthStoreError(f"invalid Keychain {label}: length exceeds 128 characters")
    return value


_KEYCHAIN_GC_LOCK = threading.Lock()
# Maps (service, keychain_path, safe_account) -> set of (version_tag_or_v1, chunk_account_name).
_KEYCHAIN_TRACKED_CHUNKS: dict[tuple[str, str | None, str], set[tuple[str, str]]] = {}
# Maps (service, keychain_path, safe_account) -> set of currently in-flight version tags.
_KEYCHAIN_IN_FLIGHT_VERS: dict[tuple[str, str | None, str], set[str]] = {}
# U8: per-account writer lock (in-process fallback when the store has no lock folder) and its deadline.
_KEYCHAIN_ACCOUNT_TLOCKS: dict[tuple[str, str | None, str], threading.Lock] = {}
_KEYCHAIN_LOCK_TIMEOUT_S = 30.0
_KEYCHAIN_DUMP_ATTR_RE = re.compile(r'^\s*"(acct|svce)"<blob>="([^"]*)"\s*$')
_KEYCHAIN_DUMP_CLASS_RE = re.compile(r'^\s*class:\s*"([^"]*)"\s*$')


@dataclass(frozen=True)
class _ChunkManifest:
    version: str
    ver_tag: str | None
    count: int
    sha256: str | None


def _parse_chunk_manifest(raw: str) -> _ChunkManifest | None:
    if raw.startswith(_KEYCHAIN_CHUNK_V2_PREFIX):
        rest = raw[len(_KEYCHAIN_CHUNK_V2_PREFIX) :].strip()
        parts = rest.split(":")
        if len(parts) != 3:
            raise OAuthStoreError("invalid Keychain v2 chunk manifest")
        ver_tag, count_str, digest = parts
        if not _KEYCHAIN_VER_RE.fullmatch(ver_tag):
            raise OAuthStoreError("invalid Keychain v2 chunk manifest version tag")
        if not count_str.isdigit():
            raise OAuthStoreError("invalid Keychain v2 chunk manifest count")
        count = int(count_str)
        if count <= 0 or count > MAX_KEYCHAIN_CHUNKS:
            raise OAuthStoreError("invalid Keychain v2 chunk count")
        if not _KEYCHAIN_SHA256_RE.fullmatch(digest):
            raise OAuthStoreError("invalid Keychain v2 chunk manifest checksum")
        return _ChunkManifest(version="v2", ver_tag=ver_tag, count=count, sha256=digest)
    if raw.startswith(_KEYCHAIN_CHUNK_PREFIX):
        count_str = raw[len(_KEYCHAIN_CHUNK_PREFIX) :].strip()
        if not count_str.isdigit():
            raise OAuthStoreError("invalid Keychain chunk manifest")
        count = int(count_str)
        if count <= 0 or count > 512:
            raise OAuthStoreError("invalid Keychain chunk count")
        return _ChunkManifest(version="v1", ver_tag=None, count=count, sha256=None)
    if raw.startswith("chunked:"):
        raise OAuthStoreError("unsupported Keychain chunk manifest version")
    return None


def _decode_urlsafe_b64(b64_data: str) -> bytes:
    padded = b64_data + ("=" * (-len(b64_data) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


class MacOSKeychainStore:
    """macOS Keychain token store using stdin-only writes via `/usr/bin/security -i`.

    Payloads larger than 2048 base64 characters are transparently split across
    versioned `<account>#v<ver>#c0..N-1` items (each prefixed with `b64:` so no
    `-w` argument ever begins with `-`) with a `chunked:v2:<ver>:<N>:<sha256>`
    manifest written last under `<account>`. Legacy `chunked:v1:<N>` records are
    still read and cleaned up transparently.
    """

    backend_name = "keychain"

    def __init__(
        self,
        service: str = DEFAULT_KEYCHAIN_SERVICE,
        security_bin: str = "/usr/bin/security",
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        keychain: str | Path | None = None,
        lock_dir: str | Path | None = None,
    ) -> None:
        self.service = _validate_keychain_identifier(service, "service")
        self.security_bin = security_bin
        self._runner = runner
        if keychain is not None:
            kc_str = str(Path(keychain))
            if not kc_str or _KEYCHAIN_PATH_SAFE_RE.fullmatch(kc_str) is None:
                raise OAuthStoreError("invalid Keychain path")
            self._keychain: str | None = kc_str
        else:
            self._keychain = None
        # U7/U8/U9: folder for the per-account lock files and recovery files. Production (no injected runner)
        # uses the default config folder (where recovery files always lived); a custom keychain file uses its
        # own folder; a test store with an injected runner and no folder gets in-process locking only, so no
        # test writes to a default folder.
        if lock_dir is not None and str(lock_dir).strip():
            self.lock_dir: Path | None = Path(lock_dir).expanduser()
        elif self._keychain is not None:
            self.lock_dir = Path(self._keychain).expanduser().parent
        elif runner is None:
            self.lock_dir = default_token_file().parent  # ~/.config/databeets (XDG_CONFIG_HOME aware)
        else:
            self.lock_dir = None

    @staticmethod
    def _chunk_account(safe_account: str, index: int) -> str:
        return f"{safe_account}#chunk{index}"

    @staticmethod
    def _chunk_account_v2(safe_account: str, ver_tag: str, index: int) -> str:
        return f"{safe_account}#v{ver_tag}#c{index}"

    def _manifest_chunk_accounts(
        self,
        safe_account: str,
        manifest: _ChunkManifest | None,
    ) -> list[str]:
        if manifest is None:
            return []
        if manifest.version == "v2" and manifest.ver_tag is not None:
            return [
                self._chunk_account_v2(safe_account, manifest.ver_tag, idx)
                for idx in range(manifest.count)
            ]
        return [self._chunk_account(safe_account, idx) for idx in range(manifest.count)]

    def _run_security(
        self,
        argv: list[str],
        *,
        stdin_text: str | None = None,
        secrets_to_redact: Iterable[str | None] = (),
        extra_b64_blobs: Iterable[str | None] = (),
    ) -> subprocess.CompletedProcess[str]:
        runner = self._runner or subprocess.run
        try:
            return runner(
                argv,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            detail = sanitize_secret_text(
                str(exc),
                secrets_to_redact=secrets_to_redact,
                extra_b64_blobs=extra_b64_blobs,
                scrub_b64_slices=True,
            )
            raise OAuthStoreError(
                f"macOS Keychain command failed ({type(exc).__name__}): {detail}"
            ) from None

    def _find_item_raw(self, item_account: str) -> str | None:
        argv = [
            self.security_bin,
            "find-generic-password",
            "-s",
            self.service,
            "-a",
            item_account,
            "-w",
        ]
        if self._keychain is not None:
            argv.append(self._keychain)
        proc = self._run_security(argv)
        if proc.returncode == 44:
            return None
        if proc.returncode != 0:
            err_detail = sanitize_secret_text(
                (proc.stderr or proc.stdout or "").strip(),
                scrub_b64_slices=True,
            )
            suffix = f": {err_detail}" if err_detail else ""
            raise OAuthStoreError(
                f"failed to load token from macOS Keychain (exit {proc.returncode}){suffix}"
            )
        raw = (proc.stdout or "").strip()
        return raw or None

    def _peek_existing_manifest(self, safe_account: str) -> _ChunkManifest | None:
        argv = [
            self.security_bin,
            "find-generic-password",
            "-s",
            self.service,
            "-a",
            safe_account,
            "-w",
        ]
        if self._keychain is not None:
            argv.append(self._keychain)
        try:
            proc = self._run_security(argv)
        except OAuthStoreError:
            return None
        if proc.returncode != 0:
            return None
        raw = (proc.stdout or "").strip()
        if not raw.startswith("chunked:"):
            return None
        try:
            return _parse_chunk_manifest(raw)
        except OAuthStoreError:
            return None

    def _write_item_raw(
        self,
        item_account: str,
        value: str,
        *,
        secrets_to_redact: Iterable[str | None] = (),
        extra_b64_blobs: Iterable[str | None] = (),
    ) -> None:
        kc_suffix = f" {self._keychain}" if self._keychain is not None else ""
        stdin_line = (
            f"add-generic-password -U -a {item_account} -s {self.service} -w {value}{kc_suffix}\n"
        )
        proc = self._run_security(
            [self.security_bin, "-i"],
            stdin_text=stdin_line,
            secrets_to_redact=secrets_to_redact,
            extra_b64_blobs=extra_b64_blobs,
        )
        if proc.returncode != 0:
            err_detail = sanitize_secret_text(
                (proc.stderr or proc.stdout or "").strip(),
                secrets_to_redact=secrets_to_redact,
                extra_b64_blobs=extra_b64_blobs,
                scrub_b64_slices=True,
            )
            suffix = f": {err_detail}" if err_detail else ""
            raise OAuthStoreError(
                f"failed to save token to macOS Keychain (exit {proc.returncode}){suffix}"
            )

    def _delete_item_raw(self, item_account: str) -> bool:
        argv = [
            self.security_bin,
            "delete-generic-password",
            "-s",
            self.service,
            "-a",
            item_account,
        ]
        if self._keychain is not None:
            argv.append(self._keychain)
        proc = self._run_security(argv)
        if proc.returncode == 44:
            return False
        if proc.returncode == 0:
            return True
        err_detail = sanitize_secret_text(
            (proc.stderr or proc.stdout or "").strip(),
            scrub_b64_slices=True,
        )
        suffix = f": {err_detail}" if err_detail else ""
        raise OAuthStoreError(
            f"failed to delete token from macOS Keychain (exit {proc.returncode}){suffix}"
        )

    def _gc_key(self, safe_account: str) -> tuple[str, str | None, str]:
        return (self.service, self._keychain, safe_account)

    def _account_file_tag(self, safe_account: str) -> str:
        ident = f"{self.service}\x00{self._keychain or ''}\x00{safe_account}"
        return hashlib.sha256(ident.encode("utf-8")).hexdigest()[:24]

    @contextlib.contextmanager
    def _account_lock(self, safe_account: str) -> Any:
        """U8: serialise every writer of one Keychain account (server, retry loop, CLI) across processes.

        Held for a whole save or delete, chunk collection included, so no process can collect the chunks
        of another process's half-written record. Waits at most `_KEYCHAIN_LOCK_TIMEOUT_S`, then fails the
        save with `OAuthStoreError` (callers keep the record in memory and retry). Without a lock folder
        (a test store with an injected runner) the lock is in-process only.
        """
        if self.lock_dir is not None:
            lock_file = self.lock_dir / f"bouncer-keychain.{self._account_file_tag(safe_account)}.lock"
            try:
                with cross_process_lock(lock_file, timeout_s=_KEYCHAIN_LOCK_TIMEOUT_S):
                    yield
            except TimeoutError:
                raise OAuthStoreError(
                    f"timed out after {_KEYCHAIN_LOCK_TIMEOUT_S:.0f}s waiting for the Keychain lock "
                    f"of account {safe_account!r}"
                ) from None
            return
        key = self._gc_key(safe_account)
        with _KEYCHAIN_GC_LOCK:
            tlock = _KEYCHAIN_ACCOUNT_TLOCKS.setdefault(key, threading.Lock())
        if not tlock.acquire(timeout=_KEYCHAIN_LOCK_TIMEOUT_S):
            raise OAuthStoreError(f"timed out waiting for the Keychain lock of account {safe_account!r}")
        try:
            yield
        finally:
            tlock.release()

    def _journal_path(self, safe_account: str) -> Path | None:
        if self.lock_dir is None:
            return None
        return self.lock_dir / f"bouncer-keychain.{self._account_file_tag(safe_account)}.inflight"

    def _journal_read(self, safe_account: str) -> dict[str, int]:
        """U8: chunk versions a writer started and has not finished (survives a crash; no secrets inside)."""
        path = self._journal_path(safe_account)
        if path is None:
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        out: dict[str, int] = {}
        if isinstance(data, dict):
            for ver, count in data.items():
                if (
                    isinstance(ver, str)
                    and _KEYCHAIN_VER_RE.fullmatch(ver)
                    and isinstance(count, int)
                    and 0 < count <= MAX_KEYCHAIN_CHUNKS
                ):
                    out[ver] = count
        return out

    def _journal_write(self, safe_account: str, entries: dict[str, int]) -> None:
        path = self._journal_path(safe_account)
        if path is None:
            return
        with contextlib.suppress(OSError):
            if not entries:
                path.unlink(missing_ok=True)
                return
            _ensure_private_parent_dir(path.parent)
            tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.write(fd, json.dumps(entries, sort_keys=True).encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, path)

    def _journal_update(self, safe_account: str, *, add: tuple[str, int] | None = None, drop: Iterable[str] = ()) -> None:
        entries = self._journal_read(safe_account)
        if add is not None:
            entries[add[0]] = add[1]
        for ver in drop:
            entries.pop(ver, None)
        self._journal_write(safe_account, entries)

    def _record_tracked_chunks(
        self,
        safe_account: str,
        ver_tag: str,
        chunk_accounts: Iterable[str],
    ) -> None:
        key = self._gc_key(safe_account)
        with _KEYCHAIN_GC_LOCK:
            bucket = _KEYCHAIN_TRACKED_CHUNKS.setdefault(key, set())
            for acct in chunk_accounts:
                bucket.add((ver_tag, acct))

    def _record_manifest_chunks(
        self,
        safe_account: str,
        manifest: _ChunkManifest | None,
    ) -> None:
        if manifest is None:
            return
        ver_tag = manifest.ver_tag if (manifest.version == "v2" and manifest.ver_tag) else "v1"
        self._record_tracked_chunks(
            safe_account,
            ver_tag,
            self._manifest_chunk_accounts(safe_account, manifest),
        )

    def _dump_keychain_chunk_accounts(self, safe_account: str) -> list[str]:
        """Discover orphaned chunk accounts via `security dump-keychain`.

        U8: also runs with an injected runner, so tests exercise this parser; a runner that does not
        support the command (or fails) simply yields no extra candidates.
        """
        argv = [self.security_bin, "dump-keychain"]
        if self._keychain is not None:
            argv.append(self._keychain)
        try:
            proc = self._run_security(argv)
        except Exception:  # noqa: BLE001 - a scan failure only skips extra clean-up
            return []
        if proc.returncode != 0 or not proc.stdout:
            return []

        v2_prefix = f"{safe_account}#v"
        v1_prefix = f"{safe_account}#chunk"
        found: list[str] = []
        seen: set[str] = set()

        cur_class: str | None = None
        cur_svce: str | None = None
        cur_acct: str | None = None

        def _flush() -> None:
            if (
                cur_class == "genp"
                and cur_svce == self.service
                and cur_acct is not None
                and (cur_acct.startswith(v2_prefix) or cur_acct.startswith(v1_prefix))
                and cur_acct not in seen
            ):
                seen.add(cur_acct)
                found.append(cur_acct)

        for line in proc.stdout.splitlines():
            if line.startswith("keychain:"):
                _flush()
                cur_class = None
                cur_svce = None
                cur_acct = None
                continue
            cm = _KEYCHAIN_DUMP_CLASS_RE.match(line)
            if cm is not None:
                cur_class = cm.group(1)
                continue
            am = _KEYCHAIN_DUMP_ATTR_RE.match(line)
            if am is not None:
                if am.group(1) == "svce":
                    cur_svce = am.group(2)
                elif am.group(1) == "acct":
                    cur_acct = am.group(2)
        _flush()
        return found

    @staticmethod
    def _extract_chunk_ver(safe_account: str, chunk_acct: str) -> str | None:
        v2_prefix = f"{safe_account}#v"
        if chunk_acct.startswith(v2_prefix):
            rest = chunk_acct[len(v2_prefix) :]
            ver_part, sep, _ = rest.partition("#c")
            if sep and _KEYCHAIN_VER_RE.fullmatch(ver_part):
                return ver_part
        if chunk_acct.startswith(f"{safe_account}#chunk"):
            return "v1"
        return None

    def _delete_accounts_best_effort(self, accounts: Iterable[str]) -> set[str]:
        """Delete each account best-effort and return the set that succeeded or was already absent."""
        cleared: set[str] = set()
        for acct in accounts:
            try:
                self._delete_item_raw(acct)
                cleared.add(acct)
            except OAuthStoreError:
                pass
        return cleared

    def _gc_stale_chunks(
        self,
        safe_account: str,
        *,
        active_manifest: _ChunkManifest | None,
        old_manifest: _ChunkManifest | None,
        active_ver_fallback: str | None = None,
        run_real_scan: bool = False,
    ) -> None:
        """Delete all known/old/orphaned chunk items not referenced by the active manifest or in-flight writes."""
        key = self._gc_key(safe_account)
        active_accounts: set[str] = set(self._manifest_chunk_accounts(safe_account, active_manifest))
        active_ver: str | None = None
        if active_manifest is not None:
            active_ver = (
                active_manifest.ver_tag
                if (active_manifest.version == "v2" and active_manifest.ver_tag)
                else "v1"
            )
        elif active_ver_fallback is not None:
            active_ver = active_ver_fallback

        with _KEYCHAIN_GC_LOCK:
            in_flight = set(_KEYCHAIN_IN_FLIGHT_VERS.get(key, ()))
            tracked = list(_KEYCHAIN_TRACKED_CHUNKS.get(key, ()))

        candidates: list[str] = []
        seen: set[str] = set()

        def _add_candidate(acct: str, ver: str | None) -> None:
            if acct in seen or acct in active_accounts:
                return
            if ver is not None and (ver == active_ver or ver in in_flight):
                return
            seen.add(acct)
            candidates.append(acct)

        for acct in self._manifest_chunk_accounts(safe_account, old_manifest):
            _add_candidate(acct, self._extract_chunk_ver(safe_account, acct))

        for ver, acct in tracked:
            _add_candidate(acct, ver)

        if run_real_scan:
            for acct in self._dump_keychain_chunk_accounts(safe_account):
                _add_candidate(acct, self._extract_chunk_ver(safe_account, acct))

        # U8: chunks of a save that never finished (this or an earlier, crashed process). Safe to collect:
        # the caller holds the account lock, so no writer is between chunk writes now.
        journal = self._journal_read(safe_account)
        journal_live = [v for v in journal if v == active_ver]
        journal_accounts: dict[str, list[str]] = {}
        for jver, jcount in journal.items():
            if jver == active_ver:
                continue
            accts = [self._chunk_account_v2(safe_account, jver, i) for i in range(jcount)]
            journal_accounts[jver] = accts
            for acct in accts:
                if acct not in active_accounts and acct not in seen:
                    seen.add(acct)
                    candidates.append(acct)

        if not candidates:
            if journal_live:
                self._journal_update(safe_account, drop=journal_live)
            return

        cleared = self._delete_accounts_best_effort(candidates)
        done_vers = journal_live + [
            jver for jver, accts in journal_accounts.items() if all(a in cleared for a in accts)
        ]
        if done_vers:
            self._journal_update(safe_account, drop=done_vers)
        if cleared:
            with _KEYCHAIN_GC_LOCK:
                bucket = _KEYCHAIN_TRACKED_CHUNKS.get(key)
                if bucket is not None:
                    bucket.difference_update(
                        {(ver, acct) for (ver, acct) in list(bucket) if acct in cleared}
                    )
                    if not bucket:
                        _KEYCHAIN_TRACKED_CHUNKS.pop(key, None)

    def _read_current_manifest_strict(self, safe_account: str) -> tuple[bool, _ChunkManifest | None]:
        """Re-read the manifest, distinguishing lookup failure `(False, None)` from success `(True, manifest)`."""
        try:
            raw = self._find_item_raw(safe_account)
        except OAuthStoreError:
            return False, None
        if raw is None or not raw.startswith("chunked:"):
            return True, None
        try:
            return True, _parse_chunk_manifest(raw)
        except OAuthStoreError:
            return True, None

    def _write_b64_payload(
        self,
        safe_account: str,
        raw_bytes: bytes,
        b64_payload: str,
        *,
        single_prefix: str,
        secrets_to_redact: Iterable[str | None],
    ) -> None:
        all_b64_blobs = (b64_payload, f"{single_prefix}{b64_payload}")
        key = self._gc_key(safe_account)

        if len(b64_payload) <= _KEYCHAIN_CHUNK_SIZE:
            old_manifest = self._peek_existing_manifest(safe_account)
            self._record_manifest_chunks(safe_account, old_manifest)
            encoded = f"{single_prefix}{b64_payload}"
            self._write_item_raw(
                safe_account,
                encoded,
                secrets_to_redact=secrets_to_redact,
                extra_b64_blobs=all_b64_blobs,
            )
            with _KEYCHAIN_GC_LOCK:
                has_tracked = bool(_KEYCHAIN_TRACKED_CHUNKS.get(key))
            if old_manifest is not None or has_tracked or self._journal_read(safe_account):
                ok, current_manifest = self._read_current_manifest_strict(safe_account)
                self._gc_stale_chunks(
                    safe_account,
                    active_manifest=current_manifest if ok else None,
                    old_manifest=old_manifest,
                    active_ver_fallback=None,
                    run_real_scan=(old_manifest is not None),
                )
            return

        chunks = [
            b64_payload[i : i + _KEYCHAIN_CHUNK_SIZE]
            for i in range(0, len(b64_payload), _KEYCHAIN_CHUNK_SIZE)
        ]
        new_chunk_count = len(chunks)
        if new_chunk_count > MAX_KEYCHAIN_CHUNKS:
            raise OAuthStoreError(
                f"Keychain payload requires {new_chunk_count} chunks, exceeding limit of {MAX_KEYCHAIN_CHUNKS}"
            )

        old_manifest = self._peek_existing_manifest(safe_account)
        self._record_manifest_chunks(safe_account, old_manifest)
        with _KEYCHAIN_GC_LOCK:
            in_flight_set = _KEYCHAIN_IN_FLIGHT_VERS.setdefault(key, set())
            ver = secrets.token_hex(4)
            while (old_manifest is not None and old_manifest.ver_tag == ver) or ver in in_flight_set:
                ver = secrets.token_hex(4)
            in_flight_set.add(ver)

        digest = hashlib.sha256(raw_bytes).hexdigest()
        # U8: crash breadcrumb that a later save in any process collects (the in-memory one dies with us).
        self._journal_update(safe_account, add=(ver, new_chunk_count))
        written_chunk_accounts: list[str] = []
        manifest_written_attempted = False
        in_flight_cleared = False

        def _clear_in_flight() -> None:
            nonlocal in_flight_cleared
            if in_flight_cleared:
                return
            in_flight_cleared = True
            with _KEYCHAIN_GC_LOCK:
                s = _KEYCHAIN_IN_FLIGHT_VERS.get(key)
                if s is not None:
                    s.discard(ver)
                    if not s:
                        _KEYCHAIN_IN_FLIGHT_VERS.pop(key, None)

        try:
            try:
                for idx, chunk in enumerate(chunks):
                    chunk_acct = self._chunk_account_v2(safe_account, ver, idx)
                    # Track before writing so even a crash (BaseException/SIGKILL) leaves a GC breadcrumb.
                    self._record_tracked_chunks(safe_account, ver, (chunk_acct,))
                    self._write_item_raw(
                        chunk_acct,
                        f"b64:{chunk}",
                        secrets_to_redact=secrets_to_redact,
                        extra_b64_blobs=all_b64_blobs,
                    )
                    written_chunk_accounts.append(chunk_acct)
                manifest = f"{_KEYCHAIN_CHUNK_V2_PREFIX}{ver}:{new_chunk_count}:{digest}"
                manifest_written_attempted = True
                self._write_item_raw(
                    safe_account,
                    manifest,
                    secrets_to_redact=secrets_to_redact,
                    extra_b64_blobs=all_b64_blobs,
                )
            except Exception:
                _clear_in_flight()
                should_delete_new = True
                manifest_landed = False
                if manifest_written_attempted:
                    # T14: re-read the manifest BEFORE deleting newly written chunks.
                    # If the write timed out or reported an error AFTER committing the manifest,
                    # deleting the new chunks would corrupt the live record.
                    ok, current_manifest = self._read_current_manifest_strict(safe_account)
                    if not ok:
                        # Cannot verify whether the manifest landed; leave chunks for future GC.
                        should_delete_new = False
                    elif (
                        current_manifest is not None
                        and current_manifest.version == "v2"
                        and current_manifest.ver_tag == ver
                    ):
                        should_delete_new = False
                        manifest_landed = True
                if should_delete_new:
                    cleared = self._delete_accounts_best_effort(written_chunk_accounts)
                    if all(a in cleared for a in written_chunk_accounts):
                        self._journal_update(safe_account, drop=(ver,))
                    if cleared:
                        with _KEYCHAIN_GC_LOCK:
                            bucket = _KEYCHAIN_TRACKED_CHUNKS.get(key)
                            if bucket is not None:
                                bucket.difference_update(
                                    {(v, a) for (v, a) in list(bucket) if a in cleared}
                                )
                                if not bucket:
                                    _KEYCHAIN_TRACKED_CHUNKS.pop(key, None)
                elif manifest_landed:
                    self._gc_stale_chunks(
                        safe_account,
                        active_manifest=current_manifest,
                        old_manifest=old_manifest,
                        active_ver_fallback=ver,
                        run_real_scan=True,
                    )
                raise
        finally:
            _clear_in_flight()

        ok, current_manifest = self._read_current_manifest_strict(safe_account)
        self._gc_stale_chunks(
            safe_account,
            active_manifest=current_manifest if ok else None,
            old_manifest=old_manifest,
            active_ver_fallback=ver,
            run_real_scan=True,
        )

    def _read_reassembled_bytes(self, safe_account: str) -> tuple[bytes | None, str | None]:
        for attempt in range(2):
            raw = self._find_item_raw(safe_account)
            if raw is None:
                return None, None
            manifest = _parse_chunk_manifest(raw)
            if manifest is None:
                return None, raw
            self._record_manifest_chunks(safe_account, manifest)
            parts: list[str] = []
            missing_idx: int | None = None
            for idx, chunk_acct in enumerate(self._manifest_chunk_accounts(safe_account, manifest)):
                chunk = self._find_item_raw(chunk_acct)
                if chunk is None:
                    missing_idx = idx
                    break
                if chunk.startswith("b64:"):
                    chunk = chunk[4:]
                parts.append(chunk)
            if missing_idx is not None:
                # T14: concurrent writer may have replaced the manifest and deleted old chunks;
                # retry once after a short pause before failing.
                if attempt == 0:
                    time.sleep(0.02)
                    continue
                raise OAuthStoreError(
                    f"missing Keychain chunk {missing_idx} of {manifest.count} for account {safe_account!r}"
                )
            try:
                decoded_bytes = _decode_urlsafe_b64("".join(parts))
            except (ValueError, binascii.Error) as exc:
                raise OAuthStoreError(
                    f"failed to decode stored Keychain chunks ({type(exc).__name__})"
                ) from None
            if manifest.sha256 is not None:
                actual_digest = hashlib.sha256(decoded_bytes).hexdigest()
                if not hmac.compare_digest(actual_digest, manifest.sha256):
                    raise OAuthStoreError(
                        f"Keychain chunk integrity check failed (SHA-256 mismatch) for account {safe_account!r}"
                    )
            return decoded_bytes, None
        return None, None  # pragma: no cover - unreachable

    def load(self, account: str) -> OAuthTokenRecord | None:
        safe_account = _validate_keychain_identifier(account, "account")
        decoded_bytes, raw_single = self._read_reassembled_bytes(safe_account)
        if decoded_bytes is None and raw_single is None:
            return None

        try:
            if decoded_bytes is not None:
                payload = json.loads(decoded_bytes.decode("utf-8"))
            else:
                assert raw_single is not None
                if raw_single.startswith("b64:"):
                    single_bytes = _decode_urlsafe_b64(raw_single[4:])
                    payload = json.loads(single_bytes.decode("utf-8"))
                else:
                    payload = json.loads(raw_single)
        except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
            raise OAuthStoreError(
                f"failed to decode stored Keychain token ({type(exc).__name__})"
            ) from None

        return OAuthTokenRecord.from_dict(payload)

    def save(self, account: str, record: OAuthTokenRecord) -> None:
        safe_account = _validate_keychain_identifier(account, "account")
        json_bytes = json.dumps(
            record.to_dict(),
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        b64_payload = base64.urlsafe_b64encode(json_bytes).decode("ascii")
        redactions = (record.access_token, record.refresh_token, record.client_secret)
        with self._account_lock(safe_account):
            self._write_b64_payload(
                safe_account,
                json_bytes,
                b64_payload,
                single_prefix="b64:",
                secrets_to_redact=redactions,
            )

    def delete(self, account: str) -> bool:
        safe_account = _validate_keychain_identifier(account, "account")
        with self._account_lock(safe_account):
            old_manifest = self._peek_existing_manifest(safe_account)
            self._gc_stale_chunks(
                safe_account,
                active_manifest=None,
                old_manifest=old_manifest,
                active_ver_fallback=None,
                run_real_scan=True,
            )
            return self._delete_item_raw(safe_account)

    def save_raw_secret(self, account: str, secret_str: str) -> None:
        safe_account = _validate_keychain_identifier(account, "account")
        if not isinstance(secret_str, str) or not secret_str:
            raise OAuthStoreError("raw secret must be a non-empty string")
        raw_bytes = secret_str.encode("utf-8")
        b64_payload = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
        with self._account_lock(safe_account):
            self._write_b64_payload(
                safe_account,
                raw_bytes,
                b64_payload,
                single_prefix="b64:",
                secrets_to_redact=(secret_str,),
            )

    def load_raw_secret(self, account: str) -> str | None:
        safe_account = _validate_keychain_identifier(account, "account")
        decoded_bytes, raw_single = self._read_reassembled_bytes(safe_account)
        if decoded_bytes is None and raw_single is None:
            return None
        try:
            if decoded_bytes is not None:
                return decoded_bytes.decode("utf-8")
            assert raw_single is not None
            if raw_single.startswith("rawb64:"):
                return _decode_urlsafe_b64(raw_single[7:]).decode("utf-8")
            if raw_single.startswith("b64:"):
                return _decode_urlsafe_b64(raw_single[4:]).decode("utf-8")
            return raw_single
        except (ValueError, UnicodeDecodeError, binascii.Error) as exc:
            raise OAuthStoreError(
                f"failed to decode stored Keychain secret ({type(exc).__name__})"
            ) from None

    def delete_raw_secret(self, account: str) -> bool:
        return self.delete(account)


_CROSS_PROCESS_LOCKS_GUARD = threading.Lock()
_CROSS_PROCESS_LOCKS: dict[str, threading.Lock] = {}


def _ensure_private_parent_dir(parent: Path) -> None:
    """Create missing parent directories with 0o700 without chmod-ing pre-existing dirs."""
    if parent.exists():
        return
    to_create: list[Path] = []
    cur = parent
    while not cur.exists():
        to_create.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    for created_dir in to_create:
        with contextlib.suppress(OSError):
            os.chmod(created_dir, 0o700)


# U7: a refresh lock is held for at most one token-endpoint deadline (30 s: serve's --upstream-timeout and the
# CLI's --http-timeout defaults) plus a store save, so a waiter must wait longer than that before giving up.
REFRESH_LOCK_TIMEOUT_S = 60.0
_LOCK_ACCOUNT_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


def token_store_lock_dir(store: Any) -> Path | None:
    """U7/U8/U9: the folder for the store's lock and recovery files, derived from the store alone.

    File store: the token file's folder. Keychain store: its `lock_dir` (the config folder in production).
    `None` when the store has no cross-process identity (in-memory, or a test store without a lock folder).
    """
    if store is None:
        return None
    store_path = getattr(store, "path", None)
    if store_path is not None and str(store_path).strip():
        return Path(store_path).expanduser().parent
    lock_dir = getattr(store, "lock_dir", None)
    if lock_dir is not None and str(lock_dir).strip():
        return Path(lock_dir).expanduser()
    return None


def _lock_account_tag(account: str) -> str:
    acct = str(account or "")
    if _LOCK_ACCOUNT_RE.fullmatch(acct) and ".." not in acct:
        return acct
    return "h-" + hashlib.sha256(acct.encode("utf-8")).hexdigest()[:24]


def refresh_lock_path_for(
    store: Any,
    account: str,
    *,
    fallback_dir: Path | str | None = None,
) -> Path | None:
    """U7: the one cross-process refresh lock file for `account`, shared by the server and the CLI.

    One file per account, so a slow token endpoint for one provider never blocks another provider's
    refresh. The folder comes from the store first (`token_store_lock_dir`), so the server and the CLI
    pick the same file whatever `--config`, `--no-config` or socket path either was started with.
    """
    base = token_store_lock_dir(store)
    if base is None and fallback_dir is not None and str(fallback_dir).strip():
        base = Path(fallback_dir).expanduser()
    if base is None:
        return None
    return base / f"bouncer-refresh.{_lock_account_tag(account)}.lock"


def recovery_dir_for(store: Any, account: str, *, fallback_dir: Path | str | None = None) -> Path | None:
    """U9: the `recovery/` folder for `account`, next to its refresh lock (same for server and CLI)."""
    lock = refresh_lock_path_for(store, account, fallback_dir=fallback_dir)
    return lock.parent / "recovery" if lock is not None else None


_RECOVERY_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
# V2: a recovery file holds one token record (a few KiB); anything bigger is not one of ours.
_RECOVERY_MAX_BYTES = 256 * 1024
_RECOVERY_WARNED: set[tuple[str, str]] = set()
_RECOVERY_WARNED_LOCK = threading.Lock()
_RECOVERY_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_RECOVERY_DIR_FD_OK = (
    os.open in os.supports_dir_fd
    and os.unlink in os.supports_dir_fd
    and os.rename in os.supports_dir_fd
    and os.listdir in os.supports_fd
)


def _recovery_safe_name(account: str) -> str:
    return _RECOVERY_NAME_RE.sub("_", account).strip("._-") or "provider"


def _recovery_file_name_re(account: str) -> re.Pattern[str]:
    """V2: `<safe account>-<seconds>-<tag>.json` (what `write_recovery_file` writes) and its `.bad` quarantine name.

    The tag has no `-`, so the files of account `a` never match those of account `a-1` or `a-b`.
    """
    return re.compile(re.escape(_recovery_safe_name(account)) + r"-[0-9]+-[A-Za-z0-9]+\.json(\.bad)?")


# A recovery file is written under `.<final name>.tmp` and renamed into place, so no scan ever sees it half
# written. The leading dot keeps temporary names out of `_recovery_file_name_re` (safe names never start with
# a dot): they are never imported. A full discard removes them, and a scan removes one left by a crash.
_RECOVERY_TEMP_MAX_AGE_S = 600.0


def _recovery_temp_name_re(account: str) -> re.Pattern[str]:
    return re.compile(r"\." + re.escape(_recovery_safe_name(account)) + r"-[0-9]+-[A-Za-z0-9]+\.json\.tmp")


def _recovery_warn(warn: Callable[[str], None] | None, message: str) -> None:
    if warn is not None:
        with contextlib.suppress(Exception):
            warn(message)
        return
    with contextlib.suppress(OSError, ValueError):
        sys.stderr.write(f"[bouncer] warning: {message}\n")
        sys.stderr.flush()


def _recovery_warn_once(warn: Callable[[str], None] | None, kind: str, path: Path, message: str) -> None:
    """V2: one warning per process for each refused recovery file or folder (names the path, never the content)."""
    key = (kind, str(path))
    with _RECOVERY_WARNED_LOCK:
        if key in _RECOVERY_WARNED:
            return
        _RECOVERY_WARNED.add(key)
    _recovery_warn(warn, message)


@contextlib.contextmanager
def _open_recovery_dir(recovery_dir: Path | str | None, warn: Callable[[str], None] | None) -> Any:
    """V2: an open descriptor of the recovery folder when it is a real folder owned by this user, else None.

    A folder of ours that group or others can reach is tightened to 0700 (with a warning); a symlink, a
    non-folder or a folder of another user is not used at all (warning, nothing imported).
    """
    if recovery_dir is None:
        yield None
        return
    rdir = Path(recovery_dir).expanduser()
    try:
        dfd = os.open(rdir, _RECOVERY_DIR_FLAGS)
    except FileNotFoundError:
        yield None
        return
    except OSError as exc:
        _recovery_warn_once(
            warn, "dir", rdir,
            f"ignoring recovery folder {rdir}: not a real folder ({exc.strerror or type(exc).__name__})",
        )
        yield None
        return
    try:
        st = os.fstat(dfd)
        if not stat.S_ISDIR(st.st_mode):
            _recovery_warn_once(warn, "dir", rdir, f"ignoring recovery folder {rdir}: not a folder")
            yield None
            return
        if st.st_uid != os.getuid():
            _recovery_warn_once(
                warn, "dir", rdir, f"ignoring recovery folder {rdir}: owned by another user (uid {st.st_uid})"
            )
            yield None
            return
        if st.st_mode & 0o077:
            try:
                os.fchmod(dfd, 0o700)
            except OSError as exc:
                _recovery_warn_once(
                    warn, "dir", rdir,
                    f"ignoring recovery folder {rdir}: group/other access and it could not be set to 0700 "
                    f"({exc.strerror or type(exc).__name__})",
                )
                yield None
                return
            _recovery_warn(
                warn, f"recovery folder {rdir} was open to group or others (mode {stat.S_IMODE(st.st_mode):o}); set it to 0700"
            )
        yield dfd, rdir
    finally:
        with contextlib.suppress(OSError):
            os.close(dfd)


def _recovery_dir_op(dfd: int, rdir: Path) -> dict[str, Any]:
    return {"dir_fd": dfd} if _RECOVERY_DIR_FD_OK else {}


def _recovery_entry_path(dfd: int, rdir: Path, name: str) -> str:
    return name if _RECOVERY_DIR_FD_OK else str(rdir / name)


def _scan_recovery_dir(
    dfd: int,
    rdir: Path,
    account: str,
    warn: Callable[[str], None] | None,
    others: list[str] | None = None,
) -> tuple[list[tuple[OAuthTokenRecord, float, str]], list[str]]:
    """V2: `(records, bad names)` of `account` in an opened recovery folder; quarantines unreadable records.

    Each file is opened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and checked on its descriptor: a regular file of
    this user, no group/other bits, one link, at most `_RECOVERY_MAX_BYTES`. A file that fails is left alone
    (warned about once). One that passes but is not a JSON recovery record is renamed `<name>.bad` (0600),
    never read again, and removed with the others when the credential is deleted.
    """
    name_re = _recovery_file_name_re(account)
    temp_re = _recovery_temp_name_re(account)
    try:
        names = sorted(os.listdir(dfd if _RECOVERY_DIR_FD_OK else rdir))
    except OSError:
        return [], []
    found: list[tuple[OAuthTokenRecord, float, str]] = []
    bad: list[str] = []
    for name in names:
        if temp_re.fullmatch(name):
            # A write in progress takes milliseconds; an old temporary file was left by a crash.
            with contextlib.suppress(OSError):
                tst = os.lstat(_recovery_entry_path(dfd, rdir, name), **_recovery_dir_op(dfd, rdir))
                if time.time() - tst.st_mtime > _RECOVERY_TEMP_MAX_AGE_S:
                    os.unlink(_recovery_entry_path(dfd, rdir, name), **_recovery_dir_op(dfd, rdir))
            continue
        m = name_re.fullmatch(name)
        if m is None:
            continue
        if m.group(1):
            bad.append(name)
            continue
        path = rdir / name
        try:
            fd = os.open(
                _recovery_entry_path(dfd, rdir, name),
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                **_recovery_dir_op(dfd, rdir),
            )
        except FileNotFoundError:
            continue
        except OSError as exc:
            reason = "a symbolic link" if exc.errno == errno.ELOOP else (exc.strerror or type(exc).__name__)
            _recovery_warn_once(warn, "file", path, f"ignoring recovery file {path}: {reason}")
            continue
        try:
            st = os.fstat(fd)
            problem = None
            if not stat.S_ISREG(st.st_mode):
                problem = "not a regular file"
            elif st.st_uid != os.getuid():
                problem = f"owned by another user (uid {st.st_uid})"
            elif st.st_mode & 0o077:
                problem = f"open to group or others (mode {stat.S_IMODE(st.st_mode):o})"
            elif st.st_nlink != 1:
                problem = f"has {st.st_nlink} hard links"
            elif st.st_size > _RECOVERY_MAX_BYTES:
                problem = f"larger than {_RECOVERY_MAX_BYTES} bytes"
            raw = b""
            if problem is None:
                chunks: list[bytes] = []
                total = 0
                while total <= _RECOVERY_MAX_BYTES:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                raw = b"".join(chunks)
                if total > _RECOVERY_MAX_BYTES:
                    problem = f"larger than {_RECOVERY_MAX_BYTES} bytes"
            if problem is not None:
                _recovery_warn_once(warn, "file", path, f"ignoring recovery file {path}: {problem}")
                continue
            rec: OAuthTokenRecord | None = None
            saved_at = 0.0
            other_account = False
            try:
                data = json.loads(raw.decode("utf-8"))
                if isinstance(data, dict) and isinstance(data.get("account"), str) and data["account"] != account:
                    other_account = True  # another account whose name maps to the same file prefix
                elif isinstance(data, dict) and data.get("account") == account and isinstance(data.get("record"), dict):
                    rec = OAuthTokenRecord.from_dict(data["record"])
                    saved_at = float(data.get("saved_at") or 0.0)
                    if not math.isfinite(saved_at):
                        rec = None
            except Exception:  # noqa: BLE001 - anything that is not a valid record is quarantined
                rec = None
            if other_account:
                if others is not None:
                    others.append(name)
                continue
            if rec is None:
                try:
                    with contextlib.suppress(OSError):
                        os.fchmod(fd, 0o600)
                    os.rename(
                        _recovery_entry_path(dfd, rdir, name),
                        _recovery_entry_path(dfd, rdir, name + ".bad"),
                        **({"src_dir_fd": dfd, "dst_dir_fd": dfd} if _RECOVERY_DIR_FD_OK else {}),
                    )
                    bad.append(name + ".bad")
                    _recovery_warn(warn, f"recovery file {path} is not a valid token record; renamed it to {name}.bad")
                except OSError as exc:
                    _recovery_warn_once(
                        warn, "file", path,
                        f"recovery file {path} is not a valid token record and could not be renamed "
                        f"({exc.strerror or type(exc).__name__})",
                    )
                continue
            found.append((rec, saved_at, name))
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)
    found.sort(key=lambda t: (t[0].generation, t[1]), reverse=True)
    return found, bad


def _unlink_recovery_names(dfd: int, rdir: Path, names: Iterable[str]) -> int:
    removed = 0
    for name in names:
        with contextlib.suppress(OSError):
            os.unlink(_recovery_entry_path(dfd, rdir, name), **_recovery_dir_op(dfd, rdir))
            removed += 1
    return removed


def write_recovery_file(account: str, record: OAuthTokenRecord, *, recovery_dir: Path | str) -> Path:
    """Write a `0o600` recovery JSON file (full record) in a `0o700` folder (T13/U9; decision G5).

    V2: the folder is opened `O_NOFOLLOW` and must be ours; the file is created `O_EXCL | O_NOFOLLOW` in it.
    """
    rdir = Path(recovery_dir).expanduser()
    if rdir.is_symlink():
        raise OAuthStoreError(f"Refusing symlink recovery directory {rdir}")
    _ensure_private_parent_dir(rdir.parent)
    with contextlib.suppress(FileExistsError):
        os.mkdir(rdir, 0o700)
    try:
        dfd = os.open(rdir, _RECOVERY_DIR_FLAGS)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OAuthStoreError(f"Refusing symlink recovery directory {rdir}") from None
        raise OAuthStoreError(f"Recovery path is not a directory: {rdir}") from None
    try:
        dst = os.fstat(dfd)
        if not stat.S_ISDIR(dst.st_mode):
            raise OAuthStoreError(f"Recovery path is not a directory: {rdir}")
        if dst.st_uid != os.getuid():
            raise OAuthStoreError(f"Refusing recovery directory owned by another user: {rdir}")
        os.fchmod(dfd, 0o700)
        name = f"{_recovery_safe_name(account)}-{int(time.time())}-{secrets.token_hex(4)}.json"
        tmp_name = f".{name}.tmp"
        payload = (
            json.dumps(
                {"account": account, "saved_at": time.time(), "record": record.to_dict()},
                indent=2,
                sort_keys=True,
                ensure_ascii=True,
            )
            + "\n"
        ).encode("utf-8")
        fd = os.open(
            _recovery_entry_path(dfd, rdir, tmp_name),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            **_recovery_dir_op(dfd, rdir),
        )
        try:
            try:
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
                view = memoryview(payload)
                written = 0
                while written < len(payload):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write to recovery file")
                    written += n
                os.fsync(fd)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
            # Only a complete file ever carries a recovery name (a scan never sees it half written).
            os.rename(
                _recovery_entry_path(dfd, rdir, tmp_name),
                _recovery_entry_path(dfd, rdir, name),
                **({"src_dir_fd": dfd, "dst_dir_fd": dfd} if _RECOVERY_DIR_FD_OK else {}),
            )
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(_recovery_entry_path(dfd, rdir, tmp_name), **_recovery_dir_op(dfd, rdir))
            raise
        with contextlib.suppress(OSError):
            os.fsync(dfd)
    finally:
        with contextlib.suppress(OSError):
            os.close(dfd)
    return rdir / name


def _recovery_files_for(
    recovery_dir: Path | str | None, account: str, *, warn: Callable[[str], None] | None = None
) -> list[tuple[OAuthTokenRecord, float, Path]]:
    """Every recovery record of `account` that passes the V2 checks, newest first."""
    with _open_recovery_dir(recovery_dir, warn) as opened:
        if opened is None:
            return []
        dfd, rdir = opened
        found, _bad = _scan_recovery_dir(dfd, rdir, account, warn)
    return [(rec, saved_at, rdir / name) for rec, saved_at, name in found]


def has_recovery_file(recovery_dir: Path | str | None, account: str) -> bool:
    return bool(_recovery_files_for(recovery_dir, account))


def discard_recovery_files(
    recovery_dir: Path | str | None,
    account: str,
    *,
    up_to_generation: int | None = None,
    warn: Callable[[str], None] | None = None,
) -> int:
    """Delete recovery files for `account` (only those at or below `up_to_generation`, when given).

    V2: without `up_to_generation` (the credential is being deleted) the quarantined `.bad` files go too.
    """
    with _open_recovery_dir(recovery_dir, warn) as opened:
        if opened is None:
            return 0
        dfd, rdir = opened
        others: list[str] = []
        found, bad = _scan_recovery_dir(dfd, rdir, account, warn, others)
        if up_to_generation is not None:
            names = [n for rec, _s, n in found if rec.generation <= up_to_generation]
            return _unlink_recovery_names(dfd, rdir, names)
        # The credential is being deleted: every file of the account goes, also those the scan refused
        # (open to group or others, extra links, too large), quarantined and temporary ones, without
        # reading them (unlink never follows a symlink). Only a readable record of another account whose
        # name maps to the same prefix is kept.
        name_re, temp_re = _recovery_file_name_re(account), _recovery_temp_name_re(account)
        try:
            listed = os.listdir(dfd if _RECOVERY_DIR_FD_OK else rdir)
        except OSError:
            listed = [n for _r, _s, n in found] + bad
        keep = set(others)
        names = [n for n in listed if n not in keep and (name_re.fullmatch(n) or temp_re.fullmatch(n))]
        return _unlink_recovery_names(dfd, rdir, names)


def _record_supersedes(newer: OAuthTokenRecord, older: OAuthTokenRecord) -> bool:
    """True if `newer` should replace `older` in the store (generation first, then `updated_at`)."""
    if newer.generation != older.generation:
        return newer.generation > older.generation
    if newer.access_token == older.access_token and newer.refresh_token == older.refresh_token:
        return False
    return (newer.updated_at or 0.0) > (older.updated_at or 0.0)


def import_recovery_file(
    store: OAuthTokenStore,
    account: str,
    *,
    recovery_dir: Path | str | None,
    matches: Callable[[OAuthTokenRecord], bool] | None = None,
    warn: Callable[[str], None] | None = None,
) -> tuple[str, OAuthTokenRecord | None, str | None]:
    """U9 (G5): move the newest recovery record for `account` into `store`, then delete the files.

    The caller holds the account's refresh lock. Returns `(status, record, error)`, status one of
    `none` (no file), `imported` (saved, files deleted), `stale` (the store already holds something at
    least as new; files deleted) or `failed` (could not be saved; files kept, `record` is the newest one).
    V2: `matches` is the provider's address-binding check (the one a stored record gets before use); a
    record it refuses is deleted with a warning and never imported. Only files up to the generation that was
    imported (or found stale) are deleted, so a newer file written meanwhile survives.
    """
    with _open_recovery_dir(recovery_dir, warn) as opened:
        if opened is None:
            return "none", None, None
        dfd, rdir = opened
        files, _bad = _scan_recovery_dir(dfd, rdir, account, warn)
        if matches is not None:
            kept: list[tuple[OAuthTokenRecord, float, str]] = []
            for rec, saved_at, name in files:
                ok = False
                with contextlib.suppress(Exception):
                    ok = bool(matches(rec))
                if ok:
                    kept.append((rec, saved_at, name))
                    continue
                _unlink_recovery_names(dfd, rdir, [name])
                _recovery_warn(
                    warn, f"deleted recovery file {rdir / name}: its token is bound to another address than the provider"
                )
            files = kept
        if not files:
            return "none", None, None
        newest = files[0][0]
        up_to = newest.generation
        secrets_to_redact = (newest.access_token, newest.refresh_token, newest.client_secret)
        try:
            stored = store.load(account)
        except Exception as exc:  # noqa: BLE001 - reported to the caller, files kept
            err = sanitize_secret_text(str(exc) or type(exc).__name__, secrets_to_redact=secrets_to_redact, scrub_b64_slices=True)
            return "failed", newest, err
        if stored is not None and not _record_supersedes(newest, stored):
            _unlink_recovery_names(dfd, rdir, [n for rec, _s, n in files if rec.generation <= up_to])
            return "stale", None, None
        try:
            store.save(account, newest)
        except Exception as exc:  # noqa: BLE001 - reported to the caller, files kept
            err = sanitize_secret_text(str(exc) or type(exc).__name__, secrets_to_redact=secrets_to_redact, scrub_b64_slices=True)
            return "failed", newest, err
        # V2: only the files this import covers; one written meanwhile with a higher generation stays.
        found_now, _ = _scan_recovery_dir(dfd, rdir, account, warn)
        _unlink_recovery_names(dfd, rdir, [n for rec, _s, n in found_now if rec.generation <= up_to])
    return "imported", newest, None


def new_login_generation(
    store: OAuthTokenStore | None,
    account: str,
    *,
    recovery_dir: Path | str | None,
    min_generation: int = 0,
    warn: Callable[[str], None] | None = None,
) -> int:
    """V2: the generation of a new login: 1 + the highest one in the stored record and in any recovery file.

    Called under the account lock, then the login is saved and `discard_recovery_files(..., up_to_generation=)`
    runs, so no older recovery file can ever win the generation comparison against the new login.
    """
    gen = max(0, int(min_generation))
    if store is not None:
        with contextlib.suppress(Exception):
            prior = store.load(account)
            if prior is not None:
                gen = max(gen, prior.generation + 1)
    for rec, _saved_at, _path in _recovery_files_for(recovery_dir, account, warn=warn):
        gen = max(gen, rec.generation + 1)
    return gen


@contextlib.contextmanager
def cross_process_lock(lock_path: Path | str, *, timeout_s: float = REFRESH_LOCK_TIMEOUT_S) -> Any:
    """Acquire a bounded-deadline thread + cross-process flock on a `0o600` lock file (T13).

    Creates missing parent directories with `0o700` without modifying permissions on
    any pre-existing parent directory. Polls `fcntl.flock(fd, LOCK_EX | LOCK_NB)`
    until `timeout_s` elapses, raising `TimeoutError` rather than hanging forever.
    """
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("timeout_s must be a positive finite number")
    deadline = time.monotonic() + float(timeout_s)

    path = Path(lock_path).expanduser()
    lock_key = os.path.abspath(str(path))
    with _CROSS_PROCESS_LOCKS_GUARD:
        tlock = _CROSS_PROCESS_LOCKS.get(lock_key)
        if tlock is None:
            tlock = threading.Lock()
            _CROSS_PROCESS_LOCKS[lock_key] = tlock

    acquired_tlock = tlock.acquire(timeout=max(0.0, deadline - time.monotonic()))
    if not acquired_tlock:
        raise TimeoutError(f"timed out after {timeout_s:.2f}s waiting for lock {path}")

    try:
        try:
            _ensure_private_parent_dir(path.parent)
        except OSError as exc:
            raise OAuthStoreError(
                f"failed to prepare lock directory {path.parent}: {exc.strerror or type(exc).__name__}"
            ) from None

        fd: int | None = None
        try:
            open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, open_flags, 0o600)
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            if fcntl is not None:
                poll_interval = 0.01
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError(
                                f"timed out after {timeout_s:.2f}s waiting for cross-process lock {path}"
                            ) from None
                        time.sleep(min(poll_interval, remaining))
                        poll_interval = min(0.05, poll_interval * 1.5)
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                raise TimeoutError(
                                    f"timed out after {timeout_s:.2f}s waiting for cross-process lock {path}"
                                ) from None
                            time.sleep(min(poll_interval, remaining))
                            poll_interval = min(0.05, poll_interval * 1.5)
                        else:
                            raise
        except TimeoutError:
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise
        except OSError as exc:
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise OAuthStoreError(
                f"failed to acquire lock file {path}: {exc.strerror or type(exc).__name__}"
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
        tlock.release()


def _validate_account_name(account: str) -> str:
    if not isinstance(account, str) or not account.strip():
        raise OAuthStoreError("token store account must be a non-empty string")
    return account


class FileTokenStore:
    """Private `0o600` JSON file token store with cross-process flock and atomic replacement."""

    backend_name = "file"

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path is not None else default_token_file()
        self._lock = threading.Lock()
        self._lock_path = Path(f"{self.path}.lock")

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
                raise OAuthStoreError(
                    f"failed to lock token file {self.path}: {exc.strerror or type(exc).__name__}"
                ) from None
            try:
                yield
            finally:
                if fcntl is not None:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(fd)

    def _read_all_locked(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError as exc:
            raise OAuthStoreError(
                f"failed to read token file {self.path}: {exc.strerror or type(exc).__name__}"
            ) from None
        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise OAuthStoreError(
                f"token file {self.path} contains invalid JSON ({type(exc).__name__})"
            ) from None
        if not isinstance(parsed, Mapping):
            raise OAuthStoreError(f"token file {self.path} must contain a JSON object")
        return {
            key: dict(val)
            for key, val in parsed.items()
            if isinstance(key, str) and isinstance(val, Mapping)
        }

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
            raise OAuthStoreError(
                f"failed to prepare token directory {parent}: {exc.strerror or type(exc).__name__}"
            ) from None

    def _write_all_locked(self, data: Mapping[str, Mapping[str, Any]]) -> None:
        self._ensure_private_parent_locked()
        serialized = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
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
            raise OAuthStoreError(
                f"failed to write token file {self.path}: {exc.strerror or type(exc).__name__}"
            ) from None
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink()

    def load(self, account: str) -> OAuthTokenRecord | None:
        key = _validate_account_name(account)
        with self._file_lock(exclusive=False, create_parent=False):
            data = self._read_all_locked()
        raw_record = data.get(key)
        if raw_record is None or raw_record.get("__type__") == "raw_secret":
            return None
        return OAuthTokenRecord.from_dict(raw_record)

    def save(self, account: str, record: OAuthTokenRecord) -> None:
        key = _validate_account_name(account)
        with self._file_lock(exclusive=True, create_parent=True):
            data = self._read_all_locked()
            data[key] = record.to_dict()
            self._write_all_locked(data)

    def delete(self, account: str) -> bool:
        key = _validate_account_name(account)
        with self._file_lock(exclusive=True, create_parent=False):
            if not self.path.exists():
                return False
            data = self._read_all_locked()
            if key not in data:
                return False
            del data[key]
            self._write_all_locked(data)
            return True

    def save_raw_secret(self, account: str, secret_str: str) -> None:
        key = _validate_account_name(account)
        if not isinstance(secret_str, str) or not secret_str:
            raise OAuthStoreError("raw secret must be a non-empty string")
        with self._file_lock(exclusive=True, create_parent=True):
            data = self._read_all_locked()
            data[key] = {"__type__": "raw_secret", "value": secret_str}
            self._write_all_locked(data)

    def load_raw_secret(self, account: str) -> str | None:
        key = _validate_account_name(account)
        with self._file_lock(exclusive=False, create_parent=False):
            data = self._read_all_locked()
        entry = data.get(key)
        if entry is None:
            return None
        if entry.get("__type__") == "raw_secret":
            val = entry.get("value")
            return val if isinstance(val, str) and val else None
        return None

    def delete_raw_secret(self, account: str) -> bool:
        return self.delete(account)


class InMemoryTokenStore:
    """Thread-safe in-memory token store for unit tests."""

    backend_name = "memory"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, OAuthTokenRecord] = {}
        self._raw_secrets: dict[str, str] = {}

    def load(self, account: str) -> OAuthTokenRecord | None:
        key = _validate_account_name(account)
        with self._lock:
            return self._records.get(key)

    def save(self, account: str, record: OAuthTokenRecord) -> None:
        key = _validate_account_name(account)
        with self._lock:
            self._records[key] = record

    def delete(self, account: str) -> bool:
        key = _validate_account_name(account)
        with self._lock:
            return self._records.pop(key, None) is not None

    def save_raw_secret(self, account: str, secret_str: str) -> None:
        key = _validate_account_name(account)
        if not isinstance(secret_str, str) or not secret_str:
            raise OAuthStoreError("raw secret must be a non-empty string")
        with self._lock:
            self._raw_secrets[key] = secret_str

    def load_raw_secret(self, account: str) -> str | None:
        key = _validate_account_name(account)
        with self._lock:
            return self._raw_secrets.get(key)

    def delete_raw_secret(self, account: str) -> bool:
        key = _validate_account_name(account)
        with self._lock:
            return self._raw_secrets.pop(key, None) is not None


def build_token_store(
    mode: str = "auto",
    *,
    keychain_service: str = DEFAULT_KEYCHAIN_SERVICE,
    token_file: Path | str | None = None,
    platform: str | None = None,
) -> OAuthTokenStore:
    """Construct the requested token store (`auto`, `keychain`, or `file`)."""
    try:
        validate_keychain_service(keychain_service)
    except ValueError as exc:
        raise OAuthStoreError(str(exc)) from None
    active_platform = (sys.platform if platform is None else platform).lower()
    resolved_file = Path(token_file).expanduser() if token_file is not None else default_token_file()
    if mode == "file":
        return FileTokenStore(resolved_file)
    if mode == "keychain":
        if active_platform != "darwin":
            raise OAuthStoreError("keychain token store is only supported on macOS")
        return MacOSKeychainStore(service=keychain_service)
    if mode == "auto":
        if active_platform == "darwin":
            return MacOSKeychainStore(service=keychain_service)
        return FileTokenStore(resolved_file)
    raise OAuthStoreError(f"unsupported token store mode: {mode!r}")


def _extract_www_authenticate_headers(headers: Any) -> list[str]:
    if headers is None:
        return []
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        vals = get_all("WWW-Authenticate") or []
        return [str(v) for v in vals if isinstance(v, str)]
    val = headers.get("WWW-Authenticate") if hasattr(headers, "get") else None
    return [str(val)] if isinstance(val, str) else []


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject any HTTP 3xx redirect so OAuth credentials and requests never redirect."""

    def _reject_redirect(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        _ = (code, msg)
        with contextlib.suppress(Exception):
            fp.close()
        location = ""
        if headers is not None and hasattr(headers, "get"):
            location = str(headers.get("Location") or headers.get("URI") or "").strip()
        target_host = ""
        if location:
            with contextlib.suppress(ValueError):
                target_host = (urlsplit(location).hostname or "").lower()
        if not target_host:
            with contextlib.suppress(ValueError):
                target_host = (urlsplit(req.full_url).hostname or "").lower()
        raise OAuthError(
            f"Upstream OAuth server redirected to {target_host!r}; redirects are disabled"
        )

    http_error_301 = _reject_redirect
    http_error_302 = _reject_redirect
    http_error_303 = _reject_redirect
    http_error_307 = _reject_redirect
    http_error_308 = _reject_redirect


class _DeadlineSocket:
    """Socket wrapper enforcing a monotonic wall-clock deadline across connect/headers/body (T15)."""

    __slots__ = ("_sock", "_deadline")

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline

    def _apply_deadline(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("OAuth HTTP request exceeded total wall-clock deadline.")
        self._sock.settimeout(max(0.001, remaining))
        return remaining

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        self._apply_deadline()
        if flags == 0:
            return self._sock.recv(bufsize)
        return self._sock.recv(bufsize, flags)

    def recv_into(self, buffer: Any, nbytes: int | None = None, flags: int = 0) -> int:
        self._apply_deadline()
        if nbytes is None and flags == 0:
            return self._sock.recv_into(buffer)
        if flags == 0:
            return self._sock.recv_into(buffer, nbytes)
        return self._sock.recv_into(buffer, 0 if nbytes is None else nbytes, flags)

    def send(self, data: Any, flags: int = 0) -> int:
        self._apply_deadline()
        if flags == 0:
            return self._sock.send(data)
        return self._sock.send(data, flags)

    def sendall(self, data: Any, flags: int = 0) -> None:
        view = memoryview(data).cast("B")
        total = len(view)
        sent = 0
        while sent < total:
            self._apply_deadline()
            n = self._sock.send(view[sent:]) if flags == 0 else self._sock.send(view[sent:], flags)
            if n <= 0:
                raise OSError("Socket connection broken during sendall")
            sent += n

    def makefile(
        self,
        mode: str = "r",
        buffering: int | None = None,
        *,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
    ) -> Any:
        if not set(mode) <= {"r", "w", "b"}:
            raise ValueError(f"invalid mode {mode!r} (only r, w, b allowed)")
        writing = "w" in mode
        reading = "r" in mode or not writing
        binary = "b" in mode
        rawmode = ("r" if reading else "") + ("w" if writing else "")
        raw = socket.SocketIO(self, rawmode)
        self._sock._io_refs += 1  # type: ignore[attr-defined]
        if buffering is None or buffering < 0:
            buffering = io.DEFAULT_BUFFER_SIZE
        if buffering == 0:
            if not binary:
                raise ValueError("unbuffered streams must be binary")
            return raw
        if reading and writing:
            buf: Any = io.BufferedRWPair(raw, raw, buffering)
        elif reading:
            buf = io.BufferedReader(raw, buffering)
        else:
            buf = io.BufferedWriter(raw, buffering)
        if binary:
            return buf
        encoding = io.text_encoding(encoding)
        text = io.TextIOWrapper(buf, encoding, errors, newline)
        text.mode = mode
        return text

    def settimeout(self, value: float | None) -> None:
        if value is None:
            self._sock.settimeout(None)
            return
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            self._sock.settimeout(0.001)
        else:
            self._sock.settimeout(max(0.001, min(float(value), remaining)))

    def close(self) -> None:
        self._sock.close()

    def _decref_socketios(self) -> None:
        self._sock._decref_socketios()  # type: ignore[attr-defined]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def _connect_pinned_ip(
    ip: str,
    port: int,
    timeout: Any,
    source_address: tuple[str, int] | None = None,
) -> socket.socket:
    addr_obj = ipaddress.ip_address(ip)
    family = socket.AF_INET6 if addr_obj.version == 6 else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
            sock.settimeout(timeout)
        if source_address:
            sock.bind(source_address)
        sock.connect(sockaddr)
        return sock
    except BaseException:
        with contextlib.suppress(OSError):
            sock.close()
        raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting to pre-validated IP(s) with total wall-clock deadline (T15)."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ips: Sequence[str] = (),
        deadline: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ips = tuple(pinned_ips)
        self._deadline = deadline

    def connect(self) -> None:
        last_exc: OSError | None = None
        raw_sock: socket.socket | None = None
        for ip in self._pinned_ips:
            if self._deadline is not None:
                remaining = self._deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("OAuth HTTP request exceeded total wall-clock deadline.")
                conn_timeout: Any = max(0.001, remaining)
            else:
                conn_timeout = self.timeout
            try:
                raw_sock = _connect_pinned_ip(ip, self.port, conn_timeout, self.source_address)
                break
            except OSError as exc:
                last_exc = exc
                if self._deadline is not None and time.monotonic() >= self._deadline:
                    raise TimeoutError(
                        "OAuth HTTP request exceeded total wall-clock deadline."
                    ) from exc
        if raw_sock is None:
            if last_exc is not None:
                raise last_exc
            raise OSError(f"No validated IP addresses available for {self.host!r}")
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as exc:
            if exc.errno != errno.ENOPROTOOPT:
                with contextlib.suppress(OSError):
                    raw_sock.close()
                raise
        self.sock = _DeadlineSocket(raw_sock, self._deadline) if self._deadline is not None else raw_sock
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to pre-validated IP(s) with TLS SNI and total deadline (T15)."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ips: Sequence[str] = (),
        deadline: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ips = tuple(pinned_ips)
        self._deadline = deadline

    def connect(self) -> None:
        last_exc: OSError | None = None
        raw_sock: socket.socket | None = None
        for ip in self._pinned_ips:
            if self._deadline is not None:
                remaining = self._deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("OAuth HTTP request exceeded total wall-clock deadline.")
                conn_timeout: Any = max(0.001, remaining)
            else:
                conn_timeout = self.timeout
            try:
                raw_sock = _connect_pinned_ip(ip, self.port, conn_timeout, self.source_address)
                break
            except OSError as exc:
                last_exc = exc
                if self._deadline is not None and time.monotonic() >= self._deadline:
                    raise TimeoutError(
                        "OAuth HTTP request exceeded total wall-clock deadline."
                    ) from exc
        if raw_sock is None:
            if last_exc is not None:
                raise last_exc
            raise OSError(f"No validated IP addresses available for {self.host!r}")
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as exc:
            if exc.errno != errno.ENOPROTOOPT:
                with contextlib.suppress(OSError):
                    raw_sock.close()
                raise
        if self._tunnel_host:
            self.sock = (
                _DeadlineSocket(raw_sock, self._deadline) if self._deadline is not None else raw_sock
            )
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self.host
        try:
            if self._deadline is not None:
                remaining = self._deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("OAuth HTTP request exceeded total wall-clock deadline.")
                raw_sock.settimeout(max(0.001, remaining))
            tls_sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)
        except BaseException:
            with contextlib.suppress(OSError):
                raw_sock.close()
            raise
        if self._deadline is not None and time.monotonic() >= self._deadline:
            with contextlib.suppress(OSError):
                tls_sock.close()
            raise TimeoutError("OAuth HTTP request exceeded total wall-clock deadline.")
        self.sock = _DeadlineSocket(tls_sock, self._deadline) if self._deadline is not None else tls_sock


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(
        self,
        pinned_ips: Sequence[str],
        *,
        deadline: float | None = None,
        debuglevel: int = 0,
    ) -> None:
        super().__init__(debuglevel=debuglevel)
        self._pinned_ips = tuple(pinned_ips)
        self._deadline = deadline

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(
            _PinnedHTTPConnection,
            req,
            pinned_ips=self._pinned_ips,
            deadline=self._deadline,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(
        self,
        pinned_ips: Sequence[str],
        context: ssl.SSLContext | None = None,
        *,
        deadline: float | None = None,
        debuglevel: int = 0,
    ) -> None:
        super().__init__(debuglevel=debuglevel, context=context)
        self._pinned_ips = tuple(pinned_ips)
        self._deadline = deadline

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(
            _PinnedHTTPSConnection,
            req,
            context=self._context,
            pinned_ips=self._pinned_ips,
            deadline=self._deadline,
        )


def _url_origin(url: str | None) -> tuple[str, str, int] | None:
    """Return canonical `(scheme, host, port)` origin tuple for an http(s) URL."""
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    hostname = (parts.hostname or "").lower().rstrip(".")
    if not hostname:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return (scheme, hostname, effective_port)


def _same_origin(url_a: str | None, url_b: str | None) -> bool:
    orig_a = _url_origin(url_a)
    orig_b = _url_origin(url_b)
    return orig_a is not None and orig_b is not None and orig_a == orig_b


def _validate_revocation_endpoint_origin(
    revocation_endpoint: str | None,
    *,
    token_endpoint: str | None,
    issuer: str | None,
    allow_loopback: bool,
) -> str | None:
    """Validate revocation_endpoint URL and require exact `(scheme, host, port)` match with token_endpoint or issuer (T6)."""
    cleaned = _opt_str(revocation_endpoint)
    if not cleaned:
        return None
    try:
        validated = validate_discovered_url(cleaned, allow_loopback=allow_loopback)
    except ValueError:
        return None
    if _same_origin(validated, token_endpoint) or _same_origin(validated, issuer):
        return validated
    return None


def _validate_oauth_endpoint_url(
    url: str,
    label: str,
    *,
    resolve_dns: bool = True,
    allow_loopback: bool = False,
) -> str:
    try:
        validated = validate_discovered_url(url, allow_loopback=allow_loopback)
        if resolve_dns:
            resolve_and_validate_host(validated, allow_private=False, allow_loopback=allow_loopback)
    except ValueError as exc:
        raise OAuthDiscoveryError(f"invalid {label}: {exc}") from None
    return validated


def _normalize_issuer(url: str) -> str:
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    netloc = _format_netloc(scheme, parts)
    path = parts.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, "", ""))


def _urlopen(
    req: urllib.request.Request,
    *,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
    allow_private: bool = False,
    allow_loopback: bool = False,
    deadline: float | None = None,
) -> Any:
    effective_deadline = (
        deadline if deadline is not None else (time.monotonic() + max(0.001, float(timeout)))
    )
    remaining = effective_deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("OAuth HTTP request exceeded total wall-clock deadline.")

    url = req.full_url
    try:
        if allow_private:
            validate_mcp_url(url, allow_private_https=True)
            validated_ips = resolve_and_validate_host(
                url, allow_private=True, allow_loopback=True
            )
        else:
            validate_discovered_url(url, allow_loopback=allow_loopback)
            validated_ips = resolve_and_validate_host(
                url, allow_private=False, allow_loopback=allow_loopback
            )
    except ValueError as exc:
        raise OAuthError(str(exc)) from None

    remaining = effective_deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("OAuth HTTP request exceeded total wall-clock deadline.")

    ctx = ssl_context if ssl_context is not None else default_ssl_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPHandler(validated_ips, deadline=effective_deadline),
        _PinnedHTTPSHandler(validated_ips, context=ctx, deadline=effective_deadline),
        _NoRedirectHandler(),
    )
    return opener.open(req, timeout=max(0.001, remaining))


def _probe_mcp_www_authenticate(
    mcp_url: str,
    *,
    timeout: float,
    headers: Mapping[str, str] | None,
    ssl_context: ssl.SSLContext | None,
) -> tuple[list[str], list[str]]:
    attempted = [mcp_url]
    base_headers = {
        k: v for k, v in (headers or {}).items() if k.lower() != "authorization"
    }
    post_headers = dict(base_headers)
    post_headers.update(
        {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": DEFAULT_USER_AGENT,
        }
    )
    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "databeets-bouncer", "version": __version__},
            },
        }
    ).encode("utf-8")

    status: int | None = None
    www_headers: list[str] = []
    post_req = urllib.request.Request(mcp_url, data=init_body, headers=post_headers, method="POST")
    try:
        with _urlopen(
            post_req,
            timeout=timeout,
            ssl_context=ssl_context,
            allow_private=True,
        ) as resp:
            status = getattr(resp, "status", 200)
            www_headers = _extract_www_authenticate_headers(resp.headers)
    except urllib.error.HTTPError as exc:
        status = exc.code
        www_headers = _extract_www_authenticate_headers(exc.headers)
        with contextlib.suppress(Exception):
            exc.close()
    except (urllib.error.URLError, OSError, TimeoutError):
        return www_headers, attempted

    if not www_headers and status != 401:
        get_headers = dict(base_headers)
        get_headers.update(
            {
                "Accept": "text/event-stream",
                "User-Agent": DEFAULT_USER_AGENT,
            }
        )
        get_req = urllib.request.Request(mcp_url, headers=get_headers, method="GET")
        try:
            with _urlopen(
                get_req,
                timeout=timeout,
                ssl_context=ssl_context,
                allow_private=True,
            ) as resp:
                www_headers = _extract_www_authenticate_headers(resp.headers)
        except urllib.error.HTTPError as exc:
            www_headers = _extract_www_authenticate_headers(exc.headers)
            with contextlib.suppress(Exception):
                exc.close()
        except (urllib.error.URLError, OSError, TimeoutError):
            pass

    return www_headers, attempted


def _fetch_json_document(
    url: str,
    *,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
    allow_loopback: bool = False,
) -> Mapping[str, Any] | None:
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": DEFAULT_USER_AGENT},
        method="GET",
    )
    try:
        with _urlopen(
            req,
            timeout=timeout,
            ssl_context=ssl_context,
            allow_loopback=allow_loopback,
        ) as resp:
            status = getattr(resp, "status", 200)
            if not 200 <= status < 300:
                return None
            raw = resp.read(_MAX_HTTP_BYTES)
    except urllib.error.HTTPError as exc:
        with contextlib.suppress(Exception):
            exc.close()
        return None
    except (urllib.error.URLError, OSError, TimeoutError):
        return None

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, Mapping) else None


def _dedupe_urls(urls: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in urls:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _origin_and_path(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    netloc = _format_netloc(scheme, parts)
    return f"{scheme}://{netloc}", parts.path.rstrip("/")


def _str_tuple_from_json(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item.strip() for item in value if isinstance(item, str) and item.strip())


def _parse_protected_resource_metadata(
    data: Mapping[str, Any],
    *,
    allow_loopback: bool = False,
) -> OAuthProtectedResourceMetadata | None:
    resource = _opt_str(data.get("resource"))
    raw_servers = _str_tuple_from_json(data.get("authorization_servers"))
    auth_servers = tuple(
        _validate_oauth_endpoint_url(
            s,
            "authorization_server",
            resolve_dns=False,
            allow_loopback=allow_loopback,
        )
        for s in raw_servers
    )
    scopes_supported = _str_tuple_from_json(data.get("scopes_supported"))
    if not auth_servers and not resource:
        return None
    return OAuthProtectedResourceMetadata(
        resource=resource,
        authorization_servers=auth_servers,
        scopes_supported=scopes_supported,
    )


def _parse_server_metadata(
    data: Mapping[str, Any],
    *,
    expected_issuer: str | None = None,
    allow_unverified_pkce: bool = False,
    allow_loopback: bool = False,
) -> OAuthServerMetadata | None:
    auth_ep = _opt_str(data.get("authorization_endpoint"))
    token_ep = _opt_str(data.get("token_endpoint"))
    if not auth_ep or not token_ep:
        return None

    # S6 + C7 + R16: strictly validate all discovered endpoints before accepting them.
    auth_ep = _validate_oauth_endpoint_url(
        auth_ep, "authorization_endpoint", resolve_dns=True, allow_loopback=allow_loopback
    )
    token_ep = _validate_oauth_endpoint_url(
        token_ep, "token_endpoint", resolve_dns=True, allow_loopback=allow_loopback
    )

    # C5: RFC 8414 §3.3 exact issuer verification.
    meta_issuer = _opt_str(data.get("issuer"))
    if expected_issuer is not None:
        if not meta_issuer:
            raise OAuthDiscoveryError(
                "authorization server metadata is missing required 'issuer' field"
            )
        issuer_parts = urlsplit(meta_issuer)
        if issuer_parts.query or issuer_parts.fragment:
            raise OAuthDiscoveryError(
                f"authorization server metadata 'issuer' ({meta_issuer!r}) must not contain query or fragment"
            )
        if not hmac.compare_digest(
            _normalize_issuer(meta_issuer),
            _normalize_issuer(expected_issuer),
        ):
            raise OAuthDiscoveryError(
                f"authorization server metadata 'issuer' ({meta_issuer!r}) "
                f"does not match expected issuer ({expected_issuer!r})"
            )

    # C6: require PKCE S256 advertisement unless explicitly overridden.
    raw_cc = data.get("code_challenge_methods_supported")
    if raw_cc is not None:
        if not isinstance(raw_cc, list):
            raise OAuthDiscoveryError(
                "authorization server metadata has invalid code_challenge_methods_supported"
            )
        cc_methods = _str_tuple_from_json(raw_cc)
        if "S256" not in cc_methods and not allow_unverified_pkce:
            raise OAuthDiscoveryError(
                "authorization server does not advertise PKCE S256 support "
                "(set allow_unverified_pkce = true in provider config to override)"
            )
    else:
        cc_methods = ()
        if not allow_unverified_pkce:
            raise OAuthDiscoveryError(
                "authorization server metadata does not advertise code_challenge_methods_supported "
                "(PKCE S256 required; set allow_unverified_pkce = true in provider config to override)"
            )

    reg_ep = _opt_str(data.get("registration_endpoint"))
    if reg_ep is not None:
        reg_ep = _validate_oauth_endpoint_url(
            reg_ep, "registration_endpoint", resolve_dns=True, allow_loopback=allow_loopback
        )
    rev_ep = _opt_str(data.get("revocation_endpoint"))
    if rev_ep is not None:
        rev_ep = _validate_oauth_endpoint_url(
            rev_ep, "revocation_endpoint", resolve_dns=True, allow_loopback=allow_loopback
        )
        # T6: only accept revocation_endpoint sharing exact (scheme, host, port) with token_endpoint or issuer.
        rev_ep = _validate_revocation_endpoint_origin(
            rev_ep,
            token_endpoint=token_ep,
            issuer=meta_issuer,
            allow_loopback=allow_loopback,
        )

    return OAuthServerMetadata(
        issuer=meta_issuer,
        authorization_endpoint=auth_ep,
        token_endpoint=token_ep,
        registration_endpoint=reg_ep,
        revocation_endpoint=rev_ep,
        code_challenge_methods_supported=cc_methods,
        token_endpoint_auth_methods_supported=_str_tuple_from_json(
            data.get("token_endpoint_auth_methods_supported")
        ),
        grant_types_supported=_str_tuple_from_json(data.get("grant_types_supported")),
        scopes_supported=_str_tuple_from_json(data.get("scopes_supported")),
        resource=_opt_str(data.get("resource")),
        authorization_response_iss_parameter_supported=(
            data.get("authorization_response_iss_parameter_supported") is True
        ),
    )


def _credential_url_key(url: Any) -> tuple[str, str, int, str, str, str, bool] | None:
    """P1: `(scheme, host, port, path, query, fragment, has_userinfo)` of an http(s) URL, normalised the way
    credential bindings compare: lower-case scheme and host, default port filled in, trailing slashes dropped.
    None for anything else (no host, bad port, whitespace or control characters)."""
    if not isinstance(url, str):
        return None
    raw = url.strip()
    if not raw or any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in raw):
        return None
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    has_userinfo = "@" in parts.netloc
    return scheme, host, port, (parts.path or "").rstrip("/"), parts.query, parts.fragment, has_userinfo


def resource_covers_mcp_url(resource: Any, mcp_url: Any) -> bool:
    """P1/U1: True if a token issued for the RFC 8707 `resource` may be sent to `mcp_url`.

    The use-time rule for a stored record (`discover_oauth` accepts a narrower set, RFC 9728 §3.3, and
    every value it accepts also passes this): same scheme, host and port, and the resource path equals the
    URL path or is a whole-segment prefix of it (`/mcp` covers `/mcp` and `/mcp/x`, not `/mcp2`; the
    origin covers every path). Refused: userinfo in either, a fragment in the resource, and a resource
    with a query unless it names exactly the same path and query; for a prefix match also dot segments
    and look-alikes (`%2e`, `..;`), encoded slashes or backslashes (`%2f`, `%5c`, a backslash) and `%25`
    in either path.
    """
    r = _credential_url_key(resource)
    u = _credential_url_key(mcp_url)
    if r is None or u is None or r[6] or u[6] or r[5]:  # a fragment of the URL itself is never sent
        return False
    if r[:3] != u[:3]:
        return False
    if r[4]:
        return r[3] == u[3] and r[4] == u[4]
    if r[3] == u[3]:
        return True
    for seg in (r[3] + "/" + u[3]).split("/"):
        low = seg.lower()
        if seg.split(";", 1)[0] in (".", "..") or any(t in low for t in ("%2e", "%2f", "%5c", "%25", "\\")):
            return False
    return u[3].startswith(r[3] + "/")


def record_bound_to_mcp_url(record: OAuthTokenRecord, mcp_url: Any) -> bool:
    """P1/U1: the rule for whether a stored http credential belongs to the provider at `mcp_url`.

    The record's own `mcp_url` must equal `mcp_url` (scheme, host, port and path, as before), and its
    `resource`, if any, must cover it (`resource_covers_mcp_url`). A record with neither field matches
    nothing. An older record with a `resource` but no `mcp_url` matches only when that resource equals
    `mcp_url` exactly: without the record's own address there is no proof which URL it was obtained for,
    so widening it to every path under the resource would let it follow a reused name (U1).
    """
    u = _credential_url_key(mcp_url)
    if u is None or u[6]:
        return False
    rec_mcp = (record.mcp_url or "").strip()
    rec_res = (record.resource or "").strip()
    if rec_mcp:
        m = _credential_url_key(rec_mcp)
        if m is None or m[6] or m[:4] != u[:4]:
            return False
        return not rec_res or resource_covers_mcp_url(rec_res, mcp_url)
    if rec_res:
        r = _credential_url_key(rec_res)
        return r is not None and not r[6] and not r[5] and r[:4] == u[:4]
    return False


def discover_oauth(
    mcp_url: str,
    *,
    timeout: float = 15.0,
    headers: Mapping[str, str] | None = None,
    explicit_resource: str | None = None,
    allow_unverified_pkce: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> OAuthDiscoveryResult:
    """Discover RFC 9728 Protected Resource and RFC 8414/OIDC Authorization Server metadata."""
    normalized_mcp_url = normalize_mcp_url(mcp_url)
    mcp_origin, mcp_path = _origin_and_path(normalized_mcp_url)
    mcp_is_loopback = _is_loopback_url(normalized_mcp_url)
    cleaned_explicit = _opt_str(explicit_resource)
    root_prm_url = f"{mcp_origin}/.well-known/oauth-protected-resource"

    www_headers, attempted_urls = _probe_mcp_www_authenticate(
        normalized_mcp_url,
        timeout=timeout,
        headers=headers,
        ssl_context=ssl_context,
    )
    www_params = parse_www_authenticate(www_headers)
    www_scope = _opt_str(www_params.get("scope"))

    prm_candidates: list[str] = []
    header_prm = _opt_str(www_params.get("resource_metadata"))
    if header_prm:
        validated_prm = _validate_oauth_endpoint_url(
            header_prm,
            "resource_metadata URL",
            resolve_dns=False,
            allow_loopback=mcp_is_loopback,
        )
        prm_candidates.append(validated_prm)
    if mcp_path:
        prm_candidates.append(f"{mcp_origin}/.well-known/oauth-protected-resource{mcp_path}")
    prm_candidates.append(root_prm_url)

    protected_resource: OAuthProtectedResourceMetadata | None = None
    for candidate in _dedupe_urls(prm_candidates):
        attempted_urls.append(candidate)
        doc = _fetch_json_document(
            candidate,
            timeout=timeout,
            ssl_context=ssl_context,
            allow_loopback=mcp_is_loopback,
        )
        if doc is None:
            continue
        parsed_prm = _parse_protected_resource_metadata(doc, allow_loopback=mcp_is_loopback)
        if parsed_prm is not None:
            # C8 + R20 (RFC 9728 §3.3): a PRM document named by the WWW-Authenticate header or fetched from
            # the path-specific location must name exactly the MCP URL; only the root document may name the
            # origin; a `resource` the owner configured is accepted when it covers the URL. P1: the resource
            # this returns must also pass the use-time rule (checked once, below), so a record written here
            # is never refused at the next start.
            if parsed_prm.resource is not None:
                try:
                    prm_resource_norm = normalize_mcp_url(parsed_prm.resource)
                except OAuthDiscoveryError:
                    raise OAuthDiscoveryError(
                        f"protected resource metadata contains invalid 'resource' URL: {parsed_prm.resource!r}"
                    ) from None
                expected_resources = {normalized_mcp_url}
                if candidate.rstrip("/") == root_prm_url:
                    expected_resources.add(normalize_mcp_url(mcp_origin))
                if cleaned_explicit is not None:  # it must cover the URL too: checked below for the result
                    with contextlib.suppress(OAuthDiscoveryError):
                        expected_resources.add(normalize_mcp_url(cleaned_explicit))
                if prm_resource_norm not in expected_resources:
                    raise OAuthDiscoveryError(
                        f"protected resource metadata 'resource' ({parsed_prm.resource!r}) "
                        f"does not match canonical MCP URL ({normalized_mcp_url!r})"
                    )
            protected_resource = parsed_prm
            break

    as_url = (
        protected_resource.authorization_servers[0]
        if protected_resource is not None and protected_resource.authorization_servers
        else mcp_origin
    )
    as_origin, as_path = _origin_and_path(as_url)

    # C5: when issuer URL has a path component, do NOT fall back to root-level metadata
    # (prevents multi-tenant issuer mix-up attacks).
    as_candidates: list[str] = []
    if as_path:
        as_candidates.append(f"{as_origin}/.well-known/oauth-authorization-server{as_path}")
        as_candidates.append(f"{as_origin}/.well-known/openid-configuration{as_path}")
        as_candidates.append(f"{as_origin}{as_path}/.well-known/openid-configuration")
    else:
        as_candidates.append(f"{as_origin}/.well-known/oauth-authorization-server")
        as_candidates.append(f"{as_origin}/.well-known/openid-configuration")

    server_metadata: OAuthServerMetadata | None = None
    for candidate in _dedupe_urls(as_candidates):
        attempted_urls.append(candidate)
        doc = _fetch_json_document(
            candidate,
            timeout=timeout,
            ssl_context=ssl_context,
            allow_loopback=mcp_is_loopback,
        )
        if doc is None:
            continue
        parsed_as = _parse_server_metadata(
            doc,
            expected_issuer=as_url,
            allow_unverified_pkce=allow_unverified_pkce,
            allow_loopback=mcp_is_loopback,
        )
        if parsed_as is not None:
            server_metadata = parsed_as
            break

    if server_metadata is None:
        tried = ", ".join(_dedupe_urls(attempted_urls))
        raise OAuthDiscoveryError(
            f"failed to discover OAuth authorization server metadata for {normalized_mcp_url} "
            f"(attempted: {tried})"
        )

    # C8: always populate `resource`, defaulting to canonical MCP URL when PRM is absent/omitted.
    if cleaned_explicit is not None:
        resolved_resource: str = cleaned_explicit
    elif protected_resource is not None and protected_resource.resource:
        resolved_resource = protected_resource.resource
    else:
        resolved_resource = normalized_mcp_url
    # P1 (no drift): whatever is returned and stored must pass the use-time rule, or the record Bouncer
    # writes is refused at the next start. Refuses a configured `resource` that does not cover the URL and
    # metadata whose `resource` only normalises to the URL (e.g. with a fragment).
    if not resource_covers_mcp_url(resolved_resource, normalized_mcp_url):
        raise OAuthDiscoveryError(
            "the resource (configured, or named by protected resource metadata) does not cover the MCP URL: "
            "it must be on the same origin (scheme, host and port) and be the URL or a parent path of it"
        )

    return OAuthDiscoveryResult(
        mcp_url=normalized_mcp_url,
        resource=resolved_resource,
        protected_resource=protected_resource,
        server=server_metadata,
        www_authenticate_scope=www_scope,
    )


def _choose_dcr_auth_method(supported: tuple[str, ...]) -> str:
    if not supported or "none" in supported:
        return "none"
    if "client_secret_post" in supported:
        return "client_secret_post"
    if "client_secret_basic" in supported:
        return "client_secret_basic"
    raise OAuthError(
        f"authorization server does not support a compatible client auth method ({list(supported)}); "
        "pass --client-id / --client-secret"
    )


def register_client(
    registration_endpoint: str,
    *,
    redirect_uri: str,
    server_metadata: OAuthServerMetadata,
    client_name: str = "databeets-bouncer",
    allow_loopback: bool = False,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[str, str | None, str]:
    """Perform RFC 7591 OAuth Dynamic Client Registration (public PKCE native client by default)."""
    try:
        registration_endpoint = validate_discovered_url(
            registration_endpoint, allow_loopback=allow_loopback
        )
        resolve_and_validate_host(
            registration_endpoint, allow_private=False, allow_loopback=allow_loopback
        )
    except ValueError as exc:
        raise OAuthError(
            f"invalid registration_endpoint {registration_endpoint!r}: {exc}; pass --client-id"
        ) from None

    auth_method = _choose_dcr_auth_method(server_metadata.token_endpoint_auth_methods_supported)
    grant_types = ["authorization_code", "refresh_token"]
    if server_metadata.grant_types_supported:
        filtered = [g for g in grant_types if g in server_metadata.grant_types_supported]
        grant_types = filtered or ["authorization_code"]

    body = json.dumps(
        {
            "client_name": client_name,
            "application_type": "native",
            "redirect_uris": [redirect_uri],
            "grant_types": grant_types,
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        },
        ensure_ascii=True,
    ).encode("utf-8")

    req = urllib.request.Request(
        registration_endpoint,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": DEFAULT_USER_AGENT,
        },
        method="POST",
    )

    try:
        with _urlopen(
            req,
            timeout=timeout,
            ssl_context=ssl_context,
            allow_loopback=allow_loopback,
        ) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read(_MAX_HTTP_BYTES)
    except urllib.error.HTTPError as exc:
        detail = ""
        with contextlib.suppress(OSError):
            detail = exc.read(1024).decode("utf-8", errors="replace").strip()
        with contextlib.suppress(Exception):
            exc.close()
        safe_detail = sanitize_secret_text(detail)
        suffix = f": {safe_detail}" if safe_detail else ""
        raise OAuthError(
            f"dynamic client registration at {registration_endpoint} failed "
            f"(HTTP {exc.code}{suffix}); pass --client-id"
        ) from None
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise OAuthError(
            f"dynamic client registration at {registration_endpoint} failed "
            f"({type(exc).__name__}); pass --client-id"
        ) from None

    if not 200 <= status < 300:
        raise OAuthError(
            f"dynamic client registration at {registration_endpoint} returned HTTP {status}"
        )

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise OAuthError(
            f"dynamic client registration returned invalid JSON ({type(exc).__name__})"
        ) from None

    if not isinstance(parsed, Mapping):
        raise OAuthError("dynamic client registration returned a non-object JSON payload")

    client_secret = _opt_str(parsed.get("client_secret"))
    client_id = _opt_str(parsed.get("client_id"))
    if not client_id:
        err = sanitize_secret_text(
            str(parsed.get("error") or "missing client_id"),
            secrets_to_redact=(client_secret,),
        )
        raise OAuthError(f"dynamic client registration rejected ({err}); pass --client-id")

    resp_auth_method = _opt_str(parsed.get("token_endpoint_auth_method"))
    if resp_auth_method is not None:
        effective_auth_method = resp_auth_method
    elif client_secret is not None and auth_method == "none":
        supported = server_metadata.token_endpoint_auth_methods_supported
        effective_auth_method = (
            "client_secret_basic"
            if (not supported or "client_secret_basic" in supported)
            else "client_secret_post"
        )
    else:
        effective_auth_method = auth_method

    return client_id, client_secret, effective_auth_method


class LoopbackCallbackServer:
    """Ephemeral HTTP loopback listener for OAuth callbacks with state verification."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        path: str = "/callback",
        *,
        expected_state: str,
    ) -> None:
        self.host = host
        self.requested_port = port
        self.path = path
        self.expected_state = expected_state
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._params: dict[str, str] | None = None
        self.state_mismatch_count = 0
        self._server = self._create_server()
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _create_server(self) -> ThreadingHTTPServer:
        parent = self
        bind_host = "::1" if self.host == "::1" else "127.0.0.1"
        addr_family = socket.AF_INET6 if self.host == "::1" else socket.AF_INET

        class _IPvAwareThreadingHTTPServer(ThreadingHTTPServer):
            address_family = addr_family
            allow_reuse_address = True
            daemon_threads = True

        class _CallbackHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                _ = (format, args)

            def _send_html(self, status: int, title: str, message: str) -> None:
                body = (
                    "<!doctype html><html><head><meta charset='utf-8'>"
                    f"<title>{html.escape(title, quote=True)}</title></head>"
                    "<body>"
                    f"<h1>{html.escape(title, quote=True)}</h1>"
                    f"<p>{html.escape(message, quote=True)}</p>"
                    "</body></html>"
                ).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                if parsed.path != parent.path:
                    self._send_html(404, "Not Found", "Callback path not found.")
                    return

                query_params = {
                    k: vals[0] if vals else ""
                    for k, vals in parse_qs(parsed.query, keep_blank_values=True).items()
                }

                cb_state = query_params.get("state", "")
                if not cb_state or not hmac.compare_digest(cb_state, parent.expected_state):
                    with parent._lock:
                        parent.state_mismatch_count += 1
                    self._send_html(
                        400,
                        "Authorization Failed",
                        "OAuth state verification failed. You may close this window.",
                    )
                    return

                with parent._lock:
                    if parent._params is None:
                        parent._params = query_params
                        parent._event.set()

                if query_params.get("error"):
                    err = sanitize_secret_text(query_params.get("error", ""))
                    desc = sanitize_secret_text(query_params.get("error_description", ""))
                    detail = f"{err}: {desc}" if desc else err
                    self._send_html(
                        400,
                        "Authorization Failed",
                        f"OAuth authorization failed ({detail}). You may close this window.",
                    )
                    return

                if not query_params.get("code"):
                    self._send_html(
                        400,
                        "Authorization Incomplete",
                        "Missing authorization code in callback. You may close this window.",
                    )
                    return

                self._send_html(
                    200,
                    "Authorization Complete",
                    "Authorization succeeded. You may close this window and return to bouncer.",
                )

        return _IPvAwareThreadingHTTPServer((bind_host, self.requested_port), _CallbackHandler)

    @property
    def port(self) -> int:
        return int(self._server.server_port)

    @property
    def redirect_uri(self) -> str:
        host_literal = "[::1]" if self.host == "::1" else self.host
        return f"http://{host_literal}:{self.port}{self.path}"

    def start(self) -> LoopbackCallbackServer:
        self._thread.start()
        return self

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._server.shutdown()
        with contextlib.suppress(Exception):
            self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> LoopbackCallbackServer:
        return self.start()

    def __exit__(self, *_args: object) -> None:
        self.close()

    def wait_for_callback(self, timeout: float) -> dict[str, str]:
        if not self._event.wait(timeout=timeout) or self._params is None:
            raise OAuthError(f"timed out after {timeout:.1f}s waiting for OAuth callback")
        return dict(self._params)


def _append_query_params(base_url: str, params: Mapping[str, str]) -> str:
    parts = urlsplit(base_url)
    merged = parse_qsl(parts.query, keep_blank_values=True)
    merged.extend(params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(merged), ""))


def _parse_expires_in(raw_value: Any) -> float | None:
    if isinstance(raw_value, bool):
        return None
    if isinstance(raw_value, (int, float)):
        val = float(raw_value)
    elif isinstance(raw_value, str) and raw_value.strip():
        try:
            val = float(raw_value.strip())
        except ValueError:
            return None
    else:
        return None
    if not math.isfinite(val) or val <= 0:
        return None
    return val


def _extract_oauth_error_detail(
    raw_body: str,
    secrets_to_redact: Iterable[str | None],
) -> tuple[str | None, str]:
    try:
        parsed = json.loads(raw_body)
    except ValueError:
        return None, sanitize_secret_text(raw_body.strip(), secrets_to_redact=secrets_to_redact)
    if not isinstance(parsed, Mapping):
        return None, sanitize_secret_text(raw_body.strip(), secrets_to_redact=secrets_to_redact)
    err_code = _opt_str(parsed.get("error"))
    err_desc = _opt_str(parsed.get("error_description"))
    if err_code and err_desc:
        msg = f"{err_code}: {err_desc}"
    else:
        msg = err_code or err_desc or raw_body.strip()
    return err_code, sanitize_secret_text(msg, secrets_to_redact=secrets_to_redact)


def _select_configured_auth_method(
    client_secret: str | None,
    server_metadata: OAuthServerMetadata,
) -> str:
    if client_secret is None:
        return "none"
    supported = server_metadata.token_endpoint_auth_methods_supported
    if not supported or "client_secret_post" in supported:
        return "client_secret_post"
    if "client_secret_basic" in supported:
        return "client_secret_basic"
    return "client_secret_post"


def _request_token_grant(
    *,
    token_endpoint: str,
    form_params: Mapping[str, str],
    client_id: str | None,
    client_secret: str | None,
    auth_method: str,
    is_refresh: bool,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
    allow_loopback: bool = False,
    extra_secrets: Iterable[str | None] = (),
) -> Mapping[str, Any]:
    body_params = dict(form_params)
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
            body_params["client_id"] = client_id
        if client_secret is not None:
            body_params["client_secret"] = client_secret
    else:
        if client_id:
            body_params["client_id"] = client_id

    secrets_to_redact: list[str | None] = [
        client_secret,
        body_params.get("code"),
        body_params.get("code_verifier"),
        body_params.get("refresh_token"),
        *extra_secrets,
    ]
    req = urllib.request.Request(
        token_endpoint,
        data=urlencode(body_params).encode("ascii"),
        headers=req_headers,
        method="POST",
    )

    action_label = "OAuth token refresh" if is_refresh else "OAuth token exchange"
    try:
        with _urlopen(
            req,
            timeout=timeout,
            ssl_context=ssl_context,
            allow_loopback=allow_loopback,
        ) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read(_MAX_HTTP_BYTES)
    except urllib.error.HTTPError as exc:
        raw_err = ""
        with contextlib.suppress(OSError):
            raw_err = exc.read(1024).decode("utf-8", errors="replace")
        with contextlib.suppress(Exception):
            exc.close()
        err_code, safe_detail = _extract_oauth_error_detail(raw_err, secrets_to_redact)
        suffix = f": {safe_detail}" if safe_detail else ""
        msg = f"{action_label} at {token_endpoint} failed with HTTP {exc.code}{suffix}"
        if (
            is_refresh
            and exc.code in (400, 401, 403)
            and err_code is not None
            and err_code.lower() in _TERMINAL_REFRESH_ERROR_CODES
        ):
            raise OAuthLoginRequiredError(
                f"{msg}; re-authentication required (run `bouncer auth login`)"
            ) from None
        raise OAuthError(msg) from None
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        safe_err = sanitize_secret_text(str(exc), secrets_to_redact=secrets_to_redact)
        raise OAuthError(
            f"{action_label} at {token_endpoint} failed ({type(exc).__name__}): {safe_err}"
        ) from None

    if not 200 <= status < 300:
        raise OAuthError(f"{action_label} at {token_endpoint} failed with HTTP {status}")

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise OAuthError(f"{action_label} returned invalid JSON ({type(exc).__name__})") from None

    if not isinstance(parsed, Mapping):
        raise OAuthError(f"{action_label} returned a non-object JSON payload")

    secrets_to_redact.extend(
        [
            _opt_str(parsed.get("access_token")),
            _opt_str(parsed.get("refresh_token")),
            _opt_str(parsed.get("id_token")),
        ]
    )

    if "error" in parsed and not _opt_str(parsed.get("access_token")):
        err_code = _opt_str(parsed.get("error"))
        err_desc = _opt_str(parsed.get("error_description"))
        raw_msg = (
            f"{err_code}: {err_desc}"
            if err_code and err_desc
            else (err_code or err_desc or "error")
        )
        safe_msg = sanitize_secret_text(raw_msg, secrets_to_redact=secrets_to_redact)
        if (
            is_refresh
            and err_code is not None
            and err_code.lower() in _TERMINAL_REFRESH_ERROR_CODES
        ):
            raise OAuthLoginRequiredError(
                f"{action_label} rejected ({safe_msg}); re-authentication required (run `bouncer auth login`)"
            )
        raise OAuthError(f"{action_label} rejected ({safe_msg})")

    if not _opt_str(parsed.get("access_token")):
        raise OAuthError(f"{action_label} response is missing access_token")

    return parsed


# U20 (C11): the `scope` of an upstream `403 insufficient_scope` challenge is hostile text. Only RFC 6749
# scope tokens are kept (printable ASCII without space, `"` or `\`), at most 32 of them and 512 characters.
_SCOPE_TOKEN_RE = re.compile(r"[\x21\x23-\x5B\x5D-\x7E]{1,128}")
MAX_STEP_UP_SCOPE_LEN = 512


def normalize_challenge_scope(raw: Any) -> str | None:
    """Return the validated, de-duplicated scope string of a challenge, or None if it is absent or invalid."""
    if not isinstance(raw, str) or len(raw) > 4 * MAX_STEP_UP_SCOPE_LEN:
        return None
    tokens: list[str] = []
    for tok in raw.split(" "):
        if not tok:
            continue
        if _SCOPE_TOKEN_RE.fullmatch(tok) is None:
            return None
        if tok not in tokens:
            tokens.append(tok)
    out = " ".join(tokens)
    if not tokens or len(tokens) > 32 or len(out) > MAX_STEP_UP_SCOPE_LEN:
        return None
    return out


def merge_scopes(base: str | None, extra: str | None) -> str:
    """Union of two space-separated scope strings, keeping the order of `base` first."""
    tokens: list[str] = []
    for tok in f"{base or ''} {extra or ''}".split():
        if tok not in tokens:
            tokens.append(tok)
    return " ".join(tokens)


def build_authorization_url(
    discovery: OAuthDiscoveryResult,
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    state: str,
    scope: str | None = None,
    extra_scope: str | None = None,
) -> tuple[str, str]:
    """Construct the OAuth 2.1 + PKCE authorization URL and resolved scope string."""
    if scope is not None and scope.strip():
        scope_str = scope.strip()
    elif discovery.www_authenticate_scope:
        scope_str = discovery.www_authenticate_scope
    elif discovery.protected_resource and discovery.protected_resource.scopes_supported:
        scope_str = " ".join(discovery.protected_resource.scopes_supported)
    else:
        scope_str = ""
    if extra_scope:
        # U20 (C11): step-up sign-in asks for the usual scope plus the scope an upstream said was missing.
        scope_str = merge_scopes(scope_str, normalize_challenge_scope(extra_scope))

    auth_params: dict[str, str] = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    if scope_str:
        auth_params["scope"] = scope_str
    effective_resource = discovery.resource or discovery.mcp_url
    if effective_resource:
        auth_params["resource"] = effective_resource

    return _append_query_params(discovery.server.authorization_endpoint, auth_params), scope_str


def exchange_code(
    *,
    mcp_url: str,
    token_endpoint: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    client_id: str,
    client_secret: str | None = None,
    auth_method: str = "none",
    resource: str | None = None,
    issuer: str | None = None,
    revocation_endpoint: str | None = None,
    scope: str | None = None,
    auth_header: str = "Authorization",
    auth_scheme: str = "Bearer",
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
    clock: Callable[[], float] = time.time,
) -> OAuthTokenRecord:
    """Exchange an authorization code + PKCE verifier for an `OAuthTokenRecord`."""
    canonical_mcp_url = normalize_mcp_url(mcp_url)
    effective_resource = _opt_str(resource) or canonical_mcp_url
    allow_loopback = _is_loopback_url(canonical_mcp_url)
    validated_rev_ep = _validate_revocation_endpoint_origin(
        revocation_endpoint,
        token_endpoint=token_endpoint,
        issuer=issuer,
        allow_loopback=allow_loopback,
    )
    token_params: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
        "resource": effective_resource,
    }

    token_payload = _request_token_grant(
        token_endpoint=token_endpoint,
        form_params=token_params,
        client_id=client_id,
        client_secret=client_secret,
        auth_method=auth_method,
        is_refresh=False,
        timeout=timeout,
        ssl_context=ssl_context,
        allow_loopback=allow_loopback,
        extra_secrets=(code, code_verifier),
    )

    now = clock()
    expires_in = _parse_expires_in(token_payload.get("expires_in"))
    expires_at = (now + expires_in) if expires_in is not None else None
    access_token = _opt_str(token_payload.get("access_token"))
    assert access_token is not None

    return OAuthTokenRecord(
        mcp_url=canonical_mcp_url,
        access_token=access_token,
        token_type=_opt_str(token_payload.get("token_type")) or "Bearer",
        expires_at=expires_at,
        refresh_token=_opt_str(token_payload.get("refresh_token")),
        scope=_opt_str(token_payload.get("scope")) or (_opt_str(scope)),
        issuer=issuer,
        token_endpoint=token_endpoint,
        client_id=client_id,
        client_secret=client_secret,
        token_endpoint_auth_method=auth_method,
        resource=effective_resource,
        obtained_at=now,
        updated_at=now,
        auth_header=auth_header,
        auth_scheme=auth_scheme,
        revocation_endpoint=validated_rev_ep,
        generation=0,
        redirect_uri=redirect_uri,
    )


def _reusable_registered_client(
    record: OAuthTokenRecord | None, server: OAuthServerMetadata, redirect_uri: str
) -> tuple[str, str | None, str] | None:
    """U20 (C10): `(client_id, client_secret, auth_method)` of the client a stored record was issued to,
    if it was registered at this same authorization server (same issuer and token endpoint).

    A client is registered for one redirect URI, and authorization servers refuse any other. So when the
    server offers dynamic registration, the stored client is reused only for the redirect URI it is known
    to have been used with; a record without one (written before v0.1.3) or with another one (a CLI login
    on its own port, then a Web UI sign-in) gets a new registration instead. Without dynamic registration
    there is no other client to fall back on, so the stored one is still tried."""
    if record is None or not record.client_id or not record.issuer or not record.token_endpoint:
        return None
    if record.issuer != server.issuer or record.token_endpoint != server.token_endpoint:
        return None
    if server.registration_endpoint and record.redirect_uri != redirect_uri:
        return None
    auth_method = record.token_endpoint_auth_method or (
        "client_secret_post" if record.client_secret is not None else "none"
    )
    return record.client_id, record.client_secret, auth_method


def start_oauth_flow(
    provider: str,
    mcp_url: str,
    *,
    redirect_uri: str,
    owner: str = "local",
    scope: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    explicit_resource: str | None = None,
    allow_unverified_pkce: bool = False,
    auth_header: str = "Authorization",
    auth_scheme: str = "Bearer",
    state: str | None = None,
    flow_ttl: float = 600.0,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
    clock: Callable[[], float] = time.time,
    registered_client: OAuthTokenRecord | None = None,
    extra_scope: str | None = None,
) -> tuple[str, PendingOAuthFlow]:
    """Run OAuth 2.1 metadata discovery + optional RFC 7591 DCR and build a PKCE S256 auth URL.

    Shared by both CLI interactive logins (`login_provider`) and the Web UI server.
    """
    discovery = discover_oauth(
        mcp_url,
        timeout=timeout,
        explicit_resource=explicit_resource,
        allow_unverified_pkce=allow_unverified_pkce,
        ssl_context=ssl_context,
    )

    # V10 (U1): a stored client is reused only if its record was issued for this same provider URL,
    # whoever passes it in (CLI `login_provider` loads it by name alone).
    if registered_client is not None and not record_bound_to_mcp_url(registered_client, discovery.mcp_url):
        registered_client = None
    reuse = (
        _reusable_registered_client(registered_client, discovery.server, redirect_uri)
        if not client_id
        else None
    )
    if client_id:
        resolved_client_id = client_id
        resolved_client_secret = client_secret
        auth_method = _select_configured_auth_method(resolved_client_secret, discovery.server)
    elif reuse is not None:
        # U20 (C10): sign in again with the client registered at the last login instead of a new one.
        resolved_client_id, resolved_client_secret, auth_method = reuse
    else:
        if not discovery.server.registration_endpoint:
            raise OAuthError(
                "OAuth server does not advertise registration_endpoint; "
                "pass --client-id (and optional --client-secret)"
            )
        resolved_client_id, resolved_client_secret, auth_method = register_client(
            discovery.server.registration_endpoint,
            redirect_uri=redirect_uri,
            server_metadata=discovery.server,
            allow_loopback=_is_loopback_url(discovery.mcp_url),
            timeout=timeout,
            ssl_context=ssl_context,
        )

    flow_state = state or secrets.token_urlsafe(32)
    code_verifier, code_challenge = generate_pkce_pair()
    authorize_url, scope_str = build_authorization_url(
        discovery,
        client_id=resolved_client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        state=flow_state,
        scope=scope,
        extra_scope=extra_scope,
    )

    validated_rev_ep = _validate_revocation_endpoint_origin(
        discovery.server.revocation_endpoint,
        token_endpoint=discovery.server.token_endpoint,
        issuer=discovery.server.issuer,
        allow_loopback=_is_loopback_url(discovery.mcp_url),
    )
    now = clock()
    pending = PendingOAuthFlow(
        state=flow_state,
        provider=provider,
        owner=owner,
        mcp_url=discovery.mcp_url,
        code_verifier=code_verifier,
        redirect_uri=redirect_uri,
        token_endpoint=discovery.server.token_endpoint,
        client_id=resolved_client_id,
        client_secret=resolved_client_secret,
        resource=discovery.resource,
        scope=scope_str or None,
        created_at=now,
        expires_at=now + max(1.0, float(flow_ttl)),
        auth_header=auth_header,
        auth_scheme=auth_scheme,
        token_endpoint_auth_method=auth_method,
        issuer=discovery.server.issuer,
        expected_issuer=discovery.server.issuer,
        require_iss_param=discovery.server.authorization_response_iss_parameter_supported,
        revocation_endpoint=validated_rev_ep,
    )
    return authorize_url, pending


def complete_oauth_flow(
    flow: PendingOAuthFlow,
    code: str,
    *,
    iss: str | None = None,
    allow_missing_iss: bool = False,
    store: OAuthTokenStore | None = None,
    account: str | None = None,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
    clock: Callable[[], float] = time.time,
    min_generation: int = 0,
) -> OAuthTokenRecord:
    """Exchange `code` + PKCE `code_verifier` for a token record and optionally persist it."""
    cleaned_code = code.strip() if isinstance(code, str) else ""
    if not cleaned_code:
        raise OAuthError("OAuth callback is missing authorization code")
    if clock() > flow.expires_at:
        raise OAuthError("OAuth authorization flow expired; please restart login")

    # C5 + R20 / RFC 9207: verify callback `iss` parameter when provided or required by AS metadata.
    expected_iss = flow.expected_issuer or flow.issuer
    cleaned_iss = iss.strip() if isinstance(iss, str) and iss.strip() else None
    if cleaned_iss is not None:
        if not expected_iss:
            raise OAuthError("OAuth callback included 'iss' parameter but expected issuer is unknown")
        if not hmac.compare_digest(cleaned_iss, expected_iss):
            raise OAuthError("OAuth callback 'iss' parameter does not match expected issuer")
    elif flow.require_iss_param and not allow_missing_iss:
        raise OAuthError("OAuth callback is missing required 'iss' parameter (RFC 9207)")

    record = exchange_code(
        mcp_url=flow.mcp_url,
        token_endpoint=flow.token_endpoint,
        code=cleaned_code,
        redirect_uri=flow.redirect_uri,
        code_verifier=flow.code_verifier,
        client_id=flow.client_id,
        client_secret=flow.client_secret,
        auth_method=flow.token_endpoint_auth_method,
        resource=flow.resource,
        issuer=expected_iss,
        revocation_endpoint=flow.revocation_endpoint,
        scope=flow.scope,
        auth_header=flow.auth_header,
        auth_scheme=flow.auth_scheme,
        timeout=timeout,
        ssl_context=ssl_context,
        clock=clock,
    )
    # U9: a new login supersedes whatever is stored (and any copy the caller holds): stored generation + 1.
    new_gen = max(0, int(min_generation))
    if store is not None:
        with contextlib.suppress(Exception):
            prior = store.load(account or flow.provider)
            if prior is not None:
                new_gen = max(new_gen, prior.generation + 1)
    if new_gen != record.generation:
        record = replace(record, generation=new_gen)
    if store is not None:
        try:
            store.save(account or flow.provider, record)
        except Exception as exc:
            detail = sanitize_secret_text(
                str(exc) or type(exc).__name__,
                secrets_to_redact=(record.access_token, record.refresh_token, record.client_secret),
                scrub_b64_slices=True,
            )
            raise OAuthStoreSaveError(detail, record=record) from None
    return record


def refresh_token_ex(
    record: OAuthTokenRecord,
    *,
    store: OAuthTokenStore | None = None,
    account: str | None = None,
    persist: bool = True,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
    clock: Callable[[], float] = time.time,
) -> tuple[OAuthTokenRecord, str | None]:
    """POST `grant_type=refresh_token` and optionally persist the rotated token bundle.

    Never drops freshly issued tokens if `store.save()` fails: returns `(updated_record, save_error)`
    where `save_error` is `None` on success or a redacted error string on store failure.
    """
    if not record.refresh_token:
        raise OAuthLoginRequiredError(
            "stored OAuth token has no refresh_token; interactive login required"
        )
    if not record.token_endpoint:
        raise OAuthLoginRequiredError(
            "stored OAuth token has no token_endpoint; interactive login required"
        )

    auth_method = record.token_endpoint_auth_method
    if not auth_method:
        auth_method = "client_secret_post" if record.client_secret is not None else "none"

    refresh_params: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": record.refresh_token,
    }
    effective_resource = record.resource
    if effective_resource is None and record.mcp_url:
        with contextlib.suppress(OAuthDiscoveryError):
            effective_resource = normalize_mcp_url(record.mcp_url)
    if effective_resource is not None:
        refresh_params["resource"] = effective_resource

    token_payload = _request_token_grant(
        token_endpoint=record.token_endpoint,
        form_params=refresh_params,
        client_id=record.client_id,
        client_secret=record.client_secret,
        auth_method=auth_method,
        is_refresh=True,
        timeout=timeout,
        ssl_context=ssl_context,
        allow_loopback=_is_loopback_url(record.mcp_url),
        extra_secrets=(record.access_token, record.refresh_token),
    )

    now = clock()
    expires_in = _parse_expires_in(token_payload.get("expires_in"))
    new_expires_at = (now + expires_in) if expires_in is not None else None
    new_access_token = _opt_str(token_payload.get("access_token"))
    assert new_access_token is not None

    updated = replace(
        record,
        access_token=new_access_token,
        token_type=_opt_str(token_payload.get("token_type")) or record.token_type,
        expires_at=new_expires_at,
        refresh_token=_opt_str(token_payload.get("refresh_token")) or record.refresh_token,
        scope=_opt_str(token_payload.get("scope")) or record.scope,
        resource=effective_resource,
        token_endpoint_auth_method=auth_method,
        revocation_endpoint=record.revocation_endpoint,
        generation=record.generation + 1,
        obtained_at=record.obtained_at if record.obtained_at is not None else now,
        updated_at=now,
    )

    save_error: str | None = None
    if persist and store is not None and account:
        try:
            store.save(account, updated)
        except Exception as exc:
            save_error = sanitize_secret_text(
                str(exc) or type(exc).__name__,
                secrets_to_redact=(
                    updated.access_token,
                    updated.refresh_token,
                    updated.client_secret,
                    record.access_token,
                    record.refresh_token,
                ),
                scrub_b64_slices=True,
            )
    return updated, save_error


def refresh_token(
    record: OAuthTokenRecord,
    *,
    store: OAuthTokenStore | None = None,
    account: str | None = None,
    persist: bool = True,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
    clock: Callable[[], float] = time.time,
) -> OAuthTokenRecord:
    """POST `grant_type=refresh_token` and persist the rotated token bundle if `store` is given.

    If `store.save()` fails after the provider already rotated tokens, raises
    `OAuthStoreSaveError(message, record=updated)` carrying `.record` so callers
    never lose newly issued credentials.
    """
    updated, save_error = refresh_token_ex(
        record,
        store=store,
        account=account,
        persist=persist,
        timeout=timeout,
        ssl_context=ssl_context,
        clock=clock,
    )
    if save_error is not None:
        raise OAuthStoreSaveError(save_error, record=updated)
    return updated


def revoke_oauth_token(
    record: OAuthTokenRecord,
    *,
    total_timeout_s: float = 5.0,
    ssl_context: ssl.SSLContext | None = None,
    revocation_endpoint: str | None = None,
) -> dict[str, Any]:
    """Send RFC 7009 token revocation POSTs (refresh_token then access_token) under ONE wall-clock deadline (T6, T15).

    Validates that the revocation endpoint passes `validate_discovered_url`, shares exact
    `(scheme, host, port)` origin with `record.token_endpoint` or `record.issuer`, connects
    only to pinned validated IPs, disables redirects, and bounds all network I/O by `total_timeout_s`.
    """
    if (
        isinstance(total_timeout_s, bool)
        or not isinstance(total_timeout_s, (int, float))
        or not math.isfinite(total_timeout_s)
        or total_timeout_s <= 0
    ):
        return {
            "attempted": False,
            "revoked": False,
            "revoked_tokens": [],
            "endpoint": None,
            "errors": ["total_timeout_s must be a positive finite number"],
            "timed_out": False,
            "reason": "invalid_timeout",
        }

    deadline = time.monotonic() + float(total_timeout_s)
    # U20: the record's own endpoint (validated at its login) wins over a provider-level fallback.
    raw_rev_ep = _opt_str(record.revocation_endpoint) or _opt_str(revocation_endpoint)
    if not raw_rev_ep:
        return {
            "attempted": False,
            "revoked": False,
            "revoked_tokens": [],
            "endpoint": None,
            "errors": [],
            "timed_out": False,
            "reason": "no_revocation_endpoint",
        }

    allow_loopback = _is_loopback_url(record.mcp_url)
    try:
        validated_url = validate_discovered_url(raw_rev_ep, allow_loopback=allow_loopback)
    except ValueError as exc:
        return {
            "attempted": False,
            "revoked": False,
            "revoked_tokens": [],
            "endpoint": None,
            "errors": [sanitize_secret_text(str(exc))],
            "timed_out": False,
            "reason": "invalid_endpoint",
        }

    if not (_same_origin(validated_url, record.token_endpoint) or _same_origin(validated_url, record.issuer)):
        return {
            "attempted": False,
            "revoked": False,
            "revoked_tokens": [],
            "endpoint": validated_url,
            "errors": ["revocation_endpoint origin does not match token_endpoint or issuer"],
            "timed_out": False,
            "reason": "origin_mismatch",
        }

    tokens_to_revoke: list[tuple[str, str]] = []
    if record.refresh_token:
        tokens_to_revoke.append((record.refresh_token, "refresh_token"))
    if record.access_token:
        tokens_to_revoke.append((record.access_token, "access_token"))
    if not tokens_to_revoke:
        return {
            "attempted": False,
            "revoked": False,
            "revoked_tokens": [],
            "endpoint": validated_url,
            "errors": [],
            "timed_out": False,
            "reason": "no_tokens",
        }

    auth_method = record.token_endpoint_auth_method or (
        "client_secret_post" if record.client_secret is not None else "none"
    )
    secrets_to_redact = (record.refresh_token, record.access_token, record.client_secret)
    revoked_tokens: list[str] = []
    errors: list[str] = []
    timed_out = False

    for tok, hint in tokens_to_revoke:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            errors.append(f"{hint}: revocation deadline exceeded")
            break

        form_params: dict[str, str] = {"token": tok, "token_type_hint": hint}
        req_headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": DEFAULT_USER_AGENT,
        }
        if (
            auth_method == "client_secret_basic"
            and record.client_id is not None
            and record.client_secret is not None
        ):
            creds_str = f"{quote(record.client_id, safe='')}:{quote(record.client_secret, safe='')}"
            req_headers["Authorization"] = "Basic " + base64.b64encode(
                creds_str.encode("ascii")
            ).decode("ascii")
        elif auth_method == "client_secret_post":
            if record.client_id:
                form_params["client_id"] = record.client_id
            if record.client_secret is not None:
                form_params["client_secret"] = record.client_secret
        else:
            if record.client_id:
                form_params["client_id"] = record.client_id

        req = urllib.request.Request(
            validated_url,
            data=urlencode(form_params).encode("ascii"),
            headers=req_headers,
            method="POST",
        )
        try:
            with _urlopen(
                req,
                timeout=remaining,
                deadline=deadline,
                ssl_context=ssl_context,
                allow_loopback=allow_loopback,
            ) as resp:
                status = getattr(resp, "status", 200)
                with contextlib.suppress(OSError):
                    resp.read(4096)
                if 200 <= status < 300:
                    revoked_tokens.append(hint)
                else:
                    errors.append(f"{hint}: HTTP {status}")
        except urllib.error.HTTPError as exc:
            with contextlib.suppress(Exception):
                exc.close()
            errors.append(f"{hint}: HTTP {exc.code}")
        except TimeoutError as exc:
            timed_out = True
            safe_err = sanitize_secret_text(str(exc), secrets_to_redact=secrets_to_redact)
            errors.append(f"{hint}: timeout ({safe_err})")
            break
        except (OAuthError, urllib.error.URLError, OSError) as exc:
            safe_err = sanitize_secret_text(str(exc), secrets_to_redact=secrets_to_redact)
            errors.append(f"{hint}: {type(exc).__name__} ({safe_err})")
            if time.monotonic() >= deadline:
                timed_out = True
                break

    return {
        "attempted": True,
        "revoked": bool(revoked_tokens),
        "revoked_tokens": revoked_tokens,
        "endpoint": validated_url,
        "errors": errors,
        "timed_out": timed_out,
    }


def login_provider(
    provider: str,
    mcp_url: str,
    *,
    store: OAuthTokenStore,
    owner: str = "local",
    scope: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    auth_header: str = "Authorization",
    auth_scheme: str = "Bearer",
    callback_host: str = "127.0.0.1",
    callback_port: int = 0,
    callback_path: str = "/callback",
    open_browser: bool = True,
    browser_opener: Callable[[str], Any] | None = None,
    url_callback: Callable[[str], Any] | None = None,
    explicit_resource: str | None = None,
    allow_unverified_pkce: bool = False,
    allow_missing_iss: bool = False,
    timeout: float = 15.0,
    login_timeout: float = 180.0,
    ssl_context: ssl.SSLContext | None = None,
    clock: Callable[[], float] = time.time,
    extra_scope: str | None = None,
    persist: bool = True,
) -> OAuthTokenRecord:
    """Run full interactive OAuth 2.1 + PKCE + DCR login and persist tokens for `provider`.

    V2: `persist=False` returns the record unsaved, for a caller that saves it under the account lock.
    """
    if not math.isfinite(login_timeout) or login_timeout <= 0:
        raise OAuthError("OAuth login timeout must be > 0")

    state = secrets.token_urlsafe(32)
    registered: OAuthTokenRecord | None = None
    if not client_id:
        with contextlib.suppress(Exception):
            registered = store.load(provider)
    with LoopbackCallbackServer(
        callback_host,
        callback_port,
        callback_path,
        expected_state=state,
    ) as callback_server:
        auth_url, flow = start_oauth_flow(
            provider,
            mcp_url,
            redirect_uri=callback_server.redirect_uri,
            owner=owner,
            scope=scope,
            client_id=client_id,
            client_secret=client_secret,
            explicit_resource=explicit_resource,
            allow_unverified_pkce=allow_unverified_pkce,
            auth_header=auth_header,
            auth_scheme=auth_scheme,
            state=state,
            flow_ttl=max(login_timeout + 60.0, 600.0),
            timeout=timeout,
            ssl_context=ssl_context,
            clock=clock,
            registered_client=registered,
            extra_scope=extra_scope,
        )

        if url_callback is not None:
            url_callback(auth_url)
        if open_browser:
            opener = browser_opener or webbrowser.open
            with contextlib.suppress(Exception):
                opener(auth_url)

        cb_params = callback_server.wait_for_callback(login_timeout)

    cb_state = cb_params.get("state", "")
    if not cb_state or not hmac.compare_digest(cb_state, flow.state):
        raise OAuthError("OAuth callback state mismatch or missing")

    if cb_params.get("error"):
        err = sanitize_secret_text(
            cb_params.get("error", ""),
            secrets_to_redact=(flow.code_verifier, flow.client_secret),
        )
        desc = sanitize_secret_text(
            cb_params.get("error_description", ""),
            secrets_to_redact=(flow.code_verifier, flow.client_secret),
        )
        suffix = f" ({desc})" if desc else ""
        raise OAuthError(f"OAuth authorization denied or failed: {err}{suffix}")

    auth_code = cb_params.get("code", "").strip()
    if not auth_code:
        raise OAuthError("OAuth callback is missing authorization code")

    return complete_oauth_flow(
        flow,
        auth_code,
        iss=cb_params.get("iss"),
        allow_missing_iss=allow_missing_iss,
        store=store if persist else None,
        account=provider,
        timeout=timeout,
        ssl_context=ssl_context,
        clock=clock,
    )


__all__ = [
    "DEFAULT_KEYCHAIN_SERVICE",
    "DEFAULT_TOKEN_FILE",
    "DEFAULT_USER_AGENT",
    "FileTokenStore",
    "InMemoryTokenStore",
    "LoopbackCallbackServer",
    "MAX_KEYCHAIN_CHUNKS",
    "MacOSKeychainStore",
    "OAuthDiscoveryError",
    "OAuthDiscoveryResult",
    "OAuthError",
    "OAuthLoginRequiredError",
    "OAuthProtectedResourceMetadata",
    "OAuthServerMetadata",
    "OAuthStoreError",
    "OAuthStoreSaveError",
    "OAuthTokenRecord",
    "OAuthTokenStore",
    "PendingOAuthFlow",
    "build_authorization_url",
    "build_token_store",
    "complete_oauth_flow",
    "cross_process_lock",
    "default_ssl_context",
    "default_token_file",
    "discover_oauth",
    "exchange_code",
    "generate_pkce_pair",
    "login_provider",
    "normalize_mcp_url",
    "parse_www_authenticate",
    "refresh_token",
    "refresh_token_ex",
    "register_client",
    "revoke_oauth_token",
    "sanitize_secret_text",
    "start_oauth_flow",
]
