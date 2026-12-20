"""Shared MCP Streamable HTTP JSON-RPC 2.0 helpers (stdlib only)."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import re
import time
from collections.abc import Iterable
from functools import lru_cache
from typing import Any
from urllib.parse import quote, quote_plus, urlsplit

DEFAULT_PROTOCOL_VERSION = "2025-03-26"
MAX_BODY_BYTES = 1024 * 1024  # 1 MiB

# Standard JSON-RPC 2.0 error codes
ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603

# Bouncer server-defined MCP error codes (-32000..-32099)
ERR_UNAUTHORIZED = -32001
ERR_TOOL_DENIED = -32003
ERR_NEEDS_AUTH = -32004
ERR_UPSTREAM = -32005

_MIN_SECRET_LEN = 4

_BEARER_HEADER_RE = re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?bearer\s+)([^\s'\",}]+)")
_BEARER_VALUE_RE = re.compile(
    r"\b((?i:bearer\s+))(?:"
    r"(?:cap_|adm_|sk-|ghp_|gho_|lin_api_|xox[baprs]-|eyJ)[A-Za-z0-9._~+/=-]{4,}"
    r"|[A-Za-z0-9._~+/=-]{20,}"
    r")"
)


def jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def extract_bearer_token(header_value: str | None) -> str | None:
    if not header_value:
        return None
    parts = header_value.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def is_loopback_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _expand_secret_variants(secret: str) -> set[str]:
    """Expand a registered secret into literal, URL-encoded, and base64-encoded variants."""
    variants: set[str] = {secret}

    # URL-encoded variants
    url_quoted = quote(secret, safe="")
    if url_quoted and url_quoted != secret:
        variants.add(url_quoted)
    if " " in secret:
        url_plus = quote_plus(secret)
        if url_plus:
            variants.add(url_plus)

    # Base64 variants (standard & URL-safe)
    raw = secret.encode("utf-8")
    b64_std = base64.b64encode(raw).decode("ascii")
    variants.add(b64_std)
    b64_url = base64.urlsafe_b64encode(raw).decode("ascii")
    if b64_url != b64_std:
        variants.add(b64_url)

    if len(secret) >= 8:
        # Unpadded base64 forms
        b64_std_unpadded = b64_std.rstrip("=")
        if len(b64_std_unpadded) >= 8:
            variants.add(b64_std_unpadded)
        b64_url_unpadded = b64_url.rstrip("=")
        if len(b64_url_unpadded) >= 8 and b64_url_unpadded != b64_std_unpadded:
            variants.add(b64_url_unpadded)

        # Aligned unpadded prefix (exact 3-byte quantum boundary survives suffix concatenation)
        aligned_chars = (len(raw) // 3) * 4
        if aligned_chars >= 8:
            variants.add(b64_std[:aligned_chars])
            if b64_url[:aligned_chars] != b64_std[:aligned_chars]:
                variants.add(b64_url[:aligned_chars])

        # Unaligned interior base64 slices for secrets >= 12 bytes (catches embedded JSON/base64 leaks)
        if len(raw) >= 12:
            for offset in (1, 2):
                sub = raw[offset:]
                sub_bytes = (len(sub) // 3) * 3
                if sub_bytes >= 9:  # >= 12 base64 chars
                    sub_std = base64.b64encode(sub[:sub_bytes]).decode("ascii")
                    variants.add(sub_std)
                    sub_url = base64.urlsafe_b64encode(sub[:sub_bytes]).decode("ascii")
                    if sub_url != sub_std:
                        variants.add(sub_url)

    return variants


class SecretRedactor:
    """Compiled secret redactor that scrubs literal, URL-encoded, base64, and bearer shapes."""

    __slots__ = ("_pattern", "_secret_count")

    def __init__(self, known_secrets: Iterable[str] = ()) -> None:
        expanded: set[str] = set()
        count = 0
        for sec in known_secrets:
            if isinstance(sec, str) and len(sec) >= _MIN_SECRET_LEN:
                count += 1
                expanded.update(_expand_secret_variants(sec))
        self._secret_count = count
        if expanded:
            ordered = sorted(expanded, key=len, reverse=True)
            self._pattern: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(v) for v in ordered)
            )
        else:
            self._pattern = None

    def redact_str(self, text: str) -> str:
        out = text
        if self._pattern is not None:
            out = self._pattern.sub("[REDACTED]", out)
        out = _BEARER_HEADER_RE.sub(r"\1[REDACTED]", out)
        out = _BEARER_VALUE_RE.sub(r"\1[REDACTED]", out)
        return out

    def redact(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact_str(value)
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        if isinstance(value, tuple):
            return [self.redact(item) for item in value]
        if isinstance(value, dict):
            return {
                (self.redact_str(k) if isinstance(k, str) else k): self.redact(v)
                for k, v in value.items()
            }
        return value


@lru_cache(maxsize=64)
def _compiled_redactor(snapshot: frozenset[str]) -> SecretRedactor:
    return SecretRedactor(snapshot)


def redact_secrets(value: Any, known_secrets: Iterable[str] | set[str] | frozenset[str]) -> Any:
    """Recursively scrub known secrets and bearer token shapes from JSON values."""
    if isinstance(known_secrets, frozenset) and all(
        isinstance(s, str) and len(s) >= _MIN_SECRET_LEN for s in known_secrets
    ):
        snapshot = known_secrets
    else:
        snapshot = frozenset(
            s for s in known_secrets if isinstance(s, str) and len(s) >= _MIN_SECRET_LEN
        )
    return _compiled_redactor(snapshot).redact(value)


def redact_json(obj: Any, known_secrets: Iterable[str] | set[str] | frozenset[str] = ()) -> Any:
    """Alias for `redact_secrets` for scrubbing arbitrary JSON-like structures."""
    return redact_secrets(obj, known_secrets)


def http_json_request(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], dict[str, Any] | None, float]:
    """Perform a single HTTP JSON request via stdlib http.client.

    Returns (status_code, lowercased_headers, parsed_json_or_none, elapsed_ms).
    """
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported URL: {url}")
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    body_bytes: bytes | None = None
    if payload is not None:
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
        req_headers["Content-Length"] = str(len(body_bytes))

    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    t0 = time.perf_counter()
    conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        conn.close()

    parsed_body: dict[str, Any] | None = None
    if raw:
        try:
            decoded = json.loads(raw.decode("utf-8"))
            if isinstance(decoded, dict):
                parsed_body = decoded
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_body = None
    return resp.status, resp_headers, parsed_body, elapsed_ms


def http_form_post(
    url: str,
    form_data: dict[str, str],
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any] | None]:
    """POST application/x-www-form-urlencoded (OAuth 2.0 token endpoint style)."""
    from urllib.parse import urlencode

    parsed = urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    body_bytes = urlencode(form_data).encode("utf-8")
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
        "Content-Length": str(len(body_bytes)),
    }
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.request("POST", path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
    finally:
        conn.close()

    if not raw:
        return resp.status, None
    try:
        decoded = json.loads(raw.decode("utf-8"))
        return resp.status, decoded if isinstance(decoded, dict) else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return resp.status, None
