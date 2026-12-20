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
DEFAULT_MAX_JSON_DEPTH = 64
MAX_BODY_BYTES = 1024 * 1024  # 1 MiB

# Standard JSON-RPC 2.0 error codes
ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603

# Bouncer server-defined MCP error codes (-32000..-32099)
ERR_UNAUTHORIZED = -32001
# U21: -32003 (tool denied) and -32004 (needs auth) were defined but never sent: a denied or
# needs-auth tools/call answers with an `isError: true` tool result (P3/D5), so they are gone.
ERR_UPSTREAM = -32005

_MIN_SECRET_LEN = 8

_PCT_HEX_RE = re.compile(r"%[0-9A-F]{2}")
_JSON_ESCAPE_RE = re.compile(r"\\/|\\u([0-9a-fA-F]{4})")

_BEARER_HEADER_RE = re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?bearer\s+)([^\s'\",}]+)")
_BEARER_VALUE_RE = re.compile(
    r"\b((?i:bearer)[ \t]+)(?:"
    r"(?:cap_|adm_|sk-|ghp_|gho_|ghu_|ghs_|ghr_|glpat-|lin_api_|xox[baprs]-|eyJ)[A-Za-z0-9._~+/=-]{4,}"
    r"|(?!([a-z]+-)+[a-z]+(?![A-Za-z0-9._~+/=-]))[A-Za-z0-9._~+/=-]{20,}"
    r")"
)
_GRANT_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])cap_[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])")
_TOKEN_AUTH_RE = re.compile(
    r"\b((?i:token)[ \t]+)(?!([a-z]+-)+[a-z]+(?![A-Za-z0-9._~+/=-]))[A-Za-z0-9._~+/=-]{16,}"
)
_BASIC_AUTH_RE = re.compile(
    r"\b((?i:basic)[ \t]+)(?=[A-Za-z0-9+/=]*(?:[0-9+/=]|[A-Z]))[A-Za-z0-9+/=]{12,}"
)
_API_KEY_HEADER_RE = re.compile(r"(?i)(x-api-key['\"]?\s*[:=]\s*['\"]?)([^\s'\",}]{8,})")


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


def check_json_depth(obj: Any, max_depth: int = DEFAULT_MAX_JSON_DEPTH) -> bool:
    """Iteratively verify that nested dict/list/tuple depth does not exceed `max_depth` (T16)."""
    if max_depth < 0:
        return False
    if not isinstance(obj, (dict, list, tuple)):
        return True
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                return False
            for val in cur.values():
                if isinstance(val, (dict, list, tuple)):
                    stack.append((val, next_depth))
        elif isinstance(cur, (list, tuple)):
            next_depth = depth + 1
            if next_depth > max_depth:
                return False
            for item in cur:
                if isinstance(item, (dict, list, tuple)):
                    stack.append((item, next_depth))
    return True


def _lower_pct_hex(encoded: str) -> str:
    return _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), encoded)


def _expand_secret_variants(secret: str) -> set[str]:
    """Expand a registered secret (>=8 chars) into literal, URL, base64 (all 3 alignments), hex, and JSON variants."""
    variants: set[str] = {secret}

    # URL-encoded variants: uppercase & lowercase %xx, safe="" and safe="/", quote_plus, double-encoded
    url_quoted = quote(secret, safe="")
    if url_quoted and url_quoted != secret:
        variants.add(url_quoted)
        url_quoted_lower = _lower_pct_hex(url_quoted)
        if url_quoted_lower != url_quoted:
            variants.add(url_quoted_lower)
        dbl_upper = quote(url_quoted, safe="")
        if dbl_upper and dbl_upper != url_quoted:
            variants.add(dbl_upper)
            dbl_lower = _lower_pct_hex(dbl_upper)
            if dbl_lower != dbl_upper:
                variants.add(dbl_lower)
        if url_quoted_lower != url_quoted:
            dbl_mixed = quote(url_quoted_lower, safe="")
            if dbl_mixed:
                variants.add(dbl_mixed)

    if "/" in secret:
        url_keep_slash = quote(secret, safe="/")
        if url_keep_slash and url_keep_slash != secret:
            variants.add(url_keep_slash)
            url_keep_slash_lower = _lower_pct_hex(url_keep_slash)
            if url_keep_slash_lower != url_keep_slash:
                variants.add(url_keep_slash_lower)
        # JSON slash-escaped form (PHP/Go style)
        variants.add(secret.replace("/", r"\/"))

    if " " in secret:
        url_plus = quote_plus(secret)
        if url_plus:
            variants.add(url_plus)
            url_plus_lower = _lower_pct_hex(url_plus)
            if url_plus_lower != url_plus:
                variants.add(url_plus_lower)

    raw = secret.encode("utf-8")

    # Base64 variants: standard & URL-safe, padded & unpadded, and all 3 byte-alignment cores
    for encoder in (base64.b64encode, base64.urlsafe_b64encode):
        full_padded = encoder(raw).decode("ascii")
        if len(full_padded) >= _MIN_SECRET_LEN:
            variants.add(full_padded)
        full_unpadded = full_padded.rstrip("=")
        if len(full_unpadded) >= _MIN_SECRET_LEN:
            variants.add(full_unpadded)
        for pad_len in (0, 1, 2):
            padded = (b"\x00" * pad_len) + raw
            encoded = encoder(padded).decode("ascii").rstrip("=")
            start = (0, 2, 3)[pad_len]
            rem = len(padded) % 3
            end = len(encoded) - 1 if rem != 0 else len(encoded)
            if end > start:
                core = encoded[start:end]
                if len(core) >= _MIN_SECRET_LEN:
                    variants.add(core)

    # Hex encoding (lowercase & uppercase)
    hex_lower = raw.hex()
    if len(hex_lower) >= _MIN_SECRET_LEN:
        variants.add(hex_lower)
        hex_upper = hex_lower.upper()
        if hex_upper != hex_lower:
            variants.add(hex_upper)

    return variants


def _decode_json_escapes_with_map(text: str) -> tuple[str, list[int], list[int]] | None:
    """Decode JSON `\\/` and `\\uXXXX` escapes while tracking original index spans per decoded char."""
    matches = list(_JSON_ESCAPE_RE.finditer(text))
    if not matches:
        return None
    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    pos = 0
    for m in matches:
        ms, me = m.span()
        if ms > pos:
            seg = text[pos:ms]
            chars.append(seg)
            starts.extend(range(pos, ms))
            ends.extend(range(pos + 1, ms + 1))
        hex_part = m.group(1)
        if hex_part is None:
            chars.append("/")
        else:
            chars.append(chr(int(hex_part, 16)))
        starts.append(ms)
        ends.append(me)
        pos = me
    if pos < len(text):
        seg = text[pos:]
        chars.append(seg)
        starts.extend(range(pos, len(text)))
        ends.extend(range(pos + 1, len(text) + 1))
    return "".join(chars), starts, ends


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return sorted union of overlapping/adjacent `(start, end)` spans."""
    if len(spans) <= 1:
        return spans
    spans.sort()
    merged: list[tuple[int, int]] = []
    cur_s, cur_e = spans[0]
    for s, e in spans[1:]:
        if s <= cur_e:
            if e > cur_e:
                cur_e = e
        else:
            merged.append((cur_s, cur_e))
            cur_s, cur_e = s, e
    merged.append((cur_s, cur_e))
    return merged


def _replace_spans(text: str, spans: list[tuple[int, int]], repl: str) -> str:
    if not spans:
        return text
    parts: list[str] = []
    last = 0
    for s, e in spans:
        if s > last:
            parts.append(text[last:s])
        parts.append(repl)
        last = e
    if last < len(text):
        parts.append(text[last:])
    return "".join(parts)


class _MultiPatternMatcher:
    """Fast single-pass Wu-Manber multi-pattern replacer (pure Python stdlib, R13 / T18).

    Uses 4-character shift blocks over the minimum pattern prefix and length-grouped
    hash buckets, collecting the union of all overlapping/adjacent match spans so
    overlapping secrets never leave trailing fragments.
    """

    __slots__ = ("_block_len", "_min_len", "_offset", "_default_shift", "_shift", "_buckets")

    def __init__(self, patterns: Iterable[str]) -> None:
        pats = [p for p in patterns if p]
        if not pats:
            raise ValueError("patterns must be non-empty")
        min_len = min(len(p) for p in pats)
        block_len = min(4, min_len)
        offset = min_len - block_len

        shift: dict[str, int] = {}
        raw_buckets: dict[str, list[str]] = {}
        for p in pats:
            for j in range(offset + 1):
                blk = p[j : j + block_len]
                s_val = offset - j
                if s_val == 0:
                    raw_buckets.setdefault(blk, []).append(p)
                prev = shift.get(blk)
                if prev is None or s_val < prev:
                    shift[blk] = s_val

        buckets: dict[str, str | list[tuple[int, set[str]]]] = {}
        for blk, plist in raw_buckets.items():
            if len(plist) == 1:
                buckets[blk] = plist[0]
            else:
                by_len: dict[int, set[str]] = {}
                for p in plist:
                    by_len.setdefault(len(p), set()).add(p)
                buckets[blk] = sorted(by_len.items(), key=lambda kv: kv[0], reverse=True)

        self._block_len = block_len
        self._min_len = min_len
        self._offset = offset
        self._default_shift = offset + 1
        self._shift = shift
        self._buckets = buckets

    def find_spans(self, text: str) -> list[tuple[int, int]]:
        """Find all matched intervals in `text`, already merged as a union of overlapping/adjacent spans."""
        n = len(text)
        if n < self._min_len:
            return []
        block_len = self._block_len
        offset = self._offset
        default_shift = self._default_shift
        shift_get = self._shift.get
        buckets_get = self._buckets.get
        limit = n - block_len
        i = offset

        spans: list[tuple[int, int]] = []
        cur_start = -1
        cur_end = -1

        while i <= limit:
            blk = text[i : i + block_len]
            s_val = shift_get(blk, default_shift)
            if s_val:
                i += s_val
                continue
            start = i - offset
            entry = buckets_get(blk)
            matched_end = 0
            if isinstance(entry, str):
                end = start + len(entry)
                if end > cur_end and end <= n and text.startswith(entry, start):
                    matched_end = end
            elif entry is not None:
                for plen, pset in entry:
                    end = start + plen
                    if end <= cur_end:
                        break
                    if end <= n and text[start:end] in pset:
                        matched_end = end
                        break
            if matched_end:
                if cur_start < 0:
                    cur_start = start
                    cur_end = matched_end
                elif start <= cur_end:
                    if matched_end > cur_end:
                        cur_end = matched_end
                else:
                    spans.append((cur_start, cur_end))
                    cur_start = start
                    cur_end = matched_end
            i += 1

        if cur_start >= 0:
            spans.append((cur_start, cur_end))
        return spans

    def sub(self, text: str, repl: str = "[REDACTED]") -> str:
        spans = self.find_spans(text)
        if not spans:
            return text
        return _replace_spans(text, spans, repl)


class SecretRedactor:
    """Compiled secret redactor scrubbing literal, encoded, overlapping, and token/header shapes."""

    __slots__ = ("_matcher", "_secret_count")

    def __init__(self, known_secrets: Iterable[str] = ()) -> None:
        expanded: set[str] = set()
        count = 0
        for sec in known_secrets:
            if isinstance(sec, str) and len(sec) >= _MIN_SECRET_LEN:
                count += 1
                expanded.update(_expand_secret_variants(sec))
        self._secret_count = count
        self._matcher: _MultiPatternMatcher | None = (
            _MultiPatternMatcher(expanded) if expanded else None
        )

    def redact_str(self, text: str) -> str:
        if not text:
            return text
        out = text
        matcher = self._matcher
        if matcher is not None:
            spans = matcher.find_spans(out)
            if "\\/" in out or "\\u" in out:
                decoded_info = _decode_json_escapes_with_map(out)
                if decoded_info is not None:
                    decoded_text, orig_starts, orig_ends = decoded_info
                    dec_spans = matcher.find_spans(decoded_text)
                    if dec_spans:
                        for ds, de in dec_spans:
                            if 0 <= ds < de <= len(orig_starts):
                                spans.append((orig_starts[ds], orig_ends[de - 1]))
                        spans = _merge_spans(spans)
            if spans:
                out = _replace_spans(out, spans, "[REDACTED]")

        out = _BEARER_HEADER_RE.sub(r"\1[REDACTED]", out)
        out = _BEARER_VALUE_RE.sub(r"\1[REDACTED]", out)
        if "cap_" in out:
            out = _GRANT_TOKEN_RE.sub("[REDACTED]", out)
        out = _TOKEN_AUTH_RE.sub(r"\1[REDACTED]", out)
        out = _BASIC_AUTH_RE.sub(r"\1[REDACTED]", out)
        out = _API_KEY_HEADER_RE.sub(r"\1[REDACTED]", out)
        return out

    def redact(self, value: Any) -> Any:
        """Iteratively scrub secrets from strings, lists, tuples, and dict keys + values (T16 / T18)."""
        if isinstance(value, str):
            return self.redact_str(value)
        if not isinstance(value, (dict, list, tuple)):
            return value

        # U11: one reply repeats the same short strings many times (tool names, modes, reasons).
        # redact_str depends only on its argument and this redactor's fixed secret set, so a
        # memo for the length of this one call returns exactly what a fresh scan would.
        scan_str = self.redact_str
        memo: dict[str, str] = {}

        def redact_str(text: str) -> str:
            hit = memo.get(text)
            if hit is None:
                hit = scan_str(text)
                memo[text] = hit
            return hit

        matcher = self._matcher
        root_holder: list[Any] = [None]
        stack: list[tuple[Any, Any, Any]] = [(root_holder, 0, value)]
        content_lists: list[list[Any]] = []

        while stack:
            parent, slot, node = stack.pop()
            if isinstance(node, dict):
                out_dict: dict[Any, Any] = {}
                parent[slot] = out_dict
                pending: list[tuple[Any, Any, Any]] = []
                for k, v in node.items():
                    red_k = redact_str(k) if isinstance(k, str) else k
                    if isinstance(v, str):
                        out_dict[red_k] = redact_str(v)
                    elif isinstance(v, (dict, list, tuple)):
                        out_dict[red_k] = None
                        pending.append((out_dict, red_k, v))
                    else:
                        out_dict[red_k] = v
                if pending:
                    stack.extend(reversed(pending))
            elif isinstance(node, (list, tuple)):
                out_list: list[Any] = [None] * len(node)
                parent[slot] = out_list
                if matcher is not None and slot == "content" and len(node) >= 2:
                    content_lists.append(out_list)
                for idx, item in enumerate(node):
                    if isinstance(item, str):
                        out_list[idx] = redact_str(item)
                    elif isinstance(item, (dict, list, tuple)):
                        stack.append((out_list, idx, item))
                    else:
                        out_list[idx] = item
            elif isinstance(node, str):
                parent[slot] = redact_str(node)
            else:
                parent[slot] = node

        if matcher is not None and content_lists:
            for clist in content_lists:
                _scrub_split_content_items(clist, matcher)

        return root_holder[0]


def _scrub_split_content_items(items: list[Any], matcher: _MultiPatternMatcher) -> None:
    """Scrub known secrets split across adjacent MCP `content` text items (T18)."""
    segments: list[tuple[dict[str, Any], int, int]] = []
    parts: list[str] = []
    cursor = 0
    for item in items:
        if isinstance(item, dict):
            txt = item.get("text")
            if isinstance(txt, str) and txt:
                end = cursor + len(txt)
                segments.append((item, cursor, end))
                parts.append(txt)
                cursor = end
    if len(segments) < 2:
        return
    joined = "".join(parts)
    spans = matcher.find_spans(joined)
    if not spans:
        return
    for item, istart, iend in segments:
        local = [
            (max(s, istart) - istart, min(e, iend) - istart)
            for s, e in spans
            if s < iend and e > istart
        ]
        if local:
            item["text"] = _replace_spans(item["text"], _merge_spans(local), "[REDACTED]")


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
