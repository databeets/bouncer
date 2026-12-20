"""Streamable HTTP (HTTPS + SSE + Mcp-Session-Id) upstream MCP client (stdlib only)."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from .oauth import DEFAULT_USER_AGENT, default_ssl_context
from .protocol import DEFAULT_PROTOCOL_VERSION

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_RESPONSE_BYTES = MAX_RESPONSE_BYTES

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_BLOCKED_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
})

_CAMEL_SPLIT_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_SPLIT_2_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

_HEURISTIC_READ_VERBS = frozenset({
    "get",
    "list",
    "search",
    "read",
    "fetch",
    "find",
    "describe",
    "show",
    "view",
    "lookup",
    "inspect",
})
_HEURISTIC_WRITE_VERBS = frozenset({
    "create",
    "update",
    "delete",
    "remove",
    "post",
    "send",
    "write",
    "add",
    "trigger",
    "set",
    "archive",
    "mutate",
    "run",
    "exec",
    "execute",
    "provision",
    "deploy",
    "apply",
    "drop",
    "edit",
    "patch",
    "put",
    "merge",
    "close",
    "reopen",
    "cancel",
    "revoke",
    "invite",
    "grant",
    "approve",
    "reject",
    "start",
    "stop",
    "restart",
    "modify",
    "assign",
    "unlink",
    "link",
    "move",
    "transfer",
    "pay",
    "charge",
    "reset",
    "purge",
    "clear",
    "flush",
    "sync",
    "import",
    "export",
    "upload",
    "publish",
    "submit",
    "commit",
    "push",
    "call",
    "invoke",
})


class UpstreamTransportError(Exception):
    """Raised on upstream transport failures, non-2xx responses, or invalid payloads."""

    def __init__(self, status: int | None, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class UpstreamUnauthorizedError(UpstreamTransportError):
    """Raised when upstream returns HTTP 401 and authentication cannot proceed."""

    def __init__(self, detail: str) -> None:
        super().__init__(401, detail)


def _extract_redirect_host(request_url: str, location: str | None) -> str:
    if not location:
        return "unknown"
    resolved = urllib.parse.urljoin(request_url, location.strip())
    parsed = urllib.parse.urlsplit(resolved)
    host = (parsed.hostname or "").lower().rstrip(".")
    return host or "unknown"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx redirects so upstream credentials are never forwarded elsewhere."""

    def _reject_redirect(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        headers: Mapping[str, str],
    ) -> Any:
        with contextlib.suppress(Exception):
            fp.close()
        location = headers.get("location") or headers.get("Location") or headers.get("uri") or headers.get("URI")
        target_host = _extract_redirect_host(req.full_url, location)
        raise UpstreamTransportError(
            int(code),
            f"Upstream redirected to {target_host!r}; redirects are disabled",
        )

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Mapping[str, str],
    ) -> Any:
        return self._reject_redirect(req, fp, code, headers)

    http_error_300 = http_error_302
    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Mapping[str, str],
        newurl: str,
    ) -> Any:
        with contextlib.suppress(Exception):
            fp.close()
        target_host = _extract_redirect_host(req.full_url, newurl)
        raise UpstreamTransportError(
            int(code),
            f"Upstream redirected to {target_host!r}; redirects are disabled",
        )


def _normalize_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    # Strip IPv6 zone/scope ID (e.g. "fe80::1%en0") before parsing.
    cleaned = raw_ip.split("%", 1)[0]
    ip = ipaddress.ip_address(cleaned)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def _validate_resolved_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    scheme: str,
    hostname: str,
    hostname_is_loopback: bool,
    allow_private_https: bool,
) -> None:
    if ip.is_link_local:
        raise UpstreamTransportError(
            None,
            f"Upstream host {hostname!r} resolved to blocked link-local/metadata IP.",
        )
    if ip.is_unspecified:
        raise UpstreamTransportError(
            None,
            f"Upstream host {hostname!r} resolved to blocked unspecified IP.",
        )
    if ip.is_multicast:
        raise UpstreamTransportError(
            None,
            f"Upstream host {hostname!r} resolved to blocked multicast IP.",
        )
    if ip.is_loopback:
        if hostname_is_loopback:
            return
        if scheme != "https" or not allow_private_https:
            raise UpstreamTransportError(
                None,
                f"Upstream host {hostname!r} resolved to blocked loopback IP.",
            )
        return
    if ip.is_reserved:
        raise UpstreamTransportError(
            None,
            f"Upstream host {hostname!r} resolved to blocked reserved IP.",
        )
    if scheme == "http":
        raise UpstreamTransportError(
            None,
            f"Insecure http:// upstream host {hostname!r} is only allowed for loopback.",
        )
    if not allow_private_https and ip.is_private:
        raise UpstreamTransportError(
            None,
            f"Upstream host {hostname!r} resolved to blocked private IP.",
        )


def validate_connect_host(
    url: str,
    *,
    allow_private_https: bool = True,
    resolver: Callable[..., Any] | None = None,
) -> list[str]:
    """Validate an upstream URL's resolved IP addresses at connect time (S6 / D7).

    - Always blocks link-local (169.254.0.0/16, fe80::/10), unspecified (0.0.0.0, ::),
      multicast, and known cloud metadata hostnames.
    - Never allows non-loopback `http://` (including private RFC1918/ULA over HTTP).
    - Allows RFC1918/ULA private IPs over `https://` when `allow_private_https=True`
      (admin-entered provider URLs per D7); blocks them when `allow_private_https=False`.
    """
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        raise UpstreamTransportError(None, f"Unsupported upstream URL: {url!r}")
    hostname = parts.hostname.lower().rstrip(".")
    if not hostname:
        raise UpstreamTransportError(None, f"Upstream URL missing hostname: {url!r}")
    if hostname in _BLOCKED_METADATA_HOSTS:
        raise UpstreamTransportError(None, f"Upstream host {hostname!r} is blocked (metadata host).")

    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise UpstreamTransportError(None, f"Invalid upstream URL port: {exc}") from None

    # Check literal IP first.
    try:
        literal_ip = _normalize_ip(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        _validate_resolved_ip(
            literal_ip,
            scheme=scheme,
            hostname=hostname,
            hostname_is_loopback=literal_ip.is_loopback,
            allow_private_https=allow_private_https,
        )
        return [str(literal_ip)]

    hostname_is_loopback = hostname in _LOOPBACK_HOSTS
    if hostname_is_loopback and resolver is None:
        return ["127.0.0.1"]

    if scheme == "http" and not hostname_is_loopback:
        raise UpstreamTransportError(
            None,
            f"Insecure http:// upstream host {hostname!r} is only allowed for loopback.",
        )

    lookup = resolver or socket.getaddrinfo
    try:
        infos = lookup(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UpstreamTransportError(
            None,
            f"Failed to resolve upstream host {hostname!r}: {exc}",
        ) from exc

    if not infos:
        raise UpstreamTransportError(
            None,
            f"Upstream host {hostname!r} did not resolve to any IP address.",
        )

    validated_ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0])
        try:
            ip = _normalize_ip(raw_ip)
        except ValueError as exc:
            raise UpstreamTransportError(
                None,
                f"Upstream host {hostname!r} resolved to invalid IP address.",
            ) from exc
        _validate_resolved_ip(
            ip,
            scheme=scheme,
            hostname=hostname,
            hostname_is_loopback=hostname_is_loopback,
            allow_private_https=allow_private_https,
        )
        ip_text = str(ip)
        if ip_text not in seen:
            seen.add(ip_text)
            validated_ips.append(ip_text)
    return validated_ips


def _set_response_socket_timeout(resp: Any, timeout_s: float) -> None:
    """Best-effort update of the underlying socket timeout for bounded deadline reads."""
    clamped = max(0.001, float(timeout_s))
    cur = resp
    for _ in range(4):
        if cur is None:
            return
        sock = getattr(cur, "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            with contextlib.suppress(OSError):
                sock.settimeout(clamped)
            return
        raw = getattr(cur, "raw", None)
        if raw is not None:
            raw_sock = getattr(raw, "_sock", None)
            if raw_sock is not None and hasattr(raw_sock, "settimeout"):
                with contextlib.suppress(OSError):
                    raw_sock.settimeout(clamped)
                return
        cur = getattr(cur, "fp", None)


def _read_bounded_response(
    resp: Any,
    *,
    status: int,
    resp_headers: Mapping[str, str],
    deadline: float,
    max_bytes: int = MAX_RESPONSE_BYTES,
    chunk_size: int = 65536,
) -> bytes:
    """Read an HTTP response enforcing both a total call deadline and a hard byte cap."""
    content_length_raw = resp_headers.get("content-length")
    if content_length_raw is not None:
        with contextlib.suppress(ValueError):
            if int(content_length_raw.strip()) > max_bytes:
                raise UpstreamTransportError(
                    status,
                    f"Upstream response exceeded {max_bytes} byte limit",
                )

    if getattr(resp, "length", None) == 0:
        return b""

    read_fn = getattr(resp, "read1", resp.read)
    buf = bytearray()
    limit = max_bytes + 1
    while len(buf) < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise UpstreamTransportError(
                None,
                "Upstream response exceeded total call deadline.",
            )
        _set_response_socket_timeout(resp, remaining)
        to_read = min(chunk_size, limit - len(buf))
        chunk = read_fn(to_read)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise UpstreamTransportError(
                status,
                f"Upstream response exceeded {max_bytes} byte limit",
            )
    return bytes(buf)


def _tokenize_tool_name(name: str) -> list[str]:
    """Split a tool name into lowercase word tokens (handling snake_case, kebab-case, and camelCase)."""
    spaced = _CAMEL_SPLIT_1_RE.sub(r"\1 \2", name)
    spaced = _CAMEL_SPLIT_2_RE.sub(r"\1 \2", spaced)
    return [tok for tok in _NON_ALNUM_RE.split(spaced.lower()) if tok]


def classify_tool_with_reason(
    tool_def: Mapping[str, Any],
    *,
    read_tools: Sequence[str] = (),
    write_tools: Sequence[str] = (),
    trust_annotations: bool = True,
    name_heuristic: bool = False,
    forced_write_tools: Collection[str] = (),
) -> tuple[bool, str]:
    """Classify an MCP tool definition as (is_read_only, reason), fail-closed (S2 / D2).

    Precedence:
      1. `write_tools` globs (`fnmatchcase`) or `forced_write_tools` -> (False, "config:write_tools")
      2. `read_tools` globs (`fnmatchcase`) -> (True, "config:read_tools")
      3. `annotations.destructiveHint is True` -> (False, "annotation:destructiveHint")
      4. When `trust_annotations` is True:
         - `annotations.readOnlyHint is True` -> (True, "annotation:readOnlyHint")
         - `annotations.readOnlyHint is False` -> (False, "annotation:readOnlyHint=false")
      5. When `name_heuristic` is True:
         - Word-boundary check on lowercase/camelCase tokens -> (True, "heuristic:read_name")
           or (False, "heuristic:write_name")
      6. Default fail-closed -> (False, "default:fail_closed")
    """
    name = str(tool_def.get("name") or "")

    # 1. Explicit write overrides always win.
    if name and (
        name in forced_write_tools
        or any(fnmatchcase(name, pat) for pat in write_tools if pat)
    ):
        return False, "config:write_tools"

    # 2. Explicit config read globs.
    if name and any(fnmatchcase(name, pat) for pat in read_tools if pat):
        return True, "config:read_tools"

    # 3 & 4. MCP tool annotations.
    annotations = tool_def.get("annotations")
    if isinstance(annotations, Mapping):
        if annotations.get("destructiveHint") is True:
            return False, "annotation:destructiveHint"
        if trust_annotations:
            if annotations.get("readOnlyHint") is True:
                return True, "annotation:readOnlyHint"
            if annotations.get("readOnlyHint") is False:
                return False, "annotation:readOnlyHint=false"

    # 5. Opt-in word-boundary name heuristic.
    if name_heuristic and name:
        tokens = _tokenize_tool_name(name)
        if any(tok in _HEURISTIC_WRITE_VERBS for tok in tokens):
            return False, "heuristic:write_name"
        if tokens and tokens[0] in _HEURISTIC_READ_VERBS:
            return True, "heuristic:read_name"

    # 6. Default fail-closed.
    return False, "default:fail_closed"


def classify_tool_read_only(
    tool_def: Mapping[str, Any],
    write_override: Collection[str] = (),
    *,
    forced_write_tools: Collection[str] = (),
    read_tools: Sequence[str] = (),
    write_tools: Sequence[str] = (),
    trust_annotations: bool = True,
    name_heuristic: bool = False,
) -> bool:
    """Classify an MCP tool definition as read-only (True) or write (False), fail-closed."""
    if write_override and forced_write_tools:
        combined_forced: Collection[str] = frozenset(write_override) | frozenset(forced_write_tools)
    else:
        combined_forced = forced_write_tools or write_override
    is_read, _ = classify_tool_with_reason(
        tool_def,
        read_tools=read_tools,
        write_tools=write_tools,
        trust_annotations=trust_annotations,
        name_heuristic=name_heuristic,
        forced_write_tools=combined_forced,
    )
    return is_read


def parse_sse_jsonrpc(raw_bytes: bytes, *, request_id: Any = None) -> dict[str, Any] | None:
    """Extract a JSON-RPC response object from a `text/event-stream` SSE body."""
    text = raw_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    events: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload_str = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload_str or payload_str == "[DONE]":
            return
        try:
            parsed = json.loads(payload_str)
        except json.JSONDecodeError:
            return
        if isinstance(parsed, dict):
            events.append(parsed)

    for line in text.split("\n"):
        if line == "":
            _flush()
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    _flush()

    if not events:
        return None

    if request_id is not None:
        for ev in events:
            if ev.get("id") == request_id and ("result" in ev or "error" in ev):
                return ev

    for ev in reversed(events):
        if "result" in ev or "error" in ev:
            return ev
    return events[-1]


def parse_mcp_response(
    content_type: str,
    raw_bytes: bytes,
    *,
    request_id: Any = None,
) -> dict[str, Any] | None:
    """Parse either `application/json` or `text/event-stream` MCP HTTP response."""
    if not raw_bytes or not raw_bytes.strip():
        return None
    ctype = (content_type or "").lower()
    if "text/event-stream" in ctype:
        return parse_sse_jsonrpc(raw_bytes, request_id=request_id)

    try:
        decoded = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(decoded, dict):
            return decoded
    except (UnicodeDecodeError, json.JSONDecodeError):
        stripped = raw_bytes.lstrip()
        if stripped.startswith((b"data:", b"event:", b":")):
            return parse_sse_jsonrpc(raw_bytes, request_id=request_id)
    return None


def _is_session_expired_error(body: dict[str, Any] | None) -> bool:
    if not isinstance(body, dict):
        return False
    err = body.get("error")
    if not isinstance(err, dict):
        return False
    msg = str(err.get("message") or "").lower()
    return "session" in msg and ("expired" in msg or "not found" in msg or "invalid" in msg)


@dataclass
class _UpstreamSession:
    session_id: str | None = None
    initialized: bool = False
    protocol_version: str = DEFAULT_PROTOCOL_VERSION
    generation: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


class UpstreamMcpClient:
    """Thread-safe Streamable HTTP MCP client supporting HTTPS, SSE, and Mcp-Session-Id."""

    def __init__(
        self,
        *,
        timeout_s: float = 15.0,
        ssl_context: ssl.SSLContext | None = None,
        client_name: str = "databeets-bouncer",
        client_version: str = "0.1.0",
        validate_connect_host_fn: Callable[[str], Any] | None = None,
        validate_connect_host: Callable[[str], Any] | None = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._timeout_s = timeout_s
        self._ssl_context = ssl_context
        self._client_name = client_name
        self._client_version = client_version
        self._max_response_bytes = max_response_bytes
        chosen_validator = validate_connect_host or validate_connect_host_fn
        self._validate_connect_host: Callable[[str], Any] = (
            chosen_validator if chosen_validator is not None else globals()["validate_connect_host"]
        )
        self._sessions_lock = threading.Lock()
        self._sessions: dict[tuple[str, str], _UpstreamSession] = {}
        self._session_locks: dict[tuple[str, str], threading.Lock] = {}

    def _get_session(self, owner: str, provider: str) -> _UpstreamSession:
        key = (owner, provider)
        with self._sessions_lock:
            sess = self._sessions.get(key)
            if sess is None:
                sess = _UpstreamSession()
                self._sessions[key] = sess
                self._session_locks[key] = sess.lock
            return sess

    def invalidate_session(self, owner: str, provider: str) -> None:
        sess = self._get_session(owner, provider)
        with sess.lock:
            sess.session_id = None
            sess.initialized = False
            sess.generation += 1

    def _build_opener(self, mcp_url: str) -> urllib.request.OpenerDirector:
        handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
        if mcp_url.lower().startswith("https://"):
            if self._ssl_context is None:
                self._ssl_context = default_ssl_context()
            handlers.append(urllib.request.HTTPSHandler(context=self._ssl_context))
        return urllib.request.build_opener(*handlers)

    def _post_raw(
        self,
        mcp_url: str,
        payload: dict[str, Any],
        *,
        token: str,
        session_id: str | None,
        protocol_version: str,
        auth_header: str = "Authorization",
        auth_scheme: str = "Bearer",
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        try:
            self._validate_connect_host(mcp_url)
        except UpstreamTransportError:
            raise
        except ValueError as exc:
            raise UpstreamTransportError(None, str(exc)) from exc

        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": protocol_version,
            "User-Agent": DEFAULT_USER_AGENT,
        }
        if extra_headers:
            headers.update(extra_headers)
        header_name = (auth_header or "Authorization").strip() or "Authorization"
        for existing_key in [k for k in headers if k.lower() == header_name.lower()]:
            del headers[existing_key]
        scheme_clean = auth_scheme.strip() if isinstance(auth_scheme, str) else "Bearer"
        headers[header_name] = f"{scheme_clean} {token}" if scheme_clean else token
        if session_id:
            headers["Mcp-Session-Id"] = session_id

        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(mcp_url, data=body_bytes, headers=headers, method="POST")
        opener = self._build_opener(mcp_url)
        deadline = time.monotonic() + self._timeout_s
        try:
            with opener.open(req, timeout=self._timeout_s) as resp:
                status = int(getattr(resp, "status", 200))
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                if 300 <= status < 400:
                    target_host = _extract_redirect_host(mcp_url, resp_headers.get("location"))
                    raise UpstreamTransportError(
                        status,
                        f"Upstream redirected to {target_host!r}; redirects are disabled",
                    )
                raw = _read_bounded_response(
                    resp,
                    status=status,
                    resp_headers=resp_headers,
                    deadline=deadline,
                    max_bytes=self._max_response_bytes,
                )
                return status, resp_headers, raw
        except UpstreamTransportError:
            raise
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            raw = b""
            with contextlib.suppress(OSError):
                raw = exc.read(4096)
            with contextlib.suppress(Exception):
                exc.close()
            if 300 <= code < 400:
                target_host = _extract_redirect_host(mcp_url, resp_headers.get("location"))
                raise UpstreamTransportError(
                    code,
                    f"Upstream redirected to {target_host!r}; redirects are disabled",
                ) from None
            return code, resp_headers, raw
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise UpstreamTransportError(None, f"Upstream unreachable: {exc}") from exc

    def _initialize_locked(
        self,
        sess: _UpstreamSession,
        provider: str,
        mcp_url: str,
        *,
        token: str,
        refresh_callback: Callable[[str], str],
        auth_header: str = "Authorization",
        auth_scheme: str = "Bearer",
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[str, str | None, str, int]:
        """Run `initialize` + `notifications/initialized` while holding `sess.lock`."""
        active_token = token
        init_payload = {
            "jsonrpc": "2.0",
            "id": "bouncer-init",
            "method": "initialize",
            "params": {
                "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": self._client_name, "version": self._client_version},
            },
        }
        for attempt in range(2):
            status, resp_headers, raw = self._post_raw(
                mcp_url,
                init_payload,
                token=active_token,
                session_id=None,
                protocol_version=DEFAULT_PROTOCOL_VERSION,
                auth_header=auth_header,
                auth_scheme=auth_scheme,
                extra_headers=extra_headers,
            )
            if status == 401:
                if attempt == 0:
                    active_token = refresh_callback(active_token)
                    continue
                raise UpstreamUnauthorizedError(
                    f"Upstream '{provider}' rejected refreshed token during initialize."
                )
            if not 200 <= status < 300:
                raise UpstreamTransportError(
                    status,
                    f"Upstream '{provider}' initialize returned HTTP {status}.",
                )
            body = parse_mcp_response(
                resp_headers.get("content-type", ""),
                raw,
                request_id="bouncer-init",
            )
            new_sid = resp_headers.get("mcp-session-id")
            if new_sid:
                sess.session_id = new_sid.strip() or None
            if isinstance(body, dict) and isinstance(body.get("result"), dict):
                proto = body["result"].get("protocolVersion")
                if isinstance(proto, str) and proto:
                    sess.protocol_version = proto
            break

        # Best-effort MCP `notifications/initialized` (expects 202/204/200).
        notif_payload = {
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }
        n_status, _, _ = self._post_raw(
            mcp_url,
            notif_payload,
            token=active_token,
            session_id=sess.session_id,
            protocol_version=sess.protocol_version,
            auth_header=auth_header,
            auth_scheme=auth_scheme,
            extra_headers=extra_headers,
        )
        if n_status == 401:
            active_token = refresh_callback(active_token)
            n_status, _, _ = self._post_raw(
                mcp_url,
                notif_payload,
                token=active_token,
                session_id=sess.session_id,
                protocol_version=sess.protocol_version,
                auth_header=auth_header,
                auth_scheme=auth_scheme,
                extra_headers=extra_headers,
            )
            if n_status == 401:
                raise UpstreamUnauthorizedError(
                    f"Upstream '{provider}' rejected refreshed token during notifications/initialized."
                )
        if not 200 <= n_status < 300 and n_status not in (400, 405):
            raise UpstreamTransportError(
                n_status,
                f"Upstream '{provider}' notifications/initialized returned HTTP {n_status}.",
            )

        sess.generation += 1
        sess.initialized = True
        return active_token, sess.session_id, sess.protocol_version, sess.generation

    def _ensure_initialized_with_generation(
        self,
        owner: str,
        provider: str,
        mcp_url: str,
        *,
        token: str,
        refresh_callback: Callable[[str], str],
        auth_header: str = "Authorization",
        auth_scheme: str = "Bearer",
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[str, str | None, str, int]:
        """Ensure lazy `initialize` + `notifications/initialized` ran for `(owner, provider)`."""
        sess = self._get_session(owner, provider)
        with sess.lock:
            if sess.initialized:
                return token, sess.session_id, sess.protocol_version, sess.generation
            return self._initialize_locked(
                sess,
                provider,
                mcp_url,
                token=token,
                refresh_callback=refresh_callback,
                auth_header=auth_header,
                auth_scheme=auth_scheme,
                extra_headers=extra_headers,
            )

    def _ensure_initialized(
        self,
        owner: str,
        provider: str,
        mcp_url: str,
        *,
        token: str,
        refresh_callback: Callable[[str], str],
        auth_header: str = "Authorization",
        auth_scheme: str = "Bearer",
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[str, str | None, str]:
        """Ensure lazy `initialize` + `notifications/initialized` ran for `(owner, provider)`."""
        active_token, session_id, proto, _ = self._ensure_initialized_with_generation(
            owner,
            provider,
            mcp_url,
            token=token,
            refresh_callback=refresh_callback,
            auth_header=auth_header,
            auth_scheme=auth_scheme,
            extra_headers=extra_headers,
        )
        return active_token, session_id, proto

    def _reinitialize_session_single_flight(
        self,
        owner: str,
        provider: str,
        mcp_url: str,
        *,
        failed_session_id: str | None,
        failed_generation: int,
        token: str,
        refresh_callback: Callable[[str], str],
        auth_header: str = "Authorization",
        auth_scheme: str = "Bearer",
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[str, str | None, str, int]:
        """Single-flight 404/expired-session re-initialization per `(owner, provider)` (A7)."""
        sess = self._get_session(owner, provider)
        with sess.lock:
            if sess.initialized and (
                (failed_session_id is not None and sess.session_id != failed_session_id)
                or sess.generation != failed_generation
            ):
                return token, sess.session_id, sess.protocol_version, sess.generation
            sess.session_id = None
            sess.initialized = False
            return self._initialize_locked(
                sess,
                provider,
                mcp_url,
                token=token,
                refresh_callback=refresh_callback,
                auth_header=auth_header,
                auth_scheme=auth_scheme,
                extra_headers=extra_headers,
            )

    def request(
        self,
        owner: str,
        provider: str,
        mcp_url: str,
        payload: dict[str, Any],
        *,
        access_token: str,
        refresh_callback: Callable[[str], str],
        auth_header: str = "Authorization",
        auth_scheme: str = "Bearer",
        extra_headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Send a JSON-RPC request with lazy session init, single-flight 404 re-init, and 401 retry."""
        active_token, session_id, proto, session_gen = self._ensure_initialized_with_generation(
            owner,
            provider,
            mcp_url,
            token=access_token,
            refresh_callback=refresh_callback,
            auth_header=auth_header,
            auth_scheme=auth_scheme,
            extra_headers=extra_headers,
        )
        req_id = payload.get("id")
        refreshed_once = False
        reinitialized_once = False

        for _ in range(4):
            status, resp_headers, raw = self._post_raw(
                mcp_url,
                payload,
                token=active_token,
                session_id=session_id,
                protocol_version=proto,
                auth_header=auth_header,
                auth_scheme=auth_scheme,
                extra_headers=extra_headers,
            )

            if status == 401:
                if not refreshed_once:
                    refreshed_once = True
                    active_token = refresh_callback(active_token)
                    continue
                raise UpstreamUnauthorizedError(
                    f"Upstream '{provider}' rejected refreshed token; re-login required."
                )

            if status == 404 and not reinitialized_once:
                reinitialized_once = True
                active_token, session_id, proto, session_gen = self._reinitialize_session_single_flight(
                    owner,
                    provider,
                    mcp_url,
                    failed_session_id=session_id,
                    failed_generation=session_gen,
                    token=active_token,
                    refresh_callback=refresh_callback,
                    auth_header=auth_header,
                    auth_scheme=auth_scheme,
                    extra_headers=extra_headers,
                )
                continue

            if not 200 <= status < 300:
                raise UpstreamTransportError(
                    status,
                    f"Upstream '{provider}' returned HTTP {status}.",
                )

            body = parse_mcp_response(
                resp_headers.get("content-type", ""),
                raw,
                request_id=req_id,
            )
            if _is_session_expired_error(body) and not reinitialized_once:
                reinitialized_once = True
                active_token, session_id, proto, session_gen = self._reinitialize_session_single_flight(
                    owner,
                    provider,
                    mcp_url,
                    failed_session_id=session_id,
                    failed_generation=session_gen,
                    token=active_token,
                    refresh_callback=refresh_callback,
                    auth_header=auth_header,
                    auth_scheme=auth_scheme,
                    extra_headers=extra_headers,
                )
                continue

            if body is None:
                raise UpstreamTransportError(
                    status,
                    f"Upstream '{provider}' returned invalid JSON/SSE response.",
                )
            return body

        raise UpstreamTransportError(None, f"Upstream '{provider}' retry limit exceeded.")


__all__ = [
    "MAX_RESPONSE_BYTES",
    "UpstreamMcpClient",
    "UpstreamTransportError",
    "UpstreamUnauthorizedError",
    "classify_tool_read_only",
    "classify_tool_with_reason",
    "parse_mcp_response",
    "parse_sse_jsonrpc",
    "validate_connect_host",
]
