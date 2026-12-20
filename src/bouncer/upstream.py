"""Streamable HTTP (HTTPS + SSE + Mcp-Session-Id) upstream MCP client (stdlib only)."""

from __future__ import annotations

import contextlib
import errno
import http.client
import io
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from . import __version__
from .oauth import DEFAULT_USER_AGENT, default_ssl_context, normalize_challenge_scope, parse_www_authenticate
from .protocol import DEFAULT_PROTOCOL_VERSION
from .stdio_upstream import SUPPORTED_STDIO_PROTOCOL_VERSIONS

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_RESPONSE_BYTES = MAX_RESPONSE_BYTES

# P2: the HTTP upstream accepts the same versions as the stdio upstream (incl. "2024-11-05"); one tuple, no drift.
SUPPORTED_UPSTREAM_PROTOCOL_VERSIONS: tuple[str, ...] = SUPPORTED_STDIO_PROTOCOL_VERSIONS
_SUPPORTED_UPSTREAM_PROTOCOL_SET: frozenset[str] = frozenset(SUPPORTED_UPSTREAM_PROTOCOL_VERSIONS)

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
    "destroy",
    "kill",
    "terminate",
    "overwrite",
    "upsert",
    "replace",
    "wipe",
    "truncate",
    "erase",
    "nuke",
    "shutdown",
    "reboot",
    "evict",
    "ban",
    "kick",
    "block",
    "unblock",
    "mute",
    "unmute",
    "lock",
    "unlock",
    "rename",
    "fork",
    "clone",
    "promote",
    "demote",
    "rollback",
    "scale",
    "migrate",
    "restore",
    "rotate",
    "sign",
    "encrypt",
    "decrypt",
    "disable",
    "deactivate",
    "suspend",
    "pause",
    "unpublish",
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


class UpstreamInsufficientScopeError(UpstreamTransportError):
    """HTTP 403 with a Bearer `error="insufficient_scope"` challenge (RFC 6750 3.1, U20/C11).

    `scope` is the challenge's validated scope string, or None. Nothing else is taken from the challenge.
    """

    def __init__(self, detail: str, scope: str | None) -> None:
        super().__init__(403, detail)
        self.scope = scope


def _raise_if_insufficient_scope(provider: str, status: int, resp_headers: Mapping[str, str]) -> None:
    if status != 403:
        return
    raw = resp_headers.get("www-authenticate")
    if not isinstance(raw, str) or not raw:
        return
    params = parse_www_authenticate(raw[:8192])
    if params.get("error") != "insufficient_scope":
        return
    raise UpstreamInsufficientScopeError(
        f"Upstream '{provider}' refused the call: the token lacks a required scope (insufficient_scope).",
        normalize_challenge_scope(params.get("scope")),
    )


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
        if not name.isascii():
            return False, "heuristic:non_ascii"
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


_PINNED_TLS = threading.local()


@contextlib.contextmanager
def _pinned_request_context(
    hostname: str,
    pinned_ips: tuple[str, ...],
    deadline: float,
) -> Any:
    """Bind validated connect IPs and a total call deadline to the current thread (R9 / R16)."""
    prev_map = getattr(_PINNED_TLS, "pinned_ips", None)
    prev_deadline = getattr(_PINNED_TLS, "deadline", None)
    new_map = dict(prev_map) if prev_map else {}
    if hostname and pinned_ips:
        new_map[hostname.lower().rstrip(".")] = pinned_ips
    _PINNED_TLS.pinned_ips = new_map
    _PINNED_TLS.deadline = deadline
    try:
        yield
    finally:
        _PINNED_TLS.pinned_ips = prev_map
        _PINNED_TLS.deadline = prev_deadline


class _DeadlineSocket:
    """Socket wrapper enforcing a monotonic deadline across headers, writes, and body reads (R9)."""

    __slots__ = ("_sock", "_deadline")

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline

    def _apply_deadline(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Upstream request exceeded total call deadline.")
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


def _connect_pinned_socket(
    host: str,
    port: int,
    timeout: Any,
    source_address: Any,
) -> tuple[socket.socket, float | None]:
    """Connect directly to a thread-local validated IP while leaving HTTPConnection.host intact (R16)."""
    deadline: float | None = getattr(_PINNED_TLS, "deadline", None)
    pinned_map: dict[str, tuple[str, ...]] | None = getattr(_PINNED_TLS, "pinned_ips", None)
    host_key = (host or "").lower().rstrip(".")
    targets = pinned_map.get(host_key) if pinned_map else None
    if targets:
        connect_hosts: tuple[str, ...] = targets
    else:
        is_loopback = host_key in _LOOPBACK_HOSTS
        if not is_loopback and host_key:
            try:
                is_loopback = _normalize_ip(host_key).is_loopback
            except ValueError:
                is_loopback = False
        if not is_loopback:
            raise UpstreamTransportError(
                None,
                "Missing validated target IP for connection",
            )
        connect_hosts = (host,)

    last_exc: OSError | None = None
    for target in connect_hosts:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Upstream request exceeded total call deadline.")
            conn_timeout: Any = max(0.001, remaining)
        else:
            conn_timeout = timeout
        try:
            raw_sock = socket.create_connection(
                (target, port),
                timeout=conn_timeout,
                source_address=source_address,
            )
            try:
                raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError as opt_exc:
                if opt_exc.errno != errno.ENOPROTOOPT:
                    raw_sock.close()
                    raise
            return raw_sock, deadline
        except OSError as exc:
            last_exc = exc
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("Upstream request exceeded total call deadline.") from exc

    assert last_exc is not None
    raise last_exc


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting to the validated IP while preserving Host header and total deadline."""

    def connect(self) -> None:
        sys.audit("http.client.connect", self, self.host, self.port)
        raw_sock, deadline = _connect_pinned_socket(
            self.host,
            self.port,
            self.timeout,
            self.source_address,
        )
        self.sock = _DeadlineSocket(raw_sock, deadline) if deadline is not None else raw_sock


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to the validated IP while preserving Host, TLS SNI, and deadline."""

    def connect(self) -> None:
        sys.audit("http.client.connect", self, self.host, self.port)
        raw_sock, deadline = _connect_pinned_socket(
            self.host,
            self.port,
            self.timeout,
            self.source_address,
        )
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        try:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Upstream request exceeded total call deadline.")
                raw_sock.settimeout(max(0.001, remaining))
            tls_sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)
        except Exception:
            with contextlib.suppress(OSError):
                raw_sock.close()
            raise
        if deadline is not None and time.monotonic() >= deadline:
            with contextlib.suppress(OSError):
                tls_sock.close()
            raise TimeoutError("Upstream request exceeded total call deadline.")
        self.sock = _DeadlineSocket(tls_sock, deadline) if deadline is not None else tls_sock


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


@dataclass
class _UpstreamSession:
    session_id: str | None = None
    initialized: bool = False
    protocol_version: str = SUPPORTED_UPSTREAM_PROTOCOL_VERSIONS[0]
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
        client_version: str = __version__,  # U23: one source for the version
        validate_connect_host_fn: Callable[[str], Any] | None = None,
        validate_connect_host: Callable[[str], Any] | None = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._timeout_s = timeout_s
        self._ssl_context = ssl_context if ssl_context is not None else default_ssl_context()
        self._client_name = client_name
        self._client_version = client_version
        self._max_response_bytes = max_response_bytes
        chosen_validator = validate_connect_host or validate_connect_host_fn
        self._validate_connect_host: Callable[[str], Any] = (
            chosen_validator if chosen_validator is not None else globals()["validate_connect_host"]
        )
        self._opener = self._build_opener()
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

    def _build_opener(self, mcp_url: str | None = None) -> urllib.request.OpenerDirector:
        """Build the reusable OpenerDirector once per client (R15 / R16)."""
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            _PinnedHTTPHandler(),
            _PinnedHTTPSHandler(context=self._ssl_context),
        )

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
        deadline = time.monotonic() + self._timeout_s
        try:
            validated = self._validate_connect_host(mcp_url)
        except UpstreamTransportError:
            raise
        except ValueError as exc:
            raise UpstreamTransportError(None, str(exc)) from exc

        pinned_ips: tuple[str, ...] = ()
        if isinstance(validated, (list, tuple)):
            pinned_ips = tuple(ip for ip in validated if isinstance(ip, str) and ip)
        req_host = (urllib.parse.urlsplit(mcp_url).hostname or "").lower().rstrip(".")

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

        remaining_before_open = deadline - time.monotonic()
        if remaining_before_open <= 0:
            raise UpstreamTransportError(None, "Upstream request exceeded total call deadline.")
        open_timeout = max(0.05, remaining_before_open)

        try:
            with _pinned_request_context(req_host, pinned_ips, deadline):
                with self._opener.open(req, timeout=open_timeout) as resp:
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
        refreshed_once = False
        negotiated_proto: str | None = None
        last_idx = len(SUPPORTED_UPSTREAM_PROTOCOL_VERSIONS) - 1

        for idx, offered_version in enumerate(SUPPORTED_UPSTREAM_PROTOCOL_VERSIONS):
            init_payload = {
                "jsonrpc": "2.0",
                "id": "bouncer-init",
                "method": "initialize",
                "params": {
                    "protocolVersion": offered_version,
                    "capabilities": {},
                    "clientInfo": {"name": self._client_name, "version": self._client_version},
                },
            }
            while True:
                status, resp_headers, raw = self._post_raw(
                    mcp_url,
                    init_payload,
                    token=active_token,
                    session_id=None,
                    protocol_version=offered_version,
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
                        f"Upstream '{provider}' rejected refreshed token during initialize."
                    )
                break

            _raise_if_insufficient_scope(provider, status, resp_headers)
            if not 200 <= status < 300:
                if status in (400, 406, 422) and idx < last_idx:
                    continue
                raise UpstreamTransportError(
                    status,
                    f"Upstream '{provider}' initialize returned HTTP {status}.",
                )

            body = parse_mcp_response(
                resp_headers.get("content-type", ""),
                raw,
                request_id="bouncer-init",
            )
            if isinstance(body, dict) and isinstance(body.get("error"), dict):
                if idx < last_idx:
                    continue
                err_msg = str(body["error"].get("message") or body["error"])
                raise UpstreamTransportError(
                    status,
                    f"Upstream '{provider}' initialize failed: {err_msg}",
                )

            if isinstance(body, dict) and isinstance(body.get("result"), dict):
                result_obj = body["result"]
                if "protocolVersion" in result_obj:
                    proto = result_obj.get("protocolVersion")
                    if not isinstance(proto, str) or proto.strip() not in _SUPPORTED_UPSTREAM_PROTOCOL_SET:
                        raise UpstreamTransportError(
                            status,
                            f"Upstream '{provider}' returned unsupported protocolVersion: {proto!r}",
                        )
                    negotiated_proto = proto.strip()
                else:
                    negotiated_proto = offered_version
            else:
                negotiated_proto = offered_version

            new_sid = resp_headers.get("mcp-session-id")
            if new_sid:
                sess.session_id = new_sid.strip() or None
            sess.protocol_version = negotiated_proto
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

            _raise_if_insufficient_scope(provider, status, resp_headers)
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
    "SUPPORTED_UPSTREAM_PROTOCOL_VERSIONS",
    "UpstreamMcpClient",
    "UpstreamInsufficientScopeError",
    "UpstreamTransportError",
    "UpstreamUnauthorizedError",
    "classify_tool_read_only",
    "classify_tool_with_reason",
    "parse_mcp_response",
    "parse_sse_jsonrpc",
    "validate_connect_host",
]
