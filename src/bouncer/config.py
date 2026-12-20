"""TOML configuration management and URL/provider validation for bouncer (stdlib only).

Secrets (tokens, API keys, refresh tokens, client_secrets) are NEVER stored in
bouncer.toml; they live strictly in macOS Keychain (`databeets.bouncer`) or the
private `0o600` file token store (`~/.config/databeets/bouncer-tokens.json`).
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import os
import re
import socket
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "databeets" / "bouncer.toml"

_PROVIDER_NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_CAMEL_BOUNDARY_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_BOUNDARY_2_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_KEY_SEP_RE = re.compile(r"[-\s_]+")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$")
_AUTH_SCHEME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{0,64}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_PRIVATE_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_CGNAT_V4_NET = ipaddress.ip_network("100.64.0.0/10")
_ULA_V6_NET = ipaddress.ip_network("fc00::/7")
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "apikey",
        "secret",
        "password",
        "authorization",
        "bearer",
        "private_key",
    }
)
VALID_PROVIDER_AUTH_MODES = ("oauth", "static")
VALID_PROVIDER_TRANSPORTS = ("http", "stdio")
VALID_SERVER_MODES = ("readonly", "shadow", "live")


def default_config_path() -> Path:
    """Resolve the default bouncer.toml path honoring BOUNCER_CONFIG and XDG_CONFIG_HOME."""
    env_override = os.environ.get("BOUNCER_CONFIG", "").strip()
    if env_override:
        return Path(env_override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "databeets" / "bouncer.toml"
    return Path.home() / ".config" / "databeets" / "bouncer.toml"


def default_grants_path() -> Path:
    """Resolve the default 0600 named grants store path honoring XDG_CONFIG_HOME."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "databeets" / "bouncer-grants.json"
    return Path.home() / ".config" / "databeets" / "bouncer-grants.json"


def default_audit_dir() -> Path:
    """Resolve the default audit log directory honoring XDG_CONFIG_HOME."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "databeets" / "audit"
    return Path.home() / ".config" / "databeets" / "audit"


def default_state_dir() -> Path:
    """Resolve the default runtime state directory honoring XDG_STATE_HOME."""
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "databeets"
    return Path.home() / ".local" / "state" / "databeets"


def default_socket_path() -> Path:
    """Resolve the default Unix domain socket path for CLI-to-server IPC."""
    return default_state_dir() / "bouncer.sock"


def default_refresh_lock_path() -> Path:
    """Resolve the default cross-process OAuth refresh lock file path."""
    return default_state_dir() / "bouncer-refresh.lock"


def resolve_config_path(explicit: Path | str | None = None) -> Path:
    """Return explicit config path if provided, else `default_config_path()`."""
    if explicit is not None and str(explicit).strip():
        return Path(explicit).expanduser()
    return default_config_path()


def _normalize_secret_key(key: Any) -> str:
    """Normalize a config or identifier key (camelCase, hyphens, spaces) to snake_case."""
    text = str(key).strip()
    text = _CAMEL_BOUNDARY_2_RE.sub(r"\1_\2", text)
    text = _CAMEL_BOUNDARY_1_RE.sub(r"\1_\2", text)
    text = _KEY_SEP_RE.sub("_", text)
    return text.strip("_").lower()


def validate_provider_name(name: str) -> str:
    """Validate and return a provider identifier (`^[a-z0-9]+(-[a-z0-9]+)*$`, length 1..64)."""
    if not isinstance(name, str):
        raise ValueError("Provider name must be a string.")
    cleaned = name.strip()
    if cleaned == "_admin":
        raise ValueError("Invalid provider name '_admin': reserved for internal use.")
    if not cleaned or len(cleaned) > 64 or _PROVIDER_NAME_RE.fullmatch(cleaned) is None:
        raise ValueError(
            f"Invalid provider name {name!r}: must be 1..64 chars matching ^[a-z0-9]+(-[a-z0-9]+)*$"
        )
    if _normalize_secret_key(cleaned) in _FORBIDDEN_SECRET_KEYS:
        raise ValueError(
            f"Invalid provider name {name!r}: reserved secret/credential keyword."
        )
    return cleaned


def validate_auth_header(header: str) -> str:
    """Validate an HTTP auth header name (default: Authorization)."""
    if not isinstance(header, str):
        raise ValueError("auth_header must be a string.")
    cleaned = header.strip()
    if not cleaned or _HEADER_NAME_RE.fullmatch(cleaned) is None:
        raise ValueError(f"Invalid auth_header {header!r}: must be a valid HTTP header token.")
    return cleaned


def validate_auth_scheme(scheme: str) -> str:
    """Validate an HTTP auth scheme (e.g. 'Bearer' or '' for raw header values)."""
    if not isinstance(scheme, str):
        raise ValueError("auth_scheme must be a string.")
    cleaned = scheme.strip()
    if _AUTH_SCHEME_RE.fullmatch(cleaned) is None:
        raise ValueError(f"Invalid auth_scheme {scheme!r}: must be empty or an HTTP token.")
    return cleaned


def _format_netloc(scheme: str, hostname: str, port: int | None) -> str:
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    return f"{host_part}:{port}" if port is not None else host_part


def _normalize_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    clean_ip = raw_ip.split("%", 1)[0]
    parsed = ipaddress.ip_address(clean_ip)
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _validate_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    host_label: str,
    allow_private: bool,
    allow_loopback: bool,
    url_label: str = "URL",
) -> None:
    if ip_obj.is_link_local:
        raise ValueError(
            f"{url_label} host {host_label!r} is blocked (link-local / cloud metadata IP {ip_obj})."
        )
    if ip_obj.is_unspecified:
        raise ValueError(
            f"{url_label} host {host_label!r} is blocked (unspecified IP {ip_obj})."
        )
    if ip_obj.is_multicast:
        raise ValueError(
            f"{url_label} host {host_label!r} is blocked (multicast IP {ip_obj})."
        )
    if ip_obj.is_loopback:
        if allow_loopback:
            return
        raise ValueError(
            f"{url_label} host {host_label!r} is blocked (loopback IP {ip_obj} not permitted for non-loopback host)."
        )
    if not allow_private:
        is_rfc1918 = isinstance(ip_obj, ipaddress.IPv4Address) and any(
            ip_obj in net for net in _PRIVATE_V4_NETS
        )
        is_cgnat = isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _CGNAT_V4_NET)
        is_ula = isinstance(ip_obj, ipaddress.IPv6Address) and (ip_obj in _ULA_V6_NET)
        if is_rfc1918 or is_cgnat or is_ula or ip_obj.is_private or ip_obj.is_reserved:
            raise ValueError(
                f"{url_label} host {host_label!r} is blocked (private/reserved IP {ip_obj})."
            )
    elif ip_obj.is_reserved:
        raise ValueError(
            f"{url_label} host {host_label!r} is blocked (reserved IP {ip_obj})."
        )


def is_loopback_url(url: str) -> bool:
    """Return True if `url` targets an explicit loopback host (`127.0.0.1`, `localhost`, `::1`)."""
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    hostname = (parts.hostname or "").lower().rstrip(".")
    return hostname in _LOOPBACK_HOSTS


def _parse_and_validate_url(
    url: str,
    *,
    allow_private_https: bool,
    allow_loopback: bool = True,
    normalize_path: bool,
    url_label: str,
) -> tuple[str, str, int | None, bool, ipaddress.IPv4Address | ipaddress.IPv6Address | None, str]:
    if not isinstance(url, str):
        raise ValueError(f"{url_label} must be a string.")
    raw = url.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError(
            f"Invalid {url_label} {url!r}: must not be empty or contain whitespace/control chars."
        )

    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"Invalid {url_label} {url!r}: {exc}") from None

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"Invalid {url_label} {url!r}: scheme must be https:// (or http:// for loopback)."
        )
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{url_label} must not include embedded credentials (userinfo).")
    if not parts.netloc or not parts.hostname:
        raise ValueError(f"Invalid {url_label} {url!r}: missing host.")

    hostname = parts.hostname.lower().rstrip(".")
    if not hostname:
        raise ValueError(f"Invalid {url_label} {url!r}: empty host.")

    if hostname in _BLOCKED_METADATA_HOSTS or hostname.endswith(".metadata.google.internal"):
        raise ValueError(f"{url_label} host {hostname!r} is blocked (metadata host).")

    is_loopback = hostname in _LOOPBACK_HOSTS
    if is_loopback and not allow_loopback:
        raise ValueError(
            f"{url_label} host {hostname!r} is blocked (loopback host is not permitted for remote servers)."
        )
    if scheme == "http" and not (is_loopback and allow_loopback):
        if allow_loopback:
            raise ValueError(
                f"Insecure http:// {url_label} {url!r} is only allowed for loopback "
                "(127.0.0.1, localhost, ::1); use https:// for remote servers."
            )
        raise ValueError(
            f"Insecure http:// {url_label} {url!r} is not allowed; use https://."
        )

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = _normalize_ip(hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        _validate_ip_address(
            ip_obj,
            host_label=hostname,
            allow_private=allow_private_https,
            allow_loopback=(allow_loopback and is_loopback),
            url_label=url_label,
        )

    netloc = _format_netloc(scheme, hostname, port)
    if normalize_path:
        path = parts.path or "/"
        if path != "/":
            path = path.rstrip("/") or "/"
    else:
        path = parts.path
    normalized_url = urlunsplit((scheme, netloc, path, parts.query, ""))
    return scheme, hostname, port, is_loopback, ip_obj, normalized_url


def validate_mcp_url(url: str, *, allow_private_https: bool = True) -> str:
    """Validate and normalize an admin-entered upstream MCP URL with SSRF / scheme safeguards.

    - Allows `https://` for public hosts and (by default, per D7) private LAN hosts.
    - Allows `http://` ONLY for loopback (`127.0.0.1`, `localhost`, `::1`).
    - Rejects non-http(s) schemes, empty host, userinfo (`user:pass@host`),
      control characters, and link-local / cloud metadata / unspecified / multicast IPs.
    """
    _, _, _, _, _, normalized = _parse_and_validate_url(
        url,
        allow_private_https=allow_private_https,
        allow_loopback=True,
        normalize_path=True,
        url_label="MCP URL",
    )
    return normalized


def validate_discovered_url(url: str, *, allow_loopback: bool = False) -> str:
    """Strictly validate an upstream-learned OAuth URL (endpoints & metadata URLs).

    - Requires `https://` unless `allow_loopback=True` AND host is explicit loopback
      (`127.0.0.1`, `localhost`, `::1`).
    - When `allow_loopback=False` (default for remote MCP servers), rejects all loopback
      hosts and `http://` URLs as well as private RFC1918/ULA, CGNAT, link-local,
      unspecified, multicast, reserved IPs, cloud metadata hostnames, userinfo, and control chars.
    """
    _, _, _, _, _, normalized = _parse_and_validate_url(
        url,
        allow_private_https=False,
        allow_loopback=allow_loopback,
        normalize_path=False,
        url_label="OAuth URL",
    )
    return normalized


def resolve_and_validate_host(
    url: str,
    *,
    allow_private: bool = False,
    allow_loopback: bool = True,
) -> list[str]:
    """Resolve `url`'s host via DNS and validate every resolved IP against SSRF ranges.

    - `allow_private=False` (discovered/upstream-learned URLs): blocks private RFC1918/ULA,
      CGNAT, link-local, unspecified, multicast, reserved, and non-explicit loopback IPs.
    - `allow_private=True` (admin-entered HTTPS per D7): allows RFC1918/ULA private LAN IPs
      while still blocking link-local/metadata, unspecified, multicast, and reserved IPs.
    - `allow_loopback=False`: also blocks explicit loopback hosts and any DNS result resolving
      to `127.0.0.0/8` or `::1`.
    Returns a deduplicated list of validated IP strings.
    """
    scheme, hostname, port, is_loopback, ip_obj, _ = _parse_and_validate_url(
        url,
        allow_private_https=allow_private,
        allow_loopback=allow_loopback,
        normalize_path=False,
        url_label="URL",
    )
    if ip_obj is not None:
        return [str(ip_obj)]

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, effective_port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Failed to resolve URL host {hostname!r}: {exc}") from None

    if not addr_infos:
        raise ValueError(f"URL host {hostname!r} did not resolve to any IP address.")

    validated_ips: list[str] = []
    seen: set[str] = set()
    for info in addr_infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0])
        try:
            resolved_ip = _normalize_ip(raw_ip)
        except ValueError:
            raise ValueError(f"URL host {hostname!r} resolved to invalid IP {raw_ip!r}.") from None
        _validate_ip_address(
            resolved_ip,
            host_label=hostname,
            allow_private=allow_private,
            allow_loopback=(allow_loopback and is_loopback),
            url_label="URL",
        )
        ip_text = str(resolved_ip)
        if ip_text not in seen:
            seen.add(ip_text)
            validated_ips.append(ip_text)

    return validated_ips


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8090
    owner: str = "local"
    mode: str = "shadow"
    ttl: float = 3600.0
    allow: list[str] = field(default_factory=lambda: ["*"])
    allow_providers: list[str] = field(default_factory=lambda: ["*"])
    allow_dynamic_providers: bool = True
    tls_cert: str | None = None
    tls_key: str | None = None
    socket_path: str | None = None
    audit_dir: str | None = None
    audit_retention_days: int = 30

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("server.host must be a non-empty string.")
        self.host = self.host.strip()
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (0 <= self.port <= 65535):
            raise ValueError("server.port must be an integer between 0 and 65535.")
        if not isinstance(self.owner, str) or not self.owner.strip():
            raise ValueError("server.owner must be a non-empty string.")
        self.owner = self.owner.strip()
        if self.mode not in VALID_SERVER_MODES:
            raise ValueError(f"server.mode must be one of {VALID_SERVER_MODES}.")
        if isinstance(self.ttl, bool) or not isinstance(self.ttl, (int, float)) or not math.isfinite(self.ttl) or self.ttl <= 0:
            raise ValueError("server.ttl must be a positive finite number.")
        self.ttl = float(self.ttl)
        if not isinstance(self.allow, list) or not all(isinstance(p, str) and p.strip() for p in self.allow):
            raise ValueError("server.allow must be a list of non-empty strings.")
        self.allow = [p.strip() for p in self.allow] or ["*"]
        if (
            not isinstance(self.allow_providers, list)
            or not self.allow_providers
            or not all(isinstance(p, str) and p.strip() for p in self.allow_providers)
        ):
            raise ValueError("server.allow_providers must be a non-empty list of non-empty strings.")
        cleaned_providers: list[str] = []
        seen_providers: set[str] = set()
        has_star = False
        for p in self.allow_providers:
            val = p.strip()
            if val == "*":
                has_star = True
            else:
                val = validate_provider_name(val)
                if val not in seen_providers:
                    seen_providers.add(val)
                    cleaned_providers.append(val)
        self.allow_providers = ["*"] if has_star else cleaned_providers
        if not isinstance(self.allow_dynamic_providers, bool):
            raise ValueError("server.allow_dynamic_providers must be a boolean.")
        for attr in ("tls_cert", "tls_key", "socket_path", "audit_dir"):
            raw_val = getattr(self, attr)
            if raw_val is None:
                continue
            if not isinstance(raw_val, str):
                raise ValueError(f"server.{attr} must be a string.")
            cleaned = raw_val.strip()
            setattr(self, attr, cleaned or None)
        if (
            isinstance(self.audit_retention_days, bool)
            or not isinstance(self.audit_retention_days, int)
            or self.audit_retention_days < 0
        ):
            raise ValueError("server.audit_retention_days must be a non-negative integer.")


@dataclass
class ProviderEntry:
    name: str
    url: str = ""
    auth: str = "oauth"
    client_id: str | None = None
    scope: str | None = None
    resource: str | None = None
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    read_tools: list[str] = field(default_factory=list)
    write_tools: list[str] = field(default_factory=list)
    trust_annotations: bool = True
    name_heuristic: bool = False
    allow_unverified_pkce: bool = False
    allow_missing_iss: bool = False
    transport: str = "http"
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None

    def __post_init__(self) -> None:
        self.name = validate_provider_name(self.name)
        if not isinstance(self.transport, str):
            raise ValueError("provider.transport must be a string.")
        self.transport = self.transport.strip().lower()
        if self.transport not in VALID_PROVIDER_TRANSPORTS:
            raise ValueError(
                f"provider.transport must be one of {VALID_PROVIDER_TRANSPORTS}, got {self.transport!r}."
            )
        if self.transport == "stdio":
            if not isinstance(self.url, str):
                raise ValueError("provider.url must be a string.")
            self.url = self.url.strip()
            if not isinstance(self.command, str) or not self.command.strip():
                raise ValueError("provider.command must be a non-empty string when transport is 'stdio'.")
            self.command = self.command.strip()
        else:
            self.url = validate_mcp_url(self.url)
            if self.command is not None:
                if not isinstance(self.command, str):
                    raise ValueError("provider.command must be a string.")
                self.command = self.command.strip() or None
        if not isinstance(self.args, list) or not all(isinstance(a, str) for a in self.args):
            raise ValueError("provider.args must be a list of strings.")
        self.args = list(self.args)
        if not isinstance(self.env, dict) or not all(
            isinstance(k, str) and k.strip() and isinstance(v, str) for k, v in self.env.items()
        ):
            raise ValueError("provider.env must be a table of string keys to string values.")
        self.env = {k.strip(): v for k, v in self.env.items()}
        if self.cwd is not None:
            if not isinstance(self.cwd, str):
                raise ValueError("provider.cwd must be a string.")
            self.cwd = self.cwd.strip() or None
        if self.auth not in VALID_PROVIDER_AUTH_MODES:
            raise ValueError(f"provider.auth must be one of {VALID_PROVIDER_AUTH_MODES}, got {self.auth!r}.")
        self.client_id = self.client_id.strip() if isinstance(self.client_id, str) and self.client_id.strip() else None
        self.scope = self.scope.strip() if isinstance(self.scope, str) and self.scope.strip() else None
        self.resource = self.resource.strip() if isinstance(self.resource, str) and self.resource.strip() else None
        self.auth_header = validate_auth_header(self.auth_header)
        self.auth_scheme = validate_auth_scheme(self.auth_scheme)
        if not isinstance(self.read_tools, list) or not all(
            isinstance(p, str) and p.strip() for p in self.read_tools
        ):
            raise ValueError("provider.read_tools must be a list of non-empty strings.")
        self.read_tools = [p.strip() for p in self.read_tools]
        if not isinstance(self.write_tools, list) or not all(
            isinstance(p, str) and p.strip() for p in self.write_tools
        ):
            raise ValueError("provider.write_tools must be a list of non-empty strings.")
        self.write_tools = [p.strip() for p in self.write_tools]
        if not isinstance(self.trust_annotations, bool):
            raise ValueError("provider.trust_annotations must be a boolean.")
        if not isinstance(self.name_heuristic, bool):
            raise ValueError("provider.name_heuristic must be a boolean.")
        if not isinstance(self.allow_unverified_pkce, bool):
            raise ValueError("provider.allow_unverified_pkce must be a boolean.")
        if not isinstance(self.allow_missing_iss, bool):
            raise ValueError("provider.allow_missing_iss must be a boolean.")


@dataclass
class BouncerConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    providers: dict[str, ProviderEntry] = field(default_factory=dict)


def _normalize_config_key(key: Any) -> str:
    return _normalize_secret_key(key)


def _check_no_secret_keys_recursive(obj: Any, section: str = "root") -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            child_section = str(key) if section == "root" else f"{section}.{key}"
            # Direct table keys under [providers] are provider names, validated by
            # validate_provider_name() rather than treated as secret config fields.
            if section == "providers" and isinstance(value, dict):
                _check_no_secret_keys_recursive(value, child_section)
                continue
            if _normalize_secret_key(key) in _FORBIDDEN_SECRET_KEYS:
                raise ValueError(
                    f"Secret key {key!r} is forbidden in [{section}] of bouncer.toml; "
                    "store credentials in macOS Keychain or the 0600 token file store."
                )
            _check_no_secret_keys_recursive(value, child_section)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _check_no_secret_keys_recursive(item, f"{section}[{idx}]")


def _check_no_secret_keys(mapping: dict[str, Any], section: str) -> None:
    _check_no_secret_keys_recursive(mapping, section)


def load_config(path: Path | None) -> BouncerConfig:
    """Load `bouncer.toml` using stdlib `tomllib`. Returns defaults if missing."""
    if path is None:
        return BouncerConfig()
    cfg_path = Path(path).expanduser()
    if not cfg_path.exists():
        return BouncerConfig()

    raw_text = cfg_path.read_text(encoding="utf-8")
    if not raw_text.strip():
        return BouncerConfig()

    try:
        parsed = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid TOML in {cfg_path}: {exc}") from None

    if not isinstance(parsed, dict):
        raise ValueError(f"Config file {cfg_path} must contain a TOML table.")

    _check_no_secret_keys_recursive(parsed, "root")

    server_raw = parsed.get("server") or {}
    if not isinstance(server_raw, dict):
        raise ValueError("[server] section in bouncer.toml must be a table.")

    raw_allow_providers = server_raw.get("allow_providers", ["*"])
    server_cfg = ServerConfig(
        host=server_raw.get("host", "127.0.0.1"),
        port=server_raw.get("port", 8090),
        owner=server_raw.get("owner", "local"),
        mode=server_raw.get("mode", "shadow"),
        ttl=server_raw.get("ttl", 3600.0),
        allow=list(server_raw.get("allow", ["*"])) if isinstance(server_raw.get("allow"), list) else server_raw.get("allow", ["*"]),
        allow_providers=list(raw_allow_providers) if isinstance(raw_allow_providers, list) else raw_allow_providers,
        allow_dynamic_providers=server_raw.get("allow_dynamic_providers", True),
        tls_cert=server_raw.get("tls_cert"),
        tls_key=server_raw.get("tls_key"),
        socket_path=server_raw.get("socket_path"),
        audit_dir=server_raw.get("audit_dir"),
        audit_retention_days=server_raw.get("audit_retention_days", 30),
    )

    providers_raw = parsed.get("providers") or {}
    if not isinstance(providers_raw, dict):
        raise ValueError("[providers] section in bouncer.toml must be a table.")

    providers: dict[str, ProviderEntry] = {}
    for raw_name, entry_data in providers_raw.items():
        if not isinstance(entry_data, dict):
            raise ValueError(f"[providers.{raw_name}] in bouncer.toml must be a table.")
        name = validate_provider_name(str(raw_name))
        raw_transport = entry_data.get("transport", "http")
        if not isinstance(raw_transport, str):
            raise ValueError(f"[providers.{name}] 'transport' must be a string.")
        transport = raw_transport.strip().lower()
        if transport == "stdio":
            raw_url = entry_data.get("url", "")
            if not isinstance(raw_url, str):
                raise ValueError(f"[providers.{name}] 'url' must be a string.")
            if "command" not in entry_data or not isinstance(entry_data["command"], str):
                raise ValueError(f"[providers.{name}] is missing required string 'command' for stdio transport.")
        else:
            if "url" not in entry_data or not isinstance(entry_data["url"], str):
                raise ValueError(f"[providers.{name}] is missing required string 'url'.")
            raw_url = entry_data["url"]
        raw_read_tools = entry_data.get("read_tools", [])
        raw_write_tools = entry_data.get("write_tools", [])
        raw_args = entry_data.get("args", [])
        raw_env = entry_data.get("env", {})
        entry = ProviderEntry(
            name=name,
            url=raw_url,
            auth=str(entry_data.get("auth", "oauth")),
            client_id=entry_data.get("client_id"),
            scope=entry_data.get("scope"),
            resource=entry_data.get("resource"),
            auth_header=str(entry_data.get("auth_header", "Authorization")),
            auth_scheme=str(entry_data.get("auth_scheme", "Bearer")),
            read_tools=list(raw_read_tools) if isinstance(raw_read_tools, list) else raw_read_tools,
            write_tools=list(raw_write_tools) if isinstance(raw_write_tools, list) else raw_write_tools,
            trust_annotations=entry_data.get("trust_annotations", True),
            name_heuristic=entry_data.get("name_heuristic", False),
            allow_unverified_pkce=entry_data.get("allow_unverified_pkce", False),
            allow_missing_iss=entry_data.get("allow_missing_iss", False),
            transport=transport,
            command=entry_data.get("command"),
            args=list(raw_args) if isinstance(raw_args, list) else raw_args,
            env=dict(raw_env) if isinstance(raw_env, dict) else raw_env,
            cwd=entry_data.get("cwd"),
        )
        providers[name] = entry

    return BouncerConfig(server=server_cfg, providers=providers)


def _toml_str(value: str) -> str:
    # json.dumps produces valid TOML basic strings with escaping for \, ", and control chars.
    return json.dumps(value, ensure_ascii=False)


def _toml_bool(value: bool) -> str:
    return "true" if value else "false"


def _toml_number(value: float) -> str:
    if value.is_integer():
        return str(int(value))
    return repr(value)


def _render_toml(config: BouncerConfig) -> str:
    srv = config.server
    lines: list[str] = [
        "# bouncer MCP Capability Gateway configuration",
        "# Secrets (OAuth tokens, API keys, client secrets) are NEVER stored here.",
        "",
        "[server]",
        f"host = {_toml_str(srv.host)}",
        f"port = {srv.port}",
        f"owner = {_toml_str(srv.owner)}",
        f"mode = {_toml_str(srv.mode)}",
        f"ttl = {_toml_number(srv.ttl)}",
        f"allow = [{', '.join(_toml_str(p) for p in srv.allow)}]",
    ]
    if srv.allow_providers != ["*"]:
        lines.append(f"allow_providers = [{', '.join(_toml_str(p) for p in srv.allow_providers)}]")
    lines.append(f"allow_dynamic_providers = {_toml_bool(srv.allow_dynamic_providers)}")
    if srv.tls_cert is not None:
        lines.append(f"tls_cert = {_toml_str(srv.tls_cert)}")
    if srv.tls_key is not None:
        lines.append(f"tls_key = {_toml_str(srv.tls_key)}")
    if srv.socket_path is not None:
        lines.append(f"socket_path = {_toml_str(srv.socket_path)}")
    if srv.audit_dir is not None:
        lines.append(f"audit_dir = {_toml_str(srv.audit_dir)}")
    if srv.audit_retention_days != 30:
        lines.append(f"audit_retention_days = {srv.audit_retention_days}")

    for name in sorted(config.providers):
        raw_entry = config.providers[name]
        # Re-validate to guarantee clean normalized values and zero secret fields.
        entry = ProviderEntry(
            name=raw_entry.name,
            url=raw_entry.url,
            auth=raw_entry.auth,
            client_id=raw_entry.client_id,
            scope=raw_entry.scope,
            resource=raw_entry.resource,
            auth_header=raw_entry.auth_header,
            auth_scheme=raw_entry.auth_scheme,
            read_tools=list(raw_entry.read_tools),
            write_tools=list(raw_entry.write_tools),
            trust_annotations=raw_entry.trust_annotations,
            name_heuristic=raw_entry.name_heuristic,
            allow_unverified_pkce=raw_entry.allow_unverified_pkce,
            allow_missing_iss=raw_entry.allow_missing_iss,
            transport=raw_entry.transport,
            command=raw_entry.command,
            args=list(raw_entry.args),
            env=dict(raw_entry.env),
            cwd=raw_entry.cwd,
        )
        lines.append("")
        lines.append(f"[providers.{entry.name}]")
        if entry.transport != "http":
            lines.append(f"transport = {_toml_str(entry.transport)}")
        if entry.url or entry.transport == "http":
            lines.append(f"url = {_toml_str(entry.url)}")
        if entry.command is not None:
            lines.append(f"command = {_toml_str(entry.command)}")
        if entry.args:
            lines.append(f"args = [{', '.join(_toml_str(a) for a in entry.args)}]")
        if entry.cwd is not None:
            lines.append(f"cwd = {_toml_str(entry.cwd)}")
        if entry.env:
            env_pairs = ", ".join(
                f"{_toml_str(k)} = {_toml_str(entry.env[k])}" for k in sorted(entry.env)
            )
            lines.append(f"env = {{ {env_pairs} }}")
        lines.append(f"auth = {_toml_str(entry.auth)}")
        if entry.client_id is not None:
            lines.append(f"client_id = {_toml_str(entry.client_id)}")
        if entry.scope is not None:
            lines.append(f"scope = {_toml_str(entry.scope)}")
        if entry.resource is not None:
            lines.append(f"resource = {_toml_str(entry.resource)}")
        if entry.auth_header != "Authorization":
            lines.append(f"auth_header = {_toml_str(entry.auth_header)}")
        if entry.auth_scheme != "Bearer":
            lines.append(f"auth_scheme = {_toml_str(entry.auth_scheme)}")
        if entry.read_tools:
            lines.append(f"read_tools = [{', '.join(_toml_str(p) for p in entry.read_tools)}]")
        if entry.write_tools:
            lines.append(f"write_tools = [{', '.join(_toml_str(p) for p in entry.write_tools)}]")
        if not entry.trust_annotations:
            lines.append("trust_annotations = false")
        if entry.name_heuristic:
            lines.append("name_heuristic = true")
        if entry.allow_unverified_pkce:
            lines.append("allow_unverified_pkce = true")
        if entry.allow_missing_iss:
            lines.append("allow_missing_iss = true")

    return "\n".join(lines) + "\n"


def save_config(config: BouncerConfig, path: Path) -> None:
    """Atomically write non-secret `BouncerConfig` as clean deterministic TOML."""
    cfg_path = Path(path).expanduser()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = _render_toml(config)
    # Sanity-verify rendered TOML parses cleanly before touching disk.
    tomllib.loads(rendered)

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=cfg_path.parent,
            prefix=f".{cfg_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(rendered)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, cfg_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()


__all__ = [
    "BouncerConfig",
    "DEFAULT_CONFIG_PATH",
    "ProviderEntry",
    "ServerConfig",
    "VALID_PROVIDER_AUTH_MODES",
    "VALID_PROVIDER_TRANSPORTS",
    "VALID_SERVER_MODES",
    "default_audit_dir",
    "default_config_path",
    "default_grants_path",
    "default_refresh_lock_path",
    "default_socket_path",
    "default_state_dir",
    "is_loopback_url",
    "load_config",
    "resolve_and_validate_host",
    "resolve_config_path",
    "save_config",
    "validate_auth_header",
    "validate_auth_scheme",
    "validate_discovered_url",
    "validate_mcp_url",
    "validate_provider_name",
]
