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

_PROVIDER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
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


def resolve_config_path(explicit: Path | str | None = None) -> Path:
    """Return explicit config path if provided, else `default_config_path()`."""
    if explicit is not None and str(explicit).strip():
        return Path(explicit).expanduser()
    return default_config_path()


def validate_provider_name(name: str) -> str:
    """Validate and return a provider identifier (`^[a-z0-9][a-z0-9_-]{0,63}$`, no `__`)."""
    if not isinstance(name, str):
        raise ValueError("Provider name must be a string.")
    cleaned = name.strip()
    if _PROVIDER_NAME_RE.fullmatch(cleaned) is None:
        raise ValueError(
            f"Invalid provider name {name!r}: must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"
        )
    if "__" in cleaned:
        raise ValueError(
            f"Invalid provider name {name!r}: must not contain '__' (reserved for <provider>__<tool> separator)."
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


def _parse_and_validate_url(
    url: str,
    *,
    allow_private_https: bool,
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
    if scheme == "http" and not is_loopback:
        raise ValueError(
            f"Insecure http:// {url_label} {url!r} is only allowed for loopback "
            "(127.0.0.1, localhost, ::1); use https:// for remote servers."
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
            allow_loopback=is_loopback,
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
        normalize_path=True,
        url_label="MCP URL",
    )
    return normalized


def validate_discovered_url(url: str) -> str:
    """Strictly validate an upstream-learned OAuth URL (endpoints & metadata URLs).

    - Requires `https://` (except explicit loopback `127.0.0.1`, `localhost`, `::1`).
    - Rejects private RFC1918/ULA, CGNAT, link-local, unspecified, multicast,
      reserved IPs, cloud metadata hostnames, embedded userinfo, and control chars.
    """
    _, _, _, _, _, normalized = _parse_and_validate_url(
        url,
        allow_private_https=False,
        normalize_path=False,
        url_label="OAuth URL",
    )
    return normalized


def resolve_and_validate_host(url: str, *, allow_private: bool = False) -> list[str]:
    """Resolve `url`'s host via DNS and validate every resolved IP against SSRF ranges.

    - `allow_private=False` (discovered/upstream-learned URLs): blocks private RFC1918/ULA,
      CGNAT, link-local, unspecified, multicast, reserved, and non-explicit loopback IPs.
    - `allow_private=True` (admin-entered HTTPS per D7): allows RFC1918/ULA private LAN IPs
      while still blocking link-local/metadata, unspecified, multicast, and reserved IPs.
    Returns a deduplicated list of validated IP strings.
    """
    scheme, hostname, port, is_loopback, ip_obj, _ = _parse_and_validate_url(
        url,
        allow_private_https=allow_private,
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
            allow_loopback=is_loopback,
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


@dataclass
class ProviderEntry:
    name: str
    url: str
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

    def __post_init__(self) -> None:
        self.name = validate_provider_name(self.name)
        self.url = validate_mcp_url(self.url)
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


@dataclass
class BouncerConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    providers: dict[str, ProviderEntry] = field(default_factory=dict)


def _normalize_config_key(key: Any) -> str:
    return str(key).strip().lower().replace("-", "_")


def _check_no_secret_keys_recursive(obj: Any, section: str = "root") -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if _normalize_config_key(key) in _FORBIDDEN_SECRET_KEYS:
                raise ValueError(
                    f"Secret key {key!r} is forbidden in [{section}] of bouncer.toml; "
                    "store credentials in macOS Keychain or the 0600 token file store."
                )
            child_section = str(key) if section == "root" else f"{section}.{key}"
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
    )

    providers_raw = parsed.get("providers") or {}
    if not isinstance(providers_raw, dict):
        raise ValueError("[providers] section in bouncer.toml must be a table.")

    providers: dict[str, ProviderEntry] = {}
    for raw_name, entry_data in providers_raw.items():
        if not isinstance(entry_data, dict):
            raise ValueError(f"[providers.{raw_name}] in bouncer.toml must be a table.")
        name = validate_provider_name(str(raw_name))
        if "url" not in entry_data or not isinstance(entry_data["url"], str):
            raise ValueError(f"[providers.{name}] is missing required string 'url'.")
        raw_read_tools = entry_data.get("read_tools", [])
        raw_write_tools = entry_data.get("write_tools", [])
        entry = ProviderEntry(
            name=name,
            url=entry_data["url"],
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
        )
        lines.append("")
        lines.append(f"[providers.{entry.name}]")
        lines.append(f"url = {_toml_str(entry.url)}")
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
    "VALID_SERVER_MODES",
    "default_audit_dir",
    "default_config_path",
    "default_grants_path",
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
