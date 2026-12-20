"""bouncer — Capability-enforcing MCP gateway (pure Python stdlib)."""

__version__ = "0.1.2"

__all__ = [
    "__version__",
    "AdminUnixServer",
    "AuditStore",
    "BouncerCore",
    "BouncerServer",
    "BrokerCore",
    "BrokerServer",
    "DEFAULT_PROTOCOL_VERSION",
    "ERR_NEEDS_AUTH",
    "ERR_TOOL_DENIED",
    "ERR_UNAUTHORIZED",
    "GrantStore",
    "PersistentGrantRecord",
    "PolicyRule",
    "ProviderConfig",
    "ProviderPolicy",
    "StdioMcpClient",
    "StdioUpstreamConfig",
    "make_exposed_name",
    "split_exposed_name",
]

from .audit_store import AuditStore
from .grants_store import GrantStore, PersistentGrantRecord
from .policy import PolicyRule, ProviderPolicy, make_exposed_name, split_exposed_name
from .protocol import (
    DEFAULT_PROTOCOL_VERSION,
    ERR_NEEDS_AUTH,
    ERR_TOOL_DENIED,
    ERR_UNAUTHORIZED,
)
from .server import (
    AdminUnixServer,
    BouncerCore,
    BouncerServer,
    BrokerCore,
    BrokerServer,
    ProviderConfig,
)
from .stdio_upstream import StdioMcpClient, StdioUpstreamConfig
