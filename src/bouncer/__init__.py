"""bouncer — Capability-enforcing MCP gateway (pure Python stdlib)."""

__version__ = "0.1.0"

__all__ = [
    "__version__",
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
    "ProviderConfig",
    "ProviderPolicy",
    "make_exposed_name",
    "split_exposed_name",
]

from .grants_store import GrantStore, PersistentGrantRecord
from .policy import ProviderPolicy, make_exposed_name, split_exposed_name
from .protocol import (
    DEFAULT_PROTOCOL_VERSION,
    ERR_NEEDS_AUTH,
    ERR_TOOL_DENIED,
    ERR_UNAUTHORIZED,
)
from .server import (
    BouncerCore,
    BouncerServer,
    BrokerCore,
    BrokerServer,
    ProviderConfig,
)
