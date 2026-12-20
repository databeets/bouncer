"""Pure tool naming, classification, and grant policy evaluation (stdlib only).

Implements:
- A1 / D3: Mandatory `<provider>__<tool>` namespacing so tool collisions and
  shadowing across providers are structurally impossible.
- S2 / D2: Per-provider tool classification policy (`write_tools` > `read_tools`
  > annotations > opt-in word-boundary heuristic > fail-closed write default).
- L2: Pure, side-effect-free policy engine decoupled from HTTP transport.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from .upstream import classify_tool_with_reason

VALID_GRANT_MODES = ("readonly", "shadow", "live")


@dataclass(frozen=True)
class ProviderPolicy:
    """Per-provider tool classification configuration."""

    read_tools: tuple[str, ...] = ()
    write_tools: tuple[str, ...] = ()
    trust_annotations: bool = True
    name_heuristic: bool = False


def make_exposed_name(provider: str, upstream_name: str) -> str:
    """Return the canonical `<provider>__<upstream_name>` exposed tool name."""
    return f"{provider}__{upstream_name}"


def split_exposed_name(exposed_name: str) -> tuple[str, str] | None:
    """Split `<provider>__<upstream_name>` on the first `__`.

    Returns `(provider, upstream_name)` if both segments are non-empty, else `None`.
    """
    if not isinstance(exposed_name, str) or "__" not in exposed_name:
        return None
    provider, upstream_name = exposed_name.split("__", 1)
    if not provider or not upstream_name:
        return None
    return provider, upstream_name


def classify_tool(
    tool_def: Mapping[str, Any],
    policy: ProviderPolicy,
) -> tuple[bool, str]:
    """Classify an upstream tool definition as `(is_read_only, reason)` using `policy`."""
    return classify_tool_with_reason(
        tool_def,
        read_tools=policy.read_tools,
        write_tools=policy.write_tools,
        trust_annotations=policy.trust_annotations,
        name_heuristic=policy.name_heuristic,
    )


def tool_matches_allowlist(exposed_name: str, allowed_tools: Sequence[str]) -> bool:
    """Return True if `exposed_name` matches any glob pattern in `allowed_tools`."""
    return any(fnmatchcase(exposed_name, pat) for pat in allowed_tools)


def evaluate_tool_policy(
    *,
    mode: str,
    is_read_only: bool,
    exposed_name: str,
    provider: str,
    allowed_tools: Sequence[str],
    allowed_providers: Sequence[str],
) -> tuple[str, str]:
    """Evaluate a tool call against grant scope and mode.

    Returns `(decision, reason)` where `decision` is `"allow"`, `"shadow"`, or `"deny"`.
    """
    if "*" not in allowed_providers and provider not in allowed_providers:
        return "deny", f"provider '{provider}' not allowed by grant"

    if not tool_matches_allowlist(exposed_name, allowed_tools):
        return "deny", f"tool '{exposed_name}' not allowed by grant"

    if mode == "readonly":
        if not is_read_only:
            return "deny", f"Write tool '{exposed_name}' blocked in readonly mode"
        return "allow", "readonly read-through"

    if mode == "shadow":
        if not is_read_only:
            return "shadow", "shadow mode intercepted write tool"
        return "allow", "shadow read-through"

    if mode == "live":
        return "allow", "live call"

    return "deny", f"invalid grant mode '{mode}'"


__all__ = [
    "ProviderPolicy",
    "VALID_GRANT_MODES",
    "classify_tool",
    "evaluate_tool_policy",
    "make_exposed_name",
    "split_exposed_name",
    "tool_matches_allowlist",
]
