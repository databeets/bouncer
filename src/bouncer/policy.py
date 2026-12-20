"""Pure tool naming, classification, and grant policy evaluation (stdlib only).

Implements:
- A1 / D3: Mandatory `<provider>__<tool>` namespacing so tool collisions and
  shadowing across providers are structurally impossible.
- S2 / D2: Per-provider tool classification policy (`write_tools` > `read_tools`
  > annotations > opt-in word-boundary heuristic > fail-closed write default).
- A4 / T20: Case-insensitive ordered policy rule evaluation, effective mode
  summaries, and policy rule linting (unreachable rules, unprefixed globs,
  zero-match globs).
- L2: Pure, side-effect-free policy engine decoupled from HTTP transport.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from .upstream import classify_tool_with_reason

VALID_GRANT_MODES = ("readonly", "shadow", "live")
VALID_POLICY_RULE_MODES = ("readonly", "shadow", "live", "deny")


def _glob_match(name: str, pattern: str) -> bool:
    """Case-insensitive glob match (T20) so mixed-case tool names cannot bypass rules."""
    return fnmatchcase(name.lower(), pattern.lower())


def _is_catchall_glob(pattern: str) -> bool:
    """Return True if `pattern` matches every `<provider>__<tool>` exposed tool name."""
    p = pattern.strip()
    if not p:
        return False
    if set(p) == {"*"}:
        return True
    if "__" in p:
        left, right = p.split("__", 1)
        if left and right and set(left) == {"*"} and set(right) == {"*"}:
            return True
    return False


def _looks_unprefixed_glob(pattern: str) -> bool:
    """Return True if `pattern` omits `<provider>__` and is neither `*` nor `*-prefixed` (R21/T20)."""
    p = pattern.strip()
    if not p:
        return False
    if "__" in p:
        return False
    if p == "*" or p.startswith("*"):
        return False
    return True


def _tokenize_glob(pattern: str) -> list[tuple[bool, str]]:
    """Split a glob into `(is_literal, text)` chunks, keeping `[...]` classes opaque."""
    n = len(pattern)
    i = 0
    chunks: list[tuple[bool, str]] = []
    buf: list[str] = []

    def flush() -> None:
        if buf:
            chunks.append((True, "".join(buf)))
            buf.clear()

    while i < n:
        ch = pattern[i]
        if ch in ("*", "?"):
            flush()
            chunks.append((False, ch))
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] == "!":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j < n:
                flush()
                chunks.append((False, pattern[i : j + 1]))
                i = j + 1
            else:
                buf.append(ch)
                i += 1
        else:
            buf.append(ch)
            i += 1
    flush()
    return chunks


def _glob_subsumes(earlier: str, later: str) -> bool:
    """Return True if every exposed tool matched by `later` is guaranteed to match `earlier`."""
    e = earlier.strip().lower()
    l = later.strip().lower()
    if not e or not l:
        return False
    if _is_catchall_glob(e):
        return True
    if e == l:
        return True
    if not any(ch in l for ch in "*?["):
        return fnmatchcase(l, e)
    if "?" in e or "[" in e or "*" not in e:
        return False

    parts = e.split("*")
    head = parts[0]
    tail = parts[-1]
    middles = [p for p in parts[1:-1] if p]

    chunks = _tokenize_glob(l)
    if not chunks:
        return False

    if head:
        is_lit, text = chunks[0]
        if not is_lit or not text.startswith(head):
            return False
        rem = text[len(head) :]
        if rem:
            chunks[0] = (True, rem)
        else:
            chunks.pop(0)

    if tail:
        if not chunks:
            return False
        is_lit, text = chunks[-1]
        if not is_lit or not text.endswith(tail):
            return False
        rem = text[: len(text) - len(tail)]
        if rem:
            chunks[-1] = (True, rem)
        else:
            chunks.pop()

    if not middles:
        return True

    lit_chunks = [text for is_lit, text in chunks if is_lit]
    chunk_idx = 0
    pos = 0
    for mid in middles:
        found = False
        while chunk_idx < len(lit_chunks):
            hit = lit_chunks[chunk_idx].find(mid, pos)
            if hit != -1:
                pos = hit + len(mid)
                found = True
                break
            chunk_idx += 1
            pos = 0
        if not found:
            return False
    return True


def _coerce_policy_rules(
    policy_rules: Sequence[PolicyRule | Mapping[str, Any]],
) -> list[PolicyRule]:
    out: list[PolicyRule] = []
    for item in policy_rules:
        if isinstance(item, PolicyRule):
            out.append(item)
        elif isinstance(item, Mapping):
            out.append(PolicyRule.from_dict(item))
        else:
            raise ValueError("each policy rule must be a PolicyRule or mapping with 'match' and 'mode'")
    return out


@dataclass(frozen=True)
class PolicyRule:
    """Ordered glob policy override rule (`match` -> `mode`) evaluated first-match-wins (A4)."""

    match: str
    mode: str

    def __post_init__(self) -> None:
        if not isinstance(self.match, str) or not self.match.strip():
            raise ValueError("PolicyRule.match must be a non-empty string")
        object.__setattr__(self, "match", self.match.strip())
        if not isinstance(self.mode, str) or self.mode.strip() not in VALID_POLICY_RULE_MODES:
            raise ValueError(
                f"PolicyRule.mode must be one of {VALID_POLICY_RULE_MODES}, got {self.mode!r}"
            )
        object.__setattr__(self, "mode", self.mode.strip())

    def to_dict(self) -> dict[str, str]:
        return {"match": self.match, "mode": self.mode}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PolicyRule:
        if not isinstance(data, Mapping):
            raise ValueError("policy rule must be an object with 'match' and 'mode'")
        return cls(match=data.get("match"), mode=data.get("mode"))  # type: ignore[arg-type]


def resolve_effective_mode(
    *,
    default_mode: str,
    exposed_name: str,
    policy_rules: Sequence[PolicyRule] = (),
) -> str:
    """Resolve effective mode for `exposed_name` (first case-insensitive glob match wins)."""
    for rule in policy_rules:
        if _glob_match(exposed_name, rule.match):
            return rule.mode
    return default_mode


def effective_mode_summary(
    default_mode: str,
    policy_rules: Sequence[PolicyRule | Mapping[str, Any]],
) -> str:
    """Summarize the effective grant mode taking `policy_rules` into account (T20).

    - No rules: returns `default_mode`.
    - First catch-all rule (`*`, `*__*`) overrides the default mode; if it is first
      (or all preceding rules share its mode), returns that mode directly (e.g. `"live"`
      when `*=live` is first on a `readonly` grant).
    - Otherwise, if any reachable rule elevates to `"live"` while the effective base
      is not `"live"`, returns `f"{effective_base} (+live rules)"` so listings and UIs
      never misleadingly show only `"readonly"`.
    """
    rules = _coerce_policy_rules(policy_rules)
    if not rules:
        return default_mode

    reachable: list[PolicyRule] = []
    has_catchall = False
    for rule in rules:
        reachable.append(rule)
        if _is_catchall_glob(rule.match):
            has_catchall = True
            break

    if has_catchall:
        effective_base = reachable[-1].mode
        preceding = reachable[:-1]
    else:
        effective_base = default_mode
        preceding = reachable

    override_modes = {r.mode for r in preceding if r.mode != effective_base}
    if not override_modes:
        return effective_base

    if "live" in override_modes and effective_base != "live":
        return f"{effective_base} (+live rules)"
    if "shadow" in override_modes and effective_base == "readonly":
        return f"{effective_base} (+shadow rules)"
    return f"{effective_base} (+rules)"


def lint_policy_rules(
    policy_rules: Sequence[PolicyRule | Mapping[str, Any]],
    *,
    allowed_tools: Sequence[str] = (),
    known_tools: Sequence[str] = (),
) -> list[str]:
    """Inspect `policy_rules` and `allowed_tools` for common configuration mistakes (T20/R21).

    Returns human-readable warnings for:
    1. Unreachable policy rules shadowed by an earlier broader glob (e.g. `*`, `*__*`,
       or `<prefix>*` preceding `<prefix>delete_*`).
    2. Unprefixed globs missing `<provider>__` (neither `*` nor starting with `*`,
       such as `list_*` instead of `*__list_*` or `linear__list_*`).
    3. Globs in `allowed_tools` or `policy_rules` that match 0 tools in `known_tools`
       (when `known_tools` is non-empty).
    """
    rules = _coerce_policy_rules(policy_rules)
    warnings: list[str] = []

    for pat in allowed_tools:
        if isinstance(pat, str) and _looks_unprefixed_glob(pat):
            warnings.append(
                f"allowed_tools pattern {pat!r} has no '<provider>__' prefix; "
                f"use '*__{pat.strip()}' or '<provider>__{pat.strip()}'"
            )

    for idx, rule in enumerate(rules):
        if _looks_unprefixed_glob(rule.match):
            warnings.append(
                f"policy rule #{idx + 1} ({rule.match}={rule.mode}) has no '<provider>__' prefix; "
                f"use '*__{rule.match}' or '<provider>__{rule.match}'"
            )
        for earlier_idx in range(idx):
            earlier = rules[earlier_idx]
            if _glob_subsumes(earlier.match, rule.match):
                warnings.append(
                    f"policy rule #{idx + 1} ({rule.match}={rule.mode}) is unreachable: "
                    f"shadowed by earlier rule #{earlier_idx + 1} ({earlier.match}={earlier.mode})"
                )
                break

    if known_tools:
        for pat in allowed_tools:
            if isinstance(pat, str) and not any(_glob_match(tool, pat) for tool in known_tools):
                warnings.append(
                    f"allowed_tools pattern {pat!r} matches 0 known tools"
                )
        for idx, rule in enumerate(rules):
            if not any(_glob_match(tool, rule.match) for tool in known_tools):
                warnings.append(
                    f"policy rule #{idx + 1} ({rule.match}={rule.mode}) matches 0 known tools"
                )

    return warnings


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
    """Return True if `exposed_name` matches any glob pattern in `allowed_tools` (case-insensitive)."""
    return any(_glob_match(exposed_name, pat) for pat in allowed_tools)


def evaluate_tool_policy(
    *,
    mode: str,
    is_read_only: bool,
    exposed_name: str,
    provider: str,
    allowed_tools: Sequence[str],
    allowed_providers: Sequence[str],
    policy_rules: Sequence[PolicyRule] = (),
) -> tuple[str, str]:
    """Evaluate a tool call against grant scope, per-tool policy rules, and mode.

    Returns `(decision, reason)` where `decision` is `"allow"`, `"shadow"`, or `"deny"`.
    """
    if "*" not in allowed_providers and provider not in allowed_providers:
        return "deny", f"provider '{provider}' not allowed by grant"

    if not tool_matches_allowlist(exposed_name, allowed_tools):
        return "deny", f"tool '{exposed_name}' not allowed by grant"

    effective_mode = resolve_effective_mode(
        default_mode=mode,
        exposed_name=exposed_name,
        policy_rules=policy_rules,
    )

    if effective_mode == "deny":
        return "deny", f"Tool '{exposed_name}' denied by grant policy rule"

    if effective_mode == "readonly":
        if not is_read_only:
            return "deny", f"Write tool '{exposed_name}' blocked in readonly mode"
        return "allow", "readonly read-through"

    if effective_mode == "shadow":
        if not is_read_only:
            return "shadow", "shadow mode intercepted write tool"
        return "allow", "shadow read-through"

    if effective_mode == "live":
        return "allow", "live call"

    return "deny", f"invalid grant mode '{effective_mode}'"


__all__ = [
    "PolicyRule",
    "ProviderPolicy",
    "VALID_GRANT_MODES",
    "VALID_POLICY_RULE_MODES",
    "classify_tool",
    "effective_mode_summary",
    "evaluate_tool_policy",
    "lint_policy_rules",
    "make_exposed_name",
    "resolve_effective_mode",
    "split_exposed_name",
    "tool_matches_allowlist",
]
