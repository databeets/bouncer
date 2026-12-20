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

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from .config import refuse_invisible_chars, validate_provider_name
from .upstream import classify_tool_with_reason

VALID_GRANT_MODES = ("readonly", "shadow", "live")
VALID_POLICY_RULE_MODES = ("readonly", "shadow", "live", "deny")


def _glob_match(name: str, pattern: str) -> bool:
    """Case-insensitive glob match (T20) so mixed-case tool names cannot bypass rules."""
    return fnmatchcase(name.lower(), pattern.lower())


# U18: folding case only ever narrows for rules that restrict (deny, readonly, shadow):
# `b__Delete_Issue` must not slip past a `*__delete_*=deny` or `b__delete_*=shadow` rule. A shadow
# rule can never make a write run (it intercepts writes and lets reads through, as readonly does),
# so folding its case cannot widen a grant. For `live` rules and allowlists, which grant, folding
# case widened grants (`b__delete_issue` also permitted `b__Delete_Issue`), so those match
# case-sensitively. Patterns hold only ASCII (V8), so `str.lower()` folds exactly A-Z.
_CASE_FOLDED_RULE_MODES = frozenset({"deny", "readonly", "shadow"})


def _rule_matches(name: str, rule: PolicyRule) -> bool:
    if rule.mode in _CASE_FOLDED_RULE_MODES:
        return _glob_match(name, rule.match)
    return fnmatchcase(name, rule.match)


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


def _glob_subsumes(earlier: str, later: str, *, fold: bool = True) -> bool:
    """Return True if every exposed tool matched by `later` is guaranteed to match `earlier`."""
    e = earlier.strip().lower() if fold else earlier.strip()
    l = later.strip().lower() if fold else later.strip()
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


def _rule_subsumes(earlier: PolicyRule, later: PolicyRule) -> bool:
    """Is every name `later` matches also matched by `earlier`, given each rule's case handling (U18)?"""
    if earlier.mode in _CASE_FOLDED_RULE_MODES:
        return _glob_subsumes(earlier.match, later.match)
    # `earlier` matches case-sensitively (live): it covers a case-folded `later` only if it covers
    # every case variant, i.e. it is a catch-all; a case-sensitive `later` needs an exact-case cover.
    if later.mode in _CASE_FOLDED_RULE_MODES:
        return _is_catchall_glob(earlier.match)
    return _glob_subsumes(earlier.match, later.match, fold=False)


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


# U24: one validation for a new grant, used by the server (`BouncerCore.mint_grant`) and by the
# offline `bouncer grant add` path in cli.py, so the two cannot drift apart again. The server's
# `_validate_grant_name`, `_validate_ttl_seconds`, `_normalize_policy_rules` and
# `_normalize_allowed_providers` delegate here.
_GRANT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def validate_grant_name(name: str | None) -> str | None:
    """Return the stripped grant name, None for no name, or raise ValueError."""
    if name is None:
        return None
    if not isinstance(name, str):
        raise ValueError("grant name must be a string")
    refuse_invisible_chars(name, "grant name")
    cleaned = name.strip()
    if not cleaned:
        return None
    if _GRANT_NAME_RE.fullmatch(cleaned) is None:
        raise ValueError(
            f"Invalid grant name {name!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$"
        )
    return cleaned


def validate_grant_ttl(ttl_seconds: Any) -> float | None:
    """Validate optional TTL (S7): None (no expiry) or finite positive float."""
    if ttl_seconds is None:
        return None
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise ValueError("ttl_seconds must be a positive finite number or null")
    val = float(ttl_seconds)
    if not math.isfinite(val) or val <= 0:
        raise ValueError("ttl_seconds must be a positive finite number or null")
    return val


# V8: a qualified tool name is `<provider>__<tool>`: provider names are `[a-z0-9-]`
# (config.validate_provider_name), the separator is `__`, and upstream tool names are
# `[A-Za-z0-9_.-]{1,128}` (server._validate_tool_name drops any other tool). The matcher is
# `fnmatchcase` (on `str.lower()` of both sides for deny/readonly/shadow rules), whose only syntax is
# `*`, `?`, `[...]` and `[!...]`. Any other character in a pattern is a literal that no tool name
# can contain, so the pattern can never match: an invisible character, a look-alike letter from
# another alphabet, a space, `^`, a backslash, a stray `]` or `!`, or an unclosed `[`.
_TOOL_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def unmatchable_pattern_char(pattern: str) -> tuple[str, str] | None:
    """Return `(char, why)` for the first character of `pattern` no tool name can match, else None.

    Walks the pattern the way `fnmatch.translate` does, so `[` only opens a class when it is closed.
    """
    p = pattern.strip(" ")  # only U+0020: str.strip() would also drop U+00A0, U+3000, U+2028 ...
    n = len(p)
    i = 0
    while i < n:
        c = p[i]
        i += 1
        if c in "*?":
            continue
        if c == "[":
            j = i
            if j < n and p[j] == "!":
                j += 1
            if j < n and p[j] == "]":
                j += 1
            while j < n and p[j] != "]":
                j += 1
            if j >= n:
                return c, "unclosed"
            members = p[i:j]
            if members.startswith("!"):
                members = members[1:]
            for m in members:
                if m not in _TOOL_NAME_CHARS:
                    return m, "class"
            i = j + 1
            continue
        if c not in _TOOL_NAME_CHARS:
            return c, ""
    return None


def unmatchable_tool_pattern_problem(pattern: str, what: str) -> str | None:
    """Describe why `pattern` can (partly) never match a tool, naming the code point; None if it can."""
    import unicodedata

    from .config import is_invisible_char, shown_with_escapes

    found = unmatchable_pattern_char(pattern)
    if found is None:
        return None
    ch, where = found
    kind = "invisible or direction-changing character" if is_invisible_char(ch) else "character"
    head = f"{what} {shown_with_escapes(pattern)} contains {kind} U+{ord(ch):04X} ({unicodedata.name(ch, 'unnamed')})"
    alphabet = "tool names use only A-Z, a-z, 0-9, '_', '.', '-'; patterns add '*', '?', '[...]', '[!...]'"
    if where == "class":
        tail = f"inside '[...]', which never occurs in a tool name ({alphabet}), so that part of the pattern could never match a tool; remove it."
    elif where == "unclosed":
        tail = f"that opens no class (no closing ']'), so it is a literal no tool name contains ({alphabet}) and the pattern could never match a tool; remove it or close the class."
    else:
        tail = f", which never occurs in a tool name ({alphabet}), so the pattern could never match a tool; remove it."
    return f"{head}{'' if tail.startswith(',') else ' '}{tail}"


def refuse_unmatchable_tool_pattern(pattern: str, what: str) -> None:
    """Raise ValueError if `pattern` holds a character that can never occur in a qualified tool name."""
    problem = unmatchable_tool_pattern_problem(pattern, what)
    if problem is not None:
        raise ValueError(problem)


def normalize_grant_policy_rules(
    policy_rules: Sequence[PolicyRule | Mapping[str, Any]] | None,
) -> tuple[PolicyRule, ...]:
    """Validate and normalize grant-level ordered policy rules (A4)."""
    if policy_rules is None:
        return ()
    if isinstance(policy_rules, (str, bytes)) or not isinstance(policy_rules, Sequence):
        raise ValueError("policy_rules must be a list of {match, mode} objects")
    out: list[PolicyRule] = []
    for item in policy_rules:
        raw_match = item.match if isinstance(item, PolicyRule) else (item.get("match") if isinstance(item, Mapping) else None)
        if isinstance(raw_match, str):
            refuse_unmatchable_tool_pattern(raw_match, "policy rule match")
        if isinstance(item, PolicyRule):
            out.append(item)
        elif isinstance(item, Mapping):
            out.append(PolicyRule.from_dict(item))
        else:
            raise ValueError("each entry in policy_rules must be an object with 'match' and 'mode'")
    return tuple(out)


def normalize_grant_allowed_providers(
    allowed_providers: Sequence[str] | None,
    *,
    known_providers: set[str],
) -> tuple[str, ...]:
    """Normalize and validate grant-level provider scoping (`('*',)` or ordered provider names)."""
    if allowed_providers is None:
        return ("*",)
    if isinstance(allowed_providers, (str, bytes)) or not isinstance(allowed_providers, Sequence):
        raise ValueError("allowed_providers must be a list of non-empty strings")
    if len(allowed_providers) == 0:
        raise ValueError("allowed_providers must not be empty")
    cleaned: list[str] = []
    seen: set[str] = set()
    has_wildcard = False
    for item in allowed_providers:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("allowed_providers must be a list of non-empty strings")
        refuse_invisible_chars(item, "allowed_providers entry")
        val = item.strip()
        if val == "*":
            has_wildcard = True
        else:
            val = validate_provider_name(val)
            if val not in seen:
                seen.add(val)
                cleaned.append(val)
    if has_wildcard:
        return ("*",)
    if known_providers:
        unknown = [p for p in cleaned if p not in known_providers]
        if unknown:
            raise ValueError(f"Unknown provider(s): {', '.join(unknown)}")
    return tuple(cleaned)


def normalize_grant_allowed_tools(allowed_tools: Any) -> tuple[str, ...]:
    """Validate `<provider>__<tool>` allowlist patterns and return them stripped."""
    # U4: a whitespace-only pattern used to be accepted and then poisoned the grants file.
    if not isinstance(allowed_tools, list) or not all(isinstance(t, str) and t.strip() for t in allowed_tools):
        raise ValueError("allowed_tools must be a list of non-empty strings")
    for pat in allowed_tools:
        refuse_unmatchable_tool_pattern(pat, "allowed_tools pattern")
    return tuple(t.strip() for t in allowed_tools)


@dataclass(frozen=True)
class GrantSpec:
    """The validated, normalized fields of a new grant."""

    name: str | None
    mode: str
    allowed_tools: tuple[str, ...]
    allowed_providers: tuple[str, ...]
    policy_rules: tuple[PolicyRule, ...]
    ttl_seconds: float | None


def validate_grant_spec(
    *,
    name: str | None,
    mode: str,
    allowed_tools: Any,
    allowed_providers: Sequence[str] | None,
    policy_rules: Sequence[PolicyRule | Mapping[str, Any]] | None,
    ttl_seconds: Any,
    known_providers: set[str],
) -> GrantSpec:
    """Validate every user-supplied field of a new grant; raise ValueError on the first bad one."""
    if mode not in VALID_GRANT_MODES:
        raise ValueError("mode must be 'readonly', 'shadow', or 'live'")
    clean_name = validate_grant_name(name)
    rules = normalize_grant_policy_rules(policy_rules)
    ttl = validate_grant_ttl(ttl_seconds)
    tools = normalize_grant_allowed_tools(allowed_tools)
    providers = normalize_grant_allowed_providers(allowed_providers, known_providers=known_providers)
    return GrantSpec(
        name=clean_name,
        mode=mode,
        allowed_tools=tools,
        allowed_providers=providers,
        policy_rules=rules,
        ttl_seconds=ttl,
    )


def resolve_effective_mode(
    *,
    default_mode: str,
    exposed_name: str,
    policy_rules: Sequence[PolicyRule] = (),
) -> str:
    """Resolve effective mode for `exposed_name` (first matching rule wins).

    deny/readonly/shadow rules match case-insensitively, live rules case-sensitively (U18).
    """
    for rule in policy_rules:
        if _rule_matches(exposed_name, rule):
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
            if _rule_subsumes(earlier, rule):
                warnings.append(
                    f"policy rule #{idx + 1} ({rule.match}={rule.mode}) is unreachable: "
                    f"shadowed by earlier rule #{earlier_idx + 1} ({earlier.match}={earlier.mode})"
                )
                break

    if known_tools:
        for pat in allowed_tools:
            if isinstance(pat, str) and not any(fnmatchcase(tool, pat) for tool in known_tools):
                warnings.append(
                    f"allowed_tools pattern {pat!r} matches 0 known tools"
                )
        for idx, rule in enumerate(rules):
            if not any(_rule_matches(tool, rule) for tool in known_tools):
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
    """Return True if `exposed_name` matches any glob pattern in `allowed_tools` (case-sensitive, U18)."""
    return any(fnmatchcase(exposed_name, pat) for pat in allowed_tools)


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
