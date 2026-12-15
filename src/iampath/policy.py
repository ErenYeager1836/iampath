"""IAM policy evaluation.

A deliberately small, well-tested subset of the AWS authorization logic that
matters for privilege-escalation analysis:

* Action / NotAction and Resource / NotResource with ``*`` and ``?`` wildcards
* Explicit Deny overrides Allow
* Permissions boundaries (effective = identity ∩ boundary)
* Policy variables ``${aws:username}`` and ``${aws:userid}``-style substitution
* Conditions are *not* evaluated. A grant that depends on a condition is
  reported as ``conditional`` so analysts can verify it by hand, and a Deny
  that depends on a condition is assumed not to apply (attacker-optimistic).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
from urllib.parse import unquote


def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


@lru_cache(maxsize=4096)
def _compile(pattern: str, case_insensitive: bool) -> re.Pattern[str]:
    regex = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    flags = re.DOTALL | (re.IGNORECASE if case_insensitive else 0)
    return re.compile(regex, flags)


def wildcard_match(pattern: str, value: str, *, case_insensitive: bool = False) -> bool:
    """Match an IAM-style wildcard pattern (``*`` and ``?``) against ``value``."""
    return _compile(pattern, case_insensitive).fullmatch(value) is not None


_VAR = re.compile(r"\$\{([^}]+)\}")


def substitute(pattern: str, context: dict[str, str]) -> str:
    """Replace ``${aws:username}``-style variables; unknown ones become ``*``."""
    return _VAR.sub(lambda m: context.get(m.group(1).lower(), "*"), pattern)


@dataclass(frozen=True)
class Statement:
    effect: str  # "Allow" | "Deny"
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    principals: tuple[tuple[str, str], ...] = ()  # (type, value); trust policies only
    has_condition: bool = False
    source: str = ""

    @property
    def is_allow(self) -> bool:
        return self.effect.lower() == "allow"

    def matches_action(self, action: str) -> bool:
        if self.actions:
            return any(wildcard_match(p, action, case_insensitive=True) for p in self.actions)
        if self.not_actions:
            return not any(
                wildcard_match(p, action, case_insensitive=True) for p in self.not_actions
            )
        return False

    def matches_resource(self, resource: str, context: dict[str, str]) -> bool:
        if self.resources:
            return any(wildcard_match(substitute(p, context), resource) for p in self.resources)
        if self.not_resources:
            return not any(
                wildcard_match(substitute(p, context), resource) for p in self.not_resources
            )
        return True  # trust policies have no Resource element


def load_document(doc: Any) -> dict:
    """Accept a policy document as a dict, JSON string or URL-encoded JSON string."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        text = doc.strip()
        if not text.startswith("{"):
            text = unquote(text)
        return json.loads(text)
    raise TypeError(f"unsupported policy document type: {type(doc).__name__}")


def _parse_principals(raw: Any) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if raw == "*":
        return (("AWS", "*"),)
    out: list[tuple[str, str]] = []
    for ptype, values in raw.items():
        for v in as_list(values):
            out.append((ptype, str(v)))
    return tuple(out)


def parse_statements(doc: Any, source: str) -> list[Statement]:
    document = load_document(doc)
    statements = []
    for raw in as_list(document.get("Statement")):
        statements.append(
            Statement(
                effect=raw.get("Effect", "Deny"),
                actions=tuple(as_list(raw.get("Action"))),
                not_actions=tuple(as_list(raw.get("NotAction"))),
                resources=tuple(as_list(raw.get("Resource"))),
                not_resources=tuple(as_list(raw.get("NotResource"))),
                principals=_parse_principals(raw.get("Principal")),
                has_condition=bool(raw.get("Condition")),
                source=source,
            )
        )
    return statements


@dataclass
class Decision:
    allowed: bool
    conditional: bool = False
    granted_by: list[str] = field(default_factory=list)
    denied_by: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.allowed


def evaluate(
    statements: Iterable[Statement],
    action: str,
    resource: str,
    context: dict[str, str] | None = None,
    boundary: Iterable[Statement] | None = None,
) -> Decision:
    """Evaluate identity statements (and an optional permissions boundary)."""
    ctx = context or {}
    allow_hard: list[str] = []
    allow_cond: list[str] = []
    for st in statements:
        if not (st.matches_action(action) and st.matches_resource(resource, ctx)):
            continue
        if not st.is_allow:
            if not st.has_condition:
                return Decision(False, denied_by=[st.source])
            continue  # conditional deny: assume it does not apply
        (allow_cond if st.has_condition else allow_hard).append(st.source)

    if not (allow_hard or allow_cond):
        return Decision(False)

    decision = Decision(True, conditional=not allow_hard, granted_by=allow_hard or allow_cond)
    if boundary is not None:
        b = evaluate(boundary, action, resource, ctx)
        if not b:
            return Decision(False, denied_by=b.denied_by or ["permissions boundary"])
        decision.conditional = decision.conditional or b.conditional
    return decision
