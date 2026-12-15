"""Renderers: text, JSON, Mermaid and SARIF."""

from __future__ import annotations

import json
import os
import sys

from . import __version__
from .graph import AttackGraph, AttackPath
from .techniques import ADMIN

_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m",
           "low": "\033[36m", "dim": "\033[2m", "bold": "\033[1m", "reset": "\033[0m"}


def _short(arn: str) -> str:
    return "ADMIN" if arn == ADMIN else arn.split(":", 5)[-1]


def _c(name: str, text: str, color: bool) -> str:
    return f"{_COLORS[name]}{text}{_COLORS['reset']}" if color else text


def render_text(graph: AttackGraph, paths: list[AttackPath], color: bool | None = None) -> str:
    if color is None:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    acct = graph.account
    lines = [
        _c("bold", f"iampath {__version__} - account {acct.account_id}", color),
        f"{len(acct.users)} users, {len(acct.roles)} roles, {len(acct.groups)} groups, "
        f"{len(graph.edges)} escalation edges, {len(graph.admins)} existing admins",
        "",
    ]
    if not paths:
        lines.append("No privilege-escalation paths to admin were found.")
    for path in paths:
        sev = path.severity.upper()
        cond = " (conditional)" if path.conditional else ""
        lines.append(f"{_c(path.severity, f'[{sev}]', color)} {_short(path.start)} -> admin "
                     f"in {path.length} step{'s' if path.length > 1 else ''}{cond}")
        for i, e in enumerate(path.edges, 1):
            lines.append(f"   {i}. {e.description}")
            lines.append(_c("dim", f"      {_short(e.source)} -> {_short(e.target)}  "
                            f"[{', '.join(e.actions)}]  {e.technique} / {e.attack_id}", color))
        lines.append("")
    for w in acct.warnings:
        lines.append(_c("dim", f"warning: {w}", color))
    return "\n".join(lines).rstrip() + "\n"


def render_json(graph: AttackGraph, paths: list[AttackPath]) -> str:
    return json.dumps({
        "tool": "iampath",
        "version": __version__,
        "account_id": graph.account.account_id,
        "admins": sorted(graph.admins),
        "paths": [p.to_dict() for p in paths],
        "edges": [e.to_dict() for e in graph.edges],
        "warnings": graph.account.warnings,
    }, indent=2) + "\n"


def render_mermaid(graph: AttackGraph, paths: list[AttackPath]) -> str:
    ids: dict[str, str] = {}

    def node(arn: str) -> str:
        if arn not in ids:
            ids[arn] = f"n{len(ids)}"
        return ids[arn]

    lines = ["flowchart LR"]
    seen = set()
    for path in paths:
        for e in path.edges:
            key = (e.source, e.target, e.technique)
            if key in seen:
                continue
            seen.add(key)
            style = "-.->" if e.conditional else "-->"
            lines.append(f'    {node(e.source)}["{_short(e.source)}"] {style}|{e.technique}| '
                         f'{node(e.target)}["{_short(e.target)}"]')
    for arn, nid in ids.items():
        if arn == ADMIN or arn in graph.admins:
            lines.append(f"    style {nid} fill:#c62828,color:#fff")
    return "\n".join(lines) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def render_sarif(graph: AttackGraph, paths: list[AttackPath], source: str = "account.json") -> str:
    rules = {}
    results = []
    for p in paths:
        first = p.edges[0]
        rules.setdefault(first.technique, {
            "id": first.technique,
            "shortDescription": {"text": f"IAM privilege escalation via {first.technique}"},
            "properties": {"tags": ["security", "aws", "iam", first.attack_id]},
        })
        chain = " -> ".join(e.description for e in p.edges)
        results.append({
            "ruleId": first.technique,
            "level": _SARIF_LEVEL[p.severity],
            "message": {"text": f"{_short(p.start)} can reach admin in {p.length} step(s): {chain}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": source}},
                           "logicalLocations": [{"fullyQualifiedName": p.start}]}],
            "properties": {"severity": p.severity, "steps": [e.to_dict() for e in p.edges]},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "iampath", "version": __version__,
                                "informationUri": "https://github.com/ErenYeager1836/iampath",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }, indent=2) + "\n"
