"""Attack graph construction and shortest-path search."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from .model import Account
from .techniques import ADMIN, Edge, all_edges


@dataclass
class AttackPath:
    start: str
    edges: list[Edge]

    @property
    def length(self) -> int:
        return len(self.edges)

    @property
    def conditional(self) -> bool:
        return any(e.conditional for e in self.edges)

    @property
    def severity(self) -> str:
        level = {1: "critical", 2: "high"}.get(self.length, "medium")
        if self.conditional:
            level = {"critical": "high", "high": "medium"}.get(level, "low")
        return level

    def to_dict(self) -> dict:
        return {
            "start": self.start,
            "severity": self.severity,
            "length": self.length,
            "conditional": self.conditional,
            "steps": [e.to_dict() for e in self.edges],
        }


class AttackGraph:
    def __init__(self, account: Account):
        self.account = account
        self.edges = all_edges(account)
        self.out: dict[str, list[Edge]] = defaultdict(list)
        for e in self.edges:
            self.out[e.source].append(e)
        self.admins = {p.arn for p in account.principals if account.is_admin(p)}

    def is_goal(self, node: str) -> bool:
        return node == ADMIN or node in self.admins

    def shortest_path(self, start: str) -> AttackPath | None:
        """BFS; unconditional edges are explored before conditional ones."""
        if self.is_goal(start):
            return None
        prev: dict[str, Edge] = {}
        seen = {start}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            for edge in sorted(self.out.get(node, []), key=lambda e: e.conditional):
                if edge.target in seen:
                    continue
                prev[edge.target] = edge
                if self.is_goal(edge.target):
                    path: list[Edge] = []
                    cur = edge.target
                    while cur != start:
                        path.append(prev[cur])
                        cur = prev[cur].source
                    return AttackPath(start, list(reversed(path)))
                seen.add(edge.target)
                queue.append(edge.target)
        return None

    def attack_paths(self, start: str | None = None) -> list[AttackPath]:
        starts = [start] if start else [p.arn for p in self.account.principals]
        paths = [p for s in starts if (p := self.shortest_path(s))]
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        return sorted(paths, key=lambda p: (order[p.severity], p.length, p.start))
