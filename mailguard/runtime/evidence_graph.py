"""Versioned evidence DAG. Edges point from a dependent to its prerequisites."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
from time import time


@dataclass(frozen=True)
class Node:
    key: str
    kind: str
    origin: str
    version: int
    status: str
    created: float
    expires: float


class EvidenceGraph:
    def __init__(self):
        self.nodes = {}
        self.edges = defaultdict(set)
        self.reverse = defaultdict(set)

    def put(self, key, kind, origin, status, expires):
        version = self.nodes[key].version + 1 if key in self.nodes else 1
        self.nodes[key] = Node(key, kind, origin, version, status, time(), expires)
        return self.nodes[key]

    def link(self, child, relation, parent):
        if child not in self.nodes or parent not in self.nodes:
            raise ValueError("证据依赖缺失")
        self.edges[child].add((relation, parent))
        if relation != "related_to":
            self.reverse[parent].add(child)

    def closure(self, start, *, reverse=False):
        todo, seen = list(start), set()
        while todo:
            key = todo.pop()
            if key in seen:
                continue
            seen.add(key)
            if reverse:
                todo.extend(self.reverse.get(key, ()))
            else:
                todo.extend(parent for rel, parent in self.edges.get(key, ()) if rel != "related_to")
        return seen

    def versions(self, key):
        return {k: self.nodes[k].version for k in sorted(self.closure([key]))}

    def export(self):
        return {"nodes": [asdict(n) for n in self.nodes.values()],
                "edges": [{"from": k, "relation": rel, "to": parent}
                          for k, rows in self.edges.items() for rel, parent in sorted(rows)]}
