"""One-hop evidence correlation. No model, URL fetching, or shared mailbox state."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from itertools import combinations
from urllib.parse import urlsplit


def _url_key(raw: str) -> tuple | None:
    try:
        url = urlsplit("https://" + raw if raw.lower().startswith("www.") else raw)
        if url.scheme not in ("http", "https") or not url.hostname or url.username is not None:
            return None
        # Paths, queries and fragments can be case-sensitive. Do not join by domain.
        return (url.scheme, url.hostname, url.port, url.path or "/", url.query, url.fragment)
    except ValueError:
        return None


@dataclass(frozen=True)
class Evidence:
    sender: str
    urls: frozenset[str]
    conflict: bool
    authenticated: bool

    def keys(self):
        # No trust or risk transfer to verified mail or mail lacking its own evidence.
        if self.authenticated or not (self.urls or self.conflict):
            return
        if re.fullmatch(r"[^@\s]+@[^@\s]+", self.sender):
            local, domain = self.sender.split("@")
            yield "sender", (local, domain.lower())
        for raw in self.urls:
            key = _url_key(raw)
            if key:
                yield "url", key


@dataclass(frozen=True)
class Edge:
    a: int
    b: int
    via: tuple[str, ...]
    corroborates: bool


def correlate(nodes: list[Evidence]) -> list[Edge]:
    """Build an inverted index before any decision changes. One vote per peer."""
    index = defaultdict(set)
    for i, node in enumerate(nodes):
        for key in node.keys():
            index[key].add(i)
    pairs = defaultdict(set)
    for (kind, _), members in index.items():
        for pair in combinations(sorted(members), 2):
            pairs[pair].add(kind)
    edges = []
    for (a, b), kinds in sorted(pairs.items()):
        x, y = nodes[a], nodes[b]
        # Only evidence absent from one of the two messages can tighten its policy.
        complementary = bool((x.conflict and y.urls) or (y.conflict and x.urls))
        edges.append(Edge(a, b, tuple(sorted(kinds)), complementary))
    return edges
