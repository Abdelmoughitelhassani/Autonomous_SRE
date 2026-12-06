"""Deterministic analysis of trace structure (pure functions, no I/O).

What the system computes so the model never has to invent it: the parent / child tree, each span's depth and
SELF time (duration not covered by its children, overlapping children merged), the slowest path (from the root,
repeatedly the longest child; ties: the one ending last), per-service totals, and the cross-service edges (a client span and the
callee it reached).  Nothing here decides what is anomalous.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from ...topology import APP_SERVICES
from .client import SpanRecord

# A client span's callee when no child span of another service shows it (backing stores and the external PSP).
EXTERNAL = {"postgresql": "postgres", "postgres": "postgres", "redis": "redis", "synthetic-psp": "payment-provider"}


@dataclass(frozen=True)
class Node:
    span: SpanRecord
    depth: int
    self_ns: int
    children: tuple[str, ...]


def _merged_cover(intervals: list[tuple[int, int]]) -> int:
    total, cur_s, cur_e = 0, None, None
    for s, e in sorted(intervals):
        if cur_e is None or s > cur_e:
            if cur_e is not None:
                total += cur_e - cur_s
            cur_s, cur_e = s, e
        else:
            cur_e = max(cur_e, e)
    if cur_e is not None:
        total += cur_e - cur_s
    return total


def build_tree(spans: list[SpanRecord]) -> tuple[dict[str, Node], list[str], list[str]]:
    """(nodes by span id, root ids, orphan ids).  An orphan's parent is not in the trace (not visible / dropped):
    it is treated as a root of its own subtree and reported."""
    by_id = {s.span_id: s for s in spans}
    kids: dict[str, list[str]] = defaultdict(list)
    roots, orphans = [], []
    for s in spans:
        if s.parent_span_id is None:
            roots.append(s.span_id)
        elif s.parent_span_id in by_id:
            kids[s.parent_span_id].append(s.span_id)
        else:
            orphans.append(s.span_id)
    nodes: dict[str, Node] = {}

    def walk(sid: str, depth: int) -> None:
        stack = [(sid, depth)]
        while stack:
            cur, d = stack.pop()
            if cur in nodes:
                continue                                   # defensive: a cycle in a malformed trace
            s = by_id[cur]
            ch = sorted(kids.get(cur, []), key=lambda c: (by_id[c].start_ns, c))
            cover = _merged_cover([(max(by_id[c].start_ns, s.start_ns), min(by_id[c].end_ns, s.end_ns))
                                   for c in ch if by_id[c].end_ns > s.start_ns and by_id[c].start_ns < s.end_ns])
            nodes[cur] = Node(span=s, depth=d, self_ns=max(0, (s.end_ns - s.start_ns) - cover), children=tuple(ch))
            stack.extend((c, d + 1) for c in reversed(ch))

    for r in sorted(roots + orphans, key=lambda i: (by_id[i].start_ns, i)):
        walk(r, 0)
    return nodes, roots, orphans


def critical_path(nodes: dict[str, Node], start: str) -> list[str]:
    path, cur, seen = [start], start, {start}
    while nodes[cur].children:
        nxt = max(nodes[cur].children, key=lambda c: (nodes[c].span.end_ns - nodes[c].span.start_ns, nodes[c].span.end_ns))
        if nxt in seen:
            break
        path.append(nxt)
        seen.add(nxt)
        cur = nxt
    return path


def callee_of(node: Node, nodes: dict[str, Node]) -> str:
    """The component a CLIENT span called: the service of a child span of another service, else the backing /
    external component named by its attributes, else 'unknown'."""
    s = node.span
    for c in node.children:
        svc = nodes[c].span.service
        if svc != s.service and svc in APP_SERVICES:
            return svc
    a = s.attributes
    for key in ("peer.service", "db.system", "messaging.system", "server.address", "net.peer.name"):
        v = a.get(key, "").split(":")[0].lower()
        if v in EXTERNAL:
            return EXTERNAL[v]
        if v in APP_SERVICES:
            return v
    return "unknown"


def edges(nodes: dict[str, Node]) -> list[dict[str, Any]]:
    """One row per client / producer span: caller service, callee, duration, error."""
    out = []
    for n in nodes.values():
        if n.span.kind in ("client", "producer"):
            out.append({"caller": n.span.service, "callee": callee_of(n, nodes), "duration_ms": n.span.duration_ms,
                        "error": n.span.status == "error"})
    return out


def service_summary(nodes: dict[str, Node]) -> list[dict[str, Any]]:
    agg: dict[str, dict[str, Any]] = {}
    for n in nodes.values():
        a = agg.setdefault(n.span.service, {"service": n.span.service, "spans": 0, "error_spans": 0, "self_ms": 0.0})
        a["spans"] += 1
        a["error_spans"] += n.span.status == "error"
        a["self_ms"] += n.self_ns / 1e6
    rows = sorted(agg.values(), key=lambda r: (-r["self_ms"], r["service"]))
    for r in rows:
        r["self_ms"] = round(r["self_ms"], 3)
    return rows
