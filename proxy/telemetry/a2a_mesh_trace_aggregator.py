"""
Agent-to-Agent (A2A) Multi-Hop Mesh Trace Aggregator
====================================================
Tracks distributed call-graph edges across autonomous agent hops, detects
cyclic delegation loops, and builds structured audit summaries.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple


@dataclass
class MeshEdge:
    trace_id: str
    source_agent: str
    target_agent: str
    capability: str
    latency_ms: float


class A2AMeshTraceAggregator:
    """Aggregates multi-hop A2A call traces and detects cyclic delegation graphs."""

    def __init__(self):
        self._traces: Dict[str, List[MeshEdge]] = {}

    def record_hop(self, trace_id: str, source_agent: str, target_agent: str, capability: str, latency_ms: float) -> None:
        self._traces.setdefault(trace_id, []).append(
            MeshEdge(trace_id=trace_id, source_agent=source_agent, target_agent=target_agent, capability=capability, latency_ms=latency_ms)
        )

    def has_cycle(self, trace_id: str) -> bool:
        edges = self._traces.get(trace_id, [])
        adj: Dict[str, List[str]] = {}
        for e in edges:
            adj.setdefault(e.source_agent, []).append(e.target_agent)

        visiting: Set[str] = set()
        visited: Set[str] = set()

        def dfs(node: str) -> bool:
            if node in visiting:
                return True
            if node in visited:
                return False
            visiting.add(node)
            for nxt in adj.get(node, []):
                if dfs(nxt):
                    return True
            visiting.remove(node)
            visited.add(node)
            return False

        return any(dfs(n) for n in list(adj.keys()))

    def summarize_trace(self, trace_id: str) -> Dict[str, object]:
        edges = self._traces.get(trace_id, [])
        total_ms = sum(e.latency_ms for e in edges)
        return {
            "trace_id": trace_id,
            "hop_count": len(edges),
            "total_latency_ms": round(total_ms, 3),
            "cycle_detected": self.has_cycle(trace_id),
        }