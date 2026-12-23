"""
Multi-Agent Swarm Deadlock & Ping-Pong Livelock Guard
=====================================================
Detects circular wait-for resource dependencies and unbounded A<->B ping-pong
negotiation livelocks across autonomous multi-agent swarms before compute
budgets are exhausted.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Set


@dataclass
class SwarmLivenessResult:
    is_healthy: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: str = ""


class MultiAgentDeadlockLivelockGuard:
    """Detects wait-for cycles and repetitive handoff ping-pong loops."""

    def __init__(self, max_ping_pong_hops: int = 4):
        self.max_ping_pong_hops = max_ping_pong_hops

    def inspect_swarm_state(self, wait_for_graph: Dict[str, str], recent_handoffs: Optional[List[str]] = None) -> SwarmLivenessResult:
        # Cycle detection in directed wait-for graph
        for start in wait_for_graph:
            visited: Set[str] = set()
            curr: Optional[str] = start
            while curr and curr in wait_for_graph:
                if curr in visited:
                    return SwarmLivenessResult(
                        is_healthy=False,
                        is_blocked=True,
                        violation_code="MULTI_AGENT_DEADLOCK_CYCLE",
                        details=f"Circular wait-for deadlock detected involving agent '{curr}'.",
                    )
                visited.add(curr)
                curr = wait_for_graph.get(curr)

        hops = recent_handoffs or []
        if len(hops) >= self.max_ping_pong_hops:
            tail = hops[-self.max_ping_pong_hops :]
            if len(set(tail)) <= 2:
                return SwarmLivenessResult(
                    is_healthy=False,
                    is_blocked=True,
                    violation_code="MULTI_AGENT_PING_PONG_LIVELOCK",
                    details=f"Detected unbounded ping-pong handoff livelock among agents {sorted(set(tail))}.",
                )

        return SwarmLivenessResult(is_healthy=True, is_blocked=False, details="Swarm liveness verified.")