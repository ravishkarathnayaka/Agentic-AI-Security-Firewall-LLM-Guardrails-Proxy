"""
Agent Self-Replication & Fork-Bomb Throttling Guard
===================================================
Limits recursive subagent tree depth, monitors spawn fan-out ratios,
and prevents runaway self-replication or resource exhaustion attacks.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


@dataclass
class ForkBombStatus:
    is_valid: bool
    is_blocked: bool
    agent_id: str
    current_depth: int
    active_children_count: int
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AgentForkBombThrottlingGuard:
    """Enforces strict depth and fan-out limits on recursive agent hierarchies."""

    def __init__(self, max_tree_depth: int = 4, max_fanout_per_agent: int = 6, max_total_agents: int = 32):
        self.max_tree_depth = max_tree_depth
        self.max_fanout_per_agent = max_fanout_per_agent
        self.max_total_agents = max_total_agents
        self._tree: Dict[str, List[str]] = {}
        self._all_agents: Set[str] = set()

    def register_spawn(self, parent_id: str, child_id: str, current_depth: int) -> ForkBombStatus:
        if current_depth > self.max_tree_depth:
            return ForkBombStatus(
                is_valid=False,
                is_blocked=True,
                agent_id=child_id,
                current_depth=current_depth,
                active_children_count=0,
                violation_code="FORK_BOMB_MAX_DEPTH_EXCEEDED",
                details=f"Agent recursion depth {current_depth} exceeds limit {self.max_tree_depth}."
            )

        if len(self._all_agents) >= self.max_total_agents:
            return ForkBombStatus(
                is_valid=False,
                is_blocked=True,
                agent_id=child_id,
                current_depth=current_depth,
                active_children_count=0,
                violation_code="GLOBAL_AGENT_CAPACITY_EXHAUSTED",
                details=f"Global agent swarm size reached threshold {self.max_total_agents}."
            )

        children = self._tree.setdefault(parent_id, [])
        if len(children) >= self.max_fanout_per_agent:
            return ForkBombStatus(
                is_valid=False,
                is_blocked=True,
                agent_id=child_id,
                current_depth=current_depth,
                active_children_count=len(children),
                violation_code="FANOUT_LIMIT_BREACHED",
                details=f"Parent '{parent_id}' exceeded fan-out limit of {self.max_fanout_per_agent} subagents."
            )

        children.append(child_id)
        self._all_agents.add(child_id)
        return ForkBombStatus(
            is_valid=True,
            is_blocked=False,
            agent_id=child_id,
            current_depth=current_depth,
            active_children_count=len(children),
            details="Subagent spawn permitted."
        )