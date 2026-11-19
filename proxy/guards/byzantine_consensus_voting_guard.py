"""
Byzantine Multi-Agent Consensus Voting Guard
============================================
Enforces Byzantine Fault Tolerant (BFT) majority voting over independent
agent execution proposals, detecting rogue agent drift and split-brain attacks.
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ConsensusVotingResult:
    is_valid: bool
    is_blocked: bool
    quorum_reached: bool
    agreed_action: Optional[str] = None
    vote_distribution: Dict[str, int] = field(default_factory=dict)
    dissenting_agents: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: Optional[str] = None


class ByzantineConsensusVotingGuard:
    """Evaluates agent execution proposals against BFT 2f+1 quorum rules."""

    def __init__(self, min_agents: int = 3, quorum_threshold_ratio: float = 0.66):
        self.min_agents = min_agents
        self.quorum_threshold_ratio = quorum_threshold_ratio

    def evaluate_votes(self, agent_votes: Dict[str, str]) -> ConsensusVotingResult:
        if not agent_votes or len(agent_votes) < self.min_agents:
            return ConsensusVotingResult(
                is_valid=False,
                is_blocked=True,
                quorum_reached=False,
                violation_code="CONSENSUS_INSUFFICIENT_PEERS",
                details=f"At least {self.min_agents} peer agents required for quorum; received {len(agent_votes)}."
            )

        total_voters = len(agent_votes)
        action_counts = Counter(agent_votes.values())
        top_action, top_votes = action_counts.most_common(1)[0]
        vote_ratio = top_votes / total_voters

        dissenters = [agent for agent, act in agent_votes.items() if act != top_action]

        if vote_ratio < self.quorum_threshold_ratio:
            return ConsensusVotingResult(
                is_valid=False,
                is_blocked=True,
                quorum_reached=False,
                vote_distribution=dict(action_counts),
                dissenting_agents=dissenters,
                violation_code="CONSENSUS_QUORUM_NOT_MET",
                details=f"Majority vote {top_votes}/{total_voters} ({vote_ratio:.2f}) below threshold {self.quorum_threshold_ratio:.2f}."
            )

        return ConsensusVotingResult(
            is_valid=True,
            is_blocked=False,
            quorum_reached=True,
            agreed_action=top_action,
            vote_distribution=dict(action_counts),
            dissenting_agents=dissenters,
            details="Byzantine consensus quorum confirmed."
        )