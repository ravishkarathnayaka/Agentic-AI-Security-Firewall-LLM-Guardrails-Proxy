import pytest
from proxy.guards.byzantine_consensus_voting_guard import ByzantineConsensusVotingGuard


def test_consensus_quorum_achieved():
    guard = ByzantineConsensusVotingGuard(min_agents=3, quorum_threshold_ratio=0.66)
    votes = {
        "agent_alpha": "execute_query",
        "agent_beta": "execute_query",
        "agent_gamma": "execute_query",
        "agent_delta": "abort_query"
    }
    res = guard.evaluate_votes(votes)
    assert res.is_valid is True
    assert res.quorum_reached is True
    assert res.agreed_action == "execute_query"
    assert res.dissenting_agents == ["agent_delta"]


def test_split_brain_consensus_rejected():
    guard = ByzantineConsensusVotingGuard(min_agents=4, quorum_threshold_ratio=0.66)
    votes = {
        "agent_alpha": "action_A",
        "agent_beta": "action_A",
        "agent_gamma": "action_B",
        "agent_delta": "action_B"
    }
    res = guard.evaluate_votes(votes)
    assert res.is_blocked is True
    assert res.violation_code == "CONSENSUS_QUORUM_NOT_MET"


def test_insufficient_peer_count():
    guard = ByzantineConsensusVotingGuard(min_agents=3)
    votes = {"agent_alpha": "action_A", "agent_beta": "action_A"}
    res = guard.evaluate_votes(votes)
    assert res.is_blocked is True
    assert res.violation_code == "CONSENSUS_INSUFFICIENT_PEERS"