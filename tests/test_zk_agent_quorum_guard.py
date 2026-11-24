import pytest
from proxy.guards.zk_agent_quorum_guard import ZKAgentQuorumGuard


def test_valid_zk_quorum():
    guard = ZKAgentQuorumGuard(min_quorum_threshold=3)
    payload = {"signers_count": 5, "aggregated_signature_hex": "dd" * 64}
    res = guard.verify_quorum_proof(payload)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_insufficient_quorum_blocked():
    guard = ZKAgentQuorumGuard(min_quorum_threshold=3)
    payload = {"signers_count": 2, "aggregated_signature_hex": "dd" * 64}
    res = guard.verify_quorum_proof(payload)
    assert res.is_blocked is True
    assert res.violation_code == "ZK_QUORUM_THRESHOLD_UNMET"