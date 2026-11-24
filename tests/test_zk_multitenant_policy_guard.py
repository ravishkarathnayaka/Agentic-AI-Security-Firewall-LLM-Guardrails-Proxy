import pytest
from proxy.guards.zk_multitenant_policy_guard import ZKMultiTenantPolicyGuard


def test_valid_zk_tenant_proof():
    guard = ZKMultiTenantPolicyGuard()
    payload = {
        "policy_id": "policy_strict_isolation_v4",
        "commitment_hash": "a1b2c3d4e5f678901234567890abcdef1234",
        "proof_data": "f0" * 48
    }
    res = guard.verify_tenant_proof(payload)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_commitment_replay_blocked():
    guard = ZKMultiTenantPolicyGuard()
    payload = {
        "policy_id": "policy_strict_isolation_v4",
        "commitment_hash": "b2c3d4e5f678901234567890abcdef123456",
        "proof_data": "f0" * 48
    }
    assert guard.verify_tenant_proof(payload).is_valid is True
    res2 = guard.verify_tenant_proof(payload)
    assert res2.is_blocked is True
    assert res2.violation_code == "ZK_COMMITMENT_REPLAY"