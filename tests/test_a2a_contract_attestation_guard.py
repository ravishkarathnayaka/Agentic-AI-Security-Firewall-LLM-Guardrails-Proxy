import pytest
from proxy.guards.a2a_contract_attestation_guard import A2AContractAttestationGuard


def test_a2a_contract_valid():
    guard = A2AContractAttestationGuard()
    sig = guard.sign_contract("ctr_001", "planner-agent", "sql-agent", "read_analytics", 2000000000)
    res = guard.verify_contract({
        "contract_id": "ctr_001",
        "issuer": "planner-agent",
        "target": "sql-agent",
        "capability": "read_analytics",
        "expires_at": 2000000000,
        "signature": sig
    }, requested_capability="read_analytics", now_ts=1900000000)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_a2a_contract_forged_signature_blocked():
    guard = A2AContractAttestationGuard()
    res = guard.verify_contract({
        "contract_id": "ctr_002",
        "issuer": "planner-agent",
        "target": "iam-agent",
        "capability": "grant_admin",
        "expires_at": 2000000000,
        "signature": "00" * 32
    }, now_ts=1900000000)
    assert res.is_blocked is True
    assert res.violation_code == "A2A_SIGNATURE_INVALID"