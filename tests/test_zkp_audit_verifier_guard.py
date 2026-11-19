import pytest
from proxy.guards.zkp_audit_verifier_guard import ZKPAuditVerifierGuard


def test_valid_zkp_verification():
    guard = ZKPAuditVerifierGuard()
    payload = {
        "circuit_id": "circuit_pii_redaction_v4",
        "nullifier_hash": "a1b2c3d4e5f678901234567890abcdef",
        "proof_hex": "ee" * 64
    }
    res = guard.verify_proof(payload)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_nullifier_replay_blocked():
    guard = ZKPAuditVerifierGuard()
    payload = {
        "circuit_id": "circuit_pii_redaction_v4",
        "nullifier_hash": "b2c3d4e5f678901234567890abcdef12",
        "proof_hex": "ee" * 64
    }
    assert guard.verify_proof(payload).is_valid is True
    res2 = guard.verify_proof(payload)
    assert res2.is_blocked is True
    assert res2.violation_code == "ZKP_DOUBLE_SPEND_REPLAY"