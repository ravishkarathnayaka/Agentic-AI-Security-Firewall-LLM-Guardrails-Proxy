import pytest
from proxy.guards.agent_did_attestation_guard import AgentDIDAttestationGuard


def test_valid_did_key_attestation():
    guard = AgentDIDAttestationGuard()
    doc = {"did": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "signature": "a1b2c3d4e5f678901234567890abcdef", "claims": {"role": "auditor"}}
    res = guard.verify_agent_did(doc)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_unsupported_did_method_blocked():
    guard = AgentDIDAttestationGuard(allowed_did_methods=["did:key"])
    doc = {"did": "did:unknown:unverified123", "signature": "a1b2c3d4e5f678901234567890abcdef"}
    res = guard.verify_agent_did(doc)
    assert res.is_blocked is True
    assert res.violation_code == "DID_METHOD_UNAUTHORIZED"