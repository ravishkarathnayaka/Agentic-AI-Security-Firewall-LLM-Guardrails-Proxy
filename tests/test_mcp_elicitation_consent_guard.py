import pytest
from proxy.guards.mcp_elicitation_consent_guard import MCPElicitationConsentGuard


def test_mcp_elicitation_valid_hitl_token():
    guard = MCPElicitationConsentGuard()
    tok = guard.mint_consent_token("sec-ops-1", "rotate_root_key", "n_8821")
    res = guard.verify_elicitation({
        "action_type": "rotate_root_key",
        "auto_approve": False,
        "approver_user_id": "sec-ops-1",
        "consent_nonce": "n_8821",
        "consent_token": tok
    })
    assert res.is_approved is True
    assert res.is_blocked is False


def test_mcp_elicitation_auto_approve_blocked():
    guard = MCPElicitationConsentGuard()
    res = guard.verify_elicitation({
        "action_type": "delete_cluster",
        "auto_approve": True
    })
    assert res.is_blocked is True
    assert res.violation_code == "ELICIT_AUTO_APPROVE_DENIED"