import time
from proxy.guards.hitl_step_up_approval_guard import HITLStepUpApprovalGuard


def test_valid_hitl_signed_approval_passes():
    guard = HITLStepUpApprovalGuard()
    exp = int(time.time()) + 300
    sig = guard.mint_approval_signature("act-01", "wire_transfer", "cfo@corp.io", exp)
    res = guard.verify_action_approval({
        "action_name": "wire_transfer",
        "hitl_approval": {
            "action_id": "act-01",
            "approver_id": "cfo@corp.io",
            "expires_at": exp,
            "signature": sig,
        },
    })
    assert res.is_approved is True
    assert res.is_blocked is False


def test_missing_hitl_approval_blocked():
    guard = HITLStepUpApprovalGuard()
    res = guard.verify_action_approval({"action_name": "delete_production_cluster"})
    assert res.is_blocked is True
    assert res.violation_code == "HITL_APPROVAL_REQUIRED"


def test_forged_hitl_signature_blocked():
    guard = HITLStepUpApprovalGuard()
    res = guard.verify_action_approval({
        "action_name": "grant_org_admin",
        "hitl_approval": {
            "action_id": "act-99",
            "approver_id": "spoofed@corp.io",
            "expires_at": int(time.time()) + 300,
            "signature": "0000forgedsignature",
        },
    })
    assert res.is_blocked is True
    assert res.violation_code == "HITL_SIGNATURE_INVALID"