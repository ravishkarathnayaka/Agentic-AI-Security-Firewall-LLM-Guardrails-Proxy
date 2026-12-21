"""
Human-in-the-Loop (HITL) Step-Up Approval Gate Guard
====================================================
Requires a cryptographically signed, unexpired human approver attestation token
before executing irreversible high-impact agent actions (wire transfers,
production deployments, bulk deletions, IAM role grants).
"""

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class HITLApprovalResult:
    is_approved: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    approver_id: Optional[str] = None
    details: str = ""


class HITLStepUpApprovalGuard:
    """Enforces signed human step-up authorization for high-blast-radius actions."""

    HIGH_RISK_ACTIONS: Set[str] = {
        "wire_transfer",
        "delete_production_cluster",
        "grant_org_admin",
        "rotate_root_kms_key",
        "export_customer_pii_bulk",
    }

    def __init__(self, signing_secret: str = "hitl-stepup-hmac-key-v48"):
        self.signing_secret = signing_secret

    def mint_approval_signature(self, action_id: str, action_name: str, approver_id: str, expires_at: int) -> str:
        msg = f"{action_id}:{action_name}:{approver_id}:{expires_at}".encode("utf-8")
        return hmac.new(self.signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def verify_action_approval(self, request: Dict[str, Any]) -> HITLApprovalResult:
        action_name = str(request.get("action_name", "")).strip()
        if action_name not in self.HIGH_RISK_ACTIONS:
            return HITLApprovalResult(
                is_approved=True,
                is_blocked=False,
                details=f"Action '{action_name}' does not require HITL step-up approval.",
            )

        approval = request.get("hitl_approval")
        if not isinstance(approval, dict):
            return HITLApprovalResult(
                is_approved=False,
                is_blocked=True,
                violation_code="HITL_APPROVAL_REQUIRED",
                details=f"High-risk action '{action_name}' requires signed human step-up approval.",
            )

        action_id = str(approval.get("action_id", ""))
        approver_id = str(approval.get("approver_id", ""))
        expires_at = int(approval.get("expires_at", 0))
        signature = str(approval.get("signature", ""))

        if time.time() > expires_at:
            return HITLApprovalResult(
                is_approved=False,
                is_blocked=True,
                approver_id=approver_id,
                violation_code="HITL_APPROVAL_EXPIRED",
                details="Human step-up approval token has expired.",
            )

        expected = self.mint_approval_signature(action_id, action_name, approver_id, expires_at)
        if not hmac.compare_digest(signature, expected):
            return HITLApprovalResult(
                is_approved=False,
                is_blocked=True,
                approver_id=approver_id,
                violation_code="HITL_SIGNATURE_INVALID",
                details="Invalid cryptographic signature on HITL approval token.",
            )

        return HITLApprovalResult(
            is_approved=True,
            is_blocked=False,
            approver_id=approver_id,
            details=f"HITL approval verified for '{action_name}' by '{approver_id}'.",
        )