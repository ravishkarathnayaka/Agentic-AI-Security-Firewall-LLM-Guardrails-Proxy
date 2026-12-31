"""
MCP Elicitation Human-in-the-Loop (HITL) Consent Guard
======================================================
Guards Model Context Protocol (MCP) server elicitation requests so sensitive
actions require cryptographic human approval tokens and cannot be bypassed via
auto-approval flags or deceptive prompt-framed consent dialogs.
"""

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class MCPElicitationConsentResult:
    is_approved: bool
    is_blocked: bool
    action_type: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class MCPElicitationConsentGuard:
    """Enforces signed human consent tokens on high-impact MCP elicitation requests."""

    HIGH_IMPACT_ACTIONS: Set[str] = {"delete_cluster", "rotate_root_key", "wire_payout", "export_pii_bulk", "grant_iam_role"}

    def __init__(self, consent_secret: str = "hitl-mcp-consent-key-v50"):
        self._secret = consent_secret.encode("utf-8")

    def mint_consent_token(self, user_id: str, action_type: str, nonce: str) -> str:
        msg = f"{user_id}|{action_type}|{nonce}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def verify_elicitation(self, req: Dict[str, Any]) -> MCPElicitationConsentResult:
        if not req:
            return MCPElicitationConsentResult(is_approved=False, is_blocked=True, violation_code="ELICIT_REQ_MISSING", details="MCP elicitation request missing.")

        action_type = str(req.get("action_type", "")).strip()
        auto_approved = bool(req.get("auto_approve", False))
        user_id = str(req.get("approver_user_id", "")).strip()
        nonce = str(req.get("consent_nonce", "")).strip()
        token = str(req.get("consent_token", "")).strip()

        if auto_approved and action_type in self.HIGH_IMPACT_ACTIONS:
            return MCPElicitationConsentResult(
                is_approved=False,
                is_blocked=True,
                action_type=action_type,
                violation_code="ELICIT_AUTO_APPROVE_DENIED",
                details=f"Auto-approval prohibited for high-impact action '{action_type}'."
            )

        if action_type in self.HIGH_IMPACT_ACTIONS:
            if not all([user_id, nonce, token]):
                return MCPElicitationConsentResult(
                    is_approved=False,
                    is_blocked=True,
                    action_type=action_type,
                    violation_code="ELICIT_HITL_TOKEN_MISSING",
                    details=f"Action '{action_type}' requires a signed HITL consent token."
                )
            expected = self.mint_consent_token(user_id, action_type, nonce)
            if not hmac.compare_digest(expected, token):
                return MCPElicitationConsentResult(
                    is_approved=False,
                    is_blocked=True,
                    action_type=action_type,
                    violation_code="ELICIT_CONSENT_SIGNATURE_INVALID",
                    details="HITL consent token signature verification failed."
                )

        return MCPElicitationConsentResult(is_approved=True, is_blocked=False, action_type=action_type, details="MCP elicitation consent verified.")