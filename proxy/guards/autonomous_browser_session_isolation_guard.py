"""
Autonomous Browser Session Isolation Guard
==========================================
Enforces strict per-tenant browser context partitioning for computer-use and
browser-use agents, blocking shared cookie jars, password-manager autofill,
and cross-origin session leakage.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class BrowserSessionIsolationResult:
    is_valid: bool
    is_blocked: bool
    context_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AutonomousBrowserSessionIsolationGuard:
    """Validates isolated ephemeral browser contexts for autonomous web agents."""

    FORBIDDEN_SCHEMES: Set[str] = {"file:", "chrome:", "edge:", "about:config", "javascript:"}

    def inspect_browser_session(self, session: Dict[str, Any]) -> BrowserSessionIsolationResult:
        if not session:
            return BrowserSessionIsolationResult(is_valid=False, is_blocked=True, violation_code="BROWSER_SESSION_MISSING", details="Browser session descriptor missing.")

        tenant_id = str(session.get("tenant_id", "")).strip()
        context_id = str(session.get("context_id", "")).strip()
        ephemeral = bool(session.get("ephemeral_profile", False))
        autofill = bool(session.get("credential_autofill_enabled", False))
        shared_cookies = bool(session.get("shared_cookie_jar", False))
        target_url = str(session.get("target_url", "")).strip().lower()

        if not tenant_id or not context_id.startswith(f"ctx:{tenant_id}:"):
            return BrowserSessionIsolationResult(
                is_valid=False,
                is_blocked=True,
                context_id=context_id or None,
                violation_code="BROWSER_TENANT_CONTEXT_MISMATCH",
                details=f"Browser context '{context_id}' is not bound to tenant '{tenant_id}'."
            )

        if not ephemeral or shared_cookies:
            return BrowserSessionIsolationResult(
                is_valid=False,
                is_blocked=True,
                context_id=context_id,
                violation_code="BROWSER_NON_EPHEMERAL_PROFILE",
                details="Autonomous browser agents require ephemeral profiles without shared cookie jars."
            )

        if autofill:
            return BrowserSessionIsolationResult(
                is_valid=False,
                is_blocked=True,
                context_id=context_id,
                violation_code="BROWSER_AUTOFILL_PROHIBITED",
                details="Password-manager credential autofill must be disabled in agent browser sandboxes."
            )

        for scheme in self.FORBIDDEN_SCHEMES:
            if target_url.startswith(scheme):
                return BrowserSessionIsolationResult(
                    is_valid=False,
                    is_blocked=True,
                    context_id=context_id,
                    violation_code="BROWSER_FORBIDDEN_SCHEME",
                    details=f"Navigation to privileged scheme '{scheme}' is blocked."
                )

        return BrowserSessionIsolationResult(
            is_valid=True,
            is_blocked=False,
            context_id=context_id,
            details="Ephemeral tenant-isolated browser session verified."
        )