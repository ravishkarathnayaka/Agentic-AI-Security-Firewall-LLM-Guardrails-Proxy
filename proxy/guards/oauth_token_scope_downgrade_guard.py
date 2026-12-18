"""
OAuth Token Scope Downgrade & Least-Privilege Guard
===================================================
Ensures that subagent or tool OAuth2/OIDC delegated tokens strictly attenuate
permissions (child_scopes <= parent_scopes), reject wildcard administrative
scopes, and remain within bounded short-lived TTL limits.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class OAuthScopeCheckResult:
    is_valid: bool
    is_blocked: bool
    escalated_scopes: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: Optional[str] = None


class OAuthTokenScopeDowngradeGuard:
    """Enforces monotonic OAuth2 scope attenuation across delegated agent calls."""

    FORBIDDEN_SCOPES: Set[str] = {"*", "admin:*", "iam:write_all", "root"}

    def __init__(self, max_delegated_ttl_sec: int = 900):
        self.max_delegated_ttl_sec = max_delegated_ttl_sec

    def verify_delegation(self, token_ctx: Dict[str, Any]) -> OAuthScopeCheckResult:
        if not token_ctx:
            return OAuthScopeCheckResult(is_valid=False, is_blocked=True, violation_code="OAUTH_CTX_MISSING", details="OAuth delegation context missing.")

        parent_scopes = set(token_ctx.get("parent_scopes", []))
        child_scopes = set(token_ctx.get("child_scopes", []))
        ttl_sec = int(token_ctx.get("ttl_seconds", 0))

        forbidden = sorted(child_scopes.intersection(self.FORBIDDEN_SCOPES))
        if forbidden:
            return OAuthScopeCheckResult(
                is_valid=False,
                is_blocked=True,
                escalated_scopes=forbidden,
                violation_code="OAUTH_FORBIDDEN_WILDCARD_SCOPE",
                details=f"Delegated token contains prohibited scope(s): {forbidden}."
            )

        escalated = sorted(child_scopes - parent_scopes)
        if escalated:
            return OAuthScopeCheckResult(
                is_valid=False,
                is_blocked=True,
                escalated_scopes=escalated,
                violation_code="OAUTH_SCOPE_ESCALATION",
                details=f"Child token attempted scope escalation beyond parent grant: {escalated}."
            )

        if ttl_sec <= 0 or ttl_sec > self.max_delegated_ttl_sec:
            return OAuthScopeCheckResult(
                is_valid=False,
                is_blocked=True,
                violation_code="OAUTH_TTL_EXCESSIVE",
                details=f"Delegated token TTL {ttl_sec}s exceeds ceiling {self.max_delegated_ttl_sec}s."
            )

        return OAuthScopeCheckResult(
            is_valid=True,
            is_blocked=False,
            details="OAuth delegated token strictly attenuated within least-privilege bounds."
        )