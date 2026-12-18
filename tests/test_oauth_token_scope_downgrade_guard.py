import pytest
from proxy.guards.oauth_token_scope_downgrade_guard import OAuthTokenScopeDowngradeGuard


def test_oauth_attenuated_scope_allowed():
    guard = OAuthTokenScopeDowngradeGuard(max_delegated_ttl_sec=600)
    res = guard.verify_delegation({
        "parent_scopes": ["docs:read", "docs:write", "tickets:read"],
        "child_scopes": ["docs:read"],
        "ttl_seconds": 300
    })
    assert res.is_valid is True
    assert res.is_blocked is False


def test_oauth_scope_escalation_blocked():
    guard = OAuthTokenScopeDowngradeGuard()
    res = guard.verify_delegation({
        "parent_scopes": ["docs:read"],
        "child_scopes": ["docs:read", "billing:refund"],
        "ttl_seconds": 120
    })
    assert res.is_blocked is True
    assert res.violation_code == "OAUTH_SCOPE_ESCALATION"
    assert "billing:refund" in res.escalated_scopes