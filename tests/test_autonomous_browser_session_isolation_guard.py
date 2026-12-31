import pytest
from proxy.guards.autonomous_browser_session_isolation_guard import AutonomousBrowserSessionIsolationGuard


def test_isolated_ephemeral_browser_session_allowed():
    guard = AutonomousBrowserSessionIsolationGuard()
    res = guard.inspect_browser_session({
        "tenant_id": "acme",
        "context_id": "ctx:acme:run01",
        "ephemeral_profile": True,
        "credential_autofill_enabled": False,
        "shared_cookie_jar": False,
        "target_url": "https://docs.example.com"
    })
    assert res.is_valid is True
    assert res.is_blocked is False


def test_browser_autofill_and_shared_cookie_blocked():
    guard = AutonomousBrowserSessionIsolationGuard()
    res = guard.inspect_browser_session({
        "tenant_id": "acme",
        "context_id": "ctx:acme:run02",
        "ephemeral_profile": True,
        "credential_autofill_enabled": True,
        "shared_cookie_jar": False,
        "target_url": "https://portal.example.com"
    })
    assert res.is_blocked is True
    assert res.violation_code == "BROWSER_AUTOFILL_PROHIBITED"