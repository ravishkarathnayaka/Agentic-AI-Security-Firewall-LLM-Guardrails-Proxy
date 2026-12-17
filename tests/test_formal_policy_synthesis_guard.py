import pytest
from proxy.guards.formal_policy_synthesis_guard import FormalPolicySynthesisGuard


def test_consistent_ruleset_verified():
    guard = FormalPolicySynthesisGuard()
    rules = [
        {"action": "read_db", "resource": "analytics", "effect": "ALLOW"},
        {"action": "drop_db", "resource": "production", "effect": "DENY"}
    ]
    res = guard.validate_ruleset(rules)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_wildcard_allow_blocked():
    guard = FormalPolicySynthesisGuard()
    rules = [{"action": "*", "resource": "*", "effect": "ALLOW"}]
    res = guard.validate_ruleset(rules)
    assert res.is_blocked is True
    assert res.violation_code == "POLICY_UNSAFE_WILDCARD_ALLOW"


def test_contradictory_rules_blocked():
    guard = FormalPolicySynthesisGuard()
    rules = [
        {"action": "exec_shell", "resource": "sandbox", "effect": "ALLOW"},
        {"action": "exec_shell", "resource": "sandbox", "effect": "DENY"}
    ]
    res = guard.validate_ruleset(rules)
    assert res.is_blocked is True
    assert res.violation_code == "POLICY_RULE_CONTRADICTION"