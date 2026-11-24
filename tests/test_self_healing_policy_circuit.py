import pytest
from proxy.resilience.self_healing_policy_circuit import SelfHealingPolicyCircuit


def test_candidate_policy_promotion():
    circuit = SelfHealingPolicyCircuit(min_pass_rate=0.90)
    res = circuit.evaluate_candidate_policy("rule_sql_tighten_v45", {"passes": 95, "failures": 5})
    assert res.is_safe_to_deploy is True
    assert res.recommendation == "PROMOTE_TO_PRODUCTION"


def test_flawed_policy_quarantine():
    circuit = SelfHealingPolicyCircuit(min_pass_rate=0.90)
    res = circuit.evaluate_candidate_policy("rule_overly_strict", {"passes": 60, "failures": 40})
    assert res.is_safe_to_deploy is False
    assert res.recommendation == "QUARANTINE_RULE_MUTATION"