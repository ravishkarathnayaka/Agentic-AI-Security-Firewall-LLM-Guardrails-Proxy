import pytest
from proxy.guards.agent_budget_burn_rate_guard import AgentBudgetBurnRateGuard


def test_within_budget():
    guard = AgentBudgetBurnRateGuard(max_session_tokens=5000, max_single_turn_tokens=2000)
    res = guard.record_and_check("sess_fin_01", 1200)
    assert res.is_valid is True
    assert res.tokens_consumed == 1200


def test_denial_of_wallet_blocked():
    guard = AgentBudgetBurnRateGuard(max_session_tokens=3000, max_single_turn_tokens=2000)
    assert guard.record_and_check("sess_fin_02", 1800).is_valid is True
    res2 = guard.record_and_check("sess_fin_02", 1500)
    assert res2.is_blocked is True
    assert res2.violation_code == "SESSION_TOKEN_BUDGET_EXHAUSTED"