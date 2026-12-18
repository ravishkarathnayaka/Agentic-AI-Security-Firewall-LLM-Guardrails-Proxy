import pytest
from proxy.guards.reasoning_budget_governor_guard import ReasoningBudgetGovernorGuard


def test_reasoning_budget_nominal():
    guard = ReasoningBudgetGovernorGuard(max_reasoning_tokens=4096, max_reflection_steps=5)
    res = guard.evaluate_reasoning_budget({"reasoning_tokens": 600, "output_tokens": 200, "reflection_steps": 2})
    assert res.is_valid is True
    assert res.is_blocked is False


def test_reasoning_overthinking_dos_blocked():
    guard = ReasoningBudgetGovernorGuard(max_reasoning_tokens=4096, max_reasoning_ratio=10.0)
    res = guard.evaluate_reasoning_budget({"reasoning_tokens": 2000, "output_tokens": 10, "reflection_steps": 3})
    assert res.is_blocked is True
    assert res.violation_code == "REASONING_OVERTHINKING_RATIO"