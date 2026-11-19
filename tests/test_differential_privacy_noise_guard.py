import pytest
from proxy.guards.differential_privacy_noise_guard import DifferentialPrivacyNoiseGuard


def test_laplace_noise_injection():
    guard = DifferentialPrivacyNoiseGuard(epsilon=1.0, max_l2_sensitivity=1.0)
    original = [0.5, -0.3, 0.8, 0.1]
    res = guard.apply_laplace_noise(original)
    assert res.is_valid is True
    assert res.is_blocked is False
    assert len(res.perturbed_vector) == len(original)
    assert res.epsilon_consumed == 1.0


def test_dp_budget_exhaustion():
    guard = DifferentialPrivacyNoiseGuard(epsilon=5.0, max_budget_epsilon=8.0)
    res1 = guard.apply_laplace_noise([1.0, 2.0])
    assert res1.is_valid is True
    res2 = guard.apply_laplace_noise([1.0, 2.0])
    assert res2.is_blocked is True
    assert res2.violation_code == "DP_BUDGET_EXHAUSTED"