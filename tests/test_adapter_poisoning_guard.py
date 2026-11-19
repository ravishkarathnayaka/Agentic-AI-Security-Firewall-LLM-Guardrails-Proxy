import pytest
from proxy.guards.adapter_poisoning_guard import AdapterPoisoningGuard


def test_benign_adapter():
    guard = AdapterPoisoningGuard(max_spectral_norm=5.0)
    meta = {"delta_weights": [0.1, 0.2, -0.1, 0.05]}
    res = guard.inspect_adapter_weights(meta)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_poisoned_weight_explosion():
    guard = AdapterPoisoningGuard(max_spectral_norm=5.0)
    meta = {"delta_weights": [4.0, 4.0, 3.5]} # Frobenius = sqrt(16+16+12.25) = ~6.65 > 5.0
    res = guard.inspect_adapter_weights(meta)
    assert res.is_blocked is True
    assert res.violation_code == "ADAPTER_SPECTRAL_ANOMALY"