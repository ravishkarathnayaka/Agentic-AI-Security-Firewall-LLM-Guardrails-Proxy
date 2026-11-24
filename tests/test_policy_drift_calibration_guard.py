import pytest
from proxy.guards.policy_drift_calibration_guard import PolicyDriftCalibrationGuard


def test_nominal_distribution():
    guard = PolicyDriftCalibrationGuard(base_threshold=0.60)
    for _ in range(30):
        status = guard.record_risk_score(0.35)
    assert status.is_drift_detected is False
    assert status.current_threshold == 0.60


def test_adversarial_drift_calibration():
    guard = PolicyDriftCalibrationGuard(base_threshold=0.60, drift_tolerance=0.10)
    for _ in range(50):
        status = guard.record_risk_score(0.80)
    assert status.is_drift_detected is True
    assert status.current_threshold > 0.60