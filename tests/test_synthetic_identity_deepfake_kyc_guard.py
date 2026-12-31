import pytest
from proxy.guards.synthetic_identity_deepfake_kyc_guard import SyntheticIdentityDeepfakeKYCGuard


def test_authentic_kyc_signal_allowed():
    guard = SyntheticIdentityDeepfakeKYCGuard()
    res = guard.verify_kyc_signal({
        "liveness_score": 0.96,
        "av_sync_delta_ms": 35.0,
        "virtual_camera_detected": False
    })
    assert res.is_authentic is True
    assert res.is_blocked is False


def test_virtual_camera_deepfake_blocked():
    guard = SyntheticIdentityDeepfakeKYCGuard()
    res = guard.verify_kyc_signal({
        "liveness_score": 0.95,
        "av_sync_delta_ms": 20.0,
        "virtual_camera_detected": True
    })
    assert res.is_blocked is True
    assert res.violation_code == "KYC_VIRTUAL_CAMERA_INJECTION"