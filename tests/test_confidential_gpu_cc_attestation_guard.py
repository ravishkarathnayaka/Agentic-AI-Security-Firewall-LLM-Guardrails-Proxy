import pytest
from proxy.guards.confidential_gpu_cc_attestation_guard import ConfidentialGPUCCAttestationGuard


def test_gpu_cc_quote_valid():
    guard = ConfidentialGPUCCAttestationGuard()
    res = guard.verify_gpu_quote({
        "gpu_arch": "BLACKWELL_B200_CC",
        "rim_digest": "rim:sha384:b200-prod-v50-golden",
        "debug_fuse_enabled": False,
        "quote_age_seconds": 45,
        "spdm_channel_verified": True
    })
    assert res.is_attested is True
    assert res.is_blocked is False


def test_gpu_cc_debug_fuse_blocked():
    guard = ConfidentialGPUCCAttestationGuard()
    res = guard.verify_gpu_quote({
        "gpu_arch": "HOPPER_H100_CC",
        "rim_digest": "rim:sha384:h100-prod-v50-golden",
        "debug_fuse_enabled": True,
        "quote_age_seconds": 10,
        "spdm_channel_verified": True
    })
    assert res.is_blocked is True
    assert res.violation_code == "GPU_CC_DEBUG_FUSE_ACTIVE"