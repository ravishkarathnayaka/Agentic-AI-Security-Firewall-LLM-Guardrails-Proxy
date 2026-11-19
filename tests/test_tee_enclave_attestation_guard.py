import time
import pytest
from proxy.guards.tee_enclave_attestation_guard import TEEEnclaveAttestationGuard


def test_valid_sgx_attestation_quote():
    guard = TEEEnclaveAttestationGuard()
    payload = {
        "enclave_type": "Intel-SGX",
        "mrsigner": "mrsigner_intel_production_sec_root_9941a8",
        "timestamp": time.time(),
        "pcrs": {f"pcr_{i}": "a" * 64 for i in [0, 1, 2, 8]},
        "raw_quote_hex": "f0" * 128
    }
    res = guard.verify_quote(payload)
    assert res.is_valid is True
    assert res.is_blocked is False
    assert res.pcr_verified is True
    assert res.enclave_type == "Intel-SGX"


def test_expired_attestation_quote():
    guard = TEEEnclaveAttestationGuard(max_quote_age_sec=60.0)
    payload = {
        "enclave_type": "AMD-SEV-SNP",
        "mrsigner": "mrsigner_amd_sev_snp_ark_ask_v2_f81c90",
        "timestamp": time.time() - 3600.0,
        "pcrs": {f"pcr_{i}": "b" * 64 for i in [0, 1, 2, 8]},
        "raw_quote_hex": "e1" * 128
    }
    res = guard.verify_quote(payload)
    assert res.is_blocked is True
    assert res.violation_code == "TEE_QUOTE_EXPIRED"


def test_untrusted_mrsigner():
    guard = TEEEnclaveAttestationGuard()
    payload = {
        "enclave_type": "AWS-Nitro",
        "mrsigner": "mrsigner_unknown_adversary_forgery",
        "timestamp": time.time(),
        "pcrs": {f"pcr_{i}": "c" * 64 for i in [0, 1, 2, 8]},
        "raw_quote_hex": "d2" * 128
    }
    res = guard.verify_quote(payload)
    assert res.is_blocked is True
    assert res.violation_code == "TEE_UNTRUSTED_MRSIGNER"