import pytest
from proxy.telemetry.tee_attestation_logger import TEEAttestationLogger


def test_attestation_log_append():
    logger = TEEAttestationLogger()
    h1 = logger.record_attestation("Intel-SGX", "meas_hash_1", "PCR_OK")
    h2 = logger.record_attestation("AMD-SEV-SNP", "meas_hash_2", "PCR_OK")
    assert logger.total_records() == 2
    assert logger.get_latest_hash() == h2
    assert h1 != h2