import pytest
from proxy.guards.cryptographic_provenance_watermark_guard import CryptographicProvenanceWatermarkGuard


def test_provenance_watermark_roundtrip():
    guard = CryptographicProvenanceWatermarkGuard()
    tag = guard.generate_watermark("req_123", "Verified security summary.")
    res = guard.verify_watermark("req_123", "Verified security summary.", tag)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_provenance_tamper_rejected():
    guard = CryptographicProvenanceWatermarkGuard()
    tag = guard.generate_watermark("req_123", "Approved amount: $10")
    res = guard.verify_watermark("req_123", "Approved amount: $100000", tag)
    assert res.is_blocked is True
    assert res.violation_code == "PROVENANCE_TAMPER_DETECTED"