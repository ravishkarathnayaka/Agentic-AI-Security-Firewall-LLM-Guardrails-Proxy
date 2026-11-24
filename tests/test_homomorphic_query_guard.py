import pytest
from proxy.guards.homomorphic_query_guard import HomomorphicQueryGuard


def test_valid_ckks_homomorphic_query():
    guard = HomomorphicQueryGuard()
    payload = {"scheme": "CKKS", "ciphertext_data": "f0" * 64}
    res = guard.verify_homomorphic_query(payload)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_unsupported_homomorphic_scheme():
    guard = HomomorphicQueryGuard()
    payload = {"scheme": "INSECURE_CIPHER", "ciphertext_data": "f0" * 64}
    res = guard.verify_homomorphic_query(payload)
    assert res.is_blocked is True
    assert res.violation_code == "UNSUPPORTED_HOMOMORPHIC_SCHEME"