import pytest
from proxy.guards.quantum_signature_rotation_guard import QuantumSignatureRotationGuard


def test_valid_ml_dsa_epoch():
    guard = QuantumSignatureRotationGuard(current_epoch=46, max_epoch_skew=1)
    env = {"algorithm": "ML-DSA-87", "key_id": "mldsa_key_046", "epoch": 46, "signature_hex": "ab" * 64}
    res = guard.verify_signature_envelope(env)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_expired_epoch_rejected():
    guard = QuantumSignatureRotationGuard(current_epoch=46, max_epoch_skew=1)
    env = {"algorithm": "ML-DSA-65", "key_id": "mldsa_key_040", "epoch": 40, "signature_hex": "ab" * 64}
    res = guard.verify_signature_envelope(env)
    assert res.is_blocked is True
    assert res.violation_code == "QROT_EPOCH_EXPIRED"


def test_revoked_key_rejected():
    guard = QuantumSignatureRotationGuard(current_epoch=46)
    guard.revoke_key("compromised_key_01")
    env = {"algorithm": "ML-DSA-87", "key_id": "compromised_key_01", "epoch": 46, "signature_hex": "cd" * 64}
    res = guard.verify_signature_envelope(env)
    assert res.is_blocked is True
    assert res.violation_code == "QROT_KEY_REVOKED"