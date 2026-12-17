"""
Quantum-Resilient Ephemeral Signature Key Rotation Guard
========================================================
Enforces epoch-bounded ML-DSA (Dilithium) and SLH-DSA signing key rotation
across autonomous agent meshes, rejecting expired epochs and revoked key IDs.
"""

import hashlib
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class QuantumRotationResult:
    is_valid: bool
    is_blocked: bool
    key_id: Optional[str] = None
    epoch: int = 0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class QuantumSignatureRotationGuard:
    """Validates ML-DSA / SLH-DSA key epochs and rejects revoked or stale keys."""

    APPROVED_SIG_ALGS: Set[str] = {"ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-192f", "FALCON-1024"}

    def __init__(self, current_epoch: int = 46, max_epoch_skew: int = 1):
        self.current_epoch = current_epoch
        self.max_epoch_skew = max_epoch_skew
        self._revoked_keys: Set[str] = set()

    def revoke_key(self, key_id: str) -> None:
        self._revoked_keys.add(key_id)

    def verify_signature_envelope(self, envelope: Dict[str, Any]) -> QuantumRotationResult:
        if not envelope:
            return QuantumRotationResult(is_valid=False, is_blocked=True, violation_code="QROT_ENVELOPE_MISSING", details="Signature envelope missing.")

        alg = envelope.get("algorithm", "")
        key_id = envelope.get("key_id", "")
        epoch = int(envelope.get("epoch", -1))
        sig_hex = envelope.get("signature_hex", "")

        if alg not in self.APPROVED_SIG_ALGS:
            return QuantumRotationResult(is_valid=False, is_blocked=True, key_id=key_id, epoch=epoch, violation_code="QROT_UNAPPROVED_ALGORITHM", details=f"Signature algorithm '{alg}' is not NIST PQC approved.")

        if not key_id or key_id in self._revoked_keys:
            return QuantumRotationResult(is_valid=False, is_blocked=True, key_id=key_id, epoch=epoch, violation_code="QROT_KEY_REVOKED", details=f"Signing key '{key_id}' is revoked or empty.")

        if abs(self.current_epoch - epoch) > self.max_epoch_skew:
            return QuantumRotationResult(is_valid=False, is_blocked=True, key_id=key_id, epoch=epoch, violation_code="QROT_EPOCH_EXPIRED", details=f"Key epoch {epoch} outside permitted window around epoch {self.current_epoch}.")

        if not sig_hex or len(sig_hex) < 64:
            return QuantumRotationResult(is_valid=False, is_blocked=True, key_id=key_id, epoch=epoch, violation_code="QROT_SIGNATURE_MALFORMED", details="Quantum signature bytes truncated.")

        return QuantumRotationResult(is_valid=True, is_blocked=False, key_id=key_id, epoch=epoch, details="Post-quantum signature epoch verified.")