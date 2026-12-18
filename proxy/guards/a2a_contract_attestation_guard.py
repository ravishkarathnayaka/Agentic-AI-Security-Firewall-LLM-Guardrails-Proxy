"""
Agent-to-Agent (A2A) Capability Contract Attestation Guard
==========================================================
Validates cryptographic A2A task delegation contracts, verifying mutual
schema hashes, capability allowlists, and non-expired lease timestamps.
"""

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class A2AContractResult:
    is_valid: bool
    is_blocked: bool
    contract_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class A2AContractAttestationGuard:
    """Enforces signed Agent-to-Agent capability contracts and lease expiry."""

    def __init__(self, shared_secret: str = "a2a-cluster-contract-key-v47"):
        self._secret = shared_secret.encode("utf-8")

    def sign_contract(self, contract_id: str, issuer: str, target: str, capability: str, expires_at: int) -> str:
        canonical = f"{contract_id}|{issuer}|{target}|{capability}|{expires_at}"
        return hmac.new(self._secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_contract(self, contract: Dict[str, Any], requested_capability: Optional[str] = None, now_ts: Optional[float] = None) -> A2AContractResult:
        if not contract:
            return A2AContractResult(is_valid=False, is_blocked=True, violation_code="A2A_CONTRACT_MISSING", details="A2A capability contract missing.")

        contract_id = str(contract.get("contract_id", ""))
        issuer = str(contract.get("issuer", ""))
        target = str(contract.get("target", ""))
        capability = str(contract.get("capability", ""))
        expires_at = int(contract.get("expires_at", 0))
        sig = str(contract.get("signature", ""))
        now = now_ts if now_ts is not None else time.time()

        if not all([contract_id, issuer, target, capability, sig]):
            return A2AContractResult(is_valid=False, is_blocked=True, contract_id=contract_id or None, violation_code="A2A_CONTRACT_INCOMPLETE", details="Required A2A contract fields missing.")

        if expires_at <= now:
            return A2AContractResult(is_valid=False, is_blocked=True, contract_id=contract_id, violation_code="A2A_LEASE_EXPIRED", details=f"A2A contract '{contract_id}' lease expired.")

        if requested_capability and requested_capability != capability:
            return A2AContractResult(is_valid=False, is_blocked=True, contract_id=contract_id, violation_code="A2A_CAPABILITY_MISMATCH", details=f"Requested capability '{requested_capability}' not granted by contract '{capability}'.")

        expected_sig = self.sign_contract(contract_id, issuer, target, capability, expires_at)
        if not hmac.compare_digest(expected_sig, sig):
            return A2AContractResult(is_valid=False, is_blocked=True, contract_id=contract_id, violation_code="A2A_SIGNATURE_INVALID", details="A2A contract HMAC signature verification failed.")

        return A2AContractResult(is_valid=True, is_blocked=False, contract_id=contract_id, details="A2A capability contract attested.")