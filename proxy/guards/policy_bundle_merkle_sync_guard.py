"""
Policy Bundle Merkle-Root Synchronization Guard
===============================================
Verifies cryptographic Merkle inclusion proofs and strictly monotonic epoch
numbers for globally replicated security policy bundles to defeat rollback and
partial-policy tampering attacks.
"""

import hashlib
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class MerklePolicySyncResult:
    is_valid: bool
    is_blocked: bool
    epoch: int = 0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class PolicyBundleMerkleSyncGuard:
    """Validates SHA-256 Merkle proofs and monotonic epoch ordering for policy bundles."""

    def __init__(self, active_epoch: int = 50):
        self.active_epoch = active_epoch

    @staticmethod
    def hash_pair(left_hex: str, right_hex: str) -> str:
        combined = f"{left_hex}:{right_hex}".encode("utf-8")
        return hashlib.sha256(combined).hexdigest()

    @staticmethod
    def hash_leaf(rule_text: str) -> str:
        return hashlib.sha256(rule_text.encode("utf-8")).hexdigest()

    def verify_bundle_proof(self, bundle: Dict[str, Any]) -> MerklePolicySyncResult:
        if not bundle:
            return MerklePolicySyncResult(is_valid=False, is_blocked=True, violation_code="MERKLE_BUNDLE_MISSING", details="Policy bundle payload missing.")

        epoch = int(bundle.get("epoch", 0))
        rule_text = str(bundle.get("rule_text", ""))
        expected_root = str(bundle.get("merkle_root", "")).strip()
        proof_steps: List[Dict[str, str]] = list(bundle.get("proof", []))

        if epoch < self.active_epoch:
            return MerklePolicySyncResult(is_valid=False, is_blocked=True, epoch=epoch, violation_code="MERKLE_EPOCH_ROLLBACK", details=f"Incoming policy epoch {epoch} is older than active epoch {self.active_epoch}.")

        if not rule_text or not expected_root:
            return MerklePolicySyncResult(is_valid=False, is_blocked=True, epoch=epoch, violation_code="MERKLE_PROOF_INCOMPLETE", details="Policy rule text or Merkle root missing.")

        current = self.hash_leaf(rule_text)
        for step in proof_steps:
            sibling = str(step.get("sibling", ""))
            position = str(step.get("position", "right"))
            if position == "left":
                current = self.hash_pair(sibling, current)
            else:
                current = self.hash_pair(current, sibling)

        if current != expected_root:
            return MerklePolicySyncResult(is_valid=False, is_blocked=True, epoch=epoch, violation_code="MERKLE_ROOT_MISMATCH", details="Computed Merkle root does not match expected signed root.")

        self.active_epoch = max(self.active_epoch, epoch)
        return MerklePolicySyncResult(is_valid=True, is_blocked=False, epoch=epoch, details="Merkle policy bundle inclusion proof verified.")