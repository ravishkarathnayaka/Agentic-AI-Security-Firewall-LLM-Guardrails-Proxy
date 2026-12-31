"""
Distributed KV-Cache Encryption & Nonce Uniqueness Guard
========================================================
Ensures disaggregated LLM KV-cache blocks transferred across inference nodes
are encrypted under tenant-scoped AEAD ciphers (AES-256-GCM / ChaCha20-Poly1305)
with strictly non-reused initialization vectors (IVs).
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class KVCacheEncryptionResult:
    is_valid: bool
    is_blocked: bool
    key_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class DistributedKVCacheEncryptionGuard:
    """Enforces tenant-scoped AEAD encryption and unique IVs on disaggregated KV-cache blocks."""

    APPROVED_CIPHERS: Set[str] = {"AES-256-GCM", "CHACHA20-POLY1305"}

    def __init__(self):
        self._used_ivs: Set[str] = set()

    def verify_kv_block(self, block: Dict[str, Any]) -> KVCacheEncryptionResult:
        if not block:
            return KVCacheEncryptionResult(is_valid=False, is_blocked=True, violation_code="KV_ENC_BLOCK_MISSING", details="KV-cache encryption metadata missing.")

        tenant_id = str(block.get("tenant_id", "")).strip()
        cipher = str(block.get("cipher", "")).upper().strip()
        key_id = str(block.get("key_id", "")).strip()
        iv_hex = str(block.get("iv_hex", "")).strip()
        plaintext = bool(block.get("plaintext_fallback", False))

        if plaintext or cipher not in self.APPROVED_CIPHERS:
            return KVCacheEncryptionResult(is_valid=False, is_blocked=True, key_id=key_id or None, violation_code="KV_ENC_UNENCRYPTED_BLOCK", details=f"Disaggregated KV-cache block must use approved AEAD cipher, got '{cipher}'.")

        if not tenant_id or not key_id.startswith(f"kms:{tenant_id}:"):
            return KVCacheEncryptionResult(is_valid=False, is_blocked=True, key_id=key_id or None, violation_code="KV_ENC_KEY_TENANT_MISMATCH", details=f"Key '{key_id}' is not scoped to tenant '{tenant_id}'.")

        iv_key = f"{key_id}:{iv_hex}"
        if len(iv_hex) < 24 or iv_key in self._used_ivs:
            return KVCacheEncryptionResult(is_valid=False, is_blocked=True, key_id=key_id, violation_code="KV_ENC_IV_REUSE_OR_SHORT", details="AEAD initialization vector is too short or reused.")

        self._used_ivs.add(iv_key)
        return KVCacheEncryptionResult(is_valid=True, is_blocked=False, key_id=key_id, details="Disaggregated KV-cache AEAD envelope verified.")