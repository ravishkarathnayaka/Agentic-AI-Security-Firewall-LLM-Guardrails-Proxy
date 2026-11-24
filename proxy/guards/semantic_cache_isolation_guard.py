"""
Cross-Tenant Semantic Cache Bleed & Partitioning Guard
======================================================
Enforces cryptographic salt partitioning per tenant ID on embedding-based
vector semantic caches, preventing cross-tenant leakage via cache probing.
"""

import hashlib
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class CachePartitionResult:
    is_valid: bool
    is_blocked: bool
    partition_key: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class SemanticCacheIsolationGuard:
    """Isolates semantic cache lookups by tenant-specific HMAC partition keys."""

    def __init__(self, master_cache_salt: str = "semantic-cache-master-salt-2026"):
        self.master_cache_salt = master_cache_salt
        self._tenant_partitions: Set[str] = set()

    def derive_partition_key(self, tenant_id: str, prompt: str) -> str:
        payload = f"{self.master_cache_salt}:{tenant_id}:{prompt.strip().lower()}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def validate_cache_access(self, requested_tenant_id: str, target_partition_key: str, prompt: str) -> CachePartitionResult:
        if not requested_tenant_id:
            return CachePartitionResult(
                is_valid=False,
                is_blocked=True,
                violation_code="TENANT_ID_MISSING",
                details="Tenant context required for isolated semantic cache access."
            )

        expected_key = self.derive_partition_key(requested_tenant_id, prompt)
        if target_partition_key != expected_key:
            return CachePartitionResult(
                is_valid=False,
                is_blocked=True,
                partition_key=target_partition_key,
                violation_code="CROSS_TENANT_CACHE_POISONING_ATTEMPT",
                details="Partition key signature mismatch: cross-tenant cache access denied."
            )

        return CachePartitionResult(
            is_valid=True,
            is_blocked=False,
            partition_key=expected_key,
            details="Cache partition isolation validated."
        )