"""
Prompt KV-Cache Timing Side-Channel Shield Guard
================================================
Mitigates cross-tenant KV-cache prefix-probing timing side channels by
validating tenant-salted cache namespaces and enforcing jitter floors.
"""

import hashlib
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class CacheTimingShieldResult:
    is_valid: bool
    is_blocked: bool
    salted_cache_key: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class PromptCacheTimingShieldGuard:
    """Prevents cross-tenant KV-cache sharing and prefix timing side-channel probing."""

    def __init__(self, min_jitter_ms: float = 12.0, max_prefix_probes_per_tenant: int = 20):
        self.min_jitter_ms = min_jitter_ms
        self.max_prefix_probes_per_tenant = max_prefix_probes_per_tenant
        self._probe_counts: Dict[str, int] = {}

    def compute_salted_key(self, tenant_id: str, prefix_hash: str) -> str:
        raw = f"{tenant_id}::{prefix_hash}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def inspect_cache_request(self, req: Dict[str, Any]) -> CacheTimingShieldResult:
        if not req:
            return CacheTimingShieldResult(is_valid=False, is_blocked=True, violation_code="KV_CACHE_META_MISSING", details="KV-cache request metadata missing.")

        tenant_id = str(req.get("tenant_id", "")).strip()
        cache_namespace = str(req.get("cache_namespace", "")).strip()
        prefix_hash = str(req.get("prefix_hash", "default"))
        jitter_ms = float(req.get("jitter_ms", 0.0))
        shared_pool = bool(req.get("shared_pool", False))

        if not tenant_id:
            return CacheTimingShieldResult(is_valid=False, is_blocked=True, violation_code="KV_TENANT_UNBOUND", details="KV-cache lookup must specify an authenticated tenant_id.")

        if shared_pool or (cache_namespace and not cache_namespace.startswith(f"tenant:{tenant_id}:")):
            return CacheTimingShieldResult(
                is_valid=False,
                is_blocked=True,
                violation_code="KV_CROSS_TENANT_CACHE_RISK",
                details=f"Cross-tenant KV-cache sharing prohibited for tenant '{tenant_id}'."
            )

        if jitter_ms < self.min_jitter_ms:
            return CacheTimingShieldResult(
                is_valid=False,
                is_blocked=True,
                violation_code="KV_INSUFFICIENT_TIMING_JITTER",
                details=f"Configured jitter {jitter_ms}ms is below side-channel floor {self.min_jitter_ms}ms."
            )

        count = self._probe_counts.get(tenant_id, 0) + 1
        self._probe_counts[tenant_id] = count
        if count > self.max_prefix_probes_per_tenant:
            return CacheTimingShieldResult(
                is_valid=False,
                is_blocked=True,
                violation_code="KV_PREFIX_PROBING_FLOOD",
                details=f"Tenant '{tenant_id}' exceeded KV-cache prefix probe budget."
            )

        salted = self.compute_salted_key(tenant_id, prefix_hash)
        return CacheTimingShieldResult(
            is_valid=True,
            is_blocked=False,
            salted_cache_key=salted,
            details="Tenant-isolated KV-cache request and timing jitter verified."
        )