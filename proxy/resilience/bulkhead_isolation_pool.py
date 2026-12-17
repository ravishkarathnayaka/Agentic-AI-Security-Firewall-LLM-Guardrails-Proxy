"""
Per-Tenant Concurrency Bulkhead Isolation Pool
==============================================
Partitions active in-flight LLM request slots per tenant to prevent noisy-neighbor
starvation and cross-tenant Denial-of-Service amplification.
"""

from dataclasses import dataclass
from typing import Dict


@dataclass
class BulkheadAcquireResult:
    acquired: bool
    tenant_id: str
    active_slots: int
    max_slots: int
    details: str


class BulkheadIsolationPool:
    """Enforces bounded concurrent execution slots per tenant partition."""

    def __init__(self, max_concurrent_per_tenant: int = 16):
        self.max_concurrent_per_tenant = max_concurrent_per_tenant
        self._inflight: Dict[str, int] = {}

    def acquire(self, tenant_id: str) -> BulkheadAcquireResult:
        current = self._inflight.get(tenant_id, 0)
        if current >= self.max_concurrent_per_tenant:
            return BulkheadAcquireResult(
                acquired=False,
                tenant_id=tenant_id,
                active_slots=current,
                max_slots=self.max_concurrent_per_tenant,
                details=f"Tenant '{tenant_id}' bulkhead saturated ({current}/{self.max_concurrent_per_tenant})."
            )
        self._inflight[tenant_id] = current + 1
        return BulkheadAcquireResult(
            acquired=True,
            tenant_id=tenant_id,
            active_slots=current + 1,
            max_slots=self.max_concurrent_per_tenant,
            details="Bulkhead slot acquired."
        )

    def release(self, tenant_id: str) -> None:
        current = self._inflight.get(tenant_id, 0)
        self._inflight[tenant_id] = max(0, current - 1)