import pytest
from proxy.resilience.bulkhead_isolation_pool import BulkheadIsolationPool


def test_bulkhead_slot_isolation():
    pool = BulkheadIsolationPool(max_concurrent_per_tenant=2)
    assert pool.acquire("tenant_a").acquired is True
    assert pool.acquire("tenant_a").acquired is True
    assert pool.acquire("tenant_a").acquired is False
    # Tenant B unaffected
    assert pool.acquire("tenant_b").acquired is True
    pool.release("tenant_a")
    assert pool.acquire("tenant_a").acquired is True