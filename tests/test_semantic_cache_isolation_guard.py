import pytest
from proxy.guards.semantic_cache_isolation_guard import SemanticCacheIsolationGuard


def test_valid_tenant_partition_access():
    guard = SemanticCacheIsolationGuard()
    key = guard.derive_partition_key("tenant_acme", "what is quantum computing")
    res = guard.validate_cache_access("tenant_acme", key, "what is quantum computing")
    assert res.is_valid is True
    assert res.is_blocked is False


def test_cross_tenant_bleed_blocked():
    guard = SemanticCacheIsolationGuard()
    key_acme = guard.derive_partition_key("tenant_acme", "financial report summary")
    res = guard.validate_cache_access("tenant_corp_b", key_acme, "financial report summary")
    assert res.is_blocked is True
    assert res.violation_code == "CROSS_TENANT_CACHE_POISONING_ATTEMPT"