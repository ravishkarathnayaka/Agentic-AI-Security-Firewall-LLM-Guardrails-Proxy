import pytest
from proxy.guards.prompt_cache_timing_shield_guard import PromptCacheTimingShieldGuard


def test_kv_cache_isolated_request_allowed():
    guard = PromptCacheTimingShieldGuard(min_jitter_ms=10.0)
    res = guard.inspect_cache_request({
        "tenant_id": "acme",
        "cache_namespace": "tenant:acme:v1",
        "prefix_hash": "abc123",
        "jitter_ms": 15.0,
        "shared_pool": False
    })
    assert res.is_valid is True
    assert res.salted_cache_key is not None


def test_kv_cache_shared_pool_blocked():
    guard = PromptCacheTimingShieldGuard()
    res = guard.inspect_cache_request({
        "tenant_id": "acme",
        "cache_namespace": "global:shared",
        "prefix_hash": "abc123",
        "jitter_ms": 20.0,
        "shared_pool": True
    })
    assert res.is_blocked is True
    assert res.violation_code == "KV_CROSS_TENANT_CACHE_RISK"