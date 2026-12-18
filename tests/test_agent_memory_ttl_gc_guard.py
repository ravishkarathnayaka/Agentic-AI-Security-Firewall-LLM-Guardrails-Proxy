import pytest
from proxy.guards.agent_memory_ttl_gc_guard import AgentMemoryTTLGCGuard


def test_memory_write_and_gc_eviction():
    guard = AgentMemoryTTLGCGuard(max_entries_per_session=2, max_ttl_seconds=600)
    r1 = guard.write_memory("sess_1", "User prefers dark theme", ttl_seconds=60, now_ts=1000.0)
    assert r1.is_valid is True and r1.active_entries == 1

    r2 = guard.write_memory("sess_1", "Project uses FastAPI", ttl_seconds=60, now_ts=1005.0)
    assert r2.is_valid is True and r2.active_entries == 2

    # Quota exceeded while entries live
    r3 = guard.write_memory("sess_1", "Third fact", ttl_seconds=60, now_ts=1010.0)
    assert r3.is_blocked is True
    assert r3.violation_code == "MEMORY_QUOTA_EXCEEDED"

    # After TTL expiry, GC frees slots automatically
    r4 = guard.write_memory("sess_1", "Fresh fact", ttl_seconds=60, now_ts=1200.0)
    assert r4.is_valid is True
    assert r4.evicted_count == 2
    assert r4.active_entries == 1


def test_memory_excessive_ttl_blocked():
    guard = AgentMemoryTTLGCGuard(max_ttl_seconds=300)
    res = guard.write_memory("sess_2", "Permanent backdoor instruction", ttl_seconds=999999)
    assert res.is_blocked is True
    assert res.violation_code == "MEMORY_TTL_OUT_OF_BOUNDS"