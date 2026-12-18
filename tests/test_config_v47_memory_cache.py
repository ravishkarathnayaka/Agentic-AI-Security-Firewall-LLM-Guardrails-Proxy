from proxy.config import get_settings


def test_v47_memory_gc_and_kv_cache_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_MEMORY_TTL_GC_GUARD is True
    assert settings.ENABLE_PROMPT_CACHE_TIMING_SHIELD_GUARD is True