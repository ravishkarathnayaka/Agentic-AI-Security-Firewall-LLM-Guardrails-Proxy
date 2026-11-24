from proxy.config import get_settings


def test_v44_zero_and_cache_settings():
    settings = get_settings()
    assert settings.ENABLE_MEMORY_ZEROIZATION_GUARD is True
    assert settings.ENABLE_SEMANTIC_CACHE_ISOLATION_GUARD is True