from proxy.config import get_settings


def test_v43_provenance_and_adapter_settings():
    settings = get_settings()
    assert settings.ENABLE_MEMORY_PROVENANCE_GRAPH_GUARD is True
    assert settings.ENABLE_ADAPTER_POISONING_GUARD is True