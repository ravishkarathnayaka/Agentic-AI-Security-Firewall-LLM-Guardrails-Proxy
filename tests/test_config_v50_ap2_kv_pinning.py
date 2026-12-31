from proxy.config import get_settings


def test_v50_ap2_kv_pinning_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_PAYMENT_MANDATE_AP2_GUARD is True
    assert settings.ENABLE_DISTRIBUTED_KV_CACHE_ENCRYPTION_GUARD is True
    assert settings.ENABLE_LLM_ROUTER_MODEL_PINNING_GUARD is True