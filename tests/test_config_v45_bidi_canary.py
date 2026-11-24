from proxy.config import get_settings


def test_v45_bidi_and_canary_chain_settings():
    settings = get_settings()
    assert settings.ENABLE_BIDI_UNICODE_OVERRIDE_GUARD is True
    assert settings.ENABLE_CANARY_HASH_CHAIN_GUARD is True