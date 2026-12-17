from proxy.config import get_settings


def test_v46_cfg_and_smuggling_settings():
    settings = get_settings()
    assert settings.ENABLE_PROMPT_GRAMMAR_CFG_GUARD is True
    assert settings.ENABLE_TOKEN_SMUGGLING_ENTROPY_GUARD is True