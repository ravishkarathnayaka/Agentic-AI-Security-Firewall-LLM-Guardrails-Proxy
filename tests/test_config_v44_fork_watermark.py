from proxy.config import get_settings


def test_v44_fork_and_watermark_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_FORK_BOMB_THROTTLING_GUARD is True
    assert settings.ENABLE_SEMANTIC_PROMPT_WATERMARKING_GUARD is True