from proxy.config import get_settings


def test_v44_params_and_glitch_settings():
    settings = get_settings()
    assert settings.ENABLE_TOOL_PARAM_INVARIANT_GUARD is True
    assert settings.ENABLE_VISUAL_GLITCH_INJECTION_GUARD is True