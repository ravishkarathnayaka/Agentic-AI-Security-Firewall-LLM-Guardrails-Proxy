from proxy.config import get_settings


def test_v50_browser_gpu_consent_settings():
    settings = get_settings()
    assert settings.ENABLE_AUTONOMOUS_BROWSER_SESSION_ISOLATION_GUARD is True
    assert settings.ENABLE_CONFIDENTIAL_GPU_CC_ATTESTATION_GUARD is True
    assert settings.ENABLE_MCP_ELICITATION_CONSENT_GUARD is True