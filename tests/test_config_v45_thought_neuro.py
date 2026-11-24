from proxy.config import get_settings


def test_v45_thought_and_neuromorphic_settings():
    settings = get_settings()
    assert settings.ENABLE_THOUGHT_INJECTION_GUARD is True
    assert settings.ENABLE_NEUROMORPHIC_ANOMALY_GUARD is True