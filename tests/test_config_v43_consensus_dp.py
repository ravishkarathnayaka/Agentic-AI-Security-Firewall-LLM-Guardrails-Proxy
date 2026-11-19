from proxy.config import get_settings


def test_v43_consensus_and_dp_settings():
    settings = get_settings()
    assert settings.ENABLE_BYZANTINE_CONSENSUS_VOTING_GUARD is True
    assert settings.ENABLE_DIFFERENTIAL_PRIVACY_NOISE_GUARD is True