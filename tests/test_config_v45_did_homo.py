from proxy.config import get_settings


def test_v45_did_and_homomorphic_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_DID_ATTESTATION_GUARD is True
    assert settings.ENABLE_HOMOMORPHIC_QUERY_GUARD is True