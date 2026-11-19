from proxy.config import get_settings


def test_v43_tee_and_token_settings():
    settings = get_settings()
    assert hasattr(settings, "ENABLE_TEE_ENCLAVE_ATTESTATION_GUARD")
    assert settings.ENABLE_TEE_ENCLAVE_ATTESTATION_GUARD is True
    assert hasattr(settings, "ENABLE_EPHEMERAL_CAPABILITY_TOKEN_GUARD")
    assert settings.ENABLE_EPHEMERAL_CAPABILITY_TOKEN_GUARD is True