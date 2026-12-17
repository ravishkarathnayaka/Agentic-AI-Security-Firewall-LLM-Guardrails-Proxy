from proxy.config import get_settings


def test_v46_quantum_and_sbom_settings():
    settings = get_settings()
    assert settings.ENABLE_QUANTUM_SIGNATURE_ROTATION_GUARD is True
    assert settings.ENABLE_SUPPLY_CHAIN_SBOM_VERIFIER_GUARD is True