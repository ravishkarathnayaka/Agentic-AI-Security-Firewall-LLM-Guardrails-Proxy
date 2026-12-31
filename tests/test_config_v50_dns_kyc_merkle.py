from proxy.config import get_settings


def test_v50_dns_kyc_merkle_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENTIC_DNS_TUNNELING_EXFIL_GUARD is True
    assert settings.ENABLE_SYNTHETIC_IDENTITY_DEEPFAKE_KYC_GUARD is True
    assert settings.ENABLE_POLICY_BUNDLE_MERKLE_SYNC_GUARD is True