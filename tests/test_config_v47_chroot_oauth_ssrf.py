from proxy.config import get_settings


def test_v47_chroot_oauth_ssrf_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_FILESYSTEM_CHROOT_GUARD is True
    assert settings.ENABLE_OAUTH_TOKEN_SCOPE_DOWNGRADE_GUARD is True
    assert settings.ENABLE_EGRESS_SSRF_DNS_REBINDING_GUARD is True