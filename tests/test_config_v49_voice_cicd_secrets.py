from proxy.config import ProxySettings


def test_v49_voice_cicd_and_secrets_broker_defaults():
    s = ProxySettings()
    assert s.ENABLE_VOICE_REALTIME_DTMF_GUARD is True
    assert s.ENABLE_CICD_AGENT_PR_POISONING_GUARD is True
    assert s.ENABLE_ZERO_TRUST_SECRETS_BROKER_GUARD is True