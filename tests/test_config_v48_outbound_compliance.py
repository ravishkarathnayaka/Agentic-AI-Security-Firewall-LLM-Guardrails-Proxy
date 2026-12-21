from proxy.config import ProxySettings


def test_v48_outbound_dlp_and_compliance_settings():
    s = ProxySettings()
    assert s.ENABLE_TOOL_SECRET_SPRAWL_GUARD is True
    assert s.ENABLE_EXFILTRATION_CHANNEL_GUARD is True
    assert s.ENABLE_VERBATIM_MEMORIZATION_GUARD is True
    assert s.ENABLE_AI_GOVERNANCE_COMPLIANCE_EXPORTER is True