from proxy.config import get_settings


def test_v46_persona_dlp_ttl_settings():
    settings = get_settings()
    assert settings.ENABLE_SYNTHETIC_PERSONA_HIJACK_GUARD is True
    assert settings.ENABLE_CROSS_MODAL_ALIGNMENT_GUARD is True
    assert settings.ENABLE_EGRESS_DLP_REDACTION_GUARD is True
    assert settings.ENABLE_RAG_FRESHNESS_TTL_GUARD is True