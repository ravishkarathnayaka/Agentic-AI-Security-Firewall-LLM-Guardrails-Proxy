from proxy.config import get_settings


def test_v47_output_and_provenance_settings():
    settings = get_settings()
    assert settings.ENABLE_STRUCTURED_TOOL_OUTPUT_FIREWALL_GUARD is True
    assert settings.ENABLE_RAG_CITATION_GROUNDING_GUARD is True
    assert settings.ENABLE_EMBEDDING_SPACE_OUTLIER_GUARD is True
    assert settings.ENABLE_REASONING_BUDGET_GOVERNOR_GUARD is True
    assert settings.ENABLE_CRYPTOGRAPHIC_PROVENANCE_WATERMARK_GUARD is True