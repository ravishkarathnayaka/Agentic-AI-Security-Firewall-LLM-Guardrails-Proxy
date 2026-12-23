from proxy.config import ProxySettings
from proxy.pipeline import SecurityPipeline


def test_v49_release_validation_suite():
    settings = ProxySettings()
    assert settings.ENABLE_MEMORY_COMPACTION_INTEGRITY_GUARD is True
    assert settings.ENABLE_MCP_SAMPLING_HIJACK_GUARD is True
    assert settings.ENABLE_TOOL_SCHEMA_DRIFT_GUARD is True
    assert settings.ENABLE_VECTOR_DB_ACL_GUARD is True
    assert settings.ENABLE_CICD_AGENT_PR_POISONING_GUARD is True
    assert settings.ENABLE_ZERO_TRUST_SECRETS_BROKER_GUARD is True

    pipeline = SecurityPipeline(settings)
    assert pipeline.memory_compaction_guard is not None
    assert pipeline.mcp_sampling_guard is not None
    assert pipeline.mitre_atlas_mapper is not None
    assert pipeline.blast_radius_scorer is not None
    assert pipeline.canary_shadow_evaluator is not None