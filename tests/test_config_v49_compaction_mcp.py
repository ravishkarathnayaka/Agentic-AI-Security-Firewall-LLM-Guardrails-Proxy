from proxy.config import ProxySettings


def test_v49_compaction_and_mcp_sampling_defaults():
    s = ProxySettings()
    assert s.ENABLE_MEMORY_COMPACTION_INTEGRITY_GUARD is True
    assert s.ENABLE_MCP_SAMPLING_HIJACK_GUARD is True
    assert s.ENABLE_TOOL_SCHEMA_DRIFT_GUARD is True