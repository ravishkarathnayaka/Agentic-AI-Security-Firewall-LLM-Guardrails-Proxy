from proxy.config import get_settings


def test_v47_mcp_and_a2a_settings():
    settings = get_settings()
    assert settings.ENABLE_MCP_TOOL_SHADOWING_GUARD is True
    assert settings.ENABLE_A2A_CONTRACT_ATTESTATION_GUARD is True