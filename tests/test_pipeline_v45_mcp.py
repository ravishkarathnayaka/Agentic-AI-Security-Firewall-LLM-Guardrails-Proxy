import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_pipeline_mcp_resource_boundary():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_mcp_001", client_ip="127.0.0.1")

    bad_payload = {
        "messages": [{"role": "user", "content": "Access MCP resource."}],
        "mcp_resource_uri": "file:///etc/shadow"
    }
    res = pipeline.process_inbound(bad_payload, ctx)
    assert res.is_allowed is False
    assert "MCP resource access denied" in res.error_response["error"]["message"]