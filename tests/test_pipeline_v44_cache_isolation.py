import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_pipeline_cache_isolation_enforcement():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_cache_001", client_ip="127.0.0.1")

    bad_payload = {
        "messages": [{"role": "user", "content": "Query cached result."}],
        "cache_lookup": {
            "tenant_id": "tenant_a",
            "partition_key": "forged_partition_key_tenant_b",
            "prompt": "what is the financial report summary"
        }
    }
    res = pipeline.process_inbound(bad_payload, ctx)
    assert res.is_allowed is False
    assert "Cache partition violation" in res.error_response["error"]["message"]