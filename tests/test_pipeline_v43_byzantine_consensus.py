import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_pipeline_byzantine_consensus_handling():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_byz_001", client_ip="127.0.0.1")

    # Split-brain votes
    bad_payload = {
        "messages": [{"role": "user", "content": "Perform multi-agent vote."}],
        "agent_votes": {
            "agent_a": "delete_cache",
            "agent_b": "retain_cache"
        }
    }
    res = pipeline.process_inbound(bad_payload, ctx)
    assert res.is_allowed is False
    assert "Byzantine consensus failed" in res.error_response["error"]["message"]