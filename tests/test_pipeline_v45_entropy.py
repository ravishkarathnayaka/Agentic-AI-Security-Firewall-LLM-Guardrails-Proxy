import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_outbound_pipeline_entropy_collapse_suppression():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_ent_001", client_ip="127.0.0.1")

    # Degenerative collapsed output
    bad_resp = {
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "repeat " * 50}
            }
        ]
    }
    res = pipeline.process_outbound(bad_resp, ctx)
    assert res.is_allowed is False
    assert "Degenerative loop blocked" in res.error_response["error"]["message"]