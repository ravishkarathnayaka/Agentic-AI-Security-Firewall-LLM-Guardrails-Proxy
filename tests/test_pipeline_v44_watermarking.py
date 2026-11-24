import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_outbound_pipeline_watermarking_verification():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_wm_001", client_ip="127.0.0.1")

    resp = {
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "The enterprise cybersecurity firewall safeguards all generative AI agent communication channels."}
            }
        ]
    }
    res = pipeline.process_outbound(resp, ctx)
    assert res.is_allowed is True