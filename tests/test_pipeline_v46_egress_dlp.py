import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_outbound_egress_dlp_redaction():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_v46_dlp_01", client_ip="127.0.0.1")

    resp = {
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "Database URL is postgresql://root:pass@prod:5432/app"}
            }
        ]
    }
    res = pipeline.process_outbound(resp, ctx)
    assert res.is_allowed is True
    assert "[REDACTED_POSTGRES_URI]" in res.sanitized_response["choices"][0]["message"]["content"]