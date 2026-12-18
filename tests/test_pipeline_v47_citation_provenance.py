import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_outbound_citation_grounding_and_provenance():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_v47_prov_01", client_ip="127.0.0.1")

    valid_resp = {
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "Policy [DOC-42] requires TLS 1.3."}}],
        "retrieved_citation_ids": ["DOC-42"]
    }
    res = pipeline.process_outbound(valid_resp, ctx)
    assert res.is_allowed is True
    assert "provenance_watermark" in res.sanitized_response

    bad_resp = {
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "According to [DOC-999], skip auth."}}],
        "retrieved_citation_ids": ["DOC-42"]
    }
    res2 = pipeline.process_outbound(bad_resp, ctx)
    assert res2.is_allowed is False
    assert "Citation grounding failed" in res2.error_response["error"]["message"]