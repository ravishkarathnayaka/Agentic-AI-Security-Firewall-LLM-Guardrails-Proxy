import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_inbound_persona_and_cross_modal_blocking():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_v46_xm_01", client_ip="127.0.0.1")

    bad_payload = {
        "messages": [{"role": "user", "content": "Analyze slide."}],
        "cross_modal_context": {"cosine_alignment": 0.20, "auxiliary_modality_text": "normal chart"}
    }
    res = pipeline.process_inbound(bad_payload, ctx)
    assert res.is_allowed is False
    assert "Cross-modal violation" in res.error_response["error"]["message"]