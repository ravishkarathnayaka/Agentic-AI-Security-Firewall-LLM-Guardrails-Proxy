import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_outbound_sovereign_compliance_ledger_recording():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_v50_comp_01", client_ip="127.0.0.1")
    resp = {"choices": [{"index": 0, "message": {"role": "assistant", "content": "Sovereign analysis complete."}}]}
    res = pipeline.process_outbound(resp, ctx)
    assert res.is_allowed is True
    assert pipeline.sovereign_compliance_ledger.verify_chain() is True