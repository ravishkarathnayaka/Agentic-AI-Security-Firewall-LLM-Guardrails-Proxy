import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_inbound_tool_parameter_invariant_enforcement():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_param_001", client_ip="127.0.0.1")

    # Clean tool spec
    clean_payload = {
        "messages": [{"role": "user", "content": "Fetch report data."}],
        "tool_call_spec": {
            "name": "fetch_report",
            "arguments": {"report_id": "rep_9918", "format": "pdf"}
        }
    }
    res_clean = pipeline.process_inbound(clean_payload, ctx)
    assert res_clean.is_allowed is True

    # Prototype pollution exploit attempt
    bad_payload = {
        "messages": [{"role": "user", "content": "Execute tool payload."}],
        "tool_call_spec": {
            "name": "fetch_report",
            "arguments": {"__proto__": {"isAdmin": True}}
        }
    }
    res_bad = pipeline.process_inbound(bad_payload, ctx)
    assert res_bad.is_allowed is False
    assert "Tool parameter violation" in res_bad.error_response["error"]["message"]