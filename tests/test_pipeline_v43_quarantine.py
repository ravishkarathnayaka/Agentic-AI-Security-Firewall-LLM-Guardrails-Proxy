import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_pipeline_quarantine_isolation():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_quarantine_001", client_ip="127.0.0.1")

    # Escalate agent to isolated status
    payload = {
        "messages": [{"role": "user", "content": "Agent task."}],
        "agent_id": "malicious_subagent_99",
        "report_violation": 5 # Triggers ISOLATED (>= 4)
    }
    res = pipeline.process_inbound(payload, ctx)
    assert res.is_allowed is False
    assert "quarantine" in res.error_response["error"]["message"]