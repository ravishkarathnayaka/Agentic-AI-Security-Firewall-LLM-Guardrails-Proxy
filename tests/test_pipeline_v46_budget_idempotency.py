import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_inbound_budget_and_idempotency_guards():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_v46_idemp_01", client_ip="127.0.0.1")

    first = {
        "messages": [{"role": "user", "content": "Execute transfer."}],
        "mutating_tool_action": {"tool_name": "wire_transfer", "idempotency_key": "idem_tx_12345678"}
    }
    assert pipeline.process_inbound(first, ctx).is_allowed is True

    replay = pipeline.process_inbound(first, ctx)
    assert replay.is_allowed is False
    assert "Mutating tool blocked" in replay.error_response["error"]["message"]