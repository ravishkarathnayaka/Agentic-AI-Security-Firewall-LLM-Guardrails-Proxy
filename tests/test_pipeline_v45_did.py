import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_pipeline_did_attestation():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_did_001", client_ip="127.0.0.1")

    bad_payload = {
        "messages": [{"role": "user", "content": "Federated agent task."}],
        "agent_did_document": {
            "did": "did:rogue:fake_agent_99",
            "signature": "bad_sig"
        }
    }
    res = pipeline.process_inbound(bad_payload, ctx)
    assert res.is_allowed is False
    assert "Agent DID unverified" in res.error_response["error"]["message"]