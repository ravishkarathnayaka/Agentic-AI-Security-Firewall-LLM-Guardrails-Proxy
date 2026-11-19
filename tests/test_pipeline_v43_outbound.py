import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_outbound_pipeline_adapter_poisoning_check():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_dp_001", client_ip="127.0.0.1")

    # Poisoned adapter weights
    bad_resp = {
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "Model generation complete."},
                "adapter_meta": {"delta_weights": [10.0, 15.0, 20.0]} # Violates spectral norm
            }
        ]
    }
    res = pipeline.process_outbound(bad_resp, ctx)
    assert res.is_allowed is False
    assert "LoRA adapter rejected" in res.error_response["error"]["message"]