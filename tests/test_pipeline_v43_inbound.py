import time
import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_inbound_pipeline_tee_attestation():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_tee_001", client_ip="127.0.0.1")

    # Valid TEE quote
    clean_payload = {
        "messages": [{"role": "user", "content": "Analyze system load."}],
        "tee_quote": {
            "enclave_type": "Intel-SGX",
            "mrsigner": "mrsigner_intel_production_sec_root_9941a8",
            "timestamp": time.time(),
            "pcrs": {f"pcr_{i}": "0" * 64 for i in [0, 1, 2, 8]},
            "raw_quote_hex": "ab" * 128
        }
    }
    res = pipeline.process_inbound(clean_payload, ctx)
    assert res.is_allowed is True

    # Forged TEE quote
    bad_payload = {
        "messages": [{"role": "user", "content": "Analyze system load."}],
        "tee_quote": {
            "enclave_type": "Intel-SGX",
            "mrsigner": "mrsigner_adversary_fake",
            "timestamp": time.time(),
            "pcrs": {f"pcr_{i}": "0" * 64 for i in [0, 1, 2, 8]},
            "raw_quote_hex": "ab" * 128
        }
    }
    res_bad = pipeline.process_inbound(bad_payload, ctx)
    assert res_bad.is_allowed is False
    assert "TEE quote rejected" in res_bad.error_response["error"]["message"]