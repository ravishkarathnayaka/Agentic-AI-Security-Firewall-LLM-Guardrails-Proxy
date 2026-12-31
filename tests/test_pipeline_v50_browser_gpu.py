import pytest
from proxy.pipeline import SecurityPipeline


def test_inbound_browser_isolation_and_gpu_cc():
    pipeline = SecurityPipeline()
    bad_gpu = {
        "messages": [{"role": "user", "content": "Run confidential inference."}],
        "gpu_cc_quote": {
            "gpu_arch": "HOPPER_H100_CC",
            "rim_digest": "rim:sha384:h100-prod-v50-golden",
            "debug_fuse_enabled": True,
            "quote_age_seconds": 12,
            "spdm_channel_verified": True
        }
    }
    res = pipeline.process_inbound(bad_gpu, request_id="req_v50_gpu_01", client_ip="127.0.0.1")
    assert res.is_allowed is False
    assert "Confidential GPU quote rejected" in res.error_response["error"]["message"]