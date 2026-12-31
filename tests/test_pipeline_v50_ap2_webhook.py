import pytest
from proxy.pipeline import SecurityPipeline


def test_inbound_ap2_mandate_and_webhook_blocking():
    pipeline = SecurityPipeline()
    bad_wh = {
        "messages": [{"role": "user", "content": "Send webhook alert."}],
        "outbound_webhook": {
            "url": "https://untrusted.attacker.invalid/hook",
            "nonce": "n1",
            "body": "{}",
            "signature": "00"
        }
    }
    res = pipeline.process_inbound(bad_wh, request_id="req_v50_wh_01", client_ip="127.0.0.1")
    assert res.is_allowed is False
    assert "Webhook egress blocked" in res.error_response["error"]["message"]