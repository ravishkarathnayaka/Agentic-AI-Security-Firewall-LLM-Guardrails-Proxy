import pytest
from proxy.pipeline import SecurityPipeline


def test_inbound_oauth_escalation_and_kv_cache_blocking():
    pipeline = SecurityPipeline()
    oa_payload = {
        "messages": [{"role": "user", "content": "Delegate token."}],
        "oauth_delegation": {
            "parent_scopes": ["docs:read"],
            "child_scopes": ["docs:read", "iam:write_all"],
            "ttl_seconds": 300
        }
    }
    res = pipeline.process_inbound(oa_payload, request_id="req_v47_oauth_01", client_ip="127.0.0.1")
    assert res.is_allowed is False
    assert "OAuth scope delegation blocked" in res.error_response["error"]["message"]