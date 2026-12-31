import pytest
from proxy.pipeline import SecurityPipeline


def test_inbound_dns_tunneling_and_kyc_blocking():
    pipeline = SecurityPipeline()
    bad_dns = {
        "messages": [{"role": "user", "content": "Resolve endpoint."}],
        "dns_query_host": "f8a7c6b5d4e3021987654321fedcba0987654321.tunnel.bad.org"
    }
    res = pipeline.process_inbound(bad_dns, request_id="req_v50_dns_01", client_ip="127.0.0.1")
    assert res.is_allowed is False
    assert "DNS tunneling blocked" in res.error_response["error"]["message"]