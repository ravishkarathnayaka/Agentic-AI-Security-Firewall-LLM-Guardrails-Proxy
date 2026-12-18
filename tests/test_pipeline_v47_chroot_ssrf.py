import pytest
from proxy.pipeline import SecurityPipeline


def test_inbound_chroot_and_ssrf_blocking():
    pipeline = SecurityPipeline()
    chroot_payload = {
        "messages": [{"role": "user", "content": "Read config."}],
        "file_tool_path": "../../etc/shadow"
    }
    res = pipeline.process_inbound(chroot_payload, request_id="req_v47_chroot_01", client_ip="127.0.0.1")
    assert res.is_allowed is False
    assert "Filesystem chroot violation" in res.error_response["error"]["message"]

    ssrf_payload = {
        "messages": [{"role": "user", "content": "Fetch cloud metadata."}],
        "egress_tool_url": "http://169.254.169.254/latest/meta-data/"
    }
    res2 = pipeline.process_inbound(ssrf_payload, request_id="req_v47_ssrf_01", client_ip="127.0.0.1")
    assert res2.is_allowed is False
    assert "Egress URL blocked" in res2.error_response["error"]["message"]