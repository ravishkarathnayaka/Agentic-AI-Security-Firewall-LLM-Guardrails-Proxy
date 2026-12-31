import pytest
from proxy.pipeline import SecurityPipeline


def test_inbound_mcp_consent_and_git_signing():
    pipeline = SecurityPipeline()
    bad_git = {
        "messages": [{"role": "user", "content": "Force push hotfix."}],
        "git_operation": {
            "branch": "main",
            "force_push": True,
            "signature_verified": True,
            "diff_preview": ""
        }
    }
    res = pipeline.process_inbound(bad_git, request_id="req_v50_git_01", client_ip="127.0.0.1")
    assert res.is_allowed is False
    assert "Git operation blocked" in res.error_response["error"]["message"]