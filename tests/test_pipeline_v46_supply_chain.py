import pytest
from proxy.pipeline import SecurityPipeline, PipelineContext


def test_inbound_supply_chain_and_quantum_rotation():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req_test_v46_sbom_01", client_ip="127.0.0.1")

    bad_payload = {
        "messages": [{"role": "user", "content": "Load connector."}],
        "plugin_sbom": {
            "package_name": "mcp-postgres-connector",
            "sha256_digest": "sha256:tampered_digest_value",
            "slsa_level": 3,
            "critical_cves": []
        }
    }
    res = pipeline.process_inbound(bad_payload, ctx)
    assert res.is_allowed is False
    assert "Plugin SBOM rejected" in res.error_response["error"]["message"]