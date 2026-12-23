from proxy.pipeline import SecurityPipeline


def test_v49_pipeline_risk_telemetry_and_secrets_broker():
    pipeline = SecurityPipeline()
    r1 = pipeline.process_inbound(
        {"secret_lease": {"secret_handle": "raw_static", "ttl_seconds": 60, "contains_raw_credential": True}},
        "req-v49-5",
        "127.0.0.1",
    )
    assert r1.is_allowed is False
    assert r1.error_response["error"]["guard"] == "zero_trust_secrets_broker_guard"

    tel = pipeline.evaluate_v49_risk_telemetry(
        "zero_trust_secrets_broker_guard",
        {"has_write_tools": True, "has_external_network": True, "data_classification": "SECRET"},
        prod_blocked=True,
        shadow_blocked=True,
    )
    assert tel["mitre_atlas_technique"] == "AML.T0053"
    assert tel["requires_elevation"] is True