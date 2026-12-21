from proxy.pipeline import SecurityPipeline


def test_v48_pipeline_spiffe_hitl_and_gui_blocked():
    pipeline = SecurityPipeline()
    r1 = pipeline.process_inbound(
        {"gui_action": {"type": "hotkey", "keys": "Win+R"}},
        "req-v48-3",
        "127.0.0.1",
    )
    assert r1.is_allowed is False
    assert r1.error_response["error"]["guard"] == "gui_action_boundary_guard"

    r2 = pipeline.process_inbound(
        {"high_risk_action": {"action_name": "wire_transfer"}},
        "req-v48-4",
        "127.0.0.1",
    )
    assert r2.is_allowed is False
    assert r2.error_response["error"]["guard"] == "hitl_step_up_approval_guard"