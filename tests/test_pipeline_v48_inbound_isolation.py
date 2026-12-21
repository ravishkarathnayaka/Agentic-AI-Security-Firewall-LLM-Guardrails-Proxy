from proxy.pipeline import SecurityPipeline


def test_v48_pipeline_taint_and_wasm_blocked():
    pipeline = SecurityPipeline()
    r1 = pipeline.process_inbound(
        {"taint_flow": {"sink_tool": "exec_shell", "argument_taints": {"cmd": ["UNTRUSTED_WEB"]}}},
        "req-v48-1",
        "127.0.0.1",
    )
    assert r1.is_allowed is False
    assert r1.error_response["error"]["guard"] == "taint_propagation_tracker_guard"

    r2 = pipeline.process_inbound(
        {"wasm_manifest": {"fuel_budget": 1000, "memory_limit_mb": 32, "wasi_imports": ["env:host_raw_syscall"]}},
        "req-v48-2",
        "127.0.0.1",
    )
    assert r2.is_allowed is False
    assert r2.error_response["error"]["guard"] == "wasm_sandbox_fuel_guard"