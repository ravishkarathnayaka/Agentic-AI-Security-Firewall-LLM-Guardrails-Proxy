from proxy.guards.wasm_sandbox_fuel_guard import WASMSandboxFuelGuard


def test_valid_wasm_manifest_allowed():
    guard = WASMSandboxFuelGuard()
    res = guard.inspect_execution_manifest({
        "fuel_budget": 1_000_000,
        "memory_limit_mb": 64,
        "wasi_imports": ["wasi_snapshot_preview1:clock_time_get"],
    })
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_excessive_wasm_fuel_blocked():
    guard = WASMSandboxFuelGuard(max_fuel_units=2_000_000)
    res = guard.inspect_execution_manifest({
        "fuel_budget": 99_000_000,
        "memory_limit_mb": 32,
        "wasi_imports": [],
    })
    assert res.is_blocked is True
    assert res.violation_code == "WASM_FUEL_BUDGET_EXCEEDED"


def test_forbidden_wasi_host_syscall_blocked():
    guard = WASMSandboxFuelGuard()
    res = guard.inspect_execution_manifest({
        "fuel_budget": 500_000,
        "memory_limit_mb": 32,
        "wasi_imports": ["env:host_raw_syscall"],
    })
    assert res.is_blocked is True
    assert res.violation_code == "WASM_FORBIDDEN_HOST_IMPORT"