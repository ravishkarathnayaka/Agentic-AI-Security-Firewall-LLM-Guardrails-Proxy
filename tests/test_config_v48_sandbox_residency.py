from proxy.config import ProxySettings


def test_v48_sandbox_and_residency_defaults():
    s = ProxySettings()
    assert s.ENABLE_WASM_SANDBOX_FUEL_GUARD is True
    assert s.ENABLE_SOVEREIGN_DATA_RESIDENCY_GUARD is True
    assert s.ENABLE_BROWSER_DOM_INJECTION_GUARD is True
    assert s.ENABLE_GUI_ACTION_BOUNDARY_GUARD is True