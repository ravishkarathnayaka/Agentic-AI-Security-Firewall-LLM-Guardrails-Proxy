from proxy.config import ProxySettings
from proxy.pipeline import SecurityPipeline


def test_v48_release_validation_suite():
    settings = ProxySettings()
    assert settings.ENABLE_TAINT_PROPAGATION_TRACKER_GUARD is True
    assert settings.ENABLE_WASM_SANDBOX_FUEL_GUARD is True
    assert settings.ENABLE_SOVEREIGN_DATA_RESIDENCY_GUARD is True
    assert settings.ENABLE_BROWSER_DOM_INJECTION_GUARD is True
    assert settings.ENABLE_GUI_ACTION_BOUNDARY_GUARD is True
    assert settings.ENABLE_SPIFFE_SVID_IDENTITY_GUARD is True
    assert settings.ENABLE_HITL_STEP_UP_APPROVAL_GUARD is True

    pipeline = SecurityPipeline(settings)
    assert pipeline.taint_propagation_guard is not None
    assert pipeline.wasm_sandbox_fuel_guard is not None
    assert pipeline.ai_governance_exporter is not None
    assert pipeline.kill_chain_correlator is not None
    assert pipeline.priority_admission_controller is not None