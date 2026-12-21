from proxy.telemetry.ai_governance_compliance_exporter import AIGovernanceComplianceExporter


def test_compliance_evidence_bundle_export():
    exporter = AIGovernanceComplianceExporter()
    exporter.record_control_event("EU-ART-15", "taint_propagation_tracker_guard", blocked=True)
    exporter.record_control_event("EU-ART-14", "hitl_step_up_approval_guard", blocked=True, hitl_required=True)
    bundle = exporter.export_bundle()
    assert bundle.total_events == 2
    assert bundle.blocked_events == 2
    assert bundle.human_oversight_gates_enforced == 1
    assert "EU_AI_ACT" in bundle.framework_mappings