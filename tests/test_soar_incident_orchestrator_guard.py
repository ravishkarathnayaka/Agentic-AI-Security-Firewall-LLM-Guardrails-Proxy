import pytest
from proxy.guards.soar_incident_orchestrator_guard import SOARIncidentOrchestratorGuard


def test_create_stix_incident_bundle():
    guard = SOARIncidentOrchestratorGuard()
    bundle = guard.create_incident_bundle("SQL_INJECTION", "Drop database tool call attempt", "10.0.0.1", "HIGH")
    assert bundle.bundle_id.startswith("bundle--")
    assert bundle.incident_id.startswith("incident--")
    objs = bundle.stix_payload["objects"]
    assert len(objs) == 1
    assert objs[0]["name"] == "AI Guardrail Policy Breach: SQL_INJECTION"