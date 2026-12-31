import pytest
from proxy.telemetry.agent_behavior_drift_monitor import AgentBehaviorDriftMonitor


def test_agent_behavior_drift_detects_spike():
    mon = AgentBehaviorDriftMonitor(z_threshold=3.0, min_baseline_samples=4)
    for val in [10.0, 11.0, 9.5, 10.5]:
        assert mon.observe("agent-billing", val).is_anomalous is False

    spike = mon.observe("agent-billing", 95.0)
    assert spike.is_anomalous is True
    assert spike.z_score > 3.0