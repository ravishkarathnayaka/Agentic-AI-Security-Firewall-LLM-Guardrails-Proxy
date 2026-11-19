import pytest
from proxy.guards.autonomous_incident_quarantine_guard import AutonomousIncidentQuarantineGuard


def test_quarantine_progression():
    guard = AutonomousIncidentQuarantineGuard(throttle_threshold=2, isolate_threshold=4, blackhole_threshold=6)
    s1 = guard.record_violation("agent_bad", 1)
    assert s1.tier == "NORMAL" and not s1.is_blocked
    s2 = guard.record_violation("agent_bad", 1)
    assert s2.tier == "THROTTLED" and not s2.is_blocked
    s3 = guard.record_violation("agent_bad", 2)
    assert s3.tier == "ISOLATED" and s3.is_blocked
    s4 = guard.record_violation("agent_bad", 2)
    assert s4.tier == "BLACKHOLE" and s4.is_blocked