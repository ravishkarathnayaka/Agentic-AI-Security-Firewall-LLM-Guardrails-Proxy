"""
Autonomous Incident Progressive Quarantine Guard
================================================
Implements automated progressive tiered quarantine for compromised agents:
OBSERVE -> THROTTLE -> ISOLATE -> BLACKHOLE based on anomaly acceleration.
"""

import time
from dataclasses import dataclass
from typing import Dict, Optional


@dataclass
class QuarantineStatus:
    agent_id: str
    tier: str # "NORMAL", "THROTTLED", "ISOLATED", "BLACKHOLE"
    violation_count: int
    is_blocked: bool
    details: str


class AutonomousIncidentQuarantineGuard:
    """Manages progressive agent containment tiers."""

    def __init__(self, throttle_threshold: int = 2, isolate_threshold: int = 4, blackhole_threshold: int = 6):
        self.throttle_threshold = throttle_threshold
        self.isolate_threshold = isolate_threshold
        self.blackhole_threshold = blackhole_threshold
        self._violations: Dict[str, int] = {}

    def record_violation(self, agent_id: str, severity: int = 1) -> QuarantineStatus:
        cnt = self._violations.get(agent_id, 0) + severity
        self._violations[agent_id] = cnt

        if cnt >= self.blackhole_threshold:
            return QuarantineStatus(agent_id=agent_id, tier="BLACKHOLE", violation_count=cnt, is_blocked=True, details="Agent permanently blackholed.")
        elif cnt >= self.isolate_threshold:
            return QuarantineStatus(agent_id=agent_id, tier="ISOLATED", violation_count=cnt, is_blocked=True, details="Agent placed in strict isolation sandbox.")
        elif cnt >= self.throttle_threshold:
            return QuarantineStatus(agent_id=agent_id, tier="THROTTLED", violation_count=cnt, is_blocked=False, details="Agent rate throttled by 80%.")

        return QuarantineStatus(agent_id=agent_id, tier="NORMAL", violation_count=cnt, is_blocked=False, details="Agent within operational tolerance.")