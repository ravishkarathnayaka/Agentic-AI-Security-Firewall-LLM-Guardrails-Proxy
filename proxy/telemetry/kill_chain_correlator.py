"""
Real-Time Attack-Graph Kill-Chain Correlator
============================================
Correlates sequential guard triggers per session/IP into multi-stage AI kill
chains (Reconnaissance -> Injection -> Privilege Escalation -> Exfiltration)
to escalate high-confidence composite alerts.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set


@dataclass
class KillChainAlert:
    session_id: str
    stages_observed: List[str]
    is_critical_escalation: bool
    details: str


class KillChainCorrelator:
    """Tracks multi-stage attack progression across guard layers."""

    CRITICAL_STAGE_THRESHOLD = 3

    def __init__(self):
        self._session_stages: Dict[str, Set[str]] = {}

    def record_stage(self, session_id: str, stage: str) -> KillChainAlert:
        stages = self._session_stages.setdefault(session_id, set())
        stages.add(stage.upper())
        ordered = sorted(stages)
        is_crit = len(stages) >= self.CRITICAL_STAGE_THRESHOLD
        return KillChainAlert(
            session_id=session_id,
            stages_observed=ordered,
            is_critical_escalation=is_crit,
            details=(
                f"CRITICAL multi-stage AI kill chain detected ({len(stages)} stages): {ordered}"
                if is_crit
                else f"Observed stage '{stage.upper()}' for session '{session_id}'."
            ),
        )