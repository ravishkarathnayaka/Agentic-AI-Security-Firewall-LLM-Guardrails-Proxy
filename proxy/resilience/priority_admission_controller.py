"""
Priority-Aware Shed-Load Admission Controller
=============================================
Protects security inspection latency SLAs during volumetric DDoS or agent swarm
storms by shedding low-priority batch traffic while preserving critical safety
and executive workloads.
"""

from dataclasses import dataclass


@dataclass
class AdmissionDecision:
    admitted: bool
    shed_reason: str = ""
    current_utilization: float = 0.0


class PriorityAdmissionController:
    """Sheds lower-priority traffic tiers as queue saturation crosses thresholds."""

    def __init__(self, max_inflight: int = 100):
        self.max_inflight = max(1, max_inflight)
        self.current_inflight = 0

    def evaluate_admission(self, priority_tier: str, inflight_override: int = -1) -> AdmissionDecision:
        inflight = self.current_inflight if inflight_override < 0 else inflight_override
        util = inflight / self.max_inflight
        tier = priority_tier.strip().upper()

        if util >= 0.95 and tier != "CRITICAL":
            return AdmissionDecision(admitted=False, shed_reason="SHED_AT_95_UTIL", current_utilization=util)
        if util >= 0.80 and tier in ("LOW", "BATCH"):
            return AdmissionDecision(admitted=False, shed_reason="SHED_LOW_PRIORITY_AT_80_UTIL", current_utilization=util)

        return AdmissionDecision(admitted=True, current_utilization=util)