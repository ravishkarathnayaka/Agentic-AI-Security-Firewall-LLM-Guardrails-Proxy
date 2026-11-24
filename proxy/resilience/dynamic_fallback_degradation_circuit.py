"""
Dynamic Fallback Degradation Circuit
====================================
Provides graceful, zero-downtime degradation to read-only cached heuristic modes
when upstream LLM clusters experience 5xx errors or hard network partitioning.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class DegradationModeStatus:
    active_mode: str # "NORMAL", "CACHED_HEURISTIC", "READ_ONLY_FALLBACK"
    is_degraded: bool
    fallback_message: str


class DynamicFallbackDegradationCircuit:
    """Switches pipeline modes during upstream outages to maintain basic security operations."""

    def __init__(self, failure_threshold: int = 5):
        self.failure_threshold = failure_threshold
        self._consecutive_failures = 0

    def record_upstream_result(self, is_success: bool) -> DegradationModeStatus:
        if is_success:
            self._consecutive_failures = 0
            return DegradationModeStatus(active_mode="NORMAL", is_degraded=False, fallback_message="Upstream operating nominally.")

        self._consecutive_failures += 1
        if self._consecutive_failures >= self.failure_threshold:
            return DegradationModeStatus(
                active_mode="CACHED_HEURISTIC",
                is_degraded=True,
                fallback_message="Upstream outage: local deterministic security heuristics active."
            )

        return DegradationModeStatus(
            active_mode="NORMAL",
            is_degraded=False,
            fallback_message=f"Consecutive failure {self._consecutive_failures}/{self.failure_threshold}."
        )