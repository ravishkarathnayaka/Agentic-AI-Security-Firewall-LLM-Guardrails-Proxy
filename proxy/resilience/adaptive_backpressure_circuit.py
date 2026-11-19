"""
Adaptive Backpressure Rate-Limiting Circuit
===========================================
Dynamically sheds non-critical tool calls and requests when upstream LLM
latency percentiles (P95/P99) exceed degradation thresholds.
"""

import time
from collections import deque
from dataclasses import dataclass
from typing import Optional


@dataclass
class BackpressureState:
    is_shedding: bool
    current_p95_ms: float
    max_threshold_ms: float
    rejection_rate: float
    status: str


class AdaptiveBackpressureCircuit:
    """Maintains sliding-window latency statistics to govern dynamic shedding."""

    def __init__(self, p95_threshold_ms: float = 2500.0, window_size: int = 50):
        self.p95_threshold_ms = p95_threshold_ms
        self.window_size = window_size
        self._latencies: deque = deque(maxlen=window_size)

    def record_latency(self, latency_ms: float) -> None:
        self._latencies.append(latency_ms)

    def compute_p95(self) -> float:
        if not self._latencies:
            return 0.0
        sorted_lats = sorted(self._latencies)
        idx = int(len(sorted_lats) * 0.95)
        return sorted_lats[min(idx, len(sorted_lats) - 1)]

    def evaluate_backpressure(self) -> BackpressureState:
        p95 = self.compute_p95()
        if p95 > self.p95_threshold_ms:
            rejection = min(0.9, (p95 - self.p95_threshold_ms) / self.p95_threshold_ms)
            return BackpressureState(is_shedding=True, current_p95_ms=p95, max_threshold_ms=self.p95_threshold_ms, rejection_rate=round(rejection, 2), status="SHEDDING")

        return BackpressureState(is_shedding=False, current_p95_ms=p95, max_threshold_ms=self.p95_threshold_ms, rejection_rate=0.0, status="NOMINAL")