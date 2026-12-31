"""
Agent Behavioral Drift Z-Score Monitor
======================================
Computes online mean and standard-deviation baselines for per-agent tool call
rates and flags statistically significant Z-score behavioral spikes indicative
of compromised or hijacked autonomous workers.
"""

import math
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class DriftAssessment:
    agent_id: str
    z_score: float
    is_anomalous: bool
    details: str


class AgentBehaviorDriftMonitor:
    """Monitors rolling tool-call velocity per agent identity using Z-score anomaly bounds."""

    def __init__(self, z_threshold: float = 3.0, min_baseline_samples: int = 4):
        self.z_threshold = z_threshold
        self.min_baseline_samples = min_baseline_samples
        self._history: Dict[str, List[float]] = {}

    def observe(self, agent_id: str, metric_value: float) -> DriftAssessment:
        series = self._history.setdefault(agent_id, [])
        if len(series) < self.min_baseline_samples:
            series.append(metric_value)
            return DriftAssessment(agent_id=agent_id, z_score=0.0, is_anomalous=False, details="Collecting baseline samples.")

        mean = sum(series) / len(series)
        variance = sum((x - mean) ** 2 for x in series) / len(series)
        std = math.sqrt(variance) if variance > 1e-9 else 1.0
        z = abs(metric_value - mean) / std
        anomalous = z > self.z_threshold
        if not anomalous:
            series.append(metric_value)
        return DriftAssessment(
            agent_id=agent_id,
            z_score=round(z, 3),
            is_anomalous=anomalous,
            details=f"Z-score {z:.2f} {'exceeded' if anomalous else 'within'} threshold {self.z_threshold}."
        )