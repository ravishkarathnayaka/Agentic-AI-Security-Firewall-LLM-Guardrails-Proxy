"""
Neuromorphic Spike-Rate & Anomaly Acceleration Guard
====================================================
Bio-inspired Leaky Integrate-and-Fire (LIF) threshold tracking to detect
high-frequency burst anomalies and stealthy slow-bleed exfiltrations.
"""

import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class NeuromorphicState:
    is_spiking: bool
    membrane_potential: float
    threshold: float
    status: str


class NeuromorphicAnomalyAccelerationGuard:
    """Simulates LIF neuron integration over security violation events."""

    def __init__(self, decay_rate: float = 0.90, threshold: float = 1.0):
        self.decay_rate = decay_rate
        self.threshold = threshold
        self.potential = 0.0
        self.last_update = time.time()

    def record_stimulus(self, stimulus_weight: float = 0.35) -> NeuromorphicState:
        now = time.time()
        elapsed = now - self.last_update
        self.last_update = now

        # Decay potential over time
        self.potential *= (self.decay_rate ** max(0.1, elapsed))
        self.potential += stimulus_weight

        is_spike = self.potential >= self.threshold
        if is_spike:
            self.potential = 0.0 # Refractory reset

        return NeuromorphicState(
            is_spiking=is_spike,
            membrane_potential=round(self.potential, 3),
            threshold=self.threshold,
            status="ACTION_SPIKE_TRIGGERED" if is_spike else "ACCUMULATING"
        )