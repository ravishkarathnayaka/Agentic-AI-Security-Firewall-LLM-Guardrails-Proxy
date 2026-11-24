"""
Neuromorphic Threat Stream Forwarder
=====================================
Streams continuous bio-inspired potential decay telemetry and action spike events
to real-time SIEM dashboards for early-warning threat detection.
"""

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class ThreatSpikeEvent:
    event_id: str
    timestamp: float
    potential: float
    client_ip: str
    action_taken: str


class NeuromorphicThreatForwarder:
    """Dispatches threshold spike alerts to SIEM event streams."""

    def __init__(self):
        self._history: List[ThreatSpikeEvent] = []

    def dispatch_spike(self, client_ip: str, potential: float, action: str = "BLOCKED") -> ThreatSpikeEvent:
        evt = ThreatSpikeEvent(
            event_id=f"spike_{int(time.time()*1000)}",
            timestamp=time.time(),
            potential=potential,
            client_ip=client_ip,
            action_taken=action
        )
        self._history.append(evt)
        return evt

    def total_spikes(self) -> int:
        return len(self._history)