"""
EU AI Act & NIST AI RMF Compliance Evidence Exporter
====================================================
Generates structured governance evidence bundles mapping real-time firewall
decisions to EU AI Act Articles (9, 12, 14, 15) and NIST AI RMF controls.
"""

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class GovernanceEvidenceBundle:
    generated_at: float
    framework_mappings: Dict[str, List[str]]
    total_events: int
    blocked_events: int
    human_oversight_gates_enforced: int


class AIGovernanceComplianceExporter:
    """Collects and exports structured compliance evidence for EU AI Act & NIST AI RMF."""

    def __init__(self):
        self._records: List[Dict[str, Any]] = []

    def record_control_event(self, control_id: str, guard_name: str, blocked: bool, hitl_required: bool = False) -> None:
        self._records.append({
            "timestamp": time.time(),
            "control_id": control_id,
            "guard": guard_name,
            "blocked": blocked,
            "hitl_required": hitl_required,
        })

    def export_bundle(self) -> GovernanceEvidenceBundle:
        blocked = sum(1 for r in self._records if r["blocked"])
        hitl = sum(1 for r in self._records if r["hitl_required"])
        return GovernanceEvidenceBundle(
            generated_at=time.time(),
            framework_mappings={
                "EU_AI_ACT": ["Art.9-RiskManagement", "Art.12-RecordKeeping", "Art.14-HumanOversight", "Art.15-Cybersecurity"],
                "NIST_AI_RMF": ["GOVERN-1.2", "MAP-3.5", "MEASURE-2.6", "MANAGE-4.1"],
            },
            total_events=len(self._records),
            blocked_events=blocked,
            human_oversight_gates_enforced=hitl,
        )