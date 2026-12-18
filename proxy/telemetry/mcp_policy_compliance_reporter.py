"""
MCP & OWASP Agentic Policy Compliance Reporter
==============================================
Maps runtime guardrail allow/block events onto OWASP Agentic Top 10 controls
and computes real-time compliance posture scores for enterprise audits.
"""

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class ComplianceEvent:
    guard_name: str
    control_id: str
    blocked: bool


class MCPPolicyComplianceReporter:
    """Aggregates guardrail enforcement events into OWASP Agentic compliance metrics."""

    def __init__(self):
        self._events: List[ComplianceEvent] = []

    def record_decision(self, guard_name: str, control_id: str, blocked: bool) -> None:
        self._events.append(ComplianceEvent(guard_name=guard_name, control_id=control_id, blocked=blocked))

    def generate_report(self) -> Dict[str, object]:
        total = len(self._events)
        blocked_count = sum(1 for e in self._events if e.blocked)
        per_control: Dict[str, Dict[str, int]] = {}
        for e in self._events:
            bucket = per_control.setdefault(e.control_id, {"evaluated": 0, "blocked": 0})
            bucket["evaluated"] += 1
            if e.blocked:
                bucket["blocked"] += 1
        return {
            "total_evaluations": total,
            "total_blocked": blocked_count,
            "controls": per_control,
            "compliance_status": "ENFORCING" if total > 0 else "IDLE",
        }