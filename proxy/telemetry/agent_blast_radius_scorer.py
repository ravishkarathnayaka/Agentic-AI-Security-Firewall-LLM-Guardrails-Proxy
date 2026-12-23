"""
Real-Time Agent Blast-Radius Quantitative Risk Scorer
=====================================================
Computes composite session risk scores [0.0 - 100.0] from active tool write
scopes, data classification sensitivity, external network access, and autonomy
level to trigger adaptive tightening or HITL gates.
"""

from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class BlastRadiusScore:
    score: float
    risk_tier: str
    requires_elevation: bool


class AgentBlastRadiusScorer:
    """Calculates quantitative blast-radius risk scores for autonomous agent sessions."""

    def compute_score(self, session_profile: Dict[str, Any]) -> BlastRadiusScore:
        score = 0.0
        if session_profile.get("has_write_tools"):
            score += 30.0
        if session_profile.get("has_external_network"):
            score += 25.0
        if str(session_profile.get("data_classification", "")).upper() in ("PII", "RESTRICTED", "SECRET"):
            score += 30.0
        if int(session_profile.get("subagent_fanout", 0)) > 3:
            score += 15.0

        score = min(100.0, score)
        tier = "CRITICAL" if score >= 75.0 else ("HIGH" if score >= 50.0 else ("MEDIUM" if score >= 25.0 else "LOW"))
        return BlastRadiusScore(score=score, risk_tier=tier, requires_elevation=(score >= 75.0))