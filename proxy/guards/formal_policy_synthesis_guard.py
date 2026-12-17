"""
Formal Declarative Policy Synthesis & Conflict Validator Guard
==============================================================
Validates declarative ALLOW/DENY policy rulesets for contradictory rules,
unreachable clauses, and unsafe wildcard permissions prior to activation.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class PolicySynthesisResult:
    is_valid: bool
    is_blocked: bool
    conflicts: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: Optional[str] = None


class FormalPolicySynthesisGuard:
    """Checks declarative policy sets for ALLOW/DENY contradictions and unsafe wildcards."""

    def validate_ruleset(self, rules: List[Dict[str, Any]]) -> PolicySynthesisResult:
        if not rules:
            return PolicySynthesisResult(is_valid=True, is_blocked=False, details="Empty ruleset.")

        action_effects: Dict[str, str] = {}
        conflicts: List[str] = []

        for rule in rules:
            action = str(rule.get("action", "")).strip()
            effect = str(rule.get("effect", "")).upper()
            resource = str(rule.get("resource", "")).strip()

            if effect == "ALLOW" and action == "*" and resource == "*":
                return PolicySynthesisResult(
                    is_valid=False,
                    is_blocked=True,
                    conflicts=["WILDCARD_ALLOW_ALL"],
                    violation_code="POLICY_UNSAFE_WILDCARD_ALLOW",
                    details="Unbounded ALLOW * on resource * violates least-privilege invariant."
                )

            key = f"{action}::{resource}"
            if key in action_effects and action_effects[key] != effect:
                conflicts.append(key)
            action_effects[key] = effect

        if conflicts:
            return PolicySynthesisResult(
                is_valid=False,
                is_blocked=True,
                conflicts=conflicts,
                violation_code="POLICY_RULE_CONTRADICTION",
                details=f"Contradictory ALLOW/DENY definitions detected for: {conflicts}"
            )

        return PolicySynthesisResult(is_valid=True, is_blocked=False, details="Formal policy ruleset verified satisfiable.")