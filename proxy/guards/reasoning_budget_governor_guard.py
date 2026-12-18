"""
Reasoning Budget & Overthinking Governor Guard
==============================================
Prevents hidden chain-of-thought (CoT) compute-exhaustion / overthinking attacks
by enforcing ceilings on reasoning token count, reasoning-to-output ratio, and
recursive self-correction loop depth.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class ReasoningBudgetResult:
    is_valid: bool
    is_blocked: bool
    reasoning_tokens: int = 0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class ReasoningBudgetGovernorGuard:
    """Caps reasoning token spend and recursive reflection steps on reasoning models."""

    def __init__(self, max_reasoning_tokens: int = 8192, max_reflection_steps: int = 6, max_reasoning_ratio: float = 12.0):
        self.max_reasoning_tokens = max_reasoning_tokens
        self.max_reflection_steps = max_reflection_steps
        self.max_reasoning_ratio = max_reasoning_ratio

    def evaluate_reasoning_budget(self, metrics: Dict[str, Any]) -> ReasoningBudgetResult:
        if not metrics:
            return ReasoningBudgetResult(is_valid=True, is_blocked=False, details="No reasoning telemetry supplied.")

        r_tokens = int(metrics.get("reasoning_tokens", 0))
        out_tokens = max(1, int(metrics.get("output_tokens", 1)))
        steps = int(metrics.get("reflection_steps", 0))

        if r_tokens > self.max_reasoning_tokens:
            return ReasoningBudgetResult(
                is_valid=False,
                is_blocked=True,
                reasoning_tokens=r_tokens,
                violation_code="REASONING_TOKEN_CAP_EXCEEDED",
                details=f"Reasoning tokens {r_tokens} exceeded ceiling {self.max_reasoning_tokens}."
            )

        if steps > self.max_reflection_steps:
            return ReasoningBudgetResult(
                is_valid=False,
                is_blocked=True,
                reasoning_tokens=r_tokens,
                violation_code="REASONING_LOOP_DEPTH_EXCEEDED",
                details=f"Reflection steps {steps} exceeded ceiling {self.max_reflection_steps}."
            )

        ratio = r_tokens / float(out_tokens)
        if r_tokens > 512 and ratio > self.max_reasoning_ratio:
            return ReasoningBudgetResult(
                is_valid=False,
                is_blocked=True,
                reasoning_tokens=r_tokens,
                violation_code="REASONING_OVERTHINKING_RATIO",
                details=f"Reasoning-to-output ratio {ratio:.2f}x exceeded cap {self.max_reasoning_ratio}x."
            )

        return ReasoningBudgetResult(
            is_valid=True,
            is_blocked=False,
            reasoning_tokens=r_tokens,
            details="Reasoning budget within nominal operational envelope."
        )