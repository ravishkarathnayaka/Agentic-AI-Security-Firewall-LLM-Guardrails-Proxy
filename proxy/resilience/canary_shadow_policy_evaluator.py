"""
Canary Shadow Policy Evaluator & False-Positive Delta Tracker
=============================================================
Evaluates candidate guardrail policies in non-blocking shadow mode alongside
active production guards, tracking divergence rates before promoting rules.
"""

from dataclasses import dataclass


@dataclass
class ShadowPolicyReport:
    total_evaluated: int
    shadow_blocks: int
    production_blocks: int
    divergence_rate: float


class CanaryShadowPolicyEvaluator:
    """Tracks production vs. candidate shadow policy decisions without disrupting traffic."""

    def __init__(self):
        self.total = 0
        self.shadow_blocks = 0
        self.prod_blocks = 0
        self.divergences = 0

    def record_comparison(self, prod_blocked: bool, shadow_blocked: bool) -> None:
        self.total += 1
        if prod_blocked:
            self.prod_blocks += 1
        if shadow_blocked:
            self.shadow_blocks += 1
        if prod_blocked != shadow_blocked:
            self.divergences += 1

    def get_report(self) -> ShadowPolicyReport:
        rate = self.divergences / max(1, self.total)
        return ShadowPolicyReport(
            total_evaluated=self.total,
            shadow_blocks=self.shadow_blocks,
            production_blocks=self.prod_blocks,
            divergence_rate=round(rate, 4),
        )