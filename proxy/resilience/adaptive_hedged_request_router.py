"""
Adaptive Hedged Request Router
==============================
Manages upstream LLM failover hedging budgets so tail-latency spikes trigger
secondary region hedges without amplifying retry storms during outages.
"""

from dataclasses import dataclass
from typing import Dict


@dataclass
class HedgeDecision:
    should_hedge: bool
    target_region: str
    remaining_budget: int
    reason: str


class AdaptiveHedgedRequestRouter:
    """Controls speculative hedged upstream requests under a strict token-bucket budget."""

    def __init__(self, hedge_latency_threshold_ms: float = 450.0, max_hedge_budget: int = 10, secondary_region: str = "eu-west-1"):
        self.hedge_latency_threshold_ms = hedge_latency_threshold_ms
        self.max_hedge_budget = max_hedge_budget
        self.secondary_region = secondary_region
        self._remaining_budget = max_hedge_budget

    def evaluate_hedge(self, primary_elapsed_ms: float, error_rate: float = 0.0) -> HedgeDecision:
        if error_rate >= 0.5:
            return HedgeDecision(
                should_hedge=False,
                target_region=self.secondary_region,
                remaining_budget=self._remaining_budget,
                reason="Hedging suppressed during elevated upstream error rate to prevent retry storm."
            )
        if primary_elapsed_ms < self.hedge_latency_threshold_ms:
            return HedgeDecision(
                should_hedge=False,
                target_region=self.secondary_region,
                remaining_budget=self._remaining_budget,
                reason="Primary latency within nominal SLO threshold."
            )
        if self._remaining_budget <= 0:
            return HedgeDecision(
                should_hedge=False,
                target_region=self.secondary_region,
                remaining_budget=0,
                reason="Hedge budget exhausted."
            )
        self._remaining_budget -= 1
        return HedgeDecision(
            should_hedge=True,
            target_region=self.secondary_region,
            remaining_budget=self._remaining_budget,
            reason=f"Tail latency {primary_elapsed_ms}ms exceeded threshold; hedging to {self.secondary_region}."
        )

    def replenish_budget(self, amount: int = 1) -> None:
        self._remaining_budget = min(self.max_hedge_budget, self._remaining_budget + max(0, amount))