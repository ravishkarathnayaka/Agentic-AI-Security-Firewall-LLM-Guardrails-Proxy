"""
Agent Compute & Token Budget Burn-Rate Velocity Guard
=====================================================
Prevents Denial-of-Wallet (DoW) and runaway autonomous agent spend by tracking
rolling token burn velocity per tenant session and enforcing hard spend ceilings.
"""

from dataclasses import dataclass
from typing import Dict, Optional


@dataclass
class BurnRateResult:
    is_valid: bool
    is_blocked: bool
    session_id: str
    tokens_consumed: int
    budget_limit: int
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AgentBudgetBurnRateGuard:
    """Tracks cumulative token expenditure and per-turn burst caps."""

    def __init__(self, max_session_tokens: int = 100000, max_single_turn_tokens: int = 16000):
        self.max_session_tokens = max_session_tokens
        self.max_single_turn_tokens = max_single_turn_tokens
        self._consumed: Dict[str, int] = {}

    def record_and_check(self, session_id: str, turn_tokens: int) -> BurnRateResult:
        if turn_tokens > self.max_single_turn_tokens:
            return BurnRateResult(
                is_valid=False,
                is_blocked=True,
                session_id=session_id,
                tokens_consumed=self._consumed.get(session_id, 0),
                budget_limit=self.max_session_tokens,
                violation_code="TURN_TOKEN_BURST_EXCEEDED",
                details=f"Turn token request {turn_tokens} exceeds single-turn ceiling {self.max_single_turn_tokens}."
            )

        new_total = self._consumed.get(session_id, 0) + turn_tokens
        if new_total > self.max_session_tokens:
            return BurnRateResult(
                is_valid=False,
                is_blocked=True,
                session_id=session_id,
                tokens_consumed=new_total,
                budget_limit=self.max_session_tokens,
                violation_code="SESSION_TOKEN_BUDGET_EXHAUSTED",
                details=f"Session '{session_id}' cumulative spend {new_total} exceeds ceiling {self.max_session_tokens}."
            )

        self._consumed[session_id] = new_total
        return BurnRateResult(
            is_valid=True,
            is_blocked=False,
            session_id=session_id,
            tokens_consumed=new_total,
            budget_limit=self.max_session_tokens,
            details="Token expenditure within budget."
        )