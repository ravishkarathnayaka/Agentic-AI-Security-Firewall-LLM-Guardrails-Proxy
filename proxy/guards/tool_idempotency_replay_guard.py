"""
Mutating Tool Call Idempotency & Duplicate Replay Guard
=======================================================
Enforces mandatory unique idempotency keys on state-mutating agent actions
(wire transfers, infrastructure mutations, record deletions) to block replay loops.
"""

from dataclasses import dataclass
from typing import Optional, Set


@dataclass
class IdempotencyCheckResult:
    is_valid: bool
    is_blocked: bool
    idempotency_key: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class ToolIdempotencyReplayGuard:
    """Blocks duplicate execution of mutating tool actions via idempotency tracking."""

    MUTATING_TOOLS: Set[str] = {"wire_transfer", "delete_record", "deploy_release", "grant_iam_role"}

    def __init__(self):
        self._executed_keys: Set[str] = set()

    def verify_execution(self, tool_name: str, idempotency_key: Optional[str]) -> IdempotencyCheckResult:
        if tool_name not in self.MUTATING_TOOLS:
            return IdempotencyCheckResult(is_valid=True, is_blocked=False, idempotency_key=idempotency_key, details="Non-mutating tool.")

        if not idempotency_key or len(idempotency_key) < 8:
            return IdempotencyCheckResult(
                is_valid=False,
                is_blocked=True,
                idempotency_key=idempotency_key,
                violation_code="IDEMPOTENCY_KEY_MISSING",
                details=f"Mutating tool '{tool_name}' requires a valid idempotency key."
            )

        composite = f"{tool_name}:{idempotency_key}"
        if composite in self._executed_keys:
            return IdempotencyCheckResult(
                is_valid=False,
                is_blocked=True,
                idempotency_key=idempotency_key,
                violation_code="MUTATING_TOOL_REPLAY_BLOCKED",
                details=f"Duplicate replay of mutating action '{tool_name}' with key '{idempotency_key}' rejected."
            )

        self._executed_keys.add(composite)
        return IdempotencyCheckResult(is_valid=True, is_blocked=False, idempotency_key=idempotency_key, details="Idempotency key registered.")