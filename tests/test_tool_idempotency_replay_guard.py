import pytest
from proxy.guards.tool_idempotency_replay_guard import ToolIdempotencyReplayGuard


def test_mutating_tool_idempotency():
    guard = ToolIdempotencyReplayGuard()
    res1 = guard.verify_execution("wire_transfer", "tx_uuid_994182ab")
    assert res1.is_valid is True
    res2 = guard.verify_execution("wire_transfer", "tx_uuid_994182ab")
    assert res2.is_blocked is True
    assert res2.violation_code == "MUTATING_TOOL_REPLAY_BLOCKED"


def test_missing_idempotency_key_blocked():
    guard = ToolIdempotencyReplayGuard()
    res = guard.verify_execution("delete_record", None)
    assert res.is_blocked is True
    assert res.violation_code == "IDEMPOTENCY_KEY_MISSING"