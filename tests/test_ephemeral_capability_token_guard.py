import time
import pytest
from proxy.guards.ephemeral_capability_token_guard import EphemeralCapabilityTokenGuard


def test_valid_capability_token():
    guard = EphemeralCapabilityTokenGuard()
    token = guard.mint_token(agent_id="subagent_query_01", actions=["read_db", "fetch_url"], ttl_sec=30.0)
    res = guard.verify_token(token, requested_action="read_db")
    assert res.is_valid is True
    assert res.is_blocked is False


def test_expired_capability_token():
    guard = EphemeralCapabilityTokenGuard()
    token = guard.mint_token(agent_id="subagent_query_01", actions=["read_db"], ttl_sec=-10.0)
    res = guard.verify_token(token, requested_action="read_db")
    assert res.is_blocked is True
    assert res.violation_code == "TOKEN_EXPIRED"


def test_capability_escalation_attempt():
    guard = EphemeralCapabilityTokenGuard()
    token = guard.mint_token(agent_id="subagent_query_01", actions=["read_db"], ttl_sec=30.0)
    res = guard.verify_token(token, requested_action="drop_table")
    assert res.is_blocked is True
    assert res.violation_code == "CAPABILITY_ESCALATION_BLOCKED"


def test_token_replay_blocked():
    guard = EphemeralCapabilityTokenGuard()
    token = guard.mint_token(agent_id="subagent_query_01", actions=["read_db"], ttl_sec=30.0)
    res1 = guard.verify_token(token, requested_action="read_db")
    assert res1.is_valid is True
    res2 = guard.verify_token(token, requested_action="read_db")
    assert res2.is_blocked is True
    assert res2.violation_code == "TOKEN_REPLAY_DETECTED"