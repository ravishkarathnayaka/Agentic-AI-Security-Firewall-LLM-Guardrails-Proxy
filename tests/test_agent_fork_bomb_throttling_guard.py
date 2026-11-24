import pytest
from proxy.guards.agent_fork_bomb_throttling_guard import AgentForkBombThrottlingGuard


def test_normal_agent_spawn():
    guard = AgentForkBombThrottlingGuard(max_tree_depth=4, max_fanout_per_agent=3)
    res = guard.register_spawn("root_agent", "worker_1", current_depth=1)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_depth_overflow_blocked():
    guard = AgentForkBombThrottlingGuard(max_tree_depth=2)
    res = guard.register_spawn("sub_2", "sub_3", current_depth=3)
    assert res.is_blocked is True
    assert res.violation_code == "FORK_BOMB_MAX_DEPTH_EXCEEDED"


def test_fanout_exhaustion_blocked():
    guard = AgentForkBombThrottlingGuard(max_fanout_per_agent=2)
    guard.register_spawn("root", "child_1", 1)
    guard.register_spawn("root", "child_2", 1)
    res3 = guard.register_spawn("root", "child_3", 1)
    assert res3.is_blocked is True
    assert res3.violation_code == "FANOUT_LIMIT_BREACHED"