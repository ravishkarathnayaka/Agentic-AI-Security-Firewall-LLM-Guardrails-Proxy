from proxy.guards.multi_agent_deadlock_livelock_guard import MultiAgentDeadlockLivelockGuard


def test_acyclic_swarm_healthy():
    guard = MultiAgentDeadlockLivelockGuard()
    res = guard.inspect_swarm_state({"a1": "a2", "a2": "a3"}, ["a1", "a2", "a3"])
    assert res.is_healthy is True


def test_circular_deadlock_blocked():
    guard = MultiAgentDeadlockLivelockGuard()
    res = guard.inspect_swarm_state({"a1": "a2", "a2": "a1"})
    assert res.is_blocked is True
    assert res.violation_code == "MULTI_AGENT_DEADLOCK_CYCLE"


def test_ping_pong_livelock_blocked():
    guard = MultiAgentDeadlockLivelockGuard(max_ping_pong_hops=4)
    res = guard.inspect_swarm_state({}, ["planner", "critic", "planner", "critic"])
    assert res.is_blocked is True
    assert res.violation_code == "MULTI_AGENT_PING_PONG_LIVELOCK"