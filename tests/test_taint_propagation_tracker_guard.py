from proxy.guards.taint_propagation_tracker_guard import TaintPropagationTrackerGuard


def test_clean_flow_to_privileged_sink_allowed():
    guard = TaintPropagationTrackerGuard()
    res = guard.inspect_flow({
        "sink_tool": "run_sql_write",
        "argument_taints": {"query_param": ["TRUSTED_SYSTEM"]},
    })
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_untrusted_web_taint_into_shell_blocked():
    guard = TaintPropagationTrackerGuard()
    res = guard.inspect_flow({
        "sink_tool": "exec_shell",
        "argument_taints": {"cmd": ["UNTRUSTED_WEB"]},
    })
    assert res.is_blocked is True
    assert res.violation_code == "TAINTED_FLOW_TO_PRIVILEGED_SINK"
    assert "cmd" in res.tainted_fields


def test_explicitly_sanitized_argument_allowed():
    guard = TaintPropagationTrackerGuard()
    res = guard.inspect_flow({
        "sink_tool": "send_external_http",
        "argument_taints": {"body": ["UNTRUSTED_EMAIL"]},
        "sanitized_arguments": ["body"],
    })
    assert res.is_allowed is True
    assert res.is_blocked is False