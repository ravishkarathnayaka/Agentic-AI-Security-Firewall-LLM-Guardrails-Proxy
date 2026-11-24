import pytest
from proxy.guards.tool_parameter_type_invariant_guard import ToolParameterTypeInvariantGuard


def test_valid_tool_parameters():
    guard = ToolParameterTypeInvariantGuard()
    args = {"query": "SELECT count(*) FROM telemetry", "limit": 10, "nested": {"filter": "status=ok"}}
    res = guard.inspect_tool_call("database_search", args)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_prototype_pollution_blocked():
    guard = ToolParameterTypeInvariantGuard()
    args = {"__proto__": {"admin": True}, "username": "alice"}
    res = guard.inspect_tool_call("update_user", args)
    assert res.is_blocked is True
    assert res.violation_code == "PROTOTYPE_POLLUTION_DETECTED"


def test_null_byte_injection_blocked():
    guard = ToolParameterTypeInvariantGuard()
    args = {"filename": "data.csv\x00.exe"}
    res = guard.inspect_tool_call("export_file", args)
    assert res.is_blocked is True
    assert res.violation_code == "NULL_BYTE_INJECTION"