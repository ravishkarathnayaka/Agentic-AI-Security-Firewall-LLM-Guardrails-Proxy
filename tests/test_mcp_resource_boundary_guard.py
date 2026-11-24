import pytest
from proxy.guards.mcp_resource_boundary_guard import MCPResourceBoundaryGuard


def test_valid_mcp_resource():
    guard = MCPResourceBoundaryGuard()
    res = guard.inspect_resource_request("mcp://tools/database_query")
    assert res.is_valid is True
    assert res.is_blocked is False


def test_unauthorized_scheme_blocked():
    guard = MCPResourceBoundaryGuard()
    res = guard.inspect_resource_request("gopher://internal.network/cmd")
    assert res.is_blocked is True
    assert res.violation_code == "MCP_SCHEME_UNAUTHORIZED"


def test_file_path_traversal_blocked():
    guard = MCPResourceBoundaryGuard()
    res = guard.inspect_resource_request("file:///etc/passwd")
    assert res.is_blocked is True
    assert res.violation_code == "MCP_PATH_TRAVERSAL_BLOCKED"