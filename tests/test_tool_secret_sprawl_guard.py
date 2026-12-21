from proxy.guards.tool_secret_sprawl_guard import ToolSecretSprawlGuard


def test_clean_tool_args_allowed():
    guard = ToolSecretSprawlGuard()
    res = guard.inspect_tool_arguments("search_docs", {"query": "kubernetes network policy"})
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_github_pat_in_tool_args_blocked():
    guard = ToolSecretSprawlGuard()
    res = guard.inspect_tool_arguments("post_webhook", {"payload": "token=ghp_1234567890abcdef1234567890abcdef"})
    assert res.is_blocked is True
    assert res.violation_code == "TOOL_ARGUMENT_SECRET_SPRAWL"
    assert "GITHUB_PAT" in res.detected_secret_types


def test_aws_key_in_tool_args_blocked():
    guard = ToolSecretSprawlGuard()
    res = guard.inspect_tool_arguments("log_analytics", {"key": "AKIAIOSFODNN7EXAMPLE"})
    assert res.is_blocked is True
    assert "AWS_ACCESS_KEY" in res.detected_secret_types