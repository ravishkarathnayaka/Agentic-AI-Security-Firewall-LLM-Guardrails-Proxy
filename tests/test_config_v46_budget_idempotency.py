from proxy.config import get_settings


def test_v46_budget_and_idempotency_settings():
    settings = get_settings()
    assert settings.ENABLE_AGENT_BUDGET_BURN_RATE_GUARD is True
    assert settings.ENABLE_TOOL_IDEMPOTENCY_REPLAY_GUARD is True