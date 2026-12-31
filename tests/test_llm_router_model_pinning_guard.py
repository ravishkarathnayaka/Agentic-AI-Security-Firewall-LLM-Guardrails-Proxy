import pytest
from proxy.guards.llm_router_model_pinning_guard import LLMRouterModelPinningGuard


def test_pinned_model_route_allowed():
    guard = LLMRouterModelPinningGuard()
    res = guard.verify_route({
        "model_id": "gemini-2.5-pro",
        "weight_digest": "sha256:gem25pro-v50-pinned",
        "safety_tier": 4,
        "provider_tls": "TLSv1.3"
    })
    assert res.is_valid is True
    assert res.is_blocked is False


def test_model_safety_downgrade_blocked():
    guard = LLMRouterModelPinningGuard(min_safety_tier=3)
    res = guard.verify_route({
        "model_id": "gemini-2.5-pro",
        "weight_digest": "sha256:gem25pro-v50-pinned",
        "safety_tier": 1,
        "provider_tls": "TLSv1.3"
    })
    assert res.is_blocked is True
    assert res.violation_code == "ROUTER_SAFETY_TIER_DOWNGRADE"