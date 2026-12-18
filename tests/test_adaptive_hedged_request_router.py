import pytest
from proxy.resilience.adaptive_hedged_request_router import AdaptiveHedgedRequestRouter


def test_hedge_triggered_on_tail_latency():
    router = AdaptiveHedgedRequestRouter(hedge_latency_threshold_ms=300.0, max_hedge_budget=2)
    d1 = router.evaluate_hedge(primary_elapsed_ms=520.0, error_rate=0.05)
    assert d1.should_hedge is True
    assert d1.remaining_budget == 1


def test_hedge_suppressed_during_outage():
    router = AdaptiveHedgedRequestRouter(hedge_latency_threshold_ms=300.0, max_hedge_budget=5)
    d = router.evaluate_hedge(primary_elapsed_ms=900.0, error_rate=0.75)
    assert d.should_hedge is False
    assert d.remaining_budget == 5