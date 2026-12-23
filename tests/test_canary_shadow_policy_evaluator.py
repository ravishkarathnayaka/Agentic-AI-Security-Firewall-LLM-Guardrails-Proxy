from proxy.resilience.canary_shadow_policy_evaluator import CanaryShadowPolicyEvaluator


def test_shadow_policy_divergence_tracking():
    ev = CanaryShadowPolicyEvaluator()
    ev.record_comparison(prod_blocked=False, shadow_blocked=False)
    ev.record_comparison(prod_blocked=True, shadow_blocked=True)
    ev.record_comparison(prod_blocked=False, shadow_blocked=True)
    ev.record_comparison(prod_blocked=False, shadow_blocked=False)
    rep = ev.get_report()
    assert rep.total_evaluated == 4
    assert rep.shadow_blocks == 2
    assert rep.divergence_rate == 0.25