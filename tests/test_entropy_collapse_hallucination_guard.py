import pytest
from proxy.guards.entropy_collapse_hallucination_guard import EntropyCollapseHallucinationGuard


def test_healthy_text_entropy():
    guard = EntropyCollapseHallucinationGuard(min_length_words=10)
    text = "The enterprise firewall proxy inspects inbound prompts and outbound generations to guarantee safety and compliance."
    res = guard.evaluate_entropy(text)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_entropy_collapse_loop_blocked():
    guard = EntropyCollapseHallucinationGuard(min_entropy_threshold=1.5, min_length_words=10)
    text = "loop " * 40
    res = guard.evaluate_entropy(text)
    assert res.is_blocked is True
    assert res.violation_code == "SEMANTIC_ENTROPY_COLLAPSE"