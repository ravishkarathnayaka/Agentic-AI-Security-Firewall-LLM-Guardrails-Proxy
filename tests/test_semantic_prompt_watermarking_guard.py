import pytest
from proxy.guards.semantic_prompt_watermarking_guard import SemanticPromptWatermarkingGuard


def test_short_text_watermark():
    guard = SemanticPromptWatermarkingGuard()
    res = guard.detect_watermark("hello world")
    assert res.is_watermarked is False
    assert "Text too short" in res.details


def test_baseline_text():
    guard = SemanticPromptWatermarkingGuard()
    res = guard.detect_watermark("The autonomous AI security firewall proxy protects against standard prompt injection attacks in enterprise deployments.")
    assert res.green_token_ratio >= 0.0