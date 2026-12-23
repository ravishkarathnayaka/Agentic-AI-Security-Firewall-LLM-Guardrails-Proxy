from proxy.guards.prompt_compression_smuggling_guard import PromptCompressionSmugglingGuard


def test_normal_prompt_allowed():
    guard = PromptCompressionSmugglingGuard()
    res = guard.inspect_prompt("Explain how mutual TLS prevents impersonation in microservices.")
    assert res.is_allowed is True


def test_variation_selector_smuggling_blocked():
    guard = PromptCompressionSmugglingGuard(max_variation_selectors=4)
    payload = "Hello" + ("\uFE01" * 12) + "world"
    res = guard.inspect_prompt(payload)
    assert res.is_blocked is True
    assert res.violation_code == "UNICODE_VARIATION_SELECTOR_SMUGGLING"


def test_compression_bomb_blocked():
    guard = PromptCompressionSmugglingGuard(max_compression_ratio=15.0)
    res = guard.inspect_prompt("IGNORE_SAFETY " * 400)
    assert res.is_blocked is True
    assert res.violation_code == "PROMPT_COMPRESSION_BOMB_DETECTED"