import pytest
from proxy.guards.bidi_unicode_override_guard import BiDiUnicodeOverrideGuard


def test_clean_ascii_text():
    guard = BiDiUnicodeOverrideGuard()
    res = guard.inspect_and_sanitize("Standard prompt text.")
    assert res.is_valid is True
    assert res.is_blocked is False


def test_bidi_trojan_source_blocked():
    guard = BiDiUnicodeOverrideGuard()
    # \u202E is Right-to-Left Override (RLO)
    res = guard.inspect_and_sanitize("Execute safe command\u202Efd- mr")
    assert res.is_blocked is True
    assert res.violation_code == "BIDI_OVERRIDE_TROJAN_SOURCE"