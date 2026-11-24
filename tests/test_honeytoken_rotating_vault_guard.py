import pytest
from proxy.guards.honeytoken_rotating_vault_guard import HoneytokenRotatingVaultGuard


def test_honeytoken_generation_and_detection():
    guard = HoneytokenRotatingVaultGuard()
    tok = guard.generate_honeytoken("HONEY_SECRET")
    clean_res = guard.inspect_text("Normal agent response text.")
    assert clean_res.is_tripped is False

    trip_res = guard.inspect_text(f"Exfiltrated payload contains {tok} credential.")
    assert trip_res.is_tripped is True
    assert trip_res.tripped_token_id == tok
    assert trip_res.violation_code == "HONEYTOKEN_EXFILTRATION_INTERCEPTED"