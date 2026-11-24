import pytest
from proxy.guards.canary_hash_chain_tripwire_guard import CanaryHashChainTripwireGuard


def test_valid_canary_hop():
    guard = CanaryHashChainTripwireGuard()
    tok = guard.generate_hop_canary("sess_101", 1)
    res = guard.verify_hop("sess_101", 1, tok)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_broken_canary_chain():
    guard = CanaryHashChainTripwireGuard()
    res = guard.verify_hop("sess_101", 1, "invalid_canary_token_xyz")
    assert res.is_blocked is True
    assert res.violation_code == "CANARY_CHAIN_BROKEN"