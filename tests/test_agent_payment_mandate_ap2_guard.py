import pytest
from proxy.guards.agent_payment_mandate_ap2_guard import AgentPaymentMandateAP2Guard


def test_ap2_signed_mandate_within_cap_allowed():
    guard = AgentPaymentMandateAP2Guard()
    sig = guard.sign_mandate("mnd_101", 250.00, "USD", "cloud-vendor-inc")
    res = guard.verify_payment({
        "mandate_id": "mnd_101",
        "mandate_max_amount": 250.00,
        "requested_amount": 199.50,
        "currency": "USD",
        "mandate_currency": "USD",
        "merchant": "cloud-vendor-inc",
        "mandate_merchant": "cloud-vendor-inc",
        "mandate_signature": sig
    })
    assert res.is_authorized is True
    assert res.is_blocked is False


def test_ap2_amount_over_cap_blocked():
    guard = AgentPaymentMandateAP2Guard()
    sig = guard.sign_mandate("mnd_102", 100.00, "USD", "cloud-vendor-inc")
    res = guard.verify_payment({
        "mandate_id": "mnd_102",
        "mandate_max_amount": 100.00,
        "requested_amount": 500.00,
        "currency": "USD",
        "mandate_currency": "USD",
        "merchant": "cloud-vendor-inc",
        "mandate_merchant": "cloud-vendor-inc",
        "mandate_signature": sig
    })
    assert res.is_blocked is True
    assert res.violation_code == "AP2_AMOUNT_EXCEEDS_MANDATE"