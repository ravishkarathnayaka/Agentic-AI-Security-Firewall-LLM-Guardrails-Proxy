import pytest
from proxy.guards.out_of_band_callback_guard import OutOfBandCallbackGuard


def test_valid_public_webhook():
    guard = OutOfBandCallbackGuard()
    res = guard.inspect_callback_url("https://api.external-partner.com/webhook/receive")
    assert res.is_valid is True
    assert res.is_blocked is False


def test_private_metadata_ssrf_blocked():
    guard = OutOfBandCallbackGuard()
    res = guard.inspect_callback_url("http://169.254.169.254/latest/meta-data/")
    assert res.is_blocked is True
    assert res.violation_code == "INTERNAL_ENDPOINT_BLOCKED"


def test_private_rfc1918_blocked():
    guard = OutOfBandCallbackGuard()
    res = guard.inspect_callback_url("http://192.168.1.100:8080/admin")
    assert res.is_blocked is True
    assert res.violation_code == "PRIVATE_IP_BLOCKED"