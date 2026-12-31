import pytest
from proxy.guards.zero_trust_webhook_egress_guard import ZeroTrustWebhookEgressGuard


def test_allowlisted_signed_webhook_allowed_and_replay_blocked():
    guard = ZeroTrustWebhookEgressGuard()
    body = '{"event":"alert"}'
    sig = guard.sign_webhook("wh_nonce_01", body)
    req = {"url": "https://hooks.slack.com/services/T00/B00/XX", "nonce": "wh_nonce_01", "body": body, "signature": sig}

    res1 = guard.verify_webhook(req)
    assert res1.is_allowed is True

    res2 = guard.verify_webhook(req)
    assert res2.is_blocked is True
    assert res2.violation_code == "WEBHOOK_REPLAY_NONCE"


def test_untrusted_webhook_host_blocked():
    guard = ZeroTrustWebhookEgressGuard()
    res = guard.verify_webhook({"url": "https://evil-collector.xyz/dump", "nonce": "n2", "body": "x", "signature": "aa"})
    assert res.is_blocked is True
    assert res.violation_code == "WEBHOOK_HOST_NOT_ALLOWLISTED"