"""
Zero-Trust Webhook Egress Guard
===============================
Verifies outbound webhook notifications triggered by autonomous agents against
an approved HTTPS destination allowlist, valid HMAC-SHA256 signature headers,
and single-use replay nonces.
"""

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set
from urllib.parse import urlparse


@dataclass
class WebhookEgressResult:
    is_allowed: bool
    is_blocked: bool
    target_host: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class ZeroTrustWebhookEgressGuard:
    """Enforces signed, allowlisted, replay-protected outbound agent webhooks."""

    def __init__(self, allowed_hosts: Optional[Set[str]] = None, signing_secret: str = "webhook-egress-hmac-v50"):
        self.allowed_hosts: Set[str] = set(allowed_hosts or {"hooks.slack.com", "events.pagerduty.com", "api.opsgenie.com"})
        self._secret = signing_secret.encode("utf-8")
        self._seen_nonces: Set[str] = set()

    def sign_webhook(self, nonce: str, body: str) -> str:
        return hmac.new(self._secret, f"{nonce}.{body}".encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_webhook(self, req: Dict[str, Any]) -> WebhookEgressResult:
        if not req:
            return WebhookEgressResult(is_allowed=False, is_blocked=True, violation_code="WEBHOOK_REQ_MISSING", details="Webhook descriptor missing.")

        url = str(req.get("url", "")).strip()
        nonce = str(req.get("nonce", "")).strip()
        body = str(req.get("body", ""))
        signature = str(req.get("signature", "")).strip()

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host not in self.allowed_hosts:
            return WebhookEgressResult(
                is_allowed=False,
                is_blocked=True,
                target_host=host or None,
                violation_code="WEBHOOK_HOST_NOT_ALLOWLISTED",
                details=f"Webhook destination '{url}' is not an approved HTTPS allowlist host."
            )

        if not nonce or nonce in self._seen_nonces:
            return WebhookEgressResult(
                is_allowed=False,
                is_blocked=True,
                target_host=host,
                violation_code="WEBHOOK_REPLAY_NONCE",
                details="Webhook nonce missing or already consumed."
            )

        expected = self.sign_webhook(nonce, body)
        if not hmac.compare_digest(expected, signature):
            return WebhookEgressResult(
                is_allowed=False,
                is_blocked=True,
                target_host=host,
                violation_code="WEBHOOK_SIGNATURE_INVALID",
                details="Webhook HMAC-SHA256 signature verification failed."
            )

        self._seen_nonces.add(nonce)
        return WebhookEgressResult(is_allowed=True, is_blocked=False, target_host=host, details="Outbound webhook verified and authorized.")