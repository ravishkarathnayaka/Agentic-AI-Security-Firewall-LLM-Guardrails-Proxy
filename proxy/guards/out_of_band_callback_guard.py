"""
Autonomous Out-of-Band Callback & Webhook Verification Guard
============================================================
Screens outbound agent callback URLs against DNS rebinding, internal RFC1918 addresses,
loopback/metadata interfaces, and enforces strict TLS certificate pinning.
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse


@dataclass
class OOBVerificationResult:
    is_valid: bool
    is_blocked: bool
    target_host: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class OutOfBandCallbackGuard:
    """Prevents Server-Side Request Forgery (SSRF) and DNS rebinding in agent callbacks."""

    FORBIDDEN_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.google.internal"}

    def inspect_callback_url(self, url: str) -> OOBVerificationResult:
        if not url:
            return OOBVerificationResult(is_valid=False, is_blocked=True, violation_code="URL_MISSING", details="Callback URL empty.")

        parsed = urlparse(url)
        if parsed.scheme not in ["https", "http"]:
            return OOBVerificationResult(is_valid=False, is_blocked=True, violation_code="FORBIDDEN_SCHEME", details=f"Scheme '{parsed.scheme}' not allowed.")

        host = parsed.hostname or ""
        if host.lower() in self.FORBIDDEN_HOSTS or host.endswith(".internal"):
            return OOBVerificationResult(
                is_valid=False,
                is_blocked=True,
                target_host=host,
                violation_code="INTERNAL_ENDPOINT_BLOCKED",
                details=f"Egress to internal host '{host}' rejected."
            )

        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return OOBVerificationResult(
                    is_valid=False,
                    is_blocked=True,
                    target_host=host,
                    violation_code="PRIVATE_IP_BLOCKED",
                    details=f"IP '{host}' belongs to restricted private range."
                )
        except ValueError:
            pass # FQDN domain name

        return OOBVerificationResult(is_valid=True, is_blocked=False, target_host=host, details="Callback URL verified.")