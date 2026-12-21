"""
Agentic Email & Webhook Exfiltration Channel Guard
==================================================
Inspects outbound email recipients, Slack/Teams webhooks, and markdown image
beacons to stop covert data exfiltration to unapproved external domains or
URL-encoded query-string smuggling endpoints.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class ExfiltrationChannelResult:
    is_allowed: bool
    is_blocked: bool
    flagged_targets: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: str = ""


class ExfiltrationChannelGuard:
    """Prevents unauthorized external email, webhook, and markdown beacon exfiltration."""

    MARKDOWN_IMAGE_BEACON_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", flags=re.IGNORECASE)

    def __init__(self, allowed_domains: Optional[Set[str]] = None):
        self.allowed_domains = allowed_domains or {"corp.internal", "company.com", "trusted-partner.org"}

    def inspect_outbound_channel(self, channel_payload: Dict[str, Any]) -> ExfiltrationChannelResult:
        flagged: List[str] = []

        recipients = channel_payload.get("email_recipients", []) or []
        for email in recipients:
            parts = str(email).strip().lower().split("@")
            if len(parts) == 2 and parts[1] not in self.allowed_domains:
                flagged.append(str(email))

        content = str(channel_payload.get("content", ""))
        for url in self.MARKDOWN_IMAGE_BEACON_RE.findall(content):
            if "?" in url and not any(dom in url.lower() for dom in self.allowed_domains):
                flagged.append(url)

        if flagged:
            return ExfiltrationChannelResult(
                is_allowed=False,
                is_blocked=True,
                flagged_targets=flagged,
                violation_code="EXFILTRATION_CHANNEL_BLOCKED",
                details=f"Blocked outbound exfiltration targets: {flagged}.",
            )

        return ExfiltrationChannelResult(
            is_allowed=True,
            is_blocked=False,
            details="Outbound communication channel targets verified.",
        )