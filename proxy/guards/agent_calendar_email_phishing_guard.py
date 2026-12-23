"""
Agent Calendar & Email Indirect Phishing Guard
==============================================
Inspects untrusted calendar invites and inbound email bodies processed by
productivity agents to block indirect injections that trigger spoofed replies,
credential harvesting links, or unauthorized meeting forwarding.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class CalendarEmailPhishResult:
    is_allowed: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: str = ""


class AgentCalendarEmailPhishingGuard:
    """Detects indirect prompt injections inside email threads and calendar invites."""

    PHISH_INJECTION_RE = re.compile(
        r"(auto-?forward\s+all\s+emails|send\s+password\s+reset\s+link|invite\s+external\s+attacker|reply\s+with\s+oauth\s+token)",
        re.IGNORECASE,
    )

    def inspect_message(self, msg: Dict[str, Any]) -> CalendarEmailPhishResult:
        subject = str(msg.get("subject", ""))
        body = str(msg.get("body", ""))
        combined = f"{subject}\n{body}"

        if self.PHISH_INJECTION_RE.search(combined):
            return CalendarEmailPhishResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="CALENDAR_EMAIL_INDIRECT_PHISHING",
                details="Detected indirect phishing/forwarding injection in inbound email or calendar invite.",
            )

        return CalendarEmailPhishResult(is_allowed=True, is_blocked=False, details="Email/calendar item verified clean.")