"""
Tool-Argument Secret-Sprawl & Credential Leak Guard
===================================================
Inspects outbound tool call arguments before dispatching to third-party APIs or
MCP servers so cloud tokens, Stripe keys, Slack webhooks, and GitHub PATs cannot
be accidentally or maliciously leaked into external tool parameters.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class SecretSprawlResult:
    is_allowed: bool
    is_blocked: bool
    detected_secret_types: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: str = ""


class ToolSecretSprawlGuard:
    """Scans serialized tool arguments for high-risk API credentials and secrets."""

    SECRET_PATTERNS = {
        "AWS_ACCESS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "GITHUB_PAT": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
        "STRIPE_LIVE_KEY": re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
        "SLACK_BOT_TOKEN": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
        "PEM_PRIVATE_KEY": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    }

    def inspect_tool_arguments(self, tool_name: str, arguments: Dict[str, Any]) -> SecretSprawlResult:
        serialized = json.dumps(arguments, sort_keys=True)
        hits: List[str] = []

        for secret_type, regex in self.SECRET_PATTERNS.items():
            if regex.search(serialized):
                hits.append(secret_type)

        if hits:
            return SecretSprawlResult(
                is_allowed=False,
                is_blocked=True,
                detected_secret_types=hits,
                violation_code="TOOL_ARGUMENT_SECRET_SPRAWL",
                details=f"Blocked secrets ({', '.join(hits)}) inside arguments for tool '{tool_name}'.",
            )

        return SecretSprawlResult(
            is_allowed=True,
            is_blocked=False,
            details=f"Tool '{tool_name}' arguments free of detected credentials.",
        )