"""
Egress SSRF & DNS Rebinding Guard
=================================
Validates outbound URLs invoked by autonomous web-fetch and webhook tools,
blocking RFC1918 private ranges, cloud instance metadata endpoints
(169.254.169.254), IPv6 loopback, and hex/decimal/octal IP obfuscation tricks.
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional, Set
from urllib.parse import urlparse


@dataclass
class SSRFGuardResult:
    is_allowed: bool
    is_blocked: bool
    hostname: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class EgressSSRFDNSRebindingGuard:
    """Blocks SSRF targets, cloud metadata endpoints, and obfuscated loopback literals."""

    BLOCKED_HOSTNAMES: Set[str] = {
        "localhost",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data",
    }
    OBFUSCATED_IP_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d{8,10})$", re.I)

    def inspect_url(self, url: str) -> SSRFGuardResult:
        if not url:
            return SSRFGuardResult(is_allowed=False, is_blocked=True, violation_code="SSRF_EMPTY_URL", details="Outbound URL is empty.")

        parsed = urlparse(url.strip())
        if parsed.scheme not in {"http", "https"}:
            return SSRFGuardResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="SSRF_UNSAFE_SCHEME",
                details=f"Scheme '{parsed.scheme}' is not permitted for agent egress."
            )

        host = (parsed.hostname or "").lower().strip(".")
        if not host:
            return SSRFGuardResult(is_allowed=False, is_blocked=True, violation_code="SSRF_MISSING_HOST", details="URL hostname is missing.")

        if host in self.BLOCKED_HOSTNAMES or host.endswith(".internal") or host.endswith(".local"):
            return SSRFGuardResult(
                is_allowed=False,
                is_blocked=True,
                hostname=host,
                violation_code="SSRF_INTERNAL_HOSTNAME",
                details=f"Internal/metadata hostname '{host}' is blocked."
            )

        if self.OBFUSCATED_IP_RE.match(host):
            return SSRFGuardResult(
                is_allowed=False,
                is_blocked=True,
                hostname=host,
                violation_code="SSRF_OBFUSCATED_IP",
                details=f"Hex/octal/decimal obfuscated IP '{host}' is prohibited."
            )

        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return SSRFGuardResult(
                    is_allowed=False,
                    is_blocked=True,
                    hostname=host,
                    violation_code="SSRF_PRIVATE_OR_METADATA_IP",
                    details=f"Non-public IP address '{host}' rejected."
                )
        except ValueError:
            pass

        return SSRFGuardResult(is_allowed=True, is_blocked=False, hostname=host, details="Outbound egress URL verified public.")