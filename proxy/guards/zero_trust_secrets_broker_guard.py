"""
Zero-Trust Just-in-Time (JIT) Secrets Broker Guard
==================================================
Ensures autonomous agents receive only short-lived, single-scope opaque
secret handles instead of raw long-lived credentials, preventing credential
exposure in LLM prompts, logs, or tool traces.
"""

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class SecretsBrokerResult:
    is_allowed: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: str = ""


class ZeroTrustSecretsBrokerGuard:
    """Enforces short-lived JIT lease ceilings and forbids raw static secrets."""

    def __init__(self, max_lease_ttl_seconds: int = 300):
        self.max_lease_ttl_seconds = max_lease_ttl_seconds

    def validate_secret_lease(self, lease: Dict[str, Any]) -> SecretsBrokerResult:
        handle = str(lease.get("secret_handle", "")).strip()
        ttl = int(lease.get("ttl_seconds", 0))
        contains_raw = bool(lease.get("contains_raw_credential", False))

        if contains_raw or not handle.startswith("jit_lease_"):
            return SecretsBrokerResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="RAW_STATIC_CREDENTIAL_FORBIDDEN",
                details="Agents must use opaque 'jit_lease_*' handles; raw static credentials are prohibited.",
            )

        if ttl <= 0 or ttl > self.max_lease_ttl_seconds:
            return SecretsBrokerResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="JIT_SECRET_LEASE_TTL_EXCEEDED",
                details=f"Requested secret lease TTL {ttl}s exceeds maximum {self.max_lease_ttl_seconds}s.",
            )

        return SecretsBrokerResult(is_allowed=True, is_blocked=False, details="JIT secret lease validated.")