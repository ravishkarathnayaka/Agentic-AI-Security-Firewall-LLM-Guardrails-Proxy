"""
SPIFFE/SPIRE Workload SVID mTLS Identity Guard
==============================================
Verifies short-lived SPIFFE Verifiable Identity Documents (SVIDs) for autonomous
agent workloads across Kubernetes and service-mesh trust domains.
"""

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class SPIFFESVIDResult:
    is_valid: bool
    is_blocked: bool
    spiffe_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: str = ""


class SPIFFESVIDIdentityGuard:
    """Authenticates SPIFFE IDs, trust domains, and X.509/JWT SVID expirations."""

    def __init__(self, trusted_domains: Optional[Set[str]] = None):
        self.trusted_domains = trusted_domains or {"prod.ai-mesh.internal", "secops.enterprise.local"}

    def verify_svid(self, svid_envelope: Dict[str, Any]) -> SPIFFESVIDResult:
        spiffe_id = str(svid_envelope.get("spiffe_id", "")).strip()
        expires_at = float(svid_envelope.get("expires_at", 0))
        mtls_verified = bool(svid_envelope.get("mtls_verified", False))

        if not spiffe_id.startswith("spiffe://"):
            return SPIFFESVIDResult(
                is_valid=False,
                is_blocked=True,
                violation_code="SPIFFE_ID_MALFORMED",
                details="Workload identity does not follow canonical 'spiffe://' URI format.",
            )

        remainder = spiffe_id[len("spiffe://"):]
        trust_domain = remainder.split("/", 1)[0]
        if trust_domain not in self.trusted_domains:
            return SPIFFESVIDResult(
                is_valid=False,
                is_blocked=True,
                spiffe_id=spiffe_id,
                violation_code="SPIFFE_UNTRUSTED_DOMAIN",
                details=f"Trust domain '{trust_domain}' is not authorized in this mesh.",
            )

        if not mtls_verified:
            return SPIFFESVIDResult(
                is_valid=False,
                is_blocked=True,
                spiffe_id=spiffe_id,
                violation_code="SPIFFE_MTLS_HANDSHAKE_UNVERIFIED",
                details="Peer workload did not present a valid mTLS X.509 SVID chain.",
            )

        if time.time() > expires_at:
            return SPIFFESVIDResult(
                is_valid=False,
                is_blocked=True,
                spiffe_id=spiffe_id,
                violation_code="SPIFFE_SVID_EXPIRED",
                details="Workload SVID certificate has expired.",
            )

        return SPIFFESVIDResult(
            is_valid=True,
            is_blocked=False,
            spiffe_id=spiffe_id,
            details="SPIFFE SVID workload identity authenticated.",
        )