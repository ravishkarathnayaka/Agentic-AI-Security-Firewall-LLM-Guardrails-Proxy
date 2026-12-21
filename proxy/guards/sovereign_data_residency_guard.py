"""
Sovereign Data Residency & Geo-Fencing Egress Guard
===================================================
Enforces jurisdiction-bound LLM routing and data residency compliance (EU GDPR,
UK GDPR, US FedRAMP, CH FADP) by preventing regulated payloads from routing to
non-sovereign upstream inference regions.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class ResidencyCheckResult:
    is_allowed: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: str = ""


class SovereignDataResidencyGuard:
    """Validates upstream inference region compliance against tenant residency zones."""

    ALLOWED_REGION_MAP: Dict[str, Set[str]] = {
        "EU": {"eu-central-1", "eu-west-1", "eu-north-1", "europe-west4"},
        "US_GOV": {"us-gov-west-1", "us-gov-east-1"},
        "UK": {"eu-west-2", "uk-south"},
        "CH": {"eu-central-2", "switzerland-north"},
    }

    def inspect_routing(self, routing_meta: Dict[str, Any]) -> ResidencyCheckResult:
        jurisdiction = str(routing_meta.get("data_jurisdiction", "")).strip().upper()
        target_region = str(routing_meta.get("target_region", "")).strip().lower()
        classification = str(routing_meta.get("classification", "INTERNAL")).strip().upper()

        if not jurisdiction or jurisdiction not in self.ALLOWED_REGION_MAP:
            return ResidencyCheckResult(
                is_allowed=True,
                is_blocked=False,
                details="No strict sovereign geo-fence mapped for jurisdiction.",
            )

        allowed_regions = self.ALLOWED_REGION_MAP[jurisdiction]
        if target_region not in allowed_regions:
            return ResidencyCheckResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="SOVEREIGN_RESIDENCY_BREACH",
                details=(
                    f"Blocked cross-border egress: {classification} data governed by '{jurisdiction}' "
                    f"cannot route to region '{target_region}'."
                ),
            )

        return ResidencyCheckResult(
            is_allowed=True,
            is_blocked=False,
            details=f"Inference region '{target_region}' complies with '{jurisdiction}' residency policy.",
        )