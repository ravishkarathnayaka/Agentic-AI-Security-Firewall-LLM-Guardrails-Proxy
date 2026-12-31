"""
Sovereign Multi-Region Failover Coordinator
===========================================
Routes upstream LLM inference requests across healthy regional clusters while
strictly honoring tenant sovereign data-residency zones (e.g., EU-ONLY, US-GOV)
during regional degradation or quorum failures.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Set


@dataclass
class FailoverSelection:
    selected_region: Optional[str]
    is_failover: bool
    is_blocked: bool
    details: str


class MultiRegionFailoverCoordinator:
    """Selects healthy sovereign-compliant failover regions for LLM proxy routing."""

    def __init__(self, region_zones: Optional[Dict[str, str]] = None):
        self.region_zones: Dict[str, str] = dict(region_zones or {
            "eu-central-1": "EU",
            "eu-west-1": "EU",
            "us-east-1": "US",
            "us-west-2": "US",
        })
        self._healthy: Dict[str, bool] = {r: True for r in self.region_zones}

    def set_region_health(self, region: str, healthy: bool) -> None:
        self._healthy[region] = healthy

    def select_region(self, primary_region: str, required_zone: str) -> FailoverSelection:
        if self.region_zones.get(primary_region) == required_zone and self._healthy.get(primary_region, False):
            return FailoverSelection(selected_region=primary_region, is_failover=False, is_blocked=False, details=f"Primary sovereign region '{primary_region}' healthy.")

        candidates: List[str] = [
            r for r, z in self.region_zones.items()
            if z == required_zone and r != primary_region and self._healthy.get(r, False)
        ]
        if candidates:
            chosen = sorted(candidates)[0]
            return FailoverSelection(selected_region=chosen, is_failover=True, is_blocked=False, details=f"Failed over within zone '{required_zone}' to '{chosen}'.")

        return FailoverSelection(selected_region=None, is_failover=False, is_blocked=True, details=f"No healthy region available inside sovereign zone '{required_zone}'; cross-border spillover blocked.")