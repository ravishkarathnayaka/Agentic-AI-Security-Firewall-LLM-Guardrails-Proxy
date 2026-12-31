import pytest
from proxy.resilience.multi_region_failover_coordinator import MultiRegionFailoverCoordinator


def test_sovereign_failover_within_eu_zone():
    coord = MultiRegionFailoverCoordinator()
    coord.set_region_health("eu-central-1", False)
    sel = coord.select_region("eu-central-1", required_zone="EU")
    assert sel.is_blocked is False
    assert sel.is_failover is True
    assert sel.selected_region == "eu-west-1"


def test_sovereign_failover_blocks_cross_border_spillover():
    coord = MultiRegionFailoverCoordinator()
    coord.set_region_health("eu-central-1", False)
    coord.set_region_health("eu-west-1", False)
    sel = coord.select_region("eu-central-1", required_zone="EU")
    assert sel.is_blocked is True
    assert sel.selected_region is None