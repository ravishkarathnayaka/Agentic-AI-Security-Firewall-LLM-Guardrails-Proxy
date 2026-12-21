from proxy.guards.sovereign_data_residency_guard import SovereignDataResidencyGuard


def test_eu_data_in_eu_region_allowed():
    guard = SovereignDataResidencyGuard()
    res = guard.inspect_routing({
        "data_jurisdiction": "EU",
        "target_region": "eu-central-1",
        "classification": "PII",
    })
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_eu_data_routed_to_us_blocked():
    guard = SovereignDataResidencyGuard()
    res = guard.inspect_routing({
        "data_jurisdiction": "EU",
        "target_region": "us-east-1",
        "classification": "CONFIDENTIAL",
    })
    assert res.is_blocked is True
    assert res.violation_code == "SOVEREIGN_RESIDENCY_BREACH"


def test_us_gov_data_to_commercial_region_blocked():
    guard = SovereignDataResidencyGuard()
    res = guard.inspect_routing({
        "data_jurisdiction": "US_GOV",
        "target_region": "us-west-2",
    })
    assert res.is_blocked is True
    assert res.violation_code == "SOVEREIGN_RESIDENCY_BREACH"