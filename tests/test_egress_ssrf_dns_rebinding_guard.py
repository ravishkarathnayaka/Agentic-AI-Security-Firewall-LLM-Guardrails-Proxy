import pytest
from proxy.guards.egress_ssrf_dns_rebinding_guard import EgressSSRFDNSRebindingGuard


def test_public_https_url_allowed():
    guard = EgressSSRFDNSRebindingGuard()
    res = guard.inspect_url("https://api.github.com/repos/example/project")
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_cloud_metadata_ip_blocked():
    guard = EgressSSRFDNSRebindingGuard()
    res = guard.inspect_url("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
    assert res.is_blocked is True
    assert res.violation_code == "SSRF_PRIVATE_OR_METADATA_IP"


def test_obfuscated_decimal_ip_blocked():
    guard = EgressSSRFDNSRebindingGuard()
    res = guard.inspect_url("http://2130706433/admin")
    assert res.is_blocked is True
    assert res.violation_code == "SSRF_OBFUSCATED_IP"