import pytest
from proxy.guards.agentic_dns_tunneling_exfil_guard import AgenticDNSTunnelingExfilGuard


def test_normal_api_hostname_allowed():
    guard = AgenticDNSTunnelingExfilGuard()
    res = guard.inspect_hostname("api.v2.github.com")
    assert res.is_clean is True
    assert res.is_blocked is False


def test_dns_tunneling_encoded_payload_blocked():
    guard = AgenticDNSTunnelingExfilGuard(max_label_len=32, max_label_entropy=3.8)
    res = guard.inspect_hostname("a9f4c8e1b7d205639184726150fa8c3e91b2d4.exfil.attacker.net")
    assert res.is_blocked is True
    assert res.violation_code in {"DNS_OVERSIZED_SUBDOMAIN_LABEL", "DNS_HIGH_ENTROPY_TUNNEL"}