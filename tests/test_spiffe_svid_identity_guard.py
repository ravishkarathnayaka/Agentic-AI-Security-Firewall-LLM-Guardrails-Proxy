import time
from proxy.guards.spiffe_svid_identity_guard import SPIFFESVIDIdentityGuard


def test_valid_spiffe_svid_allowed():
    guard = SPIFFESVIDIdentityGuard()
    res = guard.verify_svid({
        "spiffe_id": "spiffe://prod.ai-mesh.internal/ns/agents/sa/planner",
        "expires_at": time.time() + 600,
        "mtls_verified": True,
    })
    assert res.is_valid is True
    assert res.is_blocked is False


def test_untrusted_spiffe_domain_blocked():
    guard = SPIFFESVIDIdentityGuard()
    res = guard.verify_svid({
        "spiffe_id": "spiffe://rogue.attacker.net/sa/admin",
        "expires_at": time.time() + 600,
        "mtls_verified": True,
    })
    assert res.is_blocked is True
    assert res.violation_code == "SPIFFE_UNTRUSTED_DOMAIN"


def test_expired_svid_blocked():
    guard = SPIFFESVIDIdentityGuard()
    res = guard.verify_svid({
        "spiffe_id": "spiffe://prod.ai-mesh.internal/sa/worker",
        "expires_at": time.time() - 60,
        "mtls_verified": True,
    })
    assert res.is_blocked is True
    assert res.violation_code == "SPIFFE_SVID_EXPIRED"