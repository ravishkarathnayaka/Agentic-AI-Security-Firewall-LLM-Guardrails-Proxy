import pytest
from proxy.guards.supply_chain_sbom_verifier_guard import SupplyChainSBOMVerifierGuard


def test_verified_slsa3_plugin():
    guard = SupplyChainSBOMVerifierGuard(min_slsa_level=3)
    sbom = {
        "package_name": "mcp-postgres-connector",
        "sha256_digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "slsa_level": 3,
        "critical_cves": []
    }
    res = guard.verify_plugin_sbom(sbom)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_tampered_digest_blocked():
    guard = SupplyChainSBOMVerifierGuard()
    sbom = {
        "package_name": "mcp-postgres-connector",
        "sha256_digest": "sha256:deadbeef00000000000000000000000000000000000000000000000000000000",
        "slsa_level": 3,
        "critical_cves": []
    }
    res = guard.verify_plugin_sbom(sbom)
    assert res.is_blocked is True
    assert res.violation_code == "SBOM_DIGEST_TAMPERED"