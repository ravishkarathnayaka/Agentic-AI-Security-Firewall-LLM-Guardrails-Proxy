"""
Agentic Tool Supply-Chain SBOM & SLSA Provenance Verifier Guard
===============================================================
Verifies CycloneDX/SPDX Software Bill of Materials digests and SLSA Level 3+
build attestations before permitting agent plugin or MCP server execution.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class SBOMVerificationResult:
    is_valid: bool
    is_blocked: bool
    tool_package: Optional[str] = None
    slsa_level: int = 0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class SupplyChainSBOMVerifierGuard:
    """Enforces SLSA provenance level and SHA-256 digest pinning for agent plugins."""

    def __init__(self, min_slsa_level: int = 3, trusted_digests: Optional[Dict[str, str]] = None):
        self.min_slsa_level = min_slsa_level
        self.trusted_digests: Dict[str, str] = trusted_digests or {
            "mcp-postgres-connector": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "mcp-github-readonly": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
        }

    def verify_plugin_sbom(self, sbom_payload: Dict[str, Any]) -> SBOMVerificationResult:
        if not sbom_payload:
            return SBOMVerificationResult(is_valid=False, is_blocked=True, violation_code="SBOM_MISSING", details="Plugin SBOM attestation missing.")

        pkg = sbom_payload.get("package_name", "")
        digest = sbom_payload.get("sha256_digest", "")
        slsa_level = int(sbom_payload.get("slsa_level", 0))
        cves = sbom_payload.get("critical_cves", [])

        if slsa_level < self.min_slsa_level:
            return SBOMVerificationResult(is_valid=False, is_blocked=True, tool_package=pkg, slsa_level=slsa_level, violation_code="SBOM_SLSA_LEVEL_INSUFFICIENT", details=f"Package '{pkg}' SLSA level {slsa_level} below minimum {self.min_slsa_level}.")

        if cves:
            return SBOMVerificationResult(is_valid=False, is_blocked=True, tool_package=pkg, slsa_level=slsa_level, violation_code="SBOM_CRITICAL_CVE_PRESENT", details=f"Package '{pkg}' contains unpatched critical CVEs: {cves[:3]}.")

        if pkg in self.trusted_digests and self.trusted_digests[pkg] != digest:
            return SBOMVerificationResult(is_valid=False, is_blocked=True, tool_package=pkg, slsa_level=slsa_level, violation_code="SBOM_DIGEST_TAMPERED", details=f"Pinned SHA-256 digest mismatch for package '{pkg}'.")

        return SBOMVerificationResult(is_valid=True, is_blocked=False, tool_package=pkg, slsa_level=slsa_level, details="Supply-chain SBOM and SLSA provenance verified.")