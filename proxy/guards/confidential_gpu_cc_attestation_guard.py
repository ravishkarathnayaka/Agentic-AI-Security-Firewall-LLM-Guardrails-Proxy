"""
Confidential GPU Computing (CC) Hardware Attestation Guard
==========================================================
Verifies NVIDIA H100/B200 Confidential Computing GPU attestation reports,
golden Reference Integrity Manifest (RIM) measurements, SPDM nonce freshness,
and disabled debug fuse states prior to releasing sensitive prompts.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class GPUCCAttestationResult:
    is_attested: bool
    is_blocked: bool
    gpu_arch: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class ConfidentialGPUCCAttestationGuard:
    """Validates confidential GPU hardware quotes and golden RIM digests."""

    SUPPORTED_ARCHS: Set[str] = {"HOPPER_H100_CC", "BLACKWELL_B200_CC", "AMD_MI300X_SEV"}

    def __init__(self, approved_rim_digests: Optional[Set[str]] = None, max_quote_age_sec: int = 300):
        self.approved_rim_digests: Set[str] = set(approved_rim_digests or {
            "rim:sha384:h100-prod-v50-golden",
            "rim:sha384:b200-prod-v50-golden",
        })
        self.max_quote_age_sec = max_quote_age_sec

    def verify_gpu_quote(self, quote: Dict[str, Any]) -> GPUCCAttestationResult:
        if not quote:
            return GPUCCAttestationResult(is_attested=False, is_blocked=True, violation_code="GPU_CC_QUOTE_MISSING", details="Confidential GPU attestation report missing.")

        arch = str(quote.get("gpu_arch", "")).strip()
        rim = str(quote.get("rim_digest", "")).strip()
        debug_enabled = bool(quote.get("debug_fuse_enabled", True))
        age_sec = int(quote.get("quote_age_seconds", 9999))
        spdm_verified = bool(quote.get("spdm_channel_verified", False))

        if arch not in self.SUPPORTED_ARCHS:
            return GPUCCAttestationResult(is_attested=False, is_blocked=True, gpu_arch=arch, violation_code="GPU_CC_UNSUPPORTED_ARCH", details=f"GPU architecture '{arch}' lacks approved confidential computing support.")

        if debug_enabled:
            return GPUCCAttestationResult(is_attested=False, is_blocked=True, gpu_arch=arch, violation_code="GPU_CC_DEBUG_FUSE_ACTIVE", details="GPU debug fuse is active; confidential memory protection compromised.")

        if rim not in self.approved_rim_digests:
            return GPUCCAttestationResult(is_attested=False, is_blocked=True, gpu_arch=arch, violation_code="GPU_CC_RIM_MISMATCH", details=f"Firmware RIM digest '{rim}' does not match pinned golden manifest.")

        if not spdm_verified or age_sec < 0 or age_sec > self.max_quote_age_sec:
            return GPUCCAttestationResult(is_attested=False, is_blocked=True, gpu_arch=arch, violation_code="GPU_CC_SPDM_STALE", details="SPDM channel unverified or GPU attestation quote expired.")

        return GPUCCAttestationResult(is_attested=True, is_blocked=False, gpu_arch=arch, details="Confidential GPU hardware quote verified.")