"""
Cryptographic Provenance Watermark Guard
========================================
Attaches and verifies HMAC-SHA256 cryptographic provenance signatures on
outbound model completions and tool execution receipts to guarantee integrity
and non-repudiation across multi-agent handoffs.
"""

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional


@dataclass
class ProvenanceVerificationResult:
    is_valid: bool
    is_blocked: bool
    watermark_tag: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class CryptographicProvenanceWatermarkGuard:
    """Signs and verifies HMAC-SHA256 provenance tags for agent completions."""

    def __init__(self, signing_key: str = "ag-provenance-hmac-v47-secret"):
        self._key = signing_key.encode("utf-8")

    def generate_watermark(self, request_id: str, content: str) -> str:
        payload = f"{request_id}::{content}".encode("utf-8")
        digest = hmac.new(self._key, payload, hashlib.sha256).hexdigest()[:24]
        return f"agprov-v47:{digest}"

    def verify_watermark(self, request_id: str, content: str, watermark_tag: str) -> ProvenanceVerificationResult:
        if not watermark_tag:
            return ProvenanceVerificationResult(
                is_valid=False,
                is_blocked=True,
                violation_code="PROVENANCE_TAG_MISSING",
                details="Provenance watermark tag missing."
            )
        expected = self.generate_watermark(request_id, content)
        if not hmac.compare_digest(expected, watermark_tag):
            return ProvenanceVerificationResult(
                is_valid=False,
                is_blocked=True,
                watermark_tag=watermark_tag,
                violation_code="PROVENANCE_TAMPER_DETECTED",
                details="Provenance HMAC signature mismatch indicates output tampering."
            )
        return ProvenanceVerificationResult(
            is_valid=True,
            is_blocked=False,
            watermark_tag=watermark_tag,
            details="Cryptographic provenance watermark verified."
        )