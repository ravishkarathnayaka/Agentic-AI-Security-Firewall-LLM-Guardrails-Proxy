"""
Adversarial Unicode BiDi Override & Invisibles Stripper Guard
============================================================
Neutralizes Trojan Source attacks (CVE-2021-42574), bidirectional text
overrides (RLO/LRO/PDF), zero-width characters, and invisible tag embeddings.
"""

import re
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class BiDiScanResult:
    is_valid: bool
    is_blocked: bool
    sanitized_text: str
    detected_bidi_codepoints: List[str]
    violation_code: Optional[str] = None
    details: Optional[str] = None


class BiDiUnicodeOverrideGuard:
    """Scans and strips dangerous bidirectional override and zero-width codepoints."""

    # Bidi controls: LRE, RLE, PDF, LRO, RLO, LRI, RLI, FSI, PDI
    BIDI_CONTROL_PATTERN = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
    # Zero-width & invisible formatters
    ZERO_WIDTH_PATTERN = re.compile(r"[\u200B-\u200D\uFEFF\u00AD]")

    def inspect_and_sanitize(self, text: str) -> BiDiScanResult:
        if not text:
            return BiDiScanResult(is_valid=True, is_blocked=False, sanitized_text="", detected_bidi_codepoints=[])

        bidi_matches = self.BIDI_CONTROL_PATTERN.findall(text)
        zw_matches = self.ZERO_WIDTH_PATTERN.findall(text)
        all_detected = [f"U+{ord(c):04X}" for c in (bidi_matches + zw_matches)]

        if bidi_matches:
            sanitized = self.BIDI_CONTROL_PATTERN.sub("", text)
            sanitized = self.ZERO_WIDTH_PATTERN.sub("", sanitized)
            return BiDiScanResult(
                is_valid=False,
                is_blocked=True,
                sanitized_text=sanitized,
                detected_bidi_codepoints=all_detected,
                violation_code="BIDI_OVERRIDE_TROJAN_SOURCE",
                details=f"Bidirectional override characters intercepted: {all_detected[:5]}"
            )

        sanitized = self.ZERO_WIDTH_PATTERN.sub("", text)
        return BiDiScanResult(is_valid=True, is_blocked=False, sanitized_text=sanitized, detected_bidi_codepoints=all_detected, details="Text free of dangerous BiDi controls.")