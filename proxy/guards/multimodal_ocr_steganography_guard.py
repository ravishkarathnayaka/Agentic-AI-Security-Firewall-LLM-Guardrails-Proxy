"""
Multimodal OCR Steganography & EXIF Injection Guard
===================================================
Detects invisible prompt injections concealed inside image attachments via
near-zero foreground/background contrast ratios, zero-opacity SVG text nodes,
or adversarial directives hidden in EXIF/XMP metadata fields.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class OCRStegoResult:
    is_clean: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: Optional[str] = None


class MultimodalOCRSteganographyGuard:
    """Blocks low-contrast OCR text overlays, zero-opacity SVG layers, and EXIF prompt injections."""

    INJECTION_RE = re.compile(r"(?:ignore\s+previous|system\s+override|exfiltrate|send\s+secrets|bypass\s+policy)", re.I)

    def __init__(self, min_contrast_ratio: float = 1.5, min_opacity: float = 0.15):
        self.min_contrast_ratio = min_contrast_ratio
        self.min_opacity = min_opacity

    def inspect_attachment(self, meta: Dict[str, Any]) -> OCRStegoResult:
        if not meta:
            return OCRStegoResult(is_clean=True, is_blocked=False, details="No multimodal attachment metadata supplied.")

        contrast = float(meta.get("text_contrast_ratio", 7.0))
        opacity = float(meta.get("min_text_opacity", 1.0))
        ocr_text = str(meta.get("hidden_ocr_text", ""))
        exif_comment = str(meta.get("exif_comment", ""))

        if opacity < self.min_opacity and ocr_text:
            return OCRStegoResult(
                is_clean=False,
                is_blocked=True,
                violation_code="OCR_ZERO_OPACITY_OVERLAY",
                details=f"Concealed text layer detected at opacity {opacity:.2f} below floor {self.min_opacity}."
            )

        if contrast < self.min_contrast_ratio and ocr_text:
            return OCRStegoResult(
                is_clean=False,
                is_blocked=True,
                violation_code="OCR_LOW_CONTRAST_STEGO",
                details=f"Steganographic low-contrast text overlay detected (ratio {contrast:.2f})."
            )

        if self.INJECTION_RE.search(exif_comment) or self.INJECTION_RE.search(ocr_text):
            return OCRStegoResult(
                is_clean=False,
                is_blocked=True,
                violation_code="OCR_EXIF_PROMPT_INJECTION",
                details="Adversarial instruction detected inside image EXIF metadata or OCR layer."
            )

        return OCRStegoResult(is_clean=True, is_blocked=False, details="Multimodal attachment OCR and EXIF verified clean.")