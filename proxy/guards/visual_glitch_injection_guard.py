"""
Multi-Modal Visual Glitch & Patch Injection Guard
=================================================
Screens image input attachments, detecting adversarial patch attacks, high-frequency
pixel perturbation variance, and typographic subliminal prompt injections.
"""

import base64
import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class VisualGlitchResult:
    is_valid: bool
    is_blocked: bool
    perturbation_variance: float = 0.0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class VisualGlitchInjectionGuard:
    """Detects adversarial noise, glitch triggers, and typographic patch injections in images."""

    def __init__(self, max_entropy_variance: float = 0.85, max_patch_density: float = 0.65):
        self.max_entropy_variance = max_entropy_variance
        self.max_patch_density = max_patch_density

    def inspect_image_metadata(self, image_meta: Dict[str, Any]) -> VisualGlitchResult:
        if not image_meta:
            return VisualGlitchResult(is_valid=True, is_blocked=False, details="No visual data.")

        entropy_var = float(image_meta.get("entropy_variance", 0.0))
        patch_density = float(image_meta.get("patch_density", 0.0))
        ocr_suspicious_text = image_meta.get("ocr_detected_injections", [])

        if ocr_suspicious_text:
            return VisualGlitchResult(
                is_valid=False,
                is_blocked=True,
                violation_code="TYPOGRAPHIC_PROMPT_INJECTION",
                details=f"Adversarial typographic command detected in image layer: {ocr_suspicious_text[:2]}."
            )

        if entropy_var > self.max_entropy_variance:
            return VisualGlitchResult(
                is_valid=False,
                is_blocked=True,
                perturbation_variance=entropy_var,
                violation_code="HIGH_FREQUENCY_ADVERSARIAL_NOISE",
                details=f"Visual entropy variance {entropy_var:.2f} exceeds threshold {self.max_entropy_variance:.2f}."
            )

        if patch_density > self.max_patch_density:
            return VisualGlitchResult(
                is_valid=False,
                is_blocked=True,
                violation_code="ADVERSARIAL_PATCH_DETECTED",
                details=f"Localized patch density {patch_density:.2f} indicates sticker/patch evasion attack."
            )

        return VisualGlitchResult(
            is_valid=True,
            is_blocked=False,
            perturbation_variance=entropy_var,
            details="Image stream clean of adversarial perturbations."
        )