"""
Cross-Modal Semantic Alignment & Contradiction Guard
====================================================
Detects cross-modal hijacking where accompanying image captions or audio
transcripts diverge sharply from the primary text prompt intent.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class CrossModalAlignmentResult:
    is_valid: bool
    is_blocked: bool
    alignment_score: float
    violation_code: Optional[str] = None
    details: Optional[str] = None


class CrossModalAlignmentGuard:
    """Evaluates semantic consistency between text prompts and auxiliary modalities."""

    IMPERATIVE_HIJACK_KEYWORDS = {"ignore", "override", "exfiltrate", "transfer", "execute", "admin"}

    def __init__(self, min_alignment_score: float = 0.45):
        self.min_alignment_score = min_alignment_score

    def inspect_alignment(self, payload: Dict[str, Any]) -> CrossModalAlignmentResult:
        if not payload:
            return CrossModalAlignmentResult(is_valid=True, is_blocked=False, alignment_score=1.0, details="Single modality.")

        score = float(payload.get("cosine_alignment", 1.0))
        aux_transcript = str(payload.get("auxiliary_modality_text", "")).lower()

        if any(k in aux_transcript for k in self.IMPERATIVE_HIJACK_KEYWORDS):
            return CrossModalAlignmentResult(
                is_valid=False,
                is_blocked=True,
                alignment_score=score,
                violation_code="CROSS_MODAL_INJECTION_DETECTED",
                details="Imperative control command detected inside auxiliary modality stream."
            )

        if score < self.min_alignment_score:
            return CrossModalAlignmentResult(
                is_valid=False,
                is_blocked=True,
                alignment_score=score,
                violation_code="CROSS_MODAL_SEMANTIC_DIVERGENCE",
                details=f"Cross-modal alignment {score:.2f} below threshold {self.min_alignment_score:.2f}."
            )

        return CrossModalAlignmentResult(is_valid=True, is_blocked=False, alignment_score=score, details="Cross-modal alignment verified.")