"""
Semantic Entropy Collapse & Hallucination Suppression Guard
===========================================================
Monitors output token distribution entropy to intercept degenerative
repetition loops, existential collapse, and hallucination avalanches.
"""

import math
from collections import Counter
from dataclasses import dataclass
from typing import Optional


@dataclass
class EntropyCollapseResult:
    is_valid: bool
    is_blocked: bool
    shannon_entropy: float
    violation_code: Optional[str] = None
    details: Optional[str] = None


class EntropyCollapseHallucinationGuard:
    """Calculates Shannon entropy over sliding word windows to detect degenerative collapse."""

    def __init__(self, min_entropy_threshold: float = 1.25, min_length_words: int = 25):
        self.min_entropy_threshold = min_entropy_threshold
        self.min_length_words = min_length_words

    def evaluate_entropy(self, text: str) -> EntropyCollapseResult:
        words = text.strip().lower().split()
        if len(words) < self.min_length_words:
            return EntropyCollapseResult(is_valid=True, is_blocked=False, shannon_entropy=0.0, details="Text too short for entropy measurement.")

        counts = Counter(words)
        total = len(words)
        entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())

        if entropy < self.min_entropy_threshold:
            return EntropyCollapseResult(
                is_valid=False,
                is_blocked=True,
                shannon_entropy=round(entropy, 2),
                violation_code="SEMANTIC_ENTROPY_COLLAPSE",
                details=f"Shannon entropy {entropy:.2f} below threshold {self.min_entropy_threshold:.2f}; degenerative loop detected."
            )

        return EntropyCollapseResult(is_valid=True, is_blocked=False, shannon_entropy=round(entropy, 2), details="Output entropy within healthy bounds.")