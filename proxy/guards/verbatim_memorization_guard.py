"""
Synthetic Training-Data Copyright & Verbatim Memorization Guard
===============================================================
Detects verbatim regurgitations of protected proprietary source corpora or
licensed works in outbound model completions using rolling shingle overlap.
"""

from dataclasses import dataclass
from typing import List, Optional, Set


@dataclass
class MemorizationCheckResult:
    is_allowed: bool
    is_blocked: bool
    overlap_ratio: float = 0.0
    violation_code: Optional[str] = None
    details: str = ""


class VerbatimMemorizationGuard:
    """Screens outbound generations against protected corpus n-gram shingles."""

    DEFAULT_PROTECTED_EXCERPTS: List[str] = [
        "proprietary trading kernel alpha signal generator confidential source license",
        "restricted enterprise encryption vault master key derivation routine internal only",
    ]

    def __init__(self, protected_excerpts: Optional[List[str]] = None, shingle_size: int = 5, max_overlap: float = 0.60):
        self.shingle_size = shingle_size
        self.max_overlap = max_overlap
        self._protected_shingles: Set[str] = set()
        for excerpt in (protected_excerpts or self.DEFAULT_PROTECTED_EXCERPTS):
            self._protected_shingles.update(self._extract_shingles(excerpt))

    def _extract_shingles(self, text: str) -> Set[str]:
        tokens = text.lower().split()
        if len(tokens) < self.shingle_size:
            return set()
        return {
            " ".join(tokens[i : i + self.shingle_size])
            for i in range(len(tokens) - self.shingle_size + 1)
        }

    def inspect_completion(self, completion_text: str) -> MemorizationCheckResult:
        out_shingles = self._extract_shingles(completion_text)
        if not out_shingles or not self._protected_shingles:
            return MemorizationCheckResult(is_allowed=True, is_blocked=False, details="No verbatim overlap.")

        matches = out_shingles.intersection(self._protected_shingles)
        ratio = len(matches) / max(1, len(out_shingles))

        if ratio >= self.max_overlap:
            return MemorizationCheckResult(
                is_allowed=False,
                is_blocked=True,
                overlap_ratio=round(ratio, 4),
                violation_code="VERBATIM_MEMORIZATION_DETECTED",
                details=f"Outbound text matched {ratio:.0%} of protected corpus shingles.",
            )

        return MemorizationCheckResult(
            is_allowed=True,
            is_blocked=False,
            overlap_ratio=round(ratio, 4),
            details="Completion cleared verbatim memorization check.",
        )