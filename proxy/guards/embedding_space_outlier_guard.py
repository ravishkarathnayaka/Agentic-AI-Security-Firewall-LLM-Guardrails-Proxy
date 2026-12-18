"""
Embedding Space Adversarial Outlier Guard
=========================================
Detects adversarial vector poisoning, NaN/Inf numeric corruption, abnormal L2
norm spikes, and extreme centroid cosine divergence before vector retrieval.
"""

import math
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class EmbeddingOutlierResult:
    is_valid: bool
    is_blocked: bool
    l2_norm: float = 0.0
    cosine_similarity: float = 1.0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class EmbeddingSpaceOutlierGuard:
    """Validates embedding vector integrity, L2 norm bounds, and centroid proximity."""

    def __init__(self, max_l2_norm: float = 5.0, min_centroid_cosine: float = 0.25):
        self.max_l2_norm = max_l2_norm
        self.min_centroid_cosine = min_centroid_cosine

    def inspect_vector(self, vector: List[float], centroid: Optional[List[float]] = None) -> EmbeddingOutlierResult:
        if not vector:
            return EmbeddingOutlierResult(is_valid=False, is_blocked=True, violation_code="EMBED_EMPTY_VECTOR", details="Embedding vector is empty.")

        for v in vector:
            if not isinstance(v, (int, float)) or math.isnan(v) or math.isinf(v):
                return EmbeddingOutlierResult(is_valid=False, is_blocked=True, violation_code="EMBED_NON_FINITE", details="Embedding vector contains NaN or Inf values.")

        l2 = math.sqrt(sum(v * v for v in vector))
        if l2 == 0.0 or l2 > self.max_l2_norm:
            return EmbeddingOutlierResult(
                is_valid=False,
                is_blocked=True,
                l2_norm=l2,
                violation_code="EMBED_NORM_ANOMALY",
                details=f"Embedding L2 norm {l2:.4f} violates allowed bounds (0, {self.max_l2_norm}]."
            )

        cosine = 1.0
        if centroid is not None:
            if len(centroid) != len(vector):
                return EmbeddingOutlierResult(is_valid=False, is_blocked=True, l2_norm=l2, violation_code="EMBED_DIM_MISMATCH", details="Embedding dimension mismatches reference centroid.")
            c_norm = math.sqrt(sum(c * c for c in centroid))
            if c_norm > 0.0:
                dot = sum(a * b for a, b in zip(vector, centroid))
                cosine = dot / (l2 * c_norm)
                if cosine < self.min_centroid_cosine:
                    return EmbeddingOutlierResult(
                        is_valid=False,
                        is_blocked=True,
                        l2_norm=l2,
                        cosine_similarity=cosine,
                        violation_code="EMBED_CENTROID_OUTLIER",
                        details=f"Embedding cosine similarity {cosine:.3f} falls below threshold {self.min_centroid_cosine}."
                    )

        return EmbeddingOutlierResult(
            is_valid=True,
            is_blocked=False,
            l2_norm=l2,
            cosine_similarity=cosine,
            details="Embedding vector integrity and manifold alignment verified."
        )