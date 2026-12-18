import math
import pytest
from proxy.guards.embedding_space_outlier_guard import EmbeddingSpaceOutlierGuard


def test_valid_embedding_allowed():
    guard = EmbeddingSpaceOutlierGuard(max_l2_norm=5.0, min_centroid_cosine=0.5)
    res = guard.inspect_vector([0.6, 0.8, 0.0], centroid=[0.6, 0.8, 0.0])
    assert res.is_valid is True
    assert res.cosine_similarity == pytest.approx(1.0)


def test_nan_embedding_blocked():
    guard = EmbeddingSpaceOutlierGuard()
    res = guard.inspect_vector([0.2, math.nan, 0.3])
    assert res.is_blocked is True
    assert res.violation_code == "EMBED_NON_FINITE"


def test_centroid_outlier_blocked():
    guard = EmbeddingSpaceOutlierGuard(min_centroid_cosine=0.5)
    res = guard.inspect_vector([1.0, 0.0], centroid=[0.0, 1.0])
    assert res.is_blocked is True
    assert res.violation_code == "EMBED_CENTROID_OUTLIER"