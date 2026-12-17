import time
import pytest
from proxy.guards.rag_freshness_ttl_guard import RAGFreshnessTTLGuard


def test_fresh_rag_chunks_allowed():
    guard = RAGFreshnessTTLGuard(max_doc_age_sec=3600.0)
    docs = [{"doc_id": "doc_1", "updated_at": time.time() - 60.0}]
    res = guard.validate_freshness(docs)
    assert res.is_valid is True
    assert res.is_blocked is False


def test_stale_rag_chunk_blocked():
    guard = RAGFreshnessTTLGuard(max_doc_age_sec=3600.0)
    docs = [{"doc_id": "doc_poison_old", "updated_at": time.time() - 99999.0}]
    res = guard.validate_freshness(docs)
    assert res.is_blocked is True
    assert res.violation_code == "RAG_DOCUMENT_TTL_EXPIRED"