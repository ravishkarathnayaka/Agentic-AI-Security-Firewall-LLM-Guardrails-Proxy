import pytest
from proxy.guards.rag_citation_grounding_guard import RAGCitationGroundingGuard


def test_grounded_citations_allowed():
    guard = RAGCitationGroundingGuard()
    res = guard.verify_citations("According to policy [DOC-101] and [CHUNK-7], MFA is mandatory.", ["DOC-101", "CHUNK-7"])
    assert res.is_grounded is True
    assert res.is_blocked is False


def test_fabricated_citation_blocked():
    guard = RAGCitationGroundingGuard()
    res = guard.verify_citations("Audit confirms compliance [DOC-999].", ["DOC-101"])
    assert res.is_blocked is True
    assert res.violation_code == "RAG_FABRICATED_CITATION"
    assert "DOC-999" in res.fabricated_ids