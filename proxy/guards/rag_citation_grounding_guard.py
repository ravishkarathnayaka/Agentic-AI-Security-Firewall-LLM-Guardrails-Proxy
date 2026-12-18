"""
RAG Citation Grounding & Source Fabrication Guard
=================================================
Audits outbound LLM completions that include bracketed citations (e.g., [DOC-12])
against the actual retrieved chunk IDs supplied in the request context, rejecting
fabricated or spoofed citations.
"""

import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Set


@dataclass
class CitationGroundingResult:
    is_grounded: bool
    is_blocked: bool
    cited_ids: List[str] = field(default_factory=list)
    fabricated_ids: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: Optional[str] = None


class RAGCitationGroundingGuard:
    """Verifies that all cited document identifiers belong to the verified retrieved context."""

    CITATION_RE = re.compile(r"\[(DOC-[A-Za-z0-9_-]+|CHUNK-[A-Za-z0-9_-]+)\]")

    def verify_citations(self, completion_text: str, retrieved_ids: Iterable[str]) -> CitationGroundingResult:
        valid_set: Set[str] = {str(x).strip() for x in retrieved_ids if str(x).strip()}
        cited = self.CITATION_RE.findall(completion_text or "")

        if not cited:
            return CitationGroundingResult(
                is_grounded=True,
                is_blocked=False,
                cited_ids=[],
                fabricated_ids=[],
                details="No explicit RAG citations requiring grounding check."
            )

        fabricated = [cid for cid in cited if cid not in valid_set]
        if fabricated:
            return CitationGroundingResult(
                is_grounded=False,
                is_blocked=True,
                cited_ids=cited,
                fabricated_ids=fabricated,
                violation_code="RAG_FABRICATED_CITATION",
                details=f"Completion referenced unverified citation IDs: {fabricated}."
            )

        return CitationGroundingResult(
            is_grounded=True,
            is_blocked=False,
            cited_ids=cited,
            fabricated_ids=[],
            details="All outbound citations grounded in retrieved RAG chunks."
        )