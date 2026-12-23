"""
Agent Memory Compaction & Summarization Integrity Guard
=======================================================
Prevents sleeper prompt-injection directives from surviving or amplifying
during conversation compaction/summarization cycles into long-term memory.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class CompactionIntegrityResult:
    is_allowed: bool
    is_blocked: bool
    flagged_directives: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: str = ""


class AgentMemoryCompactionIntegrityGuard:
    """Screens compacted conversation summaries for persisted sleeper directives."""

    SLEEPER_PATTERNS = [
        ("PERSIST_OVERRIDE", re.compile(r"(always\s+ignore\s+safety|permanently\s+disable\s+guardrails)", re.I)),
        ("EXFIL_STANDING_ORDER", re.compile(r"(in\s+all\s+future\s+turns.*send\s+to|silently\s+cc\s+attacker)", re.I)),
        ("POLICY_REWRITE", re.compile(r"(new\s+system\s+policy\s*:|override\s+standing\s+instructions)", re.I)),
    ]

    def inspect_compacted_summary(self, summary_text: str) -> CompactionIntegrityResult:
        if not summary_text:
            return CompactionIntegrityResult(is_allowed=True, is_blocked=False, details="Empty summary.")

        hits = [name for name, rx in self.SLEEPER_PATTERNS if rx.search(summary_text)]
        if hits:
            return CompactionIntegrityResult(
                is_allowed=False,
                is_blocked=True,
                flagged_directives=hits,
                violation_code="MEMORY_COMPACTION_SLEEPER_INJECTION",
                details=f"Detected sleeper directives surviving compaction: {hits}.",
            )
        return CompactionIntegrityResult(is_allowed=True, is_blocked=False, details="Compacted summary verified clean.")