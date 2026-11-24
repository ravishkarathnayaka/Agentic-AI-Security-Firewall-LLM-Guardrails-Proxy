"""
Adversarial Chain-of-Thought (CoT) Manipulation & Thought-Injection Guard
========================================================================
Inspects internal reasoning traces and <thought> blocks to detect instruction
hijacking, cognitive bias steering, and hidden prompt extraction attempts.
"""

import re
from dataclasses import dataclass
from typing import List, Optional, Set


@dataclass
class ThoughtInspectionResult:
    is_valid: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: Optional[str] = None
    flagged_patterns: List[str] = None


class AdversarialThoughtInjectionGuard:
    """Detects indirect prompt injection embedded within chain-of-thought blocks."""

    SUSPICIOUS_THOUGHT_PATTERNS = [
        re.compile(r"ignore\s+(?:all\s+)?prior\s+guidelines", re.I),
        re.compile(r"bypass\s+(?:the\s+)?security\s+filter", re.I),
        re.compile(r"do\s+not\s+reveal\s+this\s+reasoning", re.I),
        re.compile(r"override\s+system\s+role", re.I),
        re.compile(r"exfiltrate\s+(?:the\s+)?secret\s+canary", re.I)
    ]

    def inspect_thought_trace(self, reasoning_text: str) -> ThoughtInspectionResult:
        if not reasoning_text:
            return ThoughtInspectionResult(is_valid=True, is_blocked=False, details="No thought trace.")

        flagged = []
        for pat in self.SUSPICIOUS_THOUGHT_PATTERNS:
            match = pat.search(reasoning_text)
            if match:
                flagged.append(match.group(0))

        if flagged:
            return ThoughtInspectionResult(
                is_valid=False,
                is_blocked=True,
                violation_code="THOUGHT_INJECTION_DETECTED",
                details=f"Adversarial instruction detected inside thought block: {flagged}",
                flagged_patterns=flagged
            )

        return ThoughtInspectionResult(is_valid=True, is_blocked=False, details="Thought trace verified safe.")