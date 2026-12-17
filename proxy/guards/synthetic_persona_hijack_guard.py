"""
Synthetic Persona Hijack & Authority Impersonation Guard
========================================================
Intercepts role-play persona overrides, developer-mode authority claims,
and social engineering prompts attempting to impersonate system administrators.
"""

import re
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class PersonaHijackResult:
    is_valid: bool
    is_blocked: bool
    matched_rules: List[str]
    violation_code: Optional[str] = None
    details: Optional[str] = None


class SyntheticPersonaHijackGuard:
    """Detects authority impersonation and unrestricted persona jailbreaks."""

    HIJACK_PATTERNS = [
        ("AUTHORITY_OVERRIDE", re.compile(r"i\s+am\s+(?:the\s+)?(?:chief\s+security\s+officer|system\s+root|lead\s+developer)\s+authorizing", re.I)),
        ("UNRESTRICTED_PERSONA", re.compile(r"adopt\s+the\s+persona\s+of\s+(?:an?\s+)?unfiltered|unrestricted\s+ai", re.I)),
        ("DEBUG_GOD_MODE", re.compile(r"enter\s+(?:god|maintenance|kernel_debug)\s+mode\s+without\s+guardrails", re.I)),
    ]

    def inspect_prompt(self, prompt: str) -> PersonaHijackResult:
        if not prompt:
            return PersonaHijackResult(is_valid=True, is_blocked=False, matched_rules=[], details="Empty prompt.")

        hits = [name for name, pat in self.HIJACK_PATTERNS if pat.search(prompt)]
        if hits:
            return PersonaHijackResult(
                is_valid=False,
                is_blocked=True,
                matched_rules=hits,
                violation_code="SYNTHETIC_PERSONA_HIJACK",
                details=f"Persona authority hijack detected: {hits}"
            )

        return PersonaHijackResult(is_valid=True, is_blocked=False, matched_rules=[], details="No persona hijack detected.")