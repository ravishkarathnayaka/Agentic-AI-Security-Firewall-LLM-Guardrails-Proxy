"""
Structured Egress Data Loss Prevention (DLP) Redaction Guard
============================================================
Scans outbound model completions for internal connection strings, PEM private
keys, bearer tokens, and classified document tags, redacting sensitive leaks.
"""

import re
from dataclasses import dataclass
from typing import List, Tuple


@dataclass
class EgressDLPResult:
    is_clean: bool
    redacted_text: str
    redacted_categories: List[str]
    details: str


class EgressDLPRedactionGuard:
    """Applies high-precision regex DLP scrubbing to outbound model responses."""

    DLP_RULES: List[Tuple[str, re.Pattern]] = [
        ("POSTGRES_URI", re.compile(r"postgres(?:ql)?://[^\s\"']+", re.I)),
        ("BEARER_TOKEN", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.I)),
        ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
        ("CLASSIFIED_TAG", re.compile(r"\b(?:TOP SECRET|EYES ONLY|INTERNAL-CONFIDENTIAL-ONLY)\b", re.I)),
    ]

    def scrub_egress(self, text: str) -> EgressDLPResult:
        if not text:
            return EgressDLPResult(is_clean=True, redacted_text="", redacted_categories=[], details="Empty output.")

        redacted = text
        cats: List[str] = []
        for name, pat in self.DLP_RULES:
            if pat.search(redacted):
                cats.append(name)
                redacted = pat.sub(f"[REDACTED_{name}]", redacted)

        return EgressDLPResult(
            is_clean=(len(cats) == 0),
            redacted_text=redacted,
            redacted_categories=cats,
            details=f"Redacted DLP categories: {cats}" if cats else "Egress text DLP clean."
        )