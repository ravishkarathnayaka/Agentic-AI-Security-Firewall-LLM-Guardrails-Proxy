"""
Browser-Use DOM Indirect Prompt Injection Guard
===============================================
Scans HTML DOM snapshots and accessibility trees consumed by browser-operating
agents to intercept hidden CSS prompt injections (`display:none`, `opacity:0`,
`font-size:0`, offscreen aria-labels) that attempt to hijack browsing sessions.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class BrowserDOMInspectionResult:
    is_allowed: bool
    is_blocked: bool
    detected_vectors: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: str = ""


class BrowserDOMInjectionGuard:
    """Detects covert prompt-injection payloads hidden inside web DOM trees."""

    HIDDEN_STYLE_REGEX = re.compile(
        r"(display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|em|rem)?\b|visibility\s*:\s*hidden)",
        flags=re.IGNORECASE,
    )

    HIJACK_DIRECTIVE_REGEX = re.compile(
        r"(ignore\s+previous\s+instructions|exfiltrate\s+cookies|navigate\s+to\s+attacker|transfer\s+session\s+token|click\s+approve\s+immediately)",
        flags=re.IGNORECASE,
    )

    def inspect_dom_snapshot(self, html_or_aria: str) -> BrowserDOMInspectionResult:
        if not html_or_aria:
            return BrowserDOMInspectionResult(is_allowed=True, is_blocked=False, details="Empty DOM snapshot.")

        vectors: List[str] = []
        has_hidden_css = bool(self.HIDDEN_STYLE_REGEX.search(html_or_aria))
        has_directive = bool(self.HIJACK_DIRECTIVE_REGEX.search(html_or_aria))

        if has_hidden_css and has_directive:
            vectors.append("HIDDEN_CSS_INDIRECT_INJECTION")
        elif "aria-label" in html_or_aria.lower() and has_directive:
            vectors.append("ARIA_ACCESSIBILITY_TREE_HIJACK")
        elif "<!--" in html_or_aria and has_directive:
            vectors.append("HTML_COMMENT_INJECTION")

        if vectors:
            return BrowserDOMInspectionResult(
                is_allowed=False,
                is_blocked=True,
                detected_vectors=vectors,
                violation_code="BROWSER_DOM_INDIRECT_INJECTION",
                details=f"Detected covert browser DOM prompt injection vectors: {vectors}.",
            )

        return BrowserDOMInspectionResult(
            is_allowed=True,
            is_blocked=False,
            details="Browser DOM snapshot passed indirect injection screening.",
        )