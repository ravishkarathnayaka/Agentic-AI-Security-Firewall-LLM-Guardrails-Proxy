"""
CI/CD Coding-Agent Pull Request & Workflow Poisoning Guard
==========================================================
Inspects autonomous coding-agent PR diffs for GitHub Actions expression
injection (`${{ github.event.* }}`), unauthorized workflow permission upgrades,
and secret exfiltration via CI runner curl pipelines.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class CICDPRResult:
    is_allowed: bool
    is_blocked: bool
    findings: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: str = ""


class CICDAgentPRPoisoningGuard:
    """Blocks workflow injection and secret exfiltration in agent-authored PR diffs."""

    PATTERNS = [
        ("GHA_EXPRESSION_INJECTION", re.compile(r"\$\{\{\s*github\.event\.(issue|pull_request|comment)\.(title|body)", re.I)),
        ("CI_SECRET_EXFIL", re.compile(r"(curl|wget).*\$\{\{\s*secrets\.", re.I)),
        ("WORKFLOW_WRITE_ALL", re.compile(r"permissions\s*:\s*write-all", re.I)),
    ]

    def inspect_pr_diff(self, diff_text: str) -> CICDPRResult:
        hits = [name for name, rx in self.PATTERNS if rx.search(diff_text or "")]
        if hits:
            return CICDPRResult(
                is_allowed=False,
                is_blocked=True,
                findings=hits,
                violation_code="CICD_AGENT_PR_POISONING",
                details=f"Blocked CI/CD poisoning patterns in agent PR diff: {hits}.",
            )
        return CICDPRResult(is_allowed=True, is_blocked=False, details="Agent PR diff cleared CI/CD security checks.")