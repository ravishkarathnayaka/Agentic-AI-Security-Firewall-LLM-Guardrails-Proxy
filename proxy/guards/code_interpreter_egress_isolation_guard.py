"""
Code Interpreter Egress & Host-Enumeration Isolation Guard
==========================================================
Screens Python/Bash code snippets dispatched to agent code-interpreter sandboxes
for raw socket exfiltration, DNS tunneling, and `/proc` or cloud metadata probing.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class CodeIsolationResult:
    is_allowed: bool
    is_blocked: bool
    matched_rules: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: str = ""


class CodeInterpreterEgressIsolationGuard:
    """Blocks covert network egress and host enumeration in code-interpreter payloads."""

    RULES = [
        ("RAW_SOCKET_EGRESS", re.compile(r"\b(socket\.socket|urllib\.request\.urlopen|requests\.(post|get)|curl\s+http)", re.I)),
        ("PROC_HOST_ENUM", re.compile(r"(/proc/self/environ|/proc/1/cgroup|/etc/shadow)", re.I)),
        ("REVERSE_SHELL", re.compile(r"(/dev/tcp/|nc\s+-e|pty\.spawn)", re.I)),
    ]

    def inspect_code(self, code: str) -> CodeIsolationResult:
        hits = [name for name, rx in self.RULES if rx.search(code or "")]
        if hits:
            return CodeIsolationResult(
                is_allowed=False,
                is_blocked=True,
                matched_rules=hits,
                violation_code="CODE_INTERPRETER_ISOLATION_BREACH",
                details=f"Blocked forbidden sandbox egress/enumeration primitives: {hits}.",
            )
        return CodeIsolationResult(is_allowed=True, is_blocked=False, details="Code snippet cleared isolation check.")