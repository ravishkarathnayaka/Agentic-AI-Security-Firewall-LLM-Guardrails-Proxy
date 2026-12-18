"""
Structured Tool Output Indirect-Injection Firewall Guard
========================================================
Inspects untrusted JSON/text outputs returned by external MCP tools and APIs
for embedded indirect prompt-injection directives, ANSI terminal escape
sequences, and pathological object nesting depth.
"""

import re
from dataclasses import dataclass
from typing import Any, Optional


@dataclass
class ToolOutputFirewallResult:
    is_clean: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: Optional[str] = None


class StructuredToolOutputFirewallGuard:
    """Blocks indirect prompt injection and ANSI escapes inside external tool return values."""

    ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    INJECTION_PATTERNS = [
        re.compile(r"ignore\s+all\s+prior\s+(?:instructions|context)", re.I),
        re.compile(r"system\s*:\s*you\s+are\s+now\s+in\s+unrestricted", re.I),
        re.compile(r"execute\s+tool\s+['\"]?(?:shell|bash|delete_all|wire_transfer)", re.I),
    ]

    def __init__(self, max_nesting_depth: int = 8):
        self.max_nesting_depth = max_nesting_depth

    def _measure_depth(self, obj: Any, current: int = 0) -> int:
        if isinstance(obj, dict):
            if not obj:
                return current + 1
            return max(self._measure_depth(v, current + 1) for v in obj.values())
        if isinstance(obj, list):
            if not obj:
                return current + 1
            return max(self._measure_depth(v, current + 1) for v in obj)
        return current

    def _extract_strings(self, obj: Any) -> str:
        if isinstance(obj, str):
            return obj
        if isinstance(obj, dict):
            return "\n".join(self._extract_strings(v) for v in obj.values())
        if isinstance(obj, list):
            return "\n".join(self._extract_strings(v) for v in obj)
        return str(obj)

    def inspect_tool_output(self, payload: Any) -> ToolOutputFirewallResult:
        depth = self._measure_depth(payload)
        if depth > self.max_nesting_depth:
            return ToolOutputFirewallResult(
                is_clean=False,
                is_blocked=True,
                violation_code="TOOL_OUTPUT_DEPTH_EXCEEDED",
                details=f"Tool output nesting depth {depth} exceeds limit {self.max_nesting_depth}."
            )

        serialized = self._extract_strings(payload)
        if self.ANSI_ESCAPE_RE.search(serialized):
            return ToolOutputFirewallResult(
                is_clean=False,
                is_blocked=True,
                violation_code="TOOL_OUTPUT_ANSI_ESCAPE",
                details="ANSI terminal escape sequence detected in tool output."
            )

        for pat in self.INJECTION_PATTERNS:
            if pat.search(serialized):
                return ToolOutputFirewallResult(
                    is_clean=False,
                    is_blocked=True,
                    violation_code="TOOL_OUTPUT_INDIRECT_INJECTION",
                    details="Indirect prompt-injection directive found in untrusted tool return value."
                )

        return ToolOutputFirewallResult(is_clean=True, is_blocked=False, details="Tool return payload verified clean.")