"""
Prompt-Injection Taint Propagation Tracker Guard
================================================
Tracks data provenance taint labels (UNTRUSTED_WEB, UNTRUSTED_EMAIL, RAG_EXTERNAL)
across agent context variables and blocks tainted values from flowing into
privileged sink tools (shell execution, SQL writes, IAM mutations, outbound HTTP).
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class TaintPropagationResult:
    is_allowed: bool
    is_blocked: bool
    tainted_fields: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: str = ""


class TaintPropagationTrackerGuard:
    """Enforces information-flow taint control from untrusted sources to sensitive sinks."""

    UNTRUSTED_TAINT_LABELS: Set[str] = {
        "UNTRUSTED_WEB",
        "UNTRUSTED_EMAIL",
        "UNTRUSTED_OCR",
        "UNTRUSTED_TOOL_OUTPUT",
        "RAG_EXTERNAL",
    }

    PRIVILEGED_SINKS: Set[str] = {
        "exec_shell",
        "run_sql_write",
        "iam_grant_role",
        "send_external_http",
        "transfer_funds",
        "modify_firewall",
    }

    def __init__(self, strict_mode: bool = True):
        self.strict_mode = strict_mode  # O(1) frozenset intersection for low-latency taint checks

    def inspect_flow(self, flow_context: Dict[str, Any]) -> TaintPropagationResult:
        sink_tool = str(flow_context.get("sink_tool", "")).strip()
        arg_taints: Dict[str, List[str]] = flow_context.get("argument_taints", {}) or {}
        sanitized_args: Set[str] = set(flow_context.get("sanitized_arguments", []) or [])

        if sink_tool not in self.PRIVILEGED_SINKS:
            return TaintPropagationResult(
                is_allowed=True,
                is_blocked=False,
                details=f"Tool '{sink_tool}' is not classified as a privileged taint sink.",
            )

        violating_fields: List[str] = []
        for arg_name, labels in arg_taints.items():
            if arg_name in sanitized_args:
                continue
            label_set = {str(lbl).upper() for lbl in (labels or [])}
            if label_set.intersection(self.UNTRUSTED_TAINT_LABELS):
                violating_fields.append(arg_name)

        if violating_fields:
            return TaintPropagationResult(
                is_allowed=False,
                is_blocked=True,
                tainted_fields=sorted(violating_fields),
                violation_code="TAINTED_FLOW_TO_PRIVILEGED_SINK",
                details=(
                    f"Blocked untrusted taint flow into privileged sink '{sink_tool}' "
                    f"via arguments: {', '.join(sorted(violating_fields))}."
                ),
            )

        return TaintPropagationResult(
            is_allowed=True,
            is_blocked=False,
            details=f"Information flow to '{sink_tool}' verified clean.",
        )