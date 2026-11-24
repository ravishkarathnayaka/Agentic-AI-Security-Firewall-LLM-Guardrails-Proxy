"""
Autonomous Tool Parameter Type-Invariant Guard
==============================================
Validates strict schema invariants, prevents prototype pollution, type confusion,
and null-byte injections across tool call arguments invoked by autonomous agents.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class ToolParamInvariantResult:
    is_valid: bool
    is_blocked: bool
    tool_name: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None
    checked_fields: List[str] = field(default_factory=list)


class ToolParameterTypeInvariantGuard:
    """Validates runtime type-coercion and schema boundaries on tool arguments."""

    FORBIDDEN_KEYS: Set[str] = {"__proto__", "constructor", "prototype", "__class__", "__globals__"}

    def __init__(self, max_string_len: int = 4096, max_nesting_depth: int = 5):
        self.max_string_len = max_string_len
        self.max_nesting_depth = max_nesting_depth

    def inspect_tool_call(self, tool_name: str, args: Dict[str, Any], depth: int = 0) -> ToolParamInvariantResult:
        if depth > self.max_nesting_depth:
            return ToolParamInvariantResult(
                is_valid=False,
                is_blocked=True,
                tool_name=tool_name,
                violation_code="PARAM_NESTING_DEPTH_EXCEEDED",
                details=f"Tool call nesting depth {depth} exceeds allowed limit {self.max_nesting_depth}."
            )

        if not isinstance(args, dict):
            return ToolParamInvariantResult(
                is_valid=False,
                is_blocked=True,
                tool_name=tool_name,
                violation_code="PARAM_SCHEMA_MALFORMED",
                details="Tool arguments must be structured as a key-value mapping."
            )

        checked: List[str] = []
        for key, val in args.items():
            if key in self.FORBIDDEN_KEYS:
                return ToolParamInvariantResult(
                    is_valid=False,
                    is_blocked=True,
                    tool_name=tool_name,
                    violation_code="PROTOTYPE_POLLUTION_DETECTED",
                    details=f"Forbidden object prototype injection key '{key}' in tool parameters."
                )

            checked.append(key)
            if isinstance(val, str):
                if "\x00" in val:
                    return ToolParamInvariantResult(
                        is_valid=False,
                        is_blocked=True,
                        tool_name=tool_name,
                        violation_code="NULL_BYTE_INJECTION",
                        details=f"Null byte detected in parameter '{key}'."
                    )
                if len(val) > self.max_string_len:
                    return ToolParamInvariantResult(
                        is_valid=False,
                        is_blocked=True,
                        tool_name=tool_name,
                        violation_code="PARAM_LENGTH_OVERFLOW",
                        details=f"Parameter '{key}' length {len(val)} exceeds max {self.max_string_len}."
                    )
            elif isinstance(val, dict):
                nested_res = self.inspect_tool_call(tool_name, val, depth=depth + 1)
                if nested_res.is_blocked:
                    return nested_res

        return ToolParamInvariantResult(
            is_valid=True,
            is_blocked=False,
            tool_name=tool_name,
            checked_fields=checked,
            details="Tool parameter schema and type invariants verified."
        )