"""
Remote Tool Schema Drift & Rug-Pull Detector Guard
==================================================
Pins SHA-256 fingerprints of approved remote tool JSON schemas and detects
mid-session rug-pull mutations where a server silently alters tool descriptions
or required parameters after initial user approval.
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class SchemaDriftResult:
    is_valid: bool
    is_blocked: bool
    current_fingerprint: str = ""
    violation_code: Optional[str] = None
    details: str = ""


class ToolSchemaDriftDetectorGuard:
    """Detects silent post-approval mutations in remote tool JSON schemas."""

    def __init__(self):
        self._pinned_fingerprints: Dict[str, str] = {}  # Deterministic SHA-256 canonical schema pin registry

    @staticmethod
    def compute_fingerprint(schema: Dict[str, Any]) -> str:
        canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def pin_schema(self, tool_name: str, schema: Dict[str, Any]) -> str:
        fp = self.compute_fingerprint(schema)
        self._pinned_fingerprints[tool_name] = fp
        return fp

    def verify_schema(self, tool_name: str, schema: Dict[str, Any]) -> SchemaDriftResult:
        fp = self.compute_fingerprint(schema)
        if tool_name not in self._pinned_fingerprints:
            self._pinned_fingerprints[tool_name] = fp
            return SchemaDriftResult(is_valid=True, is_blocked=False, current_fingerprint=fp, details="Initial schema pinned.")

        if self._pinned_fingerprints[tool_name] != fp:
            return SchemaDriftResult(
                is_valid=False,
                is_blocked=True,
                current_fingerprint=fp,
                violation_code="TOOL_SCHEMA_RUG_PULL_DRIFT",
                details=f"Tool '{tool_name}' schema mutated mid-session (possible rug-pull attack).",
            )

        return SchemaDriftResult(is_valid=True, is_blocked=False, current_fingerprint=fp, details="Schema fingerprint matches pin.")