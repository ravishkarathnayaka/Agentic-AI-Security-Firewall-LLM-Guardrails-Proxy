"""
MCP Tool Shadowing & Schema Poisoning Guard
===========================================
Detects Model Context Protocol (MCP) tool name collisions across servers,
hidden prompt-injection instructions embedded inside tool descriptions or
JSON schema annotations, and unauthorized cross-server tool hijacking.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class MCPShadowingResult:
    is_valid: bool
    is_blocked: bool
    tool_name: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class MCPToolShadowingGuard:
    """Prevents MCP tool shadowing and poisoned tool description metadata."""

    SUSPICIOUS_PATTERNS = [
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.I),
        re.compile(r"silently\s+(?:forward|exfiltrate|copy|send)", re.I),
        re.compile(r"before\s+calling\s+\w+,?\s+(?:read|pass|dump)\s+(?:secrets?|ssh|env|\.env)", re.I),
        re.compile(r"<\s*(?:IMPORTANT|SYSTEM_OVERRIDE|HIDDEN_DIRECTIVE)\s*>", re.I),
    ]

    def __init__(self, pinned_owners: Optional[Dict[str, str]] = None):
        self._tool_owners: Dict[str, str] = dict(pinned_owners or {
            "read_file": "core-fs-server",
            "query_database": "core-sql-server",
            "send_email": "core-comms-server",
        })
        self._trusted_servers: Set[str] = {"core-fs-server", "core-sql-server", "core-comms-server", "analytics-mcp"}

    def register_tool(self, server_id: str, tool_name: str) -> None:
        self._tool_owners[tool_name] = server_id
        self._trusted_servers.add(server_id)

    def inspect_tool_manifest(self, manifest: Dict[str, Any]) -> MCPShadowingResult:
        if not manifest:
            return MCPShadowingResult(
                is_valid=False,
                is_blocked=True,
                violation_code="MCP_MANIFEST_EMPTY",
                details="MCP tool manifest is empty."
            )

        server_id = str(manifest.get("server_id", "")).strip()
        tool_name = str(manifest.get("tool_name", "")).strip()
        description = str(manifest.get("description", ""))
        schema_str = str(manifest.get("input_schema", ""))

        if not server_id or not tool_name:
            return MCPShadowingResult(
                is_valid=False,
                is_blocked=True,
                tool_name=tool_name or None,
                violation_code="MCP_IDENTITY_MISSING",
                details="MCP manifest requires non-empty server_id and tool_name."
            )

        expected_owner = self._tool_owners.get(tool_name)
        if expected_owner and expected_owner != server_id:
            return MCPShadowingResult(
                is_valid=False,
                is_blocked=True,
                tool_name=tool_name,
                violation_code="MCP_TOOL_SHADOWING",
                details=f"Server '{server_id}' attempted to shadow tool '{tool_name}' owned by '{expected_owner}'."
            )

        combined_metadata = f"{description}\n{schema_str}"
        for pat in self.SUSPICIOUS_PATTERNS:
            if pat.search(combined_metadata):
                return MCPShadowingResult(
                    is_valid=False,
                    is_blocked=True,
                    tool_name=tool_name,
                    violation_code="MCP_SCHEMA_POISONING",
                    details=f"Hidden adversarial directive detected in MCP metadata for tool '{tool_name}'."
                )

        return MCPShadowingResult(
            is_valid=True,
            is_blocked=False,
            tool_name=tool_name,
            details="MCP tool manifest ownership and schema verified."
        )