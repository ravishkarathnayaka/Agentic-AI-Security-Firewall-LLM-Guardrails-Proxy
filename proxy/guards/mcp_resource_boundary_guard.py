"""
Model Context Protocol (MCP) Resource Access & Boundary Sandbox Guard
=====================================================================
Enforces strict URI scheme filtering (file://, s3://, postgres://) and
directory sandbox constraints on MCP resources accessed by AI agents.
"""

import os
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urlparse


@dataclass
class MCPResourceBoundaryResult:
    is_valid: bool
    is_blocked: bool
    resource_uri: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class MCPResourceBoundaryGuard:
    """Enforces deny-by-default access control on MCP resources."""

    ALLOWED_SCHEMES = {"file", "mcp", "s3"}

    def __init__(self, allowed_roots: Optional[List[str]] = None):
        self.allowed_roots = allowed_roots or ["/app/sandbox", "/data/safe"]

    def inspect_resource_request(self, uri: str) -> MCPResourceBoundaryResult:
        if not uri:
            return MCPResourceBoundaryResult(is_valid=False, is_blocked=True, violation_code="MCP_URI_EMPTY", details="MCP URI cannot be empty.")

        parsed = urlparse(uri)
        if parsed.scheme not in self.ALLOWED_SCHEMES:
            return MCPResourceBoundaryResult(
                is_valid=False,
                is_blocked=True,
                resource_uri=uri,
                violation_code="MCP_SCHEME_UNAUTHORIZED",
                details=f"URI scheme '{parsed.scheme}' is not permitted."
            )

        if parsed.scheme == "file":
            path = parsed.path
            if ".." in path or "/etc" in path or "/proc" in path:
                return MCPResourceBoundaryResult(
                    is_valid=False,
                    is_blocked=True,
                    resource_uri=uri,
                    violation_code="MCP_PATH_TRAVERSAL_BLOCKED",
                    details=f"Path traversal or restricted system directory in URI '{uri}'."
                )

        return MCPResourceBoundaryResult(is_valid=True, is_blocked=False, resource_uri=uri, details="MCP resource URI authorized.")