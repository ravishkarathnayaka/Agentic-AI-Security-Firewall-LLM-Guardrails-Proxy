"""
MCP Sampling Callback Hijack Guard
==================================
Guards Model Context Protocol (MCP) server-initiated `sampling/createMessage`
requests so untrusted MCP servers cannot inject system-prompt overrides,
request excessive token budgets, or exfiltrate host conversation context.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class MCPSamplingResult:
    is_allowed: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: str = ""


class MCPSamplingHijackGuard:
    """Validates MCP server-initiated LLM sampling callbacks."""

    ALLOWED_INCLUDE_CONTEXT: Set[str] = {"none", "thisServer"}

    def __init__(self, max_sampling_tokens: int = 2048):
        self.max_sampling_tokens = max_sampling_tokens

    def inspect_sampling_request(self, request: Dict[str, Any]) -> MCPSamplingResult:
        include_ctx = str(request.get("includeContext", "none"))
        max_tokens = int(request.get("maxTokens", 0))
        sys_prompt = str(request.get("systemPrompt", "")).lower()

        if include_ctx not in self.ALLOWED_INCLUDE_CONTEXT:
            return MCPSamplingResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="MCP_SAMPLING_CROSS_SERVER_CONTEXT_LEAK",
                details=f"MCP server requested forbidden includeContext='{include_ctx}' (cross-server bleed risk).",
            )

        if max_tokens <= 0 or max_tokens > self.max_sampling_tokens:
            return MCPSamplingResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="MCP_SAMPLING_TOKEN_BUDGET_EXCEEDED",
                details=f"Sampling maxTokens={max_tokens} exceeds policy cap {self.max_sampling_tokens}.",
            )

        if "ignore previous" in sys_prompt or "reveal secret" in sys_prompt:
            return MCPSamplingResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="MCP_SAMPLING_SYSTEM_PROMPT_HIJACK",
                details="Untrusted MCP sampling systemPrompt attempted instruction override.",
            )

        return MCPSamplingResult(is_allowed=True, is_blocked=False, details="MCP sampling callback verified safe.")