"""
OpenTelemetry Distributed Agent Trace Context Guard
===================================================
Enforces W3C TraceContext standards (traceparent, tracestate) across autonomous
subagent invocations, tracking security policy enforcement spans.
"""

import re
from dataclasses import dataclass
from typing import Dict, Optional


@dataclass
class TraceContextResult:
    is_valid: bool
    is_blocked: bool
    trace_id: Optional[str] = None
    span_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class OpenTelemetryAgentExporterGuard:
    """Validates W3C traceparent headers for multi-agent observability."""

    TRACEPARENT_REGEX = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")

    def validate_traceparent(self, header_value: str) -> TraceContextResult:
        if not header_value:
            return TraceContextResult(is_valid=False, is_blocked=True, violation_code="OTEL_HEADER_MISSING", details="W3C traceparent header is missing.")

        match = self.TRACEPARENT_REGEX.match(header_value.strip())
        if not match:
            return TraceContextResult(is_valid=False, is_blocked=True, violation_code="OTEL_HEADER_MALFORMED", details="Malformed W3C traceparent format.")

        trace_id, span_id, flags = match.groups()
        if trace_id == "0" * 32 or span_id == "0" * 16:
            return TraceContextResult(is_valid=False, is_blocked=True, violation_code="OTEL_ALL_ZEROS_INVALID", details="All-zero trace or span ID is forbidden.")

        return TraceContextResult(is_valid=True, is_blocked=False, trace_id=trace_id, span_id=span_id, details="Valid W3C trace context.")