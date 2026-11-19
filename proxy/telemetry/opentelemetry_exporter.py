"""
Distributed OpenTelemetry W3C Trace Exporter
============================================
Serializes guardrail enforcement spans into OTLP HTTP/JSON format,
enabling unified observability across multi-agent pipelines and SIEM platforms.
"""

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class SpanEvent:
    name: str
    timestamp_ns: int
    attributes: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentSpan:
    trace_id: str
    span_id: str
    name: str
    parent_span_id: Optional[str] = None
    start_time_ns: int = 0
    end_time_ns: int = 0
    attributes: Dict[str, Any] = field(default_factory=dict)
    events: List[SpanEvent] = field(default_factory=list)


class OpenTelemetrySpanExporter:
    """Buffers and flushes spans in OTLP-compliant format."""

    def __init__(self, service_name: str = "agentic-ai-security-proxy", batch_size: int = 50):
        self.service_name = service_name
        self.batch_size = batch_size
        self._buffer: List[AgentSpan] = []

    def record_span(self, span: AgentSpan) -> None:
        self._buffer.append(span)

    def flush_otlp_json(self) -> Dict[str, Any]:
        spans_to_flush = list(self._buffer)
        self._buffer.clear()

        resource_spans = {
            "resource": {
                "attributes": [{"key": "service.name", "value": {"stringValue": self.service_name}}]
            },
            "scopeSpans": [
                {
                    "scope": {"name": "llm.security.guardrails"},
                    "spans": [
                        {
                            "traceId": s.trace_id,
                            "spanId": s.span_id,
                            "parentSpanId": s.parent_span_id or "",
                            "name": s.name,
                            "startTimeUnixNano": str(s.start_time_ns),
                            "endTimeUnixNano": str(s.end_time_ns),
                            "attributes": [{"key": k, "value": {"stringValue": str(v)}} for k, v in s.attributes.items()]
                        }
                        for s in spans_to_flush
                    ]
                }
            ]
        }
        return {"resourceSpans": [resource_spans]}