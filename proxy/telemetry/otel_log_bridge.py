"""
OpenTelemetry OTLP Structured Log Bridge
========================================
Exports guardrail security audit events directly as structured OTLP LogRecords,
allowing seamless ingestion by OpenTelemetry collectors and SIEM platforms.
"""

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class OTLPLogRecord:
    timestamp_ns: int
    severity_text: str
    body: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    trace_id: Optional[str] = None
    span_id: Optional[str] = None


class OpenTelemetryLogBridge:
    """Buffers security events and flushes as OTLP JSON logs format."""

    def __init__(self, service_name: str = "agentic-ai-security-proxy"):
        self.service_name = service_name
        self._buffer: List[OTLPLogRecord] = []

    def emit_log(self, severity: str, body: str, attributes: Dict[str, Any], trace_id: Optional[str] = None) -> None:
        rec = OTLPLogRecord(
            timestamp_ns=time.time_ns(),
            severity_text=severity,
            body=body,
            attributes=attributes,
            trace_id=trace_id
        )
        self._buffer.append(rec)

    def flush_otlp_logs(self) -> Dict[str, Any]:
        logs_to_flush = list(self._buffer)
        self._buffer.clear()

        records = [
            {
                "timeUnixNano": str(r.timestamp_ns),
                "severityText": r.severity_text,
                "body": {"stringValue": r.body},
                "attributes": [{"key": k, "value": {"stringValue": str(v)}} for k, v in r.attributes.items()],
                "traceId": r.trace_id or ""
            }
            for r in logs_to_flush
        ]

        return {
            "resourceLogs": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": self.service_name}}]},
                "scopeLogs": [{"scope": {"name": "llm.security.audit"}, "logRecords": records}]
            }]
        }