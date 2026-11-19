import time
import pytest
from proxy.telemetry.opentelemetry_exporter import OpenTelemetrySpanExporter, AgentSpan


def test_span_recording_and_flushing():
    exporter = OpenTelemetrySpanExporter()
    span = AgentSpan(
        trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
        span_id="00f067aa0ba902b7",
        name="guardrail.inbound.tee_attestation",
        start_time_ns=time.time_ns(),
        end_time_ns=time.time_ns() + 1000000,
        attributes={"policy.action": "ALLOWED", "tee.platform": "Intel-SGX"}
    )
    exporter.record_span(span)
    payload = exporter.flush_otlp_json()
    assert "resourceSpans" in payload
    spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(spans) == 1
    assert spans[0]["name"] == "guardrail.inbound.tee_attestation"