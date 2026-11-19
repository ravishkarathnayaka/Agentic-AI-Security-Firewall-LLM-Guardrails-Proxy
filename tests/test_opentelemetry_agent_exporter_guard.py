import pytest
from proxy.guards.opentelemetry_agent_exporter_guard import OpenTelemetryAgentExporterGuard


def test_valid_w3c_traceparent():
    guard = OpenTelemetryAgentExporterGuard()
    header = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    res = guard.validate_traceparent(header)
    assert res.is_valid is True
    assert res.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert res.span_id == "00f067aa0ba902b7"


def test_malformed_w3c_traceparent():
    guard = OpenTelemetryAgentExporterGuard()
    res = guard.validate_traceparent("invalid-trace-header-value")
    assert res.is_blocked is True
    assert res.violation_code == "OTEL_HEADER_MALFORMED"