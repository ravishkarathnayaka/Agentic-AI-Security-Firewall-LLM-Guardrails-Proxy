import pytest
from proxy.telemetry.otel_log_bridge import OpenTelemetryLogBridge


def test_otlp_log_emission():
    bridge = OpenTelemetryLogBridge()
    bridge.emit_log("WARN", "Prompt injection blocked", {"guard": "prompt_injection", "risk_score": 0.85})
    res = bridge.flush_otlp_logs()
    assert "resourceLogs" in res
    logs = res["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
    assert len(logs) == 1
    assert logs[0]["severityText"] == "WARN"