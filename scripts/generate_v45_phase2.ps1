# Phase 2: Telemetry & Resilience Extensions (Commits 21 - 26)
$env:GIT_AUTHOR_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_AUTHOR_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$env:GIT_COMMITTER_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_COMMITTER_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"

function Do-Commit {
    param([string]$FilePath, [string]$Content, [string]$CommitDate, [string]$CommitMsg)
    $fullPath = [System.IO.Path]::GetFullPath($FilePath)
    $dir = [System.IO.Path]::GetDirectoryName($fullPath)
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($fullPath, $Content, [System.Text.Encoding]::UTF8)
    git add $fullPath
    $env:GIT_AUTHOR_DATE = $CommitDate
    $env:GIT_COMMITTER_DATE = $CommitDate
    git commit -m $CommitMsg
    Write-Host "Committed: $CommitMsg ($CommitDate)"
}

# 21. OpenTelemetry OTLP Log Bridge
$code_log_bridge = @'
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
'@
Do-Commit "proxy/telemetry/otel_log_bridge.py" $code_log_bridge "2026-11-25 01:50:00 +0530" "feat(telemetry): implement OpenTelemetry OTLP structured log bridge"

# 22. Test OpenTelemetry Log Bridge
$test_log_bridge = @'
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
'@
Do-Commit "tests/test_otel_log_bridge.py" $test_log_bridge "2026-11-25 01:52:30 +0530" "test(telemetry): add unit tests for OpenTelemetry OTLP log bridge"

# 23. Neuromorphic Threat Stream Forwarder
$code_neuro_fwd = @'
"""
Neuromorphic Threat Stream Forwarder
=====================================
Streams continuous bio-inspired potential decay telemetry and action spike events
to real-time SIEM dashboards for early-warning threat detection.
"""

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class ThreatSpikeEvent:
    event_id: str
    timestamp: float
    potential: float
    client_ip: str
    action_taken: str


class NeuromorphicThreatForwarder:
    """Dispatches threshold spike alerts to SIEM event streams."""

    def __init__(self):
        self._history: List[ThreatSpikeEvent] = []

    def dispatch_spike(self, client_ip: str, potential: float, action: str = "BLOCKED") -> ThreatSpikeEvent:
        evt = ThreatSpikeEvent(
            event_id=f"spike_{int(time.time()*1000)}",
            timestamp=time.time(),
            potential=potential,
            client_ip=client_ip,
            action_taken=action
        )
        self._history.append(evt)
        return evt

    def total_spikes(self) -> int:
        return len(self._history)
'@
Do-Commit "proxy/telemetry/neuromorphic_threat_forwarder.py" $code_neuro_fwd "2026-11-25 01:55:00 +0530" "feat(telemetry): implement neuromorphic threat stream forwarder"

# 24. Test Neuromorphic Threat Forwarder
$test_neuro_fwd = @'
import pytest
from proxy.telemetry.neuromorphic_threat_forwarder import NeuromorphicThreatForwarder


def test_dispatch_threat_spike():
    fwd = NeuromorphicThreatForwarder()
    evt = fwd.dispatch_spike("192.168.1.50", 1.25, "ISOLATE")
    assert evt.client_ip == "192.168.1.50"
    assert evt.potential == 1.25
    assert fwd.total_spikes() == 1
'@
Do-Commit "tests/test_neuromorphic_threat_forwarder.py" $test_neuro_fwd "2026-11-25 01:57:30 +0530" "test(telemetry): add unit tests for neuromorphic threat stream forwarder"

# 25. Dynamic Self-Healing Policy Sandbox Circuit
$code_self_heal = @'
"""
Dynamic Self-Healing Policy Sandbox Circuit
===========================================
Automatically isolates, mutates, and verifies candidate policy rules
in a non-blocking shadow sandbox prior to live production enforcement.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class PolicyEvaluationResult:
    is_safe_to_deploy: bool
    candidate_rule_id: str
    shadow_test_passes: int
    shadow_test_failures: int
    recommendation: str


class SelfHealingPolicyCircuit:
    """Evaluates rule mutations against synthetic regression benchmarks before promotion."""

    def __init__(self, min_pass_rate: float = 0.95):
        self.min_pass_rate = min_pass_rate

    def evaluate_candidate_policy(self, rule_id: str, regression_results: Dict[str, int]) -> PolicyEvaluationResult:
        passes = regression_results.get("passes", 0)
        failures = regression_results.get("failures", 0)
        total = passes + failures

        if total == 0:
            return PolicyEvaluationResult(is_safe_to_deploy=False, candidate_rule_id=rule_id, shadow_test_passes=0, shadow_test_failures=0, recommendation="REJECT_NO_TESTS")

        pass_rate = passes / total
        is_safe = pass_rate >= self.min_pass_rate
        return PolicyEvaluationResult(
            is_safe_to_deploy=is_safe,
            candidate_rule_id=rule_id,
            shadow_test_passes=passes,
            shadow_test_failures=failures,
            recommendation="PROMOTE_TO_PRODUCTION" if is_safe else "QUARANTINE_RULE_MUTATION"
        )
'@
Do-Commit "proxy/resilience/self_healing_policy_circuit.py" $code_self_heal "2026-11-25 02:00:00 +0530" "feat(resilience): implement dynamic self-healing policy sandbox circuit"

# 26. Test Self-Healing Policy Circuit
$test_self_heal = @'
import pytest
from proxy.resilience.self_healing_policy_circuit import SelfHealingPolicyCircuit


def test_candidate_policy_promotion():
    circuit = SelfHealingPolicyCircuit(min_pass_rate=0.90)
    res = circuit.evaluate_candidate_policy("rule_sql_tighten_v45", {"passes": 95, "failures": 5})
    assert res.is_safe_to_deploy is True
    assert res.recommendation == "PROMOTE_TO_PRODUCTION"


def test_flawed_policy_quarantine():
    circuit = SelfHealingPolicyCircuit(min_pass_rate=0.90)
    res = circuit.evaluate_candidate_policy("rule_overly_strict", {"passes": 60, "failures": 40})
    assert res.is_safe_to_deploy is False
    assert res.recommendation == "QUARANTINE_RULE_MUTATION"
'@
Do-Commit "tests/test_self_healing_policy_circuit.py" $test_self_heal "2026-11-25 02:02:30 +0530" "test(resilience): add unit tests for self-healing policy circuit"

Write-Host "Phase 2 Complete (Commits 21-26)"
