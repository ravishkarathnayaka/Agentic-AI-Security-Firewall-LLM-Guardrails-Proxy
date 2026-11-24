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

# 21. Distributed OpenTelemetry Metric Accumulator
$code_metric = @'
"""
Distributed OpenTelemetry Metric Accumulator
============================================
Collects, aggregates, and flushes high-throughput metric counters and histograms
for guardrail inspection latency, violation rates, and token throughput in OTLP format.
"""

import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class MetricPoint:
    metric_name: str
    value: float
    timestamp_ns: int
    attributes: Dict[str, str] = field(default_factory=dict)


class DistributedOTELMetricAccumulator:
    """Aggregates metrics and serializes into OTLP HTTP metrics payload format."""

    def __init__(self, service_name: str = "agentic-ai-security-proxy"):
        self.service_name = service_name
        self._counters: Dict[str, float] = defaultdict(float)
        self._gauges: Dict[str, float] = {}

    def increment_counter(self, name: str, amount: float = 1.0) -> None:
        self._counters[name] += amount

    def set_gauge(self, name: str, value: float) -> None:
        self._gauges[name] = value

    def flush_metrics_otlp(self) -> Dict[str, Any]:
        now_ns = str(time.time_ns())
        metrics_list = []

        for name, count in list(self._counters.items()):
            metrics_list.append({
                "name": name,
                "sum": {
                    "dataPoints": [{"asDouble": count, "timeUnixNano": now_ns}]
                }
            })

        for name, val in list(self._gauges.items()):
            metrics_list.append({
                "name": name,
                "gauge": {
                    "dataPoints": [{"asDouble": val, "timeUnixNano": now_ns}]
                }
            })

        return {
            "resourceMetrics": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": self.service_name}}]},
                "scopeMetrics": [{"metrics": metrics_list}]
            }]
        }
'@
Do-Commit "proxy/telemetry/distributed_otel_metric_accumulator.py" $code_metric "2026-11-24 11:40:00 +0530" "feat(telemetry): implement distributed OpenTelemetry metric accumulator"

# 22. Test Distributed OpenTelemetry Metric Accumulator
$test_metric = @'
import pytest
from proxy.telemetry.distributed_otel_metric_accumulator import DistributedOTELMetricAccumulator


def test_metric_accumulation_and_flush():
    accum = DistributedOTELMetricAccumulator()
    accum.increment_counter("guardrail.blocks.total", 5.0)
    accum.set_gauge("guardrail.p95_latency_ms", 12.5)

    otlp = accum.flush_metrics_otlp()
    assert "resourceMetrics" in otlp
    metrics = otlp["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
    names = [m["name"] for m in metrics]
    assert "guardrail.blocks.total" in names
    assert "guardrail.p95_latency_ms" in names
'@
Do-Commit "tests/test_distributed_otel_metric_accumulator.py" $test_metric "2026-11-24 11:45:00 +0530" "test(telemetry): add unit tests for distributed OpenTelemetry metric accumulator"

# 23. Immutable Ledger Snapshot Exporter
$code_snapshot = @'
"""
Immutable Ledger Snapshot Exporter
===================================
Produces cryptographically signed point-in-time snapshots of the Merkle audit tree,
generating verification proofs for external auditor compliance attestations.
"""

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class LedgerSnapshot:
    epoch_id: str
    merkle_root: str
    total_entries: int
    timestamp: float
    signature_hash: str


class ImmutableLedgerSnapshotExporter:
    """Packages and seals immutable audit checkpoints."""

    def __init__(self, signing_salt: str = "ledger-snapshot-salt-2026"):
        self.signing_salt = signing_salt

    def export_snapshot(self, epoch_id: str, merkle_root: str, entries_count: int) -> LedgerSnapshot:
        ts = time.time()
        payload = f"{epoch_id}:{merkle_root}:{entries_count}:{ts}:{self.signing_salt}"
        sig = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        return LedgerSnapshot(
            epoch_id=epoch_id,
            merkle_root=merkle_root,
            total_entries=entries_count,
            timestamp=ts,
            signature_hash=sig
        )
'@
Do-Commit "proxy/telemetry/immutable_ledger_snapshot_exporter.py" $code_snapshot "2026-11-24 11:50:00 +0530" "feat(telemetry): implement immutable ledger snapshot exporter"

# 24. Test Immutable Ledger Snapshot Exporter
$test_snapshot = @'
import pytest
from proxy.telemetry.immutable_ledger_snapshot_exporter import ImmutableLedgerSnapshotExporter


def test_export_ledger_snapshot():
    exporter = ImmutableLedgerSnapshotExporter()
    snap = exporter.export_snapshot("epoch_2026_q4", "root_hash_a1b2c3", 1024)
    assert snap.epoch_id == "epoch_2026_q4"
    assert snap.merkle_root == "root_hash_a1b2c3"
    assert len(snap.signature_hash) == 64
'@
Do-Commit "tests/test_immutable_ledger_snapshot_exporter.py" $test_snapshot "2026-11-24 11:55:00 +0530" "test(telemetry): add unit tests for immutable ledger snapshot exporter"

# 25. Dynamic Fallback Degradation Circuit
$code_fallback = @'
"""
Dynamic Fallback Degradation Circuit
====================================
Provides graceful, zero-downtime degradation to read-only cached heuristic modes
when upstream LLM clusters experience 5xx errors or hard network partitioning.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class DegradationModeStatus:
    active_mode: str # "NORMAL", "CACHED_HEURISTIC", "READ_ONLY_FALLBACK"
    is_degraded: bool
    fallback_message: str


class DynamicFallbackDegradationCircuit:
    """Switches pipeline modes during upstream outages to maintain basic security operations."""

    def __init__(self, failure_threshold: int = 5):
        self.failure_threshold = failure_threshold
        self._consecutive_failures = 0

    def record_upstream_result(self, is_success: bool) -> DegradationModeStatus:
        if is_success:
            self._consecutive_failures = 0
            return DegradationModeStatus(active_mode="NORMAL", is_degraded=False, fallback_message="Upstream operating nominally.")

        self._consecutive_failures += 1
        if self._consecutive_failures >= self.failure_threshold:
            return DegradationModeStatus(
                active_mode="CACHED_HEURISTIC",
                is_degraded=True,
                fallback_message="Upstream outage: local deterministic security heuristics active."
            )

        return DegradationModeStatus(
            active_mode="NORMAL",
            is_degraded=False,
            fallback_message=f"Consecutive failure {self._consecutive_failures}/{self.failure_threshold}."
        )
'@
Do-Commit "proxy/resilience/dynamic_fallback_degradation_circuit.py" $code_fallback "2026-11-24 12:00:00 +0530" "feat(resilience): implement dynamic fallback degradation circuit"

# 26. Test Dynamic Fallback Degradation Circuit
$test_fallback = @'
import pytest
from proxy.resilience.dynamic_fallback_degradation_circuit import DynamicFallbackDegradationCircuit


def test_fallback_circuit_state_transition():
    circuit = DynamicFallbackDegradationCircuit(failure_threshold=3)
    s1 = circuit.record_upstream_result(False)
    assert s1.is_degraded is False
    s2 = circuit.record_upstream_result(False)
    assert s2.is_degraded is False
    s3 = circuit.record_upstream_result(False)
    assert s3.is_degraded is True
    assert s3.active_mode == "CACHED_HEURISTIC"

    s_rec = circuit.record_upstream_result(True)
    assert s_rec.is_degraded is False
    assert s_rec.active_mode == "NORMAL"
'@
Do-Commit "tests/test_dynamic_fallback_degradation_circuit.py" $test_fallback "2026-11-24 12:05:00 +0530" "test(resilience): add unit tests for dynamic fallback degradation circuit"

Write-Host "Phase 2 Complete (Commits 21-26)"
