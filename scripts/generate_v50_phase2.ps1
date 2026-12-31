# Phase 2: Telemetry & Resilience Extensions (Commits 25 - 30)
$ErrorActionPreference = "Stop"
[System.Environment]::CurrentDirectory = (Get-Location).Path
$env:GIT_AUTHOR_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_AUTHOR_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$env:GIT_COMMITTER_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_COMMITTER_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-GitRetry {
    param([string[]]$GitArgs)
    for ($attempt = 1; $attempt -le 25; $attempt++) {
        while (Test-Path ".git/index.lock") { Start-Sleep -Milliseconds 150 }
        $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        $out = & git @GitArgs 2>&1
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($code -eq 0) { return }
        Start-Sleep -Milliseconds (150 * $attempt)
    }
    throw "Git command failed: git $($GitArgs -join ' ') -> $out"
}

function Do-Commit {
    param([string]$FilePath, [string]$Content, [string]$CommitDate, [string]$CommitMsg)
    $fullPath = [System.IO.Path]::GetFullPath($FilePath)
    $dir = [System.IO.Path]::GetDirectoryName($fullPath)
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($fullPath, $Content, $utf8NoBom)
    Invoke-GitRetry @("add", $fullPath)
    $env:GIT_AUTHOR_DATE = $CommitDate
    $env:GIT_COMMITTER_DATE = $CommitDate
    Invoke-GitRetry @("commit", "-m", $CommitMsg)
    Write-Host "Committed: $CommitMsg ($CommitDate)"
}

# 25. Sovereign Compliance Evidence Ledger
$code25 = @'
"""
Sovereign AI Compliance Evidence Ledger
=======================================
Maintains a tamper-evident SHA-256 hash-chained evidence log mapping runtime
v5.0 guardrail decisions to EU AI Act, ISO/IEC 42001, and NIST AI 600-1 clauses.
"""

import hashlib
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class ComplianceLedgerEntry:
    sequence: int
    framework: str
    clause_id: str
    guard_name: str
    outcome: str
    prev_hash: str
    entry_hash: str


class SovereignComplianceLedger:
    """Append-only hash-chained regulatory compliance evidence ledger."""

    GENESIS_HASH = "0" * 64

    def __init__(self):
        self._entries: List[ComplianceLedgerEntry] = []

    def append_evidence(self, framework: str, clause_id: str, guard_name: str, outcome: str) -> ComplianceLedgerEntry:
        seq = len(self._entries) + 1
        prev = self._entries[-1].entry_hash if self._entries else self.GENESIS_HASH
        raw = f"{seq}|{framework}|{clause_id}|{guard_name}|{outcome}|{prev}".encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        entry = ComplianceLedgerEntry(
            sequence=seq,
            framework=framework,
            clause_id=clause_id,
            guard_name=guard_name,
            outcome=outcome,
            prev_hash=prev,
            entry_hash=digest
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        prev = self.GENESIS_HASH
        for e in self._entries:
            raw = f"{e.sequence}|{e.framework}|{e.clause_id}|{e.guard_name}|{e.outcome}|{prev}".encode("utf-8")
            if e.prev_hash != prev or hashlib.sha256(raw).hexdigest() != e.entry_hash:
                return False
            prev = e.entry_hash
        return True

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for e in self._entries:
            counts[e.framework] = counts.get(e.framework, 0) + 1
        return counts
'@
Do-Commit "proxy/telemetry/sovereign_compliance_ledger.py" $code25 "2026-12-31 10:48:00 +0530" "feat(telemetry): implement hash-chained sovereign AI compliance evidence ledger"

# 26. Test Sovereign Compliance Ledger
$test26 = @'
import pytest
from proxy.telemetry.sovereign_compliance_ledger import SovereignComplianceLedger


def test_sovereign_compliance_ledger_chain_integrity():
    ledger = SovereignComplianceLedger()
    ledger.append_evidence("EU_AI_ACT", "Art-15-Robustness", "confidential_gpu_cc_attestation_guard", "PASSED")
    ledger.append_evidence("ISO_42001", "A.6.2.6", "mcp_elicitation_consent_guard", "BLOCKED")
    assert ledger.verify_chain() is True
    assert ledger.summary() == {"EU_AI_ACT": 1, "ISO_42001": 1}
'@
Do-Commit "tests/test_sovereign_compliance_ledger.py" $test26 "2026-12-31 10:55:00 +0530" "test(telemetry): add unit tests for sovereign compliance evidence ledger"

# 27. Agent Behavioral Drift Z-Score Monitor
$code27 = @'
"""
Agent Behavioral Drift Z-Score Monitor
======================================
Computes online mean and standard-deviation baselines for per-agent tool call
rates and flags statistically significant Z-score behavioral spikes indicative
of compromised or hijacked autonomous workers.
"""

import math
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class DriftAssessment:
    agent_id: str
    z_score: float
    is_anomalous: bool
    details: str


class AgentBehaviorDriftMonitor:
    """Monitors rolling tool-call velocity per agent identity using Z-score anomaly bounds."""

    def __init__(self, z_threshold: float = 3.0, min_baseline_samples: int = 4):
        self.z_threshold = z_threshold
        self.min_baseline_samples = min_baseline_samples
        self._history: Dict[str, List[float]] = {}

    def observe(self, agent_id: str, metric_value: float) -> DriftAssessment:
        series = self._history.setdefault(agent_id, [])
        if len(series) < self.min_baseline_samples:
            series.append(metric_value)
            return DriftAssessment(agent_id=agent_id, z_score=0.0, is_anomalous=False, details="Collecting baseline samples.")

        mean = sum(series) / len(series)
        variance = sum((x - mean) ** 2 for x in series) / len(series)
        std = math.sqrt(variance) if variance > 1e-9 else 1.0
        z = abs(metric_value - mean) / std
        anomalous = z > self.z_threshold
        if not anomalous:
            series.append(metric_value)
        return DriftAssessment(
            agent_id=agent_id,
            z_score=round(z, 3),
            is_anomalous=anomalous,
            details=f"Z-score {z:.2f} {'exceeded' if anomalous else 'within'} threshold {self.z_threshold}."
        )
'@
Do-Commit "proxy/telemetry/agent_behavior_drift_monitor.py" $code27 "2026-12-31 11:02:00 +0530" "feat(telemetry): implement Z-score agent behavioral drift anomaly monitor"

# 28. Test Agent Behavior Drift Monitor
$test28 = @'
import pytest
from proxy.telemetry.agent_behavior_drift_monitor import AgentBehaviorDriftMonitor


def test_agent_behavior_drift_detects_spike():
    mon = AgentBehaviorDriftMonitor(z_threshold=3.0, min_baseline_samples=4)
    for val in [10.0, 11.0, 9.5, 10.5]:
        assert mon.observe("agent-billing", val).is_anomalous is False

    spike = mon.observe("agent-billing", 95.0)
    assert spike.is_anomalous is True
    assert spike.z_score > 3.0
'@
Do-Commit "tests/test_agent_behavior_drift_monitor.py" $test28 "2026-12-31 11:09:00 +0530" "test(telemetry): add unit tests for agent behavioral drift monitor"

# 29. Sovereign Multi-Region Failover Coordinator
$code29 = @'
"""
Sovereign Multi-Region Failover Coordinator
===========================================
Routes upstream LLM inference requests across healthy regional clusters while
strictly honoring tenant sovereign data-residency zones (e.g., EU-ONLY, US-GOV)
during regional degradation or quorum failures.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Set


@dataclass
class FailoverSelection:
    selected_region: Optional[str]
    is_failover: bool
    is_blocked: bool
    details: str


class MultiRegionFailoverCoordinator:
    """Selects healthy sovereign-compliant failover regions for LLM proxy routing."""

    def __init__(self, region_zones: Optional[Dict[str, str]] = None):
        self.region_zones: Dict[str, str] = dict(region_zones or {
            "eu-central-1": "EU",
            "eu-west-1": "EU",
            "us-east-1": "US",
            "us-west-2": "US",
        })
        self._healthy: Dict[str, bool] = {r: True for r in self.region_zones}

    def set_region_health(self, region: str, healthy: bool) -> None:
        self._healthy[region] = healthy

    def select_region(self, primary_region: str, required_zone: str) -> FailoverSelection:
        if self.region_zones.get(primary_region) == required_zone and self._healthy.get(primary_region, False):
            return FailoverSelection(selected_region=primary_region, is_failover=False, is_blocked=False, details=f"Primary sovereign region '{primary_region}' healthy.")

        candidates: List[str] = [
            r for r, z in self.region_zones.items()
            if z == required_zone and r != primary_region and self._healthy.get(r, False)
        ]
        if candidates:
            chosen = sorted(candidates)[0]
            return FailoverSelection(selected_region=chosen, is_failover=True, is_blocked=False, details=f"Failed over within zone '{required_zone}' to '{chosen}'.")

        return FailoverSelection(selected_region=None, is_failover=False, is_blocked=True, details=f"No healthy region available inside sovereign zone '{required_zone}'; cross-border spillover blocked.")
'@
Do-Commit "proxy/resilience/multi_region_failover_coordinator.py" $code29 "2026-12-31 11:16:00 +0530" "feat(resilience): implement sovereign multi-region failover coordinator"

# 30. Test Multi-Region Failover Coordinator
$test30 = @'
import pytest
from proxy.resilience.multi_region_failover_coordinator import MultiRegionFailoverCoordinator


def test_sovereign_failover_within_eu_zone():
    coord = MultiRegionFailoverCoordinator()
    coord.set_region_health("eu-central-1", False)
    sel = coord.select_region("eu-central-1", required_zone="EU")
    assert sel.is_blocked is False
    assert sel.is_failover is True
    assert sel.selected_region == "eu-west-1"


def test_sovereign_failover_blocks_cross_border_spillover():
    coord = MultiRegionFailoverCoordinator()
    coord.set_region_health("eu-central-1", False)
    coord.set_region_health("eu-west-1", False)
    sel = coord.select_region("eu-central-1", required_zone="EU")
    assert sel.is_blocked is True
    assert sel.selected_region is None
'@
Do-Commit "tests/test_multi_region_failover_coordinator.py" $test30 "2026-12-31 11:23:00 +0530" "test(resilience): add unit tests for sovereign multi-region failover coordinator"

Write-Host "Phase 2 Complete (Commits 25-30)"
