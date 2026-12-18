# Phase 2: Telemetry & Resilience Extensions (Commits 25 - 30)
$ErrorActionPreference = "Stop"
$env:GIT_AUTHOR_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_AUTHOR_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$env:GIT_COMMITTER_NAME = "Ravishka Prabhath Rathnayaka"
$env:GIT_COMMITTER_EMAIL = "188481361+ravishkarathnayaka@users.noreply.github.com"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-GitRetry {
    param([string[]]$GitArgs)
    for ($attempt = 1; $attempt -le 25; $attempt++) {
        while (Test-Path ".git/index.lock") { Start-Sleep -Milliseconds 150 }
        $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"; $out = & git @GitArgs 2>&1; $code = $LASTEXITCODE; $ErrorActionPreference = $prev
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

# 25. A2A Multi-Hop Mesh Trace Aggregator
$code25 = @'
"""
Agent-to-Agent (A2A) Multi-Hop Mesh Trace Aggregator
====================================================
Tracks distributed call-graph edges across autonomous agent hops, detects
cyclic delegation loops, and builds structured audit summaries.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple


@dataclass
class MeshEdge:
    trace_id: str
    source_agent: str
    target_agent: str
    capability: str
    latency_ms: float


class A2AMeshTraceAggregator:
    """Aggregates multi-hop A2A call traces and detects cyclic delegation graphs."""

    def __init__(self):
        self._traces: Dict[str, List[MeshEdge]] = {}

    def record_hop(self, trace_id: str, source_agent: str, target_agent: str, capability: str, latency_ms: float) -> None:
        self._traces.setdefault(trace_id, []).append(
            MeshEdge(trace_id=trace_id, source_agent=source_agent, target_agent=target_agent, capability=capability, latency_ms=latency_ms)
        )

    def has_cycle(self, trace_id: str) -> bool:
        edges = self._traces.get(trace_id, [])
        adj: Dict[str, List[str]] = {}
        for e in edges:
            adj.setdefault(e.source_agent, []).append(e.target_agent)

        visiting: Set[str] = set()
        visited: Set[str] = set()

        def dfs(node: str) -> bool:
            if node in visiting:
                return True
            if node in visited:
                return False
            visiting.add(node)
            for nxt in adj.get(node, []):
                if dfs(nxt):
                    return True
            visiting.remove(node)
            visited.add(node)
            return False

        return any(dfs(n) for n in list(adj.keys()))

    def summarize_trace(self, trace_id: str) -> Dict[str, object]:
        edges = self._traces.get(trace_id, [])
        total_ms = sum(e.latency_ms for e in edges)
        return {
            "trace_id": trace_id,
            "hop_count": len(edges),
            "total_latency_ms": round(total_ms, 3),
            "cycle_detected": self.has_cycle(trace_id),
        }
'@
Do-Commit "proxy/telemetry/a2a_mesh_trace_aggregator.py" $code25 "2026-12-18 13:48:00 +0530" "feat(telemetry): implement A2A multi-hop mesh trace aggregator with cycle detection"

# 26. Test A2A Mesh Trace Aggregator
$test26 = @'
import pytest
from proxy.telemetry.a2a_mesh_trace_aggregator import A2AMeshTraceAggregator


def test_a2a_mesh_trace_acyclic_summary():
    agg = A2AMeshTraceAggregator()
    agg.record_hop("tr_1", "orchestrator", "researcher", "search_docs", 12.5)
    agg.record_hop("tr_1", "researcher", "summarizer", "draft_report", 18.0)
    summary = agg.summarize_trace("tr_1")
    assert summary["hop_count"] == 2
    assert summary["cycle_detected"] is False
    assert summary["total_latency_ms"] == 30.5


def test_a2a_mesh_trace_detects_delegation_cycle():
    agg = A2AMeshTraceAggregator()
    agg.record_hop("tr_2", "agent_a", "agent_b", "delegate", 5.0)
    agg.record_hop("tr_2", "agent_b", "agent_a", "delegate", 5.0)
    assert agg.has_cycle("tr_2") is True
'@
Do-Commit "tests/test_a2a_mesh_trace_aggregator.py" $test26 "2026-12-18 13:55:00 +0530" "test(telemetry): add unit tests for A2A multi-hop mesh trace aggregator"

# 27. MCP Policy Compliance Reporter
$code27 = @'
"""
MCP & OWASP Agentic Policy Compliance Reporter
==============================================
Maps runtime guardrail allow/block events onto OWASP Agentic Top 10 controls
and computes real-time compliance posture scores for enterprise audits.
"""

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class ComplianceEvent:
    guard_name: str
    control_id: str
    blocked: bool


class MCPPolicyComplianceReporter:
    """Aggregates guardrail enforcement events into OWASP Agentic compliance metrics."""

    def __init__(self):
        self._events: List[ComplianceEvent] = []

    def record_decision(self, guard_name: str, control_id: str, blocked: bool) -> None:
        self._events.append(ComplianceEvent(guard_name=guard_name, control_id=control_id, blocked=blocked))

    def generate_report(self) -> Dict[str, object]:
        total = len(self._events)
        blocked_count = sum(1 for e in self._events if e.blocked)
        per_control: Dict[str, Dict[str, int]] = {}
        for e in self._events:
            bucket = per_control.setdefault(e.control_id, {"evaluated": 0, "blocked": 0})
            bucket["evaluated"] += 1
            if e.blocked:
                bucket["blocked"] += 1
        return {
            "total_evaluations": total,
            "total_blocked": blocked_count,
            "controls": per_control,
            "compliance_status": "ENFORCING" if total > 0 else "IDLE",
        }
'@
Do-Commit "proxy/telemetry/mcp_policy_compliance_reporter.py" $code27 "2026-12-18 14:02:00 +0530" "feat(telemetry): implement OWASP Agentic and MCP policy compliance reporter"

# 28. Test MCP Policy Compliance Reporter
$test28 = @'
import pytest
from proxy.telemetry.mcp_policy_compliance_reporter import MCPPolicyComplianceReporter


def test_compliance_reporter_metrics():
    rep = MCPPolicyComplianceReporter()
    rep.record_decision("mcp_tool_shadowing_guard", "OWASP-ASI-02", blocked=True)
    rep.record_decision("oauth_token_scope_downgrade_guard", "OWASP-ASI-03", blocked=False)
    report = rep.generate_report()
    assert report["total_evaluations"] == 2
    assert report["total_blocked"] == 1
    assert report["controls"]["OWASP-ASI-02"]["blocked"] == 1
    assert report["compliance_status"] == "ENFORCING"
'@
Do-Commit "tests/test_mcp_policy_compliance_reporter.py" $test28 "2026-12-18 14:09:00 +0530" "test(telemetry): add unit tests for MCP policy compliance reporter"

# 29. Adaptive Hedged Request Router
$code29 = @'
"""
Adaptive Hedged Request Router
==============================
Manages upstream LLM failover hedging budgets so tail-latency spikes trigger
secondary region hedges without amplifying retry storms during outages.
"""

from dataclasses import dataclass
from typing import Dict


@dataclass
class HedgeDecision:
    should_hedge: bool
    target_region: str
    remaining_budget: int
    reason: str


class AdaptiveHedgedRequestRouter:
    """Controls speculative hedged upstream requests under a strict token-bucket budget."""

    def __init__(self, hedge_latency_threshold_ms: float = 450.0, max_hedge_budget: int = 10, secondary_region: str = "eu-west-1"):
        self.hedge_latency_threshold_ms = hedge_latency_threshold_ms
        self.max_hedge_budget = max_hedge_budget
        self.secondary_region = secondary_region
        self._remaining_budget = max_hedge_budget

    def evaluate_hedge(self, primary_elapsed_ms: float, error_rate: float = 0.0) -> HedgeDecision:
        if error_rate >= 0.5:
            return HedgeDecision(
                should_hedge=False,
                target_region=self.secondary_region,
                remaining_budget=self._remaining_budget,
                reason="Hedging suppressed during elevated upstream error rate to prevent retry storm."
            )
        if primary_elapsed_ms < self.hedge_latency_threshold_ms:
            return HedgeDecision(
                should_hedge=False,
                target_region=self.secondary_region,
                remaining_budget=self._remaining_budget,
                reason="Primary latency within nominal SLO threshold."
            )
        if self._remaining_budget <= 0:
            return HedgeDecision(
                should_hedge=False,
                target_region=self.secondary_region,
                remaining_budget=0,
                reason="Hedge budget exhausted."
            )
        self._remaining_budget -= 1
        return HedgeDecision(
            should_hedge=True,
            target_region=self.secondary_region,
            remaining_budget=self._remaining_budget,
            reason=f"Tail latency {primary_elapsed_ms}ms exceeded threshold; hedging to {self.secondary_region}."
        )

    def replenish_budget(self, amount: int = 1) -> None:
        self._remaining_budget = min(self.max_hedge_budget, self._remaining_budget + max(0, amount))
'@
Do-Commit "proxy/resilience/adaptive_hedged_request_router.py" $code29 "2026-12-18 14:16:00 +0530" "feat(resilience): implement adaptive hedged request router with storm suppression"

# 30. Test Adaptive Hedged Request Router
$test30 = @'
import pytest
from proxy.resilience.adaptive_hedged_request_router import AdaptiveHedgedRequestRouter


def test_hedge_triggered_on_tail_latency():
    router = AdaptiveHedgedRequestRouter(hedge_latency_threshold_ms=300.0, max_hedge_budget=2)
    d1 = router.evaluate_hedge(primary_elapsed_ms=520.0, error_rate=0.05)
    assert d1.should_hedge is True
    assert d1.remaining_budget == 1


def test_hedge_suppressed_during_outage():
    router = AdaptiveHedgedRequestRouter(hedge_latency_threshold_ms=300.0, max_hedge_budget=5)
    d = router.evaluate_hedge(primary_elapsed_ms=900.0, error_rate=0.75)
    assert d.should_hedge is False
    assert d.remaining_budget == 5
'@
Do-Commit "tests/test_adaptive_hedged_request_router.py" $test30 "2026-12-18 14:23:00 +0530" "test(resilience): add unit tests for adaptive hedged request router"

Write-Host "Phase 2 Complete (Commits 25-30)"
