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