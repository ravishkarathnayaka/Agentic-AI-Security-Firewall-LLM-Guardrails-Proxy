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