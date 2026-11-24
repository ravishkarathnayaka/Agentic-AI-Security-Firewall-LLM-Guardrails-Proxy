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