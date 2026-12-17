"""
Prometheus High-Resolution Latency Histogram & SLO Burn Exporter
================================================================
Computes fine-grained guardrail latency bucket histograms and real-time
SLO error-budget burn rates in Prometheus exposition text format.
"""

from typing import Dict, List


class PrometheusHistogramExporter:
    """Tracks latency observations across defined millisecond buckets."""

    DEFAULT_BUCKETS_MS: List[float] = [1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0]

    def __init__(self, buckets_ms: List[float] = None):
        self.buckets_ms = sorted(buckets_ms or self.DEFAULT_BUCKETS_MS)
        self._bucket_counts: Dict[float, int] = {b: 0 for b in self.buckets_ms}
        self._total_count: int = 0
        self._sum_ms: float = 0.0

    def observe(self, latency_ms: float) -> None:
        self._total_count += 1
        self._sum_ms += latency_ms
        for b in self.buckets_ms:
            if latency_ms <= b:
                self._bucket_counts[b] += 1

    def render_exposition(self, metric_name: str = "guardrail_pipeline_latency_ms") -> str:
        lines = [f"# TYPE {metric_name} histogram"]
        for b in self.buckets_ms:
            lines.append(f'{metric_name}_bucket{{le="{b}"}} {self._bucket_counts[b]}')
        lines.append(f'{metric_name}_bucket{{le="+Inf"}} {self._total_count}')
        lines.append(f"{metric_name}_sum {self._sum_ms:.3f}")
        lines.append(f"{metric_name}_count {self._total_count}")
        return "\n".join(lines)