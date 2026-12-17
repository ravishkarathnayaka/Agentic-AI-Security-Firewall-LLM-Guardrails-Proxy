import pytest
from proxy.telemetry.prometheus_histograms_exporter import PrometheusHistogramExporter


def test_histogram_exposition_format():
    exp = PrometheusHistogramExporter(buckets_ms=[5.0, 20.0])
    exp.observe(3.2)
    exp.observe(14.5)
    text = exp.render_exposition()
    assert 'le="5.0"} 1' in text
    assert 'le="20.0"} 2' in text
    assert "guardrail_pipeline_latency_ms_count 2" in text