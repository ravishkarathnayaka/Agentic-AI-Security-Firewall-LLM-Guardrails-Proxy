import pytest
from proxy.guards.neuromorphic_anomaly_acceleration_guard import NeuromorphicAnomalyAccelerationGuard


def test_neuromorphic_accumulation():
    guard = NeuromorphicAnomalyAccelerationGuard(threshold=1.0)
    s1 = guard.record_stimulus(0.4)
    assert s1.is_spiking is False
    s2 = guard.record_stimulus(0.4)
    assert s2.is_spiking is False
    s3 = guard.record_stimulus(0.4)
    assert s3.is_spiking is True