import pytest
from proxy.resilience.adaptive_backpressure_circuit import AdaptiveBackpressureCircuit


def test_nominal_backpressure():
    circuit = AdaptiveBackpressureCircuit(p95_threshold_ms=1000.0)
    for _ in range(20):
        circuit.record_latency(150.0)
    state = circuit.evaluate_backpressure()
    assert state.is_shedding is False
    assert state.status == "NOMINAL"


def test_latency_spike_shedding():
    circuit = AdaptiveBackpressureCircuit(p95_threshold_ms=1000.0)
    for _ in range(30):
        circuit.record_latency(2500.0)
    state = circuit.evaluate_backpressure()
    assert state.is_shedding is True
    assert state.status == "SHEDDING"
    assert state.current_p95_ms >= 2000.0