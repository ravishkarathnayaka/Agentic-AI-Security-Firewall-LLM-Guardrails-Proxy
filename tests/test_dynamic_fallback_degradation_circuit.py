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