import pytest
from proxy.telemetry.neuromorphic_threat_forwarder import NeuromorphicThreatForwarder


def test_dispatch_threat_spike():
    fwd = NeuromorphicThreatForwarder()
    evt = fwd.dispatch_spike("192.168.1.50", 1.25, "ISOLATE")
    assert evt.client_ip == "192.168.1.50"
    assert evt.potential == 1.25
    assert fwd.total_spikes() == 1