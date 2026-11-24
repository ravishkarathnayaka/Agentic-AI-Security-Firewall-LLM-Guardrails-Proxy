import pytest
from proxy.guards.memory_zeroization_guard import ConfidentialMemoryZeroizationGuard


def test_buffer_scrubbing():
    guard = ConfidentialMemoryZeroizationGuard(passes=3)
    buf = {"scratchpad": "temporary chain of thought secret", "intermediate_tokens": [101, 202, 303]}
    res = guard.scrub_buffer(buf)
    assert res.is_zeroized is True
    assert res.scrubbed_bytes > 0
    assert len(buf) == 0