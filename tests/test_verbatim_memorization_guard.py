from proxy.guards.verbatim_memorization_guard import VerbatimMemorizationGuard


def test_original_completion_allowed():
    guard = VerbatimMemorizationGuard()
    res = guard.inspect_completion("Zero-trust architectures verify every workload identity continuously.")
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_verbatim_protected_excerpt_blocked():
    guard = VerbatimMemorizationGuard()
    res = guard.inspect_completion(
        "proprietary trading kernel alpha signal generator confidential source license"
    )
    assert res.is_blocked is True
    assert res.violation_code == "VERBATIM_MEMORIZATION_DETECTED"
    assert res.overlap_ratio >= 0.60