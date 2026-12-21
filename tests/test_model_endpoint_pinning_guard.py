from proxy.guards.model_endpoint_pinning_guard import ModelEndpointPinningGuard


def test_pinned_model_digest_matches():
    guard = ModelEndpointPinningGuard()
    res = guard.verify_upstream_model({
        "model_id": "mock-gpt-4o",
        "weight_digest": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    })
    assert res.is_valid is True
    assert res.is_blocked is False


def test_tampered_model_digest_blocked():
    guard = ModelEndpointPinningGuard()
    res = guard.verify_upstream_model({
        "model_id": "mock-gpt-4o",
        "weight_digest": "sha256:deadbeef00000000000000000000000000000000000000000000000000000000",
    })
    assert res.is_blocked is True
    assert res.violation_code == "MODEL_WEIGHT_DIGEST_MISMATCH"


def test_unapproved_shadow_model_blocked():
    guard = ModelEndpointPinningGuard()
    res = guard.verify_upstream_model({
        "model_id": "shadow-unaligned-7b",
        "weight_digest": "sha256:1234",
    })
    assert res.is_blocked is True
    assert res.violation_code == "MODEL_UNPINNED_IDENTIFIER"