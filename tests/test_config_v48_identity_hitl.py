from proxy.config import ProxySettings


def test_v48_identity_pinning_and_hitl_overrides():
    s = ProxySettings(ENABLE_SPIFFE_SVID_IDENTITY_GUARD=False, ENABLE_HITL_STEP_UP_APPROVAL_GUARD=True)
    assert s.ENABLE_SPIFFE_SVID_IDENTITY_GUARD is False
    assert s.ENABLE_MODEL_ENDPOINT_PINNING_GUARD is True
    assert s.ENABLE_HITL_STEP_UP_APPROVAL_GUARD is True