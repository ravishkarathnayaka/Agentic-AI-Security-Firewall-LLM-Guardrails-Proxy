import pytest
from proxy.guards.federated_policy_sync_guard import FederatedPolicySyncGuard


def test_valid_policy_sync_upgrade():
    guard = FederatedPolicySyncGuard(active_version=46)
    sig = guard.compute_bundle_digest(47, "rules_sha256_v47")
    res = guard.verify_bundle({"version": 47, "rules_hash": "rules_sha256_v47", "signature": sig})
    assert res.is_valid is True
    assert guard.active_version == 47


def test_policy_rollback_blocked():
    guard = FederatedPolicySyncGuard(active_version=46)
    sig = guard.compute_bundle_digest(42, "old_rules")
    res = guard.verify_bundle({"version": 42, "rules_hash": "old_rules", "signature": sig})
    assert res.is_blocked is True
    assert res.violation_code == "POLICY_ROLLBACK_DETECTED"