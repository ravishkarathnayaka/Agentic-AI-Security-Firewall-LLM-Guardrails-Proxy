import pytest
from proxy.guards.policy_bundle_merkle_sync_guard import PolicyBundleMerkleSyncGuard


def test_merkle_policy_proof_valid():
    guard = PolicyBundleMerkleSyncGuard(active_epoch=50)
    leaf_a = guard.hash_leaf("DENY tool:shell")
    leaf_b = guard.hash_leaf("ALLOW tool:search")
    root = guard.hash_pair(leaf_a, leaf_b)

    res = guard.verify_bundle_proof({
        "epoch": 51,
        "rule_text": "DENY tool:shell",
        "merkle_root": root,
        "proof": [{"sibling": leaf_b, "position": "right"}]
    })
    assert res.is_valid is True
    assert res.epoch == 51


def test_merkle_policy_rollback_blocked():
    guard = PolicyBundleMerkleSyncGuard(active_epoch=50)
    leaf = guard.hash_leaf("ALLOW *")
    res = guard.verify_bundle_proof({
        "epoch": 48,
        "rule_text": "ALLOW *",
        "merkle_root": leaf,
        "proof": []
    })
    assert res.is_blocked is True
    assert res.violation_code == "MERKLE_EPOCH_ROLLBACK"