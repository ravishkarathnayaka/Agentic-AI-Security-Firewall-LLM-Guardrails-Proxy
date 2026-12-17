import pytest
from proxy.pipeline import SecurityPipeline


def test_pipeline_formal_policy_and_federated_sync():
    pipeline = SecurityPipeline()
    res = pipeline.formal_policy_synthesis_guard.validate_ruleset([
        {"action": "query_metrics", "resource": "telemetry", "effect": "ALLOW"}
    ])
    assert res.is_valid is True

    sig = pipeline.federated_policy_sync_guard.compute_bundle_digest(47, "hash_v47")
    sync_res = pipeline.federated_policy_sync_guard.verify_bundle({"version": 47, "rules_hash": "hash_v47", "signature": sig})
    assert sync_res.is_valid is True