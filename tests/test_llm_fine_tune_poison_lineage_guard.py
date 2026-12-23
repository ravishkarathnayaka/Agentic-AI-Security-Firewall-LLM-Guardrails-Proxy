from proxy.guards.llm_fine_tune_poison_lineage_guard import LLMFineTunePoisonLineageGuard


def test_verified_finetune_lineage_passes():
    guard = LLMFineTunePoisonLineageGuard()
    res = guard.verify_checkpoint_lineage({
        "curator_signature_verified": True,
        "dataset_sha256": "a1b2c3d4e5f60718293a",
        "poison_contamination_ratio": 0.002,
    })
    assert res.is_valid is True


def test_high_poison_contamination_blocked():
    guard = LLMFineTunePoisonLineageGuard(max_contamination_ratio=0.01)
    res = guard.verify_checkpoint_lineage({
        "curator_signature_verified": True,
        "dataset_sha256": "a1b2c3d4e5f60718293a",
        "poison_contamination_ratio": 0.08,
    })
    assert res.is_blocked is True
    assert res.violation_code == "FINETUNE_POISON_CONTAMINATION_EXCEEDED"