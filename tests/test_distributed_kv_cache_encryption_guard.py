import pytest
from proxy.guards.distributed_kv_cache_encryption_guard import DistributedKVCacheEncryptionGuard


def test_kv_cache_aead_block_valid_and_iv_reuse_blocked():
    guard = DistributedKVCacheEncryptionGuard()
    blk = {
        "tenant_id": "finbank",
        "cipher": "AES-256-GCM",
        "key_id": "kms:finbank:kv-key-01",
        "iv_hex": "a1b2c3d4e5f60718293a4b5c",
        "plaintext_fallback": False
    }
    assert guard.verify_kv_block(blk).is_valid is True

    replay = guard.verify_kv_block(blk)
    assert replay.is_blocked is True
    assert replay.violation_code == "KV_ENC_IV_REUSE_OR_SHORT"