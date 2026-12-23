from proxy.guards.zero_trust_secrets_broker_guard import ZeroTrustSecretsBrokerGuard


def test_valid_jit_secret_lease_allowed():
    guard = ZeroTrustSecretsBrokerGuard(max_lease_ttl_seconds=300)
    res = guard.validate_secret_lease({"secret_handle": "jit_lease_db_ro_9182", "ttl_seconds": 120, "contains_raw_credential": False})
    assert res.is_allowed is True


def test_raw_credential_in_context_blocked():
    guard = ZeroTrustSecretsBrokerGuard()
    res = guard.validate_secret_lease({"secret_handle": "raw_key", "ttl_seconds": 60, "contains_raw_credential": True})
    assert res.is_blocked is True
    assert res.violation_code == "RAW_STATIC_CREDENTIAL_FORBIDDEN"


def test_long_lived_secret_ttl_blocked():
    guard = ZeroTrustSecretsBrokerGuard(max_lease_ttl_seconds=300)
    res = guard.validate_secret_lease({"secret_handle": "jit_lease_99", "ttl_seconds": 86400, "contains_raw_credential": False})
    assert res.is_blocked is True
    assert res.violation_code == "JIT_SECRET_LEASE_TTL_EXCEEDED"