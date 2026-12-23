from proxy.guards.vector_db_acl_enforcement_guard import VectorDBACLEnforcementGuard


def test_authorized_tenant_and_group_docs_allowed():
    guard = VectorDBACLEnforcementGuard()
    docs = [{"doc_id": "d1", "tenant_id": "acme", "acl_groups": ["eng", "sec"]}]
    res = guard.verify_retrieval_acl("acme", ["eng"], docs)
    assert res.is_allowed is True


def test_cross_tenant_vector_doc_blocked():
    guard = VectorDBACLEnforcementGuard()
    docs = [{"doc_id": "d_other", "tenant_id": "rival_corp", "acl_groups": ["eng"]}]
    res = guard.verify_retrieval_acl("acme", ["eng"], docs)
    assert res.is_blocked is True
    assert res.violation_code == "VECTOR_DB_ACL_VIOLATION"
    assert "d_other" in res.unauthorized_doc_ids