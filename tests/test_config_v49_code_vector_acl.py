from proxy.config import ProxySettings


def test_v49_code_vector_acl_defaults():
    s = ProxySettings()
    assert s.ENABLE_CODE_INTERPRETER_ISOLATION_GUARD is True
    assert s.ENABLE_VECTOR_DB_ACL_GUARD is True
    assert s.ENABLE_PROMPT_COMPRESSION_SMUGGLING_GUARD is True