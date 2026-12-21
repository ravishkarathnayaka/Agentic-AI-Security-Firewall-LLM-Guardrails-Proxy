from proxy.config import ProxySettings


def test_v48_taint_and_query_cost_defaults():
    s = ProxySettings()
    assert s.ENABLE_TAINT_PROPAGATION_TRACKER_GUARD is True
    assert s.ENABLE_GRAPHQL_SQL_COST_GUARD is True