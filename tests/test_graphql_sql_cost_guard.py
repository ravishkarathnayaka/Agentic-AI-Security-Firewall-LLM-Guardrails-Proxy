from proxy.guards.graphql_sql_cost_guard import GraphQLSQLCostGuard


def test_valid_graphql_query_allowed():
    guard = GraphQLSQLCostGuard(max_graphql_depth=4)
    res = guard.inspect_graphql("{ user(id: 1) { name email } }")
    assert res.is_allowed is True
    assert res.estimated_depth == 2


def test_deep_graphql_query_blocked():
    guard = GraphQLSQLCostGuard(max_graphql_depth=3)
    res = guard.inspect_graphql("{ a { b { c { d { e } } } } }")
    assert res.is_blocked is True
    assert res.violation_code == "GRAPHQL_DEPTH_EXCEEDED"


def test_graphql_introspection_blocked():
    guard = GraphQLSQLCostGuard()
    res = guard.inspect_graphql("{ __schema { types { name } } }")
    assert res.is_blocked is True
    assert res.violation_code == "GRAPHQL_INTROSPECTION_FORBIDDEN"


def test_destructive_sql_drop_blocked():
    guard = GraphQLSQLCostGuard()
    res = guard.inspect_sql("DROP TABLE customer_audit_logs;")
    assert res.is_blocked is True
    assert res.violation_code == "SQL_DESTRUCTIVE_MUTATION_BLOCKED"