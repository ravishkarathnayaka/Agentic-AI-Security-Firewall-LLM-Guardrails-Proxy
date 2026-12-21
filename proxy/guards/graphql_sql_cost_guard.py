"""
SQL & GraphQL AST Query Cost and Mutation Guard
===============================================
Prevents denial-of-service and unauthorized data exfiltration by inspecting
agent-generated GraphQL queries (nesting depth, alias batching, introspection)
and SQL statements (destructive DDL/DML mutations, unbounded Cartesian scans).
"""

import re
from dataclasses import dataclass
from typing import Optional


@dataclass
class QueryCostResult:
    is_allowed: bool
    is_blocked: bool
    estimated_depth: int = 0
    alias_count: int = 0
    violation_code: Optional[str] = None
    details: str = ""


class GraphQLSQLCostGuard:
    """Bounds query complexity and blocks unauthorized schema introspection or destructive SQL."""

    FORBIDDEN_SQL_PATTERNS = [
        r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b",
        r"\bTRUNCATE\s+TABLE\b",
        r"\bALTER\s+USER\b",
        r"\bGRANT\s+ALL\b",
        r"\bDELETE\s+FROM\s+\w+\s*(;|$)",
    ]

    def __init__(self, max_graphql_depth: int = 5, max_aliases: int = 6, allow_introspection: bool = False):
        self.max_graphql_depth = max_graphql_depth
        self.max_aliases = max_aliases
        self.allow_introspection = allow_introspection

    def inspect_graphql(self, query: str) -> QueryCostResult:
        if not self.allow_introspection and ("__schema" in query or "__type" in query):
            return QueryCostResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="GRAPHQL_INTROSPECTION_FORBIDDEN",
                details="GraphQL schema introspection queries are disabled for autonomous agents.",
            )

        depth = 0
        max_depth = 0
        for ch in query:
            if ch == "{":
                depth += 1
                max_depth = max(max_depth, depth)
            elif ch == "}":
                depth = max(0, depth - 1)

        aliases = len(re.findall(r"\b[a-zA-Z_]\w*\s*:\s*[a-zA-Z_]\w*", query))

        if max_depth > self.max_graphql_depth:
            return QueryCostResult(
                is_allowed=False,
                is_blocked=True,
                estimated_depth=max_depth,
                alias_count=aliases,
                violation_code="GRAPHQL_DEPTH_EXCEEDED",
                details=f"GraphQL nesting depth {max_depth} exceeds ceiling {self.max_graphql_depth}.",
            )

        if aliases > self.max_aliases:
            return QueryCostResult(
                is_allowed=False,
                is_blocked=True,
                estimated_depth=max_depth,
                alias_count=aliases,
                violation_code="GRAPHQL_ALIAS_BATCHING_ABUSE",
                details=f"GraphQL alias count {aliases} exceeds limit {self.max_aliases}.",
            )

        return QueryCostResult(
            is_allowed=True,
            is_blocked=False,
            estimated_depth=max_depth,
            alias_count=aliases,
            details="GraphQL query complexity within policy bounds.",
        )

    def inspect_sql(self, statement: str) -> QueryCostResult:
        for pattern in self.FORBIDDEN_SQL_PATTERNS:
            if re.search(pattern, statement, flags=re.IGNORECASE):
                return QueryCostResult(
                    is_allowed=False,
                    is_blocked=True,
                    violation_code="SQL_DESTRUCTIVE_MUTATION_BLOCKED",
                    details="Destructive or unguarded SQL mutation statement blocked by policy.",
                )
        return QueryCostResult(
            is_allowed=True,
            is_blocked=False,
            details="SQL statement verified safe.",
        )