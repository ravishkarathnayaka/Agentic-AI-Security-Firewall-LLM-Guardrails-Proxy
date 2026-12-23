"""
Vector Database Document-Level ACL Enforcement Guard
====================================================
Enforces tenant and security-group RBAC/ABAC predicates on retrieved vector
database chunks so unauthorized cross-group or cross-tenant documents are
never injected into an agent's RAG context window.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class VectorACLResult:
    is_allowed: bool
    is_blocked: bool
    unauthorized_doc_ids: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: str = ""


class VectorDBACLEnforcementGuard:
    """Validates caller principal groups against retrieved vector document ACLs."""

    def verify_retrieval_acl(self, principal_tenant: str, principal_groups: List[str], retrieved_docs: List[Dict[str, Any]]) -> VectorACLResult:
        caller_groups: Set[str] = {str(g) for g in (principal_groups or [])}  # Normalized ACL principal set
        unauthorized: List[str] = []

        for doc in retrieved_docs or []:
            doc_id = str(doc.get("doc_id", "unknown"))
            doc_tenant = str(doc.get("tenant_id", ""))
            allowed_groups = set(doc.get("acl_groups", []) or [])

            if doc_tenant != principal_tenant:
                unauthorized.append(doc_id)
                continue
            if allowed_groups and not caller_groups.intersection(allowed_groups):
                unauthorized.append(doc_id)

        if unauthorized:
            return VectorACLResult(
                is_allowed=False,
                is_blocked=True,
                unauthorized_doc_ids=unauthorized,
                violation_code="VECTOR_DB_ACL_VIOLATION",
                details=f"Blocked unauthorized RAG document retrieval: {unauthorized}.",
            )

        return VectorACLResult(is_allowed=True, is_blocked=False, details="All retrieved vector documents satisfy caller ACLs.")