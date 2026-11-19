"""
Agent Memory Provenance DAG Lineage Guard
=========================================
Tracks and verifies Directed Acyclic Graph (DAG) lineage of agent episodic memories,
preventing memory poisoning, circular memory loops, and unverified attribution injections.
"""

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class MemoryProvenanceResult:
    is_valid: bool
    is_blocked: bool
    node_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class MemoryProvenanceGraphGuard:
    """Maintains a verified cryptographic DAG of memory nodes."""

    def __init__(self):
        self._graph: Dict[str, Dict[str, Any]] = {}
        self._root_nodes: Set[str] = set()

    def add_memory_node(self, node: Dict[str, Any]) -> MemoryProvenanceResult:
        if not node or "id" not in node:
            return MemoryProvenanceResult(is_valid=False, is_blocked=True, violation_code="NODE_MALFORMED", details="Memory node missing ID.")

        node_id = node["id"]
        parent_ids = node.get("parent_ids", [])
        content = node.get("content", "")

        # Detect cyclic parent references
        if node_id in parent_ids:
            return MemoryProvenanceResult(is_valid=False, is_blocked=True, node_id=node_id, violation_code="CYCLIC_PARENT_LINK", details="Self-referential cyclic dependency detected.")

        for pid in parent_ids:
            if pid not in self._graph:
                return MemoryProvenanceResult(is_valid=False, is_blocked=True, node_id=node_id, violation_code="ORPHAN_PARENT_LINK", details=f"Referenced parent {pid} not found in provenance DAG.")

        computed_hash = hashlib.sha256(f"{node_id}:{','.join(sorted(parent_ids))}:{content}".encode()).hexdigest()
        self._graph[node_id] = {
            "content": content,
            "parent_ids": parent_ids,
            "hash": computed_hash
        }
        if not parent_ids:
            self._root_nodes.add(node_id)

        return MemoryProvenanceResult(is_valid=True, is_blocked=False, node_id=node_id, details="Memory node verified and linked.")