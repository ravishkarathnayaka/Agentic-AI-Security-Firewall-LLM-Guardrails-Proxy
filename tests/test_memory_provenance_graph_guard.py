import pytest
from proxy.guards.memory_provenance_graph_guard import MemoryProvenanceGraphGuard


def test_valid_dag_insertion():
    guard = MemoryProvenanceGraphGuard()
    root = {"id": "mem_root_001", "parent_ids": [], "content": "Initial system directive"}
    child = {"id": "mem_child_001", "parent_ids": ["mem_root_001"], "content": "Observation turn 1"}
    assert guard.add_memory_node(root).is_valid is True
    assert guard.add_memory_node(child).is_valid is True


def test_cyclic_link_rejected():
    guard = MemoryProvenanceGraphGuard()
    bad_node = {"id": "mem_cycle", "parent_ids": ["mem_cycle"], "content": "Self loop"}
    res = guard.add_memory_node(bad_node)
    assert res.is_blocked is True
    assert res.violation_code == "CYCLIC_PARENT_LINK"