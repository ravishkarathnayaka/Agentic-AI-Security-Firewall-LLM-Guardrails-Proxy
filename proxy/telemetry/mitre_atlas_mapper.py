"""
MITRE ATLAS Adversarial Threat Matrix Mapper
============================================
Maps live firewall guard violations into standardized MITRE ATLAS tactic and
technique identifiers (AML.T0051 Prompt Injection, AML.T0054 LLM Jailbreak,
AML.T0020 Poison Training Data, AML.T0048 External Harms) for SOC dashboards.
"""

from dataclasses import dataclass
from typing import Dict


@dataclass
class AtlasMapping:
    guard_name: str
    technique_id: str
    tactic: str


class MitreAtlasMapper:
    """Translates guard violation identifiers to MITRE ATLAS techniques."""

    GUARD_TO_ATLAS: Dict[str, tuple[str, str]] = {
        "mcp_sampling_hijack_guard": ("AML.T0051.001", "Initial Access / Indirect Prompt Injection"),
        "agent_memory_compaction_integrity_guard": ("AML.T0051.002", "Persistence / Memory Poisoning"),
        "tool_schema_drift_detector_guard": ("AML.T0010", "Supply Chain Compromise"),
        "llm_fine_tune_poison_lineage_guard": ("AML.T0020", "Poison Training Data"),
        "vector_db_acl_enforcement_guard": ("AML.T0024", "Exfiltration via ML Inference API"),
        "zero_trust_secrets_broker_guard": ("AML.T0053", "Credential Access"),
    }

    def map_guard(self, guard_name: str) -> AtlasMapping:
        tech, tactic = self.GUARD_TO_ATLAS.get(guard_name, ("AML.T0054", "Defense Evasion / Generic LLM Attack"))
        return AtlasMapping(guard_name=guard_name, technique_id=tech, tactic=tactic)