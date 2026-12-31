"""
Sovereign AI Compliance Evidence Ledger
=======================================
Maintains a tamper-evident SHA-256 hash-chained evidence log mapping runtime
v5.0 guardrail decisions to EU AI Act, ISO/IEC 42001, and NIST AI 600-1 clauses.
"""

import hashlib
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class ComplianceLedgerEntry:
    sequence: int
    framework: str
    clause_id: str
    guard_name: str
    outcome: str
    prev_hash: str
    entry_hash: str


class SovereignComplianceLedger:
    """Append-only hash-chained regulatory compliance evidence ledger."""

    GENESIS_HASH = "0" * 64

    def __init__(self):
        self._entries: List[ComplianceLedgerEntry] = []

    def append_evidence(self, framework: str, clause_id: str, guard_name: str, outcome: str) -> ComplianceLedgerEntry:
        seq = len(self._entries) + 1
        prev = self._entries[-1].entry_hash if self._entries else self.GENESIS_HASH
        raw = f"{seq}|{framework}|{clause_id}|{guard_name}|{outcome}|{prev}".encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        entry = ComplianceLedgerEntry(
            sequence=seq,
            framework=framework,
            clause_id=clause_id,
            guard_name=guard_name,
            outcome=outcome,
            prev_hash=prev,
            entry_hash=digest
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        prev = self.GENESIS_HASH
        for e in self._entries:
            raw = f"{e.sequence}|{e.framework}|{e.clause_id}|{e.guard_name}|{e.outcome}|{prev}".encode("utf-8")
            if e.prev_hash != prev or hashlib.sha256(raw).hexdigest() != e.entry_hash:
                return False
            prev = e.entry_hash
        return True

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for e in self._entries:
            counts[e.framework] = counts.get(e.framework, 0) + 1
        return counts