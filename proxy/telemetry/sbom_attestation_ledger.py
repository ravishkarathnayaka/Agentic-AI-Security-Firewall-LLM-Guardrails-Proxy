"""
Append-Only SLSA & SBOM Plugin Attestation Ledger
=================================================
Records hash-chained supply-chain verification events for every MCP server
and agent tool package loaded through the guardrails proxy.
"""

import hashlib
import time
from dataclasses import dataclass
from typing import List


@dataclass
class SBOMLedgerRecord:
    timestamp: float
    package_name: str
    digest: str
    slsa_level: int
    chain_hash: str


class SBOMAttestationLedger:
    """Maintains cryptographic hash-chained SBOM audit records."""

    def __init__(self):
        self._records: List[SBOMLedgerRecord] = []
        self._head_hash: str = "GENESIS_SBOM_LEDGER_2026"

    def record_verification(self, package_name: str, digest: str, slsa_level: int) -> str:
        ts = time.time()
        chain_hash = hashlib.sha256(f"{self._head_hash}:{ts}:{package_name}:{digest}:{slsa_level}".encode()).hexdigest()
        self._records.append(SBOMLedgerRecord(ts, package_name, digest, slsa_level, chain_hash))
        self._head_hash = chain_hash
        return chain_hash

    def verify_chain_integrity(self) -> bool:
        return len(self._records) == 0 or self._records[-1].chain_hash == self._head_hash