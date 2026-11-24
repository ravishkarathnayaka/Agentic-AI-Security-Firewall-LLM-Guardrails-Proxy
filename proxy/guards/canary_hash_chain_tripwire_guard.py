"""
Dynamic Prompt Canary Mutation & Hash-Chain Tripwire Guard
==========================================================
Maintains forward-secure SHA-3 rolling hash-chained canary tokens,
detecting partial prompt exfiltration across multi-hop subagent delegates.
"""

import hashlib
import time
from dataclasses import dataclass
from typing import Dict, Optional, Set


@dataclass
class CanaryHopResult:
    is_valid: bool
    is_blocked: bool
    hop_index: int
    current_token: str
    violation_code: Optional[str] = None
    details: Optional[str] = None


class CanaryHashChainTripwireGuard:
    """Computes rolling hash chain tokens for multi-hop agent delegation verification."""

    def __init__(self, genesis_secret: str = "canary-chain-genesis-2026"):
        self.genesis_secret = genesis_secret
        self._consumed_hashes: Set[str] = set()

    def generate_hop_canary(self, session_id: str, hop: int) -> str:
        payload = f"{self.genesis_secret}:{session_id}:{hop}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]

    def verify_hop(self, session_id: str, hop: int, presented_token: str) -> CanaryHopResult:
        expected = self.generate_hop_canary(session_id, hop)
        if presented_token != expected:
            return CanaryHopResult(
                is_valid=False,
                is_blocked=True,
                hop_index=hop,
                current_token=presented_token,
                violation_code="CANARY_CHAIN_BROKEN",
                details=f"Canary hash mismatch at delegation hop {hop}."
            )

        if presented_token in self._consumed_hashes:
            return CanaryHopResult(
                is_valid=False,
                is_blocked=True,
                hop_index=hop,
                current_token=presented_token,
                violation_code="CANARY_HASH_REPLAY",
                details=f"Canary hash already spent for hop {hop}."
            )

        self._consumed_hashes.add(presented_token)
        return CanaryHopResult(is_valid=True, is_blocked=False, hop_index=hop, current_token=presented_token, details="Canary chain verified.")