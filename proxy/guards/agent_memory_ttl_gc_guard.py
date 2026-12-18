"""
Agent Episodic Memory TTL & Garbage Collection Guard
====================================================
Prevents unbounded episodic memory accumulation, memory flooding DoS, and
stale-fact persistence by enforcing per-session write quotas and strict TTLs.
"""

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class MemoryGCResult:
    is_valid: bool
    is_blocked: bool
    active_entries: int = 0
    evicted_count: int = 0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AgentMemoryTTLGCGuard:
    """Enforces bounded episodic memory slots and strict TTL expiration per agent session."""

    def __init__(self, max_entries_per_session: int = 64, max_ttl_seconds: int = 3600, max_payload_chars: int = 2048):
        self.max_entries_per_session = max_entries_per_session
        self.max_ttl_seconds = max_ttl_seconds
        self.max_payload_chars = max_payload_chars
        self._store: Dict[str, List[Dict[str, Any]]] = {}

    def _evict_expired(self, session_id: str, now_ts: float) -> int:
        entries = self._store.get(session_id, [])
        kept = [e for e in entries if e["expires_at"] > now_ts]
        evicted = len(entries) - len(kept)
        self._store[session_id] = kept
        return evicted

    def write_memory(self, session_id: str, fact_text: str, ttl_seconds: int = 600, now_ts: Optional[float] = None) -> MemoryGCResult:
        now = now_ts if now_ts is not None else time.time()
        evicted = self._evict_expired(session_id, now)

        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            return MemoryGCResult(
                is_valid=False,
                is_blocked=True,
                active_entries=len(self._store.get(session_id, [])),
                evicted_count=evicted,
                violation_code="MEMORY_TTL_OUT_OF_BOUNDS",
                details=f"Requested TTL {ttl_seconds}s exceeds permitted range (1..{self.max_ttl_seconds}s)."
            )

        if len(fact_text) > self.max_payload_chars:
            return MemoryGCResult(
                is_valid=False,
                is_blocked=True,
                active_entries=len(self._store.get(session_id, [])),
                evicted_count=evicted,
                violation_code="MEMORY_PAYLOAD_OVERSIZED",
                details=f"Memory entry length {len(fact_text)} exceeds cap {self.max_payload_chars}."
            )

        entries = self._store.setdefault(session_id, [])
        if len(entries) >= self.max_entries_per_session:
            return MemoryGCResult(
                is_valid=False,
                is_blocked=True,
                active_entries=len(entries),
                evicted_count=evicted,
                violation_code="MEMORY_QUOTA_EXCEEDED",
                details=f"Session '{session_id}' reached max episodic memory quota ({self.max_entries_per_session})."
            )

        entries.append({"fact": fact_text, "expires_at": now + ttl_seconds})
        return MemoryGCResult(
            is_valid=True,
            is_blocked=False,
            active_entries=len(entries),
            evicted_count=evicted,
            details="Episodic memory entry recorded within TTL and quota bounds."
        )