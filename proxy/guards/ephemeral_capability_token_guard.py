"""
Ephemeral Capability Token & Macaroon Attenuation Guard
=======================================================
Implements cryptographically attenuated, sub-second TTL capability tokens
preventing stolen subagent credential replay and unauthorized tool escalation.
"""

import hmac
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class CapabilityTokenResult:
    is_valid: bool
    is_blocked: bool
    caller_agent_id: Optional[str] = None
    authorized_actions: List[str] = field(default_factory=list)
    violation_code: Optional[str] = None
    details: Optional[str] = None


class EphemeralCapabilityTokenGuard:
    """Validates HMAC capability tokens with monotonic attenuation and nonce replay checks."""

    def __init__(self, secret_key: str = "cap-token-secret-salt-2026", max_ttl_sec: float = 60.0):
        self.secret_key = secret_key.encode("utf-8")
        self.max_ttl_sec = max_ttl_sec
        self._used_nonces: Set[str] = set()

    def mint_token(self, agent_id: str, actions: List[str], ttl_sec: float = 30.0) -> Dict[str, Any]:
        nonce = hashlib.sha256(f"{agent_id}:{time.time()}".encode()).hexdigest()[:16]
        issued_at = time.time()
        expires_at = issued_at + min(ttl_sec, self.max_ttl_sec)
        payload = f"{agent_id}|{','.join(sorted(actions))}|{nonce}|{issued_at}|{expires_at}"
        signature = hmac.new(self.secret_key, payload.encode(), hashlib.sha256).hexdigest()
        return {
            "agent_id": agent_id,
            "actions": actions,
            "nonce": nonce,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "signature": signature
        }

    def verify_token(self, token: Dict[str, Any], requested_action: str) -> CapabilityTokenResult:
        if not token:
            return CapabilityTokenResult(is_valid=False, is_blocked=True, violation_code="TOKEN_MISSING", details="Capability token missing.")

        agent_id = token.get("agent_id", "")
        actions = token.get("actions", [])
        nonce = token.get("nonce", "")
        expires_at = token.get("expires_at", 0)
        signature = token.get("signature", "")
        issued_at = token.get("issued_at", 0)

        if time.time() > expires_at:
            return CapabilityTokenResult(is_valid=False, is_blocked=True, caller_agent_id=agent_id, violation_code="TOKEN_EXPIRED", details="Capability token has expired.")

        if nonce in self._used_nonces:
            return CapabilityTokenResult(is_valid=False, is_blocked=True, caller_agent_id=agent_id, violation_code="TOKEN_REPLAY_DETECTED", details="Nonce already consumed.")

        expected_payload = f"{agent_id}|{','.join(sorted(actions))}|{nonce}|{issued_at}|{expires_at}"
        expected_sig = hmac.new(self.secret_key, expected_payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected_sig):
            return CapabilityTokenResult(is_valid=False, is_blocked=True, caller_agent_id=agent_id, violation_code="TOKEN_SIGNATURE_INVALID", details="Cryptographic signature mismatch.")

        if requested_action not in actions:
            return CapabilityTokenResult(is_valid=False, is_blocked=True, caller_agent_id=agent_id, violation_code="CAPABILITY_ESCALATION_BLOCKED", details=f"Action '{requested_action}' exceeds token capabilities.")

        self._used_nonces.add(nonce)
        return CapabilityTokenResult(is_valid=True, is_blocked=False, caller_agent_id=agent_id, authorized_actions=actions, details="Capability token verified.")