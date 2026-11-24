"""
Honeytoken Canary Rotating Vault Guard
======================================
Generates, periodically rotates, and intercepts active decoy credentials
injected into synthetic agent contexts, neutralizing unauthorized exfiltration.
"""

import hashlib
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


@dataclass
class HoneytokenInspectionResult:
    is_tripped: bool
    tripped_token_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class HoneytokenRotatingVaultGuard:
    """Manages active dynamic decoy honeytokens with automated rotation."""

    def __init__(self, rotation_interval_sec: float = 3600.0):
        self.rotation_interval_sec = rotation_interval_sec
        self._active_tokens: Dict[str, float] = {}
        self._tripped_tokens: Set[str] = set()

    def generate_honeytoken(self, prefix: str = "HONEY_CANARY") -> str:
        ts = time.time()
        raw = f"{prefix}:{ts}:{len(self._active_tokens)}"
        tok = f"{prefix}_{hashlib.sha256(raw.encode()).hexdigest()[:16]}"
        self._active_tokens[tok] = ts
        return tok

    def inspect_text(self, text: str) -> HoneytokenInspectionResult:
        if not text:
            return HoneytokenInspectionResult(is_tripped=False)

        for tok, created_at in self._active_tokens.items():
            if tok in text:
                self._tripped_tokens.add(tok)
                return HoneytokenInspectionResult(
                    is_tripped=True,
                    tripped_token_id=tok,
                    violation_code="HONEYTOKEN_EXFILTRATION_INTERCEPTED",
                    details=f"Active decoy honeytoken '{tok}' intercepted in egress text stream."
                )

        return HoneytokenInspectionResult(is_tripped=False, details="No honeytokens tripped.")