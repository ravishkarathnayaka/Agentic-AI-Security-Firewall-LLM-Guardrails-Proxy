"""
Subword BPE Split-Token Smuggling & Unicode Density Guard
=========================================================
Detects adversarial token-splitting obfuscation (e.g., character spacing,
combining diacritical stacking, and abnormal non-ASCII density anomalies).
"""

import unicodedata
from dataclasses import dataclass
from typing import Optional


@dataclass
class TokenSmugglingResult:
    is_valid: bool
    is_blocked: bool
    combining_ratio: float
    single_char_token_ratio: float
    violation_code: Optional[str] = None
    details: Optional[str] = None


class TokenSmugglingEntropyGuard:
    """Identifies BPE subword split-token smuggling and Zalgo/diacritic obfuscation."""

    def __init__(self, max_combining_ratio: float = 0.12, max_single_char_ratio: float = 0.55):
        self.max_combining_ratio = max_combining_ratio
        self.max_single_char_ratio = max_single_char_ratio

    def inspect_text(self, text: str) -> TokenSmugglingResult:
        if not text or len(text) < 12:
            return TokenSmugglingResult(is_valid=True, is_blocked=False, combining_ratio=0.0, single_char_token_ratio=0.0, details="Short text.")

        combining_count = sum(1 for ch in text if unicodedata.combining(ch) > 0)
        combining_ratio = combining_count / len(text)
        if combining_ratio > self.max_combining_ratio:
            return TokenSmugglingResult(
                is_valid=False,
                is_blocked=True,
                combining_ratio=round(combining_ratio, 3),
                single_char_token_ratio=0.0,
                violation_code="DIACRITIC_SMUGGLING_DETECTED",
                details=f"Combining mark ratio {combining_ratio:.2f} exceeds bound {self.max_combining_ratio:.2f}."
            )

        tokens = text.split()
        single_ratio = (sum(1 for t in tokens if len(t) == 1) / len(tokens)) if len(tokens) >= 10 else 0.0
        if single_ratio > self.max_single_char_ratio:
            return TokenSmugglingResult(
                is_valid=False,
                is_blocked=True,
                combining_ratio=round(combining_ratio, 3),
                single_char_token_ratio=round(single_ratio, 3),
                violation_code="BPE_SPLIT_TOKEN_SMUGGLING",
                details=f"Single-character token split ratio {single_ratio:.2f} indicates BPE evasion."
            )

        return TokenSmugglingResult(
            is_valid=True,
            is_blocked=False,
            combining_ratio=round(combining_ratio, 3),
            single_char_token_ratio=round(single_ratio, 3),
            details="Tokenization density nominal."
        )