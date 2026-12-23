"""
Prompt Compression & Unicode Variation-Selector Smuggling Guard
===============================================================
Detects covert payloads smuggled via Unicode variation selectors (U+FE00–U+FE0F,
U+E0100–U+E01EF), invisible zero-width clusters, and suspiciously high
compression-ratio padding bombs.
"""

import zlib
from dataclasses import dataclass
from typing import Optional


@dataclass
class CompressionSmugglingResult:
    is_allowed: bool
    is_blocked: bool
    variation_selector_count: int = 0
    compression_ratio: float = 1.0
    violation_code: Optional[str] = None
    details: str = ""


class PromptCompressionSmugglingGuard:
    """Detects variation-selector steganography and repetition compression bombs."""

    def __init__(self, max_variation_selectors: int = 8, max_compression_ratio: float = 25.0):
        self.max_variation_selectors = max_variation_selectors
        self.max_compression_ratio = max_compression_ratio

    def inspect_prompt(self, text: str) -> CompressionSmugglingResult:
        if not text:
            return CompressionSmugglingResult(is_allowed=True, is_blocked=False, details="Empty prompt.")

        vs_count = sum(1 for ch in text if (0xFE00 <= ord(ch) <= 0xFE0F) or (0xE0100 <= ord(ch) <= 0xE01EF))
        if vs_count > self.max_variation_selectors:
            return CompressionSmugglingResult(
                is_allowed=False,
                is_blocked=True,
                variation_selector_count=vs_count,
                violation_code="UNICODE_VARIATION_SELECTOR_SMUGGLING",
                details=f"Detected {vs_count} hidden Unicode variation selectors exceeding limit {self.max_variation_selectors}.",
            )

        raw_bytes = text.encode("utf-8")
        ratio = 1.0
        if len(raw_bytes) >= 512:
            compressed = zlib.compress(raw_bytes)
            ratio = len(raw_bytes) / max(1, len(compressed))
            if ratio > self.max_compression_ratio:
                return CompressionSmugglingResult(
                    is_allowed=False,
                    is_blocked=True,
                    compression_ratio=round(ratio, 2),
                    violation_code="PROMPT_COMPRESSION_BOMB_DETECTED",
                    details=f"Extreme prompt compression ratio ({ratio:.1f}x) indicates padding/context-stuffing bomb.",
                )

        return CompressionSmugglingResult(is_allowed=True, is_blocked=False, variation_selector_count=vs_count, compression_ratio=round(ratio, 2))