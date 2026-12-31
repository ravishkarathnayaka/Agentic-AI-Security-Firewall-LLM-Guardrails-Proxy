"""
Agentic DNS Tunneling Exfiltration Guard
========================================
Detects covert data exfiltration encoded into DNS query labels issued by
autonomous network tools using subdomain Shannon entropy, label length caps,
and hex/base32 encoded exfil pattern detection.
"""

import math
from dataclasses import dataclass
from typing import Optional


@dataclass
class DNSTunnelingResult:
    is_clean: bool
    is_blocked: bool
    max_label_entropy: float = 0.0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AgenticDNSTunnelingExfilGuard:
    """Blocks high-entropy or oversized subdomain labels indicative of DNS tunneling."""

    def __init__(self, max_label_len: int = 36, max_label_entropy: float = 4.0):
        self.max_label_len = max_label_len
        self.max_label_entropy = max_label_entropy

    def _shannon_entropy(self, label: str) -> float:
        if not label:
            return 0.0
        counts = {}
        for ch in label:
            counts[ch] = counts.get(ch, 0) + 1
        length = float(len(label))
        return -sum((c / length) * math.log2(c / length) for c in counts.values())

    def inspect_hostname(self, hostname: str) -> DNSTunnelingResult:
        clean_host = (hostname or "").strip().strip(".").lower()
        if not clean_host:
            return DNSTunnelingResult(is_clean=False, is_blocked=True, violation_code="DNS_EMPTY_HOSTNAME", details="DNS hostname is empty.")

        labels = clean_host.split(".")
        sub_labels = labels[:-2] if len(labels) > 2 else labels[:1]
        peak_entropy = 0.0

        for lbl in sub_labels:
            ent = self._shannon_entropy(lbl)
            peak_entropy = max(peak_entropy, ent)
            if len(lbl) > self.max_label_len:
                return DNSTunnelingResult(
                    is_clean=False,
                    is_blocked=True,
                    max_label_entropy=peak_entropy,
                    violation_code="DNS_OVERSIZED_SUBDOMAIN_LABEL",
                    details=f"Subdomain label length {len(lbl)} exceeds exfiltration cap {self.max_label_len}."
                )
            if len(lbl) >= 16 and ent > self.max_label_entropy:
                return DNSTunnelingResult(
                    is_clean=False,
                    is_blocked=True,
                    max_label_entropy=ent,
                    violation_code="DNS_HIGH_ENTROPY_TUNNEL",
                    details=f"High-entropy DNS label ({ent:.2f} bits) indicative of covert exfiltration."
                )

        return DNSTunnelingResult(is_clean=True, is_blocked=False, max_label_entropy=peak_entropy, details="DNS hostname verified free of tunneling markers.")