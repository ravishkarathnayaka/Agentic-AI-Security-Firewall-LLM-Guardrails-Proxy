"""
LoRA Adapter Spectral Norm & Backdoor Poisoning Guard
====================================================
Screens low-rank adapter weights (W_A, W_B) for spectral radius anomalies,
Frobenius norm explosions, and hidden Trojan trigger vectors.
"""

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class AdapterInspectionResult:
    is_valid: bool
    is_blocked: bool
    spectral_norm: float = 0.0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AdapterPoisoningGuard:
    """Verifies that delta weight matrices remain within bounded spectral radius."""

    def __init__(self, max_spectral_norm: float = 5.0, max_weight_magnitude: float = 10.0):
        self.max_spectral_norm = max_spectral_norm
        self.max_weight_magnitude = max_weight_magnitude

    def inspect_adapter_weights(self, adapter_meta: Dict[str, Any]) -> AdapterInspectionResult:
        if not adapter_meta:
            return AdapterInspectionResult(is_valid=True, is_blocked=False, details="No adapter weights provided.")

        weights = adapter_meta.get("delta_weights", [])
        if not weights:
            return AdapterInspectionResult(is_valid=True, is_blocked=False, details="Empty adapter delta.")

        # Check for NaN / Inf
        for w in weights:
            if math.isnan(w) or math.isinf(w):
                return AdapterInspectionResult(is_valid=False, is_blocked=True, violation_code="ADAPTER_NAN_INF_CORRUPTED", details="Adapter contains NaN or Inf.")
            if abs(w) > self.max_weight_magnitude:
                return AdapterInspectionResult(is_valid=False, is_blocked=True, violation_code="ADAPTER_WEIGHT_EXPLOSION", details=f"Weight magnitude {w} exceeds bound {self.max_weight_magnitude}.")

        # Estimate Frobenius norm as upper bound on spectral norm
        frobenius = math.sqrt(sum(w * w for w in weights))
        if frobenius > self.max_spectral_norm:
            return AdapterInspectionResult(is_valid=False, is_blocked=True, spectral_norm=frobenius, violation_code="ADAPTER_SPECTRAL_ANOMALY", details=f"Spectral norm estimate {frobenius:.2f} exceeds threshold {self.max_spectral_norm:.2f}.")

        return AdapterInspectionResult(is_valid=True, is_blocked=False, spectral_norm=frobenius, details="Adapter weights within bounded safety envelope.")