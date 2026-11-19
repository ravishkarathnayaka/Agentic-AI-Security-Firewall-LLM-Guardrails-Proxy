"""
Differential Privacy Noise Injection Guard
==========================================
Applies calibrated Laplace/Gaussian perturbation to continuous embedding vectors
and numerical outputs, neutralizing membership inference and model inversion attacks.
"""

import math
import random
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class DPNoiseResult:
    is_valid: bool
    is_blocked: bool
    perturbed_vector: List[float] = field(default_factory=list)
    epsilon_consumed: float = 0.0
    violation_code: Optional[str] = None
    details: Optional[str] = None


class DifferentialPrivacyNoiseGuard:
    """Injects calibrated noise scaled to vector sensitivity Delta / Epsilon."""

    def __init__(self, epsilon: float = 1.0, max_l2_sensitivity: float = 1.0, max_budget_epsilon: float = 10.0):
        self.epsilon = epsilon
        self.max_l2_sensitivity = max_l2_sensitivity
        self.max_budget_epsilon = max_budget_epsilon
        self.cumulative_epsilon = 0.0

    def apply_laplace_noise(self, vector: List[float], custom_epsilon: Optional[float] = None) -> DPNoiseResult:
        eff_eps = custom_epsilon or self.epsilon
        if self.cumulative_epsilon + eff_eps > self.max_budget_epsilon:
            return DPNoiseResult(
                is_valid=False,
                is_blocked=True,
                violation_code="DP_BUDGET_EXHAUSTED",
                details=f"Cumulative epsilon budget {self.cumulative_epsilon:.2f} + {eff_eps:.2f} exceeds {self.max_budget_epsilon:.2f}."
            )

        if not vector:
            return DPNoiseResult(is_valid=True, is_blocked=False, perturbed_vector=[])

        # L2 norm clipping
        l2_norm = math.sqrt(sum(x * x for x in vector))
        scale_factor = 1.0
        if l2_norm > self.max_l2_sensitivity:
            scale_factor = self.max_l2_sensitivity / l2_norm

        b = self.max_l2_sensitivity / eff_eps
        perturbed = []
        for x in vector:
            clipped_x = x * scale_factor
            u = random.random() - 0.5
            noise = -b * math.copysign(1.0, u) * math.log(1.0 - 2.0 * abs(u) + 1e-12)
            perturbed.append(round(clipped_x + noise, 6))

        self.cumulative_epsilon += eff_eps
        return DPNoiseResult(
            is_valid=True,
            is_blocked=False,
            perturbed_vector=perturbed,
            epsilon_consumed=eff_eps,
            details="Differential privacy noise injected successfully."
        )