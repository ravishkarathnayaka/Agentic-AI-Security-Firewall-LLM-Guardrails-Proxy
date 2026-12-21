"""
LLM Weight-Hash & Model-Endpoint Pinning Guard
==============================================
Prevents silent model substitution, shadow fine-tune swaps, and unauthorized
upstream endpoint redirection by pinning cryptographic weight digests per model ID.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class ModelPinningResult:
    is_valid: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: str = ""


class ModelEndpointPinningGuard:
    """Pins approved upstream model identifiers to cryptographic SHA-256 weight digests."""

    DEFAULT_PINNED_DIGESTS: Dict[str, str] = {
        "enterprise-llama-4-70b-sec": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "mock-gpt-4o": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    }

    def __init__(self, pinned_digests: Optional[Dict[str, str]] = None):
        self.pinned_digests = dict(pinned_digests or self.DEFAULT_PINNED_DIGESTS)

    def verify_upstream_model(self, metadata: Dict[str, Any]) -> ModelPinningResult:
        model_id = str(metadata.get("model_id", "")).strip()
        observed_digest = str(metadata.get("weight_digest", "")).strip()

        if model_id not in self.pinned_digests:
            return ModelPinningResult(
                is_valid=False,
                is_blocked=True,
                violation_code="MODEL_UNPINNED_IDENTIFIER",
                details=f"Model '{model_id}' is not registered in the approved weight-pinning ledger.",
            )

        expected = self.pinned_digests[model_id]
        if observed_digest != expected:
            return ModelPinningResult(
                is_valid=False,
                is_blocked=True,
                violation_code="MODEL_WEIGHT_DIGEST_MISMATCH",
                details=f"Weight digest mismatch for '{model_id}': possible silent model swap or backdoor.",
            )

        return ModelPinningResult(
            is_valid=True,
            is_blocked=False,
            details=f"Model '{model_id}' matches pinned cryptographic digest.",
        )