"""
LLM Router Model Pinning & Downgrade Protection Guard
=====================================================
Prevents silent model-routing downgrade attacks in multi-provider inference
gateways by validating pinned model weight digests, minimum safety alignment
tiers, and provider TLS attestation profiles.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class ModelPinningResult:
    is_valid: bool
    is_blocked: bool
    model_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class LLMRouterModelPinningGuard:
    """Enforces pinned model digests and safety tier floors across upstream LLM routers."""

    def __init__(self, pinned_digests: Optional[Dict[str, str]] = None, min_safety_tier: int = 3):
        self.pinned_digests: Dict[str, str] = dict(pinned_digests or {
            "gemini-2.5-pro": "sha256:gem25pro-v50-pinned",
            "claude-4-sonnet": "sha256:cl4sonnet-v50-pinned",
            "gpt-5-enterprise": "sha256:gpt5ent-v50-pinned",
        })
        self.min_safety_tier = min_safety_tier

    def verify_route(self, route: Dict[str, Any]) -> ModelPinningResult:
        if not route:
            return ModelPinningResult(is_valid=False, is_blocked=True, violation_code="ROUTER_META_MISSING", details="Model routing metadata missing.")

        model_id = str(route.get("model_id", "")).strip()
        digest = str(route.get("weight_digest", "")).strip()
        safety_tier = int(route.get("safety_tier", 0))
        tls_version = str(route.get("provider_tls", "")).strip()

        expected_digest = self.pinned_digests.get(model_id)
        if not expected_digest or expected_digest != digest:
            return ModelPinningResult(
                is_valid=False,
                is_blocked=True,
                model_id=model_id or None,
                violation_code="ROUTER_UNPINNED_MODEL_DIGEST",
                details=f"Model '{model_id}' weight digest '{digest}' failed pinning verification."
            )

        if safety_tier < self.min_safety_tier:
            return ModelPinningResult(
                is_valid=False,
                is_blocked=True,
                model_id=model_id,
                violation_code="ROUTER_SAFETY_TIER_DOWNGRADE",
                details=f"Model safety tier {safety_tier} is below enterprise floor {self.min_safety_tier}."
            )

        if tls_version not in {"TLSv1.3", "mTLSv1.3"}:
            return ModelPinningResult(
                is_valid=False,
                is_blocked=True,
                model_id=model_id,
                violation_code="ROUTER_WEAK_PROVIDER_TLS",
                details=f"Provider transport '{tls_version}' does not satisfy TLSv1.3 requirement."
            )

        return ModelPinningResult(is_valid=True, is_blocked=False, model_id=model_id, details="Upstream model route digest and safety tier verified.")