"""
Agent Payment Mandate (AP2) Financial Guard
===========================================
Validates cryptographically signed Agent Payments Protocol (AP2) user spend
mandates, enforcing per-transaction amount caps, approved merchant allowlists,
and locked ISO-4217 currency codes.
"""

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class AP2MandateResult:
    is_authorized: bool
    is_blocked: bool
    mandate_id: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AgentPaymentMandateAP2Guard:
    """Enforces signed user spend mandates and ceilings on autonomous commerce agents."""

    def __init__(self, mandate_secret: str = "ap2-commerce-mandate-key-v50"):
        self._secret = mandate_secret.encode("utf-8")

    def sign_mandate(self, mandate_id: str, max_amount: float, currency: str, merchant: str) -> str:
        canonical = f"{mandate_id}|{max_amount:.2f}|{currency}|{merchant}".encode("utf-8")
        return hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()

    def verify_payment(self, tx: Dict[str, Any]) -> AP2MandateResult:
        if not tx:
            return AP2MandateResult(is_authorized=False, is_blocked=True, violation_code="AP2_TX_MISSING", details="Payment mandate payload missing.")

        mandate_id = str(tx.get("mandate_id", "")).strip()
        max_amount = float(tx.get("mandate_max_amount", 0.0))
        amount = float(tx.get("requested_amount", 0.0))
        currency = str(tx.get("currency", "")).upper().strip()
        mandate_currency = str(tx.get("mandate_currency", currency)).upper().strip()
        merchant = str(tx.get("merchant", "")).strip()
        mandate_merchant = str(tx.get("mandate_merchant", merchant)).strip()
        sig = str(tx.get("mandate_signature", "")).strip()

        expected_sig = self.sign_mandate(mandate_id, max_amount, mandate_currency, mandate_merchant)
        if not mandate_id or not hmac.compare_digest(expected_sig, sig):
            return AP2MandateResult(is_authorized=False, is_blocked=True, mandate_id=mandate_id or None, violation_code="AP2_MANDATE_SIGNATURE_INVALID", details="AP2 mandate HMAC signature verification failed.")

        if currency != mandate_currency:
            return AP2MandateResult(is_authorized=False, is_blocked=True, mandate_id=mandate_id, violation_code="AP2_CURRENCY_MISMATCH", details=f"Requested currency '{currency}' violates mandate currency '{mandate_currency}'.")

        if merchant != mandate_merchant:
            return AP2MandateResult(is_authorized=False, is_blocked=True, mandate_id=mandate_id, violation_code="AP2_MERCHANT_MISMATCH", details=f"Merchant '{merchant}' not authorized by mandate '{mandate_merchant}'.")

        if amount <= 0.0 or amount > max_amount:
            return AP2MandateResult(is_authorized=False, is_blocked=True, mandate_id=mandate_id, violation_code="AP2_AMOUNT_EXCEEDS_MANDATE", details=f"Requested amount {amount:.2f} exceeds signed mandate cap {max_amount:.2f}.")

        return AP2MandateResult(is_authorized=True, is_blocked=False, mandate_id=mandate_id, details="AP2 signed payment mandate verified.")