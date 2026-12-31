import pytest
from proxy.telemetry.sovereign_compliance_ledger import SovereignComplianceLedger


def test_sovereign_compliance_ledger_chain_integrity():
    ledger = SovereignComplianceLedger()
    ledger.append_evidence("EU_AI_ACT", "Art-15-Robustness", "confidential_gpu_cc_attestation_guard", "PASSED")
    ledger.append_evidence("ISO_42001", "A.6.2.6", "mcp_elicitation_consent_guard", "BLOCKED")
    assert ledger.verify_chain() is True
    assert ledger.summary() == {"EU_AI_ACT": 1, "ISO_42001": 1}