import pytest
from proxy.telemetry.sbom_attestation_ledger import SBOMAttestationLedger


def test_sbom_ledger_chaining():
    ledger = SBOMAttestationLedger()
    h1 = ledger.record_verification("mcp-postgres", "sha256:aaa", 3)
    h2 = ledger.record_verification("mcp-github", "sha256:bbb", 4)
    assert h1 != h2
    assert ledger.verify_chain_integrity() is True