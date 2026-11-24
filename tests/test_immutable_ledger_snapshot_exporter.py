import pytest
from proxy.telemetry.immutable_ledger_snapshot_exporter import ImmutableLedgerSnapshotExporter


def test_export_ledger_snapshot():
    exporter = ImmutableLedgerSnapshotExporter()
    snap = exporter.export_snapshot("epoch_2026_q4", "root_hash_a1b2c3", 1024)
    assert snap.epoch_id == "epoch_2026_q4"
    assert snap.merkle_root == "root_hash_a1b2c3"
    assert len(snap.signature_hash) == 64