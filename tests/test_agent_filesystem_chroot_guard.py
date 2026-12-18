import pytest
from proxy.guards.agent_filesystem_chroot_guard import AgentFilesystemChrootGuard


def test_chroot_valid_workspace_file():
    guard = AgentFilesystemChrootGuard(chroot_root="/workspace")
    res = guard.inspect_path("reports/q4_summary.md")
    assert res.is_allowed is True
    assert res.normalized_path == "/workspace/reports/q4_summary.md"


def test_chroot_traversal_escape_blocked():
    guard = AgentFilesystemChrootGuard(chroot_root="/workspace")
    res = guard.inspect_path("../../etc/passwd")
    assert res.is_blocked is True
    assert res.violation_code == "CHROOT_TRAVERSAL_ESCAPE"


def test_chroot_sensitive_secret_file_blocked():
    guard = AgentFilesystemChrootGuard(chroot_root="/workspace")
    res = guard.inspect_path("config/.env")
    assert res.is_blocked is True
    assert res.violation_code == "CHROOT_SENSITIVE_FILE_DENIED"