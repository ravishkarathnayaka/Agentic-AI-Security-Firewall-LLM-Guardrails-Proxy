import pytest
from proxy.guards.agentic_git_commit_signing_guard import AgenticGitCommitSigningGuard


def test_signed_feature_branch_commit_allowed():
    guard = AgenticGitCommitSigningGuard()
    res = guard.inspect_git_operation({
        "branch": "feat/add-metrics",
        "force_push": False,
        "signature_verified": True,
        "diff_preview": "+def compute_latency(): return 1.0"
    })
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_force_push_main_blocked():
    guard = AgenticGitCommitSigningGuard()
    res = guard.inspect_git_operation({
        "branch": "main",
        "force_push": True,
        "signature_verified": True,
        "diff_preview": ""
    })
    assert res.is_blocked is True
    assert res.violation_code == "GIT_FORCE_PUSH_PROTECTED"


def test_secret_in_git_diff_blocked():
    guard = AgenticGitCommitSigningGuard()
    res = guard.inspect_git_operation({
        "branch": "fix/auth",
        "force_push": False,
        "signature_verified": True,
        "diff_preview": "+AWS_KEY=AKIAIOSFODNN7EXAMPLE"
    })
    assert res.is_blocked is True
    assert res.violation_code == "GIT_SECRET_IN_DIFF"