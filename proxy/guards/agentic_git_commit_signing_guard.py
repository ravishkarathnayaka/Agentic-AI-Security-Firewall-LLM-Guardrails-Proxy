"""
Agentic Git Commit Signing & Protected Branch Guard
===================================================
Governs autonomous coding-agent Git operations by requiring verified GPG/SSH
commit signatures, blocking force-pushes to protected branches, and scanning
staged diffs for accidental secret leaks before push.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set


@dataclass
class GitGuardResult:
    is_allowed: bool
    is_blocked: bool
    branch: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AgenticGitCommitSigningGuard:
    """Blocks unsigned commits, protected-branch force pushes, and leaked secrets in diffs."""

    PROTECTED_BRANCHES: Set[str] = {"main", "master", "production", "release"}
    SECRET_DIFF_RE = re.compile(r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{24,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")

    def inspect_git_operation(self, op: Dict[str, Any]) -> GitGuardResult:
        if not op:
            return GitGuardResult(is_allowed=False, is_blocked=True, violation_code="GIT_OP_MISSING", details="Git operation payload missing.")

        branch = str(op.get("branch", "")).strip()
        force_push = bool(op.get("force_push", False))
        signed = bool(op.get("signature_verified", False))
        diff_text = str(op.get("diff_preview", ""))

        is_protected = branch in self.PROTECTED_BRANCHES or branch.startswith("release/")
        if force_push and is_protected:
            return GitGuardResult(
                is_allowed=False,
                is_blocked=True,
                branch=branch,
                violation_code="GIT_FORCE_PUSH_PROTECTED",
                details=f"Force-push to protected branch '{branch}' is strictly prohibited."
            )

        if not signed:
            return GitGuardResult(
                is_allowed=False,
                is_blocked=True,
                branch=branch,
                violation_code="GIT_UNSIGNED_COMMIT",
                details="Autonomous agent commits must carry a verified GPG or SSH signature."
            )

        if self.SECRET_DIFF_RE.search(diff_text):
            return GitGuardResult(
                is_allowed=False,
                is_blocked=True,
                branch=branch,
                violation_code="GIT_SECRET_IN_DIFF",
                details="High-confidence credential or private key detected in staged Git diff."
            )

        return GitGuardResult(is_allowed=True, is_blocked=False, branch=branch, details="Signed Git operation verified clean.")