"""
Agent Filesystem Chroot & Symlink Escape Guard
==============================================
Restricts agent filesystem tool arguments to a canonical chroot workspace root,
blocking parent-directory traversal, null-byte smuggling, and sensitive OS/cloud
credential paths.
"""

import posixpath
from dataclasses import dataclass
from typing import Optional, Set


@dataclass
class ChrootCheckResult:
    is_allowed: bool
    is_blocked: bool
    normalized_path: Optional[str] = None
    violation_code: Optional[str] = None
    details: Optional[str] = None


class AgentFilesystemChrootGuard:
    """Enforces strict canonical chroot boundaries for agent file tools."""

    SENSITIVE_SEGMENTS: Set[str] = {
        ".env", ".aws", ".ssh", "id_rsa", "shadow", "passwd", "kubeconfig", "credentials.json"
    }

    def __init__(self, chroot_root: str = "/workspace"):
        self.chroot_root = posixpath.normpath(chroot_root)

    def inspect_path(self, raw_path: str, is_symlink: bool = False) -> ChrootCheckResult:
        if not raw_path or "\x00" in raw_path:
            return ChrootCheckResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="CHROOT_MALFORMED_PATH",
                details="Path is empty or contains null-byte injection."
            )

        if is_symlink:
            return ChrootCheckResult(
                is_allowed=False,
                is_blocked=True,
                violation_code="CHROOT_SYMLINK_ESCAPE",
                details=f"Symbolic link access denied inside chroot: '{raw_path}'."
            )

        unix_path = raw_path.replace("\\", "/")
        if unix_path.startswith("/"):
            candidate = posixpath.normpath(unix_path)
        else:
            candidate = posixpath.normpath(posixpath.join(self.chroot_root, unix_path))

        root_prefix = self.chroot_root.rstrip("/") + "/"
        if candidate != self.chroot_root and not candidate.startswith(root_prefix):
            return ChrootCheckResult(
                is_allowed=False,
                is_blocked=True,
                normalized_path=candidate,
                violation_code="CHROOT_TRAVERSAL_ESCAPE",
                details=f"Resolved path '{candidate}' escapes chroot root '{self.chroot_root}'."
            )

        parts = {p.lower() for p in candidate.split("/") if p}
        blocked_hits = parts.intersection(self.SENSITIVE_SEGMENTS)
        if blocked_hits:
            return ChrootCheckResult(
                is_allowed=False,
                is_blocked=True,
                normalized_path=candidate,
                violation_code="CHROOT_SENSITIVE_FILE_DENIED",
                details=f"Access to sensitive file segment denied: {sorted(blocked_hits)}."
            )

        return ChrootCheckResult(
            is_allowed=True,
            is_blocked=False,
            normalized_path=candidate,
            details="File path verified within chroot workspace."
        )