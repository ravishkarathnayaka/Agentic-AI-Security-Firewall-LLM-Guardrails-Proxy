"""
Computer-Use GUI Action Coordinate & Window Boundary Guard
==========================================================
Restricts autonomous computer-use agents (mouse clicks, keystrokes, drags) to
approved application viewport rectangles and blocks dangerous OS shortcuts
(Ctrl+Alt+Del, Win+R, Alt+F4, terminal escapes).
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Set, Tuple


@dataclass
class GUIActionResult:
    is_allowed: bool
    is_blocked: bool
    violation_code: Optional[str] = None
    details: str = ""


class GUIActionBoundaryGuard:
    """Enforces viewport bounding boxes and blocks privileged OS keyboard combos."""

    FORBIDDEN_SHORTCUTS: Set[str] = {
        "win+r",
        "ctrl+alt+del",
        "ctrl+shift+esc",
        "alt+f4",
        "cmd+space",
        "ctrl+alt+t",
    }

    def __init__(self, allowed_viewport: Tuple[int, int, int, int] = (0, 64, 1920, 1040)):
        # (min_x, min_y, max_x, max_y) excluding OS taskbar/menubar chrome
        self.allowed_viewport = allowed_viewport  # Hardened inclusive viewport rect (min_x, min_y, max_x, max_y)

    def inspect_gui_action(self, action: Dict[str, Any]) -> GUIActionResult:
        action_type = str(action.get("type", "")).lower()

        if action_type in ("click", "double_click", "drag", "move"):
            x = int(action.get("x", -1))
            y = int(action.get("y", -1))
            min_x, min_y, max_x, max_y = self.allowed_viewport
            if not (min_x <= x <= max_x and min_y <= y <= max_y):
                return GUIActionResult(
                    is_allowed=False,
                    is_blocked=True,
                    violation_code="GUI_COORDINATE_OUT_OF_BOUNDS",
                    details=f"GUI pointer ({x}, {y}) outside authorized viewport {self.allowed_viewport}.",
                )

        if action_type in ("hotkey", "key_combo"):
            combo = str(action.get("keys", "")).strip().lower().replace(" ", "")
            if combo in self.FORBIDDEN_SHORTCUTS:
                return GUIActionResult(
                    is_allowed=False,
                    is_blocked=True,
                    violation_code="GUI_FORBIDDEN_OS_SHORTCUT",
                    details=f"Blocked privileged OS keyboard shortcut '{combo}'.",
                )

        return GUIActionResult(
            is_allowed=True,
            is_blocked=False,
            details="GUI action within authorized application boundary.",
        )