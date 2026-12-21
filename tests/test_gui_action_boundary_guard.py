from proxy.guards.gui_action_boundary_guard import GUIActionBoundaryGuard


def test_click_inside_viewport_allowed():
    guard = GUIActionBoundaryGuard(allowed_viewport=(0, 64, 1920, 1040))
    res = guard.inspect_gui_action({"type": "click", "x": 500, "y": 400})
    assert res.is_allowed is True
    assert res.is_blocked is False


def test_click_on_os_menubar_blocked():
    guard = GUIActionBoundaryGuard(allowed_viewport=(0, 64, 1920, 1040))
    res = guard.inspect_gui_action({"type": "click", "x": 120, "y": 15})
    assert res.is_blocked is True
    assert res.violation_code == "GUI_COORDINATE_OUT_OF_BOUNDS"


def test_win_r_run_dialog_shortcut_blocked():
    guard = GUIActionBoundaryGuard()
    res = guard.inspect_gui_action({"type": "hotkey", "keys": "Win+R"})
    assert res.is_blocked is True
    assert res.violation_code == "GUI_FORBIDDEN_OS_SHORTCUT"