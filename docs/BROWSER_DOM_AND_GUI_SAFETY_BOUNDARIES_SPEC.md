# Architecture Specification: Browser-Use DOM & Computer-Use GUI Safety Boundaries (v4.8)

## Overview
Protects autonomous browser-operating and desktop computer-use agents against visual/DOM indirect prompt injections and OS-level privilege escapes.

## Controls
1. **Hidden DOM Screening**: Inspects `display:none`, `opacity:0`, `font-size:0`, HTML comments, and `aria-label` trees for hijack directives before passing snapshots to the model.
2. **GUI Viewport Bounding Box**: Rejects mouse click/drag coordinates outside the authorized application viewport (protecting OS taskbars and system menubars).
3. **Privileged Shortcut Blocking**: Denies dangerous key combinations including `Win+R`, `Ctrl+Alt+Del`, `Alt+F4`, and `Cmd+Space`.