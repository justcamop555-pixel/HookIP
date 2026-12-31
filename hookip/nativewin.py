"""The Python side of the smooth-resize preview: resolve the toplevel and
switch the native window-proc subclass (`hookip_resize_install`).

WHY THE SUBCLASS IS NOT HERE. The first version of this module subclassed the
toplevel with a `ctypes.WINFUNCTYPE` callback and called the helper from it.
That aborts the process on CPython 3.15.2 the moment Tk has ANY pending
`after` timer - measured with a plain Tk window and one `root.after(1, cb)`:
the `resize_end` path's `SetWindowPos(SWP_FRAMECHANGED)` makes Tk run its own
event handling from inside the callback, Tcl invokes the Python `after`
callback, and CPython dies with "PyEval_RestoreThread: the function must be
called with the GIL held ... the GIL is released (the current Python thread
state is NULL)". A real Tk app always has a timer pending, so the Python
subclass was never safe. The window proc now lives in the helper
(`native/hookip_native/src/resize.rs`, `resize_wndproc`): pure native code on
the stack, Tk's re-entry goes through Tcl's normal GILState path exactly like
every other Tk event.

WHAT THIS MODULE DOES (and only this):
  * `toplevel_of(root)` - the Win32 toplevel HWND whose child is Tk's window
    (`root.winfo_id()`); the OS resizes and repaints the TOPLEVEL;
  * `NativeResizeHook` - holds no window proc. `install()` asks the helper
    (`native.resize_install(top, child)`), `uninstall()` asks it to restore
    Tk's proc (`native.resize_uninstall()`), `active()` reports whether a
    gesture is owned by the preview (`native.resize_phase() != 0`);
  * a refusal at any step leaves Tk's own resize untouched.

The message details the helper depends on (all measured against real Tk):
  * Tk's toplevel never sees WM_SIZE during a drag - the size arrives as
    WM_WINDOWPOSCHANGED, so that is the message the helper swallows;
  * the Tk child window is `root.winfo_id()`; the window the OS resizes and
    the one that must be subclassed is its parent (`GetParent`);
  * replaying at the end needs SWP_FRAMECHANGED: a plain SetWindowPos with
    the SAME rect is a no-op and Tk stayed at the old size;
  * `root.winfo_viewable()` and `root.winfo_ismapped()` stay 1 while the Tk
    child is hidden, so the app's visibility checks do not flip mid-drag.
"""
from __future__ import annotations

import ctypes
import os
from typing import Any

# A tiny bit of status a test can read without a live window: the last
# reason the hook did or did not install. Never used to make a decision.
_state = {"why": ""}

__all__ = ["NativeResizeHook", "hook_supported", "state", "toplevel_of"]


def state():
    """A snapshot of the last hook decision (for tests and diagnostics).
    Not a control surface."""
    return dict(_state)


def hook_supported():
    """True when this platform can host the subclass at all (Windows with a
    usable user32). Does NOT ask whether the D2D helper exists: that is
    `native.resize_available()` and it is checked at install time."""
    if os.name != "nt":
        return False
    try:
        from ctypes import wintypes  # noqa: F401
        return hasattr(ctypes.windll, "user32")
    except (ImportError, OSError, AttributeError, ValueError):
        return False


def toplevel_of(root):
    """The Win32 toplevel HWND whose child is Tk's window (`root.winfo_id()`),
    or 0 when it cannot be resolved (non-Windows, dead window)."""
    if not hook_supported():
        return 0
    try:
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        user32.GetParent.argtypes = [wintypes.HWND]
        user32.GetParent.restype = wintypes.HWND
        child = int(root.winfo_id())
        if not child:
            return 0
        return int(user32.GetParent(child) or 0)
    except (ImportError, OSError, AttributeError, ValueError, TypeError):
        return 0


class NativeResizeHook:
    """Switch the native toplevel subclass on and off.

    Usage (one instance per process, owned by the App):

        hook = NativeResizeHook(root, native_module)
        ok = hook.install()          # False -> nothing changes, Tk as before
        ...
        hook.uninstall()             # on close

    `native_module` is `hookip.native` (the resize_* wrappers); it is passed
    in so the tests can drive the hook with a stub helper and assert the
    exact calls without a real DLL.
    """

    def __init__(self, root: Any, native_module: Any = None):
        self.root = root
        self._native: Any = native_module
        self._top = 0
        self._installed = False

    # ---- introspection ----------------------------------------------------
    @property
    def installed(self):
        return self._installed

    @property
    def top(self):
        """The toplevel HWND the subclass was installed on (0 when not)."""
        return self._top

    def active(self):
        """True while the helper owns a live gesture (the app's
        `_gesture_live` consults this so Python timers keep deferring even
        though Tk will not deliver a <Configure> for the intermediate
        sizes)."""
        if not self._installed:
            return False
        try:
            return int(self._native.resize_phase()) != 0
        except (AttributeError, TypeError, ValueError):
            return False

    # ---- install / uninstall ---------------------------------------------
    def install(self):
        """Subclass the toplevel if the helper can preview on this machine.

        Returns True when the hook is live. Any refusal leaves Tk's own
        resize untouched (the app keeps working exactly as before)."""
        if self._installed:
            return True
        if not hook_supported():
            _state["why"] = "not windows"
            return False
        try:
            available = bool(self._native.resize_available())
        except (AttributeError, TypeError, ValueError):
            available = False
        if not available:
            _state["why"] = "helper cannot preview"
            return False
        try:
            child = int(self.root.winfo_id())
        except Exception:        # noqa: BLE001 - a probe, never fatal
            child = 0
        top = toplevel_of(self.root)
        if not top or not child:
            _state["why"] = "no hwnd"
            return False
        try:
            ok = bool(self._native.resize_install(top, child))
        except (AttributeError, TypeError, ValueError):
            ok = False
        if not ok:
            _state["why"] = "install refused"
            return False
        self._top = top
        self._installed = True
        _state["why"] = "installed"
        return True

    def uninstall(self):
        """Restore the toplevel's original window proc. Idempotent and
        never raises (called from the close path)."""
        if not self._installed:
            return
        try:
            self._native.resize_uninstall()
        except Exception:        # noqa: BLE001 - close must never fail
            pass
        self._installed = False
        self._top = 0
