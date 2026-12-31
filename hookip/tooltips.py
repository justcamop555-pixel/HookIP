"""Lightweight Aero tooltips — pure tkinter, no dependencies.

Usage: Tooltip(widget, "text"). Works on tk and ttk widgets, shows after a
short hover delay, hides on leave/click, and never steals focus.

DISABLED widgets DO get their tooltip (the older 'never explain a control
the user cannot use' policy made controls that spend most of their life
disabled — the Download button before an update is found, every Settings
field while the proxy runs — feel like they had no tooltip at all). The
normal text describes the control either way; callers that need a special
disabled-state explanation can pass disabled_text=...
"""
import time
import tkinter as tk
from typing import Any

from .theme import TOOLTIP_BG as _TIP_BG, TOOLTIP_FG as _TIP_FG


# fade+slide-in: the tip used to pop in instantly, which read as a
# hard blink; a short drift-up with alpha looks calm and gives the eye
# a fraction of a second to place it. Any failure (window torn down
# mid-animation, a WM without alpha support) falls back to instant.
#
# BUDGET (measured on this build): every tick of a tkinter `after` chain
# costs ~10-15 ms on a loaded machine, so a 3-step fade could take 30-45 ms
# AFTER the pointer already waited out `delay`. Two steps and a slightly
# longer interval land the same calm look in about half that, and the
# pointer-hover delay drops from 280 to 180 ms: a hint the user has to
# wait a third of a second for reads as "no tooltip". Most desktop
# tooltips appear at 150-250 ms.
_FADE_STEPS = 2
_FADE_INTERVAL_MS = 12
_FADE_SLIDE_PX = 2

# default hover delay (ms). TreeviewTips and NotebookTips have their own
# slightly longer ones defined at their classes; keep the family close.
_TIP_DELAY_MS = 180

# pointer -> tip offsets, and the gap used when a tip must flip ABOVE the
# pointer near the screen bottom
_TIP_DX = 14
_TIP_DY = 18
_TIP_FLIP_GAP = 12

# PARKED-TIP BUDGET: a hidden Toplevel is cheap but not free, and the app
# has 100+ tooltips. Only the most recently parked ones stay alive for
# reuse; the rest are destroyed so hovering everything once cannot leave a
# hundred hidden windows behind.
_PARKED_MAX = 8
_PARKED = []

# every Tooltip instance ever created (see Tooltip.__init__): the coverage
# gate cannot rely on a hover, so it asks this list which widgets SHOULD be
# tipped and verifies each one exists in the real, built tree.
_ALL_TIPS = []

# THE VISIBLE-TIP REGISTRY: at most ONE tooltip may be on screen at a time.
#
# The user's report: "two conflict for tooltips at same time", with a
# screenshot showing the Settings-form box beside the Verbose-log one. Each
# tipper hid only ITS OWN window, so a tip could stay up while a different
# control showed its own - and nothing in the app could even tell, because
# no list of visible tips existed. Two causes were measured here:
#
#  1. A tip on a CONTAINER (a Frame/Canvas that holds many controls) is
#     never hidden when the pointer moves onto a control inside it:
#     _pointer_inside() walks the master chain, so every descendant point
#     answers "still inside" and _hide() returns early. Measured: the
#     container tip stayed up next to the child's tip.
#  2. A tip withdrawn for another reason (a tab switch, a Stop, a rebuilt
#     pane) can be re-shown while a neighbour's tip is already up.
#
# The registry makes the rule global instead of per-instance: showing a tip
# first takes down whoever was up, whichever system owns it (Tooltip,
# TreeviewTips, NotebookTips).
_VISIBLE_TIP = []          # [owner] - the single tip allowed on screen

# a tip must be readable: it may be dismissed by a real pointer exit or a
# click, never by a 1-pixel drift half a second after it appeared
_TIP_MIN_VISIBLE_S = 0.6

# THE DESKTOP THE APP ACTUALLY LIVES ON, cached. Tk answers
# winfo_screenwidth() with the VIRTUAL desktop (every monitor joined),
# and the clamp below trusted it: on this machine the virtual desktop
# reported 1920x1080 while the primary monitor is 1920x994, so a tip
# near the bottom edge was "clamped" to 1072 and drawn 78 px BELOW the
# taskbar - a tooltip that appears at the very bottom of the screen,
# half cut off, or not at all. The work area (SPI_GETWORKAREA) is the
# same rectangle the app already uses to fit its own window.
_DESKTOP = {"at": 0.0, "box": None}


def _desktop_box():
    """(left, top, right, bottom) of the primary work area, or None."""
    now = time.monotonic()
    box = _DESKTOP.get("box")
    if box is not None and now - float(_DESKTOP.get("at") or 0.0) < 5.0:
        return box
    box = None
    try:
        import ctypes
        import ctypes.wintypes as _wt
        rect = _wt.RECT()
        if ctypes.windll.user32.SystemParametersInfoW(
                0x0030, 0, ctypes.byref(rect), 0):
            if (rect.right - rect.left) > 0 and (rect.bottom - rect.top) > 0:
                box = (int(rect.left), int(rect.top),
                       int(rect.right), int(rect.bottom))
    except Exception:      # noqa: BLE001 - a tip never needs a desktop
        box = None
    _DESKTOP["box"] = box
    _DESKTOP["at"] = now
    return box


# the MonitorInfoW structure, built once (a tip show must not mint classes)
_MONINFO: dict[str, Any] = {"cls": None}


def _monitor_box(x, y):
    """(left, top, right, bottom) of the work area of the monitor that
    contains (x, y), or None when Windows cannot answer. Never raises."""
    try:
        import ctypes
        import ctypes.wintypes as _wt

        cls = _MONINFO.get("cls")
        if cls is None:
            class _MONITORINFO(ctypes.Structure):
                _fields_ = [("cbSize", _wt.DWORD),
                            ("rcMonitor", _wt.RECT),
                            ("rcWork", _wt.RECT),
                            ("dwFlags", _wt.DWORD)]
            cls = _MONITORINFO
            _MONINFO["cls"] = cls
        user32 = ctypes.windll.user32
        pt = _wt.POINT(int(x), int(y))
        hmon = user32.MonitorFromPoint(pt, 2)       # MONITOR_DEFAULTTONEAREST
        if not hmon:
            return None
        mi = cls()
        mi.cbSize = ctypes.sizeof(cls)
        if not user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
            return None
        r = mi.rcWork
        if (r.right - r.left) > 0 and (r.bottom - r.top) > 0:
            return (int(r.left), int(r.top), int(r.right), int(r.bottom))
    except Exception:      # noqa: BLE001 - a tip never needs a monitor
        return None
    return None


def _work_box_at(x, y):
    """(left, top, right, bottom) of the work area of the monitor under
    (x, y), falling back to the primary work area (_desktop_box).

    _desktop_box() IS ONLY THE PRIMARY MONITOR. Using it as the clamp box
    yanked every tooltip shown on a second monitor back onto the primary
    one - measured on a dual-monitor machine (pointer on the left monitor,
    work area x=-1920..0): a tip requested at x=-1400 was clamped to x=8,
    i.e. drawn on the other screen, far from the control it described.
    The clamp must follow the monitor the tip is shown ON."""
    box = _monitor_box(x, y)
    if box is not None:
        return box
    return _desktop_box()


def _tip_anchor(widget, px=None, py=None, fallback=None):
    """(x, y, anchor_y) for a tip: beside the POINTER when it is known,
    else the widget's own corner.

    The old code ALWAYS anchored to the widget (bottom-left + 6 px), which
    on a tall pane like the Activity log put the tip at the pane's bottom
    edge - hundreds of pixels away from the cursor that was hovering the
    middle of it. A tooltip must point at the thing the user is looking
    at, so the pointer wins whenever an event gave us one."""
    if px is not None and py is not None:
        return px + _TIP_DX, py + _TIP_DY, py
    if fallback is not None:
        return fallback[0], fallback[1], None
    try:
        return (widget.winfo_rootx() + 8,
                widget.winfo_rooty() + widget.winfo_height() + 6, None)
    except Exception:
        return 8, 8, None


def _record_event_win(widget):
    """Where the widget was when the hover started (or None).

    Used to tell "the window moved under a resting pointer" (the cached
    screen point is stale, re-read the pointer) from "nothing moved" (the
    event point is exact). Never raises.
    """
    try:
        return (int(widget.winfo_rootx()), int(widget.winfo_rooty()))
    except Exception:      # noqa: BLE001 - cosmetic bookkeeping
        return None


def _live_pointer(widget, px, py, event_win=None):
    """The pointer RIGHT NOW, not where it was when the Enter fired.

    THE STALE-POINTER BUG: the tip is armed 280 ms after <Enter> and
    positioned from the coordinates captured in that event. If the WINDOW
    moved in between - the saved geometry is applied right after launch,
    a snap/tile, a monitor change - the cached screen point now belongs to
    somewhere else entirely, and the tip pops up FAR AWAY from the control
    (a Start-button tip rendered above the window, on the desktop). Tk
    only sends <Motion> when the mouse itself moves, so a window that
    moves under a resting pointer leaves the cache stale indefinitely.

    Asking Tk for the live position costs one cheap call at show time.
    """
    try:
        # ONLY A RECORDED EVENT CAN BE "STALE". With no window position
        # recorded (a direct _show() from code or a test that set the point
        # itself) the caller's coordinates are the truth; re-reading the
        # live pointer there would drag a synthetic tip to whatever the
        # real cursor was doing.
        if event_win is None:
            return px, py
        if (widget.winfo_rootx(), widget.winfo_rooty()) != tuple(event_win):
            # THE WINDOW MOVED: the cached screen point is stale, so ask
            # Tk for the live one. The widget did not move and the event
            # was exact: no Tk round-trip at all.
            cx, cy = widget.winfo_pointerxy()
            cx, cy = int(cx), int(cy)
            wx = widget.winfo_rootx()
            wy = widget.winfo_rooty()
            ww = widget.winfo_width()
            wh = widget.winfo_height()
            # ONLY WHEN IT IS REALLY OVER THE WIDGET: a pointer that has
            # already wandered off (no Leave processed yet, or a synthetic
            # event in a test) must not drag the tip somewhere the user is
            # not looking.
            if (cx >= 0 and cy >= 0 and ww > 1 and wh > 1
                    and wx <= cx < wx + ww and wy <= cy < wy + wh):
                return cx, cy
    except Exception:      # noqa: BLE001 - fall back to the cached point
        pass
    return px, py


def _click_through(win):
    """Make a tip INVISIBLE TO THE MOUSE (Windows: WS_EX_TRANSPARENT).

    A tip that can receive mouse events is a TRAP: it sits right next to
    the cursor, so a natural hand movement lands on the tip itself - the
    window under the pointer is then the TIP (arrow cursor, no widget
    events), which reads as "the app has no cursor and no tooltips" and
    matches the report of a pane where nothing ever tipped. Click-through
    means the pointer keeps belonging to the real widget underneath.
    Best effort: other platforms/older Tk simply skip it."""
    try:
        import ctypes
        user32 = ctypes.windll.user32
        GWL_EXSTYLE = -20
        WS_EX_TRANSPARENT = 0x00000020
        WS_EX_NOACTIVATE = 0x08000000
        hwnd = win.winfo_id()
        # an overrideredirect Toplevel is wrapped: style BOTH handles - the
        # wrapper Tk reports and its parent - so no platform variant can
        # leave the one the mouse hits able to swallow events
        targets = [hwnd]
        parent = user32.GetParent(hwnd)
        if parent:
            targets.append(parent)
        for target in targets:
            ex = user32.GetWindowLongW(target, GWL_EXSTYLE)
            user32.SetWindowLongW(
                target, GWL_EXSTYLE,
                ex | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE)
    except Exception:
        pass


def _tip_follow(tip, px, py, flipped):
    """Move a VISIBLE tip so it stays next to the pointer."""
    try:
        th = tip.winfo_height() or tip.winfo_reqheight()
    except Exception:
        th = 0
    # A TIP THAT FOLLOWS MUST STAY ON SCREEN TOO: without this the
    # pointer near the right edge dragged the box out of the desktop,
    # which is the "tooltip flickers at the window border" report.
    # THE MONITOR UNDER THE POINTER, not the primary one (see _work_box_at)
    box = _work_box_at(px, py)
    if flipped:
        y = (max(box[1] + 8, py - th - _TIP_FLIP_GAP) if box
             else py - th - _TIP_FLIP_GAP)
    else:
        y = py + _TIP_DY
    _x = px + _TIP_DX
    try:
        tw = tip.winfo_width() or tip.winfo_reqwidth()
    except Exception:
        tw = 0
    if box is not None:
        if tw and _x + tw > box[2] - 8:
            _x = max(box[0] + 8, box[2] - tw - 8)
        if _x < box[0] + 8:
            _x = box[0] + 8
        if y + th > box[3] - 8:
            y = max(box[1] + 8, box[3] - th - 8)
        if y < box[1] + 8:
            y = box[1] + 8
        px = _x - _TIP_DX
    # update the animation holder too: a step still pending would
    # otherwise snap the tip back to where the hover started
    tip._hookip_tip_pos = [px + _TIP_DX, y]
    try:
        tip.wm_geometry(f"+{px + _TIP_DX}+{y}")
    except Exception:
        pass


def _claim_tip(owner):
    """Announce that `owner` is about to show a tip; take the old one down.

    THE ONE-TIP RULE (see _VISIBLE_TIP). Showing a tip must first remove
    whatever else is on screen, whichever system owns it, because the user
    reported two boxes at once and nothing in the app knew. Best effort and
    never raises: a tip is never worth an exception.
    """
    old = None
    try:
        old = _VISIBLE_TIP[0] if _VISIBLE_TIP else None
        if old is owner:
            old = None
        _VISIBLE_TIP[:] = [owner]
    except Exception:      # noqa: BLE001 - bookkeeping only
        old = None
    if old is not None:
        try:
            old._hide_foreign()
        except Exception:      # noqa: BLE001 - a dying tip must not break us
            pass


def _release_tip(owner):
    """`owner` no longer owns the screen (it hid, or it was replaced)."""
    try:
        if _VISIBLE_TIP and _VISIBLE_TIP[0] is owner:
            _VISIBLE_TIP.clear()
    except Exception:      # noqa: BLE001
        pass


def visible_tip_owners():
    """The tip owner currently allowed on screen ([] when none).

    Used by the regression tests and Diagnostics: before this existed
    there was no way to even ASK whether two tips were up.
    """
    return list(_VISIBLE_TIP)


def _visible_reset():
    """Forget the current owner (teardown and tests). Never raises."""
    try:
        _VISIBLE_TIP.clear()
    except Exception:      # noqa: BLE001
        pass


def _tip_pointer_target(widget, x, y):
    """The DEEPEST widget under (x, y) that carries a tip of its own.

    A tip on a CONTAINER must step aside when the pointer reaches a control
    inside it THAT HAS ITS OWN TIP; otherwise the container's tip stays up
    while the control's appears beside it (the reported two-tip picture).
    Returns None when the deepest tipper IS `widget` or there is no tipper
    inside: an ordinary internal crossing (the number label packed inside a
    stat card) must still keep the card's tip alive.

    ALSO returns None when the hit test cannot answer (an unmapped/fully
    transparent window, a display race): "I cannot tell" must never be read
    as "a different tip is here", or a tip would vanish for no reason.
    """
    try:
        under = widget.winfo_containing(int(x), int(y))
    except Exception:      # noqa: BLE001 - no pointer, keep the tip
        return None
    if under is None:
        return None        # cannot tell - never treat that as a tipped child
    w = under
    while w is not None and w is not widget:
        if getattr(w, "_hookip_tooltip", None) is not None:
            return w
        w = getattr(w, "master", None)
    return None


# A "SCROLL SURFACE" TIP answers for the PAGE, not for a control: it exists so
# the blank field between rows explains how the form moves. Unlike a normal
# container tip (a stat card explaining itself while the number inside stays
# inside), a scroll-surface tip must ALSO step aside when the pointer is over
# any OTHER layout container - a column frame, a row frame, a section - even
# one that carries no tip of its own. Otherwise the page hint fired while the
# user was reading the right-hand settings column: measured on the reported
# picture, the circled spot sat on `.frame2` (the right column, which holds
# "Log retention" and friends but is itself untipped), so the ONLY tip that
# could answer was the Settings-form one - a box about wheel scrolling,
# floating over empty space beside a setting the user was hovering.
_SCROLL_SURFACE_ATTR = "_hookip_tip_scroll_surface"


def mark_scroll_surface(widget):
    """Declare `widget`'s tip as the page-scroll hint (see above)."""
    try:
        setattr(widget, _SCROLL_SURFACE_ATTR, True)
    except Exception:      # noqa: BLE001 - a marker is never worth raising
        pass
    return widget


def _is_scroll_surface(widget):
    """Is this widget's tip the page-level scroll hint?"""
    return bool(getattr(widget, _SCROLL_SURFACE_ATTR, False))


def _tip_claim_container(widget, x, y, surface=None):
    """For a SCROLL-SURFACE tip: is the pointer inside a SIBLING COLUMN?

    THE RULE, and why it is this narrow. The page hint exists to explain how
    the page scrolls; it must therefore remain REACHABLE. In the Settings
    form the scrolling content (`.frame`) covers the canvas COMPLETELY -
    measured: 777x594 of inner content in a 777x537 viewport, 0 px2 of bare
    canvas - so "step aside for any container" would delete the hint
    outright, which is worse than the bug it fixes.

    What the report actually circled is different: the RIGHT-HAND COLUMN
    (`.frame2`), a SIBLING of the left column inside the two-column layout.
    That frame holds real settings but carries no tip of its own, so the only
    box that could answer was the page hint - floating over a setting the
    user was reading.

    So a scroll-surface tip steps aside exactly when the pointer is inside a
    container that is a COLUMN: a sibling of another container, i.e. one of
    several side-by-side panels. Inside such a column the hint is noise. On
    the scrolling surface itself (and over the ordinary full-width rows that
    tile it) the hint still answers, so it stays reachable.

    Returns the column, or None. None also when the hit test cannot answer:
    "I cannot tell" must never hide the hint.
    """
    try:
        under = widget.winfo_containing(int(x), int(y))
    except Exception:      # noqa: BLE001 - no pointer, keep the tip
        return None
    if under is None:
        return None        # cannot tell - keep the hint
    stop = surface if surface is not None else widget
    w = under
    while w is not None and w is not stop:
        if getattr(w, "_hookip_tooltip", None) is not None:
            return None                # a tipped child owns the hover already
        if _is_column(w):
            return w
        w = getattr(w, "master", None)
    return None


def _is_column(w):
    """Is `w` one column of a side-by-side layout?

    True when `w`'s master packs/places/grids at least one SIBLING of the
    same kind beside it - the two-column Settings form and any future
    multi-panel page. A frame that is alone in its master (every ordinary
    row, the single scrolling content frame) is NOT a column: the page hint
    must keep answering there or it becomes unreachable.
    """
    try:
        if not isinstance(w, (tk.Frame, tk.Canvas)):
            return False
        master = getattr(w, "master", None)
        if master is None:
            return False
        if not w.winfo_ismapped():
            return False
        siblings = [c for c in master.winfo_children()
                    if c is not w and type(c) is type(w)
                    and c.winfo_ismapped()]
        if not siblings:
            return False
        # SIDE BY SIDE, not stacked: a sibling that shares vertical extent
        # horizontally offset makes this a column, a sibling below it does
        # not (that is just a stacked row).
        try:
            my_x, my_w = w.winfo_x(), w.winfo_width()
        except Exception:      # noqa: BLE001
            return False
        for s in siblings:
            try:
                if s.winfo_width() > 1 and (
                        s.winfo_x() + s.winfo_width() <= my_x + 1
                        or my_x + my_w <= s.winfo_x() + 1):
                    return True
            except Exception:      # noqa: BLE001
                continue
        return False
    except Exception:      # noqa: BLE001 - a dead widget owns nothing
        return False


def _park(owner):
    """Keep the owner's tip window for reuse, evicting the oldest ones.

    Budgets a global pool so a session that hovers every control does not
    accumulate one hidden Toplevel per Tooltip instance.
    """
    try:
        if owner in _PARKED:
            _PARKED.remove(owner)
        _PARKED.append(owner)
        while len(_PARKED) > _PARKED_MAX:
            old = _PARKED.pop(0)
            try:
                old._destroy_tip()
            except Exception:
                pass
    except Exception:
        pass

def _animate_in(win, x, y, anchor_widget=None, anchor_y=None, after_sink=None,
                remeasure=True):
    """Clamp the popup to the screen, then fade+slide it in.

    `anchor_widget` (optional) is the widget the tip points at: when the
    tip would overflow the screen BOTTOM it flips ABOVE that widget
    instead of sliding off. Everything is best-effort and never raises:
    a half-finished animation must not strand an invisible tip."""
    flipped = False
    try:
        # RE-MEASURE ONLY WHEN THE TEXT CHANGED: update_idletasks() on a
        # reused window re-runs the whole geometry pass (~4 ms of the hover
        # cycle) for a size that did not change.
        if remeasure:
            win.update_idletasks()
        # THE WORK AREA OF THE MONITOR THE TIP IS SHOWN ON, not the virtual
        # desktop (see _desktop_box) and not the primary monitor only (see
        # _work_box_at). The clamp edges are the box's OWN left/top/right/
        # bottom: on a monitor left of / above the primary they are negative,
        # and a hard-coded 8 pinned every tip to the primary screen edge.
        box = _work_box_at(x, y)
        if box is not None:
            bx0, by0, sw, sh = box
        else:
            bx0 = by0 = 0
            sw = win.winfo_screenwidth()
            sh = win.winfo_screenheight()
        tw = win.winfo_reqwidth()
        th = win.winfo_reqheight()
        if x + tw > sw - 8:
            x = max(bx0 + 8, sw - tw - 8)
        if x < bx0 + 8:
            x = bx0 + 8
        if y + th > sh - 8:
            flipped = True
            if anchor_y is not None:
                # flip above the POINTER, not the widget: on a tall pane
                # the widget's top is far above the hovered spot
                y = max(by0 + 8, anchor_y - th - _TIP_FLIP_GAP)
            elif anchor_widget is not None:
                y = max(by0 + 8, anchor_widget.winfo_rooty() - th - 6)
            else:
                y = max(by0 + 8, sh - th - 8)
        if y < by0 + 8:
            y = by0 + 8
        # NEITHER THE POINTER NOR THE CONTROL GUARANTEES ROOM. Measured
        # on the real window: a control on the LAST row of the Settings
        # form (its bottom is below the canvas viewport) put the tip at
        # y=959 in a 994 px work area, i.e. under the taskbar, while the
        # rest of the screen above the control was empty. Clamp to the
        # desktop FIRST and only then look for the control: when it is
        # itself below the edge, its top would clamp the tip to the very
        # bottom again.
        if y + th > sh - 8:
            y = max(by0 + 8, sh - th - 8)
        if anchor_widget is not None and y + th > sh - 8:
            try:
                _wy = int(anchor_widget.winfo_rooty())
                _wh = int(anchor_widget.winfo_height())
            except Exception:
                _wy, _wh = -1, 0
            if by0 < _wy and _wy - th - 6 >= by0 + 8:
                y = _wy - th - 6
        if y < by0 + 8:
            y = by0 + 8
        # THE FINAL POSITION MUST FIT FIRST. The fade slides UP from
        # y + _FADE_SLIDE_PX, so clamping only the final y still DREW the
        # first frames of the box below the bottom edge - measured on a
        # real tip requested near the taskbar: settled bottom 1016 in a
        # 994 px work area, even after the flip had done its job.
        if y + th > sh - 8:
            y = max(by0 + 8, sh - th - 8)
        start_y = y + _FADE_SLIDE_PX
        if start_y + th > sh - 8:
            start_y = max(by0 + 8, sh - th - 8)
        # THE POSITION LIVES IN A MUTABLE HOLDER: every animation step
        # reads it, so a `_tip_follow()` that moves the tip mid-fade is not
        # overwritten by the next step (the follow was clobbered back to
        # the original corner - a flicker, and the tip parked at the spot
        # the hover started instead of the cursor)
        win._hookip_tip_pos = [x, start_y]
        win.wm_geometry(f"+{x}+{start_y}")
        win.wm_attributes("-alpha", 0.0)
    except Exception:
        # INSTANT SHOW: a reused tip parked mid-fade can still carry a
        # partial opacity, so a failed animation must force it opaque or
        # the tip is "shown" but invisible / translucent.
        try:
            win.wm_attributes("-alpha", 1.0)
        except Exception:
            pass
        return False              # instant show at whatever geometry holds

    def _sink(aid):
        # the OWNER keeps the pending after-id so a hide can cancel it: a
        # parked window re-shown mid-fade would otherwise be driven by two
        # alpha chains at once
        if after_sink is not None:
            after_sink._tip_anim_after = aid

    def step(i=1):
        _sink(None)
        try:
            if not win.winfo_exists():
                return
            frac = i / _FADE_STEPS
            _cx, _cy = getattr(win, "_hookip_tip_pos", [x, start_y])
            win.wm_attributes("-alpha", frac)
            win.wm_geometry(f"+{_cx}+{int(_cy - _FADE_SLIDE_PX * frac)}")
            if i < _FADE_STEPS:
                _sink(win.after(_FADE_INTERVAL_MS, lambda: step(i + 1)))
            else:
                win.wm_attributes("-alpha", 1.0)
        except Exception:
            # window destroyed mid-fade, or alpha refused mid-way — end
            # the animation by forcing full opacity so the tip is usable
            try:
                win.wm_attributes("-alpha", 1.0)
            except Exception:
                pass
    step()
    return flipped


class Tooltip:
    def __init__(self, widget, text, delay=_TIP_DELAY_MS, width=340,
                 disabled_text=None):
        self.widget = widget
        self.text = text
        self.disabled_text = disabled_text   # None = show the normal text
        self.delay = delay
        self.width = width
        self._after = None
        self._tip = None
        self._tip_label = None
        self._tip_anim_after = None
        self._tip_shown = False
        # last POINTER position (screen coords): the tip is placed next to
        # the cursor, never at the widget's far corner
        self._px = None
        self._py = None
        self._tip_flipped = False
        # introspection hook for the pre-publish coverage audit:
        # every interactive widget must carry a Tooltip (or a
        # TreeviewTips/NotebookTips equivalent)
        widget._hookip_tooltip = self
        # REGISTRY: the coverage gate builds the real tabs on a WITHDRAWN
        # root, where no <Enter> can ever fire. Looking only at the live
        # widget tree therefore proved nothing about tabs whose widgets
        # exist in code but were never built — the exact shape of the
        # "tooltips are STILL missing" reports. This list holds every tip
        # object ever created (strong refs: the tips are small, and a tip
        # must outlive a build test); the gate checks the WIDGETS behind
        # them, so a stale entry is harmless.
        _ALL_TIPS.append(self)
        # MINIMUM VISIBLE TIME: a tip shown for 120 ms (the pointer drifts
        # one pixel) is "no tooltip" to the user. It stays for at least
        # this long, or until the pointer really leaves the control.
        self._shown_at = 0.0
        self._fake_exit = False
        self._tip_px = None
        self._tip_py = None
        self._coast_after = None      # pending deferred re-hide (see _hide)
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Motion>", self._motion, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")
        widget.bind("<Destroy>", self._hide, add="+")

    def set_text(self, text):
        """Update the tooltip text live (e.g. Start/Stop changes meaning)."""
        self.text = text
        if self._tip:   # currently visible — refresh in place
            self._hide()
            self._schedule()

    def _schedule(self, _event=None):
        if _event is not None and hasattr(_event, "x_root"):
            self._px, self._py = _event.x_root, _event.y_root
        self._cancel()
        try:
            self._after = self.widget.after(self.delay, self._show)
        except Exception:
            pass

    def _motion(self, event):
        """Remember the pointer and keep a VISIBLE tip beside it.

        A big pane (the Activity log) is hovered at one spot and the user
        then moves: without this the tip stays parked where the hover
        started. Thresholded so a normal mouse move costs one compare.
        """
        self._px, self._py = event.x_root, event.y_root
        self._win_at_event = _record_event_win(self.widget)
        if not self._tip:
            # ARM FROM MOTION TOO: a pointer that arrives with the widget
            # (window shown under the cursor, tab switched under a resting
            # hand) never fires <Enter>, so the tip would never appear
            # until the user left and came back.
            if not self._after:
                self._schedule()
            return
        if self._tip_shown and not self._still_over(event):
            # the pointer LEFT the control without a usable <Leave> (a
            # crossing Tk did not report): a tip left behind follows
            # nothing and covers whatever the user is now reading
            self._hide()
            return
        _lx = getattr(self, "_tip_px", None)
        _ly = getattr(self, "_tip_py", None)
        if _lx is not None and abs(self._px - _lx) < 4 \
                and abs(self._py - _ly) < 4:
            return
        self._tip_px, self._tip_py = self._px, self._py
        _tip_follow(self._tip, self._px, self._py, self._tip_flipped)

    def _still_over(self, event):
        """Is the pointer (from this Motion event) over the tipped widget
        or one of its descendants? Never raises."""
        try:
            w = self.widget.winfo_containing(event.x_root, event.y_root)
        except Exception:
            return True               # cannot tell — keep the tip
        while w is not None:
            if w is self.widget:
                return True
            w = getattr(w, "master", None)
        return False

    def _cancel(self):
        if self._after:
            try:
                self.widget.after_cancel(self._after)
            except Exception:
                pass
            self._after = None

    def _coast_cancel(self):
        """Drop a pending deferred re-hide (see _hide's hover coast)."""
        aid = getattr(self, "_coast_after", None)
        if aid is not None:
            try:
                self.widget.after_cancel(aid)
            except Exception:
                pass
        self._coast_after = None

    def _hide_foreign(self):
        """Take this tip down because ANOTHER owner is showing one.

        Called from _claim_tip(). Deliberately ignores the hover coast: the
        minimum-visible-time rule exists so a resting pointer does not make
        a tip flicker, not so two tips can share the screen. A withdraw is
        cheap and re-shows on the next hover.
        """
        self._cancel()
        self._coast_cancel()
        self._tip_shown = False
        if self._tip is not None:
            self._hide_anim()
            try:
                self._tip.withdraw()
                _park(self)
            except Exception:      # noqa: BLE001 - a dying tip is not an error
                self._destroy_tip()

    @staticmethod
    def _is_fake_leave(event):
        """Tk's "??" replacement marker: a Leave whose x_root/y_root are
        the string "??" (or -1) because the window was unmapped or
        restacked under the mouse. It is NOT a pointer position, so it
        can never mean "still over the control" and it must never be
        given the hover coast — the tip has to go at once."""
        try:
            _x = getattr(event, "x_root", 0)
            _y = getattr(event, "y_root", 0)
        except Exception:
            return False
        return isinstance(_x, str) or isinstance(_y, str) \
            or int(_x or 0) < 0 or int(_y or 0) < 0

    def _pointer_inside(self, event):
        """Is the pointer still over the tipped widget (or a widget packed
        INSIDE it)?

        A Leave fires for every crossing between the widget and its own
        children: the dashboard stat cards tip their Frame, but the big
        number and the caption are Labels packed inside — hovering the
        number used to fire Leave on the frame, cancel the pending tip
        and never re-arm (the inner label has no bindings), so the most
        hovered part of the card had NO tooltip.
        A LEAVE WITH REPLACEMENT MARKERS is not a pointer position (Tk
        sends "??" / -1 when a window is unmapped under the mouse): it
        says the pointer is NOT here, so it can never mean "still
        inside"."""
        _fake = False
        _x: Any = 0
        _y: Any = 0
        try:
            _x = getattr(event, "x_root", 0)
            _y = getattr(event, "y_root", 0)
            if isinstance(_x, str) or isinstance(_y, str) \
                    or int(_x or 0) < 0 or int(_y or 0) < 0:
                _fake = True
            else:
                _fake = False
        except (TypeError, ValueError):
            _fake = True
        if _fake:
            return False
        try:
            w = self.widget.winfo_containing(int(_x), int(_y))
        except Exception:
            return False
        while w is not None:
            if w is self.widget:
                return True
            w = getattr(w, "master", None)
        return False

    def _hide(self, event=None):
        if event is not None and getattr(event, "type", "") == "Leave" \
                and not self._is_fake_leave(event) \
                and self._pointer_inside(event):
            # INTERNAL CROSSING - unless the pointer reached a control
            # INSIDE this widget that has a tip of its own: then this
            # widget's tip must go, or the user sees two boxes at once (the
            # reported picture: the Settings-form tip beside the Verbose-log
            # one). Measured before this check: the container tip stayed up.
            _x = getattr(event, "x_root", 0)
            _y = getattr(event, "y_root", 0)
            _child = _tip_pointer_target(self.widget, _x, _y)
            if _child is None and _is_scroll_surface(self.widget):
                # THE PAGE HINT ALSO STEPS ASIDE FOR AN UNTIPPED CONTAINER
                # (see _tip_claim_container): the pointer being over a
                # column/row/section means the user is reading a setting,
                # not asking how the page scrolls.
                _child = _tip_claim_container(self.widget, _x, _y)
            if _child is None:
                return             # internal crossing — the hover continues
            # THE HOVER COAST MUST NOT APPLY HERE. The pointer really did
            # move onto a different tip, so this tip has to go NOW: coasting
            # kept it on screen next to the child's tip, which is the
            # reported bug (measured: shown=True, coast=after#1, i.e. it
            # would have stayed up for another 0.6 s).
            self._coast_cancel()
            self._hide_now()
            return
        if event is not None and getattr(event, "type", "") == "Leave":
            # HOVER COAST: leaving the CONTROL is the only thing that ends
            # a tip early - and even then only after the minimum time.
            # The pointer DRIFTS while the user reads (1-3 px is normal);
            # treating that as "gone" made tips flicker or never appear.
            # A replacement marker is not a pointer exit at all (the
            # window was unmapped under the mouse), so it never coasts.
            left = time.monotonic() - self._shown_at
            if self._tip_shown and left < _TIP_MIN_VISIBLE_S \
                    and not self._is_fake_leave(event):
                # STORE THE ID. It used to be thrown away, so a tip that
                # went "onto the coast" could never be taken down early and
                # a second _hide() could not cancel the pending one.
                self._coast_cancel()
                try:
                    self._coast_after = self.widget.after(
                        int((_TIP_MIN_VISIBLE_S - left) * 1000) + 10,
                        self._rehide_if_outside)
                except Exception:
                    self._coast_after = None
                return
        self._cancel()
        self._coast_cancel()
        self._tip_shown = False
        _release_tip(self)
        # THE WIDGET IS GOING AWAY: tear its tip down for real (a reused
        # window parked on a destroyed master leaks).
        if event is not None and getattr(event, "type", "") == "Destroy":
            self._destroy_tip()
            return
        self._withdraw_tip()

    def _hide_now(self):
        """Take the tip down at once, ignoring the hover coast."""
        self._cancel()
        self._coast_cancel()
        self._tip_shown = False
        _release_tip(self)
        self._withdraw_tip()

    def _withdraw_tip(self):
        """Withdraw (park) the tip window, or destroy it if that fails."""
        if self._tip:
            # PARK, DO NOT DESTROY: creating and destroying a Toplevel costs
            # ~7.8 ms + ~5.0 ms (measured) - 83% of a hover cycle - so rapid
            # traversal of a toolbar paid ~13 ms of window churn per crossing
            # just to animate a 30 ms fade. The window is withdrawn and
            # reused on the next show.
            self._hide_anim()
            try:
                self._tip.withdraw()
                _park(self)
            except Exception:
                self._destroy_tip()

    def _rehide_if_outside(self):
        """Deferred exit check: really hide only when the pointer is no
        longer over the control (the same containment test <Leave> uses,
        so an inner widget of the tipped frame keeps it open)."""

        class _Loc:
            x_root: int = -1
            y_root: int = -1

        try:
            loc = _Loc()
            loc.x_root, loc.y_root = self.widget.winfo_pointerxy()
        except Exception:
            self._hide_now()
            return
        if self._pointer_inside(loc) \
                and _tip_pointer_target(self.widget, loc.x_root,
                                        loc.y_root) is None \
                and not (_is_scroll_surface(self.widget)
                         and _tip_claim_container(self.widget, loc.x_root,
                                                  loc.y_root) is not None):
            return
        # HIDE FOR REAL, NOT THROUGH THE COAST. This IS the coast's verdict,
        # so calling _hide() again would schedule another deferred check
        # (and in an unmapped window, where the hit test cannot answer, the
        # coast re-armed itself forever and the tip never went away).
        self._hide_now()

    def _destroy_tip(self):
        self._hide_anim()
        if self._tip is not None:
            try:
                self._tip.destroy()
            except Exception:
                pass
        self._tip = None
        self._tip_label = None
        self._tip_shown = False

    def _hide_anim(self):
        """Cancel the fade chain of the CURRENT tip window.

        A parked (withdrawn) window that is shown again 5 ms later would
        otherwise be driven by BOTH the old fade and the new one: two
        alpha writers, the later step of the loser winning at random.
        """
        aid = getattr(self, "_tip_anim_after", None)
        tip = self._tip
        if aid is not None and tip is not None:
            try:
                tip.after_cancel(aid)
            except Exception:
                pass
        self._tip_anim_after = None

    def _show(self):
        self._after = None
        # ALREADY VISIBLE? Use OUR OWN flag, not Tk's window state: a
        # just-withdrawn window still reports "normal" until the WM
        # processes it, so a state() check skipped the re-show, and the
        # caller kept the PREVIOUS placement (a tip that should have
        # flipped above the pointer appeared below it instead).
        if self._tip_shown and self._tip is not None \
                and getattr(self._tip, "winfo_exists", lambda: 0)():
            return
        if self._px is not None and self._py is not None:
            # THE POINTER MAY HAVE LEFT DURING THE DELAY: the tip is armed
            # 280 ms after the last Motion, and the user can be gone by
            # then. Showing it for a control nobody hovers is the
            # "tooltip in the middle of the screen" report.
            class _Loc:
                x_root: int = -1
                y_root: int = -1

            try:
                loc = _Loc()
                loc.x_root, loc.y_root = self.widget.winfo_pointerxy()
            except Exception:
                loc = None
            if loc is not None and (loc.x_root, loc.y_root) != (
                    -1, -1) and not self._pointer_inside(loc):
                return
        text = self.text
        # an EMPTY tooltip must not open an empty box (the stat cards use
        # tips.get(key, "") — a missing entry used to hover as a blank
        # rectangle instead of 'no tooltip at all')
        if not text or not text.strip():
            return
        try:
            disabled = (str(self.widget.cget("state")) == "disabled")
        except (tk.TclError, AttributeError):
            disabled = False
        try:
            disabled = disabled or self.widget.instate(["disabled"])
        except (tk.TclError, AttributeError):
            pass
        if disabled:
            if self.disabled_text is None:
                pass                  # show the normal text on disabled too
            else:
                text = self.disabled_text
        tip = None
        reused = False
        _text_changed = True
        try:
            _lx, _ly = _live_pointer(self.widget, self._px, self._py,
                                 getattr(self, "_win_at_event", None))
            self._px, self._py = _lx, _ly     # follow uses the live point too
            x, y, anchor_y = _tip_anchor(self.widget, _lx, _ly)
            self._hide_anim()
            reused = (self._tip is not None
                      and getattr(self._tip, "winfo_exists", lambda: 0)())
            if reused and self._tip is not None:
                # REUSE: replace the label text in place. The Toplevel, its
                # overrideredirect/topmost flags and the click-through
                # extended styles all stay valid - only the text changes.
                tip = self._tip
                tip.wm_geometry(f"+{x}+{y}")
                tip.deiconify()
                tip.attributes("-topmost", True)
                # THE WORK AREA OF THIS TIP'S MONITOR, not the virtual
                # desktop (see _desktop_box) and not the primary only (see
                # _work_box_at): a tip on a 1920 px screen wrapped at the
                # 3840 px virtual width of a dual-monitor desktop, and one on
                # a smaller second monitor wrapped wider than that screen.
                try:
                    _dbox = _work_box_at(_lx, _ly)
                    _sw = ((_dbox[2] - _dbox[0]) if _dbox
                           else int(tip.winfo_screenwidth()))
                    _wrap = max(160, min(self.width, _sw - 40))
                except Exception:
                    _wrap = self.width
                lbl = self._tip_label
                if lbl is None:
                    raise RuntimeError("tip label lost")
                _text_changed = str(lbl.cget("text")) != text
                if _text_changed:
                    # A REUSED TIP MUST RE-MEASURE. The reuse path
                    # re-ran only idletasks, so replacing a one-line
                    # text with a wrapped three-line one kept the OLD
                    # required height: the clamp in _animate_in then
                    # measured a short box, decided it fitted, and the
                    # label was cut off at the bottom of the screen (or
                    # flipped into place with the previous size). The
                    # configure can post the recomputation as an IDLE
                    # task (seen as a stale geometry for one tick); loop
                    # idletasks until the requested height is settled -
                    # bounded so a busy Tk cannot spin here.
                    lbl.configure(text=text, wraplength=_wrap)
                    _h_prev = -1
                    for _ in range(4):
                        try:
                            lbl.update_idletasks()
                            tip.update_idletasks()
                        except Exception:
                            break
                        try:
                            _h_now = int(lbl.winfo_reqheight())
                        except Exception:
                            break
                        # stop once the height is REAL and unchanged: a 0
                        # after the first idle pass means Tk has not
                        # recomputed the label yet (busy event loop)
                        if _h_now > 0 and _h_now == _h_prev:
                            break
                        _h_prev = _h_now
                else:
                    lbl.configure(wraplength=_wrap)
            else:
                tip = tk.Toplevel(master=self.widget.winfo_toplevel())
                tip.wm_overrideredirect(True)
                tip.attributes("-topmost", True)
                tip.wm_geometry(f"+{x}+{y}")
                # THE WORK AREA OF THIS TIP'S MONITOR, not the virtual
                # desktop (see _desktop_box) and not the primary only (see
                # _work_box_at).
                try:
                    _dbox = _work_box_at(_lx, _ly)
                    _sw = ((_dbox[2] - _dbox[0]) if _dbox
                           else int(tip.winfo_screenwidth()))
                    _wrap = max(160, min(self.width, _sw - 40))
                except Exception:
                    _wrap = self.width
                lbl = tk.Label(
                    tip, text=text, bg=_TIP_BG, fg=_TIP_FG,
                    relief="solid", borderwidth=1, font=("Segoe UI", 9),
                    justify="left", padx=8, pady=5, wraplength=_wrap)
                lbl.pack()
                _click_through(tip)       # the mouse never belongs to a tip
            self._tip = tip           # committed: _hide() can park it
            self._tip_label = lbl
            # ONE TIP ON SCREEN: take down whoever was up before animating
            # this one in (see _VISIBLE_TIP). Done here, not at the top of
            # _show(), so an early return above cannot hide a neighbour and
            # then show nothing at all.
            _claim_tip(self)
            # ALWAYS re-measure: a reused window whose idletasks were
            # skipped reported a STALE reqheight, so the flip-above-the-
            # pointer placement used the previous size and landed hundreds
            # of pixels away. The idletasks call was the smaller of the two
            # costs anyway (measured) - reuse alone is the win.
            self._tip_flipped = bool(_animate_in(
                tip, x, y, anchor_widget=self.widget, anchor_y=anchor_y,
                after_sink=self))
            self._tip_px, self._tip_py = self._px, self._py
            self._tip_shown = True
            self._shown_at = time.monotonic()
        except Exception:
            # ORPHAN FIX: the tip used to be created and then dropped
            # with _tip=None on a mid-construction failure — a window
            # that existed but was never referenced again, so it could
            # never be destroyed (a stuck ghost box on screen)
            if tip is not None and tip is not getattr(self, "_tip", None):
                try:
                    tip.destroy()
                except Exception:
                    pass
            self._tip = None
            self._tip_label = None
            self._tip_shown = False


# ---- one-paint text: Tcl variable traces instead of per-frame rewrites ----
# `label.configure(text=...)` costs ~30 us and queues a LAYOUT; `cget` to
# compare is ~0.5 us. A dashboard rewrite therefore paid ~200 us plus a
# full geometry pass EVERY tick just to redraw six numbers that rarely
# change. A Tcl variable trace runs synchronously inside `set` (~1.7 us)
# and hands over the already-formatted string, so the cost is paid per
# CHANGE, not per frame. It also works on a withdrawn window - verified on
# Tk 9.0.4, where every `after()` alternative needs a live event loop.
_TRACE_SEQ = 0


class TraceLabel(tk.Label):
    """A Label whose text is a Tcl variable, painted only when it changes.

    Text behaves like a normal Label; set_text(value) updates it
    through set, which formats the value ONCE and touches the widget
    only if the string actually differs. NOT WIRED INTO THE APP: measured
    at ~34 us per CHANGE versus ~30 us for the explicit
    cget-then-configure guard the dashboard already uses, so the
    widgets keep the explicit guard. Kept tested as a reusable primitive.
    """

    def __init__(self, master=None, **kw):
        global _TRACE_SEQ
        text = kw.pop("text", "")
        tk.Label.__init__(self, master, **kw)
        _TRACE_SEQ += 1
        self._trace_var = f"::hookip_lbl{_TRACE_SEQ}"
        self._trace_last = ""
        self._trace_ok = False
        try:
            # CREATE THE VARIABLE FIRST: set on a name that does not exist
            # yet writes the value without firing the trace, so the first
            # paint was silently lost (the label then showed its fallback).
            self.tk.call("set", self._trace_var, "")
            self.tk.call("trace", "add", "variable", self._trace_var,
                          "write", self.register(self._trace_paint))
            self._trace_ok = True
        except Exception:      # noqa: BLE001 - fall back to a plain label
            self._trace_ok = False
        self.set_text(text)

    def _trace_paint(self, *_a):
        try:
            val = str(self.tk.call("set", self._trace_var))
        except Exception:      # noqa: BLE001 - widget gone
            return
        if val == self._trace_last:
            return
        self._trace_last = val
        try:
            tk.Label.configure(self, text=val)
        except Exception:      # noqa: BLE001
            pass

    def set_text(self, value):
        """Show a value; nothing is painted when it is unchanged."""
        text = str(value)
        if text == self._trace_last and getattr(self, "_trace_ok", False):
            return
        if getattr(self, "_trace_ok", False):
            try:
                self.tk.call("set", self._trace_var, text)
                return
            except Exception:      # noqa: BLE001 - fall through
                self._trace_ok = False
        self._trace_last = text
        tk.Label.configure(self, text=text)

    def get_text(self):
        """The text on screen, without a Tcl round-trip when traced."""
        if getattr(self, "_trace_ok", False):
            return self._trace_last
        return str(tk.Label.cget(self, "text"))



class TreeviewTips:
    """Per-row tooltips for a ttk.Treeview.

    Hovering a ROW shows that row's own text (built by the caller's
    `row_text(iid)` callable — usually the full, untruncated values of
    the row); hovering the widget but NOT a row (headers, empty area)
    shows `default_text` — the plain 'what is this list' description a
    whole-widget Tooltip used to give. Two tip systems on one widget
    would overlap, so this REPLACES the plain Tooltip for trees.
    Never raises; the tip follows the cursor between rows and hides
    off-widget, same discipline as NotebookTips."""

    def __init__(self, tree, row_text, default_text="", delay=240, width=420):
        self.tree = tree
        self.row_text = row_text        # callable(iid) -> str ('' = no tip)
        self.default_text = default_text
        self.delay = delay
        self.width = width
        self._after = None
        self._tip = None
        self._iid = None
        self._px = None
        self._py = None
        self._tip_flipped = False
        tree._hookip_treeview_tips = self
        tree.bind("<Motion>", self._motion, add="+")
        tree.bind("<Leave>", self._hide, add="+")
        tree.bind("<ButtonPress>", self._hide, add="+")
        tree.bind("<Destroy>", self._hide, add="+")

    def _cancel(self):
        if self._after:
            try:
                self.tree.after_cancel(self._after)
            except Exception:
                pass
            self._after = None

    def _hide(self, _event=None):
        self._cancel()
        self._iid = None
        _release_tip(self)
        if self._tip:
            try:
                self._tip.destroy()
            except Exception:
                pass
            self._tip = None

    def _hide_foreign(self):
        """Another owner is showing a tip (see _claim_tip)."""
        self._hide()

    def _motion(self, event):
        # pointer first: a row tip is placed NEXT TO the cursor, and a
        # visible tip follows it between rows
        self._px, self._py = event.x_root, event.y_root
        self._win_at_event = _record_event_win(self.tree)
        if self._tip:
            _lx = getattr(self, "_tip_px", None)
            if _lx is None or abs(self._px - _lx) >= 4 \
                    or abs(self._py - getattr(self, "_tip_py", 0)) >= 4:
                self._tip_px, self._tip_py = self._px, self._py
                _tip_follow(self._tip, self._px, self._py,
                            self._tip_flipped)
        try:
            iid = self.tree.identify_row(event.y)
        except Exception:
            self._hide()
            return
        if iid == self._iid:
            return                        # same row — keep the current tip
        self._hide()
        self._iid = iid
        # row tip OR the default description — but never BOTH, and
        # neither when the callable says '' (a row with nothing to add)
        what = (lambda: self.row_text(iid)) if iid else \
            (lambda: self.default_text)
        try:
            self._after = self.tree.after(self.delay, lambda: self._show(what))
        except Exception:
            self._after = None

    def _show(self, what):
        self._after = None
        if self._tip:
            return
        try:
            text = what()
        except Exception:
            text = ""                     # a dead callable must not raise
        if not text or not text.strip():
            return
        tip = None
        try:
            _lx, _ly = _live_pointer(self.tree, self._px, self._py,
                             getattr(self, "_win_at_event", None))
            self._px, self._py = _lx, _ly
            x, y, anchor_y = _tip_anchor(self.tree, _lx, _ly)
            tip = tk.Toplevel(master=self.tree.winfo_toplevel())
            tip.wm_overrideredirect(True)
            tip.attributes("-topmost", True)
            tip.wm_geometry(f"+{x}+{y}")
            # THE WORK AREA OF THIS TIP'S MONITOR (see _work_box_at)
            try:
                _dbox = _work_box_at(_lx, _ly)
                _sw = ((_dbox[2] - _dbox[0]) if _dbox
                       else int(tip.winfo_screenwidth()))
                _wrap = max(160, min(self.width, _sw - 40))
            except Exception:
                _wrap = self.width
            lbl = tk.Label(
                tip, text=text, bg=_TIP_BG, fg=_TIP_FG,
                relief="solid", borderwidth=1, font=("Segoe UI", 9),
                justify="left", padx=8, pady=5, wraplength=_wrap)
            lbl.pack()
            _click_through(tip)
            self._tip = tip
            _claim_tip(self)          # one tip at a time (see _VISIBLE_TIP)
            self._tip_flipped = bool(_animate_in(
                tip, x, y, anchor_widget=self.tree, anchor_y=anchor_y))
            self._tip_px, self._tip_py = self._px, self._py
        except Exception:
            if tip is not None:          # same orphan fix as Tooltip._show
                try:
                    tip.destroy()
                except Exception:
                    pass
            self._tip = None


class NotebookTips:
    """Tooltips for ttk.Notebook TAB headers (a plain Tooltip can't target
    a tab). Hovering a tab shows that tab's description; the tip follows
    the cursor between tabs and hides off-tab. Never raises."""

    def __init__(self, notebook, texts, delay=300):
        self.nb = notebook
        self.texts = list(texts)
        self.delay = delay
        self._after = None
        self._tip = None
        self._index = -1
        self._px = None
        self._py = None
        self._tip_flipped = False
        notebook._hookip_notebook_tips = self
        notebook.bind("<Motion>", self._motion, add="+")
        notebook.bind("<Leave>", self._hide, add="+")
        notebook.bind("<ButtonPress>", self._hide, add="+")
        notebook.bind("<Destroy>", self._hide, add="+")

    def _cancel(self):
        if self._after:
            try:
                self.nb.after_cancel(self._after)
            except Exception:
                pass
            self._after = None

    def _hide(self, _event=None):
        self._cancel()
        self._index = -1
        _release_tip(self)
        if self._tip:
            try:
                self._tip.destroy()
            except Exception:
                pass
            self._tip = None

    def _hide_foreign(self):
        """Another owner is showing a tip (see _claim_tip)."""
        self._hide()

    def _motion(self, event):
        self._px, self._py = event.x_root, event.y_root
        self._win_at_event = _record_event_win(self.nb)
        if self._tip:
            _lx = getattr(self, "_tip_px", None)
            if _lx is None or abs(self._px - _lx) >= 4 \
                    or abs(self._py - getattr(self, "_tip_py", 0)) >= 4:
                self._tip_px, self._tip_py = self._px, self._py
                _tip_follow(self._tip, self._px, self._py,
                            self._tip_flipped)
        try:
            idx = self.nb.index(f"@{event.x},{event.y}")
        except Exception:
            self._hide()
            return
        if idx == self._index:
            return                       # same tab — keep the current tip
        self._hide()
        if idx < 0 or idx >= len(self.texts) or not self.texts[idx]:
            return
        self._index = idx
        try:
            self._after = self.nb.after(self.delay, lambda: self._show(idx))
        except Exception:
            self._after = None

    def _show(self, idx):
        self._after = None
        # the docstring promises 'never raises': teardown races (widget
        # destroyed between the schedule and this callback, display
        # changes mid-hover) must not take the app down
        tip = None
        try:
            _lx, _ly = _live_pointer(self.nb, self._px, self._py,
                           getattr(self, "_win_at_event", None))
            self._px, self._py = _lx, _ly
            x, y, anchor_y = _tip_anchor(
                self.nb, _lx, _ly,
                fallback=(self.nb.winfo_rootx() + 12,
                          self.nb.winfo_rooty() + 40))
            tip = tk.Toplevel(master=self.nb.winfo_toplevel())
            tip.wm_overrideredirect(True)
            tip.attributes("-topmost", True)
            tip.wm_geometry(f"+{x}+{y}")
            lbl = tk.Label(
                tip, text=self.texts[idx], bg=_TIP_BG, fg=_TIP_FG,
                relief="solid", borderwidth=1, font=("Segoe UI", 9),
                justify="left", padx=8, pady=5, wraplength=380)
            lbl.pack()
            _click_through(tip)
            self._tip = tip           # committed: _hide() can tear it down
            _claim_tip(self)          # one tip at a time (see _VISIBLE_TIP)
            # the tab tip had no bottom clamp (only an x-clamp) — a long
            # tab description on a short screen used to slide off-screen
            self._tip_flipped = bool(_animate_in(
                tip, x, y, anchor_widget=self.nb, anchor_y=anchor_y))
            self._tip_px, self._tip_py = self._px, self._py
        except Exception:
            if tip is not None:      # same orphan fix as Tooltip._show
                try:
                    tip.destroy()
                except Exception:
                    pass
            self._tip = None
