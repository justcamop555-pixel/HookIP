"""Lightweight dark-theme tooltips — pure tkinter, no dependencies.

Usage: Tooltip(widget, "text"). Works on tk and ttk widgets, shows after a
short hover delay, hides on leave/click, and never steals focus.

DISABLED widgets DO get their tooltip (the older 'never explain a control
the user cannot use' policy made controls that spend most of their life
disabled — the Download button before an update is found, every Settings
field while the proxy runs — feel like they had no tooltip at all). The
normal text describes the control either way; callers that need a special
disabled-state explanation can pass disabled_text=...
"""
import tkinter as tk


# fade+slide-in: the tip used to pop in instantly, which read as a
# hard blink; a short drift-up with alpha looks calm and gives the eye
# a fraction of a second to place it. Any failure (window torn down
# mid-animation, a WM without alpha support) falls back to instant.
_FADE_STEPS = 3
_FADE_INTERVAL_MS = 10
_FADE_SLIDE_PX = 2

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
        if (widget.winfo_rootx(), widget.winfo_rooty()) == tuple(event_win):
            # THE WINDOW DID NOT MOVE: the event point is still exact.
            return px, py
        cx, cy = widget.winfo_pointerxy()
        cx, cy = int(cx), int(cy)
        # ONLY WHEN IT IS REALLY OVER THE WIDGET: the live point replaces
        # the event point when the widget moved under a resting pointer,
        # which is exactly the case where the live point is still INSIDE
        # the widget. A pointer that has already wandered off (no Leave
        # processed yet, or a synthetic event in a test) must not drag the
        # tip somewhere the user is not looking.
        wx = widget.winfo_rootx()
        wy = widget.winfo_rooty()
        ww = widget.winfo_width()
        wh = widget.winfo_height()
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
    y = max(8, py - th - _TIP_FLIP_GAP) if flipped else py + _TIP_DY
    # update the animation holder too: a step still pending would
    # otherwise snap the tip back to where the hover started
    tip._hookip_tip_pos = [px + _TIP_DX, y]
    try:
        tip.wm_geometry(f"+{px + _TIP_DX}+{y}")
    except Exception:
        pass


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
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        tw = win.winfo_reqwidth()
        th = win.winfo_reqheight()
        if x + tw > sw - 8:
            x = max(8, sw - tw - 8)
        if y + th > sh - 8:
            flipped = True
            if anchor_y is not None:
                # flip above the POINTER, not the widget: on a tall pane
                # the widget's top is far above the hovered spot
                y = max(8, anchor_y - th - _TIP_FLIP_GAP)
            elif anchor_widget is not None:
                y = max(8, anchor_widget.winfo_rooty() - th - 6)
            else:
                y = max(8, sh - th - 8)
        start_y = y + _FADE_SLIDE_PX
        # THE POSITION LIVES IN A MUTABLE HOLDER: every animation step
        # reads it, so a `_tip_follow()` that moves the tip mid-fade is not
        # overwritten by the next step (the follow was clobbered back to
        # the original corner - a flicker, and the tip parked at the spot
        # the hover started instead of the cursor)
        win._hookip_tip_pos = [x, start_y]
        win.wm_geometry(f"+{x}+{start_y}")
        win.wm_attributes("-alpha", 0.0)
    except Exception:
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
    def __init__(self, widget, text, delay=280, width=340, disabled_text=None):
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
        _lx = getattr(self, "_tip_px", None)
        _ly = getattr(self, "_tip_py", None)
        if _lx is not None and abs(self._px - _lx) < 4 \
                and abs(self._py - _ly) < 4:
            return
        self._tip_px, self._tip_py = self._px, self._py
        _tip_follow(self._tip, self._px, self._py, self._tip_flipped)

    def _cancel(self):
        if self._after:
            try:
                self.widget.after_cancel(self._after)
            except Exception:
                pass
            self._after = None

    def _pointer_inside(self, event):
        """Is the pointer still over the tipped widget (or a widget packed
        INSIDE it)?

        A Leave fires for every crossing between the widget and its own
        children: the dashboard stat cards tip their Frame, but the big
        number and the caption are Labels packed inside — hovering the
        number used to fire Leave on the frame, cancel the pending tip
        and never re-arm (the inner label has no bindings), so the most
        hovered part of the card had NO tooltip."""
        try:
            w = self.widget.winfo_containing(event.x_root, event.y_root)
        except Exception:
            return False
        while w is not None:
            if w is self.widget:
                return True
            w = getattr(w, "master", None)
        return False

    def _hide(self, event=None):
        if event is not None and getattr(event, "type", "") == "Leave" \
                and self._pointer_inside(event):
            return                 # internal crossing — the hover continues
        self._cancel()
        self._tip_shown = False
        # THE WIDGET IS GOING AWAY: tear its tip down for real (a reused
        # window parked on a destroyed master leaks).
        if event is not None and getattr(event, "type", "") == "Destroy":
            self._destroy_tip()
            return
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
                try:
                    _wrap = max(160, min(self.width,
                                       int(tip.winfo_screenwidth()) - 40))
                except Exception:
                    _wrap = self.width
                lbl = self._tip_label
                if lbl is None:
                    raise RuntimeError("tip label lost")
                _text_changed = str(lbl.cget("text")) != text
                if _text_changed:
                    lbl.configure(text=text, wraplength=_wrap)
                else:
                    lbl.configure(wraplength=_wrap)
            else:
                tip = tk.Toplevel(master=self.widget.winfo_toplevel())
                tip.wm_overrideredirect(True)
                tip.attributes("-topmost", True)
                tip.wm_geometry(f"+{x}+{y}")
                try:
                    _wrap = max(160, min(self.width,
                                       int(tip.winfo_screenwidth()) - 40))
                except Exception:
                    _wrap = self.width
                lbl = tk.Label(
                    tip, text=text, bg="#12161f", fg="#e6e9f0",
                    relief="solid", borderwidth=1, font=("Segoe UI", 9),
                    justify="left", padx=8, pady=5, wraplength=_wrap)
                lbl.pack()
                _click_through(tip)       # the mouse never belongs to a tip
            self._tip = tip           # committed: _hide() can park it
            self._tip_label = lbl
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
# `label.configure(text=...)` costs ~30 Âµs and queues a LAYOUT; `cget` to
# compare is ~0.5 Âµs. A dashboard rewrite therefore paid ~200 Âµs plus a
# full geometry pass EVERY tick just to redraw six numbers that rarely
# change. A Tcl variable trace runs synchronously inside `set` (~1.7 Âµs)
# and hands over the already-formatted string, so the cost is paid per
# CHANGE, not per frame. It also works on a withdrawn window - verified on
# Tk 9.0.4, where every `after()` alternative needs a live event loop.
_TRACE_SEQ = 0


class TraceLabel(tk.Label):
    """A Label whose text is a Tcl variable, painted only when it changes.

    	ext behaves like a normal Label; set_text(value) updates it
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
        """Show alue; nothing is painted when it is unchanged."""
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

    def __init__(self, tree, row_text, default_text="", delay=350, width=420):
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
        if self._tip:
            try:
                self._tip.destroy()
            except Exception:
                pass
            self._tip = None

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
            try:
                _wrap = max(160, min(self.width,
                                   int(tip.winfo_screenwidth()) - 40))
            except Exception:
                _wrap = self.width
            lbl = tk.Label(
                tip, text=text, bg="#12161f", fg="#e6e9f0",
                relief="solid", borderwidth=1, font=("Segoe UI", 9),
                justify="left", padx=8, pady=5, wraplength=_wrap)
            lbl.pack()
            _click_through(tip)
            self._tip = tip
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

    def __init__(self, notebook, texts, delay=450):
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
        if self._tip:
            try:
                self._tip.destroy()
            except Exception:
                pass
            self._tip = None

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
                tip, text=self.texts[idx], bg="#12161f", fg="#e6e9f0",
                relief="solid", borderwidth=1, font=("Segoe UI", 9),
                justify="left", padx=8, pady=5, wraplength=380)
            lbl.pack()
            _click_through(tip)
            self._tip = tip           # committed: _hide() can tear it down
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
