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


def _animate_in(win, x, y, anchor_widget=None):
    """Clamp the popup to the screen, then fade+slide it in.

    `anchor_widget` (optional) is the widget the tip points at: when the
    tip would overflow the screen BOTTOM it flips ABOVE that widget
    instead of sliding off. Everything is best-effort and never raises:
    a half-finished animation must not strand an invisible tip."""
    try:
        win.update_idletasks()
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        tw = win.winfo_reqwidth()
        th = win.winfo_reqheight()
        if x + tw > sw - 8:
            x = max(8, sw - tw - 8)
        if y + th > sh - 8:
            if anchor_widget is not None:
                y = max(8, anchor_widget.winfo_rooty() - th - 6)
            else:
                y = max(8, sh - th - 8)
        start_y = y + _FADE_SLIDE_PX
        win.wm_geometry(f"+{x}+{start_y}")
        win.wm_attributes("-alpha", 0.0)
    except Exception:
        return                     # instant show at whatever geometry holds

    def step(i=1):
        try:
            frac = i / _FADE_STEPS
            win.wm_attributes("-alpha", frac)
            win.wm_geometry(f"+{x}+{int(start_y - _FADE_SLIDE_PX * frac)}")
            if i < _FADE_STEPS:
                win.after(_FADE_INTERVAL_MS, lambda: step(i + 1))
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


class Tooltip:
    def __init__(self, widget, text, delay=280, width=340, disabled_text=None):
        self.widget = widget
        self.text = text
        self.disabled_text = disabled_text   # None = show the normal text
        self.delay = delay
        self.width = width
        self._after = None
        self._tip = None
        # introspection hook for the pre-publish coverage audit:
        # every interactive widget must carry a Tooltip (or a
        # TreeviewTips/NotebookTips equivalent)
        widget._hookip_tooltip = self
        widget.bind("<Enter>", self._schedule, add="+")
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
        self._cancel()
        try:
            self._after = self.widget.after(self.delay, self._show)
        except Exception:
            pass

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
        if self._tip:
            try:
                self._tip.destroy()
            except Exception:
                pass
            self._tip = None

    def _show(self):
        self._after = None
        if self._tip:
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
        try:
            x = self.widget.winfo_rootx() + 8
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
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
            tip.bind("<Leave>", self._hide, add="+")
            tip.bind("<Enter>", self._hide, add="+")
            self._tip = tip           # committed: _hide() can tear it down
            _animate_in(tip, x, y, anchor_widget=self.widget)
        except Exception:
            # ORPHAN FIX: the tip used to be created and then dropped
            # with _tip=None on a mid-construction failure — a window
            # that existed but was never referenced again, so it could
            # never be destroyed (a stuck ghost box on screen)
            if tip is not None:
                try:
                    tip.destroy()
                except Exception:
                    pass
            self._tip = None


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
            x = self.tree.winfo_rootx() + 8
            y = self.tree.winfo_rooty() + self.tree.winfo_height() + 6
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
            tip.bind("<Leave>", self._hide, add="+")
            tip.bind("<Enter>", self._hide, add="+")
            self._tip = tip
            _animate_in(tip, x, y, anchor_widget=self.tree)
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
            x = self.nb.winfo_rootx() + 12
            y = self.nb.winfo_rooty() + 40
            tip = tk.Toplevel(master=self.nb.winfo_toplevel())
            tip.wm_overrideredirect(True)
            tip.attributes("-topmost", True)
            tip.wm_geometry(f"+{x}+{y}")
            lbl = tk.Label(
                tip, text=self.texts[idx], bg="#12161f", fg="#e6e9f0",
                relief="solid", borderwidth=1, font=("Segoe UI", 9),
                justify="left", padx=8, pady=5, wraplength=380)
            lbl.pack()
            tip.bind("<Leave>", self._hide, add="+")
            tip.bind("<Enter>", self._hide, add="+")
            self._tip = tip           # committed: _hide() can tear it down
            # the tab tip had no bottom clamp (only an x-clamp) — a long
            # tab description on a short screen used to slide off-screen
            _animate_in(tip, x, y, anchor_widget=self.nb)
        except Exception:
            if tip is not None:      # same orphan fix as Tooltip._show
                try:
                    tip.destroy()
                except Exception:
                    pass
            self._tip = None
