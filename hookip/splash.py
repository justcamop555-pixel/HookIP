"""Launch splash: the same ASCII picture HookIP shows on Start, drawn in a
small topmost window the moment the process can paint.

WHY A SECOND WINDOW: the main window does not exist yet when the process
starts - the config is decrypted, the session log is opened, the native
helper is checked and ~150 widgets are created first. On a slow disk or a
cold antivirus scan that is a visible "nothing happens" gap. The splash is
created BEFORE any of that (right after `tk.Tk()`), so the user gets the
art immediately and the main window then fades in behind it.

VISIBILITY IS THE POINT (a first version with 10 px text on a 0.9 s timer
was "barely visible"): the art is drawn at Consolas 14 with colour-coded
lines (accent header, green progress, teal data, muted caption), on the
monitor the POINTER is on, and it stays for at least 1.5 s from its first
paint. It is still a card, never fullscreen: if the process ever hangs,
the leftover window cannot cover the desktop.

Pure layout here; the frames come from `hookip.asciiart` (ASCII only) so
the splash and the Start overlay always show the same picture.
"""
import time
import functools
import os
import tkinter as tk
from tkinter import font as tkfont

from .asciiart import (FRAMES, HEIGHT, LAST_PROGRESS_STEP, TAG_LINES,
                       WIDTH, render)

TICK_MS = 80         # ~12 fps: smooth, still cheap on any CPU
MIN_VISIBLE_S = 0.6  # the anti-flash floor: long enough to read the art
# THE FLOOR IS NOT A DELAY. Measured: the app is fully built 0.33 s after
# launch, and the old 1.5 s floor then held the finished window off screen
# for another 1.43 s - the art became a speed bump in front of the app,
# which is the opposite of what a launch card is for. The card exists to
# COVER the wait, so it leaves when the wait ends; MIN_VISIBLE_S only
# stops it flashing away on a machine that starts instantly.
MIN_FRAMES = 6       # ... and never fewer than 6 painted frames (0.48 s:
                     # at 8 the 0.6 s floor became a 0.64 s hold on a fast
                     # start - 0.04 s longer than the floor itself)
# The hold loop cannot outlive its minimum by more than this (see
# finish()): the bound is the wall clock, which no blocked Tk call stops.
FINISH_HARD_CAP_S = 2.0
FONT = ("Consolas", 14)


def _cursor_monitor_rect():
    """(left, top, width, height) of the work area under the pointer.

    The splash used to be centred on the PRIMARY screen; on a laptop with
    an external monitor the app opens on the monitor the user is looking
    at, while the art appeared somewhere else (or off to the side) - the
    "I barely see it" report. Follow the pointer instead."""
    try:
        import ctypes
        from ctypes import wintypes

        class MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD),
                        ("rcMonitor", wintypes.RECT),
                        ("rcWork", wintypes.RECT),
                        ("dwFlags", wintypes.DWORD)]

        pt = wintypes.POINT()
        if not ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
            return None
        MONITOR_DEFAULTTONEAREST = 2
        hmon = ctypes.windll.user32.MonitorFromPoint(pt,
                                                     MONITOR_DEFAULTTONEAREST)
        if not hmon:
            return None
        mi = MONITORINFO()
        mi.cbSize = ctypes.sizeof(MONITORINFO)
        if not ctypes.windll.user32.GetMonitorInfoW(hmon,
                                                    ctypes.byref(mi)):
            return None
        r = mi.rcWork
        return (r.left, r.top, r.right - r.left, r.bottom - r.top)
    except Exception:      # noqa: BLE001 - cosmetic placement only
        return None


# The art is drawn with a PIXEL-sized font (Tk's negative size), not a
# point size: a point size is resolved through the GLOBAL tk scaling, so on
# a 150 % secondary monitor next to a 100 % primary the launch card was
# rendered at the primary's size (small and soft on that screen), and Tk
# re-rounds point sizes on a DPI change. Pixels are exact on every monitor.
ART_PX_MIN = 13
ART_PX_MAX = 33


@functools.lru_cache(maxsize=128)
def _art_metrics(px):
    """(cell width, line height) of the art font at a pixel height.

    THE PIXEL SIZE IS EXACT, THE FALLBACK IS NOT. Tk resolves a NEGATIVE
    size in pixels directly, with no point scaling - measured on this
    machine, Consolas at -20 px is 11 px per cell and 23 px per line,
    i.e. 0.55 em and 1.15 em. The old fallback guessed 1.4 em per line,
    so every call made before Tk existed over-estimated the height by
    ~22 % and picked a smaller font than the room allowed. The fallback
    only runs before Tk does (a unit test, or a very early call)."""
    try:
        f = tkfont.Font(family="Consolas", size=-int(px))
        return f.measure("0"), f.metrics("linespace")
    except (RuntimeError, tk.TclError):
        n = max(1, int(px))
        return max(1, int(round(n * 0.55))), max(1, int(round(n * 1.15)))


def _art_chrome(px):
    """(horizontal, vertical) pixels the card adds around the 64x14 art:
    the Text padding, the accent strip, the footer and its padding. Grows
    with the font so the fit is not optimistic at large sizes."""
    pad = max(14, px * 3 // 4)
    return 2 * pad + 6, px + 44


def fit_art_px(avail_w, avail_h, cell=None, line=None,
               lo=ART_PX_MIN, hi=ART_PX_MAX, pad_w=None, pad_h=None):
    """Largest pixel font height whose 64x14 art PLUS its chrome fits.

    The card used to be one fixed 14 pt; on a 4K screen that is a stamp,
    and on an 800x600 netbook it can run off the work area.  This picks
    the size from the room actually available, so the picture gets more
    pixels where there are more pixels and stays whole where there are
    not."""
    cell = cell or (lambda px: _art_metrics(px)[0])
    line = line or (lambda px: _art_metrics(px)[1])
    best = lo
    for px in range(lo, hi + 1):
        cw, ch = _art_chrome(px)
        if pad_w is not None:
            cw = pad_w
        if pad_h is not None:
            ch = pad_h
        if (WIDTH * cell(px) + cw <= avail_w
                and HEIGHT * line(px) + ch <= avail_h):
            best = px
    return best


def usable_width(nb):
    """Width in pixels the notebook actually gives a page - not `nb`'s own.

    `winfo_width()` on a ttk.Notebook reports the WIDGET box, which the
    notebook lays the pages INSIDE of: the tab strip (~28 px) and the
    1 px border come off the top, the 5 px client border off each side.
    A page therefore has ~11 px less than `winfo_width()` says. Fitting
    the 64-column art to the notebook's width instead of the page's is
    what made a resize pass through a size where the last two columns
    were clipped. Falls back to the notebook width when no page exists."""
    try:
        w = int(nb.winfo_width())
        h = int(nb.winfo_height())
    except (AttributeError, tk.TclError):
        return 640, 420
    try:
        idx = nb.index("current")
        page = nb.nametowidget(nb.tabs()[idx]) if idx is not None else None
        if page is not None and page.winfo_ismapped():
            pw, ph = int(page.winfo_width()), int(page.winfo_height())
            if pw > 40 and ph > 40:
                return pw, ph
    except (AttributeError, tk.TclError, IndexError):
        pass
    return max(0, w - 11), max(0, h - 28)


def animations_enabled():
    """Windows "Show animations in Windows" (SPI_GETCLIENTAREAANIMATION).

    A launch card that flickers through 14 frames ignores an explicit
    accessibility preference; with animations off the art is drawn once,
    finished, and held for a shorter minimum.

    THE RIGHT ACTION IS 0x1042 (SPI_GETCLIENTAREAANIMATION), A BOOL, the
    same setting the app's own motion gate reads. This asked action 72
    (SPI_GETANIMATION) - which takes an ANIMATIONINFO struct, not an int
    - so the call FAILED every time and this returned True unconditionally:
    the card animated (and held the full minimum) even with Windows'
    animations switched off, while the window behind it skipped its fade.
    A failed query still means "do not disable motion"; but the query
    itself must be the one Windows actually answers.

    On an RDP session the card is static too (the app's gate treats a
    remote session as reduced motion)."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        user32 = ctypes.windll.user32
        if user32.GetSystemMetrics(0x1000):          # SM_REMOTESESSION
            return False
        on = ctypes.c_int(1)
        if user32.SystemParametersInfoW(
                0x1042, 0, ctypes.byref(on), 0):
            return bool(on.value)
    except Exception:      # noqa: BLE001 - cosmetic only
        pass
    return True


def _cursor_scale():
    """Effective Windows scale (1.0 = 96 dpi) of the monitor under the
    pointer. A PIXEL font is DPI-neutral, so the card must grow with the
    scale itself - otherwise a 4K laptop at 200 % got an art card half the
    physical size of a 1080p one. Never raises."""
    if os.name != "nt":
        return 1.0
    try:
        import ctypes

        class _POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        user32 = ctypes.windll.user32
        try:
            shcore = ctypes.windll.shcore
        except (AttributeError, OSError):
            return 1.0
        pt = _POINT()
        if not user32.GetCursorPos(ctypes.byref(pt)):
            return 1.0
        hmon = user32.MonitorFromPoint(pt, 2)     # NEAREST
        if not hmon:
            return 1.0
        dx, dy = ctypes.c_uint(), ctypes.c_uint()
        if shcore.GetDpiForMonitor(hmon, 0, ctypes.byref(dx),
                                   ctypes.byref(dy)) != 0:   # MDT_EFFECTIVE_DPI
            return 1.0
        return max(1.0, min(4.0, dx.value / 96.0))
    except Exception:      # noqa: BLE001 - cosmetic only
        return 1.0


def art_text(parent, bg, fg, accent, muted, ok=None, teal=None,
             font=("Consolas", 13), height=HEIGHT):
    """A read-only Text widget pre-configured with the art's colour tags.

    ONE painter for the launch splash and the in-app Start overlay: the
    two used to be separate (the overlay was a single grey Label, so the
    same picture looked flat there and colourful here).

    IT MUST NOT BE SELECTABLE: a drag across the card selected the art and
    Tk painted the selection rectangle in ITS default blue - the one
    thing a picture made of text may not do. `selectbackground` equal to
    the window background makes any selection invisible (the text colour
    is kept, so nothing disappears), and the selection is cleared on every
    repaint below."""
    t = tk.Text(parent, bg=bg, fg=fg, font=font, bd=0, highlightthickness=0,
                relief="flat", wrap="none", cursor="arrow", takefocus=0,
                width=WIDTH, height=height, padx=0, pady=0, spacing1=0,
                spacing3=0, insertwidth=0, state="disabled",
                selectbackground=bg, selectforeground=fg,
                inactiveselectbackground=bg)
    t.tag_configure("hdr", foreground=accent,
                    font=(font[0], font[1], "bold"))
    t.tag_configure("bar", foreground=ok or accent)
    t.tag_configure("data", foreground=teal or fg)
    # the stage detail sits between the caption and the dim chrome: bright
    # enough to read in a screenshot, quiet enough not to compete
    t.tag_configure("detail", foreground=fg)
    t.tag_configure("dim", foreground=muted)
    return disable_selection(t)


def disable_selection(t):
    """Make a read-only Text refusing to select anything.

    The selection blue came from Tk's OWN class binding: a press on a
    Text starts a selection even when the widget is disabled. The old
    version bound `bind_class("Text", ...)` - the GLOBAL class binding
    for EVERY Text in the process - so the launch splash, which is built
    before the main window, silently made every Text in HookIP
    unselectable: the Activity log could not be copied (there is a
    "Copy all" button precisely because selecting the log is expected),
    the FAQ answer could not be selected, and the report dialog's box
    could not be edited. The fix binds the sequences on THIS widget
    only (`add="+"` keeps any per-widget binding the caller already
    made), and the invisible selectbackground set above stays as the net
    under it."""
    for seq in ("<Button-1>", "<B1-Motion>", "<ButtonRelease-1>",
                "<Double-Button-1>", "<Shift-Button-1>",
                "<Control-Button-1>"):
        try:
            t.bind(seq, lambda e: "break", add="+")
        except tk.TclError:
            pass
    try:
        t.configure(exportselection=False)
    except tk.TclError:
        pass
    return t


def paint_art(text, step, extra=None):
    """Replace the widget's contents with one frame, re-applying the tags.

    `extra` is an honest one-line stage detail the caller knows (DoH probed,
    exclusions honoured, the port bound); it replaces the generic step text
    of the frame's detail line."""
    lines = render(step, extra=extra).split("\n")
    text.configure(state="normal")
    # a drag can leave a selection behind even on a disabled Text: clear it
    # on every frame so it can never accumulate a highlight
    try:
        text.tag_remove("sel", "1.0", "end")
    except tk.TclError:
        pass
    text.delete("1.0", "end")
    text.insert("1.0", "\n".join(lines))
    for tag, (first, last) in TAG_LINES.items():
        last = min(last, len(lines))
        if first <= last:
            text.tag_add(tag, f"{first}.0", f"{last}.end")
    text.configure(state="disabled")


class Splash:
    """A borderless, always-on-top window showing the ASCII load art."""

    def __init__(self, root, bg, fg, accent, muted,
                 version="", min_s=MIN_VISIBLE_S, ok=None, teal=None):
        self.root = root
        self.min_s = float(min_s) if animations_enabled() else 0.9
        self.t0 = time.time()
        self.animate = animations_enabled()
        # WHEN THE ART ACTUALLY REACHED THE SCREEN. Tk maps a window on the
        # event loop, not on deiconify(): during a slow start (antivirus
        # scanning the exe, DPAPI, a cold widget build) nothing pumped the
        # loop, so the window was first drawn by finish() - and the
        # minimum-visible timer, measured from CREATION, had already
        # expired, so it was destroyed in the same event-loop turn. That is
        # exactly "the splash never shows on a slow machine".
        self.painted_at = None
        self.step = 0
        self.detail = ""        # see note(): the real stage, one line
        # HOW MANY START-UP STAGES THE APP HAS ANNOUNCED. settle() is
        # called BEFORE each stage and only some of them announce a
        # detail, so the stage count - not the clock - is what keeps the
        # art advancing during the long ones (see settle()).
        self.stages = 0
        self.closed = False
        win = tk.Toplevel(root)
        self.window = win
        win.withdraw()
        try:
            win.overrideredirect(True)      # no title bar, no taskbar entry
            win.attributes("-topmost", True)
        except tk.TclError:
            pass
        outer = tk.Frame(win, bg=accent, bd=0, highlightthickness=1,
                         highlightbackground=accent)
        outer.pack(fill="both", expand=True)
        # a solid accent strip makes the card obvious against any desktop
        tk.Frame(outer, bg=accent, bd=0, height=4).pack(fill="x")
        frame = tk.Frame(outer, bg=bg, bd=0)
        frame.pack(fill="both", expand=True)
        rect = _cursor_monitor_rect()
        if rect:
            _left, _top, mw, mh = rect
        else:
            _left = _top = 0
            mw, mh = win.winfo_screenwidth(), win.winfo_screenheight()
        # Room for the picture: a fraction of the work area (so the card
        # can never hang off a small screen), capped by a comfortable
        # logical size that grows with the monitor's DPI scale.
        self.scale = _cursor_scale()
        cap_w = max(320, min(int(mw * 0.62), int(900 * self.scale)))
        cap_h = max(240, min(int(mh * 0.72), int(560 * self.scale)))
        self.px = fit_art_px(cap_w, cap_h,
                             hi=int(ART_PX_MAX * self.scale))
        self.pad = max(14, self.px * 3 // 4)
        self.text = art_text(frame, bg, fg, accent, muted, ok=ok, teal=teal,
                             font=("Consolas", -self.px))
        self.text.pack(padx=self.pad, pady=(self.px // 2, 4))
        self.footer = tk.Label(
            frame, text=("HookIP " + version if version else "HookIP")
            + "   -   starting",
            font=("Segoe UI", -max(10, self.px * 2 // 3), "bold"),
            bg=bg, fg=muted)
        self.footer.pack(padx=self.pad, pady=(2, max(10, self.px // 2)))
        self.step = 0 if self.animate else LAST_PROGRESS_STEP
        self._paint(self.step)
        # measure, then centre on the monitor the pointer is on
        win.update_idletasks()
        w, h = outer.winfo_reqwidth(), outer.winfo_reqheight()
        # The fit measures Consolas; if the metrics lie (a substitute font,
        # a DPI report that overestimated) the REAL layout is what counts.
        # Shrink until it fits instead of handing a clipped card to the
        # clamp below.
        for _ in range(4):
            if (w <= mw - 8 and h <= mh - 8) or self.px <= ART_PX_MIN:
                break
            self.px = max(ART_PX_MIN, self.px - 2)
            self.text.configure(font=("Consolas", -self.px))
            win.update_idletasks()
            w, h = outer.winfo_reqwidth(), outer.winfo_reqheight()
        # CLAMP to the work area: centring a card that is wider than the
        # screen would push half of it off (small/odd resolutions)
        w, h = min(w, mw - 8), min(h, mh - 8)
        x = _left + max(0, (mw - w) // 2)
        y = _top + max(0, (mh - h) // 2)
        x = max(_left, min(x, _left + mw - w))
        y = max(_top, min(y, _top + mh - h))
        win.geometry(f"{w}x{h}+{x}+{y}")
        win.deiconify()
        try:
            win.lift()
        except tk.TclError:
            pass
        # FORCE THE MAP+PAINT NOW: this runs before the app is built, so
        # the art is on screen for the whole (possibly slow) construction
        # instead of only at the end.
        try:
            win.update()
            self.painted_at = time.time()
        except tk.TclError:
            pass

    # ---- visibility ----------------------------------------------------
    def is_visible(self):
        """True when the card is really on screen (not just created)."""
        if getattr(self, "closed", False):
            return False
        try:
            return bool(self.window.winfo_ismapped())
        except tk.TclError:
            return False

    def ensure_mapped(self):
        """Re-map the card if anything hid it. Returns True when visible.

        The card is a Toplevel child of the root, so every "hide the root's
        children" step in the launcher can catch it. Rather than depend on
        each of them skipping it correctly, the splash re-asserts itself
        before and during the hold: being on top is its whole contract."""
        if getattr(self, "closed", False):
            return False
        if self.is_visible():
            return True
        try:
            self.window.deiconify()
            self.window.lift()
            self.window.update_idletasks()
            return bool(self.window.winfo_ismapped())
        except (tk.TclError, AttributeError):
            return False

    # ---- painting ------------------------------------------------------
    def _paint(self, step):
        """Draw one frame with the shared colour tags.

        AFTER close() THE WIDGET IS GONE, and paint_art's TclError is not
        the only way to find out: between `closed = True` and destroy()
        the call can also raise on a half-destroyed widget tree. Closing
        is final - never paint into it again."""
        if getattr(self, "closed", False):
            return
        try:
            paint_art(self.text, step, extra=getattr(self, "detail", None))
        except tk.TclError:
            self.closed = True

    # ---- animation -----------------------------------------------------
    def tick(self):
        """Advance one frame (max = the 'ready' frame)."""
        if self.closed:
            return
        if not self.animate:
            # ONE PAINT, BOTH FRAMES. finish() calls tick() inside its
            # hold loop, so painting here on every pass redrew an
            # identical glyph art ~8 times for nothing - the hold loop's
            # own update() was already the whole redraw.
            self.step = min(self.step, LAST_PROGRESS_STEP)
            if not getattr(self, "_static_painted", False):
                self._static_painted = True
                self._paint(self.step)
            return
        self.step = min(self.step + 1, FRAMES - 1)
        self._paint(self.step)

    def pulse(self, detail=None):
        """Prove the card is ALIVE while a long stage is still running.

        THE REPORTED "STUCK DURING LOADING": the window was created with
        `withdraw()` and only `deiconify()`d at the END of __init__, and
        the app's first progress call comes 1142 lines into it (config,
        session log, crypto). Every one of those stages is a SINGLE
        uninterruptible stretch of main-thread work, so the Tcl event loop
        never ran during them and the art could not advance a frame: on a
        slow machine (cold antivirus scan, DPAPI, a OneDrive log folder,
        or a legacy-log migration) the user saw ONE frozen frame for
        seconds. Measured here: a 1299-line legacy .log costs 2.5 s of
        that stretch, 5 MB costs 13.3 s.

        A pulse paints the CURRENT frame and text but still never pumps
        events, so the half-built app cannot be re-entered. `detail` is
        the only thing that changes - which is exactly the signal a user
        needs to tell "working" from "hung"."""
        if self.closed:
            return
        if detail:
            self.note(detail)
        self._paint(self.step)

    def note(self, detail):
        """Record what the CURRENT start-up stage is really doing.

        The splash is shown while the config, the session log, the native
        helper and the widget tree are built; "opening the tunnel" alone
        told the user nothing about which of those was on screen. Never
        raises - a detail is decoration."""
        detail = str(detail or "").strip()
        if not detail or detail == getattr(self, "detail", None):
            return
        self.detail = detail

    # The start-up stages the app announces, in order: session log, native
    # helper, "creating tabs", "window styled". Each one is a real,
    # roughly equal share of a launch, so the picture advances a quarter
    # per stage.
    STAGE_COUNT = 4

    def settle(self):
        """Called by the app between startup stages: repaint the splash
        WITHOUT pumping events (no re-entrancy into the half-built app).

        THE FRAME IS THE LATER OF TWO CLOCKS, and both exist for a reason:

        * the wall clock - a slow stage must not leave the art frozen at
          0 % for the whole build (a cold antivirus scan of ~150 widget
          creations takes seconds);
        * the STAGE count - the widget build is a SINGLE stage on this
          machine (measured), so on a slow disk or a big DPI scale it
          outlasts the clock's whole budget and the card sat on the 79 %
          frame, bar crawling, with nothing visibly moving for seconds.
          A stage boundary is real progress even when the clock has run
          out.
        """
        if self.closed:
            return
        _n_stages = max(1, int(getattr(self, "STAGE_COUNT", 4)))
        self.stages = min(getattr(self, "stages", 0) + 1, _n_stages)
        if not self.animate:
            # no frame stepping: hold one complete-looking frame
            self.step = LAST_PROGRESS_STEP
            self._paint(self.step)
            return
        base = self.painted_at if self.painted_at is not None else self.t0
        by_clock = int((time.time() - base) / (TICK_MS / 1000.0))
        by_stage = int(LAST_PROGRESS_STEP * self.stages / _n_stages)
        # NEVER reach the "ready" caption here: this runs while the app is
        # still being built. finish() plays the last frames once Start is
        # actually done.
        self.step = min(max(by_clock, by_stage), LAST_PROGRESS_STEP)
        self._paint(self.step)
        try:
            self.text.update_idletasks()
        except tk.TclError:
            self.closed = True

    def finish(self):
        """Keep the art up to the minimum (counted from the first paint),
        then close it. Returns (paint_delay_s, visible_s) for the log.

        THE HOLD IS HARD-BOUNDED. This loop runs inside main() BEFORE
        mainloop(), inside a `try` whose except-handler only runs AFTER
        the block: anything that hangs here - a display that is closing,
        a blocked Tk call, a machine that just started swapping - holds
        the launch card on screen forever, with no window behind it and
        no thread that could report it. That is the reported "stuck on
        loading, sometimes it never finishes". The wall clock is the one
        bound that cannot itself be blocked, so the loop stops on it.
        """
        if self.painted_at is None:
            try:
                self.window.update()
            except tk.TclError:
                pass
            self.painted_at = time.time()
        # THE HOLD ONLY MEANS SOMETHING IF THE CARD IS ON SCREEN. The min-
        # visible timer used to run while the window was withdrawn (run()
        # hid every root child, and the splash IS one), so 1.5 s elapsed,
        # the log reported "kept on screen 1.7 s", and the user saw the art
        # for a third of a second. Re-assert the map here and count only
        # the time it is really visible.
        _mapped_on_arrival = self.is_visible()
        self.ensure_mapped()
        delay = self.painted_at - self.t0
        target = max(self.min_s, MIN_FRAMES * TICK_MS / 1000.0)
        deadline = time.time() + target + FINISH_HARD_CAP_S
        n = 0
        seen_s = 0.0
        _seen_from = time.time()
        while not self.closed and (time.time() - self.painted_at) < target:
            if time.time() > deadline:
                break
            self.tick()
            n += 1
            # THE PUMP IS THE WHOLE INTERPRETER, not this window: Tk's
            # `update` command ignores the widget it is called on (measured:
            # a Frame's update() runs the ROOT's timers), so `update()` here
            # necessarily runs the app's own pending callbacks too. That is
            # exactly why every startup callback has to be CHEAP - the
            # 60 ms header fit used to busy-wait ~800 ms and froze this loop
            # (see App._reflow_header_when_mapped). Making the app's
            # timers cheap is the fix that works; there is no per-window
            # pump in Tk to prefer.
            try:
                self.root.update()
            except tk.TclError:
                break
            # MEASURE WALL TIME, NOT THE NOMINAL TICK. `root.update()` pumps
            # the whole interpreter, so one pass can take far longer than
            # TICK_MS while a startup callback runs; counting a flat
            # TICK_MS per pass under-reported the visible time (measured
            # 0.32 s for a card that was mapped the whole 0.64 s hold).
            _now = time.time()
            if self.is_visible():
                seen_s += max(0.0, _now - _seen_from)
            _seen_from = _now
            time.sleep(TICK_MS / 1000.0)
        visible = time.time() - self.painted_at
        # WHAT THE USER ACTUALLY SAW, in seconds.
        #
        # The card is on screen during the BUILD too, not only in this
        # loop, so the hold-loop count alone under-reports a normal launch
        # (measured 0.37 s for a card that had been up since the first
        # paint). When it was mapped on arrival the whole life since
        # `painted_at` was visible, and that is the number to report. When
        # it arrived HIDDEN - the launcher used to withdraw it - only the
        # part this loop rescued was seen, so that is what gets reported;
        # the small value is the honest signal that the art was missed.
        if _mapped_on_arrival and self.is_visible():
            self.visible_s = visible
        else:
            self.visible_s = seen_s
        self.close()
        return delay, visible

    def close(self):
        """Destroy the window; safe to call more than once."""
        self.closed = True
        try:
            self.window.destroy()
        except tk.TclError:
            pass
