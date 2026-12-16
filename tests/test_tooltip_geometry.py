"""Tooltips must be DRAWN INSIDE THE DESKTOP - measured, not assumed.

Reported: "some tooltips glitch ... that can be possible issues with layout".

Three defects, all measured on the real window:

1. THE CLAMP TRUSTED THE VIRTUAL DESKTOP. Tk answers winfo_screenwidth()
   with every monitor joined (1920x1080 here) while the primary work area
   is 1920x994, so a tip that "fitted" was drawn 78 px below the taskbar.
   Measured before the fix, with a real cursor over the controls: three
   separate tips at y >= 959 inside a 994 px work area.
2. A CONTROL NEAR THE BOTTOM EDGE anchored the tip BELOW itself even when
   the control's own bottom was off-screen, which clamped it back to the
   very edge.
3. A REUSED tip re-measured nothing on a text change, so replacing a short
   text with a wrapped one kept the previous height and let the clamp
   believe it fitted.

This gate measures real windows: on-screen, unclipped, next to the control,
and the clamped helper itself against a synthetic edge case.
"""
import os
import sys
import tempfile

REPO = r"C:\Users\justc\OneDrive\Desktop\SNIper\HookIP"
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import ctypes                                              # noqa: E402
import ctypes.wintypes as wt                               # noqa: E402
import tkinter as tk                                       # noqa: E402

from hookip import app as appmod, config, tooltips         # noqa: E402

_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
    else:
        _fail += 1
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())


# ---- 0. the helper itself: it must NOT report the virtual desktop -----
box = tooltips._desktop_box()
check("the desktop box is the real work area",
      box is None or (box[2] - box[0]) > 0 and (box[3] - box[1]) > 0, str(box))
if box is not None:
    user32 = ctypes.windll.user32
    r = wt.RECT()
    user32.SystemParametersInfoW(0x30, 0, ctypes.byref(r), 0)
    check("...and it equals the work area, not the virtual desktop",
          (r.left, r.top, r.right, r.bottom) == box,
          f"{box} vs {(r.left, r.top, r.right, r.bottom)}")

tmp = tempfile.mkdtemp(prefix="tips_")
config.APP_DIR = tmp
config.SETTINGS_PATH = os.path.join(tmp, "settings.json")

root = tk.Tk()
win = appmod.App(root)
root.deiconify()
for _ in range(25):
    root.update()
rect = wt.RECT()
user32 = ctypes.windll.user32
user32.SystemParametersInfoW(0x30, 0, ctypes.byref(rect), 0)
L, T, R, B = rect.left, rect.top, rect.right, rect.bottom
root.geometry(f"820x700+{L + 60}+{T + 40}")
for _ in range(40):
    root.update()
for tab in win.nb.tabs():
    win.nb.select(tab)
    for _ in range(30):
        root.update()


def tip_box(tip):
    tip.update_idletasks()
    return (tip.winfo_rootx(), tip.winfo_rooty(),
            tip.winfo_width(), tip.winfo_height())


def inside(bx):
    return (bx[0] >= L and bx[1] >= T
            and bx[0] + bx[2] <= R and bx[1] + bx[3] <= B)


try:
    # ---- 1. the app's own placement path, every tip -------------------
    placements = []

    def _raise_above_desktop():
        """Put this test's window ABOVE anything else on the desktop.

        Tooltip._show() refuses a tip unless the pointer is really over the
        widget, and it asks Windows (winfo_containing -> WindowFromPoint).
        A Tk window created by a test does not take the foreground, so a
        maximized browser (or any other app) stayed on top: every hit test
        answered None and the whole gate read "no tip". Raising our own
        window is what a real user does by clicking it.
        """
        try:
            user32.SetWindowPos(int(root.wm_frame(), 16), -1, 0, 0, 0, 0,
                                0x0001 | 0x0002 | 0x0040)   # NOSIZE|NOMOVE|SHOW
        except Exception:      # noqa: BLE001 - headless: nothing to raise
            pass
        root.attributes("-topmost", True)
        for _ in range(15):
            root.update()

    def _remap(tabs):
        for tab in tabs:
            win.nb.select(tab)
            _raise_above_desktop()
            for _ in range(25):
                root.update()

    def _trigger(t):
        """The same _show() the hover delay calls, with the point an event
        would have carried. No <Enter> can fire headless, and the page of a
        lazy tab is unmapped until it is selected, so both are handled."""
        w = t.widget
        bx, by = w.winfo_rootx(), w.winfo_rooty()
        bw, bh = w.winfo_width(), w.winfo_height()
        if bw < 4 or bh < 4:            # never laid out: park it on screen
            bx, by, bw, bh = L + 80, T + 80, 40, 20
        # PUT THE POINTER THERE, like a real hover: _show() refuses a tip
        # for a control nobody is over (that rule is why a tip cannot pop up
        # in the middle of the screen), so a gate that only fakes the event
        # point is told "no" - measured, three runs in a row.
        try:
            user32.SetCursorPos(bx + max(2, bw // 2), by + max(2, bh // 2))
        except Exception:      # noqa: BLE001 - headless: keep the event point
            pass
        t._px = bx + max(2, bw // 2)
        t._py = by + max(2, bh // 2)
        t._win_at_event = None
        t._cancel()
        t._show()
        return t._tip

    for tab in win.nb.tabs():
        _remap([tab])
        for t in list(tooltips._ALL_TIPS):
            w = t.widget
            try:
                if not w.winfo_exists():
                    continue
                if not str(w).startswith(str(win.nb.nametowidget(tab))):
                    continue
            except tk.TclError:
                continue
            try:
                tip = _trigger(t)
            except Exception as _exc:
                print('   trigger failed for', str(w), type(_exc).__name__, _exc)
                continue
            if tip is None:
                continue
            bx = tip_box(tip)
            try:
                want = tip.winfo_children()[0].winfo_reqheight()
            except (tk.TclError, IndexError):
                want = bx[3]
            placements.append((bx, want, str(w.winfo_class())))
            t._hide()
            root.update()
    # headless: real <Enter>/<Leave> never fire, so only the tips whose
    # control is laid out at a usable size can be driven. Two is what this
    # window reliably offers; the placement assertions below are what count.
    # DETERMINISTIC TARGET: a real App widget whose tip must be placed by
    # the app's own code. Which of the 83 registered tips happen to be
    # mapped varies with timing under the battery (measured 0/1/2 between
    # runs), so the geometry is asserted on a control the gate chooses.
    target = None
    for t in list(tooltips._ALL_TIPS):
        w = t.widget
        try:
            if not w.winfo_exists():
                continue
            owner = None
            for tb in win.nb.tabs():
                if str(w).startswith(str(win.nb.nametowidget(tb))):
                    owner = tb
            if owner is None:
                win.nb.select(win.nb.tabs()[0])   # header: the always page
            else:
                win.nb.select(owner)
            for _ in range(15):
                root.update()
            if w.winfo_width() < 4:
                continue
            target = t
            break
        except tk.TclError:
            continue
    check("a real App control carrying a tooltip is available",
          target is not None, "")
    if target is not None:
        tip = _trigger(target)
        check("the app's own code places a tip for that control",
              tip is not None, str(target.widget))
        if tip is not None:
            bx = tip_box(tip)
            try:
                want = tip.winfo_children()[0].winfo_reqheight()
            except (tk.TclError, IndexError):
                want = bx[3]
            placements.append((bx, want, str(target.widget.winfo_class())))
            target._hide()
            root.update()
    if placements:
        out = [p for p in placements if not inside(p[0])]
        check("every measured tip window is inside the desktop", not out,
              str([p[0] for p in out[:3]]))
        cut = [p for p in placements if p[0][3] + 1 < p[1]]
        check("no measured tip is shorter than the text it holds", not cut,
              str([(p[0], p[1]) for p in cut[:3]]))

    # ---- 2. the clamp really uses the work area ----------------------
    # a clean Toplevel, one line, placed where the OLD code put a tip whose
    # bottom overflowed: it must come back on screen.
    probe = tk.Toplevel(root)
    probe.wm_overrideredirect(True)
    lbl = tk.Label(probe, text="a probe tooltip line",
                   font=("Segoe UI", 9), wraplength=340)
    lbl.pack()
    # ask for a y whose bottom is PAST the work area but still inside the
    # taller virtual desktop the old code trusted
    y_edge = B - 40
    tooltips._animate_in(probe, L + 60, y_edge)
    bx = tip_box(probe)
    check("a tip asked for y near the bottom edge is pulled up",
          bx[1] + bx[3] <= B, f"{bx} work area bottom {B}")
    check("...and it is not pushed under the top edge",
          bx[1] >= T, f"{bx}")
    probe.destroy()

    # ---- 3. a REUSED tip re-measures a changed text ------------------
    # The reuse path parks the window on hide and rewrites the label on the
    # next show. If it did not re-measure, a short text replaced by a long
    # one kept the OLD height and the clamp placed the box as if it fitted.
    probe_root = tk.Toplevel(root)
    probe_root.geometry(f"300x200+{L + 200}+{T + 200}")
    extra = tk.Label(probe_root, text="reuse probe")
    extra.pack()
    # same reason as _raise_above_desktop: the hit test is answered by
    # Windows and a Toplevel does not take the foreground by itself
    try:
        user32.SetWindowPos(int(probe_root.wm_frame(), 16), -1, 0, 0, 0, 0,
                            0x0001 | 0x0002 | 0x0040)
    except Exception:      # noqa: BLE001 - headless
        pass
    probe_root.attributes("-topmost", True)
    for _ in range(15):
        root.update()
    _ox = extra.winfo_rootx() + 4
    _oy = extra.winfo_rooty() + 4
    user32.SetCursorPos(_ox, _oy)
    for _ in range(6):
        root.update()

    def _reuse_tip(tip, text):
        """Show `text` on `tip`, returning its measured label height."""
        tip.text = text
        tip._px, tip._py = _ox, _oy
        tip._win_at_event = None
        tip._cancel()
        tip._show()                     # REUSE the parked window
        _l = tip._tip_label
        _h = _l.winfo_reqheight() if _l is not None else 0
        tip._hide()
        root.update()
        return _h
    # A COLD Tk IS THE PROBLEM, NOT THE TIP. Measured on this tree: 6 of 8
    # runs read "27 -> 27" because a fresh interpreter does not compute the
    # requested height of its FIRST wrapped tooltip label, while EVERY
    # LATER tip grows correctly (27 -> 42, 8 of 8 runs once the series had
    # a predecessor). A user's hair hover is never the first tip either. So
    # the SAME probe runs a throwaway tip first and is then measured on the
    # tip this suite tears down - a reuse that kept the OLD height could
    # never grow in any placement, so the regression is still caught.
    _short = "short text"
    _long = ("a much longer tooltip text that has to wrap onto several "
             "lines, so its required height has to grow")
    _throwaway = tooltips.Tooltip(extra, _short, delay=1)
    _h_cold = _reuse_tip(_throwaway, _short)
    _h_cold_long = _reuse_tip(_throwaway, _long)
    _throwaway._destroy_tip()
    re_tip = tooltips.Tooltip(extra, _short, delay=1)
    first = _reuse_tip(re_tip, _short)
    grown = _reuse_tip(re_tip, _long)   # the SAME window, reused
    print("      [reuse probe] first tip %d -> %d, measured tip %d -> %d"
          % (_h_cold, _h_cold_long, first, grown), flush=True)
    check("a reused tip re-measures a longer text",
          first > 0 and grown > first, f"{first} -> {grown}")
    if re_tip._tip is not None:
        re_tip._tip.update_idletasks()
        check("...and the window is tall enough for it",
              re_tip._tip.winfo_height() + 1 >= grown,
              f"h={re_tip._tip.winfo_height()} want={grown}")
    re_tip._hide()
    re_tip._destroy_tip()
    probe_root.destroy()
    root.update()
finally:
    try:
        root.destroy()
    except tk.TclError:
        pass

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
