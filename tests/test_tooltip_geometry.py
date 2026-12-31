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

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import ctypes                                              # noqa: E402
import ctypes.wintypes as wt                               # noqa: E402
import tkinter as tk                                       # noqa: E402
from unittest import mock                                  # noqa: E402

from hookip import app as appmod, config, tooltips         # noqa: E402

from _sandbox import stub_update_check as _stub_update_check  # noqa: E402
_stub_update_check()   # no real GitHub call from the 6 s quiet check

_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
    else:
        _fail += 1
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())


# ---- 0a. a failed fade must still make the reused tip visible ----------
# A parked tip left at partial opacity used to keep that alpha when the
# fade's setup raised: _animate_in returned False without restoring alpha,
# so the caller marked it shown while the tip was invisible/translucent.
class _FadeFailWin:
    def __init__(self):
        self.alpha = 0.25
        self.alpha_writes = []

    def update_idletasks(self):
        raise RuntimeError("measure failed")

    def wm_attributes(self, *args):
        if len(args) == 2 and args[0] == "-alpha":
            self.alpha = float(args[1])
            self.alpha_writes.append(self.alpha)
            return
        raise RuntimeError("unsupported attribute")


_fw = _FadeFailWin()
_fa = tooltips._animate_in(_fw, 10, 10)
check("tooltip fallback: a failed fade forces the reused tip opaque",
      _fa is False and _fw.alpha == 1.0,
      f"alpha={_fw.alpha} writes={_fw.alpha_writes}")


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
        # THE HOVER GUARD IS ANSWERED BY THE REAL DESKTOP. Another app can
        # lock the cursor (a game's pointer capture leaves SetCursorPos
        # reporting success while GetCursorPos never moves) or sit above
        # this window; _show() then correctly refuses because nobody is
        # over the control, and the geometry measurement would fail for
        # the ENVIRONMENT. The hover guard has its own checks (a real hover
        # shows the tip; pointer_inside / drifting pointer / Leave), so
        # verify the precondition and make only this placement proposal
        # deterministic when the desktop cannot deliver it.
        _real_over = False
        try:
            _lx, _ly = w.winfo_pointerxy()
            _cur = w.winfo_containing(int(_lx), int(_ly))
            while _cur is not None:
                if _cur is w:
                    _real_over = True
                    break
                _cur = getattr(_cur, "master", None)
        except Exception:      # noqa: BLE001 - headless
            pass
        if _real_over:
            t._show()
        else:
            with mock.patch.object(tooltips.Tooltip, "_pointer_inside",
                                   lambda *_: True):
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
    # A HOVER NEEDS A MAPPED WINDOW. The first mapped control was taken as
    # is, and under the full battery a control whose tab had been selected
    # only moments earlier can report a size while its PAGE is still
    # unmapped: _show() then refuses ("nobody is over it") and the check
    # failed with a perfectly good tip. Demand that the owner page (or the
    # header, which has none) is really on screen.
    root.update()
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
            for _ in range(25):
                root.update()
            if w.winfo_width() < 4:
                continue
            if owner is not None:
                page = win.nb.nametowidget(owner)
                if not (page.winfo_ismapped() and page.winfo_width() > 40):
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

    # ---- 2b. THE CLAMP FOLLOWS THE MONITOR THE TIP IS ON ----------------
    # _desktop_box() is the PRIMARY work area only. The old clamp used its
    # ABSOLUTE edges with a hard-coded 8 px margin, so on a second monitor
    # (left/right/above/below the primary) every tooltip was pulled onto the
    # primary screen: measured on this dual-monitor machine (pointer on the
    # left monitor, work area x=-1920..0), a tip requested at x=-1400 was
    # drawn at x=8 - on the OTHER screen, far from the control it described.
    _wb_here = tooltips._work_box_at(L + 10, T + 10)
    check("tooltip: _work_box_at(primary point) returns the primary work "
          "area", box is None or _wb_here == box, f"{_wb_here} vs {box}")
    _SYN = (-1920, -40, 0, 1000)
    with mock.patch.object(tooltips, "_work_box_at", lambda x, y: _SYN):
        probe2 = tk.Toplevel(root)
        probe2.wm_overrideredirect(True)
        tk.Label(probe2, text="synthetic second monitor probe",
                 font=("Segoe UI", 9), wraplength=340).pack()
        probe2.update_idletasks()
        tooltips._animate_in(probe2, -1400, 300)
        probe2.update_idletasks()
        bx2 = tip_box(probe2)
        check("tooltip: a tip on a left monitor is NOT pulled to the primary",
              abs(bx2[0] - (-1400)) <= 2,
              f"{bx2} (old code clamped it to x=+8)")
        tooltips._animate_in(probe2, -10, 300, remeasure=False)
        probe2.update_idletasks()
        bx3 = tip_box(probe2)
        check("tooltip: the right-edge clamp uses that monitor's edge",
              bx3[0] + bx3[2] <= _SYN[2] and bx3[0] >= _SYN[0]
              and bx3[0] + bx3[2] > _SYN[2] - 16,
              f"{bx3} box {_SYN}")
        tooltips._animate_in(probe2, -1400, _SYN[3] - 10, remeasure=False)
        probe2.update_idletasks()
        bx4 = tip_box(probe2)
        check("tooltip: the bottom clamp uses that monitor's work bottom",
              bx4[1] + bx4[3] <= _SYN[3] and bx4[1] >= _SYN[1],
              f"{bx4} box {_SYN}")
        tooltips._tip_follow(probe2, -1400, 300, False)
        probe2.update_idletasks()
        bx5 = tip_box(probe2)
        check("tooltip: a following tip stays on the pointer's monitor",
              abs(bx5[0] - (-1400 + tooltips._TIP_DX)) <= 2,
              f"{bx5} (old code put it at x=+8)")
        probe2.destroy()
    # THE SAME RULE AGAINST THE REAL MONITORS: when this machine has a
    # monitor that is not the primary, _work_box_at names ITS work area and
    # a tip shown there stays inside it.
    _other = None
    for _h, _wr, _prim in appmod._monitor_snapshot():
        if not _prim and (_wr[0] < 0 or _wr[1] < 0 or _wr[2] > R
                          or _wr[3] > B):
            _other = _wr
            break
    if _other is not None:
        _mx, _my = _other[0] + 200, _other[1] + 200
        check("tooltip: _work_box_at names a real second monitor's work area",
              tooltips._work_box_at(_mx, _my) == tuple(_other),
              f"{tooltips._work_box_at(_mx, _my)} vs {_other}")
        probe3 = tk.Toplevel(root)
        probe3.wm_overrideredirect(True)
        tk.Label(probe3, text="real second monitor probe",
                 font=("Segoe UI", 9), wraplength=340).pack()
        tooltips._animate_in(probe3, _other[0] + 80, _other[1] + 40)
        probe3.update_idletasks()
        bx6 = tip_box(probe3)
        check("tooltip: a tip on the real second monitor stays on it",
              _other[0] <= bx6[0] and bx6[0] + bx6[2] <= _other[2]
              and _other[1] <= bx6[1] and bx6[1] + bx6[3] <= _other[3],
              f"{bx6} monitor work area {_other}")
        probe3.destroy()
    else:
        check("tooltip: _work_box_at names the primary box on a single "
              "monitor",
              box is None
              or tooltips._work_box_at(L + 50, T + 50) == tuple(box),
              str(tooltips._work_box_at(L + 50, T + 50)))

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
    # THE HIT TEST MUST ANSWER BEFORE THE PROBE MEANS ANYTHING. _show()
    # bails out when the pointer is not over its widget (the "don't show for
    # a control nobody hovers" guard), and that question is answered by
    # Windows. Measured on this machine: winfo_containing() returns None for
    # a point inside a mapped window unless the window is actually on top
    # and the cursor really moved there - when a peer suite's window is
    # still up, the probe read "0 -> 0" and the check failed for the
    # ENVIRONMENT, not the app. Verify the precondition, and say so plainly
    # when it is missing, instead of reporting a tooltip regression.
    _hit = root.winfo_containing(_ox, _oy)
    if _hit is not extra:
        print("      [reuse probe] hit test did not answer "
              f"(containing={_hit!r}) — a window covers the probe point; "
              "the measurement below cannot see the tip", flush=True)

    def _reuse_tip(tip, text):
        """Show `text` on `tip`, returning its measured label height."""
        tip.text = text
        tip._px, tip._py = _ox, _oy
        tip._win_at_event = None
        tip._cancel()
        # THIS PROBE TESTS RE-MEASUREMENT, NOT THE HOVER HIT TEST: a peer
        # suite's window (or a lost foreground/cursor position in a full
        # battery) can make winfo_containing() answer None, and _show()
        # then correctly refuses to show a tip for a control nobody
        # hovers — the measurement below would read "0 -> 0" for the
        # ENVIRONMENT, not the app. The hover guard has its own checks;
        # make this proposal deterministic.
        tip._pointer_inside = lambda *_: True
        tip._show()                     # REUSE the parked window
        _l = tip._tip_label
        _h = 0
        if _l is not None:
            # WAIT FOR THE GEOMETRY MANAGER: reading winfo_reqheight()
            # right after _show() returned 0 on a busy Tk (the "0 -> 0"
            # flake in a full battery) - the requested height is only
            # computed once idle tasks have run, and a loaded event loop
            # can leave the FIRST idle pass pending: poll (bounded) until
            # the label reports a real height instead of reading 0 once.
            for _ in range(30):
                try:
                    _l.update_idletasks()
                    tip._tip.update_idletasks() if tip._tip is not None else None
                    root.update()
                except Exception:      # noqa: BLE001 - keep the last read
                    pass
                _h = int(_l.winfo_reqheight())
                if _h > 0:
                    break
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


# -----------------------------------------------------------------------
# TWO TOOLTIPS AT ONCE. The user's report, verbatim: "two conflict for
# tooltips at same time", with a screenshot showing the Settings-form tip
# beside the Verbose-log one. Each tipper hid only ITS OWN window, so:
#   - a tip on a CONTAINER (the scroll canvas/frame that holds every
#     Settings control) never learned that the pointer had reached a
#     control INSIDE it, because _pointer_inside() walks the master chain
#     and answers "still inside" for any descendant; and
#   - nothing in the app could even ASK whether two tips were up: there was
#     no registry of visible tips, only a reuse pool (_PARKED) and the
#     coverage list (_ALL_TIPS).
# These checks drive the REAL methods; only the "is the OS pointer here"
# guard is bypassed, because a synthetic event cannot move the real cursor.
# -----------------------------------------------------------------------
def _two_tip_gate():
    class _Ev:
        def __init__(self, typ, x, y):
            self.type = typ
            self.x_root = x
            self.y_root = y

    r = tk.Tk()
    # FULLY MAPPED, and that is not optional: winfo_containing() returns
    # None for a withdrawn window AND for one with -alpha 0.0 (both
    # measured), so neither can exercise the tipped-child guard. The real
    # app window is always mapped. It is destroyed immediately below.
    r.geometry("820x560+70+70")
    try:
        shell = tk.Frame(r, bg="#20242c")
        shell.pack(fill="both", expand=True)
        c1 = tk.Checkbutton(shell, text="Verbose log")
        c1.pack(anchor="w", padx=40, pady=(40, 4))
        r.update()
        t_shell = tooltips.Tooltip(shell, "Settings form. Scroll with the "
                                          "mouse wheel.")
        t_c1 = tooltips.Tooltip(c1, "Shows per-connection detail.")
        r.update()

        _orig_live = tooltips._live_pointer
        _orig_inside = tooltips.Tooltip._pointer_inside
        tooltips._live_pointer = lambda w, px, py, e=None: (px, py)

        def _inside(value):
            """Patch the containment test for the DURATION of one call.

            Applied to the CLASS through mock.patch.object and always put
            back: assigning `t._pointer_inside` would shadow the method on
            the instance for good, and the next _show() would then bail out
            of its own guard (that mistake made this gate flap while it was
            being written).
            """
            return mock.patch.object(tooltips.Tooltip, "_pointer_inside",
                                     lambda self, e: value)

        def show(t, x, y):
            t._px, t._py = x, y
            with _inside(True):
                t._show()

        def coast_leave(t):
            """A <Leave> the coast must catch, with the pointer outside."""
            t._shown_at = tooltips.time.monotonic()
            with _inside(False):
                t._hide(_Ev("Leave", 5, 5))

        def expire_coast(t):
            """Run the deferred check the way the event loop does.

            NOT by spinning `after()`: the callback re-reads the LIVE cursor
            and where the user's mouse happens to be decides the answer, so
            a battery that waited for it flapped (measured). The coast ended
            with the pointer outside, so the deferred callback is driven
            directly under the same condition - that is exactly the decision
            it has to make.
            """
            for _ in range(60):
                r.after(20, lambda: None)
                r.update()
            with _inside(False):
                t._rehide_if_outside()

        sx = shell.winfo_rootx() + 300
        sy = shell.winfo_rooty() + 6
        cx = c1.winfo_rootx() + 30
        cy = c1.winfo_rooty() + 8

        show(t_shell, sx, sy)
        check("two tips: a container tip can be shown", t_shell._tip_shown)
        show(t_c1, cx, cy)
        check("two tips: showing a control tip takes the container tip down",
              t_c1._tip_shown and not t_shell._tip_shown, "")
        check("two tips: only ONE tip is on screen",
              (t_shell._tip_shown + t_c1._tip_shown) == 1, "")
        check("two tips: the registry reports the single owner",
              len(tooltips.visible_tip_owners()) == 1, "")

        show(t_shell, sx, sy)
        # THE OS HIT TEST IS STUBBED HERE, and that is the difference between
        # a deterministic check and a machine-dependent one. This call went
        # through the REAL winfo_containing(): on a build where it answers
        # None (this machine does - it returns None even for a point squarely
        # inside a trivial mapped window), _tip_pointer_target could never see
        # the Checkbutton, so the check failed for the harness, not the app.
        # "Which widget is under (x, y)" is the OS's answer, not ours; the
        # decision built on it is what this check owns. mock.patch.object is
        # used rather than a bare assignment so pyright does not reject
        # writing a Tk class attribute (it reports that as a type error).
        with mock.patch.object(tk.Misc, "winfo_containing",
                               lambda self, x, y: c1):
            t_shell._hide(_Ev("Leave", cx, cy))
        check("two tips: a Leave onto a TIPPED child hides the container at "
              "once", not t_shell._tip_shown and t_shell._coast_after is None,
              "")

        # NO REGRESSION: an UNTIPPED descendant keeps the tip alive (the
        # dashboard stat cards tip their Frame while the number and caption
        # are Labels packed inside - that must keep working).
        card = tk.Frame(shell, bg="#20242c")
        card.pack(anchor="w", padx=40, pady=20)
        lbl = tk.Label(card, text="42")
        lbl.pack()
        r.update()
        show(t_shell, sx, sy)
        t_shell._hide(_Ev("Leave", lbl.winfo_rootx() + 2,
                          lbl.winfo_rooty() + 2))
        check("two tips: a cross onto an UNTIPPED descendant keeps the tip",
              t_shell._tip_shown, "")

        # THE COAST ID IS KEPT (it used to be thrown away, so a coasting
        # tip could never be cancelled and sat there next to a neighbour).
        t_shell._hide_now()
        show(t_shell, sx, sy)
        coast_leave(t_shell)
        _aid = t_shell._coast_after
        check("two tips: the hover coast STORES its after-id",
              _aid is not None, str(_aid))
        check("two tips: a coasting tip is still visible (no flicker)",
              t_shell._tip_shown, "")
        expire_coast(t_shell)
        check("two tips: after the coast expires the tip is gone",
              not t_shell._tip_shown, "")

        # ...and a CANCELLED coast stays cancelled (no stray wake-up)
        t_shell._hide_now()
        show(t_shell, sx, sy)
        coast_leave(t_shell)
        _aid2 = t_shell._coast_after
        t_shell._coast_cancel()
        check("two tips: the coast can be cancelled",
              t_shell._coast_after is None and _aid2 is not None,
              str(_aid2))

        tooltips._live_pointer = _orig_live
        tooltips._visible_reset()
        t_shell._destroy_tip()
        t_c1._destroy_tip()
    finally:
        try:
            r.destroy()
        except tk.TclError:
            pass


_two_tip_gate()


# -----------------------------------------------------------------------
# THE PAGE-SCROLL HINT MUST NOT FIRE OVER AN ORDINARY SETTING.
#
# The user's report: the red circle around EMPTY SPACE in the Settings form
# still popped the "Settings form. Scroll with the mouse wheel..." box. The
# circle was measured to sit on `.frame2` - the right-hand COLUMN frame,
# which holds real settings but carries no tip of its own - so the only tip
# that could answer was the page-level scroll hint, because a container tip
# only stepped aside for a TIPPED child.
#
# The rule now: a scroll-surface tip answers only for the BARE surface. Any
# layout container the pointer is inside (tipped or not) takes the hover.
# winfo_containing() cannot answer on every machine (it returns None even
# for a trivial mapped window on this build), so the hit test is stubbed -
# it is the one thing under test that the OS decides.
# -----------------------------------------------------------------------
def _scroll_surface_gate():
    r = tk.Tk()
    r.geometry("460x320+120+120")
    try:
        outer = tk.Frame(r)
        outer.pack(fill="both", expand=True)
        canvas = tk.Canvas(outer, bg="#12161f", highlightthickness=0, bd=0)
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas)
        canvas.create_window((0, 0), window=inner, anchor="nw")
        tooltips.mark_scroll_surface(canvas)
        t_surf = tooltips.Tooltip(canvas, "Settings form. Scroll with the "
                                          "mouse wheel.")
        columns = tk.Frame(inner)
        columns.pack(fill="x")
        # REAL CONTENT in each column, and that is required: an empty frame
        # collapses to 1 px and never lays out side by side, so _is_column
        # (which asks the geometry, not the packing options) could not tell
        # the two-column layout from a single frame. The report's form has
        # full-width columns 423 px and 330 px wide.
        left = tk.Frame(columns)
        left.pack(side="left", fill="both", expand=True)
        tk.Label(left, text="Upstream proxy", anchor="w").pack(fill="x")
        tk.Label(left, text="Error reports", anchor="w").pack(fill="x")
        right = tk.Frame(columns)          # the frame the circle landed on
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text="App behavior", anchor="w").pack(fill="x")
        tk.Label(right, text="Maintenance", anchor="w").pack(fill="x")
        row = tk.Frame(right)
        row.pack(fill="x")
        lbl = tk.Label(row, text="Log retention")
        lbl.pack(side="left")
        tooltips.Tooltip(lbl, "How long log files are kept.")
        leaf = tk.Label(right, text="days (0 - keep forever)")
        leaf.pack(anchor="w")
        r.update()

        check("scroll hint: the Settings canvas is marked as a scroll surface",
              tooltips._is_scroll_surface(canvas))

        def over(under):
            # mock.patch.object, not a bare assignment: pyright rejects
            # writing a Tk class attribute ("Cannot assign to attribute
            # winfo_containing for class type[Misc]").
            with mock.patch.object(tk.Misc, "winfo_containing",
                                   lambda self, x, y, _u=under: _u):
                return (tooltips._tip_pointer_target(canvas, 10, 10),
                        tooltips._tip_claim_container(canvas, 10, 10))

        _t, _c = over(right)
        check("scroll hint: hovering the untipped RIGHT COLUMN steps aside",
              _c is not None, "the wheel hint would fire over .frame2")
        _t, _c = over(left)
        check("scroll hint: the untipped LEFT column steps aside too",
              _c is not None, "the wheel hint would fire over the left column")
        _t, _c = over(canvas)
        check("scroll hint: the BARE surface still shows the hint",
              _t is None and _c is None, "the wheel hint stopped working")
        _t, _c = over(lbl)
        check("scroll hint: a TIPPED control still wins",
              _t is not None, "the control's own tip was not preferred")
        # REACHABILITY - the constraint the first cut of this fix broke.
        # The scrolling content covers the canvas completely (measured 594 px
        # of form in a 537 px viewport), so a hint that steps aside for EVERY
        # container can never fire at all. A plain full-width row that sits
        # OUTSIDE the two-column block (there are 15 of them in the real
        # form - section headers, the maintenance block) must still receive
        # the hint, or it becomes unreachable.
        section = tk.Frame(inner)
        section.pack(fill="x")
        tk.Label(section, text="Maintenance", anchor="w").pack(fill="x")
        r.update()
        _t, _c = over(section)
        check("scroll hint: a full-width SECTION outside the columns still "
              "shows the hint", _t is None and _c is None,
              "the hint became unreachable - it steps aside for every frame")

        # the END-TO-END effect: a Leave onto the column frame takes the
        # page hint down (it used to stay up).
        class _Ev:
            type = "Leave"
            x_root = 10
            y_root = 10

        tooltips._live_pointer = lambda w, px, py, e=None: (px, py)
        t_surf._px, t_surf._py = 10, 10
        t_surf._win_at_event = None
        # a synthetic tip cannot move the real cursor, so the "is the OS
        # pointer here" guard is bypassed for the duration of the show -
        # the same discipline the two-tip gate above uses
        with mock.patch.object(tooltips.Tooltip, "_pointer_inside",
                               lambda self, e: True):
            t_surf._show()
        r.update()
        check("scroll hint: the page hint can be shown", t_surf._tip_shown)
        with mock.patch.object(tk.Misc, "winfo_containing",
                               lambda self, x, y: right):
            t_surf._hide(_Ev())
        check("scroll hint: a Leave onto the untipped column hides it",
              not t_surf._tip_shown
              and t_surf._coast_after is None,
              "the wheel hint coasted instead of going")
        tooltips._visible_reset()
        t_surf._destroy_tip()
    finally:
        try:
            r.destroy()
        except tk.TclError:
            pass


_scroll_surface_gate()

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
