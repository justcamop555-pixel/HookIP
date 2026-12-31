"""Laptop touchpad scrolling on Tk 9 (<TouchpadScroll>), and the conflicts
it exposed on every page.

The report: "fix scrollbar up/down and left/right is not work for laptop
than PC. search for any bugs and conflict in every pages."

On Tk 9 a laptop precision touchpad / high-resolution wheel does NOT send
<MouseWheel>: it sends <TouchpadScroll>, whose %D packs BOTH axes (dx in
the signed high 16 bits, dy in the signed low 16 bits) as pixel deltas.
HookIP bound only <MouseWheel>/<Button-4>/<Button-5>, so on a laptop every
walked label, card and frame was dead, and Tk's own class bindings stayed
armed for the same gesture on TouchpadScroll / Shift / Alt (a Treeview
moved 63 rows per notch, the Settings bar jumped the page, and a
TouchpadScroll over a dropdown changed its VALUE).

This suite pins the pure decoding helpers, the class takeover, and the
real widget behaviour (one step per gesture, both axes, bars, Treeview
rows, inputs, stamps).
"""
import os
import sys
import tempfile
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_tmp = tempfile.mkdtemp(prefix="touchpad_")
from hookip import config                                   # noqa: E402
config.APP_DIR = _tmp
config.SETTINGS_PATH = os.path.join(_tmp, "settings.json")
os.environ["LOCALAPPDATA"] = _tmp
os.environ["APPDATA"] = _tmp
from hookip import app as appmod                            # noqa: E402

Pass = Fail = 0


def check(name, cond, extra=""):
    global Pass, Fail
    if cond:
        Pass += 1
    else:
        Fail += 1
    print(f"{'PASS' if cond else 'FAIL'} {name} {extra}".rstrip(),
          flush=True)


def _pack(dx, dy):
    """Encode (dx, dy) the way Tk 9 packs <TouchpadScroll> %D (int32)."""
    raw = ((int(dx) & 0xFFFF) << 16) | (int(dy) & 0xFFFF)
    if raw >= 0x80000000:
        raw -= 0x100000000
    return raw


# ---------------------------------------------------------------- pure
def test_decoding():
    dec = appmod.App._precise_deltas
    check("touchpad: dy=-30 (down) is the raw 65506 form",
          dec(SimpleNamespace(delta=65506)) == (0, -30),
          str(dec(SimpleNamespace(delta=65506))))
    check("touchpad: dy=+30 (up) is the raw 30 form",
          dec(SimpleNamespace(delta=30)) == (0, 30),
          str(dec(SimpleNamespace(delta=30))))
    check("touchpad: dx=-30 (right) is the raw -1966080 form",
          dec(SimpleNamespace(delta=-1966080)) == (-30, 0),
          str(dec(SimpleNamespace(delta=-1966080))))
    check("touchpad: dx=+30 (left) is the raw 1966080 form",
          dec(SimpleNamespace(delta=1966080)) == (30, 0),
          str(dec(SimpleNamespace(delta=1966080))))
    raw = _pack(-7, 41)
    check("touchpad: both axes round-trip through one packed delta",
          dec(SimpleNamespace(delta=raw)) == (-7, 41),
          f"raw={raw} -> {dec(SimpleNamespace(delta=raw))}")
    check("touchpad: a zero/missing delta is (0, 0)",
          dec(SimpleNamespace(delta=0)) == (0, 0)
          and dec(SimpleNamespace()) == (0, 0), "")

    gt = appmod.App._touch_gesture
    check("touchpad: vertical down is one y move forward",
          gt(SimpleNamespace(delta=65506, state=0))
          == [("y", 1, 30, False)], "")
    check("touchpad: vertical up is one y move back",
          gt(SimpleNamespace(delta=30, state=0))
          == [("y", -1, 30, False)], "")
    check("touchpad: horizontal right is one x move forward",
          gt(SimpleNamespace(delta=-1966080, state=0))
          == [("x", 1, 30, False)], "")
    check("touchpad: horizontal left is one x move back",
          gt(SimpleNamespace(delta=1966080, state=0))
          == [("x", -1, 30, False)], "")
    diag = _pack(-20, -40)
    moves = gt(SimpleNamespace(delta=diag, state=0))
    check("touchpad: a diagonal swipe moves BOTH axes at once",
          sorted(moves) == [("x", 1, 20, False), ("y", 1, 40, False)],
          str(moves))
    check("touchpad: Shift swaps the axes (sideways gesture)",
          gt(SimpleNamespace(delta=65506, state=0x1))
          == [("x", 1, 30, False)], "")
    check("touchpad: Alt swaps the axes too",
          gt(SimpleNamespace(delta=65506, state=0x20000))
          == [("x", 1, 30, False)], "")
    check("touchpad: Ctrl is the fast flag",
          gt(SimpleNamespace(delta=65506, state=0x4))
          == [("y", 1, 30, True)], "")
    check("touchpad: the flip preference borrows the wheel",
          gt(SimpleNamespace(delta=65506, state=0), flip=True)
          == [("x", 1, 30, False)], "")
    check("touchpad: a zero delta asks for no move",
          gt(SimpleNamespace(delta=0, state=0)) == [], "")

    class _W:
        class _Tk:
            def __init__(self, sc):
                self.sc = sc

            def call(self, *a):
                return self.sc

        def __init__(self, sc):
            self.sc = sc
            self.tk = self._Tk(sc)

    step = appmod.App._touch_step_px
    check("touchpad: 30 px at 100% moves 30 px",
          step(_W(1.3333333333333333), 1, 30, False) == 30, "")
    check("touchpad: Ctrl makes the touchpad stroke 3x",
          step(_W(1.3333333333333333), 1, 30, True) == 90, "")
    check("touchpad: 150% scaling moves 1.5x as many device px",
          step(_W(2.0), 1, 30, False) == 45, "")
    check("touchpad: a tiny delta still moves at least one pixel",
          step(_W(1.3333333333333333), -1, 0, False) == -1, "")
    check("touchpad: an unknown scaling is clamped safely",
          step(_W(99.0), 1, 30, False) == 120
          and step(_W(0.01), 1, 30, False) == 15, "")


# ---------------------------------------------------------- class takeover
def test_class_takeover():
    import inspect
    src = inspect.getsource(appmod.App._own_class_wheel)
    check("takeover: clears MouseWheel/TouchpadScroll class scripts",
          'bind", _cls, "<MouseWheel>", ""' in src
          and "SCROLL_TAKEOVER_SEQS" in src
          and "SCROLL_TAKEOVER_CLASSES" in src, "")
    check("takeover: the extra sequences include TouchpadScroll",
          "<TouchpadScroll>" in appmod.App.SCROLL_TAKEOVER_SEQS
          and "<Shift-MouseWheel>" in appmod.App.SCROLL_TAKEOVER_SEQS
          and "<Alt-MouseWheel>" in appmod.App.SCROLL_TAKEOVER_SEQS, "")
    check("takeover: classes owned by Tk itself stay out of the takeover",
          "Listbox" in appmod.App.SCROLL_CLASS_OWNED
          and "Scrollbar" in appmod.App.SCROLL_CLASS_OWNED
          and "Listbox" not in appmod.App.SCROLL_TAKEOVER_CLASSES,
          "")
    try:
        root = tk.Tk()
        root.geometry("360x260+40+40")
    except Exception as exc:      # noqa: BLE001 - headless
        check("takeover UI: skipped when Tk unavailable",
              "Tk" in str(exc) or "tk" in str(exc), str(exc))
        return
    try:
        # creating one widget of each class seeds Tk's class bindings
        tk.Text(root, width=10, height=3).pack()
        ttk.Treeview(root, height=3).pack()
        ttk.Combobox(root, values=("a", "b")).pack()
        ttk.Spinbox(root, from_=0, to=5).pack()
        ttk.Scrollbar(root, orient="vertical").pack()
        tk.Listbox(root, height=2).pack()
        tk.Scrollbar(root, orient="vertical").pack()
        nb = ttk.Notebook(root)
        nb.pack()
        ttk.Frame(nb).pack()
        root.update()

        def _armed(cls, seq):
            return str(root.tk.call("bind", cls, seq) or "")

        had = {cls: _armed(cls, "<MouseWheel>")
               for cls in ("Text", "Treeview", "TScrollbar", "TCombobox")}
        check("takeover UI: Tk 9 really seeds class wheel scripts here",
              any(had.values()),
              str({k: bool(v) for k, v in had.items()}))
        app = appmod.App.__new__(appmod.App)
        app.root = root
        appmod.App._own_class_wheel(app)
        left = []
        for cls in appmod.App.SCROLL_TAKEOVER_CLASSES:
            for seq in appmod.App.SCROLL_TAKEOVER_SEQS:
                if _armed(cls, seq):
                    left.append(f"{cls}{seq}")
        check("takeover UI: every takeover class script is disarmed",
              not left, ", ".join(left[:4]))
        check("takeover UI: the popdown Listbox keeps its Tk wheel",
              bool(_armed("Listbox", "<MouseWheel>")), "")
        check("takeover UI: the classic Scrollbar keeps its Tk wheel",
              bool(_armed("Scrollbar", "<MouseWheel>")), "")
        check("takeover UI: TNotebook keeps its own tab cycling",
              bool(_armed("TNotebook", "<MouseWheel>")), "")
        check("takeover UI: the original scripts are recorded for tests",
              any(k.startswith("Text") for k in appmod.App.SCROLL_CLASS_BINDINGS)
              or any(k.startswith("Treeview")
                     for k in appmod.App.SCROLL_CLASS_BINDINGS),
              str(sorted(appmod.App.SCROLL_CLASS_BINDINGS)[:4]))
        # a class seeded AFTER the first call must be caught by the next
        # pane's arming pass (the old early-return skipped it)
        root.tk.call("bind", "Treeview", "<TouchpadScroll>", "# late seed")
        appmod.App._own_class_wheel(app)
        check("takeover UI: a late-seeded class script is cleared on re-run",
              _armed("Treeview", "<TouchpadScroll>") == "", "")
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass


# ----------------------------------------------------- functional widgets
def test_widgets():
    try:
        root = tk.Tk()
        root.geometry("420x320+50+50")
    except Exception as exc:      # noqa: BLE001 - headless
        check("touchpad widgets: skipped when Tk unavailable",
              "Tk" in str(exc) or "tk" in str(exc), str(exc))
        return
    try:
        app = appmod.App.__new__(appmod.App)
        app.root = root
        appmod.App._own_class_wheel(app)
        appmod.App._install_wheel_net(app)

        calls_px = []
        calls_step = []
        real_px = appmod.App._scroll_pane_px
        real_step = appmod.App._scroll_pane

        def _spy_px(pane, axis, px):
            calls_px.append((axis, int(px)))
            return real_px(pane, axis, px)

        def _spy_step(pane, axis, direction, fast=False, multiplier=3):
            calls_step.append((axis, int(direction), bool(fast),
                               int(multiplier)))
            return real_step(pane, axis, direction, fast, multiplier)

        def _reset():
            calls_px.clear()
            calls_step.clear()
            appmod._WHEEL_CLAIM_EVENT[0] = None
            appmod._WHEEL_CLAIMED.clear()

        def _gen(w, seq, **kw):
            w.event_generate(seq, when="now", **kw)
            root.update()

        # ---------------------------- walked pane: label + Text
        fr = tk.Frame(root)
        fr.pack(fill="both", expand=True)
        # PACK THE BARS BEFORE THE TEXT (the rule _vscrollbar documents):
        # on Tk 9 an expand=True widget packed FIRST claims the cavity and
        # a bar packed after it stays 1x1 and UNMAPPED (measured).
        txt = tk.Text(fr, wrap="none", height=8)
        vbar = appmod.App._vscrollbar(fr, txt)
        hbar = appmod.App._hscrollbar(fr, txt)
        vbar.pack(side="right", fill="y")
        hbar.pack(side="bottom", fill="x")
        lbl = tk.Label(fr, text="label")
        lbl.pack(side="top", anchor="w")
        txt.pack(side="left", fill="both", expand=True)
        txt.insert("1.0", ("line " + "x" * 300 + "\n") * 400)
        appmod.App._bind_pane_wheel(app, fr, txt)
        root.update()
        txt.yview_moveto(0.2)
        txt.xview_moveto(0.0)
        root.update()
        appmod.App._scroll_pane_px = staticmethod(_spy_px)
        appmod.App._scroll_pane = staticmethod(_spy_step)
        try:
            scale_px = appmod.App._touch_step_px(lbl, 1, 30, False, 3)
            _reset()
            y0 = txt.yview()[0]
            _gen(lbl, "<TouchpadScroll>", delta=65506, x=2, y=2)
            check("touchpad: a walked label moves the pane, once",
                  txt.yview()[0] > y0
                  and calls_px == [("y", scale_px)]
                  and not calls_step,
                  f"{y0:.4f}->{txt.yview()[0]:.4f} px={calls_px} "
                  f"step={calls_step}")

            _reset()
            x0, y0 = txt.xview()[0], txt.yview()[0]
            _gen(lbl, "<TouchpadScroll>", delta=65506, state=0x1,
                 x=2, y=2)
            check("touchpad: Shift swaps a vertical swipe to sideways",
                  txt.xview()[0] > x0 and txt.yview()[0] == y0
                  and calls_px == [("x", scale_px)],
                  f"x{x0:.4f}->{txt.xview()[0]:.4f} y{y0:.4f}->"
                  f"{txt.yview()[0]:.4f} {calls_px}")

            _reset()
            x0, y0 = txt.xview()[0], txt.yview()[0]
            _gen(lbl, "<TouchpadScroll>", delta=_pack(-20, -40),
                 x=2, y=2)
            check("touchpad: one diagonal event moves BOTH axes",
                  txt.yview()[0] > y0 and txt.xview()[0] > x0
                  and len(calls_px) == 2
                  and {a for a, _ in calls_px} == {"x", "y"},
                  f"{calls_px}")

            _reset()
            y0 = txt.yview()[0]
            _gen(lbl, "<TouchpadScroll>", delta=65506, state=0x4,
                 x=2, y=2)
            fast_px = appmod.App._touch_step_px(lbl, 1, 30, True, 3)
            check("touchpad: Ctrl is the 3x fast stroke",
                  calls_px == [("y", fast_px)] and fast_px == scale_px * 3,
                  f"{calls_px} vs {fast_px}")

            # a vertical wheel over the label still uses the notch path
            _reset()
            y0 = txt.yview()[0]
            _gen(lbl, "<MouseWheel>", delta=-120, x=2, y=2)
            check("wheel: a classic notch still steps 3 lines, once",
                  txt.yview()[0] > y0
                  and calls_step == [("y", 1, False, 3)]
                  and not calls_px,
                  f"{calls_step} {calls_px}")

            # ---------------------- bars: single step + arrow contract
            txt.yview_moveto(0.4)
            root.update()
            _reset()
            y0 = txt.yview()[0]
            _gen(vbar, "<MouseWheel>", delta=-120, x=5,
                 y=max(1, vbar.winfo_height() // 2))
            check("wheel: a notch over the vertical bar steps ONCE",
                  txt.yview()[0] > y0
                  and calls_step == [("y", 1, False, 3)],
                  f"{y0:.4f}->{txt.yview()[0]:.4f} {calls_step}")
            _reset()
            txt.yview_moveto(0.4)
            root.update()
            y0 = txt.yview()[0]
            _gen(vbar, "<TouchpadScroll>", delta=65506, x=5,
                 y=max(1, vbar.winfo_height() // 2))
            check("touchpad: a swipe over the vertical bar steps ONCE",
                  txt.yview()[0] > y0 and len(calls_px) == 1
                  and calls_px[0][0] == "y" and calls_px[0][1] > 0,
                  f"{calls_px}")
            # spinning DOWN over the TOP arrow goes UP (the arrow wins)
            _reset()
            txt.yview_moveto(0.4)
            root.update()
            y0 = txt.yview()[0]
            _gen(vbar, "<MouseWheel>", delta=-120, x=5, y=2)
            check("wheel: the TOP arrow wins the direction (scrolls UP)",
                  txt.yview()[0] < y0
                  and calls_step and calls_step[0][1] == -1,
                  f"{y0:.4f}->{txt.yview()[0]:.4f} {calls_step}")
            _reset()
            txt.yview_moveto(0.4)
            root.update()
            y0 = txt.yview()[0]
            _gen(vbar, "<TouchpadScroll>", delta=65506, x=5, y=2)
            check("touchpad: the TOP arrow wins the direction too",
                  txt.yview()[0] < y0, f"{y0:.4f}->{txt.yview()[0]:.4f}")

            # horizontal bar: plain wheel + arrows + touchpad both axes
            # THE TROUGH IS BETWEEN THE 17 px END ARROWS: a press in the
            # arrow strip follows the arrow, not the wheel (the old probe
            # aimed at the middle, only clear of the arrows on a wide bar).
            hmid = 17 + max(0, hbar.winfo_width() - 34) // 2
            txt.xview_moveto(0.5)
            root.update()
            _reset()
            x0 = txt.xview()[0]
            _gen(hbar, "<MouseWheel>", delta=-120, x=hmid, y=4)
            check("wheel: a notch over the horizontal bar steps ONCE",
                  txt.xview()[0] > x0
                  and calls_step == [("x", 1, False, 3)],
                  f"{x0:.4f}->{txt.xview()[0]:.4f} {calls_step}")
            _reset()
            txt.xview_moveto(0.5)
            root.update()
            x0 = txt.xview()[0]
            _gen(hbar, "<MouseWheel>", delta=-120, x=2, y=4)
            check("wheel: the LEFT arrow on the horizontal bar goes LEFT",
                  txt.xview()[0] < x0
                  and calls_step and calls_step[0][1] == -1,
                  f"{x0:.4f}->{txt.xview()[0]:.4f} {calls_step}")
            _reset()
            txt.xview_moveto(0.5)
            root.update()
            x0 = txt.xview()[0]
            _gen(hbar, "<MouseWheel>", delta=120,
                 x=max(1, hbar.winfo_width() - 2), y=4)
            check("wheel: the RIGHT arrow on the horizontal bar goes RIGHT",
                  txt.xview()[0] > x0
                  and calls_step and calls_step[0][1] == 1,
                  f"{x0:.4f}->{txt.xview()[0]:.4f} {calls_step}")
            _reset()
            txt.xview_moveto(0.5)
            root.update()
            x0 = txt.xview()[0]
            _gen(hbar, "<TouchpadScroll>", delta=_pack(-30, 0),
                 x=max(1, hbar.winfo_width() // 2), y=4)
            check("touchpad: horizontal swipe over the h bar goes right",
                  txt.xview()[0] > x0 and len(calls_px) == 1
                  and calls_px[0][0] == "x" and calls_px[0][1] > 0,
                  f"{calls_px}")
            _reset()
            txt.xview_moveto(0.5)
            root.update()
            x0 = txt.xview()[0]
            _gen(hbar, "<TouchpadScroll>", delta=65506,
                 x=max(1, hbar.winfo_width() // 2), y=4)
            check("touchpad: vertical swipe over the h bar goes sideways",
                  txt.xview()[0] > x0 and len(calls_px) == 1
                  and calls_px[0][0] == "x",
                  f"{calls_px}")
            fr.destroy()

            # arrow_h=0 bar (the dashboard's) still answers wheel + touchpad
            fr3 = tk.Frame(root)
            fr3.pack(fill="both", expand=True)
            cv2 = tk.Canvas(fr3, bg="#101010", highlightthickness=0)
            cv2.configure(scrollregion=(0, 0, 200, 3000))
            bar0 = appmod.App._vscrollbar(fr3, cv2, arrow_h=0)
            bar0.pack(side="right", fill="y")
            cv2.pack(side="left", fill="both", expand=True)
            root.update()
            cv2.yview_moveto(0.3)
            root.update()
            _reset()
            y0 = cv2.yview()[0]
            _gen(bar0, "<MouseWheel>", delta=-120, x=5,
                 y=max(1, bar0.winfo_height() // 2))
            check("wheel: an arrow_h=0 bar (dashboard) still scrolls",
                  cv2.yview()[0] > y0 and len(calls_step) == 1,
                  f"{calls_step}")
            _reset()
            cv2.yview_moveto(0.3)
            root.update()
            y0 = cv2.yview()[0]
            _gen(bar0, "<TouchpadScroll>", delta=65506, x=5,
                 y=max(1, bar0.winfo_height() // 2))
            check("touchpad: an arrow_h=0 bar still scrolls",
                  cv2.yview()[0] > y0 and len(calls_px) == 1,
                  f"{calls_px}")
            fr3.destroy()

            # ---------------------------- Treeview rows and columns
            fr4 = tk.Frame(root, width=260, height=180)
            fr4.pack(fill="both", expand=True)
            tv = ttk.Treeview(fr4, columns=("a", "b"), show="headings",
                              height=8)
            tv.heading("a", text="A")
            tv.heading("b", text="B")
            tv.column("a", width=260, stretch=False)
            tv.column("b", width=420, stretch=False)
            for i in range(200):
                tv.insert("", "end", values=(f"row {i}", "y" * 40))
            tv.pack(fill="both", expand=True)
            appmod.App._bind_pane_wheel(app, tv, tv)
            root.update()
            rowpx = appmod.App._tree_row_px(tv)
            per = max(1, int(60 // rowpx))
            _reset()
            tv.yview_moveto(0.2)
            root.update()
            y0 = tv.yview()[0]
            _gen(tv, "<MouseWheel>", delta=-120, x=30, y=40)
            rows = (tv.yview()[0] - y0) * 200
            check("wheel: a Treeview notch moves ~3 ROWS, not 60",
                  abs(rows - per) <= 1.2 and len(calls_step) == 1,
                  f"rows={rows:.2f} want={per} calls={calls_step}")

            _reset()
            tv.yview_moveto(0.2)
            root.update()
            y0 = tv.yview()[0]
            _gen(tv, "<TouchpadScroll>", delta=_pack(0, -300),
                 x=30, y=40)
            want_rows = int(round(300 * appmod.App._wheel_scale(tv))) // rowpx
            rows = (tv.yview()[0] - y0) * 200
            check("touchpad: a Treeview swipe moves pixels as ROWS",
                  len(calls_px) == 1 and want_rows >= 1
                  and abs(rows - want_rows) <= 1.2,
                  f"rows={rows:.2f} want={want_rows} rowpx={rowpx}")

            # slow swipe: small events accumulate instead of being dropped
            _reset()
            tv.yview_moveto(0.2)
            root.update()
            y0 = tv.yview()[0]
            setattr(tv, "_hookip_px_acc", {})
            moved = []
            for _i in range(12):
                _gen(tv, "<TouchpadScroll>", delta=_pack(0, -10),
                     x=30, y=40)
                moved.append(round((tv.yview()[0] - y0) * 200, 2))
            rows_end = moved[-1]
            want_end = int(round(12 * 10 * appmod.App._wheel_scale(tv))) // rowpx
            check("touchpad: slow Treeview swipes accumulate (never dropped)",
                  rows_end >= max(1, want_end - 1)
                  and all(b >= a for a, b in zip(moved, moved[1:])),
                  f"want>={want_end} path={moved}")

            _reset()
            tv.xview_moveto(0.0)
            root.update()
            x0 = tv.xview()[0]
            _gen(tv, "<TouchpadScroll>", delta=_pack(-40, 0),
                 x=30, y=40)
            check("touchpad: a Treeview horizontal swipe scrolls sideways",
                  tv.xview()[0] > x0 and len(calls_px) == 1
                  and calls_px[0][0] == "x",
                  f"{x0:.4f}->{tv.xview()[0]:.4f} {calls_px}")
            fr4.destroy()

            # ---------------------------- inputs move the page, not VALUE
            fr5 = tk.Frame(root)
            fr5.pack(fill="both", expand=True)
            cv3 = tk.Canvas(fr5, bg="#101010", highlightthickness=0)
            cv3.pack(fill="both", expand=True)
            inner = tk.Frame(cv3, bg="#101010")
            win = cv3.create_window((0, 0), window=inner, anchor="nw")
            for i in range(80):
                tk.Label(inner, text=f"setting {i}",
                         bg="#101010").pack(anchor="w")
            combo = ttk.Combobox(inner, values=("alpha", "beta", "gamma"),
                                 state="readonly")
            combo.current(0)
            combo.pack(anchor="w")
            root.update()
            cv3.itemconfigure(win, width=300)
            cv3.configure(scrollregion=cv3.bbox("all"))
            root.update()
            appmod.App._bind_pane_wheel(app, inner, cv3)
            root.update()
            cv3.yview_moveto(0.1)
            root.update()
            _reset()
            v0 = combo.get()
            y0 = cv3.yview()[0]
            _gen(combo, "<TouchpadScroll>", delta=65506, x=3, y=3)
            check("touchpad: over a dropdown moves the PAGE, keeps VALUE",
                  cv3.yview()[0] > y0 and combo.get() == v0
                  and len(calls_px) == 1 and calls_px[0][0] == "y",
                  f"{y0:.4f}->{cv3.yview()[0]:.4f} value={combo.get()!r} "
                  f"{calls_px}")
            _reset()
            y0 = cv3.yview()[0]
            _gen(combo, "<MouseWheel>", delta=-120, x=3, y=3)
            check("wheel: over a dropdown is still one page step",
                  cv3.yview()[0] > y0 and combo.get() == v0
                  and len(calls_step) == 1,
                  f"{calls_step} value={combo.get()!r}")

            # ---------------------------- stamp survives an input break
            stamps = []
            fr6 = tk.Frame(root)
            fr6.pack(fill="both", expand=True)
            ent = tk.Entry(fr6)
            ent.pack()
            appmod.App._bind_scroll_stamp(fr6, lambda _e=None:
                                          stamps.append(1))
            appmod.App._bind_input_wheel(ent, cv3)
            root.update()
            _reset()
            y0 = cv3.yview()[0]
            _gen(ent, "<TouchpadScroll>", delta=65506, x=3, y=3)
            check("touchpad: the pump stamp fires before an input's break",
                  len(stamps) >= 1 and cv3.yview()[0] > y0,
                  f"stamps={len(stamps)} y={y0:.4f}->{cv3.yview()[0]:.4f}")
            fr6.destroy()
            fr5.destroy()
        finally:
            appmod.App._scroll_pane_px = staticmethod(real_px)
            appmod.App._scroll_pane = staticmethod(real_step)
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass


test_decoding()
test_class_takeover()
test_widgets()

try:
    import shutil
    shutil.rmtree(_tmp, ignore_errors=True)
except Exception:      # noqa: BLE001 - cleanup must never fail the suite
    pass

print(f"Summary: {Pass}/{Pass + Fail} passed")
sys.exit(1 if Fail else 0)
