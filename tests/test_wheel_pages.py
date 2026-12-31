"""The wheel over a form must move the PAGE, not the control under it.

Reported: "wheel scroll didnt applied to setting page unless others tab".

Measured on the real window before the fix: a notch over a label, a button,
a tick box or a frame moved the Settings page one step, while a notch over
any of its 4 text boxes or 3 dropdowns moved NOTHING - Tk delivers
<MouseWheel> to the widget under the pointer and it never bubbles up, and
Tk's own class binding answers a notch over an input by walking a dropdown
through its values / moving a text caret. So the form was dead exactly
where the user's pointer usually is. A wheel over a Scrollbar is a different
case: that one owns its wheel and must keep it.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import tkinter as tk                                        # noqa: E402

from hookip import app as appmod, config                   # noqa: E402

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


tmp = tempfile.mkdtemp(prefix="wheel_")
config.APP_DIR = tmp
config.SETTINGS_PATH = os.path.join(tmp, "settings.json")
# NO DIAGNOSTICS CONSENT CARD DURING THE MEASUREMENT. App() schedules one
# ~1.2 s after launch (and it re-arms 2.5 s later), and it calls grab_set()
# on a Toplevel - which moves the keyboard focus OFF the entry this suite
# just focus_force()d. Measured: the suite takes ~8 s, so the card landed
# in the middle of the focus check about one run in four and the failure
# read `after=.!toplevel.!frame2.!button2` - the card's own button, not
# anything the wheel did. Answering the question in the temp config is the
# same thing the diag suites do, and it is the honest thing here: the
# promise under test is "a wheel notch does not move the focus", not "the
# app never shows its first-run card".
try:
    _cfg = config.Config()
    _cfg.diag_consent_asked = True
    _cfg.save()
except Exception:          # noqa: BLE001 - a prefs write must not kill the suite
    pass
# ISOLATE THE PROCESS TOO: this suite measures real geometry, and when a
# user's real HookIP window happened to be on screen the synthetic notches
# landed on ITS widgets - the one-step checks then read 0.3749 instead of
# the 0.0286 a page step is, and the suite failed for a reason that had
# nothing to do with the code. The tests must never depend on what else is
# running on the desktop.
os.environ["LOCALAPPDATA"] = tmp
os.environ["APPDATA"] = tmp

root = tk.Tk()
win = appmod.App(root)
root.deiconify()
for _ in range(25):
    root.update()


def page(name):
    for tab in win.nb.tabs():
        if name in str(win.nb.tab(tab, "text")):
            win.nb.select(tab)
    root.geometry("820x720+40+30")
    for _ in range(35):
        root.update()


def settle_region(canvas, timeout=3.0):
    """Wait until the form's scrollregion stops CHANGING.

    The Settings form is built lazily and its height converges over a few
    coalesced passes; a notch measured mid-build divides 60 px by a region
    that is still growing, so the same gesture read 0.0184, 0.0286 and
    0.0650 in consecutive runs. A user can only wheel the page once it is
    on screen, so the check waits for the same condition.
    """
    import time as _t
    last = None
    stable = 0
    deadline = _t.monotonic() + timeout
    while _t.monotonic() < deadline:
        root.update()
        cur = str(canvas.cget("scrollregion"))
        if cur == last:
            stable += 1
            if stable >= 6:
                return cur
        else:
            last = cur
            stable = 0
        _t.sleep(0.02)
    return last


def notch(widget, **kw):
    """One notch over `widget`; returns how far the shared canvas moved."""
    canvas = win._settings_canvas
    settle_region(canvas)
    canvas.yview_moveto(0.0)
    root.update()
    before = canvas.yview()[0]
    widget.event_generate("<MouseWheel>", delta=-120, x=2, y=2, **kw)
    for _ in range(4):
        root.update()
    return canvas.yview()[0] - before


try:
    page("Settings")
    canvas = win._settings_canvas
    inner = next(k for k in canvas.winfo_children()
                 if isinstance(k, tk.Frame) and k.winfo_children())
    groups = {}

    def walk(w):
        k = w.winfo_class()
        if k in ("Label", "Button", "TCheckbutton", "TCombobox", "TEntry",
                  "Frame"):
            groups.setdefault(k, []).append(w)
        for c in w.winfo_children():
            walk(c)

    walk(inner)
    check("the Settings form has inputs to test",
          "TCombobox" in groups and "TEntry" in groups,
          str(sorted(groups)))

    steps = {k: round(notch(groups[k][0]), 4) for k in sorted(groups)}
    check("a notch over ANY control scrolls the Settings page",
          all(v > 0 for v in steps.values()), str(steps))
    check("one notch is ONE step, on inputs too",
          len(set(steps.values())) == 1, str(sorted(set(steps.values()))))
    check("...and it is one gesture per notch, not two",
          all(v <= steps.get("Label", 1) * 1.2 for v in steps.values()),
          str(steps))

    # THE CONTROL MUST NOT CHANGE: the value and the focus stay put
    combo = groups["TCombobox"][0]
    _was = combo.get()
    notch(combo)
    check("the wheel never changes a dropdown's VALUE",
          combo.get() == _was, f"{_was!r} -> {combo.get()!r}")
    entry = groups["TEntry"][0]
    entry.delete(0, "end")
    entry.insert(0, "8081")
    # THE FOCUS MUST BE *THIS* ENTRY BEFORE THE NOTCH. A focus_force that
    # has not settled yet (the battery runs this suite right after a heavy
    # one) left focus_before None, and a typeless grab during the notch
    # then took it - "focus LOST" with no app fault behind it. Wait for it,
    # and judge the promise: the entry kept BOTH its value and the focus.
    # THE APP WINDOW MUST OWN THE FOCUS BEFORE THE ENTRY CAN. focus_force
    # on a child cannot work while another window is active (the battery
    # runs this suite next to whatever else is on the desktop), and the
    # check then failed on its PRECONDITION with the value and the focus
    # both perfectly right.
    #
    # NO PEEKING THROUGH A PEER'S WINDOW: under the full battery a sibling
    # suite leaves its own Toplevel behind and `focus_get()` answers with
    # a widget inside IT (measured: before=.!toplevel2.!frame2.!button2),
    # which says nothing about this form's entry. The promise being tested
    # is "the notch does not MOVE the focus away from this entry", so the
    # comparison is against the entry itself, however the desktop is
    # arranged - a window that steals focus and a wheel that steals focus
    # are different failures, and only the second one belongs here.
    for _ in range(6):
        try:
            entry.focus_force()
            root.update()
        except tk.TclError:
            pass
        if root.focus_get() is entry:
            break
    focus_before = root.focus_get()
    notch(entry)
    check("the wheel leaves a text box and its focus alone",
          entry.get() == "8081" and root.focus_get() is entry,
          f"{entry.get()!r} before={focus_before} "
          f"after={root.focus_get()}")

    # the claim must follow the modifiers Tk sends
    seen = []
    _gs = appmod.App._scroll_pane

    def _spy(pane, axis, direction, ctrl=False, multiplier=3):
        seen.append(ctrl)
        return _gs(pane, axis, direction, ctrl, multiplier)

    setattr(appmod.App, "_scroll_pane", staticmethod(_spy))
    try:
        notch(entry, state=0x0004)          # Control held
    finally:
        setattr(appmod.App, "_scroll_pane", staticmethod(_gs))
    check("Ctrl+wheel over an input is still the fast gesture",
          seen == [True], str(seen))

    # A SCROLLBAR OWNS ITS WHEEL: the exclusions box must not drag the page
    ex = win.excl_text
    ex.delete("1.0", "end")
    ex.insert("1.0", "\n".join(f"line {i}" for i in range(300)))
    root.update()
    bar = next(c for c in ex.master.winfo_children()
               if "Scrollbar" in c.winfo_class())
    canvas.yview_moveto(0.0)
    root.update()
    page_before, box_before = canvas.yview()[0], ex.yview()[0]
    # Aim at the TROUGH, clear of the 17 px END ARROWS (clam's arrow box
    # is larger than the 15 px heuristic): a press inside the arrow strip
    # follows the arrow, and spinning DOWN over the BOTTOM arrow goes to
    # the bottom of the box. On a tiny bar every pixel is an arrow.
    _h = bar.winfo_height()
    bar.event_generate("<MouseWheel>", delta=-120, x=2,
                       y=max(1, min(_h - 18, _h // 2)) if _h > 36
                       else 1)
    for _ in range(4):
        root.update()
    check("a notch over the exclusions bar moves the BOX, not the page",
          ex.yview()[0] > box_before and canvas.yview()[0] == page_before,
          f"box {box_before:.3f}->{ex.yview()[0]:.3f} "
          f"page {page_before:.3f}->{canvas.yview()[0]:.3f}")

    # the panes that scroll themselves keep doing so
    for i in range(400):
        win.log.info(f"a probe line {i} for the wheel gate")
    page("Activity log")
    lt = win.log_text
    before = lt.yview()[0]
    lt.event_generate("<MouseWheel>", delta=-120, x=2, y=2)
    for _ in range(4):
        root.update()
    check("the Activity log still answers its own wheel",
          lt.yview()[0] != before, f"{before:.3f} -> {lt.yview()[0]:.3f}")
    # A WIDGET THE WALK NEVER SAW MUST STILL SCROLL. This is the
    # "on some computers the wheel does nothing" half: the pages disarm
    # Tk's own class bindings, so anything whose handler the walk missed
    # (a lazy tab, a row built by a refresh) is stone deaf - and which
    # widgets escape a walk depends on BUILD ORDER, so the same build
    # scrolls on one machine and not on another. Measured before the net:
    # a label added after the walk moved nothing at all.
    late = tk.Label(lt.master, text="a late row", bg="#101010")
    late.pack()
    root.update()
    check("a late widget really has no handler of its own",
          getattr(late, "_hookip_wheel_pane", None) is None, "")
    lt.yview_moveto(0.30)
    root.update()
    late_before = lt.yview()[0]
    late.event_generate("<MouseWheel>", delta=-120, x=2, y=2)
    for _ in range(4):
        root.update()
    check("a notch over a widget the walk missed still scrolls the page",
          lt.yview()[0] > late_before,
          f"{late_before:.4f} -> {lt.yview()[0]:.4f}")

    # ...AND THE NET MUST NOT ANSWER TWICE. Tk hands every binding its
    # OWN event object, so a net that judged "already handled" by object
    # identity fired anyway: one FAQ notch then moved 0.0081 instead of
    # 0.0040, and a notch over the form also dragged the exclusions box.
    # COUNT THE STEPS: measuring distance cannot tell a double step from
    # a bigger step, and the log pane snaps its own view, so the number
    # of `_scroll_pane` calls per notch is the honest assertion.
    _calls = []
    _real_step = appmod.App._scroll_pane

    def _count_step(*a, **k):
        _calls.append(a[0])
        return _real_step(*a, **k)

    walked = lt
    walked.yview_moveto(0.30)
    root.update()
    appmod.App._scroll_pane = staticmethod(_count_step)
    try:
        walked.event_generate("<MouseWheel>", delta=-120, x=2, y=2)
        for _ in range(4):
            root.update()
    finally:
        appmod.App._scroll_pane = staticmethod(_real_step)
    check("a walked widget steps ONCE per notch, the net stays silent",
          len(_calls) == 1, f"{len(_calls)} step(s): {[str(c)[-14:] for c in _calls]}")

    # and a walked widget must never drag a nested box on the way past
    ex.yview_moveto(0.0)
    canvas.yview_moveto(0.0)
    root.update()
    box_before = ex.yview()[0]
    inner.event_generate("<MouseWheel>", delta=-120, x=2, y=2)
    for _ in range(4):
        root.update()
    check("a notch over the form leaves the exclusions box alone",
          ex.yview()[0] == box_before,
          f"box {box_before:.3f} -> {ex.yview()[0]:.3f}")

    # ---------------- laptop touchpad (<TouchpadScroll>) on the real app
    page("Settings")
    settle_region(canvas)

    def _settle(n=8):
        for _ in range(n):
            root.update()
            root.update_idletasks()

    def _tp_over(widget):
        """One 30 px downward <TouchpadScroll> over `widget`."""
        canvas.yview_moveto(0.0)
        root.update()
        calls = []
        real = appmod.App._scroll_pane_px

        def spy(pane, axis, px):
            calls.append((str(pane), axis, int(px)))
            return real(pane, axis, px)
        appmod.App._scroll_pane_px = staticmethod(spy)
        try:
            before = canvas.yview()[0]
            widget.event_generate("<TouchpadScroll>", when="now",
                                  delta=65506, x=2, y=2)
            _settle(4)
            moved = canvas.yview()[0] - before
        finally:
            appmod.App._scroll_pane_px = staticmethod(real)
        return moved, calls

    tp_seen = {}
    tp_calls = {}
    _combo_was = combo.get()
    for _nm, _w in (("Label", groups["Label"][0]), ("TEntry", entry),
                    ("TCombobox", combo)):
        _moved, _calls = _tp_over(_w)
        tp_seen[_nm] = round(_moved, 4)
        tp_calls[_nm] = len(_calls)
        check(f"touchpad: a swipe over a {_nm} scrolls the Settings page",
              _moved > 0 and len(_calls) == 1
              and _calls[0][1] == "y"
              and _calls[0][2] == appmod.App._touch_step_px(
                  _w, 1, 30, False, 3)
              and combo.get() == _combo_was,
              f"moved={_moved:.4f} calls={_calls} value={combo.get()!r}")
    check("touchpad: every Settings control moves the page ONCE",
          len(set(tp_seen.values())) == 1
          and all(n == 1 for n in tp_calls.values()),
          f"{tp_seen} calls={tp_calls}")

    # the Settings VERTICAL BAR: one wheel step == one canvas page step
    vbar = next((c for c in canvas.master.winfo_children()
                 if "Scrollbar" in c.winfo_class()), None)
    if vbar is not None and vbar.winfo_ismapped():
        _real_pane = appmod.App._scroll_pane
        canvas.yview_moveto(0.0)
        root.update()
        _y = canvas.yview()[0]
        _real_pane(canvas, "y", 1, False, 3)
        root.update()
        _one_page = canvas.yview()[0] - _y
        _bar_calls = []
        _bar_px = []

        def _spy_pane(pane, axis, direction, fast=False, multiplier=3):
            _bar_calls.append((axis, int(direction), bool(fast)))
            return _real_pane(pane, axis, direction, fast, multiplier)

        def _spy_px(pane, axis, px):
            _bar_px.append((axis, int(px)))
            return _real_px(pane, axis, px)
        _real_px = appmod.App._scroll_pane_px
        _bh = vbar.winfo_height()
        _mid = max(18, min(_bh - 18, _bh // 2)) if _bh > 36 else 1
        canvas.yview_moveto(0.0)
        root.update()
        _y = canvas.yview()[0]
        appmod.App._scroll_pane = staticmethod(_spy_pane)
        try:
            vbar.event_generate("<MouseWheel>", when="now", delta=-120,
                                x=5, y=_mid)
            _settle(3)
        finally:
            appmod.App._scroll_pane = staticmethod(_real_pane)
        _bar_delta = canvas.yview()[0] - _y
        check("wheel: the Settings bar notch is ONE page step (no triple)",
              abs(_bar_delta - _one_page) < 1e-4
              and len(_bar_calls) == 1,
              f"bar={_bar_delta:.4f} page={_one_page:.4f} "
              f"calls={_bar_calls}")
        canvas.yview_moveto(0.0)
        root.update()
        _y = canvas.yview()[0]
        appmod.App._scroll_pane_px = staticmethod(_spy_px)
        try:
            vbar.event_generate("<TouchpadScroll>", when="now",
                                delta=65506, x=5, y=_mid)
            _settle(3)
        finally:
            appmod.App._scroll_pane_px = staticmethod(_real_px)
        check("touchpad: the Settings bar moves the canvas once",
              canvas.yview()[0] > _y and len(_bar_px) == 1
              and _bar_px[0][0] == "y"
              and _bar_px[0][1] == appmod.App._touch_step_px(
                  canvas, 1, 30, False, 3),
              f"moved={canvas.yview()[0] - _y:.4f} px={_bar_px}")
    else:
        check("wheel: the Settings vertical bar is present to measure",
              False, "bar missing/unmapped")

    # the page scroll hints must not promise keys nobody bound
    for _nm, _attr in (("Settings", "_settings_canvas"),
                       ("Dashboard", "_dash_canvas")):
        _cv = getattr(win, _attr, None)
        _tip = getattr(_cv, "_hookip_tooltip", None) if _cv is not None \
            else None
        _txt = str(getattr(_tip, "text", "") or "")
        check(f"tooltip: the {_nm} page hint is honest about scrolling",
              "wheel" in _txt.lower() and "touchpad" in _txt.lower()
              and "Page Up" not in _txt and "Page Down" not in _txt,
              _txt[:90])

    # Activity log + Diagnostics: a wheel/touchpad over the TEXT/table
    # stamps the pump's follow grace (before, only the bars stamped)
    page("Activity log")
    lt = win.log_text
    _settle(3)
    win._log_scroll_at = 0.0
    lt.event_generate("<MouseWheel>", delta=-120, x=2, y=2)
    _settle(2)
    _mw_stamp = win._log_scroll_at > 0.0
    win._log_scroll_at = 0.0
    lt.event_generate("<TouchpadScroll>", delta=65506, x=2, y=2)
    _settle(2)
    _tp_stamp = win._log_scroll_at > 0.0
    check("log: wheel/touchpad over the Text stamps the follow grace",
          _mw_stamp and _tp_stamp,
          f"mouse={_mw_stamp} touchpad={_tp_stamp}")

    page("Diagnostics")
    if not hasattr(win, "diag_tree"):
        try:
            win._build_diag_tab()
        except Exception:      # noqa: BLE001 - report below
            pass
    _dt = getattr(win, "diag_tree", None)
    if _dt is not None:
        win._diag_scroll_at = 0.0
        _dt.event_generate("<MouseWheel>", delta=-120, x=5, y=5)
        _settle(2)
        _dm = win._diag_scroll_at > 0.0
        win._diag_scroll_at = 0.0
        _dt.event_generate("<TouchpadScroll>", delta=65506, x=5, y=5)
        _settle(2)
        check("diagnostics: wheel/touchpad stamps the results-pump grace",
              _dm and win._diag_scroll_at > 0.0,
              f"mouse={_dm} touchpad={win._diag_scroll_at > 0.0}")
    else:
        check("diagnostics: wheel/touchpad stamps the results-pump grace",
              False, "diag_tree missing")

    # FAQ: a search with no long result must hide the now-useless bar
    page("FAQ")
    ft = win.faq_text
    fbar = next((c for c in ft.master.winfo_children()
                 if "Scrollbar" in c.winfo_class()), None)
    if fbar is not None:
        win.faq_search.delete(0, "end")
        win.faq_search.insert(0, "zzzz-no-such-answer")
        win._faq_fill()
        _settle(10)
        _hidden = fbar.winfo_manager() == ""
        win.faq_search.delete(0, "end")
        win._faq_fill()
        _settle(10)
        check("FAQ: the bar hides when a filter leaves nothing to scroll",
              _hidden and fbar.winfo_manager() == "pack",
              f"filtered={_hidden!r} restored={fbar.winfo_manager()!r}")
    else:
        check("FAQ: the bar hides when a filter leaves nothing to scroll",
              False, "no bar found")

    # Exclusions: a short list hides its bar, a long one shows it
    page("Settings")
    _ex_bar = next((c for c in ex.master.winfo_children()
                    if "Scrollbar" in c.winfo_class()), None)
    if _ex_bar is not None:
        ex.delete("1.0", "end")
        ex.insert("1.0", "alpha.test\nbeta.test")
        win._update_excl_count()
        _settle(10)
        _ex_hidden = _ex_bar.winfo_manager() == ""
        ex.delete("1.0", "end")
        ex.insert("1.0", "\n".join(f"line {i}.test" for i in range(120)))
        win._update_excl_count()
        _settle(10)
        check("exclusions: the bar hides for a short list and returns",
              _ex_hidden and _ex_bar.winfo_manager() == "pack",
              f"short={_ex_hidden!r} long={_ex_bar.winfo_manager()!r}")
    else:
        check("exclusions: the bar hides for a short list and returns",
              False, "no bar found")
finally:
    try:
        root.destroy()
    except tk.TclError:
        pass

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
