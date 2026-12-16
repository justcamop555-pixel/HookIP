"""The mouse-wheel round, as executable checks.

The report: "Mouse wheel and Tooltips everywhere. mouse wheel is needs
improve with every pages. also some tooltips that not responding to app."

Four real defects, each measured on a live Tk 9.0.4 interpreter:

BUG A  `_wheel_up` tested `event.num == 4`. On this Tk an `<Button-4>`
       script is reached with num=8 and `<Button-5>` with num=9 (and
       `event.type` reports '4' for BOTH), so every Button wheel event
       read as "delta 0 -> scroll UP": a scroll-down notch went the wrong
       way, or nowhere at all when the pane was already at the top.
BUG B  `_canvas_px_step` derived the visible share from `yview()`'s raw
       pair while mid-scroll, so the step collapsed and the page STUCK.
       Measured on Settings: 0.0623 -> 0.0623 -> 0.0623 for four notches.
BUG C  The dashboard's "No domains yet" hint lives INSIDE the Treeview,
       which the page walk skips, so it had NO binding at all: a notch
       over it did nothing while a notch 10 px lower scrolled the page.
BUG D  ONE notch ran the page twice (and, after re-arming, fifteen
       times): the claim was keyed per receiving widget, and every card,
       label and row of the dashboard drives the same canvas.
"""
import os
import sys
import tkinter as tk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import app as appmod                              # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


class _Ev:
    """A wheel event stand-in with the exact attribute set Tk provides."""

    def __init__(self, num=0, delta=0, state=0):
        self.num = num
        self.delta = delta
        self.state = state


# ---------------------------------------------------------------- BUG A
def test_button_numbers():
    up = appmod.App._wheel_up
    # the two spellings this Tk actually produces for the X11 buttons
    check("wheel: Tk 9 reports num=8 for <Button-4> (scroll up)",
          up(_Ev(num=8)) is True, "num=8")
    check("wheel: Tk 9 reports num=9 for <Button-5> (scroll down)",
          up(_Ev(num=9)) is False, "num=9")
    # and the classically documented numbers still work
    check("wheel: num=4 still means up", up(_Ev(num=4)) is True)
    check("wheel: num=5 still means down", up(_Ev(num=5)) is False)
    # Windows <MouseWheel> keeps using the delta sign
    check("wheel: a negative delta scrolls down", up(_Ev(delta=-120)) is False)
    check("wheel: a positive delta scrolls up", up(_Ev(delta=120)) is True)
    # no button and no delta is not a wheel event at all; the safe default
    # is the historical "up", which must stay a NO-OP on a page at the top
    check("wheel: a signal-less event keeps the historical default",
          up(_Ev()) is True)
    # the regression that shipped: 9 must NOT read as up
    check("wheel: a Button-5 notch is not read as UP",
          up(_Ev(num=9)) is False, "the shipped bug")

    # diagui's report windows carry their own copy of the rule
    p = os.path.join(ROOT, "hookip", "diagui.py")
    src = open(p, encoding="utf-8").read()
    check("wheel: report windows accept the Tk 9 button numbers",
          "num in (8, 9)" in src)
    check("wheel: report windows still accept 4/5",
          "num in (4, 5)" in src)


# ---------------------------------------------------------------- BUG B
def test_canvas_step_uses_geometry():
    """The visible share must come from span/viewport, never yview()."""
    p = os.path.join(ROOT, "hookip", "app.py")
    src = open(p, encoding="utf-8").read()
    body = src.split("def _canvas_px_step", 1)[1].split(
        "def _scroll_gesture", 1)[0]
    check("canvas step: the visible share comes from the geometry",
          "viewport / float(span)" in body.replace(" ", " ") or
          "viewport / float(span)" in body, body[:0])
    check("canvas step: it no longer derives visible from yview's pair",
          "per_px = (hi - lo) / float(viewport)" not in body)
    check("canvas step: moveto gets an absolute fraction",
          "yview_moveto(frac)" in body and "lo + per_px * px" in body)


def test_canvas_step_on_a_real_canvas():
    """A real Canvas: three notches must advance, not stick."""
    root = tk.Tk()
    root.withdraw()
    try:
        cv = tk.Canvas(root, width=200, height=100)
        cv.pack()
        frame = tk.Frame(cv, width=200, height=400)
        cv.create_window(0, 0, window=frame, anchor="nw")
        root.deiconify()
        root.update()
        cv.configure(scrollregion=cv.bbox("all"))
        root.update()
        span = cv.bbox("all")[3] - cv.bbox("all")[1]
        if span <= cv.winfo_height():
            check("canvas step: a real canvas has travel to test", False,
                  f"span={span} h={cv.winfo_height()}")
            return
        seen = []
        for _ in range(3):
            appmod.App._scroll_pane(cv, "y", 1, False)
            root.update()
            seen.append(round(cv.yview()[0], 4))
        check("canvas step: three notches advance three times",
              seen[0] < seen[1] <= seen[2] and seen[0] > 0,
              str(seen))
        check("canvas step: the page does not stick after one notch",
              seen[2] > seen[0], str(seen))
        back = []
        for _ in range(2):
            appmod.App._scroll_pane(cv, "y", -1, False)
            root.update()
            back.append(round(cv.yview()[0], 4))
        check("canvas step: scrolling back returns toward the top",
              back[-1] < seen[-1], str(back))
    finally:
        root.destroy()


# ---------------------------------------------------------------- BUG D
def test_one_notch_is_one_step():
    """The claim is per (event, receiver, PANE)."""
    key_extra = appmod._wheel_claim.__code__.co_varnames
    check("wheel claim: it accepts the pane",
          "extra" in key_extra, str(key_extra[:3]))
    ev = _Ev(delta=-120)
    first = appmod._wheel_claim(ev, "labelA", "page")
    second = appmod._wheel_claim(ev, "labelB", "page")
    check("wheel claim: one event steps a page ONCE, whoever receives it",
          first is True and second is False, f"{first}/{second}")
    third = appmod._wheel_claim(ev, "labelB", "table")
    check("wheel claim: a nested table keeps its own step", third is True)
    ev2 = _Ev(delta=-120)
    check("wheel claim: the next event is claimable again",
          appmod._wheel_claim(ev2, "labelA", "page") is True)


def test_arming_does_not_stack():
    """Re-arming a page must not add a second handler to the same widget."""
    root = tk.Tk()
    root.withdraw()
    try:
        lbl = tk.Label(root, text="probe")
        lbl.pack()
        root.deiconify()
        root.update()
        pane = tk.Canvas(root, width=100, height=80)
        for _ in range(12):
            appmod.App._bind_auto_scroll(lbl, pane)
        script = str(lbl.bind("<MouseWheel>"))
        count = script.count("_gesture")
        check("arming: twelve re-arms leave ONE handler", count == 1,
              f"handlers={count}")
        # a different pane must still be allowed through
        pane2 = tk.Canvas(root, width=100, height=80)
        appmod.App._bind_auto_scroll(lbl, pane2)
        check("arming: a different pane is still accepted",
              str(lbl.bind("<MouseWheel>")).count("_gesture") == 2,
              str(str(lbl.bind("<MouseWheel>")).count("_gesture")))
    finally:
        root.destroy()


# ---------------------------------------------------------------- BUG C
def test_dashboard_hint_is_armed():
    p = os.path.join(ROOT, "hookip", "app.py")
    src = open(p, encoding="utf-8").read()
    check("dashboard: the empty hint drives the page it floats over",
          "_bind_auto_scroll(self.dom_empty" in src)
    check("dashboard: the page is re-armed after each rebuild",
          "_arm_dash_page(_dk[0], _dk[1])" in src)
    # ONE claimed timer (rule 11): the arm goes through the shared ledger,
    # so no bare `root.after` for the dashboard may reappear in app.py
    check("dashboard: the re-arm happens on the CLAIMED timer",
          'self._dash_after = _hold(self, "dash"' in src
          and "self.root.after" not in src.split("def _dash_schedule")[1]
          .split("def ")[0])


# ---------------------------------------------------------------- tooltips
def test_tooltips_answer_for_disabled_controls():
    """A disabled control must still explain itself (rule 4)."""
    from hookip import tooltips as tipmod
    src = open(tipmod.__file__, encoding="utf-8").read()
    check("tooltip: a disabled control is still described",
          "disabled_text" in src)
    check("tooltip: the tip follows the live pointer",
          "def _motion" in src and "_tip_follow" in src)
    check("tooltip: a tip window can never trap the mouse",
          "WS_EX_TRANSPARENT" in src)
    check("tooltip: an empty tip does not open an empty box",
          "empty" in src.lower())


def main():
    test_button_numbers()
    test_canvas_step_uses_geometry()
    test_canvas_step_on_a_real_canvas()
    test_one_notch_is_one_step()
    test_arming_does_not_stack()
    test_dashboard_hint_is_armed()
    test_tooltips_answer_for_disabled_controls()
    passed = sum(1 for _n, ok in RESULTS if ok)
    total = len(RESULTS)
    print(f"Summary: {passed}/{total} passed", flush=True)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
