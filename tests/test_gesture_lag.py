"""Gates for the drag/resize lag while the proxy runs or a report is sent.

Reported symptom: "issues with redraw and pre redraw during proxy is running
and sending bug report while drag app and resize. that causes more lags."

Three distinct defects were measured on the real window and are pinned here:

1. a HIDDEN Activity log re-ran every 250 ms while the proxy was RUNNING
   (18 timer entries in 3 s, all finding nothing to paint);
2. the timer path re-armed itself at 250 ms even when it slept, so the
   "idle sleep" never lasted longer than one pass;
3. a slow render armed TEN seconds of "pressure" (smaller window, slower
   cadence, full rebuilds) - and a render is slow exactly while the user is
   dragging, so the drag itself switched the heavy path ON.
"""
import os
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import tkinter as tk                                        # noqa: E402

from hookip import app as appmod, config, diagupload       # noqa: E402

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


tmp = tempfile.mkdtemp(prefix="lag_")
config.APP_DIR = tmp
config.SETTINGS_PATH = os.path.join(tmp, "settings.json")

root = tk.Tk()
root.geometry("820x700+60+60")
win = appmod.App(root)
root.deiconify()
root.update()
for _ in range(20):
    root.update()


def _pump_tab(match):
    for tab in win.nb.tabs():
        if match in str(win.nb.tab(tab, "text")):
            win.nb.select(tab)
            for _ in range(12):
                root.update()
            return


try:
    # ---- 1 + 2. the hidden pump must actually sleep -------------------
    _p, _b = appmod.App._pump_log, appmod.App._pump_log_body
    counts = {"timer": 0, "body": 0}
    setattr(appmod.App, "_pump_log", lambda self, f=False, _o=_p: (
        counts.__setitem__("timer", counts["timer"] + 1), _o(self, f))[1])
    setattr(appmod.App, "_pump_log_body", lambda self, t0, _o=_b: (
        counts.__setitem__("body", counts["body"] + 1), _o(self, t0))[1])
    _pump_tab("Dashboard")
    win.running = True                     # the state the user reported

    def _idle(sec):
        counts["timer"] = counts["body"] = 0
        _t0 = time.perf_counter()
        while time.perf_counter() - _t0 < sec:
            root.update()
            time.sleep(0.004)
        return counts["timer"], counts["body"]

    _idle(2.0)                             # the start-up burst lives here
    _timer, _body = _idle(4.0)
    check("a hidden Activity log has nothing to paint while the proxy runs",
          _body == 0, f"{_body} renders in 4 s")
    check("...and its timer sleeps (was 24+ entries / 4 s)",
          _timer <= 8, f"{_timer} timer entries in 4 s")
    # a write must still be PICKED UP immediately (the render itself waits
    # for a tab that is actually visible - see _pump_log_body)
    # THE CONTRACT: the write is PICKED UP at once (the idle sleep is not
    # waited out) - the paint itself waits for a visible tab, checked next.
    # Watch BEFORE writing: the wake is answered on the next event loop pass.
    _woke = []
    _ow = appmod.App._pump_log
    setattr(appmod.App, "_pump_log", lambda self, f=False, _o=_ow: (
        _woke.append(getattr(self, "_log_wake_pending", None)),
        _o(self, f))[1])
    win.log.warn("a failure arrives while the log tab is hidden")
    _t0 = time.perf_counter()
    while time.perf_counter() - _t0 < 1.0:
        root.update()
        time.sleep(0.004)
    setattr(appmod.App, "_pump_log", _ow)
    check("a log write is picked up at once, not after the idle sleep",
          bool(_woke), f"{len(_woke)} pump passes after one write")
    check("...and it is consumed (queued lines are not stuck)",
          not (getattr(win, "_log_pending", None) or []),
          str(len(getattr(win, "_log_pending", None) or [])))
    setattr(appmod.App, "_pump_log", _p)
    setattr(appmod.App, "_pump_log_body", _b)
    # ...and the moment the tab is OPENED the queued lines are painted
    # (a tab switch pumps directly, it does not wait for the cadence)
    _pump_tab("Activity log")
    _seen = int(win.log_text.index("end-1c").split(".")[0])
    check("opening the Activity tab paints the queued lines",
          _seen >= 1, f"{_seen} lines")
    _pump_tab("Dashboard")

    # ---- 3. a gesture is not a load ---------------------------------
    check("_gesture_live() is False on a settled window",
          not win._gesture_live())
    win._resize_until = time.monotonic() + 1.0
    check("_gesture_live() is True during a resize", win._gesture_live())
    # the tuner must not sample while a gesture is live
    from hookip.perf import profile
    _prof = profile()
    _before = getattr(_prof, "_tuned", "")
    win._tune_at = 0.0
    _sampled = []
    _real = win._process_resource_use
    win._process_resource_use = lambda: (_sampled.append(1),
                                         _real())[1]
    win._tune_resources()
    check("the tuner does not sample during a gesture",
          not _sampled, f"{len(_sampled)} samples")
    check("...so the profile is not tightened by a drag",
          getattr(_prof, "_tuned", "") == _before,
          repr(getattr(_prof, "_tuned", "")))
    win._process_resource_use = _real
    win._resize_until = 0.0

    # A SLOW FRAME IS NOT PRESSURE WHILE A GESTURE IS LIVE: a drag frame
    # is slow by definition, so the eight-second back-off (smaller window,
    # slower cadence, full rebuilds) was armed BY the very drag it was
    # meant to protect the user from.
    def _slow_until():
        # bounded at 0: an unarmed back-off (0.0) is not "negative seconds"
        return round(max(0.0, getattr(win, "_log_slow_until", 0.0)
                         - time.monotonic()), 1)

    slow = appmod.App._log_frame_cost.__get__(win, appmod.App)
    win._log_slow_until = win._log_fallback_until = 0.0
    # ISOLATE THE DRAG: the CPU/RAM tuner is a second, independent pressure
    # source (`_resource_hot`) that may have legitimately tightened after the
    # start-up burst above on a busy machine. This block asks what the DRAG
    # arms (`_log_fallback_until`), so the tuner flag is cleared for the
    # measurement and restored afterwards.
    _hot_saved = getattr(win, "_resource_hot", False)
    win._resource_hot = False
    win._resize_until = time.monotonic() + 2.0
    slow(150.0)                    # a render as slow as a drag frame
    check("a slow render mid-drag does not arm the back-off",
          _slow_until() <= 1.1, f"{_slow_until()} s")
    check("...so no log pressure is raised by a drag",
          not appmod.App._log_pressure(win),
          f"fallback={getattr(win, '_log_fallback_until', 0.0) - time.monotonic():.1f}s "
          f"hot={getattr(win, '_resource_hot', False)}")
    win._resource_hot = _hot_saved
    win._resize_until = 0.0
    win._log_slow_until = win._log_fallback_until = 0.0
    slow(150.0)                    # the same render, settled
    check("the same slow render on a settled window DOES back off",
          _slow_until() >= 7.0, f"{_slow_until()} s")
    win._log_slow_until = win._log_fallback_until = 0.0
    slow(60.0)                     # slow-looking, but not heavy content
    check("a merely busy frame (60 ms) is not pressure",
          _slow_until() == 0.0, f"{_slow_until()} s")
    win._log_slow_until = win._log_fallback_until = 0.0

    # ---- 4. an upload is visible to the GUI --------------------------
    q = diagupload.DiagQueue("", salt="s")
    q.push("WARN", "a probe sentence", "1.3.0.0", "i" * 32)
    sender = diagupload.DiagSender(q)
    check("the sender starts with nothing in flight",
          sender._inflight is False)
    _saved = diagupload.urlopen

    class _Resp:
        status = 200

        def read(self):
            return b""

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    try:
        diagupload.urlopen = lambda *a, **k: _Resp()
        ok, _why = sender._send(q.snapshot())
        check("a stubbed send reports success", ok, str(_why))
    finally:
        # restored to the ORIGINAL binding, which test_no_live_upload.py
        # checks for by name (it lists every suite that stubs urlopen)
        diagupload.urlopen = _saved
    check("the in-flight flag is cleared after a send (even on failure)",
          sender._inflight is False)
    setattr(win, "diag", type("D", (), {"sender": sender})())
    sender._inflight = True
    check("the GUI can see an upload in flight", win._upload_live())
    sender._inflight = False
    check("...and sees it end", not win._upload_live())

    # ---- 5. the Settings form does not reconfigure itself per event ----
    _pump_tab("Settings")
    canvas = getattr(win, "_settings_canvas", None)
    check("the Settings form was built", canvas is not None)
    if canvas is not None:
        _sl = getattr(win, "_diag_status", None)
        wraps = []
        if _sl is not None:
            _oc = _sl.configure

            def _spy(*a, **k):
                if "wraplength" in k:
                    wraps.append(k["wraplength"])
                return _oc(*a, **k)
            _sl.configure = _spy               # type: ignore[method-assign]
        for s in range(8):
            root.geometry(f"{820 + (s % 16) * 7}x{700 + (s % 12) * 5}+70+70")
            root.update()
        if _sl is not None:
            _sl.configure = _oc                 # type: ignore[method-assign]
        check("the status wrap is not rewritten on unchanged widths",
              len(wraps) <= 8, f"{len(wraps)} wrap changes in 8 steps")
finally:
    try:
        root.destroy()
    except tk.TclError:
        pass

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
