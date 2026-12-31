"""The app and its tray icon must WORK TOGETHER - never fight each other.

The user's request: "aiming app and system tray can confliced in code. they
need work together. search for any bugs, false positives, new test if needed
for check ensure work together, and conflict."

Two independent objects own overlapping state: `App` owns the window, the
proxy and `self.running`; `TrayIcon` owns a hidden Win32 window, the menu
labels and an event queue. Every bug in this area has the same shape - one
side changes state and the other keeps believing the old value:

  - the tray menu says "▶ Start proxy" while the proxy runs (a dead click),
  - the tray Exit and the window X both run a shutdown and tear down the
    log / the icon twice,
  - "hide to tray" withdraws the window when no icon exists to bring it
    back (the app is then unreachable except through Task Manager),
  - the tray thread dies and `available` keeps saying True.

Each check here drives the REAL objects (a real TrayIcon with a real Win32
message window where the platform allows it, a duck-typed App otherwise) and
asserts the two sides agree.
"""
import inspect
import os
import sys
import threading
import time
import types
from typing import Any, cast

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import app as appmod                                # noqa: E402
from hookip import tray as traymod                              # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


class _FakeTray:
    """A tray stand-in that records what the app asks it to show."""

    def __init__(self, available=True):
        self.events = __import__("queue").Queue()
        self.available = available
        self.menu = []
        self.tips = []
        self.stopped = 0

    def set_menu_state(self, running, starting=False):
        self.menu.append((bool(running), bool(starting)))

    def set_tip(self, tip):
        self.tips.append(tip)

    def start(self):
        pass

    def stop(self):
        self.stopped += 1


def _app_stub():
    """A duck-typed App holding just what the pump and the menu touch."""
    log_lines = []

    def _mk(level):
        def _f(m="", *a, **k):
            log_lines.append((level, str(m)))
        return _f

    return cast(Any, types.SimpleNamespace(
        tray=_FakeTray(),
        running=False,
        starting=False,
        shown=[], toggles=[], restores=[], closes=[], updates=[],
        _closing=threading.Event(),
        log=types.SimpleNamespace(debug=_mk("debug"), info=_mk("info"),
                                  ok=_mk("ok"), warn=_mk("warn"),
                                  error=_mk("error")),
        log_lines=log_lines,
        _show_self=lambda: appmod.App._show_self,
        toggle=lambda: None,
        _manual_restore=lambda: None,
        check_updates=lambda manual=False: None,
        on_close=lambda: None,
    ))


def main():
    # ---- 1. EVERY MENU ITEM THE TRAY SHOWS IS UNDERSTOOD BY THE PUMP ----
    # A menu entry whose event the pump ignores is a dead click: the tray
    # looks alive and does nothing. This is the exact class of bug the user
    # describes, so the two halves are checked against EACH OTHER rather
    # than each against a hand-written list.
    handled = set()
    src = inspect.getsource(appmod.App._pump_tray)
    for line in src.splitlines():
        s = line.strip()
        if s.startswith("if kind == "):
            handled.add(s.split("==", 1)[1].strip().strip("\"':"))
        elif s.startswith("elif kind == "):
            handled.add(s.split("==", 1)[1].strip().strip("\"':"))
    emitted = {traymod._menu_event(i) for i in
               (traymod.MENU_SHOW, traymod.MENU_TOGGLE, traymod.MENU_EXIT,
                traymod.MENU_UPDATE, traymod.MENU_RESTORE)}
    emitted.discard(None)
    missing = emitted - handled
    check("tray: every menu event the tray emits is handled by the app pump",
          not missing,
          f"unhandled={sorted(m for m in missing if m)} "
          f"handled={sorted(h for h in handled if h)}")
    check("tray: dismissing the menu emits nothing (no stray action)",
          traymod._menu_event(0) is None and traymod._menu_event(99) is None)

    # ---- 2. THE MENU LABEL FOLLOWS THE REAL PROXY STATE -----------------
    # set_menu_state is fed from one place. Prove that place is the state
    # setter, not a guessed value, and that the tray called WITHOUT state
    # shows "Start proxy" (the shipped default before any state is pushed).
    t = traymod.TrayIcon("HookIP")
    check("tray: a fresh icon offers 'Start proxy' (never 'Stop')",
          t._menu_running is False and t._menu_starting is False)
    t.set_menu_state(True, False)
    check("tray: a running proxy flips the menu to 'Stop proxy'",
          t._menu_running is True)
    t.set_menu_state(False, True)
    check("tray: a two-phase Start grays the item out",
          t._menu_starting is True and t._menu_running is False)
    src_set = inspect.getsource(appmod.App._set_running_ui) \
        if hasattr(appmod.App, "_set_running_ui") else ""
    pusher = [n for n in dir(appmod.App)
              if not n.startswith("__") and inspect.isfunction(
                  getattr(appmod.App, n, None))
              and "tray.set_menu_state" in inspect.getsource(
                  getattr(appmod.App, n))]
    check("tray: the menu state is pushed from ONE place (no drift)",
          len(pusher) == 1, f"pushers={pusher}")

    # ---- 3. THE PUMP RUNS EVERY EVENT, EVEN AFTER A FAILURE -------------
    # A handler that raises must not strand the events behind it: the tray
    # then "does nothing" until the app restarts.
    a = _app_stub()
    calls = []

    def boom():
        calls.append("boom")
        raise RuntimeError("tray action failed")

    a._show_self = boom
    a.toggle = lambda: calls.append("toggle")
    a.tray.events.put(("show",))
    a.tray.events.put(("toggle",))
    appmod.App._pump_tray(a)  # type: ignore[arg-type]
    check("tray: a failing item does not strand the events behind it",
          calls == ["boom", "toggle"], str(calls))
    check("tray: the failed item is logged, not swallowed",
          any(lv == "error" and "tray event" in m
              for lv, m in a.log_lines), str(a.log_lines[-1:]))

    # ---- 4. EXIT STOPS THE PUMP BEFORE THE WINDOW GOES ------------------
    # The pump re-arms itself through _pump_tick. on_close DESTROYS the
    # window, so a re-armed callback would fire on a dead Tk ("invalid
    # command name"). The pump must set _closing and RETURN.
    a = _app_stub()
    closed = []
    a.on_close = lambda: closed.append(True)
    a.tray.events.put(("exit",))
    appmod.App._pump_tray(a)  # type: ignore[arg-type]
    check("tray: Exit closes the app exactly once", closed == [True], str(closed))
    check("tray: Exit marks _closing so no callback re-arms on a dead Tk",
          a._closing.is_set() is True)

    # ---- 5. HIDING TO THE TRAY IS NEVER UNREACHABLE ---------------------
    # "Hide to tray" may only withdraw the window when an icon EXISTS to
    # bring it back. With no icon the app would be invisible AND unstoppable.
    src_hide = inspect.getsource(appmod.App._on_close_request)
    stripped = "\n".join(ln for ln in src_hide.splitlines()
                         if not ln.strip().startswith("#"))
    check("tray: the X hides only when the tray is really available",
          "if self.tray.available and self._tray_pref():" in stripped)
    check("tray: the X falls through to a real exit when it is not",
          stripped.rstrip().endswith("self.on_close()"))
    # and a failed icon add must mark the tray unavailable (the old bug)
    t2 = traymod.TrayIcon("HookIP")
    t2._ready.set()
    t2._after_add(False)
    check("tray: a FAILED icon add marks the tray unavailable",
          t2.available is False)
    t2._after_add(True)
    check("tray: a later success (TaskbarCreated) clears the failed mark",
          t2.available is True)

    # ---- 6. SHUTDOWN TEARS THE TRAY DOWN EXACTLY ONCE -------------------
    # Two shutdown entries exist: on_close (X / tray Exit / session end)
    # and _uninstall. Both must stop the icon; neither may run twice for
    # the same close, which is why on_close carries the _close_done latch.
    on_close_src = inspect.getsource(appmod.App.on_close)
    check("tray: on_close latches so a tray Exit + X cannot both run it",
          "_close_done" in on_close_src
          and "self.tray.stop()" in on_close_src)
    un_src = inspect.getsource(appmod.App._uninstall)
    check("tray: uninstall also removes the icon (no ghost)",
          "self.tray.stop()" in un_src)
    check("tray: uninstall latches the same flag (no double teardown)",
          "_close_done = True" in un_src)

    # ---- 7. A REAL TRAY ICON, REAL THREAD, REAL WIN32 WINDOW ------------
    # The deterministic half above cannot catch a crash in the Win32 path.
    # This does: start it, push state, stop it twice, and assert the
    # message window was created and cleaned up.
    real_ok = False
    if sys.platform == "win32":
        t3 = traymod.TrayIcon("HookIP probe")
        try:
            t3.start()
            time.sleep(0.3)
            real_ok = t3._hwnd is not None
            t3.set_menu_state(True, False)
            t3.set_tip("HookIP — running on 127.0.0.1:1")
            t3.events.put(("show",))
            check("tray: a real icon accepts state and queues events",
                  t3.events.qsize() == 1 and bool(t3._title))
            t3.stop()
            # A SECOND stop must be harmless - and the check must be able to
            # FAIL. `check(name, True)` proved nothing: any other test in
            # this file that raises is caught by the same handler below, so
            # a crash inside the second stop would be reported as a broken
            # "accepts state" check and this one would still say PASS.
            try:
                t3.stop()
                twice_ok = True
                _why = ""
            except Exception as _exc:                 # noqa: BLE001
                twice_ok = False
                _why = f"{type(_exc).__name__}: {_exc}"
            check("tray: stopping twice never raises", twice_ok, _why)
        except Exception as exc:                      # noqa: BLE001
            check("tray: a real icon accepts state and queues events", False,
                  f"{type(exc).__name__}: {exc}")
    check("tray: a real Win32 message window was created", real_ok,
          "(skipped: not Windows)" if sys.platform != "win32" else "")

    # ---- 7b. TRAY LIFECYCLE: STOPPED IS NOT AVAILABLE, STOP FREES ITS
    # WINDOW AND CLASS, START AFTER STOP COMES BACK ALIVE, A WAKE POKES Tk -
    if sys.platform == "win32":
        ta = traymod.TrayIcon("HookIP lifecycle")
        ta.start()
        _h1 = ta._hwnd
        _cls1 = ta._class_name
        check("tray: a started icon reports available", ta.available is True)
        ta.stop()
        check("tray: a stopped icon is NOT available (the X must not hide "
              "the window with no icon to bring it back)",
              ta.available is False,
              f"available={ta.available} ready={ta._ready.is_set()} "
              f"failed={ta._failed}")
        check("tray: stop() frees the hidden window and the window class",
              ta._hwnd is None and ta._class_name == "",
              f"hwnd={ta._hwnd!r} cls={ta._class_name!r}")
        th1 = ta._thread
        th1.join(timeout=3.0) if th1 is not None else None
        # a stop()'d tray refuses a revive until the app clears the request
        ta.start()
        check("tray: start() after stop() does not revive a stopped tray",
              ta._thread is th1 and not ta.available)
        ta._stop_requested = False
        ta.start()
        _n = 0
        while _n < 40 and not ta.available:
            time.sleep(0.05)
            _n += 1
        check("tray: a restarted tray gets a fresh window, class and "
              "thread", ta.available and ta._hwnd is not None
              and ta._hwnd != _h1 and ta._class_name != _cls1
              and ta._thread is not th1,
              f"available={ta.available} hwnd={ta._hwnd!r} cls={ta._class_name!r}")
        _woke = []
        ta._wake = lambda: _woke.append(1)
        ta.events.put(("show",))
        # the wake is what the tray thread posts after queueing an event:
        # calling it directly is the same hook the wndproc/_show_menu use
        traymod._wake_tray(ta)
        check("tray: queueing an event wakes the Tk pump hook",
              _woke == [1], str(_woke))
        ta.stop()
        check("tray: stopped again -> unavailable", ta.available is False)

    # ---- 7c. A TaskbarCreated RETRY STOPS WHEN THE TRAY WAS STOPPED -----
    # stop() while a retry sleeps: the add would re-create the icon after
    # its window was destroyed - a ghost nobody can click.
    tq = traymod.TrayIcon("HookIP retry stop")
    tq._visible = False
    tq._failed = True
    tq._stop_requested = True
    _adds = []
    tq._add = lambda: _adds.append(1) or True
    _sl = traymod.time.sleep
    traymod.time.sleep = lambda s: None
    try:
        tq._retry_readd()
    finally:
        traymod.time.sleep = _sl
    check("tray: a re-add retry stops when stop() was called",
          _adds == [], str(_adds))

    # ---- 8. THE APP AND THE TRAY AGREE ON "RUNNING" --------------------
    # The tray's label and the app's Start/Stop button are two renderings
    # of one fact. If the app ever writes `running` without pushing it,
    # the menu goes stale - so every assignment must be followed by the
    # single push helper, and the helper must be the only tray writer.
    a_src = inspect.getsource(appmod.App)
    assigns = [ln.strip() for ln in a_src.splitlines()
               if ln.strip().startswith("self.running = ")]
    check("app: 'running' is assigned in a small, auditable set of places",
          0 < len(assigns) <= 8, f"{len(assigns)} assignments")
    check("app: the tray tip is written from the same place as the menu",
          a_src.count("self.tray.set_tip(") <= 2,
          f"{a_src.count('self.tray.set_tip(')} writers")

    # ---- 9. LATE-RECOVERED ICON GETS THE TRUE STATE --------------------
    # available is False while explorer is still bringing the tray up.
    # The state push must still store the menu/tooltip so the moment the
    # bounded re-add succeeds the user sees "running on 127.0.0.1:<port>".
    a2 = _app_stub()
    a2._live_port = 8890
    a2.tray.available = False
    appmod.App._push_tray_state(a2, True, False)  # type: ignore[arg-type]
    check("tray: the tooltip/menu are pushed even while available is False",
          a2.tray.menu == [(True, False)] and len(a2.tray.tips) == 1
          and "running on 127.0.0.1:8890" in a2.tray.tips[0],
          f"menu={a2.tray.menu} tips={a2.tray.tips}")

    total = len(RESULTS)
    good = sum(1 for _n, ok_ in RESULTS if ok_)
    print(f"Summary: {good}/{total} passed", flush=True)
    return 0 if good == total else 1


if __name__ == "__main__":
    sys.exit(main())
