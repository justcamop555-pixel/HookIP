"""The three v1.3.1 field reports, as executable checks.

1. The dashboard's empty hint printed THROUGH the Top-domains column
   headers (user screenshot).
2. "many users couldn't send report bugs while ethernet and wifi is on" -
   the uploader backed off for up to an HOUR, nothing expedited it when the
   link changed, and the session cap's explanation was unreachable.
3. "false positions for restore to internet while sleep in background that
   cause them auto turn off without knowing users" - a suspend stopped the
   proxy silently and left it stopped until the user noticed.
"""
import inspect
import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import app as appmod                              # noqa: E402
from hookip import config as cfgmod                           # noqa: E402
from hookip import diagctl, diagui                             # noqa: E402
from hookip import winproxy as _wpx                           # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def _log():
    return types.SimpleNamespace(
        info=lambda *a, **k: None, ok=lambda *a, **k: None,
        warn=lambda *a, **k: None, error=lambda *a, **k: None,
        debug=lambda *a, **k: None)


def _watchdog_arm_checks():
    """Field report: the dominant UI THREAD BLOCKED stack in the uploaded
    reports (77 rows across 1.3.2 and 1.3.3) ends in subprocess.Popen
    inside Watchdog.start() called from _start_stage_apply on the UI thread
    - 1.1-4.5 s freezes while Starting. Arming must run on a WORKER; the
    Start stage keeps reporting how many watchdog processes survived, and
    an aborted Start must not leave a freshly spawned pair running."""
    import threading
    import time

    class _Log:
        def __init__(self):
            self.lines = []

        def _w(self, lvl):
            def f(msg, *a, **k):
                self.lines.append((lvl, str(msg)))
            return f

        info = property(lambda self: self._w("info"))
        ok = property(lambda self: self._w("ok"))
        warn = property(lambda self: self._w("warn"))
        error = property(lambda self: self._w("error"))
        debug = property(lambda self: self._w("debug"))

    def _app(**extra):
        ns = types.SimpleNamespace(
            log=_Log(), _close_done=False, _start_aborted=False,
            _start_aborted_now=lambda: False,
            _closing=types.SimpleNamespace(is_set=lambda: False),
            _start_seq=1, proxy=object())
        for k, v in extra.items():
            setattr(ns, k, v)
        return ns

    started = []
    done = threading.Event()

    class _WD:
        def start(self, port):
            started.append(("start", port, threading.current_thread().name))

        def watchers(self):
            done.set()
            return 2

        def stop(self):
            started.append(("stop",))

    a = _app(watchdog=_WD())
    appmod.App._arm_watchdog_async(a, 9500)  # type: ignore[arg-type]
    done.wait(3.0)
    check("bug5: Start arms the watchdogs on a WORKER, not the UI thread",
          len(started) == 1 and started[0][0] == "start"
          and started[0][1] == 9500
          and started[0][2] != threading.current_thread().name,
          str(started))
    oks = [m for (lvl, m) in a.log.lines if lvl == "ok"]
    check("bug5: the surviving watchdog count is still reported",
          any("Crash protection: 2/2" in m for m in oks),
          str(a.log.lines[-2:]))
    _apply_src = inspect.getsource(appmod.App._start_stage_apply)
    check("bug5: _start_stage_apply hands arming to the worker helper",
          "_arm_watchdog_async(cfg.port)" in _apply_src
          and "self.watchdog.start(" not in _apply_src, "")

    # Stop pressed BEFORE the worker armed the pair -> never arm
    aborted = [True]
    calls2 = []

    class _WD2:
        def start(self, port):
            calls2.append("start")

        def watchers(self):
            return 2

        def stop(self):
            calls2.append("stop")

    b = _app(watchdog=_WD2(), _start_aborted_now=lambda: aborted[0])
    appmod.App._arm_watchdog_async(b, 9500)  # type: ignore[arg-type]
    time.sleep(0.2)
    check("bug5: an aborted Start never arms the watchdogs",
          calls2 == [], str(calls2))

    # Stop landing WHILE the children were being created -> stop them again
    state = {"abort": False}
    calls3 = []

    class _WD3:
        def start(self, port):
            calls3.append("start")
            state["abort"] = True

        def watchers(self):
            calls3.append("watchers")
            return 2

        def stop(self):
            calls3.append("stop")

    c = _app(watchdog=_WD3(), _start_aborted_now=lambda: state["abort"])
    appmod.App._arm_watchdog_async(c, 9500)  # type: ignore[arg-type]
    time.sleep(0.2)
    check("bug5: a Stop landing mid-arm stops the fresh watchdog pair",
          calls3 == ["start", "stop"], str(calls3))

    # THE PRE-RUNNING WINDOW: Stop pressed after the system-proxy write
    # but BEFORE stage 3 sets running=True makes stop_proxy() return
    # early (running False, _start_aborted False) WITHOUT stopping the
    # watchdog, and start_proxy() can run a new Start right after (which
    # resets _start_aborted=False). Neither flag change may let the old
    # Start's worker arm - or keep - a watchdog pair for a dead session.
    calls4 = []
    gate = threading.Event()

    class _WD4:
        def start(self, port):
            calls4.append("start")
            gate.wait(3.0)

        def watchers(self):
            calls4.append("watchers")
            return 2

        def stop(self):
            calls4.append("stop")

    # case 1: a new Start began while the pair was being created
    d = _app(watchdog=_WD4(), _start_seq=1, proxy=object())
    appmod.App._arm_watchdog_async(d, 9500)  # type: ignore[arg-type]
    for _ in range(100):
        if calls4:
            break
        time.sleep(0.01)
    d._start_seq = 2            # start_proxy() again (resets the abort flag)
    d.proxy = object()          # new Start's listener
    gate.set()
    time.sleep(0.2)
    check("bug5: a NEW Start's generation makes the old worker stop its pair",
          calls4 == ["start", "stop"], str(calls4))

    # case 2: the proxy object disappeared (guard path stopped the
    # proxy) while the pair was being created
    calls5 = []
    gate2 = threading.Event()

    class _WD5:
        def start(self, port):
            calls5.append("start")
            gate2.wait(3.0)

        def watchers(self):
            calls5.append("watchers")
            return 2

        def stop(self):
            calls5.append("stop")

    e = _app(watchdog=_WD5(), _start_seq=5, proxy=object())
    appmod.App._arm_watchdog_async(e, 9500)  # type: ignore[arg-type]
    for _ in range(100):
        if calls5:
            break
        time.sleep(0.01)
    e.proxy = None
    gate2.set()
    time.sleep(0.2)
    check("bug5: a stopped proxy makes the worker drop its fresh pair",
          calls5 == ["start", "stop"], str(calls5))

    # case 3: Stop already landed before the worker started at all
    calls6 = []

    class _WD6:
        def start(self, port):
            calls6.append("start")

        def watchers(self):
            return 2

        def stop(self):
            calls6.append("stop")

    f = _app(watchdog=_WD6(), _start_seq=1, proxy=None)
    appmod.App._arm_watchdog_async(f, 9500)  # type: ignore[arg-type]
    time.sleep(0.2)
    check("bug5: no proxy object -> the watchdogs are never armed",
          calls6 == [], str(calls6))
    check("bug5: every Start stamps a new generation id",
          "_start_seq = getattr(self, \"_start_seq\", 0) + 1"
          in inspect.getsource(appmod.App.start_proxy), "")


def _abort_and_watchdog_checks():
    """Stop/close during 'Starting…' AFTER stage 2 engaged the system proxy
    (`running` is still False until stage 3), and the Watchdog lock that
    lets an async arming worker coexist with a Stop."""
    import threading
    import time

    # A. engaged start -> the silent stop path runs, then the flags are
    #    back to the stopped state
    calls = []
    a = types.SimpleNamespace(
        _starting=True, running=False, proxy=object(), _proxy_engaged=True,
        stop_proxy=lambda tell_user=True: calls.append(("stop", tell_user)))
    appmod.App._abort_engaged_start(a)  # type: ignore[arg-type]
    check("bug6: an engaged aborted Start runs the silent stop path",
          calls == [("stop", False)] and a._starting is False
          and a.running is False,
          f"{calls} starting={a._starting} running={a.running}")

    # B. nothing engaged -> the proxy is left alone
    calls2 = []
    b = types.SimpleNamespace(
        _starting=True, running=False, proxy=None, _proxy_engaged=False,
        stop_proxy=lambda tell_user=True: calls2.append(tell_user))
    appmod.App._abort_engaged_start(b)  # type: ignore[arg-type]
    check("bug6: a Start aborted before stage 2 leaves the proxy alone",
          calls2 == [], str(calls2))

    # C. wired into every abort path
    _stop_src = inspect.getsource(appmod.App.stop_proxy)
    _abort_src = inspect.getsource(appmod.App._start_stage_abort)
    _close_src = inspect.getsource(appmod.App.on_close)
    check("bug6: Stop during Starting cleans up an engaged stage 2",
          "_abort_engaged_start(self)" in _stop_src.split(
              "if not self.running:")[0], "")
    check("bug6: a staged abort cleans up an engaged stage 2",
          "_abort_engaged_start(self)" in _abort_src, "")
    check("bug6: closing during Starting cleans up an engaged stage 2",
          "_abort_engaged_start(self)" in _close_src, "")
    check("bug6: the dashboard liveness tick skips while arming",
          'not getattr(self, "_wd_arming", False)' in inspect.getsource(
              appmod.App._refresh_dashboard), "")
    check("bug6: drift repair skips the watchdog while arming",
          '_arming = bool(getattr(self, "_wd_arming", False))'
          in inspect.getsource(appmod.App._repair_proxy_drift), "")

    # D. Watchdog.stop() WAITS for an in-flight start() (RLock) instead of
    #    racing it (half-closed handles / a leaked fresh pair)
    from unittest import mock
    wd = _wpx.Watchdog()
    order = []
    in_spawn = threading.Event()
    release = threading.Event()

    def _slow_spawn(self, args, flags, env):
        order.append("spawn-begin")
        in_spawn.set()
        release.wait(3.0)
        order.append("spawn-end")
        return types.SimpleNamespace(poll=lambda: 0)

    handles = {"n": 0x3000}

    def _mk_event(*_a, **_k):
        handles["n"] += 1
        return handles["n"]

    with mock.patch.object(_wpx.Watchdog, "_spawn", _slow_spawn), \
            mock.patch.object(_wpx, "_k32") as fk:
        fk.CreateEventW.side_effect = _mk_event
        fk.ResetEvent.return_value = True
        fk.SetEvent.return_value = True
        fk.CloseHandle.return_value = True
        t = threading.Thread(target=lambda: wd.start(9501))
        t.start()
        in_spawn.wait(3.0)
        stop_done = threading.Event()

        def _do_stop():
            wd.stop()
            order.append("stop-done")
            stop_done.set()

        ts = threading.Thread(target=_do_stop)
        ts.start()
        time.sleep(0.2)
        blocked = not stop_done.is_set()
        release.set()
        t.join(3.0)
        ts.join(3.0)
    check("bug6: Watchdog.stop waits for an in-flight start (no race)",
          blocked and stop_done.is_set() and order
          and order[-1] == "stop-done",
          f"blocked={blocked} order={order}")
    check("bug6: ...and the stopped watchdog keeps no live pair",
          wd.watchers() == 0 and wd._procs == [] and wd._event is None,
          f"watchers={wd.watchers()} procs={wd._procs} event={wd._event}")


def main():
    # ---- BUG 1: the hint is placed from the heading band ---------------
    src = inspect.getsource(appmod.App._dom_empty_place)
    # a COMMENT or a docstring may name the old value (the docstring
    # explains the bug); a live `lbl.place(...)` call may not
    live = [ln for ln in src.splitlines()
            if "rely=0.55" in ln and ".place(" in ln]
    check("bug1: the hint no longer uses a raw rely=0.55 fraction",
          not live, str(live[:1]))
    check("bug1: ...and the placement is derived from the body",
          "head + body / 2.0" in src, "")
    check("bug1: the heading band is measured, not assumed",
          appmod.App.__dict__.get("_dom_heading_height") is not None, "")
    check("bug1: a body too short HIDES the hint instead of overlapping",
          "place_forget()" in src, "")

    # ---- BUG 3: a suspend tells the user and re-arms on resume ----------
    susp = inspect.getsource(appmod.App._handle_suspend)
    check("bug3: the suspend path records the resume decision",
          "_sleep_autoresume" in susp, "")
    check("bug3: ...and reads it from the config",
          "auto_resume" in susp, "")
    check("bug3: the resume decision is taken BEFORE the logging",
          susp.index("_sleep_autoresume = bool")
          < susp.index("HookIP stopped itself for sleep"),
          "a raise in the log must not skip the decision")
    check("bug3: a suspend is recorded in the Activity log (not silent)",
          "self.log.warn(" in susp, "")
    check("bug3: the config declares auto_resume (survives a restart)",
          "auto_resume" in cfgmod.DEFAULTS
          and cfgmod.DEFAULTS["auto_resume"] is True,
          str(cfgmod.DEFAULTS.get("auto_resume")))
    check("bug3: the Settings control exists and is wired",
          appmod.App.__dict__.get("_toggle_autoresume") is not None, "")

    # the resume path really restarts instead of lecturing
    res = inspect.getsource(appmod.App._handle_resume)
    check("bug3: resume STARTS again when it stopped itself for sleep",
          "self.start_proxy()" in res, "")
    check("bug3: ...only when auto_resume is on",
          "_sleep_autoresume" in res, "")
    check("bug3: the wake toast is not overwritten by the old advice",
          'if not getattr(self, "_sleep_note", None):' in res,
          "it used to contradict the restart that just happened")

    # ends to end: a suspend with no cfg (a duck-typed stand-in) must still
    # record the flag instead of reverting it silently
    a = types.SimpleNamespace(running=True, _close_done=False,
                              _sleep_restored=False,
                              stop_proxy=lambda tell_user=True: None,
                              log=_log())
    getattr(appmod.App, '_handle_suspend')(a)
    check("bug3: a stand-in with NO cfg still records the sleep",
          a._sleep_restored is True, str(a._sleep_restored))
    check("bug3: ...and defaults to re-arming", a._sleep_autoresume is True,
          str(a._sleep_autoresume))
    b = types.SimpleNamespace(running=True, _close_done=False,
                              _sleep_restored=False,
                              stop_proxy=lambda tell_user=True: None,
                              log=_log(), cfg=types.SimpleNamespace(
                                  auto_resume=False))
    getattr(appmod.App, '_handle_suspend')(b)
    check("bug3: the setting is honoured when it is off",
          b._sleep_autoresume is False, str(b._sleep_autoresume))

    # ---- BUG 3b: the auto-resume must never undo a user's Stop ---------
    def _mk_app(auto=True):
        return types.SimpleNamespace(
            running=True, _close_done=False, _sleep_restored=False,
            stop_proxy=lambda tell_user=True: None, log=_log(),
            cfg=types.SimpleNamespace(auto_resume=auto), proxy=None,
            start_proxy=lambda: started.append("start"))

    started = []
    a1 = _mk_app()
    getattr(appmod.App, '_handle_suspend')(a1)
    getattr(appmod.App, '_handle_resume')(a1)
    check("bug3: a plain sleep restarts the proxy on resume",
          started == ["start"], str(started))

    started.clear()
    a2 = _mk_app()
    getattr(appmod.App, '_handle_suspend')(a2)
    a2._sleep_stopped_at = None      # stop_proxy() clears it on a real Stop
    getattr(appmod.App, '_handle_resume')(a2)
    check("bug3: a Stop made DURING the sleep is respected (no restart)",
          started == [], str(started))

    started.clear()
    a3 = _mk_app(auto=False)
    getattr(appmod.App, '_handle_suspend')(a3)
    getattr(appmod.App, '_handle_resume')(a3)
    check("bug3: auto_resume off -> no restart",
          started == [], str(started))

    stop_src = inspect.getsource(appmod.App.stop_proxy)
    check("bug3: a real Stop clears the sleep marker",
          "_sleep_stopped_at = None" in stop_src, "")

    # ---- BUG 2: reporting survives a link change -----------------------
    # BEHAVIOUR, NOT SOURCE TEXT. This used to grep _display_watch for the
    # string ".expedite()". The call was then MOVED into _on_link_probe
    # (the link probe is the place that learns the network is back), so the
    # check went red for a correct refactor - the third time in this repo a
    # `"..." in getsource(...)` assertion described where code sat instead of
    # what it did. Drive the real method and watch the call.
    _exp_called = []

    class _ExpSender:
        def __init__(self, queued):
            self.q = [1] * queued

        def expedite(self):
            _exp_called.append("expedite")

    class _ExpCtl:
        def __init__(self, q):
            self.sender = _ExpSender(q)

    def _exp_app(q):
        return types.SimpleNamespace(
            diag=_ExpCtl(q), _status_refresh_now=lambda: None,
            log=_log())

    try:
        # getattr(...) is this file's established way to call an App method
        # on a duck-typed stand-in: calling it as App._on_link_probe(stub)
        # makes pyright reject the stub as `self` ("Argument of type
        # SimpleNamespace cannot be assigned to parameter self of type App").
        getattr(appmod.App, "_on_link_probe")(_exp_app(3), "up", "eth0")
        _ok_exp = bool(_exp_called)
        _why_exp = f"expedite called: {_exp_called}"
    except Exception as _exc:      # noqa: BLE001 - a missing method is a fail
        _ok_exp = False
        _why_exp = f"{type(_exc).__name__}: {_exc}"
    check("bug2: a link change EXPEDITES the uploader", _ok_exp, _why_exp)

    # ...and an EMPTY queue must NOT be poked (nothing to retry)
    _exp_called.clear()
    try:
        getattr(appmod.App, "_on_link_probe")(_exp_app(0), "up", "eth0")
        _ok_empty = not _exp_called
    except Exception:      # noqa: BLE001
        _ok_empty = False
    check("bug2: an EMPTY queue is not expedited", _ok_empty,
          str(_exp_called))

    # ...and the SAME link answered every 15 s is NOT a change: the wild log
    # had 115 identical "Network link changed: -> Wi-Fi (Wi-Fi)" lines in 30
    # minutes, and each one also refreshed the bar and reset the uploader's
    # retry backoff (expedite()) - an offline report retried every 15 s.
    _lw_logs, _lw_refreshes, _lw_exp = [], [], []

    class _LwInner:
        def info(self, msg, *a, **k):
            _lw_logs.append(str(msg))

        def debug(self, *a, **k):
            pass

    _lw_app = types.SimpleNamespace(
        diag=types.SimpleNamespace(sender=_ExpSender(2)),
        _status_refresh_now=lambda: _lw_refreshes.append(1),
        log=_LwInner(), _link_kind="", _link_name="")
    _lw_app.diag.sender.expedite = lambda: _lw_exp.append(1)
    _probe = getattr(appmod.App, "_on_link_probe")
    _probe(_lw_app, "Wi-Fi", "Wi-Fi")
    _probe(_lw_app, "Wi-Fi", "Wi-Fi")
    _probe(_lw_app, "Wi-Fi", "Wi-Fi")
    check("bug2: an identical repeated probe is NOT 'link changed'",
          len(_lw_logs) == 1 and _lw_logs[0].startswith(
              "Network link changed: -> Wi-Fi (Wi-Fi)"), str(_lw_logs))
    check("bug2: an unchanged probe does not refresh/expedite again",
          len(_lw_refreshes) == 1 and len(_lw_exp) == 1,
          f"refreshes={len(_lw_refreshes)} expedites={len(_lw_exp)}")
    _probe(_lw_app, "Ethernet", "Ethernet")
    check("bug2: a REAL link change still logs and expedites",
          len(_lw_logs) == 2
          and _lw_logs[1].startswith("Network link changed: -> Ethernet")
          and len(_lw_refreshes) == 2 and len(_lw_exp) == 2,
          f"logs={_lw_logs} refreshes={len(_lw_refreshes)} "
          f"expedites={len(_lw_exp)}")
    _probe(_lw_app, "Unknown", "")
    _probe(_lw_app, "Unknown", "")
    check("bug2: losing the named link logs once, then stays quiet",
          len(_lw_logs) == 3 and _lw_logs[2].startswith(
              "Network link changed: -> Unknown") and _lw_app._link_kind == "",
          f"logs={_lw_logs} kind={_lw_app._link_kind!r}")
    ups = inspect.getsource(__import__("hookip.diagupload",
                                       fromlist=["x"]))
    check("bug2: the retry backoff is capped at 5 minutes, not an hour",
          "min(300.0" in ups and "min(3600.0" not in ups, "")
    # the cap explanation must be reachable in the common state
    ctl = types.SimpleNamespace(status=lambda: dict(
        state="granted", queued=0, sent=60, failed=6, blocked=False,
        last_error="TimeoutError: timed out", mode="now", active=True,
        capped=True, cap=60))
    txt = diagui.status_text(ctl)
    check("bug2: a capped session says so, even after a failed send",
          "distinct failures reported this run" in txt, txt[:80])
    ctl2 = types.SimpleNamespace(status=lambda: dict(
        state="granted", queued=2, sent=60, failed=0, blocked=False,
        last_error="", mode="now", active=True, capped=True, cap=60))
    txt2 = diagui.status_text(ctl2)
    check("bug2: ...and it does not promise 'retried' while capped",
          "retried automatically" not in txt2, txt2[:80])

    # ---- BUG 4: "many users cant get new update while they having good
    # wifi and ethernet" (this round) -----------------------------------
    # 4a. the -dev channel was unreachable: a class attribute hard-coded
    #     the STABLE repo and shadowed the module constant.
    check("bug4: the updater repo is ONE constant, not a shadowed copy",
          "UPDATE_REPO = UPDATE_REPO" in inspect.getsource(appmod.App), "")
    check("bug4: the -dev channel still exists in the module constant",
          "HookIP-dev" in inspect.getsource(appmod), "")

    # 4b. the label promised "will retry" / "will re-check in 30 min" and
    #     NO timer ever re-ran the check.
    _q = []
    _fake = types.SimpleNamespace(
        _update_running=True, _downloading=False,
        _dl_btn=types.SimpleNamespace(configure=lambda **k: None,
                                      pack_forget=lambda: None,
                                      pack=lambda **k: None,
                                      winfo_manager=lambda: "pack"),
        update_label=types.SimpleNamespace(configure=lambda **k: None),
        update_pill=types.SimpleNamespace(configure=lambda **k: None),
        _schedule_update_recheck=lambda ms=None: _q.append("default" if ms is None else ms),
        _cancel_update_recheck=lambda: _q.append("cancel"),
        log=_log())
    getattr(appmod.App, '_update_result')(_fake, None, None, offline=True, http_error=429)
    check("bug4: a failed check arms a REAL retry",
          _q == ["default"], str(_q))
    check("bug4: the retry interval matches the text (30 min)",
          appmod.App._UPDATE_RECHECK_MS == 30 * 60 * 1000, "")
    check("bug4: a launch check exists so a user need not hunt the button",
          "self.root.after(6000, self._update_recheck_tick)"
          in inspect.getsource(appmod.App._build), "")

    # 4c. FALSE POSITIVES: every no-info answer used to read
    #     "private repo - works once public" (the repo is public).
    _labels = []
    _f2 = types.SimpleNamespace(
        _update_running=True, _downloading=False,
        _dl_btn=types.SimpleNamespace(configure=lambda **k: None,
                                      pack_forget=lambda: None,
                                      pack=lambda **k: None,
                                      winfo_manager=lambda: "pack"),
        update_label=types.SimpleNamespace(
            configure=lambda **k: _labels.append(k.get("text", ""))),
        update_pill=types.SimpleNamespace(configure=lambda **k: None),
        _schedule_update_recheck=lambda ms=None: None,
        _cancel_update_recheck=lambda: None,
        log=_log())
    getattr(appmod.App, '_update_result')(_f2, None, None, offline=False, http_error=None)
    check("bug4: a no-info answer no longer claims 'private repo'",
          _labels and "private repo" not in _labels[0], str(_labels[:1]))
    _labels.clear()
    getattr(appmod.App, '_update_result')(_f2, None, None, offline=False, http_error=404)
    check("bug4: an explicit 404 still does say 'private repo'",
          _labels and "private repo" in _labels[0], str(_labels[:1]))

    # 4d. TLS interception is NOT 'offline' - it is an OSError subclass,
    #     so it used to be reported as a dead connection.
    _labels.clear()
    getattr(appmod.App, '_update_result')(_f2, None, None, offline=True, http_error=None,
                              tls_note="CERTIFICATE_VERIFY_FAILED")
    check("bug4: TLS interception names itself, never 'offline'",
          _labels and "TLS" in _labels[0] and "offline" not in _labels[0],
          str(_labels[:1]))
    check("bug4: TLS interception is a distinct OSError subclass",
          issubclass(appmod._TLSIntercepted, OSError), "")

    # 4e. a shorter tag is the SAME release, not an older one.
    _real = appmod.__version__
    try:
        appmod.__version__ = "1.3.0"
        check("bug4: install 1.3.0 vs published v1.3 is 'current'",
              appmod.App._update_rule("v1.3", False) == "current",
              appmod.App._update_rule("v1.3", False))
        appmod.__version__ = "1.3.1"
        check("bug4: install 1.3.1 vs published v1.3 is still 'ahead'",
              appmod.App._update_rule("v1.3", False) == "ahead", "")
    finally:
        appmod.__version__ = _real

    # 4f. the version comparison lives in ONE place (rule 8)
    _src_all = inspect.getsource(appmod)
    check("bug4: no second inline version comparison in the worker",
          "_ver_key(tag) > App._ver_key(__version__)" not in _src_all, "")
    check("bug4: the update decisions ask the one rule",
          _src_all.count("if App._tag_is_newer(tag):") == 4, "")
    _worker_src = inspect.getsource(appmod.App._update_worker_impl)
    check("bug4: the quiet check never probes a checksum",
          "_tag_checksum(" not in _worker_src
          and "_mirror_tag_sha(" not in _worker_src, "")

    # 4g. a transport failure is not a captive portal
    _probe_src = inspect.getsource(appmod.App._captive_probe)
    check("bug4: no answer from the probe is 'inconclusive', not a portal",
          "elif not resp:" in _probe_src, "")

    _watchdog_arm_checks()
    _abort_and_watchdog_checks()

    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    print(f"Checks: {len(RESULTS)}")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
