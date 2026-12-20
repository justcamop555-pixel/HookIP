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
    check("bug4: the checksum probes ask the one rule",
          _src_all.count("if App._tag_is_newer(tag) else None)") == 3, "")

    # 4g. a transport failure is not a captive portal
    _probe_src = inspect.getsource(appmod.App._captive_probe)
    check("bug4: no answer from the probe is 'inconclusive', not a portal",
          "elif not resp:" in _probe_src, "")

    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    print(f"Checks: {len(RESULTS)}")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
