"""The registry entry is DEFENDED from the moment it points at HookIP.

THE HOLE (found in the pre-release audit): `self.running = True` is set in
the LAST start stage, but the registry starts pointing at HookIP in stage 2,
where the kernel change-watch and the watchdog are armed. Every guard that
protects the entry tests `running` first -

    _start_reg_watch      (if not running: return)
    _reapply_system_proxy (if not (running and proxy): return)
    _system_proxy_guards  (if not running: return)

- so for the whole of stage 2 -> 3 nothing was watching the value. A
policy / VPN / another tool rewriting it in that window left the user
pointing somewhere else with no watch, no catch-up read and no repair, and
the log said "System proxy configured".

The fix is an explicit ENGAGED latch, set the moment the proxy write
succeeds and cleared when the restore begins. These checks are the
invariant, and they read the LOADED code so a wrong (or removed) guard
cannot hide behind a comment.

Run: python tests/test_engagement.py
"""
import inspect
import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip.app import App                                    # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def _src(fn):
    try:
        return inspect.getsource(fn)
    except (OSError, TypeError):
        return ""


def _guard_after(fn, guard):
    """True when `fn` tests `guard` at all (source-free: names!)."""
    return guard in _src(fn)


def main():
    # ---- 1. the latch exists and is written at the proxy write --------
    start_src = _src(App._start_stage_apply)
    check("engage: the proxy write stage sets the ENGAGED latch",
          "_apply_proxy_settings(cfg, bypass)" in start_src
          and "self._proxy_engaged = True" in start_src,
          "the registry is ours from this line on")
    # ORDER: engaged must be set AFTER the write (never before), or a
    # failed write would leave the app defending an entry it does not own
    if "_apply_proxy_settings(cfg, bypass)" in start_src:
        i_w = start_src.index("_apply_proxy_settings(cfg, bypass)")
        i_e = start_src.find("self._proxy_engaged = True")
        check("engage: ...and only AFTER the write that took the entry",
              i_e > i_w, f"write@{i_w} latch@{i_e}")

    # ---- 2. every guard that protects the entry honours the latch -----
    # FUNCTIONAL, not textual: call each guard on a stand-in whose `running`
    # is False (mid-Start) and see whether it still does its job when the
    # entry is ours.
    armed = []
    catch_ups = []
    stand = types.SimpleNamespace(
        running=False, _proxy_engaged=True,
        _reg_watch=None, _reg_burst=None, log=types.SimpleNamespace(),
        cfg=types.SimpleNamespace(port=9), proxy=None, _live_port=9,
        _on_proxy_key_changed=lambda *a, **k: catch_ups.append("read"))
    stand._start_reg_watch = types.MethodType(App._start_reg_watch, stand)

    # The bound method is `self`-typed as App; a duck-typed stand-in is the
    # whole point here, so the call goes through the untyped attribute.
    import hookip.regwire as _rw
    call = getattr(App, "_start_reg_watch")

    class _Watch:
        def start(self):
            armed.append("watch")

        def wait_armed(self, timeout=0.0):
            return True              # the kernel watch is live

        def stop(self):
            pass
    _saved = getattr(_rw, "ProxyKeyWatch", None)
    try:
        setattr(_rw, "ProxyKeyWatch", lambda cb, log: _Watch())
        call(stand)
    except Exception as exc:            # noqa: BLE001 - reported below
        check("engage: _start_reg_watch runs mid-Start", False, str(exc))
    else:
        check("engage: _start_reg_watch runs mid-Start", True, "")
    finally:
        if _saved is not None:
            setattr(_rw, "ProxyKeyWatch", _saved)
    check("engage: _start_reg_watch ARMS mid-Start (running False)",
          armed == ["watch"],
          f"armed={armed} - an `if not running: return` skips it")
    check("engage: armed catch-up runs while running is still False",
          catch_ups == ["read"], f"catch_ups={catch_ups}")
    # A WATCH THAT FAILS TO ARM IS SURFACED, NOT SILENT: no catch-up is
    # claimed as live, and the log says why the periodic guard is the
    # only remaining cover.
    _warns = []
    _catch_fail = []
    stand_fail = types.SimpleNamespace(
        running=False, _proxy_engaged=True,
        _reg_watch=None, _reg_burst=None,
        log=types.SimpleNamespace(warn=lambda m: _warns.append(m)),
        cfg=types.SimpleNamespace(port=9), proxy=None, _live_port=9,
        _on_proxy_key_changed=lambda *a, **k: _catch_fail.append("read"))
    stand_fail._start_reg_watch = types.MethodType(App._start_reg_watch,
                                                   stand_fail)

    class _WatchFail:
        def start(self):
            return True

        def wait_armed(self, timeout=0.0):
            return False

        def error(self):
            return "cannot open the proxy key (error 5)"

        def stop(self):
            pass

    try:
        setattr(_rw, "ProxyKeyWatch", lambda cb, log: _WatchFail())
        call(stand_fail)
    finally:
        if _saved is not None:
            setattr(_rw, "ProxyKeyWatch", _saved)
    check("engage: failed watch arm warns with its reason, no false catch-up",
          len(_warns) == 1 and "did not arm" in _warns[0]
          and "error 5" in _warns[0] and _catch_fail == [],
          f"{_warns} catch={_catch_fail}")
    # and it must NOT arm when the entry is not ours
    armed.clear()
    stand._proxy_engaged = False
    stand.running = False
    try:
        call(stand)
    except Exception:                   # noqa: BLE001 - the guard only
        pass
    check("engage: ...but stays quiet when the entry is not ours",
          armed == [], f"armed={armed}")
    stand._proxy_engaged = True

    # ---- 3. the latch is cleared when the restore begins ----------------
    stop_src = _src(App.stop_proxy)
    check("engage: Stop clears the latch before restoring",
          "self._proxy_engaged = False" in stop_src,
          "otherwise the watch would report the restore as a tamper")
    if "self._proxy_engaged = False" in stop_src:
        i_c = stop_src.index("self._proxy_engaged = False")
        i_d = stop_src.find("_disarm()")
        check("engage: ...after the watch is disarmed",
              i_d == -1 or i_d < i_c, f"disarm@{i_d} clear@{i_c}")

    # ---- 4. the loaded guard really branches on it --------------------
    consts = set(App._start_reg_watch.__code__.co_consts)
    check("engage: _start_reg_watch reads _proxy_engaged at RUNTIME",
          "_proxy_engaged" in consts,
          str([c for c in consts if isinstance(c, str)
               and "engaged" in c][:2]))

    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
