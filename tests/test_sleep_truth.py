"""REGRESSION: a machine that is ON but idle must keep its proxy.

The user's report: "when im away not just shutdown and SLEEP while machine
is running ... when im return and saw games disconnect". Two paths used to
stop the proxy on a guess - 30 s of input idleness, and an 8 s late timer.
Neither may stop it any more; only an authoritative OS signal may.
"""
import ast
import inspect
import os
import sys
import textwrap
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ["HOOKIP_TEST_SUITE"] = "1"

import hookip.app as A                                      # noqa: E402
import hookip.winproxy as W                                 # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    # pyright types sys.stdout as TextIO, which has no reconfigure
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'} {name} {detail}".rstrip())


def calls_of(src):
    tree = ast.parse(textwrap.dedent(src))
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            f = n.func
            out.add(f.attr if isinstance(f, ast.Attribute)
                    else getattr(f, "id", ""))
    return out


def main():
    # 1. the idle probe reports nothing to the app
    hits = {"suspend": 0, "wake": 0}
    w = object.__new__(W.SessionEndWatcher)
    w._on_suspend = lambda: hits.__setitem__("suspend", hits["suspend"] + 1)
    w._on_wake = lambda gap: hits.__setitem__("wake", hits["wake"] + 1)
    w._idle_lock = threading.Lock()
    w._idle_last = 0.0
    w._idle_at = 0.0
    w._idle_last_gap = 0.0
    w._suspend_fired = False
    w._start_sighted = None
    _orig = W.SessionEndWatcher._input_idle_s
    W.SessionEndWatcher._input_idle_s = staticmethod(lambda: 600.0)
    try:
        for _ in range(4):
            w._probe_idle()
    finally:
        W.SessionEndWatcher._input_idle_s = _orig
    check("sleep: 10 minutes of INPUT IDLENESS on a running machine does not "
          "report a suspend", hits["suspend"] == 0, str(hits))
    check("sleep: ...and does not report a fake wake either",
          hits["wake"] == 0, str(hits))
    check("sleep: the idle probe still records the reading for diagnostics",
          w._idle_last == 600.0, f"_idle_last={w._idle_last}")

    # 2. the gap watcher performs no destructive call
    gap_calls = calls_of(inspect.getsource(A.App._sleep_gap_watch))
    check("sleep: a late timer cannot call _handle_suspend",
          "_handle_suspend" not in gap_calls, str(sorted(gap_calls)))
    check("sleep: a late timer cannot call stop_proxy either",
          "stop_proxy" not in gap_calls, str(sorted(gap_calls)))
    check("sleep: ...it still re-arms the network state",
          "_post_wake_recovery" in gap_calls, "")

    # 3. the real broadcast path is untouched
    disp = inspect.getsource(A.App._dispatch_ui_event)
    check("sleep: PBT_APMSUSPEND still reaches _handle_suspend",
          'kind == "suspend"' in disp and "_handle_suspend()" in disp, "")

    # 4. the authoritative evidence exists and is a number
    sec = W.SessionEndWatcher.sleep_seconds()
    check("sleep: the OS sleep counter is readable (0.0 = no evidence)",
          isinstance(sec, float) and sec >= 0.0, f"{sec:.3f} s")

    # 5. the log must not claim a sleep it did not observe
    gap_src = inspect.getsource(A.App._sleep_gap_watch)
    check("sleep: the log line distinguishes a stall from a real sleep",
          "not a " in gap_src and "woke from sleep" in gap_src, "")

    print(f"\n  Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} "
          "passed")
    return 0 if all(c for _, c in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
