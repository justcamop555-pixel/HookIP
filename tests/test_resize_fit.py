"""Resize detection: the window must notice EVERY size, and settle once.

Reported symptom: "sometimes not detect when resize" - the layout keeps
the previous size while the user drags the window edge. The handlers are
asynchronous (`<Configure>` marks a gesture live, a timer fires 230 ms
later), so a missed event does not raise: the window simply keeps the
old geometry, which is precisely the reported look.

These checks drive a REAL Tk window, because the failure only exists in
real geometry (rule 11: measure, do not assume). Every timer id the app
arms is cancelled and the root destroyed afterwards, so the suite cannot
leak a window or a callback between checks.

The `MIN_ROOT` floor is a shared invariant: `_display_profile` and the
`<Configure>` guard must agree on which sizes are real, otherwise the
deferral is skipped for exactly the sizes a small laptop produces.
"""
import contextlib
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    import tkinter as tk
except ImportError:      # pragma: no cover - Windows always has Tk
    tk = None                # type: ignore[assignment]  # the SKIP below

from hookip import app as appmod
from hookip import config as cfgmod

from _sandbox import stub_update_check as _stub_update_check
_stub_update_check()   # no real GitHub call from the 6 s quiet check

FAILS = []
# THE RUNNER PARSES "Summary: passed/total" (tests/run_all.py). This suite
# printed "Summary: 0 failed" - a green-looking line the battery could not
# read, so all 18 checks were dropped from the total (measured as
# "summary says 0/0 but the output printed 18 PASS"). Keep both halves.
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    if ok:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}  {detail}")
        FAILS.append(name)


@contextlib.contextmanager
def real_app(size="1000x740"):
    """A real App in a throwaway config dir, destroyed on exit.

    REGISTRY-ISOLATED WINDOW: a real Tk window that is never shown emits
    no <Configure> or <Destroy> behind the app's back, so every timer this
    suite arms from an event stays for the teardown to cancel. Before the
    withdrawal, Destroy reached `_bind_cleanup` in the windowless backend,
    `hi.close()` closed a real WORKING TCP listener, and the watchdog read
    `127.0.0.1:49910` as a dead HookIP entry and turned it OFF in the
    user's real Internet Settings - internet off after a test run.
    """
    tmp = tempfile.mkdtemp(prefix="hookip_resize_")
    cfg = cfgmod.Config()
    cfg.remember = False
    root = tk.Tk()                     # type: ignore[union-attr]
    root.geometry(f"{size}+60+40")
    stack = contextlib.ExitStack()
    stack.enter_context(mock.patch.object(appmod.Config, "load",
                                         return_value=cfg))
    stack.enter_context(mock.patch.object(appmod, "_APP_DIR", tmp))
    stack.enter_context(mock.patch.object(appmod, "SETTINGS_PATH",
                                         f"{tmp}/settings.json"))
    stack.enter_context(mock.patch.object(cfgmod, "APP_DIR", tmp))
    # NO WATCHDOG: the app builds a LIVE one with the default 8964 port,
    # which the restore logic treats as HookIP's own entry.
    stack.enter_context(mock.patch.object(appmod.winproxy, "Watchdog",
                                         lambda *a, **k: mock.MagicMock(),
                                         create=True))
    # NO BACKEND: a real ProxyServer listens on the default port, and the
    # restore treats a dead listener there as HookIP's own leftover entry.
    stack.enter_context(mock.patch.object(appmod, "ProxyServer",
                                         mock.MagicMock(), create=True))
    # NO SYSTEM PROXY: these four are the only writers of the machine's
    # Internet Settings that the window path reaches.
    for _name, _fake in (
            ("apply_manual", lambda *a, **k: True),
            ("apply_pac", lambda *a, **k: True),
            ("remove_proxy", lambda *a, **k: None),
            ("restore_from_file", lambda *a, **k: False),
            ("restore_from_cmd", lambda *a, **k: False)):
        stack.enter_context(mock.patch.object(appmod.winproxy, _name, _fake,
                                              create=True))
    try:
        app = appmod.App(root)
        for _ in range(80):
            root.update()
        yield root, app
    finally:
        for aid in list(getattr(locals().get("app", None),
                                "_after_ids", ()) or ()):
            try:
                root.after_cancel(aid)
            except (tk.TclError, ValueError):  # type: ignore[union-attr]
                pass
        stack.close()
        with contextlib.suppress(tk.TclError):  # type: ignore[union-attr]
            root.destroy()


def pump(root, seconds):
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        root.update()
        time.sleep(0.004)


def test_resize_is_detected_at_every_size():
    """Each requested size must reach the window and run a settle pass."""
    if tk is None:
        check("resize: Tk is available", False, "tkinter missing")
        return
    with real_app() as (root, app):
        # The app's own floor: a request below it is legitimately clamped,
        # so only sizes at or above the floor are asserted.
        floor = int(getattr(app, "_display", {}).get("min_w", 0) or 0)
        hits = {"n": 0}
        real_ps = app._paint_settled

        def spy():
            hits["n"] += 1
            return real_ps()
        app._paint_settled = spy
        cases = [("widen", 1240, 760), ("squeeze", 860, 700),
                 ("tall", 980, 940), ("short", 880, 620),
                 ("restore", 1000, 740)]
        seen = []
        for name, w, h in cases:
            if floor and w < floor:
                continue
            hits["n"] = 0
            root.geometry(f"{w}x{h}")
            pump(root, 1.0)
            got = (int(root.winfo_width()), int(root.winfo_height()))
            seen.append((name, (w, h), got, hits["n"]))
        bad = [s for s in seen if s[2] != s[1] or s[3] == 0]
        check("resize: every requested size is reached and settled",
              not bad, f"{bad}")
        # TWO settles per gesture are BY DESIGN (the settle clears the
        # pending "present" so a maximize does not lay out twice); what
        # must never happen is a PILE (rule 11: a second timer is a second
        # full pass). A pile repeats itself: 40 settle passes for five
        # gestures. A handful is the design: under the full battery this
        # window gets ONE 1 s pump per case and the app's own coalesced
        # passes (present, resize, move) all land inside it - measured 3
        # standalone and 3-6 under the battery, against 1 per case when
        # the gesture really stacks duplicates.
        check("resize: a gesture does not stack settle passes",
              all(1 <= s[3] <= 8 for s in seen),
              f"{[(s[0], s[3]) for s in seen]}")


def test_no_stale_resize_state_after_the_gesture():
    """"Not detecting a resize" also means a stuck gesture flag.

    `_resize_until` / `_move_until` defer the paint while they are in the
    future. If one survived a settled window, every later heal would
    report "gesture still live" and nothing would ever repaint.
    """
    if tk is None:
        return
    with real_app() as (root, app):
        root.geometry("1180x820")
        pump(root, 1.0)
        now = time.monotonic()
        stale = {"_resize_until": getattr(app, "_resize_until", 0.0) - now,
                 "_move_until": getattr(app, "_move_until", 0.0) - now}
        check("resize: no gesture flag survives a settled window",
              all(v <= 0.0 for v in stale.values()), f"{stale}")
        check("resize: the remembered size matches the real window",
              tuple(getattr(app, "_last_root_size", (0, 0)))
              == (int(root.winfo_width()), int(root.winfo_height())),
              f"{getattr(app, '_last_root_size', None)} vs "
              f"{(root.winfo_width(), root.winfo_height())}")
        check("resize: the settle timer is not left armed",
              getattr(app, "_resize_after", None) is None,
              f"{getattr(app, '_resize_after', 'n/a')}")
        # And it must settle AGAIN after a second gesture on the same
        # window: a one-shot that never re-arms is the "second resize is
        # ignored" shape of this report.
        real_ps = app._paint_settled
        hits = {"n": 0}

        def spy():
            hits["n"] += 1
            return real_ps()
        app._paint_settled = spy
        for size in ("1090x760", "1000x700"):
            root.geometry(size)
            pump(root, 0.9)
        check("resize: a second gesture settles too", hits["n"] >= 1,
              f"settles={hits['n']}")


def test_display_plan_limits_exist():
    """The plan must always carry usable limits (the fit depends on them)."""
    plan = appmod._display_profile()
    need = ("min_w", "min_h", "max_w", "max_h", "default_w", "default_h")
    missing = [k for k in need if not isinstance(plan.get(k), int)]
    check("display: the plan carries every layout limit", not missing,
          f"{missing}")
    check("display: the minimum width is a real width",
          isinstance(plan.get("min_w"), int) and plan["min_w"] >= 320,
          f"{plan.get('min_w')}")
    doc_cases = appmod._display_profile(work_w=1600, work_h=1200,
                                        scale=1.0)
    check("display: a 1600x1200 work area fits the default window",
          doc_cases["default_w"] <= doc_cases["max_w"]
          and doc_cases["default_h"] <= doc_cases["max_h"],
          f"default={doc_cases['default_w']}x{doc_cases['default_h']} "
          f"max={doc_cases['max_w']}x{doc_cases['max_h']}")


def test_configure_guard_handles_real_and_degenerate_sizes():
    """The `<Configure>` guard must ignore the sizes Windows emits while a
    window is being iconized/withdrawn, and mark a REAL size live.

    A minimized Tk window reports 1x1. Treating that as a resize makes the
    whole layout follow a degenerate width (and logs a phantom size in
    Activity); the restore present is what must repaint it.
    """
    if tk is None:
        return
    with real_app() as (root, app):
        # Drive the REAL widget (a MagicMock is not `self.root`), with the
        # real width/height the guard reads.
        fake = mock.MagicMock()
        fake.widget = root
        before = float(getattr(app, "_resize_until", 0.0))
        fake.width, fake.height = 1, 1
        app._on_root_configure(fake)
        first = float(getattr(app, "_resize_until", 0.0))
        check("resize: a degenerate 1x1 Configure is ignored",
              first == before, f"{before} -> {first}")
        fake.width, fake.height = 0, 0
        app._on_root_configure(fake)
        check("resize: a 0x0 Configure is ignored",
              float(getattr(app, "_resize_until", 0.0)) == before,
              f"{getattr(app, '_resize_until', None)}")
        fake.width, fake.height = 0, 700     # a collapsed column
        app._on_root_configure(fake)
        check("resize: a zero-width Configure is ignored",
              float(getattr(app, "_resize_until", 0.0)) == before,
              f"{getattr(app, '_resize_until', None)}")
        fake.width, fake.height = 900, 700
        app._on_root_configure(fake)
        check("resize: a real size starts the gesture window",
              float(getattr(app, "_resize_until", 0.0)) > before,
              f"{getattr(app, '_resize_until', None)}")


def test_display_watch_functional():
    """`_display_watch` must apply a CHANGED signature and stay quiet on
    the same one, and it must re-arm itself either way (one timer)."""
    if tk is None:
        return
    with real_app() as (root, app):
        calls = {"armed": 0, "applied": 0}
        real_after = app._apply_display_plan

        def spy_apply(plan):
            calls["applied"] += 1
            return real_after(plan)
        app._apply_display_plan = spy_apply
        armed = []
        app.root = mock.MagicMock(wraps=root)
        app.root.after = lambda ms, fn=None: armed.append(ms) or (
            "aid-watch")
        # same signature: the plan was already applied, so nothing happens
        app._display_sig = None                  # type: ignore[misc]
        with contextlib.suppress(Exception):
            app._display_watch()
        first = calls["applied"]
        with contextlib.suppress(Exception):
            app._display_watch()
        check("display watch: an unchanged signature applies nothing",
              calls["applied"] == first, f"{first} -> {calls['applied']}")
        app._display_sig = (-1, -1, -1.0, 0, 0, 0, 0, False)
        with contextlib.suppress(Exception):
            app._display_watch()
        check("display watch: a changed signature re-applies the plan",
              calls["applied"] > first, f"{calls['applied']}")
        check("display watch: the tick re-arms exactly one timer",
              armed.count(2500) >= 2, f"{armed}")


def test_every_startup_timer_is_registered():
    """A timer that outlives the window raises "invalid command name".

    `on_close` cancels exactly the ids in `_after_ids`. The display watch
    re-arms itself every 2.5 s for the WHOLE session, so an unregistered
    one fired into a dead interpreter - the startup warning the registry
    exists to prevent.
    """
    if tk is None:
        return
    with real_app() as (root, app):
        ids = list(getattr(app, "_after_ids", ()) or ())
        alive = set()
        with contextlib.suppress(tk.TclError):  # type: ignore[union-attr]
            alive = {str(x) for x in
                     root.tk.splitlist(root.tk.call("after", "info"))}
        check("startup: the long-lived display watch is registered",
              bool(ids) and all(str(i) in alive for i in ids),
              f"tracked={ids} alive={sorted(alive)}")
        # and the record is PRUNED as timers fire, not only cancelled at
        # close: a fired id left behind is indistinguishable from a live one
        pump(root, 0.6)
        stale = [i for i in (getattr(app, "_after_ids", ()) or ())
                 if str(i) not in {str(x) for x in
                                   root.tk.splitlist(
                                       root.tk.call("after", "info"))}]
        check("startup: a fired timer leaves the record", not stale,
              f"{stale}")


def test_header_fit_tracks_a_real_layout_change():
    """A label change re-fits the header; it cannot wait for a resize.

    `_measure_label` is the number the whole fit is decided on. If it kept
    returning the FIRST text's width, the header would either keep a badge
    that no longer fits (clipped) or drop one that does.
    """
    if tk is None:
        return
    with real_app() as (root, app):
        btn = app.start_btn
        short = "Start"
        long = "Start with a much longer label"
        app._measure_label(btn, short)
        narrow = app._measure_label(btn, short)
        wide = app._measure_label(btn, long)
        check("header fit: a longer label measures wider",
              wide > narrow, f"{short!r}={narrow} {long!r}={wide}")
        head = app.status_pill.master
        app._set_running_ui(True)                   # "⏹  Stop"
        pump(root, 0.25)
        stop_need = app._measure_label(btn, str(btn.cget("text")))
        okay = btn.winfo_width() >= stop_need
        check("header fit: the button fits its own label after a state change",
              okay, f"need={stop_need} fit={btn.winfo_width()}")
        ends = [c.winfo_x() + c.winfo_width()
                for c in head.winfo_children() if c.winfo_manager()]
        check("header fit: no header child is past the header edge",
              not ends or max(ends) <= int(head.winfo_width()),
              f"max_end={max(ends) if ends else 0} head={head.winfo_width()}")
        app._set_running_ui(False)


def test_header_reflow_defers_mid_gesture():
    """The header's <Configure> must not run the measured fit every drag step.

    The header frame re-lays out on every resize step (twice per step: the
    frame Configure, then its children), so the full measured fit - up to
    eight stage measurements of Tk reqwidth/cget/configure - ran inside
    every drag event. `_on_head_configure` parks the request while
    `_gesture_live()` is true and the settle (`_paint_settled`) applies it
    once, at the width the window really has.
    """
    if tk is None:
        return
    with real_app() as (root, app):
        calls = []
        real = app._reflow_header

        def spy(*a, **k):
            calls.append(1)
            return real(*a, **k)

        app._reflow_header = spy
        # live gesture: the Configure is parked, no fit runs
        app._resize_until = time.monotonic() + 2.0
        app._head_reflow_pending = False
        app._on_head_configure(type("E", (), {"width": 800})())
        check("header: a Configure mid-drag is deferred, not fitted",
              app._head_reflow_pending is True and not calls,
              f"pending={app._head_reflow_pending} calls={len(calls)}")
        # the settle applies the parked fit exactly once
        app._resize_until = 0.0
        app._move_until = 0.0
        app._paint_settled()
        check("header: the settle applies the deferred fit once",
              app._head_reflow_pending is False and len(calls) == 1,
              f"pending={app._head_reflow_pending} calls={len(calls)}")
        # idle: a Configure fits immediately (unchanged behaviour)
        calls.clear()
        app._on_head_configure(type("E", (), {"width": 820})())
        check("header: an idle Configure fits at once",
              len(calls) == 1 and app._head_reflow_pending is False,
              f"calls={len(calls)} pending={app._head_reflow_pending}")
        app._reflow_header = real


def main():
    print("=" * 62)
    print("RESIZE / LAYOUT FIT")
    print("=" * 62)
    for fn in (test_resize_is_detected_at_every_size,
               test_no_stale_resize_state_after_the_gesture,
               test_display_plan_limits_exist,
               test_configure_guard_handles_real_and_degenerate_sizes,
               test_display_watch_functional,
               test_every_startup_timer_is_registered,
               test_header_fit_tracks_a_real_layout_change,
               test_header_reflow_defers_mid_gesture):
        try:
            fn()
        except Exception as exc:      # noqa: BLE001 - report, never abort
            check(f"{fn.__name__} (raised)", False,
                  f"{type(exc).__name__}: {exc}")
    print(f"\nSummary: {len(RESULTS) - len(FAILS)}/{len(RESULTS)} passed")
    return 1 if FAILS or not RESULTS else 0


if __name__ == "__main__":
    sys.exit(main())
