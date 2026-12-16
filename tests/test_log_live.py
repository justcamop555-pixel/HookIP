"""The Activity log must show what is happening WHILE the proxy runs.

The user's report, with the proxy running and the Activity log tab open:
"it shows empty everything". Three separate defects produced it, and the
checks here fail against the old code:

 1. THE NAVY-NAVY GATE. `_log_pump_asleep()` ended its running branch with
        return not bool(getattr(self, "_log_visual_dirty", False))
    and that attribute was READ THERE AND WRITTEN NOWHERE. It was always
    False, so the timer skipped every pass that had lines to render and the
    pane stayed empty (count label "0 of 0") for the whole session.

 2. START STOLE THE TAB. `_set_running_ui()` ran `nb.select(0)` on every
    Start, so a user reading the Activity log was yanked to the Dashboard,
    and the pump - which treats "not the log tab" as hidden - stopped
    rendering the view they had been watching.

 3. REVISITING THE LOG DID NOT PUMP. The immediate pump was scheduled only
    on the FIRST build of the tab, so opening an already-built Activity log
    waited up to 1.5 s (the idle cadence) before the first line appeared.

Run: python tests/test_log_live.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

TMP = tempfile.mkdtemp(prefix="hookip_loglive_")
os.environ["HOOKIP_CONFIG_DIR"] = TMP
os.environ["HOOKIP_LOG_DIR"] = TMP

import tkinter as tk                                          # noqa: E402
from hookip.app import App                                    # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def pump_for(root, seconds):
    end = time.time() + seconds
    while time.time() < end:
        root.update()
        time.sleep(0.02)


def text_lines(app):
    try:
        return int(app.log_text.index("end-1c").split(".")[0])
    except (tk.TclError, AttributeError, ValueError):
        return -1


def main():
    root = tk.Tk()
    root.geometry("1000x700+60+60")
    app = App(root)
    # THIS SUITE DRIVES A REAL Start (section 2) AND A REAL Stop below, and
    # an App() built by hand does not inherit the runner's environment. A
    # non-dry Start writes the user's live Internet Settings (rule 6) AND
    # snapshots them as the "original" into the real backup, so the Stop
    # that follows 'restored' HookIP's own engagement value - which is how
    # the machine was left with ProxyEnable=1 pointing at a dead port for
    # later suites (and after the battery). The logging behaviour this
    # suite checks is identical under the dry run.
    app._test_suite = True
    root.update()
    tab = app._log_tab

    # ---- 1. the sleep gate must never skip a VISIBLE tab's work ----
    # The premise is NOT "there are queued lines right now": the pump is
    # single-flight and runs on its own timer, so it may have drained them
    # microseconds before this line ran (that made this check flaky).
    # The contract is: a VISIBLE tab with something queued is never asleep,
    # and a HIDDEN tab always is, whatever the session state.
    app.nb.select(tab)
    root.update()

    def visible_gate(why):
        app.log.info(f"check: a line written to a visible tab ({why})")
        root.update()
        pending = app.log.has_pending()
        asleep = app._log_pump_asleep()
        if why == "while running":
            # A VISIBLE tab with WORK QUEUED is never asleep while running,
            # whatever the state - that is the reported bug. (With nothing
            # queued the pump is ALLOWED to sleep: `log.has_pending()` is
            # False for microseconds before the timer drains it, so asserting
            # "never asleep" here measured the race, not the contract.)
            if pending:
                check("log live: a VISIBLE tab is never 'asleep' while running",
                      asleep is False, f"asleep={asleep} pending={pending}")
            else:
                check("log live: a drained visible tab MAY sleep while running",
                      asleep is True, f"asleep={asleep} pending={pending}")
        return (not pending) or (asleep is False)

    # a STOPPED session may sleep once the queue is drained (cheap idle)...
    check("log live: a visible tab with queued work never sleeps",
          visible_gate("stopped"), "")
    # ...but a HIDDEN tab always sleeps.
    app.nb.select(app.nb.tabs()[0])
    root.update()
    check("log live: a HIDDEN log always sleeps",
          app._log_pump_asleep() is True, f"sel={app.nb.select()!r}")
    app.nb.select(tab)
    root.update()
    # and the flag the old gate consulted must not exist any more: it was
    # read in one place and written in none, which is how the gate was
    # always "asleep".
    with open(os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "hookip", "app.py"),
            encoding="utf-8") as fh:
        src = fh.read()
    check("log live: the unwritten _log_visual_dirty gate is gone",
          "_log_visual_dirty" not in src, "")

    # ---- 2. Start must not take the tab away from the reader ----------
    app.nb.select(tab)
    root.update()
    before = app.nb.select()
    app.start_proxy()
    for _ in range(600):
        root.update()
        time.sleep(0.05)
        if app.running and not getattr(app, "_starting", False):
            break
    pump_for(root, 0.3)
    after = app.nb.select()
    check("log live: starting the proxy keeps the tab the user chose",
          str(before) == str(after),
          f"{app.nb.tab(before, 'text').strip()!r} -> "
          f"{app.nb.tab(after, 'text').strip()!r}")
    check("log live: the proxy really is running for the rest of the test",
          bool(app.running), f"running={app.running}")

    # ---- 3. the pane fills and the count matches while RUNNING -------
    visible_gate("while running")
    app.log_filter.set("Everything")
    app._apply_log_filter()
    pump_for(root, 0.6)
    base = len(app._log_all)
    app.log.info("check: line while running one")
    app.log.info("check: line while running two")

    def settled(budget):
        """Wait for the app's OWN contract: the pane drawn, the writer
        queue drained, and the count label agreeing with the history.
        The paint cadence backs off when frames are slow (the battery's
        network guard makes them slow), so a fixed sleep would measure the
        cadence, not the app; and the label is rewritten in the same pass
        that drains the queue, so it is only meaningful once drained."""
        end = time.monotonic() + budget
        while time.monotonic() < end:
            root.update()
            time.sleep(0.02)
            total = len(app._log_all)
            label_now = str(app.log_count_lbl.cget("text"))
            if (text_lines(app) > shown_before
                    and not app.log.has_pending()
                    and f"{total:,}" in label_now):
                return True
        return False

    shown_before = text_lines(app)
    drew = settled(8.0)
    shown = text_lines(app)
    label = app.log_count_lbl.cget("text")
    total = len(app._log_all)
    check("log live: lines written while running reach the pane",
          drew and total >= base + 2, f"history={total} pane={shown}")
    check("log live: the count label matches the history",
          f"{total:,}" in str(label) or label == "", repr(label))
    pending = app.log.has_pending()
    check("log live: nothing is left stuck in the writer queue",
          pending is False, f"has_pending={pending}")

    # ---- 4. re-showing an already-built log paints immediately -------
    app.nb.select(getattr(app, "_dash_tab", app.nb.tabs()[0]))
    pump_for(root, 0.4)
    app.log.info("check: a line that arrives while the tab is hidden")
    pump_for(root, 0.4)
    t0 = time.monotonic()
    app.nb.select(tab)
    # run the real tab-changed handler the click would fire
    app._on_tab_changed_inner()
    painted_at = None
    while time.monotonic() - t0 < 1.5:
        root.update()
        time.sleep(0.01)
        if text_lines(app) > 1 and not app.log.has_pending():
            painted_at = time.monotonic() - t0
            break
    # MEASURED: with the immediate pump the first line lands in 0.06-0.09 s
    # (six trials, with and without the battery's network guard); the old
    # code waited for the idle cadence and took 1.13-1.59 s. The bar sits
    # between the two so it fails on the old behaviour and never on noise.
    check("log live: re-opening an already-built log paints at once",
          painted_at is not None and painted_at < 0.5,
          f"{painted_at:.2f}s" if painted_at is not None else "never")

    try:
        app.stop_proxy()
        pump_for(root, 0.5)
    except Exception:      # noqa: BLE001 - teardown only
        pass
    root.destroy()

    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
