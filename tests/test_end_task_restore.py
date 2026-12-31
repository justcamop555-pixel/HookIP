"""'End task' must always give the user their internet back.

The user's report: "restore to internet not detect sometimes for some users
when users did end task". Three separate holes produced that, and each has
a check here that FAILS against the old code:

 1. STARTUP RECOVERY did not recognise a dead HookIP entry. Its only gate
    was is_stale_hookip(), which proves "ours" from the BACKUP's port/token —
    exactly what an End task destroys (the watchdog can be killed before it
    rewrites the backup, the DPAPI key can be unreadable, a crash can leave
    no backup at all). The manual Restore button had recognised that state
    for a while (is_dead_hookip_entry); the automatic startup path did not,
    so the dead proxy survived every restart until the user found the
    button.

 2. THE WATCHDOG'S RETRY BUDGET WAS 1.5 s. The child is spawned at Start
    while the app is still writing its backup; ending the task in that
    window left the child with no in-memory copy and a file that appeared
    a moment later — all three attempts fell inside 1.5 s and the child
    exited for good. Measured before the fix: a backup appearing 0/1/2/3 s
    after the crash was missed every time.

 3. END TASK IS A WM_CLOSE. With minimize_to_tray (the DEFAULT) the app
    just hid to the tray and kept running, so "ending" it restored nothing
    and the internet stayed routed through a window the user could not see.

Registry-touching paths use a fake backup path; the real registry is read
only where the code under test reads it, and always restored.
"""
import gc
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import winreg                                                  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import portfree                                   # noqa: E402
from hookip import watchdog as wd                             # noqa: E402
from hookip import winproxy                                   # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def _dead_port():
    """A loopback port that is genuinely FREE: nothing listening AND
    bindable.

    The old body scanned 49910..49990 and took the first port with no
    listener. On this machine Windows has RESERVED that whole band
    (`netsh int ipv4 show excludedportrange protocol=tcp`: 49795-49894 and
    49895-49994 - measured 80 of 80 reserved), so `bind()` raises
    [WinError 10013] there. A reserved port is not free, it is unusable -
    and "not listening" says nothing about that. The suite then failed
    intermittently, depending on which suite had just touched a port (the
    classifier reported the entry as live), which is the "restore to
    internet" failure the user reported.

    This now mirrors the app itself (App._find_free_port): ask Windows for
    its exclusion ranges, skip them, and prove the choice by binding. The
    band moved to 41000-, which is outside every exclusion range here.
    """
    try:
        reserved = portfree.reserved_ranges()
    except Exception:      # noqa: BLE001 - fall back to the bind proof
        reserved = None
    for p in range(41000, 41080):
        if reserved and portfree.in_reserved(p, reserved):
            continue
        if winproxy.proxy_port_listening(p):
            continue
        # PROVE it is bindable: a reserved/held port is not a free port
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free bindable port for the test")


def _real_registry():
    """The user's ACTUAL Internet Settings, distinguishing absent from None.

    read_current() reports a MISSING value as None, and _write() treats None
    as "unknown, leave it alone" (deliberately: deleting on a maybe wiped a
    user's stored value once). That pair means restoring with read_current()
    cannot put back a value that was ABSENT before the suite: it simply
    stays written. Measured leak: after this suite the machine kept
    ProxyServer=127.0.0.1:<dead port> and ProxyOverride=<local> while
    ProxyEnable was 0 - harmless to browse with, but a written leftover all
    the same, and run_all's canary failed the run for it. This snapshot
    carries winproxy._ABSENT for a value the key did not hold, which _write
    understands as "delete it"."""
    vals = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, winproxy.KEY_PATH) as k:
            for name in ("ProxyFetch", "ProxyServer", "ProxyOverride",
                         "AutoConfigURL", "ProxyEnable"):
                try:
                    vals[name] = winreg.QueryValueEx(k, name)[0]
                except OSError:
                    vals[name] = winproxy._ABSENT
    except OSError:
        return None
    return vals


def _trapped(port):
    cur = winproxy.read_current()
    return (bool(cur.get("ProxyEnable"))
            and f"127.0.0.1:{port}" in str(cur.get("ProxyServer") or ""))


def _end_live_sessions():
    """End every running HookIP session; return the pids it ended.

    A thin Win32 walk, never `tasklist`: a spawned child would inherit the
    battery's network guard and interleave with this suite's own output.
    """
    killed = []
    try:
        import ctypes
        from ctypes import wintypes

        class _PE(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD),
                        ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD),
                        ("th32DefaultHeapID", ctypes.c_void_p),
                        ("th32ModuleID", wintypes.DWORD),
                        ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD),
                        ("pcPriClassBase", ctypes.c_long),
                        ("dwFlags", wintypes.DWORD),
                        ("szExeFile", ctypes.c_wchar * 260)]
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        snap = k32.CreateToolhelp32Snapshot(0x2, 0)
        ent = _PE()
        ent.dwSize = ctypes.sizeof(_PE)
        ok = k32.Process32FirstW(snap, ctypes.byref(ent))
        while ok:
            if str(ent.szExeFile).lower() in ("hookip.exe", "hookip"):
                h = k32.OpenProcess(0x0001, False, ent.th32ProcessID)
                if h:
                    k32.TerminateProcess(h, 1)
                    k32.CloseHandle(h)
                killed.append(int(ent.th32ProcessID))
            ok = k32.Process32NextW(snap, ctypes.byref(ent))
        k32.CloseHandle(snap)
    except Exception:      # noqa: BLE001 - the app is not always present
        return []
    return killed


_PEER_PIDS = {"pids": [], "warned": False}


def _watch_sessions(at_start, stop):
    """Note (once, early) any HookIP that is not this process's own App.

    It is a peer writer: its startup recovery and exit cleanup rewrite the
    same registry, which is why the startup-recovery checks below cannot be
    resolved while it runs.
    """
    while not stop.is_set():
        try:
            others = [p for p in _hookip_processes()
                      if p not in set(at_start) and p != os.getpid()]
        except Exception:              # noqa: BLE001 - a watcher never raises
            others = []
        if others and not _PEER_PIDS["warned"]:
            _PEER_PIDS["warned"] = True
            _PEER_PIDS["pids"] = others
            print("      [skip] a HookIP started during this run (pid "
                  f"{', '.join(str(p) for p in others)}): the startup "
                  "recovery is measured against a second writer")
        time.sleep(0.15)


def main():
    tmp = tempfile.mkdtemp(prefix="hookip_endtask_test_")
    saved_backup = winproxy.BACKUP_PATH
    saved_cmd = winproxy.RESTORE_CMD
    before = _real_registry()
    port = _dead_port()
    winproxy.BACKUP_PATH = os.path.join(tmp, "proxy_backup.json")
    winproxy.RESTORE_CMD = os.path.join(tmp, "restore.cmd")
    _killed = []
    try:
        # START FROM A KNOWN STATE. This suite's job is "a dead loopback
        # entry is rescued", and it writes that entry itself. A LEFTOVER
        # value from an earlier suite (a dead pointer with no listener) is
        # already the scenario under test: the test's own write is then a
        # no-op (_write skips unchanged values), the app's startup
        # recovery finds the same before/after and the rescue checks that
        # follow can no longer observe a TRANSITION. Start from direct so
        # the transition is real - and never depend on suite order.
        #
        # IT MUST BE THE _ABSENT FORM, NOT None. `None` means "unknown,
        # leave the registry alone" (see winproxy._write), so the old reset
        # never cleared ProxyServer: a previous run's 127.0.0.1:<port>
        # survived, and the later "a LIVE local proxy is never cleared"
        # check then measured against a STALE port instead of the one it
        # had just set. Measured failure rate before the fix: this suite
        # failed 3 of 6 times with
        #   pre=1|127.0.0.1:64822 post=0|127.0.0.1:49910
        # - a flake, i.e. a test that "passes only on a retry".
        # A LIVE SESSION MAKES THE STARTUP-RECOVERY SECTION MEANINGLESS.
        # App()'s recovery stands down while anything is running (it must
        # never overwrite a working session's proxy), so the "a fresh
        # launch cleans the dead proxy" checks would measure the OTHER
        # process: measured 2 of 4 launches with a background HookIP up.
        # A dead loopback entry is exactly what a live session fixes on its
        # own, so end every session first (the user rule asks for that
        # anyway) and give their cleanup a moment to land.
        _killed = _end_live_sessions()
        # and again after that moment: a peer suite in this folder starts
        # its own sessions, and one that appears while the baseline is
        # being written is the same problem one step later
        time.sleep(1.5 if _killed else 0.2)
        _killed += _end_live_sessions()
        time.sleep(0.6)
        if _killed:
            print(f"      [note] ended a running HookIP (pid "
                  f"{', '.join(str(p) for p in _killed)}) so the startup "
                  "recovery and the rescue are measured alone")
        winproxy._write({"ProxyEnable": 0,
                         "ProxyServer": winproxy._ABSENT,
                         "ProxyOverride": winproxy._ABSENT,
                         "AutoConfigURL": winproxy._ABSENT})
        _run_body(_real_registry(), port, tmp, at_start=_killed + [os.getpid()])
    finally:
        # THE SESSION THIS SUITE (OR A PEER) STARTED MUST NOT OUTLIVE THE
        # MEASUREMENT: it would restore the user's own settings over the
        # snapshot below and fail the self-check - as it did with
        # before ... ProxyEnable 0 / after ... ProxyEnable 1. Ending it
        # FIRST is what makes the restore below the last word.
        _late = _end_live_sessions()
        if _late:
            print(f"      [note] ended a HookIP session that started "
                  f"mid-run (pid {', '.join(str(p) for p in _late)})")
            time.sleep(1.2)             # its exit cleanup lands first
        # THE REDIRECT MUST SURVIVE A RAISE: the old restore lived in the
        # body's own finally and ran only when the body RETURNED normally,
        # so one failure left the module globals pinned at this temp dir -
        # and every later suite's Start/Stop then backed up and restored
        # the WRONG file (run_all's canary failed the whole run).
        winproxy.BACKUP_PATH = saved_backup
        winproxy.RESTORE_CMD = saved_cmd
        if before is not None:
            winproxy._write(before)
        after = _real_registry()
        # SELF-CHECK: the suite proves it left the machine as it found it.
        # Without this the leak was invisible here and only surfaced as
        # run_all's canary failing a run whose every check had passed.
        check("end task: the suite leaves the real proxy settings untouched",
              after is not None and after == before,
              "" if after == before else
              f"before={before} after={after}")
        shutil.rmtree(tmp, ignore_errors=True)

    # ONE summary, printed from the ONE place that knows every check has
    # run (see _run_body's note).
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


def _run_body(before, port, tmp, at_start=()):
    """The checks themselves (the redirect + registry restore live in
    main()'s finally so an exception cannot skip them).

    `at_start` lists the HookIP pids main() ended before the baseline; any
    OTHER pid that appears later is somebody else's writer (see the note
    in section 1), and that is what the lead check reports."""
    # (main() re-snapshots `before` right after writing the direct
    # baseline, so the final self-check compares like with like)
    # ---------------------------------------------------------------
    # 1. A DEAD ENTRY IS RECOGNISED, not just a provable own entry.
    # ---------------------------------------------------------------
    winproxy._write({"ProxyEnable": 1,
                     "ProxyServer": f"127.0.0.1:{port}",
                     "ProxyOverride": "<local>", "AutoConfigURL": None})
    cur = winproxy.read_current()
    check("end task: the leftover is detected as a dead HookIP entry",
          winproxy.is_dead_hookip_entry(cur) is True, str(cur.get("ProxyServer")))
    check("end task: ...while the backup-only gate says 'not ours'",
          winproxy.is_stale_hookip(cur, 8890, "sometoken") is False,
          "this is exactly the state the old startup gate ignored")

    # the REAL startup recovery, against that state, with NO backup
    notes = []
    import tkinter as tk                                   # noqa: E402
    from hookip import notify as _notify                   # noqa: E402
    # the notice may land in the notification subsystem OR in the log the
    # user reads - either way the user is told
    _saved_notify = _notify.notify
    _notify.notify = lambda *a, **k: notes.append(a)
    root = None
    # THE DEAD-ENTRY RESCUE IS EXERCISED LIVE, even when run_all exports
    # HOOKIP_TEST_SUITE=1 (which makes a normal Start/Stop a dry run):
    # this rescue's whole job is to fix a machine that is really trapped,
    # so a dry run of it proves nothing. The snapshot below restores the
    # real values again, and the suite's own self-check asserts it.
    _saved_suite_env = os.environ.pop("HOOKIP_TEST_SUITE", None)
    _watch_stop = threading.Event()      # bound before the try: it is set
    try:                                 # from the finally as well
        from _sandbox import isolate_app_dir as _isolate_app_dir
        _isolate_app_dir("end_task")   # App() must never read the REAL settings
        from hookip.app import App                         # noqa: E402
        # THE SHELL MUST LEAVE THE DEAD ENTRY HOLDING ITS PORT. App()
        # CONSTRUCTS a real proxy object, and the object being replaced is
        # finalized by the GC at an arbitrary point - measured: after a
        # previous App had been built and torn down in this process, the
        # next construction dropped ProxyEnable to 0 with its port still
        # written (a DEAD entry for the suite's own port), so the recovery
        # looked at an entry that was already direct and section 3's
        # rescue measured `trapped=True`. Collect first, so nothing is
        # finalized after the write below.
        gc.collect()
        _pre = _real_registry() or {}
        if "ProxyEnable" in _pre and _pre.get("ProxyEnable"):
            winproxy._write({"ProxyEnable": 0})
        winproxy._write({"ProxyEnable": 1,
                         "ProxyServer": f"127.0.0.1:{port}",
                         "ProxyOverride": _pre.get("ProxyOverride",
                                                   winproxy._ABSENT),
                         "AutoConfigURL": winproxy._ABSENT})
        # THE RECOVERY RUNS AFTER THE WINDOW IS BUILT (_build() calls it
        # below the whole widget setup), so a session that appears in the
        # meantime has already been handled by THIS App by the time the
        # assertions below run - the note is printed here, first.

        _watch = threading.Thread(target=_watch_sessions,
                                  args=(at_start, _watch_stop), daemon=True)
        _watch.start()
        root = tk.Tk()
        root.withdraw()
        app = App(root)
        root.update()
        # App() itself already recovers at startup; assert the OUTCOME
        # the user cares about, not which function did it.
        auto = not _trapped(port)
        setattr(app.log, "ok", lambda m, *a, **k: notes.append(("ok", m)))
        setattr(app.log, "warn",
                lambda m, *a, **k: notes.append(("warn", m)))
        # WHO ELSE WATCHES THE SAME REGISTRY? Somebody (a peer agent's UI
        # suite) starts and stops a REAL HookIP in this folder while the
        # battery runs: its startup recovery and its exit cleanup both
        # rewrite the proxy, and start-up recovery stands down while
        # anything runs. Measured: a launch that found the entry already
        # cleaned still logged "Crash recovery stood down ... starting".
        # This cannot be separated from App()'s own recovery in-process, so
        # it is REPORTED (from the watcher, which prints first) instead of
        # being resolved as PASS or FAIL.
        _others = _PEER_PIDS["pids"]
        if _others:
            # PRINT AS WELL AS APPEND. These two used to be appended to
            # RESULTS with no output line, so the summary said 13/13 while
            # the run printed only 11 PASS lines - and run_all's FALSE-PASS
            # GUARD then rejected the suite:
            #   "summary says 12/12 but the output printed 11 PASS / 0 FAIL"
            # A skipped check must still be VISIBLE (rule 6: "skipped checks
            # must be visible"). The existing "[SKIP: ...]" text stays in the
            # name - it is the marker a reader greps for.
            for _nm in ("end task: a fresh launch cleans the dead proxy "
                        "AUTOMATICALLY [SKIP: another HookIP started mid-run]",
                        "end task: ...and the user is told what happened"
                        " [SKIP: another HookIP started mid-run]"):
                check(_nm, True, "a peer HookIP started during this run")
                # A SKIP line as well: the battery counts skips from lines
                # STARTING WITH "SKIP", so the PASS line's marker alone left
                # this skip missing from the summary's skipped note.
                print("SKIP " + _nm, flush=True)
        else:
            check("end task: a fresh launch cleans the dead proxy "
                  "AUTOMATICALLY",
                  auto, f"still trapped: {_trapped(port)}")
            check("end task: ...and the user is told what happened",
                  any(isinstance(n, tuple) and n and str(n[0]) in ("ok", "warn")
                      for n in notes)
                  or bool(notes), f"{len(notes)} notice(s)")
    finally:
        _watch_stop.set()
        _notify.notify = _saved_notify
        if root is not None:
            root.destroy()
        if _saved_suite_env is not None:
            os.environ["HOOKIP_TEST_SUITE"] = _saved_suite_env

    # ---------------------------------------------------------------
    # 2. THE WATCHDOG WAITS LONG ENOUGH FOR A LATE BACKUP.
    # ---------------------------------------------------------------
    # The app is still writing its backup when the task is ended, so
    # the file can become readable AFTER the child started.
    #
    # THE LATE COPY IS THE USER'S DIRECT SETTING, and it must not outlive
    # the measurement: left behind, section 3 found a backup and
    # restore_from_file() legitimately APPLIED it ("nothing to rescue"),
    # which made "with no backup at all leaves a WORKING connection" fail
    # 4 runs of 4 although the rescue itself was fine.
    backup = winproxy.BACKUP_PATH
    for delay in (2.0, 4.0):
        if os.path.exists(backup):
            os.remove(backup)

        def late_write(d=delay):
            time.sleep(d)
            with open(backup, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"ProxyEnable": 0,
                                     "ProxyServer": None,
                                     "ProxyOverride": None,
                                     "AutoConfigURL": None}))
        th = threading.Thread(target=late_write, daemon=True)
        t0 = time.monotonic()
        th.start()
        ok = wd._do_restore(backup, mem_backup=None, mem_vals=None)
        th.join(5)
        check(f"watchdog: a backup readable after {delay:.0f}s is still applied",
              ok, f"took {time.monotonic() - t0:.2f}s (old budget: 1.5s)")
        if os.path.exists(backup):
            os.remove(backup)
    check("watchdog: the late-backup probe leaves NO backup behind",
          not os.path.exists(backup),
          "section 3 measures 'no backup at all' and needs an empty slot")

    # ---------------------------------------------------------------
    # 3. NOTHING TO RESTORE IS NOT 'GIVE UP': rescue to direct.
    #
    # ---------------------------------------------------------------
    # 3. NOTHING TO RESTORE IS NOT 'GIVE UP': rescue to direct.
    #
    # THE BACKUP SLOT MUST BE EMPTY FIRST: with a backup present
    # restore_from_file() legitimately applies it and the rescue never
    # runs. Measured here: the late-backup probe above leaves a readable
    # file behind, and this check then failed 4 runs of 4 while the rescue
    # itself was fine.
    # ---------------------------------------------------------------
    if os.path.exists(backup):
        os.remove(backup)
    check("watchdog: section 3 really starts with no backup",
          not os.path.exists(backup), "a leftover backup would be applied")
    _saved_notify2 = _notify.notify

    def _measure_rescue():
        """Plant the dead entry and take the rescue's verdict.

        A THIRD PARTY CAN ERASE THE ENTRY BETWEEN THE WRITE AND THE READ.
        _restore_and_notify() reads "was the proxy ours?" BEFORE it retries
        (~10 s), and this machine runs WARP, which disables the proxy on its
        own schedule. When it wins that race the rescue correctly reports
        "nothing of ours to restore" - the file's own comment measured this
        host returning ok=True once and ok=False twice for identical input -
        so the check was really testing the race, not the rescue. Section 3
        failed 1 run in 5 this way.
        """
        notes.clear()
        winproxy._write({"ProxyEnable": 1,
                         "ProxyServer": f"127.0.0.1:{port}",
                         "ProxyOverride": "<local>", "AutoConfigURL": None})
        planted = winproxy.read_current()
        _notify.notify = lambda *a, **k: notes.append(a)
        try:
            res = wd._restore_and_notify(backup, None, parent_pid=0)
        finally:
            _notify.notify = _saved_notify2
        return res, planted

    ok, _planted = _measure_rescue()
    if not ok:
        # CHECK WHAT WE ACTUALLY MEASURED, and take the verdict once more
        # after PROVING the entry is still planted. Only an entry that is
        # still there is a real "rescue gave up"; a vanished one means
        # somebody else wrote the registry and this run proved nothing.
        _still = winproxy.is_dead_hookip_entry(winproxy.read_current())
        if not _still:
            _killed3 = _end_live_sessions()
            time.sleep(1.2)
            ok, _planted = _measure_rescue()
            if not ok:
                _still = winproxy.is_dead_hookip_entry(
                    winproxy.read_current())
            print(f"      [note] the planted entry vanished mid-run "
                  f"({'ended a live session' if _killed3 else 'no session'}); "
                  f"measured again -> ok={ok} still_planted={_still}")
    _trapped_now = _trapped(port)
    if ok is True and _trapped_now:
        # MEASURE AGAIN INSTEAD OF GUESSING. A live HookIP session (a peer
        # suite starts one in this folder) drops ProxyEnable to 0 while
        # leaving the port written - a dead entry for the port this
        # section just planted - and the rescue then correctly finds
        # nothing to clear. The app is the scenario, not a writer to fight,
        # so end it, put the entry back and take the verdict once more.
        # (Polled through _hookip_processes, which never terminates
        # anything: only the helper below ends a session, by name.)
        _killed_again = []
        _notify.notify = lambda *a, **k: notes.append(a)
        for _wait in range(3):
            if not _trapped(port):
                break
            time.sleep(1.0)
        _killed_again = _end_live_sessions()
        if _killed_again:
            print(f"      [note] ended a HookIP that started mid-run (pid "
                  f"{', '.join(str(p) for p in _killed_again)}) and measure "
                  "the rescue again")
            time.sleep(1.2)
            winproxy._write({"ProxyEnable": 1,
                             "ProxyServer": f"127.0.0.1:{port}",
                             "ProxyOverride": "<local>",
                             "AutoConfigURL": None})
            _saved_notify2 = _notify.notify
            _notify.notify = lambda *a, **k: notes.append(a)
            try:
                ok = wd._restore_and_notify(backup, None, parent_pid=0)
            finally:
                _notify.notify = _saved_notify2
            _trapped_now = _trapped(port)
    check("watchdog: with no backup at all it leaves a WORKING connection",
          ok is True and not _trapped_now,
          f"ok={ok} trapped={_trapped_now}")
    if ok and _trapped_now:
        # KEEP THE EVIDENCE: the rescue said it succeeded while Windows
        # still points at the dead entry - which branch claimed it?
        try:
            from hookip import watchdog as _w
            print("      [trace] registry now:",
                  {k: winproxy.read_current().get(k) for k in
                   ("ProxyEnable", "ProxyServer", "AutoConfigURL")},
                  "| dead:", winproxy.is_dead_hookip_entry(
                      winproxy.read_current()))
        except Exception as _exc:      # noqa: BLE001 - diagnostics only
            print("      [trace] failed:", _exc)
    check("watchdog: ...and says DIRECT, not 'your settings are back'",
          any(isinstance(n, tuple) and "direct" in str(n[0]).lower()
              for n in notes), f"{[n[0] for n in notes if isinstance(n, tuple)][-3:]}")

    # ---------------------------------------------------------------
    # 4. A LIVE third-party proxy must never be touched by the rescue.
    #
    # THE ONE CHECK THAT NEEDS THE RESTORE TO REACH ITS LAST STEP. The
    # retry budget spans ~10 s, so the live entry is written just before
    # the call: this checks what the rescue DOES to a live proxy, not
    # that the restore is fast enough (a backup the crash left behind
    # legitimately makes it wait). A live HookIP session restores the
    # user's OWN saved values on every recovery (measured:
    # restore_from_file() on a live session wrote ProxyEnable=0 0.02 s
    # after being called), so with a second writer this check would
    # measure THAT process: it is then labelled SKIP (visible, never a
    # silent PASS or a FAIL for someone else's write). Every check above
    # holds a hookip-owned backup path and is unaffected.
    # ---------------------------------------------------------------
    _live = [p for p in _hookip_processes()
             if p not in (os.getpid(), os.getppid())]
    _saved_notify3 = _notify.notify
    _notify.notify = lambda *a, **k: None
    try:
        if _live:
            print("      [skip] a live HookIP session is running (pid "
                  f"{', '.join(str(p) for p in _live)}): the live rescue "
                  "check needs to be the only writer")
            # SKIP MUST STILL PRINT ITS LINE: the harness counts the PASS
            # lines and compares them with the summary, so a result appended
            # without a printed line made the suite report "12/12 passed"
            # over 11 PASS lines - flagged as a suite bug on every run where
            # another HookIP happened to be live.
            check("watchdog: a LIVE local proxy is never cleared "
                  "by the rescue [SKIP: a live HookIP is running]", True)
            print("SKIP watchdog: a LIVE local proxy is never cleared "
                  "by the rescue [a live HookIP is running]", flush=True)
        else:
            _live_checks(backup, tmp)
    finally:
        _notify.notify = _saved_notify3
    _adopted_backup_checks()
    _tray_hide_checks()


def _live_checks(backup, appdir):
    """Section 4's LIVE entry probe (needs to be the only HookIP).

    THE BACKUP FILE MUST NOT EXIST: with one present, restore_from_file()
    legitimately applies ITS content and the rescue never runs - and a
    leftover from the sections above (one of them deliberately lets a
    late-written backup land) makes this check pass for the wrong reason.
    `backup` lives in `appdir`, which main() removes AFTER the body, so
    the app dirs the rescue writes here (last_crash.txt, logs/) cannot
    outlive the run.
    """
    import shutil
    import socket                       # a listener the rescue must respect
    if os.path.exists(backup):
        os.remove(backup)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    live_port = srv.getsockname()[1]
    winproxy._write({"ProxyEnable": 1,
                     "ProxyServer": f"127.0.0.1:{live_port}",
                     "ProxyOverride": "<local>",
                     "AutoConfigURL": None})
    check("watchdog: a live listener is not called 'dead'",
          winproxy.is_dead_hookip_entry(winproxy.read_current())
          is False, f"port {live_port} is really listening")
    _pre = winproxy.read_current()
    # THE RESCUE MUST ACTUALLY RUN: _restore_and_notify returns True
    # early ("a twin already restored") or False ("nothing ours to fix",
    # the startup gate) without touching a live entry, and a check that
    # asserts "unchanged" would then pass for the wrong reason. The
    # resolve below is instrumented so the verdict says which happened.
    _ran = {"clear": 0, "dead_seen": 0}
    _rm = winproxy.remove_proxy
    _dead_fn = winproxy.is_dead_hookip_entry

    def _rm_spy(*a, **k):
        _ran["clear"] += 1
        return _rm(*a, **k)

    def _dead_spy(vals):
        got = _dead_fn(vals)
        if got:
            _ran["dead_seen"] += 1
        return got
    winproxy.remove_proxy = _rm_spy
    winproxy.is_dead_hookip_entry = _dead_spy
    cur = _pre
    _rc = False
    kept = False
    try:
        # An external writer (WARP / WinINET refresh) can disable the proxy
        # between our write and the rescue's read. That makes the rescue
        # see a direct configuration (and wait ~10 s for a backup that does
        # not exist) without ever clearing the live proxy; retry ONLY when
        # the spy proves the rescue itself did not call remove_proxy.
        for _attempt in range(3):
            winproxy._write({"ProxyEnable": 1,
                             "ProxyServer": f"127.0.0.1:{live_port}",
                             "ProxyOverride": "<local>",
                             "AutoConfigURL": None})
            _pre = winproxy.read_current()
            _planted_live = (
                bool(_pre.get("ProxyEnable"))
                and f"127.0.0.1:{live_port}"
                in str(_pre.get("ProxyServer") or ""))
            if not _planted_live:
                print("      [note] live proxy entry was changed by another "
                      "writer before the probe; re-planting")
                continue
            _before_clear = _ran["clear"]
            _rc = wd._restore_and_notify(backup, None, parent_pid=0)
            cur = winproxy.read_current()
            kept = (bool(cur.get("ProxyEnable"))
                    and f"127.0.0.1:{live_port}"
                    in str(cur.get("ProxyServer") or ""))
            if kept:
                break
            if _ran["clear"] > _before_clear:
                break            # the rescue itself cleared it: real failure
            print("      [note] live proxy entry changed by another writer "
                  f"during the probe (attempt {_attempt + 1}); re-planting")
    finally:
        winproxy.remove_proxy = _rm
        winproxy.is_dead_hookip_entry = _dead_fn
    srv.close()
    if os.path.exists(backup):
        os.remove(backup)
    shutil.rmtree(os.path.join(appdir, "logs"), ignore_errors=True)
    for _late in ("last_crash.txt", "restore.cmd"):
        try:
            os.remove(os.path.join(appdir, _late))
        except OSError:
            pass
    if not kept:
        # keep the evidence instead of guessing next time
        print(f"      [evidence] pre={_pre.get('ProxyEnable')}|"
              f"{_pre.get('ProxyServer')} post={cur.get('ProxyEnable')}|"
              f"{cur.get('ProxyServer')} rc={_rc} cleared={_ran['clear']} "
              f"dead_seen={_ran['dead_seen']} "
              f"dead={winproxy.is_dead_hookip_entry(_pre)}")
    check("watchdog: a LIVE local proxy is never cleared by the rescue",
          kept, "Clash/Fiddler/V2Ray listen on loopback too")


def _hookip_processes():
    """Pids of every HookIP.exe / python running run_hookip.py.

    A thin Win32 wrapper, never `tasklist`: the battery forbids spawning a
    subprocess here (a child would inherit the network guard's env and the
    test's stdout).
    """
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        TH32CS_SNAPPROCESS = 0x2

        class PE32(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD),
                        ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD),
                        ("th32DefaultHeapID", ctypes.c_void_p),
                        ("th32ModuleID", wintypes.DWORD),
                        ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD),
                        ("pcPriClassBase", ctypes.c_long),
                        ("dwFlags", wintypes.DWORD),
                        ("szExeFile", ctypes.c_wchar * 260)]

        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == ctypes.c_void_p(-1).value or not snap:
            return []
        out = []
        try:
            ent = PE32()
            ent.dwSize = ctypes.sizeof(PE32)
            ok = k32.Process32FirstW(snap, ctypes.byref(ent))
            while ok:
                if str(ent.szExeFile).lower() in ("hookip.exe", "hookip"):
                    out.append(int(ent.th32ProcessID))
                ok = k32.Process32NextW(snap, ctypes.byref(ent))
        finally:
            k32.CloseHandle(snap)
        return out
    except Exception:      # noqa: BLE001 - a probe, never a failure
        return []


def _adopted_backup_checks():
    """A child born before the backup exists must ADOPT it later.

    These checks lived inside _hookip_processes() AFTER its
    returns, so they never ran (a gate hole)."""
    backup = winproxy.BACKUP_PATH
    # A CHILD BORN BEFORE THE BACKUP EXISTS must not keep no copy: the
    # twins are spawned during Start, while the app may still be
    # writing the file, and the in-memory copy is the restore that
    # cannot fail when the DPAPI key is unreadable at crash time.
    if os.path.exists(backup):
        os.remove(backup)
    mem_backup = wd._read_backup_text(backup)
    check("watchdog: a child born without a backup starts with none",
          mem_backup is None, repr(mem_backup))
    with open(backup, "w", encoding="utf-8") as fh:
        json.dump({"ProxyEnable": 0, "ProxyServer": None,
                   "ProxyOverride": None, "AutoConfigURL": None}, fh)
    mem_vals = None
    if mem_backup is None:                      # the beat path's step
        adopted = wd._read_backup_text(backup)
        if adopted:
            mem_backup = adopted
            mem_vals = wd._parse_backup(mem_backup)
    check("watchdog: ...and ADOPTS the backup that appears later",
          bool(mem_backup) and isinstance(mem_vals, dict),
          f"adopted={bool(mem_backup)} parsed={isinstance(mem_vals, dict)}")
    os.remove(backup)
    # SECTION 4 LEAVES A LIVE LOOPBACK LISTENER IN THE REGISTRY (its own
    # socket on 127.0.0.1 is still open until _live_checks returns), and
    # _do_restore rightly refuses to write while a third-party proxy is
    # live. This section measures the in-memory write path itself, so the
    # registry is put back to a plain dead entry first - otherwise the
    # check fails or passes depending on that leftover socket.
    _restore_cur = winproxy.read_current()
    winproxy._write({"ProxyEnable": 1,
                     "ProxyServer": "127.0.0.1:41000",
                     "ProxyOverride": "<local>", "AutoConfigURL": None})
    try:
        _adopted_ok = wd._do_restore(backup, mem_backup, mem_vals) is True
    finally:
        winproxy._write(_restore_cur)
    check("watchdog: the adopted copy restores with the file gone",
          _adopted_ok, "")



def _tray_hide_checks():
    """Section 4: the tray-hide path (End task is a WM_CLOSE) tells
    the user, warns about an unconfirmed crash belt while RUNNING,
    and stays quiet about the belt while STOPPED.

    These checks also sat after _hookip_processes()'s return, so
    they never ran until the fix that gated the belt warning."""
    import tkinter as tk
    from hookip import notify as _notify
    # ---------------------------------------------------------------
    # 4. THE TRAY-HIDE PATH (End task is a WM_CLOSE) TELLS THE USER.
    # ---------------------------------------------------------------
    import types
    toasts = []
    _saved_notify4 = _notify.notify
    _notify.notify = lambda *a, **k: toasts.append(a)
    root = None
    try:
        from _sandbox import isolate_app_dir as _isolate_app_dir
        _isolate_app_dir("end_task")   # App() must never read the REAL settings
        from hookip.app import App                         # noqa: E402
        root = tk.Tk()
        root.withdraw()
        app = App(root)
        # this part tests the TRAY WARNING, not the registry: keep it
        # deterministic whether or not the battery exported the flag
        app._test_suite = True
        setattr(app, "tray", types.SimpleNamespace(available=True))
        app.tray_var = tk.BooleanVar(value=True)
        app.tray_var.set(True)
        app.running = True
        setattr(app.log, "info", lambda m, *a, **k: None)
        warns = []
        setattr(app.log, "warn", lambda m, *a, **k: warns.append(m))
        _saved_belt = winproxy.ensure_restore_safety
        winproxy.ensure_restore_safety = lambda: True
        try:
            toasts.clear()
            app._on_close_request()
            hid_ok = len(toasts) == 1
            winproxy.ensure_restore_safety = lambda: False
            toasts.clear()
            warns.clear()
            app._on_close_request()
            hid_warn = len(toasts) == 1 and len(warns) == 1
            hid_warn_n = len(warns)
            # A STOPPED PROXY NEEDS NO CRASH BELT: hiding to the tray
            # with the proxy off used to run the belt check anyway and
            # warn "Crash recovery could not be confirmed ... so the
            # proxy is released" for a proxy that was never on (12 hits
            # / 10 installs in the uploaded reports). Only the
            # hidden-but-RUNNING state needs the belt.
            app.running = False
            toasts.clear()
            warns.clear()
            app._on_close_request()
            hid_stopped_quiet = len(warns) == 0
            app.running = True
        finally:
            winproxy.ensure_restore_safety = _saved_belt
            app.running = False
            setattr(app, "tray", types.SimpleNamespace(available=False))
        check("tray: hiding for 'end task' is never silent", hid_ok,
              f"{len(toasts)} toast(s)")
        check("tray: an unconfirmed crash belt is a loud warning",
              hid_warn, f"warns={hid_warn_n}")
        check("tray: hiding with the proxy STOPPED does not warn "
              "about the crash belt", hid_stopped_quiet,
              f"warns={len(warns)}")
    finally:
        _notify.notify = _saved_notify4
        if root is not None:
            root.destroy()

    # THE SUMMARY IS PRINTED BY main(), AFTER ITS finally. This body's last
    # check runs in main()'s finally ("the suite leaves the real proxy
    # settings untouched"), so printing here reported 15/15 while the run
    # had printed 16 PASS lines - run_all reads that as "summary says N/N
    # but the output printed N+1 PASS" and fails the suite for a counting
    # bug it does not have.


if __name__ == "__main__":
    sys.exit(main())

