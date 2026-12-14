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
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import winreg                                                  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import watchdog as wd                             # noqa: E402
from hookip import winproxy                                   # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def _dead_port():
    """A loopback port with nothing listening (what a dead HookIP leaves)."""
    for p in range(49910, 49990):
        if not winproxy.proxy_port_listening(p):
            return p
    raise RuntimeError("no free port for the test")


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


def main():
    tmp = tempfile.mkdtemp(prefix="hookip_endtask_test_")
    saved_backup = winproxy.BACKUP_PATH
    saved_cmd = winproxy.RESTORE_CMD
    before = _real_registry()
    port = _dead_port()
    winproxy.BACKUP_PATH = os.path.join(tmp, "proxy_backup.json")
    winproxy.RESTORE_CMD = os.path.join(tmp, "restore.cmd")
    try:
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
        _saved_notify = _notify.notify
        _notify.notify = lambda *a, **k: notes.append(a)
        root = None
        try:
            from hookip.app import App                         # noqa: E402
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
            check("end task: a fresh launch cleans the dead proxy AUTOMATICALLY",
                  auto, f"still trapped: {_trapped(port)}")
            check("end task: ...and the user is told what happened",
                  any(isinstance(n, tuple) and n and str(n[0]) in ("ok", "warn")
                      for n in notes)
                  or bool(notes), f"{len(notes)} notice(s)")
        finally:
            _notify.notify = _saved_notify
            if root is not None:
                root.destroy()

        # ---------------------------------------------------------------
        # 2. THE WATCHDOG WAITS LONG ENOUGH FOR A LATE BACKUP.
        # ---------------------------------------------------------------
        # The app is still writing its backup when the task is ended, so
        # the file can become readable AFTER the child started.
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
            th.join(2)
            check(f"watchdog: a backup readable after {delay:.0f}s is still applied",
                  ok, f"took {time.monotonic() - t0:.2f}s (old budget: 1.5s)")

        # ---------------------------------------------------------------
        # 3. NOTHING TO RESTORE IS NOT 'GIVE UP': rescue to direct.
        # ---------------------------------------------------------------
        if os.path.exists(backup):
            os.remove(backup)
        winproxy._write({"ProxyEnable": 1,
                         "ProxyServer": f"127.0.0.1:{port}",
                         "ProxyOverride": "<local>", "AutoConfigURL": None})
        _saved_notify2 = _notify.notify
        _notify.notify = lambda *a, **k: notes.append(a)
        try:
            ok = wd._restore_and_notify(backup, None, parent_pid=0)
        finally:
            _notify.notify = _saved_notify2
        check("watchdog: with no backup at all it leaves a WORKING connection",
              ok is True and not _trapped(port),
              f"ok={ok} trapped={_trapped(port)}")
        check("watchdog: ...and says DIRECT, not 'your settings are back'",
              any(isinstance(n, tuple) and "direct" in str(n[0]).lower()
                  for n in notes), f"{[n[0] for n in notes if isinstance(n, tuple)][-3:]}")

        # a LIVE third-party proxy must never be touched by the rescue
        _saved_notify3 = _notify.notify
        _notify.notify = lambda *a, **k: None
        try:
            # 127.0.0.1:<a port we are really listening on> is alive.
            # NO BACKUP on disk: with one present, restore_from_file()
            # legitimately applies ITS content and the rescue never runs,
            # which would make this check pass for the wrong reason.
            if os.path.exists(backup):
                os.remove(backup)
            import socket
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
            wd._restore_and_notify(backup, None, parent_pid=0)
            cur = winproxy.read_current()
            kept = (bool(cur.get("ProxyEnable"))
                    and f"127.0.0.1:{live_port}" in str(cur.get("ProxyServer")))
            if not kept:
                # keep the evidence instead of guessing next time
                print(f"      [evidence] pre={_pre.get('ProxyEnable')}|"
                      f"{_pre.get('ProxyServer')} post={cur.get('ProxyEnable')}|"
                      f"{cur.get('ProxyServer')} backup_file="
                      f"{os.path.exists(backup)} dead="
                      f"{winproxy.is_dead_hookip_entry(_pre)}")
            srv.close()
        finally:
            _notify.notify = _saved_notify3
        check("watchdog: a LIVE local proxy is never cleared by the rescue",
              kept, "Clash/Fiddler/V2Ray listen on loopback too")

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
        check("watchdog: the adopted copy restores with the file gone",
              wd._do_restore(backup, mem_backup, mem_vals) is True, "")

        # ---------------------------------------------------------------
        # 4. THE TRAY-HIDE PATH (End task is a WM_CLOSE) TELLS THE USER.
        # ---------------------------------------------------------------
        import types
        toasts = []
        _saved_notify4 = _notify.notify
        _notify.notify = lambda *a, **k: toasts.append(a)
        root = None
        try:
            from hookip.app import App                         # noqa: E402
            root = tk.Tk()
            root.withdraw()
            app = App(root)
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
            finally:
                winproxy.ensure_restore_safety = _saved_belt
                app.running = False
                setattr(app, "tray", types.SimpleNamespace(available=False))
            check("tray: hiding for 'end task' is never silent", hid_ok,
                  f"{len(toasts)} toast(s)")
            check("tray: an unconfirmed crash belt is a loud warning",
                  hid_warn, f"toasts={len(toasts)} warns={len(warns)}")
        finally:
            _notify.notify = _saved_notify4
            if root is not None:
                root.destroy()
    finally:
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

    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())

