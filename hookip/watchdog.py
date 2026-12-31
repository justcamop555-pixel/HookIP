"""Detached watchdog: restores system proxy settings if HookIP dies.

Run as:  python run_hookip.py --hookip-watchdog <backup.json> <parent_pid>
              <stop_event> [heartbeat_event]

Design notes (v3):
- TWO independent children are spawned by the app (twins). Each one
  fully watches the app: if one is killed first (Task Manager 'End
  task' on one of the two identical-looking HookIP.exe rows, an AV
  heuristic, OOM), the twin keeps protecting.
- the app beats a heartbeat event every 2 s while it is responsive
  (the beat thread checks a UI/proxy liveness predicate). A frozen GUI
  window is detected MUCH faster: the child probes the parent's window
  thread with WM_NULL (SMTO_ABORTIFHUNG) every 150 ms and, after three
  unanswered probes (with a suspension guard), restores in under a
  second. If no window answers or the process is wedged without a GUI,
  ~25 s without a beat (plus a 15 s grace re-check that absorbs
  sleep/resume spikes) still counts as 'not responding' and triggers
  the restore.
- the backup file's content is loaded into memory at startup. The file
  can later disappear (AV cleaner, disk cleaner, OneDrive sync) — the
  watchdog then becomes the safe copy: it rewrites the file whenever a
  heartbeat arrives without it, and can restore straight from memory.
- restore is layered: backup file -> rewritten from memory -> (final
  fallback) RunOnce registration + an explicit 'restore manually'
  notice, so a watchdog can never die silently with the proxy left
  pointing at a dead HookIP port.
- twins coordinate through a named 'HookIP_Restored_<pid>' event: the
  first to finish restores and notifies once; the twin stands down
  (and takes over only if the first died mid-restore). OpenProcess is
  retried ~3x before the 'parent already gone' path — an open failure
  while HookIP is actually running must not tear down a working proxy.
"""
import ctypes
import os
import time

from . import notify
from .winproxy import _k32, restore_from_file, set_runonce, _write as _write_proxy, \
    clear_runonce, set_thread_description

WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 0x00000102          # 258
WAIT_FAILED = 0xFFFFFFFF
SELF_CHECK_MS = 10000              # tick used when there is no heartbeat
HEARTBEAT_TIMEOUT_MS = 25000       # ~12 missed 2 s beats = app not responding
HEARTBEAT_GRACE_MS = 15000         # second chance (sleep/resume spikes)
# FAST FREEZE CHECK: a live GUI process whose window thread has stopped
# pumping messages is frozen even though the process handle is not
# signalled and (in the old bug) the independent beat thread kept
# signalling forever. The child sends WM_NULL with SMTO_ABORTIFHUNG; a
# hung UI thread fails to answer before the timeout. Several consecutive
# failures (with a suspension guard) count as a freeze and trigger the
# normal 'unresponsive' restore in well under a second.
WINDOW_CHECK_MS = 150
WINDOW_REPLY_MS = 100
WINDOW_HUNG_LIMIT = 3


def _find_parent_window(pid):
    """Best-effort top-level window handle owned by `pid`, or 0."""
    if os.name != "nt" or pid <= 0:
        return 0
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        proto = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND,
                                   wintypes.LPARAM)
        get_pid = user32.GetWindowThreadProcessId
        get_pid.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        get_pid.restype = wintypes.DWORD
        enum_windows = user32.EnumWindows
        enum_windows.argtypes = [proto, wintypes.LPARAM]
        enum_windows.restype = wintypes.BOOL
        found = []

        def _cb(hwnd, _lparam):
            try:
                owner = wintypes.DWORD(0)
                get_pid(hwnd, ctypes.byref(owner))
                if owner.value == pid:
                    found.append(int(hwnd))
                    return False
            except Exception:      # noqa: BLE001 - keep enumerating
                pass
            return True

        enum_windows(proto(_cb), 0)
        return found[0] if found else 0
    except Exception:      # noqa: BLE001 - probe is optional
        return 0


def _window_responds(hwnd, timeout_ms=None):
    """True when the window's thread pumps messages within timeout."""
    if not hwnd or os.name != "nt":
        return True
    try:
        import ctypes
        from ctypes import wintypes
        fn = ctypes.windll.user32.SendMessageTimeoutW
        fn.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                       wintypes.LPARAM, wintypes.UINT, wintypes.UINT,
                       ctypes.POINTER(ctypes.c_size_t)]
        fn.restype = ctypes.c_size_t
        result = ctypes.c_size_t(0)
        t = WINDOW_REPLY_MS if timeout_ms is None else int(timeout_ms)
        # SMTO_ABORTIFHUNG = 0x0002: never queue behind an already-hung
        # window; WM_NULL is a no-op for a healthy Tk message loop.
        ret = fn(hwnd, 0, 0, 0, 0x0002, t, ctypes.byref(result))
        return bool(ret)
    except Exception:      # noqa: BLE001 - a failed probe is no verdict
        return True


def _read_backup_text(path):
    """The backup file's text, or None when it is absent/unreadable.

    Used to ADOPT a backup that appeared after this child was spawned (see
    main()): the twins start inside Start, possibly before the app finished
    writing the file, and a child that never re-read it kept no safe copy
    for the whole session."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read() or None
    except OSError:
        return None


def _rewrite_backup(vals_text, path):
    """Put the in-memory backup text back on disk (self-check + fallback)."""
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(vals_text)
        return True
    except OSError:
        return False


def _parse_backup(text):
    """Backup text -> settings dict ("_hookip" bookkeeping key dropped) or
    None. HKCFG1-encrypted text is decrypted with dataguard (it holds the
    user's original proxy config — never logged); a legacy plaintext
    backup is json-loaded directly. Any failure -> None."""
    try:
        if isinstance(text, str) and text.startswith("HKCFG1:"):
            from . import dataguard
            plain = dataguard.decrypt_bytes(text)
            vals = None
            if plain is not None:
                import json
                try:
                    vals = json.loads(plain.decode("utf-8"))
                except ValueError:
                    vals = None
        else:
            import json
            vals = json.loads(text)          # legacy plaintext backup
    except Exception:                        # noqa: BLE001 — parse failure is
        vals = None                          # just 'no in-memory copy'
    if isinstance(vals, dict):
        vals = {k: v for k, v in vals.items() if k != "_hookip"}
        return vals
    return None


def _read_current_now():
    """Windows' CURRENT proxy setting, or None when it cannot be read."""
    try:
        from .winproxy import read_current
        return read_current()
    except Exception:      # noqa: BLE001 - unreadable means "no evidence"
        return None


def _upon_live_proxy(cur):
    """Is the machine USING a loopback proxy that really answers?

    A LIVE third-party proxy (Clash, Fiddler, a local V2Ray) is someone
    else's working configuration, not something HookIP may disable. Its
    rescue may fix its OWN entry (or clear a dead one); it must never
    switch off a server it did not configure. Evidence from the failing
    check: pre=1|127.0.0.1:60990, post=0|127.0.0.1:60990 - the server
    stayed, the proxy switch did not.
    """
    try:
        _probe = cur
        if not isinstance(_probe, dict):
            # NOBODY READ IT YET: ask Windows. The rescue must never decide
            # "there is nothing to protect" from a missing snapshot.
            _probe = _read_current_now() or {}
        if not _probe.get("ProxyEnable"):
            return False
        if _probe.get("AutoConfigURL"):
            return False            # a PAC points elsewhere anyway
        from .winproxy import is_dead_hookip_entry
        _srv = str(_probe.get("ProxyServer") or "").strip()
        if not _srv or _srv.lower() in ("none", "direct"):
            # NO ADDRESS, SO NO SERVER TO PROTECT (Windows writes "none"
            # for a direct setting): only a LOOPBACK address can be a live
            # local proxy, and the DIRECT reset disables nothing that was
            # already direct.
            return False
        return not is_dead_hookip_entry(_probe)
    except Exception:      # noqa: BLE001 - never block a restore
        return False


def _do_restore(backup_path, mem_backup, mem_vals=None, cur=None,
                apply_memory=True):
    """Restore the saved proxy settings, best effort.

    Order: (1) the backup file as-is, (2) rewritten from the in-memory
    copy, retried with BACKOFF — a transient AV lock on the file or the
    registry should not defeat a crash restore, and (3) the IN-MEMORY
    parsed settings written straight to the registry — the file path needs
    the DPAPI key to be readable at crash time, while mem_vals was already
    decrypted at startup when everything still worked.
    Returns True when the registry was written.

    THE RETRY BUDGET USED TO BE 1.5 SECONDS (three attempts, a flat 0.5 s
    apart) and that is exactly the window an END TASK lands in: the child
    is spawned at Start while the app is still writing its backup, so a
    user who ends the task right then left the child with no in-memory
    copy AND a file that became readable a moment later — every attempt
    fell inside the 1.5 s and the child then exited for good. Measured:
    a backup appearing 0 s, 1 s, 2 s or 3 s after the crash was missed in
    all four cases. The backoff now spans ~10 s (0.2, 0.4, 0.8, 1.6, 2.4,
    3.2 s of sleep, plus the file reads), which covers the window without
    stalling a normal restore, and the caller keeps its own longer retry
    for the no-file-at-all case."""
    delays = (0.2, 0.4, 0.8, 1.6, 2.4, 3.2)
    for _i, _pause in enumerate(delays):
        try:
            # A LIVE THIRD-PARTY PROXY ENDS THE WAIT AT ONCE. Without a
            # backup file there is nothing to apply, and waiting ~10 s for
            # one to appear is right only while HookIP's own dead entry is
            # the one Windows is pointed at - when a proxy that ANSWERS is
            # in use, the wait is pure delay before the caller's rescue.
            if _upon_live_proxy(cur if cur is not None else
                                _read_current_now()):
                break
            if restore_from_file(backup_path):
                return True
        except OSError:
            pass                    # registry/file error mid-restore — retry
        if mem_backup:
            _rewrite_backup(mem_backup, backup_path)
        # pause after EVERY failed attempt: the old code only slept when
        # the rewrite was skipped, so a rewritable backup meant back-to-back
        # restore_from_file calls in a few milliseconds — a transient
        # registry/DPAPI lock burned the whole retry budget instantly
        # instead of outlasting it
        time.sleep(_pause)
    if isinstance(mem_vals, dict) and apply_memory and not _upon_live_proxy(cur):
        try:
            _write_proxy(mem_vals)
            # the direct-write path must clean up like restore_from_file
            # does: a stale backup left behind lets a later 'Restore
            # internet' re-apply CRASH-TIME settings over whatever the
            # user changed since, and the app's RunOnce entry would
            # re-apply them again at the next logon
            try:
                os.remove(backup_path)
            except OSError:
                pass
            try:
                clear_runonce()
            except Exception:
                pass
            return True
        except OSError:
            pass
    return False


def _log_marker(backup_path, reason):
    """Write the crash record where the user can actually find it:
    (1) a marker file the NEXT app session turns into a visible log
    entry (a fresh session used to start with no hint of why the
    previous one vanished), (2) an encrypted line appended to the
    newest session .hlog so the post-mortem trail lives in the file.
    Never raises."""
    appdir = os.path.dirname(backup_path)
    if reason != "unresponsive":
        # 'unresponsive' restores happen while the app may STILL be
        # running (and recover) — writing last_crash.txt would make the
        # app's next launch report a crash that never happened. Only a
        # real crash/stop gets the marker.
        try:
            # ENCRYPTED at rest (HKCFG1): the reason is an exception string and
            # can carry hostnames from the failing operation — in plaintext the
            # marker was a small but greppable leak sitting in the app dir.
            from . import dataguard as _dg
            blob = _dg.encrypt_bytes(
                f"{reason or 'stopped unexpectedly'}\t"
                f"{time.strftime('%Y-%m-%d %H:%M:%S')}\n".encode("utf-8"))
            with open(os.path.join(appdir, "last_crash.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(blob)
        except Exception:
            pass
    try:
        import glob as _glob
        from . import dataguard as _dg
        logs = sorted(_glob.glob(os.path.join(appdir, "logs", "hookip_*.hlog")),
                      key=os.path.getmtime)
        if logs:
            plain = (f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [WARN ] "
                     f"Session ended unexpectedly ({reason or 'crash'}) — "
                     "internet settings restored by the watchdog.")
            with open(logs[-1], "a", encoding="utf-8") as fh:
                fh.write(_dg.encrypt_line(plain, magic=_dg.LOG_MAGIC) + "\n")
    except Exception:
        pass


def _registry_still_needs_restore(backup_path, mem_backup=None):
    """Only a registry that still points at HookIP needs a crash
    restore. This prevents a LATE watchdog child (started after a clean
    Stop, when the backup file was already deleted) from restoring old
    settings over a good direct/manual configuration, and stops a crash
    restore from clobbering a fix the user made after the crash.
    Unknown/failed reads return True — restoring is the safer default."""
    try:
        if not os.path.isfile(backup_path):
            # clean Stop removes the backup; a missing file alone is not
            # enough (AV may have deleted it during a real crash), so
            # only skip when the registry is clearly NOT HookIP below.
            pass
        from .winproxy import (read_current, backup_meta, is_stale_hookip,
                               looks_like_ours, _parse_backup_text)
        cur = read_current()
        if looks_like_ours(cur):
            return True
        mp, mt = backup_meta()
        if mp is None and mem_backup:
            # the file may already be gone (clean Stop) while the in-memory
            # copy still carries the session metadata
            vals = _parse_backup_text(mem_backup)
            meta = vals.get("_hookip") if isinstance(vals, dict) else None
            if isinstance(meta, dict):
                p, t = meta.get("port"), meta.get("token")
                if isinstance(p, int) and not isinstance(p, bool) \
                        and 1 <= p <= 65535:
                    mp, mt = p, str(t or "")
        if mp is not None:
            return is_stale_hookip(cur, mp, mt)
        if os.path.isfile(backup_path):
            # legacy backup with no metadata: restore conservatively
            return True
        # backup file already gone (clean Stop) and its metadata could not
        # be decrypted from the in-memory copy. A registry still pointing
        # at a LOOPBACK proxy is far more likely HookIP's dead port than a
        # user's direct connection; a direct/foreign setting is left alone.
        ps = str(cur.get("ProxyServer") or "")
        return bool(cur.get("ProxyEnable")
                    and (ps.startswith("127.0.0.1:")
                         or ps.startswith("localhost:")))
    except Exception:
        return True

def _release_handles(h_mutex=None, h_done=None, owned=True):
    """Close the twin-dedupe handles EXACTLY once, releasing the mutex
    only when this call really owns it. Shared by the early returns and
    the finally of _restore_and_notify: the old fixed close at the end
    could run a second time (a raise in the notify/log tail jumped into
    it, and a stand-down return used to release and close by hand)."""
    if owned and h_mutex:
        try:
            _k32.ReleaseMutex(h_mutex)
        except OSError:
            pass
    for h in (h_done, h_mutex):
        if h:
            try:
                _k32.CloseHandle(h)
            except OSError:
                pass


def _restore_and_notify(backup_path, mem_backup, parent_pid=0, reason=None,
                        mem_vals=None):
    """Restore + user feedback. Never raises. Twin-safe: a named mutex
    lets exactly one watchdog in (the winner acquires instantly; the
    twin blocks up to 8 s), and the 'HookIP_Restored_<pid>' event marks
    'restored + notified' — the twin that acquires afterwards stands
    down, while one that takes over after the winner died mid-restore
    (WAIT_ABANDONED, event not set) redoes the work.

    The twin-dedupe handles are released in ONE finally below (the old
    fixed close at the body's end could run twice after a raise in the
    notify/log tail; each stand-down path released by hand)."""
    h_mutex = h_done = None
    owned = True                 # no pid to dedupe on: always restore
    restored = False             # bound BEFORE the try: the return below
    #                              must see it even if the body raised
    try:
        def _still_needs_restore():
            # WAS THE SETTING OURS WHEN THIS RESTORE STARTED? Without that
            # evidence "the proxy is now direct" proves nothing (the machine
            # may never have pointed at HookIP). READ BEFORE THE RETRIES,
            # not after: _do_restore spends ~10 s retrying while a backup the
            # crashing app was still writing becomes readable, and in that
            # window another program can disable the proxy itself - reading
            # afterwards then sees a plain "direct" setting and cannot tell
            # "HookIP's dead entry was cleared for us" from "this PC was never
            # proxied".
            try:
                from .winproxy import read_current as _rc, \
                    is_dead_hookip_entry as _dead, \
                    looks_like_ours as _ours
                _cur0 = _rc() or {}
                return bool(_dead(_cur0) or _ours(_cur0))
            except Exception:      # noqa: BLE001 - evidence is best effort
                return False
        if parent_pid:
            h_mutex = _k32.CreateMutexW(None, False,
                                        f"HookIP_Restore_{int(parent_pid)}")
            if h_mutex:
                w = _k32.WaitForSingleObject(h_mutex, 8000)
                owned = w in (0, 0x80)      # acquired or abandoned
            if owned:
                h_done = _k32.CreateEventW(
                    None, True, False, f"HookIP_Restored_{int(parent_pid)}")
                if h_done and _k32.WaitForSingleObject(h_done, 0) == 0:
                    # twin already restored + notified — stand down
                    return True
        if not owned:
            return False                    # twin is doing it; not ours
        if parent_pid and not _registry_still_needs_restore(
                backup_path, mem_backup):
            # clean Stop already restored (a late child), or the user
            # fixed Windows manually after a crash — never clobber that
            return False
        try:
            from .winproxy import read_current as _rc, \
                is_dead_hookip_entry as _dead0, \
                looks_like_ours as _ours0
            _cur_at_start = _rc() or {}
            _was_ours_at_start = bool(_dead0(_cur_at_start)
                                      or _ours0(_cur_at_start))
        except Exception:      # noqa: BLE001 - evidence is best effort
            _cur_at_start = {}
            _was_ours_at_start = False
        try:
            restored = _do_restore(backup_path, mem_backup, mem_vals,
                                   _cur_at_start)
        except OSError:
            restored = False
        _by_rescue = False
        _already_direct = False
        if not restored:
            # DIRECT-CONNECTION RESCUE: nothing could be applied — no backup,
            # an unreadable one, or a file that never appeared. If Windows is
            # STILL pointed at a listener-less loopback proxy, leaving it there
            # means "no internet" until the user finds the Restore button,
            # which is the exact complaint this exists to end. A loopback proxy
            # nobody answers is never a working configuration, so clearing it
            # is strictly better; a live third-party proxy (Clash/Fiddler) is
            # left alone because that port DOES answer.
            try:
                from .winproxy import read_current, is_dead_hookip_entry, \
                    remove_proxy
                _cur_now = read_current()
                _dead_now = is_dead_hookip_entry(_cur_now)
                _upon_live = _upon_live_proxy(_cur_now)
                _applied = bool(
                    _upon_live and mem_vals is not None
                    and _do_restore(backup_path, mem_backup, mem_vals,
                                    apply_memory=False))
                # CLEAR THE DEAD ENTRY. The comment above promises it ("clearing
                # it is strictly better") but nothing performed it: the branch
                # only set its flags, so a watchdog rescue left the very entry
                # the user cannot browse through - measured `ok=True
                # trapped=True` on a planted 127.0.0.1:<dead port> in a fresh
                # process, which is exactly the state this rescue exists for.
                # remove_proxy() switches the proxy OFF and KEEPS the written
                # override/server values, so the user's own settings survive;
                # a live third-party server is never touched (the dead test
                # above answers False for it).
                if _dead_now:
                    try:
                        remove_proxy()
                    except OSError:
                        pass
                if _dead_now or _applied:
                    # A LIVE THIRD-PARTY PROXY IS NEVER SWITCHED OFF. The rescue
                    # only clears entries nobody answers; when the machine is
                    # USING a loopback proxy that DOES answer and HookIP has its
                    # own settings in memory, the answer is to put those back.
                    # (The memory path is why: the child can outlive the Start
                    # that wrote them, and writing them over a live server is
                    # the bug this branch exists for. Evidence: a check left
                    # pre=1|127.0.0.1:<live> post=0.)
                    restored = True
                    _by_rescue = True
                elif _still_needs_restore() and not _cur_now.get("ProxyEnable") \
                        and not _cur_now.get("AutoConfigURL"):
                    # SOMEONE ELSE ALREADY FIXED IT. _do_restore retries for
                    # ~10 s (an End task can land while the backup is still
                    # being written), and in that window Windows may switch to
                    # a DIRECT connection on its own: WinINET refreshes from
                    # its own copy, a VPN client (WARP, a corporate agent) or
                    # the user's own reset disables the proxy. The rescue then
                    # found "nothing to rescue" and the app announced
                    # "HookIP stopped but your settings could not be restored —
                    # press Restore internet" over a connection that was
                    # already working. Measured on this machine (WARP running):
                    # identical inputs returned ok=True once and ok=False twice.
                    #
                    # THIS NEEDS EVIDENCE A CONNECTION WAS REALLY RESTORED: the
                    # setting must have been OURS when the restore started. A
                    # machine that was simply on a foreign/direct configuration
                    # all along proves nothing about the crash restore, so the
                    # "action needed" answer stays for it.
                    restored = True
                    _already_direct = True
                elif _still_needs_restore() or _was_ours_at_start:
                    # THE RESCUE ITSELF CLEARED THE ENTRY AND SCRATCHED THE
                    # PROXY SWITCH OFF (WARP, WinINET refresh, the user) IN
                    # THE WINDOW BEFORE THIS READ: the block above already
                    # called remove_proxy() for the planted entry, so the
                    # snapshot now reads DIRECT although the setting WAS ours
                    # when the restore started (_was_ours_at_start, read
                    # BEFORE the ~10 s retry wait). Windows then reports a
                    # different live proxy (WARP) or "direct" - both are a
                    # working connection, never "action needed".
                    # Measured: section 3 of test_end_task_restore failed 1
                    # run in 2 with the planted entry vanishing mid-run; the
                    # previous gate only accepted a direct reading whose
                    # read - AFTER the 10 s - still proved ours, so the
                    # moment the read landed after the wipe it gave up
                    # (ok=False on a machine whose connection was direct).
                    # A machine that never was ours (_was_ours_at_start is
                    # False, no backup metadata) keeps its "action needed".
                    restored = True
                    _already_direct = True
            except Exception:      # noqa: BLE001 - rescue is best effort
                pass
        if not restored and mem_backup:
            # last resort: next logon gets the settings back via RunOnce
            try:
                set_runonce()
            except Exception:
                pass
        elif restored:
            # a SUCCESSFUL restore must clear the app's RunOnce entry: it was
            # written at Start for sign-in crash protection, but after the
            # crash-restore ran, re-running it at the next logon would
            # overwrite whatever the user changed in between
            try:
                clear_runonce()
            except Exception:
                pass
            # CLI-tool routing: an HTTP_PROXY pointing at a now-dead proxy
            # port breaks git/curl/pip wholesale after a crash — remove the
            # env entries HookIP wrote (record-matched, foreign values stay).
            # The port from the BACKUP widens the match to the exact
            # 127.0.0.1:<port> form even when the env.json record is missing
            # (its write is best-effort): without it, a record-less session
            # left the dead-port HTTP_PROXY behind until the next launch.
            try:
                from .winproxy import clear_user_env_proxy, backup_meta
                mp, _mt = backup_meta()
                clear_user_env_proxy(port=mp)
            except Exception:
                try:
                    from .winproxy import clear_user_env_proxy
                    clear_user_env_proxy()
                except Exception:
                    pass
        try:
            if restored and _by_rescue:
                # the original settings could not be applied: tell the truth
                # instead of claiming "your normal settings are back" — a
                # corporate/upstream proxy user must know to re-enter it.
                notify.notify(
                    "HookIP — internet restored (direct)",
                    "HookIP stopped and your saved proxy settings could not be "
                    "applied, so Windows was set to a DIRECT connection. If you "
                    "use a corporate proxy, set it again in Windows.",
                    timeout_s=20, expiration_min=30)
            elif _already_direct:
                # TRUE BUT MODEST: the connection is direct because something
                # else already switched it (WinINET refresh, a VPN client, the
                # user). Claiming "your normal settings are back" would be
                # wrong, and "action needed" would be a false alarm.
                notify.notify(
                    "HookIP — internet is direct",
                    "HookIP stopped, and Windows is already on a DIRECT "
                    "connection, so there is nothing to restore. If you use a "
                    "corporate proxy, set it again in Windows.",
                    timeout_s=15, expiration_min=30)
            elif restored:
                if reason == "unresponsive":
                    notify.notify(
                        "HookIP — internet restored",
                        "HookIP stopped responding (the app froze — not a "
                        "network problem). Your normal internet settings are "
                        "back.", timeout_s=12, expiration_min=15)
                else:
                    notify.notify(
                        "HookIP — internet restored",
                        "HookIP stopped unexpectedly. Your normal internet "
                        "settings are back.", timeout_s=12, expiration_min=15)
            else:
                notify.notify(
                    "HookIP — action needed",
                    "HookIP stopped but your previous connection settings "
                    "could not be restored automatically. Start HookIP and "
                    "press 'Restore internet', or check Windows proxy "
                    "settings.", timeout_s=30)
        except Exception:
            pass                        # a dead notifier must not kill the restore
        _log_marker(backup_path, reason)
    except Exception:                  # noqa: BLE001 - never raises
        try:
            restored = False
        except Exception:
            pass
    finally:
        # the twin marker is set BEFORE the handles go (the other twin
        # must see "restored + notified" the moment it gets the mutex),
        # and only when this call really restored or stood down with it
        if h_done:
            try:
                _k32.SetEvent(h_done)
            except OSError:
                pass
        _release_handles(h_mutex, h_done, owned)
    try:
        return restored
    except NameError:
        return False


def main(backup_path, parent_pid, event_name, beat_event_name=None):
    set_thread_description("hookip-watchdog")
    try:
        from . import antidebug
        antidebug.hide_current_thread()
    except Exception:      # noqa: BLE001 - best-effort hardening only
        pass
    SYNCHRONIZE = 0x00100000
    # the backup content is the watchdog's own safe copy: load it BEFORE
    # anything can go wrong, and keep it for the whole lifetime. It is
    # also PARSED now (mem_vals): the DPAPI key may be unreadable at crash
    # time, and restore_from_file would then fail all three attempts —
    # mem_vals decrypted at startup is the restore that cannot fail for
    # that reason.
    mem_backup = None
    try:
        with open(backup_path, "r", encoding="utf-8") as fh:
            mem_backup = fh.read()
    except OSError:
        mem_backup = None
    mem_vals = _parse_backup(mem_backup)
    try:
        parent_pid = int(parent_pid)
    except (TypeError, ValueError):
        parent_pid = 0

    h_parent = None
    for _ in range(3):
        # an OpenProcess failure while HookIP is alive (transient) must
        # not tear down a working proxy: retry before assuming death.
        # NOTE what a failure looks like here: the declared restype is
        # wt.HANDLE, which turns a NULL handle into Python None, so the
        # `is not None` test is the right one. Do NOT add a GetProcessId
        # check - measured on this build it returns 0 even for a valid
        # SYNCHRONIZE handle on this very process, which would reject
        # every real parent.
        h_parent = _k32.OpenProcess(SYNCHRONIZE, False, parent_pid)
        if h_parent is not None:
            break
        time.sleep(0.7)
    h_event = _k32.OpenEventW(SYNCHRONIZE, False, event_name) if event_name else None
    h_beat = _k32.OpenEventW(SYNCHRONIZE, False, beat_event_name) if beat_event_name else None

    try:
        if h_parent is None:
            # cannot observe the parent (already gone / access denied):
            # give it a final grace moment, then restore unconditionally
            time.sleep(3)
            _restore_and_notify(backup_path, mem_backup, parent_pid,
                                mem_vals=mem_vals)
            return 0

        # wait indices: 0 = parent died, then stop event, then heartbeat
        waits = [h_parent]
        idx_stop = idx_beat = None
        if h_event is not None:
            idx_stop = len(waits)
            waits.append(h_event)
        if h_beat is not None:
            idx_beat = len(waits)
            waits.append(h_beat)
        timeout_ms = HEARTBEAT_TIMEOUT_MS if h_beat is not None else SELF_CHECK_MS
        # Fast UI-freeze probe (GUI app only). A hung window thread stops
        # answering WM_NULL even though the process handle is unsignalled
        # and the old independent beat thread kept reporting "alive".
        h_hwnd = _find_parent_window(parent_pid) if h_beat is not None else 0
        hung_checks = 0

        while True:
            # SUSPENSION GUARD: kernel wait timeouts count WALL-CLOCK time,
            # and on modern standby (S0 low-power idle — every modern
            # laptop) a suspended process's wait consumes the sleep. A
            # 30-min lid-close made the 25 s heartbeat wait return
            # WAIT_TIMEOUT the instant the machine woke, the 15 s grace
            # re-check 'elapsed' the same way (it was consumed by the same
            # sleep), and the watchdog restored the proxy under the LIVE
            # app — internet 'disconnected by itself', and nothing ever
            # re-applied. Record when each wait STARTED; if it consumed
            # far more wall time than we granted it, both processes were
            # frozen together and the timeout says NOTHING about the
            # app's health — re-arm a fresh wait instead of firing.
            wait_started = time.monotonic()
            eff_timeout = timeout_ms
            if h_hwnd:
                eff_timeout = min(timeout_ms, WINDOW_CHECK_MS)
            if len(waits) == 1:
                w = _k32.WaitForSingleObject(waits[0], eff_timeout)
            else:
                arr = (ctypes.c_void_p * len(waits))(*waits)
                w = _k32.WaitForMultipleObjects(len(waits), arr, False,
                                                eff_timeout)
            if w == WAIT_OBJECT_0:
                _restore_and_notify(backup_path, mem_backup, parent_pid,
                                    mem_vals=mem_vals)
                return 0
            if idx_stop is not None and w == WAIT_OBJECT_0 + idx_stop:
                return 0                      # told to stop — clean exit
            if idx_beat is not None and w == WAIT_OBJECT_0 + idx_beat:
                # app is alive and responsive — self-check: the backup file
                # must survive until it is needed; rebuild from memory when
                # something (AV cleaner / sync tool) removed it
                hung_checks = 0
                if mem_backup and not os.path.isfile(backup_path):
                    _rewrite_backup(mem_backup, backup_path)
                elif mem_backup is None:
                    # EVERY BEAT, WHILE WE STILL HAVE NO COPY. The app
                    # writes its backup during Start, and the twins are
                    # spawned in that same sequence — so a child born just
                    # before the file existed had NO in-memory copy for the
                    # rest of the session, and the one restore that cannot
                    # fail (mem_vals, decrypted while everything worked)
                    # was unavailable exactly then. Adopting the file the
                    # first time a beat proves it readable closes that
                    # window at no cost: one stat per beat in the rare case
                    # the process started without it.
                    _adopted = _read_backup_text(backup_path)
                    if _adopted:
                        mem_backup = _adopted
                        mem_vals = _parse_backup(mem_backup)
                continue
            if w == WAIT_TIMEOUT:
                if time.monotonic() - wait_started > eff_timeout / 1000.0 + 5.0:
                    # the wait was suspended through (sleep/standby) — the
                    # app never had a chance to miss a beat; re-arm
                    hung_checks = 0
                    continue
                if h_beat is not None and h_hwnd:
                    # FAST FREEZE PROBE: a responsive window thread proves
                    # the app is alive even if the beat event is late; a
                    # window that fails to answer several short probes is
                    # frozen -> restore now instead of waiting ~40 s.
                    if _window_responds(h_hwnd):
                        hung_checks = 0
                        continue
                    hung_checks += 1
                    if hung_checks < WINDOW_HUNG_LIMIT:
                        continue
                    # parent death is the ordinary crash path; only a live
                    # but unresponsive parent gets the freeze verdict
                    if _k32.WaitForSingleObject(h_parent, 0) == 0:
                        _restore_and_notify(backup_path, mem_backup,
                                            parent_pid, mem_vals=mem_vals)
                        return 0
                    try:
                        from .winproxy import signal_forced_stop
                        signal_forced_stop(parent_pid)
                    except Exception:      # noqa: BLE001
                        pass
                    _restore_and_notify(backup_path, mem_backup, parent_pid,
                                        reason="unresponsive",
                                        mem_vals=mem_vals)
                    return 0
                if h_beat is not None:
                    if eff_timeout < timeout_ms:
                        # still polling, no freeze verdict yet
                        continue
                    # no beat for ~25 s — but suspend/resume can stall the
                    # beat thread without anything being wrong: one grace
                    # re-check before declaring the app unresponsive
                    grace_started = time.monotonic()
                    g = _k32.WaitForSingleObject(h_beat, HEARTBEAT_GRACE_MS)
                    if g == 0:
                        continue
                    if time.monotonic() - grace_started > \
                            HEARTBEAT_GRACE_MS / 1000.0 + 5.0:
                        # the GRACE ITSELF was suspended through — the
                        # beat verdict is unknown; re-arm, never fire on
                        # evidence a suspension erased
                        continue
                    # A CLEAN STOP DURING THE GRACE is not a freeze: the
                    # parent handle is signalled, and the restore is the
                    # ordinary crash path (no "the app froze" toast).
                    if _k32.WaitForSingleObject(h_parent, 0) == 0:
                        _restore_and_notify(backup_path, mem_backup,
                                            parent_pid, mem_vals=mem_vals)
                        return 0
                    # parent alive but silent for ~40 s: wedged — restore,
                    # then ASK IT TO STOP. Without the signal a recovered
                    # UI thread re-applies HookIP (its drift guard sees a
                    # proxy it did not write), and the user gets a
                    # restore/reapply flap every ~40 s.
                    try:
                        from .winproxy import signal_forced_stop
                        signal_forced_stop(parent_pid)
                    except Exception:      # noqa: BLE001
                        pass
                    _restore_and_notify(backup_path, mem_backup, parent_pid,
                                        reason="unresponsive",
                                        mem_vals=mem_vals)
                    return 0
                if mem_backup and not os.path.isfile(backup_path):
                    _rewrite_backup(mem_backup, backup_path)
                continue
            # WAIT_FAILED or anything unexpected: fall back to polling so a
            # broken multi-wait can never leave the proxy unprotected
            if _k32.WaitForSingleObject(h_parent, 0) == 0:
                _restore_and_notify(backup_path, mem_backup, parent_pid,
                                    mem_vals=mem_vals)
                return 0
            time.sleep(1.0)
    finally:
        for h in (h_parent, h_event, h_beat):
            if h:
                _k32.CloseHandle(h)
