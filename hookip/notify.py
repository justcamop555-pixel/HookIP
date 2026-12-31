"""Windows toast notifications for HookIP — pure stdlib."""
import os
import subprocess
import threading
import time

CREATE_NO_WINDOW = 0x08000000

PROTOCOL_KEY = r"Software\Classes\hookip"

# THE TOAST APP IDENTITY. Windows addresses a toast by an AppUserModelID
# (AUMID) and only shows it when that id is KNOWN to the shell. A bare
# CreateToastNotifier("<id>") for an id that was never registered still
# returns without an exception - and the toast is silently dropped, which
# is exactly the "some Windows never show our notifications" report:
# Windows 10/11 differ, a fresh profile has no entry, and nothing in the
# log ever said so.
#
# The id is registered for THIS USER (HKCU, zero admin) with a display
# name and the icon/binary the Shell attributes the toast to, and the
# process sets the very same string through SetCurrentProcessExplicit-
# AppUserModelID (app.run does that too - the two MUST stay identical,
# which tests/test_notify.py asserts).
AUMID = "HookIP.Desktop"
AUMID_KEY = r"Software\Classes\AppUserModelId" + "\\" + AUMID


def register_aumid(exe_path=None):
    """Make AUMID a shell-known app id for this user (HKCU, no admin).

    Idempotent and best-effort: a failure never blocks a notification
    (the toast path still tries), but a SUCCESS is what lets Windows
    actually display it and lets the user find HookIP under
    Settings > System > Notifications.
    """
    try:
        import winreg
        if exe_path is None:
            exe_path = sys_executable()
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, AUMID_KEY) as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ,
                              "HookIP")
            # show it in the Windows notification settings list, so a user
            # who muted us can turn it back on instead of reinstalling
            winreg.SetValueEx(k, "ShowInSettings", 0, winreg.REG_DWORD, 1)
            try:
                exe_path = os.path.abspath(exe_path)
                if os.path.isfile(exe_path):
                    winreg.SetValueEx(k, "IconUri", 0, winreg.REG_SZ,
                                      exe_path)
                    with winreg.CreateKey(
                            winreg.HKEY_CURRENT_USER,
                            AUMID_KEY + r"\CustomActivator") as ck:
                        winreg.SetValueEx(ck, "Executable", 0,
                                          winreg.REG_SZ, exe_path)
            except OSError:
                pass
        return True
    except (OSError, ImportError, ValueError):
        return False


def _shell_notification_state():
    """Windows' QUERY_USER_NOTIFICATION_STATE (5 = accepts notifications).

    The registry flags only describe PERSISTENT switches. Focus Assist /
    quiet hours, presentation mode and a full-screen app suppress toast
    banners dynamically, which is the other half of "the notification
    sometimes does not show". Advisory only: failure reads as normal."""
    if os.name != "nt":
        return 5
    try:
        import ctypes
        state = ctypes.c_int(5)
        hr = ctypes.windll.shell32.SHQueryUserNotificationState(
            ctypes.byref(state))
        if hr == 0:
            return int(state.value)
    except Exception:      # noqa: BLE001 - advisory probe only
        pass
    return 5


def _state_block_reason_py(state):
    if state == 6:
        return ("Focus Assist / quiet hours are on in Windows — notifications "
                "are hidden until they turn off")
    if state in (1, 2, 3, 4):
        return ("Windows is suppressing notifications right now "
                "(full-screen app, presentation mode or locked screen)")
    return ""


def _state_block_reason(state):
    """Human reason for a QUERY_USER_NOTIFICATION_STATE value, or ""."""
    try:
        from . import rustcore
        if rustcore.available() and isinstance(state, int):
            got = rustcore.notify_state_reason(state)
            if isinstance(got, str):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _state_block_reason_py(state)


def notifications_allowed():
    """(allowed, reason): will Windows actually DISPLAY a toast for us?

    THREE THINGS SILENTLY SWALLOW A TOAST, and none of them raises:
    the user's global toast switch (Settings > Notifications), our own
    per-app entry being turned off, and a policy disabling toasts. The
    old code could not tell "shown" from "discarded", so the app believed
    it had notified somebody who saw nothing - the field report "some
    Windows didn't respond to the notification". Reading the switches is
    the only honest answer; it is advisory (a policy write can race it),
    so `notify()` still sends regardless.
    """
    try:
        import winreg
    except ImportError:
        return True, ""
    # a machine/user policy that turns toasts off wins over everything
    for root, path, name in (
            (winreg.HKEY_CURRENT_USER,
             r"Software\Policies\Microsoft\Windows\Explorer",
             "NoNotificationCenter"),
            (winreg.HKEY_LOCAL_MACHINE,
             r"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion"
             r"\PushNotifications",
             "NoToastApplicationNotification")):
        try:
            with winreg.OpenKey(root, path) as k:
                if winreg.QueryValueEx(k, name)[0]:
                    return False, "a Windows policy has turned notifications off"
        except OSError:
            pass
    try:
        with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion"
                r"\PushNotifications") as k:
            enabled = winreg.QueryValueEx(k, "ToastEnabled")[0]
            if int(enabled) == 0:
                return False, "notifications are switched off in Windows Settings"
    except (OSError, ValueError, TypeError):
        pass
    # the per-app switch: 0/absent = on, 1 = muted for this app id
    try:
        with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Notifications"
                r"\Settings\\" + AUMID) as k:
            for name in ("Enabled", "NOC_GLOBAL_SETTING_TOASTS_ENABLED"):
                try:
                    if int(winreg.QueryValueEx(k, name)[0]) == 0:
                        return False, ("notifications are muted for HookIP "
                                       "in Windows Settings")
                except OSError:
                    continue
    except OSError:
        pass
    # dynamic suppression (Focus Assist / quiet hours, presentation mode,
    # full-screen app): advisory, checked last so persistent mutes win
    _state = _shell_notification_state()
    _why = _state_block_reason(_state)
    if _why:
        return False, _why
    return True, ""


_AUMID_LOCK = threading.Lock()
_AUMID_DONE = [False]


def _ensure_aumid():
    """Register AUMID and set the process id once per process.

    The process id matters as much as the registry entry: a toast shown
    from a process whose explicit AUMID differs from the id passed to
    CreateToastNotifier is attributed elsewhere and can be suppressed by
    that app's own notification settings. Both sides use AUMID.
    """
    with _AUMID_LOCK:
        if _AUMID_DONE[0]:
            return True
        ok = register_aumid()
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                AUMID)
        except (OSError, AttributeError, ImportError):
            pass
        # memoize even on failure: a broken registry must not cost a write
        # attempt (and a lock) on every single toast
        _AUMID_DONE[0] = True
        return ok


def ensure_protocol(exe_path=None):
    """Register hookip:// for this user (no admin) so toast clicks can open
    the app. Idempotent; silently ignores failures (notifications still work
    without it).

    A dev (python) run resolves the project HookIP.exe; when that file
    does not exist the registration is SKIPPED — pointing the protocol
    at a missing file made every toast click pop Windows' 'How do you
    want to open this?' error instead of the app."""
    try:
        import winreg
        if exe_path is None:
            exe_path = sys_executable()
        exe_path = os.path.abspath(exe_path)
        if not os.path.isfile(exe_path):
            return False
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, PROTOCOL_KEY) as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_SZ, "URL:HookIP protocol")
            winreg.SetValueEx(k, "URL Protocol", 0, winreg.REG_SZ, "")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, PROTOCOL_KEY + r"\shell\open\command") as k:
            winreg.SetValueEx(k, None, 0, winreg.REG_SZ, f'"{exe_path}" "%1"')
        return True
    except OSError:
        return False


_PROTOCOL_LOCK = threading.Lock()
_PROTOCOL_DONE = [False]


def _ensure_protocol_once():
    """Make sure a toast click can reach HookIP from ANY process.

    Run at app startup on a worker, but a toast can be sent BEFORE that
    worker finishes (update-rollback toast early in run()) or from a
    watchdog child that never ran the app's startup thread. Registering
    here, once per process, closes that race without a registry write per
    toast. Best effort: a missing exe/source run stays unregistered."""
    with _PROTOCOL_LOCK:
        if _PROTOCOL_DONE[0]:
            return
        _PROTOCOL_DONE[0] = True
    try:
        ensure_protocol()
    except Exception:      # noqa: BLE001 - a convenience registration only
        pass


def _powershell_path():
    """Full Windows PowerShell path, with a PATH fallback.

    A stripped/odd PATH (or a stray powershell.exe earlier on it) made
    the toast spawn fail or run the wrong binary; the inbox PowerShell
    lives at a fixed System32 path on every Windows 10/11 install."""
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    candidate = os.path.join(root, "System32", "WindowsPowerShell", "v1.0",
                             "powershell.exe")
    if os.path.isfile(candidate):
        return candidate
    return "powershell"


def sys_executable():
    import sys
    return sys.executable if getattr(sys, "frozen", False) else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "HookIP.exe")


def _esc_py(s):
    # XML-escape AND strip characters XML 1.0 cannot represent: a stray
    # C0 control OR a lone surrogate (surrogateescape from a filesystem
    # path/exception string) makes XmlDocument.LoadXml throw, and the
    # toast is then silently dropped. \t \n \r are legal and kept.
    def _ok(c):
        o = ord(c)
        return (c in "\t\n\r" or 0x20 <= o <= 0xD7FF
                or 0xE000 <= o <= 0xFFFD or 0x10000 <= o <= 0x10FFFF)
    s = "".join(c for c in str(s) if _ok(c))
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace("'", "&apos;"))


def _esc(s):
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.notify_esc(s)
            if isinstance(got, str):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _esc_py(s)


def _toast_script_py(title, message, expiration_min, silent):
    # verified live: a plain [System.DateTimeOffset] assignment
    # converts into the WinRT type PowerShell expects
    if expiration_min:
        expiration_line = (
            "$toast.ExpirationTime = [System.DateTimeOffset]::Now."
            f"AddMinutes({float(expiration_min)})\n")
    else:
        expiration_line = ""
    audio = ('<audio silent="true"/>' if silent else
             '<audio src="ms-winsoundevent:Notification.Default"/>')
    return f"""
$ErrorActionPreference = 'Stop'
try {{
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast activationType="protocol" launch="hookip:show" scenario="default"><visual><binding template="ToastGeneric"><text>{_esc_py(title)}</text><text>{_esc_py(message)}</text></binding></visual>{audio}</toast>')
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
{expiration_line}[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{AUMID}').Show($toast)
exit 0
}} catch {{
exit 1
}}
"""


def _toast_script(title, message, expiration_min, silent):
    """PowerShell toast script; Rust serves it when the core is loaded."""
    try:
        from . import rustcore
        if rustcore.available():
            expiration = (str(float(expiration_min))
                          if expiration_min else "")
            got = rustcore.notify_script(title, message, expiration,
                                         AUMID, bool(silent))
            if isinstance(got, str):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _toast_script_py(title, message, expiration_min, silent)


# dedupe: the same (title, message) toast within the cooldown window is
# suppressed — a flapping network used to fire 'internet restored'/'failed'
# toasts in rapid bursts (each a separate PowerShell spawn)
_COOLDOWN_S = 30.0
_last_fired = {}            # (title, message) -> monotonic time
_cooldown_lock = threading.Lock()

# live toast processes: PowerShell costs ~0.5-1 s of CPU and
# ~60-100 MB of RAM per spawn — a burst of DIFFERENT toasts (a flap
# alternating messages, several signals in one second) used to
# stack processes without limit. Two concurrent children is the
# visible ceiling: anything beyond is dropped.
_MAX_LIVE_PS = 2
_live_ps = []
_live_ps_lock = threading.Lock()
# RESERVATIONS: the cap used to be checked, then the lock released, then
# Popen run, then the child appended — two threads could both see "1 live"
# and both spawn, producing 3-4 PowerShell processes (the exact storm the
# cap exists to stop). A slot is RESERVED under the lock before Popen.
_live_pending = 0
# IN-FLIGHT DEDUPE: two threads can pass the cooldown check before either
# records the timestamp (the stamp is only written AFTER a successful
# spawn). They then both spawn the SAME toast. Reserve the key while the
# child is being spawned; a failure releases it so a retry still works.
_inflight = set()
# last spawn failure (diagnostics for notify_checked; "" on success/none)
_LAST_SPAWN_ERROR = [""]
# exit-code failure warning from the background reaper (logged once)
_TOAST_FAIL_WARNED = [False]


def _warn_toast_failed(code):
    """Record a REAL PowerShell toast script failure once per session.

    Popen returning a process only proved a child was created; a policy
    blocking -EncodedCommand, a broken WinRT registration or a failing
    Show() exited non-zero and the old code never looked — the toast was
    silently lost. The reaper now checks the exit code of real Popen
    children and leaves one actionable log line."""
    if _TOAST_FAIL_WARNED[0]:
        return
    _TOAST_FAIL_WARNED[0] = True
    try:
        from .logutil import Log
        Log().warn(
            "Windows toast notification script failed (exit "
            f"{code}) — notifications may be blocked by policy, "
            "PowerShell restrictions or Windows notification support. "
            "HookIP keeps running; the Activity log still records every "
            "event.")
    except Exception:      # noqa: BLE001 - diagnostics must never raise
        pass

def _still_running(p):
    """Reap + report: True while the child is alive. A poll failure
    (test doubles without a poll) counts as finished — the cap must
    never block the test harness."""
    try:
        return p.poll() is None
    except Exception: # noqa: BLE001 — duck-typed fakes
        return False


def reap_live(timeout_s=4.0):
    """Wait (bounded) for live toast children to exit and forget them.

    Orphan prevention at exit: processes created with
    CREATE_NO_WINDOW are NOT tied to our job, so a toast still starting
    when HookIP quits keeps a hidden powershell.exe alive for seconds.
    Called on close; never raises. Returns how many were reaped."""
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    with _live_ps_lock:
        procs = list(_live_ps)
    gone = 0
    for p in procs:
        try:
            left = max(0.05, deadline - time.monotonic())
            p.wait(timeout=left)
            gone += 1
        except Exception:      # noqa: BLE001 - duck-typed/timeout
            continue
    with _live_ps_lock:
        _live_ps[:] = [p for p in _live_ps if _still_running(p)]
    return gone


_REAPER_LOCK = threading.Lock()
_REAPER: list = []          # one live reaper thread per toast


def _reap_soon(proc):
    """Reap + forget a toast child in the background.

    LEAK FIXED: finished Popen objects stayed in _live_ps until the NEXT
    toast ran its reaper sweep — on a quiet session every toast of the
    day kept its process handle (and its memory) alive forever."""
    def _wait():
        # POLL, do not wait(): test doubles and objects that vanish mid-wait
        # must never raise here, and a slot is only freed once the child is
        # really gone.
        deadline = time.monotonic() + 30.0
        code = None
        while time.monotonic() < deadline:
            try:
                code = proc.poll()
                if code is not None:
                    break
            except Exception:      # noqa: BLE001 - duck-typed fake
                break
            time.sleep(0.1)
        else:
            return                      # still alive after 30 s: the cap's
                                        # own sweep will reap it later
        # A real Popen child that exited non-zero means PowerShell/WinRT
        # refused the toast. Test doubles are never Popen instances, so
        # the deterministic checker stays silent and isolated.
        try:
            if (code not in (0, None)
                    and isinstance(proc, subprocess.Popen)):
                _warn_toast_failed(code)
        except Exception:      # noqa: BLE001 - diagnostics only
            pass
        with _live_ps_lock:
            try:
                _live_ps.remove(proc)
            except ValueError:
                pass
        with _REAPER_LOCK:
            if threading.current_thread() in _REAPER:
                _REAPER.remove(threading.current_thread())
    try:
        th = threading.Thread(target=_wait, name="hookip-toast-reap",
                              daemon=True)
        with _REAPER_LOCK:
            _REAPER.append(th)
        th.start()
    except Exception:          # noqa: BLE001 - the sweep still works
        pass


def reset_cooldown():
    """Forget the dedupe history (tests / 'notify me again anyway')."""
    with _cooldown_lock:
        _last_fired.clear()


def notify(title, message, timeout_s=8, cooldown_s=_COOLDOWN_S, force=False,
           expiration_min=None, silent=False):
    """Fire a Windows toast. Fire-and-forget; failures are silent (it is a
    nicety, never a reason to disturb the user).

    silent=True drops the notification sound — for high-frequency
    informational toasts (e.g. the 'protecting you' confirmation on
    every Start, where a sound each time is noise, not information).

    Dedupe: an identical (title, message) toast within `cooldown_s` of the
    last one is suppressed (returns False) unless force=True — repeated
    network flap used to stack identical notifications instead of one.
    The dedupe timestamp is only recorded AFTER the toast actually went
    out: a failed spawn no longer burns the cooldown (the retry used to
    be suppressed while nothing had been shown).

    expiration_min: when set, the toast leaves the Action Center after
    that many minutes — informational toasts ('internet restored',
    'protecting you') used to pile up in the notification center
    forever, which is exactly the '+19 notifications' clutter."""
    key = None
    reserved = False
    _LAST_SPAWN_ERROR[0] = ""
    if cooldown_s and not force:
        now = time.monotonic()
        key = (title, message)
        with _cooldown_lock:
            last = _last_fired.get(key)
            if last is not None and now - last < cooldown_s:
                return False
            if key in _inflight:
                # a sibling is spawning this exact toast right now — the
                # old check-then-record window let both go out
                return False
            _inflight.add(key)
            reserved = True
            # keep the map bounded: drop entries older than 10x the window
            if len(_last_fired) > 64:
                cutoff = now - cooldown_s * 10
                for k in [k for k, t in _last_fired.items() if t < cutoff]:
                    _last_fired.pop(k, None)
    try:
        # THE ID MUST BE KNOWN TO THE SHELL FIRST. Registering is one cheap
        # HKCU write per process (memoized below); without it Windows
        # accepts Show() and drops the toast without a trace on a profile
        # that never saw HookIP's notifications before.
        _ensure_aumid()
        # also guarantee the click protocol exists (rollback/watchdog
        # toasts can precede the app's startup registration thread)
        _ensure_protocol_once()
        # verified live: a plain [System.DateTimeOffset] assignment
        # converts into the WinRT type PowerShell expects
        ps = _toast_script(title, message, expiration_min, silent)
        # ENCODED COMMAND, no temp file. The old transport wrote a
        # plaintext .ps1 into the SHARED %TEMP% and spawned PowerShell
        # with -ExecutionPolicy Bypass against it — three weaknesses
        # in one: (1) another process could swap the file between the
        # write and PowerShell's read and run arbitrary code as this
        # user (classic TOCTOU); (2) Bypass against a world-readable
        # script is a standing antivirus heuristic hit; (3) a KILLED
        # process never cleaned up — 50 stale hookip_toast_*.ps1
        # files accumulated on one machine. Passing the script as
        # -EncodedCommand (base64 UTF-16LE) touches no disk, needs no
        # policy flag, and cannot be swapped mid-read.
        import base64
        encoded = base64.b64encode(ps.encode("utf-16-le")).decode(
            "ascii")
        global _live_pending
        with _live_ps_lock:
            _live_ps[:] = [p for p in _live_ps if _still_running(p)]
            if len(_live_ps) + _live_pending >= _MAX_LIVE_PS:
                # superseded by the toasts already going out (or by a
                # sibling already spawning one) — dropped, and per the
                # existing rule the dedupe stamp is NOT recorded (nothing
                # was shown). RELEASE the in-flight key reserved above:
                # leaving it behind permanently suppressed this exact toast
                # even after a live slot freed up.
                if reserved and key is not None:
                    with _cooldown_lock:
                        _inflight.discard(key)
                    reserved = False
                return False
            _live_pending += 1
        try:
            proc = subprocess.Popen(
                [_powershell_path(), "-NoProfile", "-STA", "-WindowStyle",
                 "Hidden", "-EncodedCommand", encoded],
                creationflags=CREATE_NO_WINDOW,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
        finally:
            with _live_ps_lock:
                _live_pending -= 1
        _LAST_SPAWN_ERROR[0] = ""
        with _live_ps_lock:
            _live_ps.append(proc)
        _reap_soon(proc)        # RECORD THE STAMP BEFORE RELEASING THE IN-FLIGHT RESERVATION: the
        # reservation was released inside the Popen finally above, leaving a
        # tiny window in which a second thread saw no stamp and no in-flight
        # key and spawned the SAME toast. Hold the reservation until the
        # timestamp is in place.
        if key is not None:
            with _cooldown_lock:
                _last_fired[key] = time.monotonic()
        if reserved and key is not None:
            with _cooldown_lock:
                _inflight.discard(key)
        return True
    except Exception as exc:
        _LAST_SPAWN_ERROR[0] = f"{type(exc).__name__}: {exc}"
        if reserved and key is not None:
            with _cooldown_lock:
                _inflight.discard(key)
        return False


_MUTE_WARNED = [False]


def notify_checked(title, message, **kw):
    """`notify()` plus HONESTY: returns (shown, reason).

    THE APP USED TO TRUST True, and True only ever meant "a PowerShell
    child was spawned". If Windows had toasts switched off, or HookIP
    muted in Settings > Notifications, the child still exited 0 and the
    toast was discarded - so a user who never saw a single notification
    got no hint at all, and the activity log claimed the user was told.
    This wrapper asks Windows first, logs the real reason ONCE per
    session (not per toast - that would be a log storm), and still sends
    so the switch cannot swallow the very toast that would explain it.
    """
    allowed, reason = notifications_allowed()
    ok = notify(title, message, **kw)
    if not ok and _LAST_SPAWN_ERROR[0]:
        if not _TOAST_FAIL_WARNED[0]:
            _TOAST_FAIL_WARNED[0] = True
            try:
                from .logutil import Log
                Log().warn(
                    "Windows notification could not be sent: "
                    f"{_LAST_SPAWN_ERROR[0]} — PowerShell toast support may "
                    "be blocked on this PC. HookIP keeps running.")
            except Exception:      # noqa: BLE001 - a warning must never raise
                pass
        return ok, _LAST_SPAWN_ERROR[0]
    if ok and not allowed and not _MUTE_WARNED[0]:
        _MUTE_WARNED[0] = True
        try:
            from .logutil import Log
            Log().warn(
                f"Notifications could not be shown: {reason}. HookIP still "
                "tried to send them — turn notifications back on in "
                "Settings > System > Notifications (HookIP appears in the "
                "list) to see them.")
        except Exception:      # noqa: BLE001 - a warning must never raise
            pass
    return ok, ("" if allowed else reason)
