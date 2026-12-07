"""Windows toast notifications for HookIP — pure stdlib."""
import os
import subprocess
import threading
import time

CREATE_NO_WINDOW = 0x08000000

PROTOCOL_KEY = r"Software\Classes\hookip"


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


def sys_executable():
    import sys
    return sys.executable if getattr(sys, "frozen", False) else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "HookIP.exe")


def _esc(s):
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
        while time.monotonic() < deadline:
            try:
                if proc.poll() is not None:
                    break
            except Exception:      # noqa: BLE001 - duck-typed fake
                break
            time.sleep(0.1)
        else:
            return                      # still alive after 30 s: the cap's
                                        # own sweep will reap it later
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
        ps = f"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast activationType="protocol" launch="hookip:show" scenario="default"><visual><binding template="ToastGeneric"><text>{_esc(title)}</text><text>{_esc(message)}</text></binding></visual>{audio}</toast>')
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
{expiration_line}[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('HookIP.Desktop').Show($toast)
"""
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
                ["powershell", "-NoProfile", "-STA", "-WindowStyle",
                 "Hidden", "-EncodedCommand", encoded],
                creationflags=CREATE_NO_WINDOW,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            with _live_ps_lock:
                _live_pending -= 1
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
    except Exception:
        if reserved and key is not None:
            with _cooldown_lock:
                _inflight.discard(key)
        return False
