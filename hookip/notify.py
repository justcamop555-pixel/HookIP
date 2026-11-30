"""Windows toast notifications for HookIP — pure stdlib."""
import os
import subprocess
import tempfile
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
    # XML-escape AND strip control characters a message could inherit
    # from an interpolated exception/system string: a stray C0 control
    # inside a text node makes XmlDocument.LoadXml throw (the toast is
    # then silently dropped); \t \n \r are legal in XML text and kept
    s = "".join(c for c in str(s) if ord(c) >= 0x20 or c in "\t\n\r")
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace("'", "&apos;"))


# dedupe: the same (title, message) toast within the cooldown window is
# suppressed — a flapping network used to fire 'internet restored'/'failed'
# toasts in rapid bursts (each a separate PowerShell spawn)
_COOLDOWN_S = 30.0
_last_fired = {}            # (title, message) -> monotonic time
_cooldown_lock = threading.Lock()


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
    if cooldown_s and not force:
        now = time.monotonic()
        key = (title, message)
        with _cooldown_lock:
            last = _last_fired.get(key)
            if last is not None and now - last < cooldown_s:
                return False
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
        # unique per toast: two rapid notifications from one process used
        # to share a path — the second write could clobber the first before
        # its PowerShell had read it (or serve a half-written script)
        path = os.path.join(
            tempfile.gettempdir(),
            f"hookip_toast_{os.getpid()}_{time.time_ns()}.ps1")
        with open(path, "w", encoding="utf-8-sig") as fh:   # BOM: PS 5.1 needs it
            fh.write(ps)
        subprocess.Popen(
            ["powershell", "-NoProfile", "-STA", "-WindowStyle", "Hidden",
             "-ExecutionPolicy", "Bypass", "-File", path],
            creationflags=CREATE_NO_WINDOW,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # record the dedupe only after the toast actually went out —
        # a failed spawn used to burn the cooldown for a toast nobody saw
        if key is not None:
            with _cooldown_lock:
                _last_fired[key] = time.monotonic()
        # clean up the temp script shortly after (best effort)
        def cleanup():
            try:
                time.sleep(timeout_s + 4)
                os.remove(path)
            except OSError:
                pass
        threading.Thread(target=cleanup, daemon=True).start()
        return True
    except Exception:
        return False
