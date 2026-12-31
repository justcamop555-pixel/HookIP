"""Event-driven watch on the WinINET proxy key: every change, as it happens.

WHY THIS EXISTS
The value-level guards (``App._proxy_tamper_reason`` / ``_is_ours``) are
correct, but they are only ever RUN on a timer: the dashboard guard ticks
every ~0.5 s and needs TWO bad ticks before it acts, so a setting that is
changed and changed back inside roughly one second is never observed at
all - and the 15 s network watcher is slower still. The log-based user
report that started this round ("sometimes it did bypass") matches
exactly that shape.

``RegNotifyChangeKeyValue`` turns the poll into an EVENT: the OS signals
a waitable handle the moment the key changes. The watcher thread blocks
on it (with a 250 ms wait timeout only to notice stop()), so:

  * notification latency is the OS's (typically milliseconds, not a tick);
  * every notification wakes the callback - it can read the FINAL state
    after a 20 ms settle, so a flip that is already reverted before that
    read looks like HookIP's own values and is not reported as tamper;
  * a persistent tamper is classified as soon as the watcher reads it;
  * the thread wakes 250 ms timeslice/exits only on stop; idle CPU is
    negligible, not literally zero.

Mechanism (all HKCU, so NO admin - rule 7 of the workspace holds):
``RegNotifyChangeKeyValue`` on ``HKEY_CURRENT_USER\\Software\\Microsoft\\
Windows\\CurrentVersion\\Internet Settings`` with ASYNC + THREAD_AGNOSTIC:
the call returns immediately and the kernel signals the supplied event
when the key changes. That is the documented, standard-user way to watch
a registry key without elevation.

What it is NOT
This does not *prevent* a write - nothing user-space can, the registry is
writable by any process of the same user. It makes the write VISIBLE
immediately and with a timestamp, which is what the repair, the warning,
the "Running — bypassed" pill and Diagnostics need to stop lying.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import threading
import time

from .winproxy import KEY_PATH      # one path, never a second copy

# Registry notification filters (winnt.h). We care about value changes,
# value creation and deletion on the key itself - not subkey churn (the
# Internet Settings key has Connections/* below it, whose changes follow
# a value change anyway).
REG_NOTIFY_CHANGE_NAME = 0x1
REG_NOTIFY_CHANGE_LAST_SET = 0x4
REG_NOTIFY_THREAD_AGNOSTIC = 0x10000000

# KEY_NOTIFY is enough to open the key for watching, KEY_QUERY_VALUE to
# read what changed afterwards. No write access is ever requested.
_KEY_NOTIFY = 0x0010
_KEY_QUERY_VALUE = 0x0001


class ProxyKeyWatch:
    """Watch the WinINET key; call ``on_change()`` for every change.

    ``on_change`` runs on the watcher thread and MUST be cheap and
    thread-safe: it is expected to stash a timestamp and wake the UI
    (e.g. put a message on a queue). It must never touch Tk.

    ``on_change`` is called once per COALESCED burst: the OS can signal
    repeatedly for one logical edit (Windows writes several values), so
    the watcher drains and reports once, then re-arms.
    """

    def __init__(self, on_change, log=None, key_path=KEY_PATH):
        self._on_change = on_change
        self._log = log
        self._key_path = key_path
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._retired: list[threading.Thread] = []   # workers still closing
        self._since = None            # time of the last observed change
        self._count = 0
        self._error = ""
        self._armed = threading.Event()   # set once notifications are live

    # ---- lifecycle ---------------------------------------------------
    def start(self):
        """Begin watching. False when there is nothing to call."""
        if not callable(self._on_change):
            return False
        if self._thread is not None and self._thread.is_alive():
            return True
        self._stop.clear()
        self._armed.clear()
        self._error = ""
        self._thread = threading.Thread(
            target=self._run, name="hookip-regwatch", daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()
        t = self._thread
        if t is not None and t.is_alive():
            # the thread blocks inside WaitForSingleObject with a short
            # timeout, so it notices _stop within _TICK_MS
            t.join(timeout=2.0)
            if t.is_alive() and t is not threading.current_thread():
                # Still inside _run: a start() right now would clear _stop
                # under this thread and put TWO watchers on one key. Park
                # it until it has really exited; the new run waits for it.
                self._retired = [x for x in self._retired if x.is_alive()]
                self._retired.append(t)
        self._thread = None

    def wait_armed(self, timeout=1.0):
        """Block until the first notification is registered.

        Callers that write the key right after ``start()`` should wait for
        this, or re-check once it returns: a write made in the arming gap
        is never signalled (see ``_run``). Returns True when armed."""
        return self._armed.wait(timeout)

    def running(self):
        t = self._thread
        return bool(t is not None and t.is_alive())

    # ---- state -------------------------------------------------------
    def last_change(self):
        """(time of the last observed key change, total changes)."""
        return self._since, self._count

    def error(self):
        """Why the watch could not run ('' when it is healthy)."""
        return self._error

    # ---- the thread --------------------------------------------------
    _TICK_MS = 250          # how often the blocked wait re-checks _stop
    _SETTLE_S = 0.02        # let a multi-value burst finish before reading

    def _run(self):
        # A previous watcher still parked by stop() (joined but alive) must
        # be gone before _stop is cleared for this run: two watchers on one
        # key would each report the other's stop/start as changes.
        for _old in list(self._retired):
            if _old is not threading.current_thread():
                _old.join(3.0)
        self._retired = [x for x in self._retired
                         if x.is_alive() and x is not threading.current_thread()]
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        advapi32.RegNotifyChangeKeyValue.argtypes = [
            ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
            wintypes.BOOL]
        advapi32.RegNotifyChangeKeyValue.restype = ctypes.c_long
        # without restype ctypes truncates the 64-bit HKEY to c_int and
        # hands a garbage handle to RegNotifyChangeKeyValue
        advapi32.RegCloseKey.argtypes = [ctypes.c_void_p]
        advapi32.RegCloseKey.restype = ctypes.c_long
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE,
                                                 wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.WaitForSingleObjectEx.argtypes = [wintypes.HANDLE,
                                                   wintypes.DWORD,
                                                   wintypes.BOOL]
        kernel32.WaitForSingleObjectEx.restype = wintypes.DWORD
        kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL,
                                          wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateEventW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        # Thread-agnostic: the event is not tied to a thread's APC, so the
        # touched-thread id is irrelevant (we pass NULL below).
        flags = REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC
        advapi32.RegOpenKeyExW.argtypes = [
            ctypes.c_void_p, wintypes.LPCWSTR, wintypes.DWORD,
            wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        advapi32.RegOpenKeyExW.restype = ctypes.c_long
        advapi32.RegCloseKey.argtypes = [ctypes.c_void_p]
        advapi32.RegCloseKey.restype = ctypes.c_long
        hkey = ctypes.c_void_p()
        # HKCU is the pseudo-handle 0x80000001; opening it with only
        # KEY_NOTIFY|KEY_QUERY_VALUE is exactly what a standard user may
        # do - no elevation, no write access requested.
        rc = advapi32.RegOpenKeyExW(
            ctypes.c_void_p(0x80000001), self._key_path, 0,
            _KEY_NOTIFY | _KEY_QUERY_VALUE, ctypes.byref(hkey))
        if rc != 0:
            self._error = f"cannot open the proxy key (error {rc})"
            return
        evt = None
        try:
            evt = kernel32.CreateEventW(None, False, False, None)
            if not evt:
                self._error = "cannot create the change event"
                return
            # THE ARMING GAP: a write that lands between start() and the
            # first RegNotifyChangeKeyValue is never signalled - the OS
            # compares against the notify point, not against a snapshot.
            # HookIP itself writes the key just before arming, so this was
            # observed: a change at t=0 was missed while one at t=0.3 s
            # worked. start() clears _armed before the thread starts, and
            # ``armed`` is set only after the first real registration, so
            # a failed open/re-arm can no longer read a stale True.
            self._error = ""
            first = True
            while not self._stop.is_set():
                rc = advapi32.RegNotifyChangeKeyValue(
                    hkey, False, flags, evt, True)
                if rc != 0:
                    # 1017 = the key vanished; anything else is a real
                    # failure. Either way: report ONCE and stop watching
                    # rather than spinning on a dead handle.
                    self._armed.clear()
                    self._error = f"RegNotifyChangeKeyValue failed ({rc})"
                    return
                if first:
                    first = False
                    self._armed.set()
                waited = kernel32.WaitForSingleObject(evt, self._TICK_MS)
                if waited != 0:          # WAIT_OBJECT_0 == 0
                    continue             # timeout: just re-check _stop
                # a change: let the burst finish before reading, so a
                # multi-value edit is reported once with the FINAL state
                time.sleep(self._SETTLE_S)
                self._since = time.time()
                self._count += 1
                try:
                    self._on_change()
                except Exception as exc:      # noqa: BLE001 - never die here
                    self._error = f"change handler failed: {exc}"
        finally:
            if evt:
                kernel32.CloseHandle(evt)
            advapi32.RegCloseKey(hkey)


class ChangeBurst:
    """Who else touched the key during a window - cheap attribution.

    A change HookIP did NOT write itself arrives first as a notification
    and only later as a registry read that disagrees with what we applied.
    ``note_own_write()`` lets the caller mark its own writes so a change
    that races its own apply is not reported as tamper."""

    def __init__(self):
        self._lock = threading.Lock()
        self._own_until = 0.0
        self._own_since = 0.0

    def note_own_write(self, settle=0.75):
        """HookIP is about to write (then re-read) the key."""
        now = time.time()
        with self._lock:
            self._own_since = now
            self._own_until = now + settle

    def is_ours(self, when=None):
        """True when ``when`` falls inside our own write window."""
        t = time.time() if when is None else when
        with self._lock:
            return self._own_since <= t <= self._own_until

    def foreign_since(self, when):
        """True when a change at ``when`` was NOT ours."""
        return not self.is_ours(when)
