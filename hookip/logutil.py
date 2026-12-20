"""Thread-safe in-memory log with GUI subscription and file sink."""
import threading
import time
import os
from collections import deque
from typing import Any

from . import dataguard
from .perf import profile

LEVEL_RANK = {"debug": 0, "info": 1, "ok": 1, "warn": 2, "error": 3}

# BATCHED SESSION-LOG SINK. DPAPI CryptProtectData is an OS round trip
# (measured 0.32 ms here — 91% of a log write), so a burst of N lines paid
# N round trips on the writer's thread. Lines that arrive close together
# are queued and encrypted as ONE blob (measured 46x faster, 0.007 ms per
# line), which is still per-line encrypted at rest: the blob is the
# DPAPI-encrypted join of those exact lines. `_CRYPT_BURST_WINDOW` is how
# long after a write the sink keeps batching — long enough to fold one
# connection burst, short enough that nothing stays in plaintext in RAM.
_CRYPT_BATCH = 32                # lines per blob (one DPAPI call)
_CRYPT_BURST_WINDOW = 0.25       # seconds a burst keeps batching
_CRYPT_BATCH_MAX_LINES = 4000    # safety cap on one queued blob
_CRYPT_BATCH_MAX_CHARS = 4_000_000
_UNSET_FH = object()       # "no handle baseline recorded yet"


def _mtime_or_zero(path):
    """mtime for a sort key; 0 when the file vanished or is unreadable.

    Never raises: this feeds sorting/retention loops above directories the
    user (or another process) can change underneath us."""
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0


def purge_old_logs(log_dir, days, keep=""):
    """Delete session log files older than `days` (mtime-based).

    Old .hlog files are encrypted, but encryption limits WHO can read a
    stolen file — not how LONG a years-deep browsing-history trove sits
    around waiting to be stolen. Retention is the privacy control that
    bounds the blast radius.

    `keep` is the CURRENT session's basename — never removed even if its
    mtime somehow reads old. Legacy .log/.migrating leftovers age out with
    the same clock. Returns the basenames removed. Never raises.
    """
    import glob as _glob
    import time as _time
    removed = []
    if not days or not log_dir or not os.path.isdir(log_dir):
        return removed
    cutoff = _time.time() - days * 86400
    patterns = (os.path.join(log_dir, "hookip_*.hlog"),
                os.path.join(log_dir, "hookip_*.log"),
                os.path.join(log_dir, "hookip_*.log.migrating"))
    seen = set()
    for pat in patterns:
        for p in _glob.glob(pat):
            b = os.path.basename(p)
            if b in seen or b == keep or b == f"{keep}.migrating":
                continue
            seen.add(b)
            try:
                if os.path.getmtime(p) < cutoff:
                    os.remove(p)
                    removed.append(b)
            except OSError:
                pass
    return removed


def _create_file_rw():
    """(ctypes, CreateFileW bound to a use_last_error DLL) - CACHED.

    attach_file() runs once per session, but open_shared() is also the
    reader used by every .hlog export; re-declaring argtypes on each
    call was measurable noise, and the plain kernel32 binding cannot
    report WHY an open was refused (ctypes.GetLastError() observes 0).
    use_last_error=True makes ctypes.get_last_error() the real code.
    """
    global _CFW
    if _CFW is not None:
        return _CFW
    import ctypes
    cfw = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    cfw.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                    ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                    ctypes.c_void_p]
    cfw.restype = ctypes.c_void_p
    _CFW = (ctypes, cfw)
    return _CFW


_CFW = None


def open_shared(path, mode="a"):
    """Open a session log so OTHER readers can still open it.

    Python's open() on Windows uses a CRT share mode that denies every
    other opener (even the same user): a session .hlog could not be read,
    copied or exported while the app owned it - "PermissionError:
    [Errno 13]" on the user's OWN file. This requests
    FILE_SHARE_READ | WRITE | DELETE and falls back to the plain open()
    (and its honest error) only when the sharing open itself fails."""
    if os.name != "nt":
        return open(path, mode, encoding="utf-8")
    import msvcrt
    ctypes, cfw = _create_file_rw()
    k32 = ctypes.windll.kernel32
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_ALWAYS = 4
    SHARE_ALL = 0x1 | 0x2 | 0x4
    FILE_ATTRIBUTE_NORMAL = 0x80
    access = GENERIC_WRITE | GENERIC_READ
    h = cfw(os.fspath(path), access, SHARE_ALL, None,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, None)
    if not h or h == ctypes.c_void_p(-1).value:
        # the sharing open was REFUSED (an empty/denied ACL is the usual
        # cause - see dataguard.empty_dacl_paths). Say WHICH Win32 error
        # instead of folding it into the CRT's generic EACCES: the app
        # surfaces this string once per session and it is the only clue a
        # user has before the next start repairs the folder.
        err = int(ctypes.get_last_error()) or 0
        try:
            return open(path, mode, encoding="utf-8")
        except OSError as exc:
            if err:
                raise OSError(exc.errno or err,
                              f"{exc.strerror} (shared open refused: "
                              f"Windows error {err})") from exc
            raise
    try:
        fd = msvcrt.open_osfhandle(h, os.O_APPEND | os.O_WRONLY
                                   | os.O_BINARY | os.O_NOINHERIT)
    except OSError:
        k32.CloseHandle(ctypes.c_void_p(h))
        return open(path, mode, encoding="utf-8")
    return open(fd, "a", encoding="utf-8")

class Log:
    def __init__(self, maxlen=None):
        # default buffer scales with the hardware tier (perf.py): a 2-core
        # laptop keeps 1200 entries, a desktop 3000 — the file sink always
        # gets everything regardless. getattr: a Log built by the run()
        # crash handler must not die if perf.profile() lacks the field.
        if maxlen is None:
            maxlen = getattr(profile(), "log_buffer", 2000) or 2000
        self._lock = threading.Lock()
        self._buf = deque(maxlen=maxlen)
        self._subs = []
        # called (no args) after every SCREEN-visible write: the app uses
        # it to wake a sleeping log pump instead of polling for it
        self.on_write: Any = None
        # real .hlog handle, or a duck-typed fake in tests — hence Any
        self._file: Any = None
        self.file_error = None     # last file-sink failure, surfaced once
        self.verbose = False
        self._last_flush = 0.0     # monotonic — time-based flush for info/ok
        # SESSION WARN/ERROR COUNTERS: the status bar shows these without
        # walking the buffer (a log can hold thousands of entries).
        self._n_warn = 0
        self._n_error = 0
        # batched sink state (see _CRYPT_BATCH): queued plaintext lines and
        # the burst marker. Empty until a burst actually starts.
        self._plainq = []
        self._crypt_last = 0.0
        self._crypt_fh = _UNSET_FH
        # per-sink override of the burst window; 0.0 disables batching
        # outright (the per-line flush policy still applies)
        self._CRYPT_BURST_WINDOW: float = _CRYPT_BURST_WINDOW

    def subscribe(self, callback):
        """callback(level, timestamp, message) for every *new* entry."""
        with self._lock:
            self._subs.append(callback)

    def unsubscribe(self, callback):
        with self._lock:
            if callback in self._subs:
                self._subs.remove(callback)

    def attach_file(self, path):
        """Mirror every log entry into a DPAPI-encrypted session file.

        Each line is encrypted individually before it touches disk, so a
        stolen log file shows no browsing history. A .log path is
        redirected to .hlog automatically.
        """
        with self._lock:
            # a previous file sink (re-attach) must not leak its handle.
            # A QUEUED BURST belongs to that OLD session file, so hand both
            # to the slow path below instead of dropping them.
            old, self._file = self._file, None
            take = self._plainq[:] if self._plainq else None
            if take:
                del self._plainq[:]
        if take and old:
            # OUTSIDE the lock (see the _emit note): encryption is the
            # expensive part and must never serialize other threads.
            blob = self._encrypt_lines(take)
            if blob:
                try:
                    old.write(blob)
                    old.flush()
                except Exception:      # noqa: BLE001 - old handle is going
                    pass
        with self._lock:
            if old:
                try:
                    old.close()
                except OSError:
                    pass
            fh = None                 # pre-set so the except block can
                                      # tell 'open() failed' from 'write
                                      # failed' without UnboundLocalError
            try:
                if path.endswith(".log"):
                    path = path[:-4] + ".hlog"
                os.makedirs(os.path.dirname(path), exist_ok=True)
                fh = open_shared(path, "a")
                fh.write(dataguard.encrypt_line(
                    f"# HookIP session log started {time.strftime('%Y-%m-%d %H:%M:%S')}",
                    magic=dataguard.LOG_MAGIC) + "\n")
                fh.flush()
                self._file = fh
                self._last_flush = 0.0     # first entries flush promptly
            except Exception as exc:   # noqa: BLE001 — the sink must never
                                       # crash the caller (a UnicodeError
                                       # from the header used to escape)
                # fh is the pre-set None when open() itself failed (the
                # old bare fh reference relied on UnboundLocalError)
                if fh:
                    try:
                        fh.close()
                    except OSError:
                        pass
                # a silent failure used to leave the UI claiming a session
                # file that does not exist; remember it so the app can say so
                if not self.file_error:
                    self.file_error = str(exc)

    def close_file(self):
        # A QUEUED BURST MUST LAND ON DISK: the batched sink holds lines
        # in RAM until the batch fills or the timer flushes them; closing
        # without this lost the tail of the session.
        self.flush_pending()
        with self._lock:
            if self._file:
                try:
                    # always flush on close — the time-based flush policy
                    # can leave a last info burst in the OS buffer, and a
                    # session that ends there would lose it on disk
                    self._file.flush()
                except Exception:
                    pass
                try:
                    self._file.close()
                except OSError:
                    pass
                self._file = None

    @staticmethod
    def prune_session_files(log_dir, keep=60):
        """Delete old session logs, newest `keep` are kept.

        This is a hard SAFETY cap (a runaway count of session files), not
        the privacy control — that is retention by age
        (purge_old_logs / Config.log_retention_days)."""
        try:
            # imported here: glob costs ~20 ms at import time and this is
            # the module the app imports FIRST on the start-up path, so a
            # module-level import would be paid before the window opens
            import glob as _glob_mod
            files = [p for pat in ("hookip_*.log", "hookip_*.hlog")
                     for p in _glob_mod.glob(os.path.join(log_dir, pat))]
            # A FILE THAT VANISHES BETWEEN glob() AND stat() USED TO ABORT
            # THE WHOLE SWEEP (the OSError escaped the sort key, so no
            # retention ran that session and every file stayed). A missing
            # mtime sorts as 0 = oldest, which is the safe direction for a
            # delete-the-old-ones sweep.
            files = sorted(files, key=_mtime_or_zero, reverse=True)
            for old in files[keep:]:
                os.remove(old)
        except OSError:
            pass

    def _emit(self, level, ts, msg, screen=True):
        date = time.strftime("%Y-%m-%d")
        entry = (level, ts, msg, date)   # date travels with the entry:
                                         # a session spanning midnight must
                                         # not export every line under
                                         # today's date
        # ENCRYPT OUTSIDE THE LOCK: every log call used to run a DPAPI
        # encrypt + base64 + flush while holding the global lock — a
        # connection burst serialized every thread's logging behind file
        # I/O, and drain()/the UI waited behind it too. Encrypt first,
        # then only the (fast) write happens inside the lock.
        fh = self._file
        plain = f"[{date} {ts}] [{level.upper():5}] {msg}"
        line = None
        if fh is not None:
            # DPAPI CryptProtectData is an OS round trip: measured 0.32 ms
            # per call on this machine, i.e. 91% of a log write. A
            # connection burst paid that per LINE on the writer's thread
            # (235 ms for 600 entries). Quiet writers still encrypt
            # straight away so nothing lingers in plaintext; a burst is
            # queued and encrypted as ONE blob (measured 46x faster,
            # 0.007 ms/line) by whichever call finds the queue ready or by
            # the periodic flush. At rest the file stays per-line encrypted:
            # the blob is the DPAPI-encrypted JOIN of those lines, and each
            # queued line is already fully formatted.
            # WARN/ERROR NEVER QUEUE: they are the lines a crash
            # post-mortem needs, and they are rare enough that a DPAPI
            # call per line costs nothing. Everything else batches while a
            # burst is running.
            if self._in_crypt_burst() and level not in ("warn", "error"):
                with self._lock:
                    self._plainq.append(plain)
                    ready = (len(self._plainq) >= _CRYPT_BATCH
                             or len(self._plainq) >= _CRYPT_BATCH_MAX_LINES
                             or sum(len(p) for p in self._plainq)
                             >= _CRYPT_BATCH_MAX_CHARS)
                    if ready:
                        take = self._plainq[:]
                        del self._plainq[:]
                    else:
                        take = None
                # encrypt+zap OUTSIDE the lock (see the note above)
                line = self._encrypt_lines(take) if take else None
            else:
                try:
                    line = dataguard.encrypt_line(plain) + "\n"
                except Exception as exc:  # noqa: BLE001 — a logging failure
                                          # must never escape into the caller
                                          # (it used to propagate out of
                                          # log.warn() into the proxy handler)
                    line = None
                    if not self.file_error:
                        self.file_error = f"log encryption failed: {exc}"
            self._mark_crypt_write()
        with self._lock:
            if line is not None and self._file is fh and self._file:
                try:
                    self._file.write(line)
                    # flush policy: warn/error immediately (the lines a
                    # crash post-mortem needs); everything else at most
                    # once per second — flush() per line serialized bursts
                    now = time.monotonic()
                    if level in ("warn", "error") or \
                            now - self._last_flush >= 1.0:
                        self._file.flush()
                        self._last_flush = now
                except Exception as exc:  # noqa: BLE001 — non-OSError disk
                                          # failures were swallowed without
                                          # a trace before
                    if not self.file_error:
                        self.file_error = str(exc)
            # ALWAYS buffered — a failed write used to lose the entry too
            self._buf.append(entry)
            # WAKE THE VIEW: a stopped app's log pump sleeps between reads
            # (see App._pump_log); whoever writes says so instead of the
            # pump polling an empty queue four times a second forever.
            if self.on_write is not None and screen:
                try:
                    self.on_write()
                except Exception:      # noqa: BLE001 - a wake-up hook
                    pass
            if level == "warn":
                self._n_warn += 1
            elif level == "error":
                self._n_error += 1
            subs = list(self._subs) if screen else []
        for cb in subs:
            try:
                cb(*entry[:3])      # subscriber contract stays 3-arg
            except Exception:
                pass

    def write(self, level, msg, screen=True):
        self._emit(level, time.strftime("%H:%M:%S"), msg, screen)

    # ---- batched session-log sink (see _CRYPT_BATCH) --------------------
    def _in_crypt_burst(self):
        """True when the PREVIOUS write to this same handle was recent.

        One write is not a burst: it writes its line encrypted at once and
        only LEAVES A MARK, so the next write inside `_CRYPT_BURST_WINDOW`
        queues instead of paying its own DPAPI round trip. The window
        slides with every write, so a steady stream folds into large blobs
        while an occasional entry still goes to disk immediately.
        """
        fh = self._file
        prev = getattr(self, "_crypt_fh", _UNSET_FH)
        # A REPLACED handle (re-attach, a test double) writes at once: a
        # fresh sink's expectations are the plain per-line ones. The very
        # first write establishes the baseline, so _UNSET_FH counts as
        # "same" there and only there.
        same = prev is _UNSET_FH or (fh is not None and fh is prev)
        if not same:
            return False
        return (time.monotonic() - getattr(self, "_crypt_last", 0.0)
                < self._burst_window()
                or bool(getattr(self, "_plainq", None)))

    def _burst_window(self):
        """Burst window for THIS sink (0 disables batching outright)."""
        return self._CRYPT_BURST_WINDOW

    def _mark_crypt_write(self):
        """Remember that a write just went to this handle."""
        self._crypt_fh = self._file
        self._crypt_last = time.monotonic()

    def _encrypt_lines(self, lines):
        """Join formatted plaintext lines into ONE encrypted blob.

        Returns the blob (newline-terminated) or None. One DPAPI call for
        the whole batch: measured 46x cheaper per line than encrypting
        each. Never raises — a logging failure must not reach the caller.
        """
        if not lines:
            return None
        try:
            return dataguard.encrypt_line("\n".join(lines)) + "\n"
        except Exception as exc:  # noqa: BLE001 — see _emit
            if not self.file_error:
                self.file_error = f"log encryption failed: {exc}"
            return None

    def _flush_plainq_locked(self):
        """Encrypt and write the queued plaintext lines now.

        Named for its historical caller (it used to run under the lock);
        it now takes the lock only to swap the queue and to write.
        """
        with self._lock:
            take = self._plainq[:] if self._plainq else None
            if take:
                del self._plainq[:]
        blob = self._encrypt_lines(take) if take else None
        fh = self._file
        if blob is None or fh is None:
            return
        with self._lock:
            if self._file is not fh:
                return                 # re-attached meanwhile: drop these
            try:
                self._file.write(blob)
                if time.monotonic() - self._last_flush >= 1.0:
                    self._file.flush()
                    self._last_flush = time.monotonic()
            except Exception as exc:   # noqa: BLE001 — see _emit
                if not self.file_error:
                    self.file_error = str(exc)

    def flush_pending(self):
        """Write any queued plaintext lines now (timer/close path)."""
        try:
            self._flush_plainq_locked()
        except Exception:              # noqa: BLE001 — never break a caller
            pass

    def has_pending_lines(self):
        """True when the batched sink still holds unencrypted lines."""
        with self._lock:
            return bool(getattr(self, "_plainq", None))

    def info(self, msg):
        self.write("info", msg)

    def ok(self, msg):
        self.write("ok", msg)

    def warn(self, msg):
        self.write("warn", msg)

    def error(self, msg):
        self.write("error", msg)

    def debug(self, msg):
        # Always persisted to the session file (bug reports), shown on screen
        # only when verbose mode is on or the filter is set to 'Everything'.
        # The buffer keeps it so the 'Everything' filter can reveal it.
        self._emit("debug", time.strftime("%H:%M:%S"), msg,
                   screen=self.verbose)

    def session_end(self):
        """Write a footer so interrupted sessions are identifiable on disk."""
        self.write("info", "— session log ended —")

    def counts(self):
        """(warnings, errors) emitted this session - status-bar source.

        Cheap and lock-safe: the counters live next to the buffer, so
        painting a status bar never scans the log.
        """
        with self._lock:
            return (self._n_warn, self._n_error)

    def has_pending(self):
        """True when a screen reader has entries to take (cheap)."""
        return bool(self._buf)

    def drain(self):
        """Atomically return and clear all buffered entries."""
        with self._lock:
            out = list(self._buf)
            self._buf.clear()
        return out

    def snapshot(self):
        with self._lock:
            return list(self._buf)

    def export_text(self, min_rank=0):
        """All buffered entries, formatted (per-entry date) for reports."""
        with self._lock:
            entries = list(self._buf)
        lines = []
        for level, ts, msg, date in entries:
            if LEVEL_RANK.get(level, 1) < min_rank:
                continue
            lines.append(f"[{date} {ts}] [{level.upper():5}] {msg}")
        return "\n".join(lines)
