"""Thread-safe in-memory log with GUI subscription and file sink."""
import threading
import time
import os
from collections import deque
from typing import Any

from . import dataguard
from .perf import profile

LEVEL_RANK = {"debug": 0, "info": 1, "ok": 1, "warn": 2, "error": 3}

# SESSION-LOG SINK: every log line is encrypted INDIVIDUALLY before it
# touches disk. DPAPI CryptProtectData is an OS round trip (~0.32 ms here),
# and that is the price of keeping the promise literal: one disk line is
# one DPAPI blob, never a multi-line batch that a reader has to split.
# Encryption runs OUTSIDE the global lock so a burst still overlaps across
# threads instead of serializing every writer behind one file I/O guard.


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
    mode = str(mode or "a")
    # Validate before creating a Win32 handle: an unsupported/binary mode
    # used to fail only after CreateFileW succeeded (or pass encoding to a
    # binary stream). Standard open() mode grammar is accepted.
    if (not mode or mode[0] not in "rwxa"
            or any(ch not in "bt+" for ch in mode[1:])
            or mode.count("+") > 1 or mode.count("b") > 1
            or mode.count("t") > 1 or ("b" in mode and "t" in mode)):
        raise ValueError(f"invalid mode: {mode!r}")

    def _fallback_open():
        if "b" in mode:
            return open(path, mode)
        return open(path, mode, encoding="utf-8")

    if os.name != "nt":
        return _fallback_open()
    import msvcrt
    ctypes, cfw = _create_file_rw()
    k32 = ctypes.windll.kernel32
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    OPEN_ALWAYS = 4
    CREATE_ALWAYS = 2
    CREATE_NEW = 1
    SHARE_ALL = 0x1 | 0x2 | 0x4
    FILE_ATTRIBUTE_NORMAL = 0x80
    readable = "+" in mode or "r" in mode
    writable = any(ch in mode for ch in "wa+x")
    access = (GENERIC_READ if readable else 0) | \
        (GENERIC_WRITE if writable else 0)
    if mode.startswith("r"):
        disposition = OPEN_EXISTING
    elif mode.startswith("x"):
        disposition = CREATE_NEW
    elif mode.startswith("w"):
        disposition = CREATE_ALWAYS
    else:                            # "a" (the session-log append mode)
        disposition = OPEN_ALWAYS
    h = cfw(os.fspath(path), access, SHARE_ALL, None,
            disposition, FILE_ATTRIBUTE_NORMAL, None)
    if not h or h == ctypes.c_void_p(-1).value:
        # the sharing open was REFUSED (an empty/denied ACL is the usual
        # cause - see dataguard.empty_dacl_paths). Say WHICH Win32 error
        # instead of folding it into the CRT's generic EACCES: the app
        # surfaces this string once per session and it is the only clue a
        # user has before the next start repairs the folder.
        err = int(ctypes.get_last_error()) or 0
        try:
            return _fallback_open()
        except OSError as exc:
            if err:
                raise OSError(exc.errno or err,
                              f"{exc.strerror} (shared open refused: "
                              f"Windows error {err})") from exc
            raise
    flags = os.O_BINARY | os.O_NOINHERIT
    if mode.startswith("a"):
        flags |= os.O_WRONLY | os.O_APPEND
    elif mode.startswith("w"):
        flags |= os.O_WRONLY | os.O_TRUNC
    elif mode.startswith("r"):
        flags |= os.O_RDONLY
    else:
        flags |= os.O_WRONLY | os.O_APPEND
    if "+" in mode:
        flags = (flags & ~(os.O_RDONLY | os.O_WRONLY)) | os.O_RDWR
        if mode.startswith("a"):
            # "+" must not clear O_APPEND: a+ writes at EOF, not offset 0.
            flags |= os.O_APPEND
    try:
        fd = msvcrt.open_osfhandle(h, flags)
    except OSError:
        k32.CloseHandle(ctypes.c_void_p(h))
        return _fallback_open()
    try:
        return open(fd, mode) if "b" in mode else open(fd, mode,
                                                       encoding="utf-8")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise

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
        # Retained compatibility hooks: the old batched sink queued
        # plaintext lines here, and the promise is line-by-line, so these
        # stay empty and the flush helpers are no-ops.
        self._plainq: list[str] = []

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
            old, self._file = self._file, None
        if old:
            try:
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
                parent = os.path.dirname(path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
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
            files = [p for pat in ("hookip_*.log", "hookip_*.hlog",
                                   "hookip_*.log.migrating")
                     for p in _glob_mod.glob(os.path.join(log_dir, pat))]
            # A FILE THAT VANISHES BETWEEN glob() AND stat() USED TO ABORT
            # THE WHOLE SWEEP (the OSError escaped the sort key, so no
            # retention ran that session and every file stayed). A missing
            # mtime sorts as 0 = oldest, which is the safe direction for a
            # delete-the-old-ones sweep.
            files = sorted(files, key=_mtime_or_zero, reverse=True)
            for old in files[keep:]:
                try:
                    os.remove(old)
                except OSError:
                    continue     # one locked/vanished file must not stop the rest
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
            # ONE LINE = ONE DPAPI BLOB. Encrypt outside the lock so
            # concurrent handlers still overlap instead of serializing on
            # the file guard; nothing is queued in plaintext and no
            # multi-line blob is ever written.
            try:
                line = dataguard.encrypt_line(plain) + "\n"
            except Exception as exc:  # noqa: BLE001 — a logging failure
                                      # must never escape into the caller
                                      # (it used to propagate out of
                                      # log.warn() into the proxy handler)
                line = None
                if not self.file_error:
                    self.file_error = f"log encryption failed: {exc}"
        hook = None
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
            # WAKE THE VIEW: capture the hook under the lock, CALL it
            # outside the lock so a callback that reads the log or touches
            # Tk cannot deadlock or stall every other writer.
            if self.on_write is not None and screen:
                hook = self.on_write
            if level == "warn":
                self._n_warn += 1
            elif level == "error":
                self._n_error += 1
            subs = list(self._subs) if screen else []
        if hook is not None:
            try:
                hook()
            except Exception:      # noqa: BLE001 - a wake-up hook
                pass
        for cb in subs:
            try:
                cb(*entry[:3])      # subscriber contract stays 3-arg
            except Exception:
                pass

    def write(self, level, msg, screen=True):
        self._emit(level, time.strftime("%H:%M:%S"), msg, screen)

    # ---- compatibility with the old batched-sink callers ---------------
    def flush_pending(self):
        """Every line is written encrypted immediately; nothing to flush."""
        return None

    def has_pending_lines(self):
        """There is never a plaintext line queue holding log history."""
        return False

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
