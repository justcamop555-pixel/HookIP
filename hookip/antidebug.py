"""Anti-tamper watch: debugger attached to THIS process + known
reverse-engineering tool names running on the machine.

Threat: x32dbg/x64dbg-class debuggers attach to HookIP's PID (or a
malware loader injects into it) and dump memory — every at-rest defense
is transparent once key material is visible in memory. User-space code
cannot PREVENT a debugger (the OS grants it full control), but it can
try to SEE it:

- CheckRemoteDebuggerPresent / IsDebuggerPresent / the ProcessDebug*
  queries catch many attached user-mode debuggers, but all of these are
  called in user mode and can be patched or hooked by a stealth debugger.
- A Toolhelp32 process scan compares executable BASENAMES against a
  fixed known-tool list. It sees elevated/protected process names
  without opening them, but a renamed tool, an injected DLL/agent, a
  tool not on the list, or a kernel debugger is NOT detected.

BEHAVIOR (matches app.py — not warn-only for this process):
- A definitive debugger attached to HookIP itself blocks startup, and a
  runtime attach stops the proxy (restoring the user's internet) and
  refuses Start until HookIP is restarted without the debugger, unless
  the explicit developer escape hatch HOOKIP_ALLOW_DEBUG=1 is set.
- A debugger attached to a watchdog child and known RE-tool names are
  ADVISORY only: log warning + throttled tray toast + Diagnostics row.
  They never stop the proxy.

Honest limits: kernel-mode debuggers, renamed/injected/stealth tools,
and same-user malware with both DPAPI halves or memory access are out
of scope; a debugger can always watch the DPAPI calls themselves.
"""
import ctypes
import os
import time
import ctypes.wintypes as wintypes

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

_kernel32.CheckRemoteDebuggerPresent.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
_kernel32.CheckRemoteDebuggerPresent.restype = wintypes.BOOL
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.K32EnumProcesses.argtypes = [
    ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD)]
_kernel32.K32EnumProcesses.restype = wintypes.BOOL
_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL,
                                  wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD)]
_kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PROCESS_QUERY_INFORMATION = 0x0400

# Toolhelp32 process snapshot (names of elevated/protected processes are
# visible here without OpenProcess; PROCESS_QUERY_LIMITED_INFORMATION on an
# elevated tool process would fail silently).
_TH32CS_SNAPPROCESS = 0x2
_INVALID_HANDLE_VALUE = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


_kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_kernel32.Process32FirstW.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
_kernel32.Process32FirstW.restype = wintypes.BOOL
_kernel32.Process32NextW.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
_kernel32.Process32NextW.restype = wintypes.BOOL

# reverse-engineering / debugging toolchain basenames (no .exe, lowercase).
# Deliberately EXCLUDES proxy/MITM tools (Fiddler, HTTP Toolkit, mitmproxy):
# those are legitimate HookIP-adjacent software, not memory inspectors.
DEBUG_TOOLS = frozenset({
    "x32dbg", "x64dbg", "x96dbg", "ollydbg", "ollydbg64", "ollyice",
    "ida", "ida32", "ida64", "idaq", "idaq64", "idaw", "idaw64",
    "idat", "idat64", "dnspy", "dnspy-x86", "dnspy-x64", "dnspyce",
    "dnspyex", "cheatengine", "cheatengine-x86_64", "cheatengine-i386",
    "windbg", "windbgx", "cdb", "ntsd", "scylla", "scyllax64", "scyllax86",
    "scylla_x64", "scylla_x86", "frida", "procdump", "procdump64",
    "dotnet-dump", "py-spy", "msvsmon", "vsjitdebugger", "cheat engine",
    # Process Hacker / System Informer: unlike procexp-class monitors
    # they can READ and WRITE another process's memory and inject
    # DLLs (incl. HookIP's) — the modern 'RE tool parked on the
    # machine'.
    "processhacker", "processhacker2", "systeminformer",
})


# PREFIX TUPLE, NOT A GENERATOR PER CALL: ~400 process names are walked per
# sweep and the per-name `t + "-"` allocation for every DEBUG_TOOLS entry was
# the bulk of the sweep's Python time (measured: 67 741 startswith calls in
# one start-up hold). A tuple argument is one C-level scan, no allocation.
_TOOL_PREFIXES = tuple(t + "-" for t in sorted(DEBUG_TOOLS))


def _match_tool(basename):
    """True when `basename` (extension optional, any case) is a known RE
    tool. Suffix-tolerant: 'cheatengine-x86_64-sv' matches the
    'cheatengine-x86_64' entry via prefix."""
    b = str(basename or "").strip().lower()
    if b.endswith(".exe"):
        b = b[:-4]
    return b in DEBUG_TOOLS or b.startswith(_TOOL_PREFIXES)


# --- newer, LESS-obvious debugger checks ----------------------------------
# A user-mode debugger can hide its process name and even patch the PEB
# BeingDebugged byte. NtQueryInformationProcess for the debug PORT, debug
# OBJECT handle and ProcessDebugFlags sees more than the PEB, but these
# are still user-mode calls into ntdll: a stealth tool can hook/patch
# them, and a kernel debugger can hide outside them. They raise the bar
# for an ordinary user-mode debugger, not an unbypassable boundary.
_ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
_ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
    ctypes.POINTER(ctypes.c_ulong)]
_ntdll.NtQueryInformationProcess.restype = ctypes.c_long
_ntdll.NtSetInformationThread.argtypes = [
    wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong]
_ntdll.NtSetInformationThread.restype = ctypes.c_long
_kernel32.GetCurrentThread.restype = wintypes.HANDLE
_kernel32.IsDebuggerPresent.restype = wintypes.BOOL

_PROCESS_DEBUG_PORT = 7
_PROCESS_DEBUG_OBJECT_HANDLE = 30
_PROCESS_DEBUG_FLAGS = 31
_THREAD_HIDE_FROM_DEBUGGER = 17


def hide_current_thread():
    """Ask the kernel to hide the CALLING thread from debugger events.

    ThreadHideFromDebugger suppresses debug events (breakpoints,
    exceptions) for the calling thread. It does NOT stop a debugger
    attaching to the process, suspending threads, or reading/writing
    process memory, and it only affects threads that call it. Best
    effort, zero admin; returns True on success."""
    try:
        h = _kernel32.GetCurrentThread()
        status = _ntdll.NtSetInformationThread(
            h, _THREAD_HIDE_FROM_DEBUGGER, None, 0)
        return status == 0
    except Exception:       # noqa: BLE001 - optional hardening
        return False


def _nt_query(klass, size):
    buf = ctypes.create_string_buffer(size)
    ret = ctypes.c_ulong(0)
    status = _ntdll.NtQueryInformationProcess(
        _kernel32.GetCurrentProcess(), klass, buf, size,
        ctypes.byref(ret))
    if status != 0:
        return None
    return buf


def definitive_debugger():
    """True when a user-mode debugger is visible to these checks.

    Checks, in order: the remote-debugger port, the debug OBJECT handle,
    the PEB BeingDebugged flag, and ProcessDebugFlags. Any one is enough
    for HookIP's hard block. These calls run in user mode (ntdll/kernel32),
    so a stealth debugger that patches/hooks them can evade detection;
    the process-name scan remains advisory elsewhere."""
    try:
        if _kernel32.IsDebuggerPresent():
            return True
    except Exception:       # noqa: BLE001
        pass
    try:
        present = wintypes.BOOL(0)
        if _kernel32.CheckRemoteDebuggerPresent(
                _kernel32.GetCurrentProcess(), ctypes.byref(present)) \
                and present.value:
            return True
    except Exception:       # noqa: BLE001
        pass
    try:
        # ProcessDebugPort is a ULONG_PTR on x64.
        buf = _nt_query(_PROCESS_DEBUG_PORT, ctypes.sizeof(ctypes.c_size_t))
        if buf is not None and ctypes.c_size_t.from_buffer(buf).value:
            return True
    except Exception:       # noqa: BLE001
        pass
    try:
        buf = _nt_query(_PROCESS_DEBUG_OBJECT_HANDLE,
                        ctypes.sizeof(ctypes.c_size_t))
        if buf is not None and ctypes.c_size_t.from_buffer(buf).value:
            return True
    except Exception:       # noqa: BLE001
        pass
    try:
        # ProcessDebugFlags: 0 means a debugger is attached.
        buf = _nt_query(_PROCESS_DEBUG_FLAGS, ctypes.sizeof(ctypes.c_ulong))
        if buf is not None and ctypes.c_ulong.from_buffer(buf).value == 0:
            return True
    except Exception:       # noqa: BLE001
        pass
    return False


def debug_env_allowed():
    """Explicit developer escape hatch for a deliberate debugging run."""
    return str(os.environ.get("HOOKIP_ALLOW_DEBUG", "")).strip().lower() in (
        "1", "on", "true", "yes")


_attach_query_error = ""


def attach_query_error():
    """Non-fatal reason the last remote-debugger query could not be
    completed ('' when every requested PID was queried successfully)."""
    return _attach_query_error


def remote_debugger_attached(child_pids=(), include_self=True):
    """True when a debugger is attached to THIS process — or to any of
    `child_pids` (the watchdog twins). Each child needs
    PROCESS_QUERY_INFORMATION: CheckRemoteDebuggerPresent FAILS
    (returns 0, ERROR_ACCESS_DENIED) with a QUERY_LIMITED handle even
    while a debugger is attached — measured on Windows 11. A failed API
    call is recorded in attach_query_error() instead of being treated
    as a clean result; never raises."""
    global _attach_query_error
    _attach_query_error = ""
    try:
        me = os.getpid()
        check = ([me] if include_self else []) + [
            pid for pid in child_pids if pid and pid != me]
        for pid in check:
            present = wintypes.BOOL(False)
            if pid == me:
                h = _kernel32.GetCurrentProcess()
                own = True
            else:
                h = _kernel32.OpenProcess(
                    _PROCESS_QUERY_INFORMATION, False, pid)
                own = False
            if not h:
                err = ctypes.get_last_error()
                # 87 = invalid parameter / 1168 = not found: process exited
                if err not in (87, 1168):
                    _attach_query_error = (
                        f"cannot open PID {pid} to check for a debugger "
                        f"(Windows error {err})")
                continue
            try:
                ok = _kernel32.CheckRemoteDebuggerPresent(
                    h, ctypes.byref(present))
                if not ok:
                    err = ctypes.get_last_error()
                    _attach_query_error = (
                        f"CheckRemoteDebuggerPresent failed for PID {pid} "
                        f"(Windows error {err})")
                elif present.value:
                    return True
            finally:
                if not own:
                    _kernel32.CloseHandle(h)
        return False
    except Exception as exc: # noqa: BLE001 — never break the tick
        _attach_query_error = f"{type(exc).__name__}: {exc}"
        return False


# ONE REUSED NAME BUFFER FOR THE WHOLE WALK. _tool_for_pid is called once
# per PID (a few hundred) every sweep, and each call built a fresh 2 KiB
# ctypes unicode buffer - allocation churn on the UI thread (the slices run
# from after() callbacks) for a string that is copied out immediately.
_PATH_BUF = None


def _path_buf():
    """The shared QueryFullProcessImageNameW buffer (2 KiB, built once)."""
    global _PATH_BUF
    if _PATH_BUF is None:
        _PATH_BUF = ctypes.create_unicode_buffer(1024)
    return _PATH_BUF


def _tool_for_pid(pid):
    """Executable basename (lowercase, no extension) for a PID, or None
    when the process is inaccessible/system/short-lived."""
    h = _kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION,
                              False, pid)
    if not h:
        return None
    try:
        size = wintypes.DWORD(1024)
        buf = _path_buf()
        buf.value = ""      # the shared buffer must not leak the last name
        if _kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return os.path.splitext(os.path.basename(buf.value))[0].lower()
        return None
    finally:
        _kernel32.CloseHandle(h)


_sweep_failed = False # last sweep could NOT enumerate PIDs — the
                      # cached list (possibly []) is stale, not a clean
                      # verdict

def sweep_failed():
    """True when the last process sweep could not enumerate PIDs (the
    API failed), so the reported tool list is STALE — diagnostics must
    say so instead of showing a green 'no RE tools' that was never
    established. Never raises."""
    return bool(_sweep_failed)

_tool_cache = None          # (started monotonic, [tool basenames])
_pid_snapshot = None        # kept for compatibility (old K32EnumProcesses path)
_scan = None                # the running slice scan (None when idle)
_SCAN_SLICE = 64            # Toolhelp entries per slice: well inside a frame
_last_scan_error = ""


def _enum_pids():
    """Every other live PID right now (0.3 ms for ~400 processes)."""
    n = 4096
    while True:
        buf = (wintypes.DWORD * n)()
        needed = wintypes.DWORD()
        if not _kernel32.K32EnumProcesses(buf, ctypes.sizeof(buf),
                                          ctypes.byref(needed)):
            return None
        count = needed.value // ctypes.sizeof(wintypes.DWORD)
        if count < n:                       # the list fit: stable snapshot
            break
        n *= 2                              # it grew between calls
    me = os.getpid()
    return [int(buf[k]) for k in range(count) if buf[k] and buf[k] != me]


def _scan_tools():
    """The tools found so far by the running slice scan."""
    if _scan is None:
        return []
    return list(_scan["found"])


def scan_pending():
    """True while a slice scan is still walking the process table."""
    return bool(_scan is not None and not _scan.get("done", False))


def scan_generation():
    """Monotonic start stamp of the completed cached scan, or None."""
    return _tool_cache[0] if _tool_cache is not None else None


def last_scan_error():
    """Why the last snapshot/scan failed, or ''."""
    return _last_scan_error


def _close_scan_handle(sc):
    h = sc.get("snap") if sc else None
    if h:
        try:
            _kernel32.CloseHandle(h)
        except Exception:      # noqa: BLE001 - best-effort close
            pass
        sc["snap"] = None


def _scan_slice(schedule=True):
    """Walk one slice of the Toolhelp snapshot, then re-arm itself.

    Uses CreateToolhelp32Snapshot/Process32NextW, NOT OpenProcess per PID:
    an elevated or protected RE tool can refuse OpenProcess from a
    standard-user HookIP, but its image name is still in the snapshot
    (measured: 157/369 processes refused OpenProcess, all 371 named by
    Toolhelp). The snapshot is consumed in 64-entry slices so the UI
    thread never pays the full ~8 ms walk in one frame."""
    global _scan
    sc = _scan
    if sc is None:
        return
    try:
        entry = sc["entry"]
        snap = sc["snap"]
        processed = 0
        finished = False
        while processed < _SCAN_SLICE:
            if not sc["has_entry"]:
                if not _kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    err = ctypes.get_last_error()
                    # ERROR_NO_MORE_FILES == 18 is the normal end
                    if err not in (0, 18):
                        sc["error"] = (
                            f"Process32NextW failed (Windows error {err})")
                    finished = True
                    break
                sc["has_entry"] = True
            sc["has_entry"] = False
            processed += 1
            pid = int(entry.th32ProcessID)
            if pid == os.getpid():
                continue
            base = os.path.splitext(
                os.path.basename(str(entry.szExeFile or "")))[0].lower()
            if base and _match_tool(base) and base not in sc["found"]:
                sc["found"].append(base)
        if not finished:
            if schedule:
                try:
                    sc["after"] = _kernel32_after(45, _scan_slice)
                    return
                except Exception:  # noqa: BLE001 - no tk: finish next
                    pass
            return
        _finish_scan(sc)
    except Exception as exc:   # noqa: BLE001 - never break the UI/tick
        sc["error"] = f"{type(exc).__name__}: {exc}"
        _finish_scan(sc)


def _finish_scan(sc=None):
    global _scan, _tool_cache, _sweep_failed, _last_scan_error
    if sc is None:
        sc = _scan
    if sc is None:
        return
    _close_scan_handle(sc)
    if sc.get("error"):
        _sweep_failed = True
        _last_scan_error = str(sc.get("error") or "process scan failed")
        # keep the previous good list (if any): it is stale, not a clean []
    else:
        _tool_cache = (sc["started"], list(sc["found"]))
        _sweep_failed = False
        _last_scan_error = ""
    sc["done"] = True
    if sc is _scan:
        _scan = None


def _drain_scan():
    """Finish the running scan synchronously (diagnostics/headless use)."""
    while _scan is not None:
        _scan_slice(schedule=False)


def _start_scan(now):
    global _scan, _last_scan_error
    snap = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or int(snap) == int(_INVALID_HANDLE_VALUE):
        _last_scan_error = ("CreateToolhelp32Snapshot failed "
                            f"(Windows error {ctypes.get_last_error()})")
        return False
    entry = _PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    if not _kernel32.Process32FirstW(snap, ctypes.byref(entry)):
        err = ctypes.get_last_error()
        _last_scan_error = f"Process32FirstW failed (Windows error {err})"
        try:
            _kernel32.CloseHandle(snap)
        except Exception:      # noqa: BLE001
            pass
        return False
    _last_scan_error = ""
    _scan = {"started": now, "snap": snap, "entry": entry,
             "has_entry": True, "found": [], "done": False,
             "after": None, "error": ""}
    return True


def _kernel32_after(delay, func):
    """Schedule `func` on the tk event loop if there is one."""
    import tkinter as _tk
    root = getattr(_tk, "_default_root", None)
    if root is None:
        raise RuntimeError("no tk root")
    return root.after(delay, func)


def debug_tool_processes(max_age=60.0, finish=False):
    """Basenames of known RE tools currently running. Never raises.

    Uses a Toolhelp32 snapshot (image names of elevated/protected
    processes included) consumed in 64-entry slices from tk after()
    callbacks, so the UI thread never pays the full ~8 ms walk at once.
    A diagnostics report passes finish=True (and max_age=0.0 for a fresh
    answer): it drains/does the walk synchronously and gets a COMPLETE
    result instead of the partial list of an in-progress scan.

    Honesty: a snapshot/walk failure keeps the previous list (if any)
    and sets sweep_failed() + last_scan_error(); scan_pending() tells
    callers whether the cached list is still being built."""
    global _sweep_failed, _last_scan_error
    now = time.monotonic()
    if _tool_cache is not None and now - _tool_cache[0] < max_age:
        return list(_tool_cache[1])
    if finish:
        if _scan is not None:
            _drain_scan()
        if _tool_cache is not None and now - _tool_cache[0] < max_age:
            return list(_tool_cache[1])
        if _scan is None:
            try:
                started = _start_scan(now)
            except Exception as exc:   # noqa: BLE001 - report as failed
                started = False
                _last_scan_error = f"{type(exc).__name__}: {exc}"
            if not started:
                _sweep_failed = True
                return list(_tool_cache[1]) if _tool_cache is not None else []
            _drain_scan()
        return (list(_tool_cache[1]) if _tool_cache is not None
                else _scan_tools())
    if _scan is not None and not _scan["done"]:
        return _scan_tools()
    try:
        started = _start_scan(now)
    except Exception as exc:       # noqa: BLE001 - report as failed
        started = False
        _last_scan_error = f"{type(exc).__name__}: {exc}"
    if not started:
        _sweep_failed = True
        return list(_tool_cache[1]) if _tool_cache is not None else []
    try:
        if _scan is not None:
            _scan["after"] = _kernel32_after(45, _scan_slice)
    except Exception:              # noqa: BLE001 - headless: finish now
        _drain_scan()
    return _scan_tools()
