"""Anti-tamper watch: debugger attached to THIS process + known
reverse-engineering tool processes running on the machine.

Threat: x32dbg/x64dbg-class debuggers attach to HookIP's PID (or a
malware loader injects into it) and dump memory — every at-rest defense
is transparent once key material is visible in memory. User-space code
cannot PREVENT a debugger (the OS grants it full control), but it can
SEE it:

- CheckRemoteDebuggerPresent catches attached user-mode debuggers
  (x64dbg, WinDbg, Visual Studio) through the kernel debug port — not
  the PEB BeingDebugged flag, which is trivially patched.
- A process scan spots the RE toolchain even when it is attached to a
  DIFFERENT process or merely parked, ready to attach.

Honest limits: kernel-mode debuggers are out of scope, a stealth
injector that hides from both checks is antivirus territory, and a
debugger can always watch the DPAPI calls themselves.

Detection is WARN-ONLY: HookIP never changes its behavior on suspicion
(that would turn every false positive into a self-denial-of-service) —
it raises the alarm loudly in the log, the tray toast and Diagnostics
instead. Deliberately NOT a "kill switch": a researcher poking at their
own instance should get a clear warning, not a broken app.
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

# reverse-engineering / debugging toolchain basenames (no .exe, lowercase).
# Deliberately EXCLUDES proxy/MITM tools (Fiddler, HTTP Toolkit, mitmproxy):
# those are legitimate HookIP-adjacent software, not memory inspectors.
DEBUG_TOOLS = frozenset({
    "x32dbg", "x64dbg", "x96dbg", "ollydbg", "ollydbg64", "ollyice",
    "ida", "ida32", "ida64", "idaq", "idaq64", "idaw", "idaw64",
    "idat", "idat64", "dnspy", "dnspy-x86", "dnspy-x64", "dnspyce",
    "dnspyex", "cheatengine", "cheatengine-x86_64", "cheatengine-i386",
    "windbg", "windbgx", "cdb", "ntsd", "scylla", "scyllax64", "scyllax86",
    # Process Hacker / System Informer: unlike procexp-class monitors
    # they can READ and WRITE another process's memory and inject
    # DLLs (incl. HookIP's) — the modern 'RE tool parked on the
    # machine'.
    "processhacker", "processhacker2", "systeminformer",
})


def _match_tool(basename):
    """True when `basename` (lowercase, no extension) is a known RE
    tool. Suffix-tolerant: 'cheatengine-x86_64-sv' matches the
    'cheatengine-x86_64' entry via prefix."""
    if basename in DEBUG_TOOLS:
        return True
    return any(basename.startswith(t + "-") for t in DEBUG_TOOLS)


# --- newer, LESS-obvious debugger checks ----------------------------------
# A user-mode debugger can hide its process name and even patch the PEB
# BeingDebugged byte. The kernel debug OBJECT and debug PORT are not
# patchable from the debugged process, so these are the checks a stealth
# debugger has to defeat at the kernel boundary.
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
    """Ask the kernel to hide the CALLING thread from debuggers.

    ThreadHideFromDebugger stops the debugger from receiving events for
    this thread (breakpoints, exceptions). It is not a full anti-debug
    (a debugger attached before the call still owns the process), but it
    blocks the ordinary attach-and-break workflow for every thread that
    applies it. Zero admin, best effort; returns True on success."""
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
    """True only on a KERNEL-visible debugger (not a process-name guess).

    Checks, in order: the remote-debugger port, the debug OBJECT handle,
    the PEB BeingDebugged flag, and ProcessDebugFlags. Any one is enough
    evidence for a hard block; the process-name scan remains advisory
    (and two-scan debounced) elsewhere."""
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


def remote_debugger_attached(child_pids=()):
    """True when a debugger is attached to THIS process — or to any of
    `child_pids` (the watchdog twins). WEAK SPOT FIXED: only HookIP's
    own PID was checked, so attaching a debugger to a watchdog child
    (kill crash protection / wipe the backup silently) raised no
    anti-tamper signal at all. Each child is one extra syscall with a
    limited-rights handle; never raises."""
    try:
        me = os.getpid()
        for pid in (me, *(pid for pid in child_pids if pid and pid != me)):
            present = wintypes.BOOL(False)
            if pid == me:
                h = _kernel32.GetCurrentProcess()
                own = True
            else:
                h = _kernel32.OpenProcess(
                    _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                own = False
            if not h:
                continue # child died / inaccessible: no signal either way
            try:
                if _kernel32.CheckRemoteDebuggerPresent(
                        h, ctypes.byref(present)) and present.value:
                    return True
            finally:
                if not own:
                    _kernel32.CloseHandle(h)
        return False
    except Exception: # noqa: BLE001 — never break the tick
        return False


def _tool_for_pid(pid):
    """Executable basename (lowercase, no extension) for a PID, or None
    when the process is inaccessible/system/short-lived."""
    h = _kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION,
                              False, pid)
    if not h:
        return None
    try:
        size = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(1024)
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

_tool_cache = None          # (timestamp, [tool basenames])


def debug_tool_processes(max_age=60.0):
    """Basenames of known RE tools currently running, cached ~1 min
    (a full PID sweep costs a few ms — too much for every tick, nothing
    for once a minute). Never raises.

    BUGFIX: an EnumProcesses API failure used to CACHE an empty list
    for the full 60 s — a transient failure reported a green 'no RE
    tools' verdict that was never established. Now the failure keeps
    the previous list (if any) and sets _sweep_failed so diagnostics
    can honestly mark the answer stale."""
    global _tool_cache, _sweep_failed
    now = time.monotonic()
    if _tool_cache is not None and now - _tool_cache[0] < max_age:
        return _tool_cache[1]
    found = []
    api_ok = False
    count = 0
    try:
        n = 4096
        while True:
            pids = (wintypes.DWORD * n)()
            needed = wintypes.DWORD()
            if not _kernel32.K32EnumProcesses(pids, ctypes.sizeof(pids),
                                              ctypes.byref(needed)):
                break # API failed — sweep_failed() reports the staleness
            count = needed.value // ctypes.sizeof(wintypes.DWORD)
            if count < n: # list fit — stable snapshot
                api_ok = True
                break
            n *= 2 # grew between calls — retry bigger
        me = os.getpid()
        for i in range(count):
            pid = pids[i]
            if not pid or pid == me:
                continue
            name = _tool_for_pid(pid)
            if name and _match_tool(name) and name not in found:
                found.append(name)
    except Exception: # noqa: BLE001 — never break the tick
        pass
    if api_ok:
        _sweep_failed = False
        _tool_cache = (now, found)
        return found
    # the sweep itself broke: keep the LAST GOOD list for the caller
    # (stale is better than a lying []) and flag it
    _sweep_failed = True
    if _tool_cache is not None:
        return _tool_cache[1]
    return []
