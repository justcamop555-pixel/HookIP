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
