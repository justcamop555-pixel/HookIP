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
})


def _match_tool(basename):
    """True when `basename` (lowercase, no extension) is a known RE
    tool. Suffix-tolerant: 'cheatengine-x86_64-sv' matches the
    'cheatengine-x86_64' entry via prefix."""
    if basename in DEBUG_TOOLS:
        return True
    return any(basename.startswith(t + "-") for t in DEBUG_TOOLS)


def remote_debugger_attached():
    """True when a debugger is attached to THIS process (the kernel
    reports a debug port for our PID). One syscall — safe to call on
    every dashboard tick. Never raises."""
    try:
        present = wintypes.BOOL(False)
        if _kernel32.CheckRemoteDebuggerPresent(
                _kernel32.GetCurrentProcess(), ctypes.byref(present)):
            return bool(present.value)
        return False
    except Exception:              # noqa: BLE001 — never break the tick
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


_tool_cache = None          # (timestamp, [tool basenames])


def debug_tool_processes(max_age=60.0):
    """Basenames of known RE tools currently running, cached ~1 min
    (a full PID sweep costs a few ms — too much for every tick, nothing
    for once a minute). Never raises."""
    global _tool_cache
    now = time.monotonic()
    if _tool_cache is not None and now - _tool_cache[0] < max_age:
        return _tool_cache[1]
    found = []
    try:
        n = 4096
        count = 0    # bound before the loop: an API failure on the FIRST
        # probe broke before the assignment, and the sweep below then
        # relied on the blanket except to mask the NameError
        while True:
            pids = (wintypes.DWORD * n)()
            needed = wintypes.DWORD()
            if not _kernel32.K32EnumProcesses(pids, ctypes.sizeof(pids),
                                              ctypes.byref(needed)):
                break               # API failed — report last known/none
            count = needed.value // ctypes.sizeof(wintypes.DWORD)
            if count < n:           # list fit — stable snapshot
                break
            n *= 2                  # grew between calls — retry bigger
        me = os.getpid()
        for i in range(count):
            pid = pids[i]
            if not pid or pid == me:
                continue
            name = _tool_for_pid(pid)
            if name and _match_tool(name) and name not in found:
                found.append(name)
    except Exception:              # noqa: BLE001 — never break the tick
        pass
    _tool_cache = (now, found)
    return found
