"""Optional C++ accelerator for the TLS ClientHello parser.

The DLL is built by packaging/build_native.bat and shipped next to the
Python code (or in PyInstaller's _MEIPASS/assets). When it is missing or
rejects a record, tlsfrag falls back to the pure-Python parser, so source
runs and unsupported machines keep working.
"""
from __future__ import annotations

import ctypes
import re
import os
import struct
import sys
import threading

# THE SHARED RULES live in hotpath: the no-whole-hostname check and the
# Python 'smart' planner. hotpath imports NOTHING from this package at
# module level (it reaches the bridge lazily, inside a function), so this
# import cannot cycle - and it means the rule is written down ONCE
# instead of once per native entry point.
from . import hotpath

_UINT32_MAX = 0xFFFFFFFF
# The cost-first planner's own baseline capacity (see plan_under_load): the
# cheap plan is coarse ~1400-byte pieces, so a record this size is served.
_LOAD_PLAN_CAP = 8


def _load_plan_capacity(nbytes):
    """How many piece slots the cost-first planner must be granted.

    The plan is ONE cut hostname piece plus ~1400-byte pieces through the
    record plus a trailing piece. A fixed 8 slots made the helper refuse
    (capacity is a hard refusal in C++, never a truncation) exactly for the
    record sizes this cheap path exists for - measured: an 80-byte first
    flight on the DEFAULT path (tlsfrag.fragment, smart) answered "no
    plan" and quietly kept the 8-piece scatter. Derived from the record,
    never guessed; the C++ suite asserts the refusal side.
    """
    return max(_LOAD_PLAN_CAP, min(-(-(nbytes + 1) // 1400) + 2,
                                   nbytes + 2))


class _Info(ctypes.Structure):
    _fields_ = [("total", ctypes.c_uint32),
                ("sni_start", ctypes.c_uint32),
                ("sni_end", ctypes.c_uint32),
                ("has_sni", ctypes.c_int32)]


_dll = None
_loaded = False
_load_error = ""
_last_reason = ""
_path = ""
_load_lock = threading.Lock()


def _candidates():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    out = []
    try:
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    except OSError:
        exe_dir = ""
    if getattr(sys, "frozen", False):
        # PORTABLE: the DLL beside the real EXE (assets\ or the exe
        # folder) is checked FIRST so a copied folder carries its own
        # parser instead of a neighbour's.
        if exe_dir:
            out.append(os.path.join(exe_dir, "HookIPNative.dll"))
            out.append(os.path.join(exe_dir, "assets", "HookIPNative.dll"))
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass:
            out.append(os.path.join(meipass, "assets", "HookIPNative.dll"))
            out.append(os.path.join(meipass, "HookIPNative.dll"))
    out.append(os.path.join(root, "native", "build", "HookIPNative.dll"))
    out.append(os.path.join(root, "assets", "HookIPNative.dll"))
    if not getattr(sys, "frozen", False) and exe_dir:
        # source runs: python.exe is NOT the app folder; only a last-ditch
        # portable lookup, never before the repository's own build.
        out.append(os.path.join(exe_dir, "HookIPNative.dll"))
        out.append(os.path.join(exe_dir, "assets", "HookIPNative.dll"))
    return out


def _load():
    global _dll, _loaded, _load_error, _path
    # THE CHOKE POINT: a refused helper must be invisible to EVERY caller
    # (parse, plan, split_copy, set_load, spring). Checking only in
    # available() left a self-test failure still answering real lookups.
    if _REFUSED:
        return None
    if _loaded:
        return _dll
    # Escape hatch for a field parser problem: HOOKIP_NATIVE=0 forces the
    # proven pure-Python path without editing settings or removing the DLL.
    if str(os.environ.get("HOOKIP_NATIVE", "")).strip().lower() in (
            "0", "off", "false", "no", "disabled"):
        _loaded = True
        _load_error = "disabled by HOOKIP_NATIVE"
        return None
    # Concurrent proxy handlers may parse their first hello at the same
    # time. Load once; the old unlocked flag let another thread see
    # _loaded=True with _dll still None and silently use Python forever
    # for that connection (correct, but needless and easy to avoid).
    with _load_lock:
        if _loaded:
            return _dll
        _loaded = True
        for path in _candidates():
            if not path or not os.path.isfile(path):
                continue
            try:
                dll = ctypes.CDLL(path)
                dll.hookip_native_abi.restype = ctypes.c_uint32
                if int(dll.hookip_native_abi()) != 1:
                    _load_error = "ABI mismatch"
                    continue
                fn = dll.hookip_parse_client_hello
                fn.argtypes = [ctypes.c_char_p,
                               ctypes.c_uint32, ctypes.c_int,
                               ctypes.POINTER(_Info)]
                fn.restype = ctypes.c_int
                frag = getattr(dll, "hookip_fragment_chunk", None)
                if frag is not None:
                    frag.argtypes = [ctypes.c_char_p,
                                     ctypes.c_uint32, ctypes.c_uint32,
                                     ctypes.POINTER(ctypes.c_uint32),
                                     ctypes.POINTER(ctypes.c_uint32),
                                     ctypes.c_uint32]
                    frag.restype = ctypes.c_int
                plan = getattr(dll, "hookip_plan", None)
                if plan is not None:
                    plan.argtypes = [ctypes.c_uint32,
                                     ctypes.c_char_p,
                                     ctypes.c_uint32, ctypes.c_int,
                                     ctypes.c_uint32,
                                     ctypes.POINTER(_Info),
                                     ctypes.POINTER(ctypes.c_uint32),
                                     ctypes.POINTER(ctypes.c_uint32),
                                     ctypes.c_uint32]
                    plan.restype = ctypes.c_int
                setload = getattr(dll, "hookip_set_load", None)
                if setload is not None:
                    setload.argtypes = [ctypes.c_int]
                    setload.restype = ctypes.c_int
                getload = getattr(dll, "hookip_load_level", None)
                if getload is not None:
                    getload.restype = ctypes.c_int
                split_copy = getattr(dll, "hookip_split_copy", None)
                if split_copy is not None:
                    split_copy.argtypes = [
                        ctypes.c_char_p, ctypes.c_uint32,
                        ctypes.POINTER(ctypes.c_uint32),
                        ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32,
                        ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint32,
                        ctypes.POINTER(ctypes.c_uint32),
                        ctypes.POINTER(ctypes.c_uint32)]
                    split_copy.restype = ctypes.c_uint32
                plan_load = getattr(dll, "hookip_plan_load", None)
                if plan_load is not None:
                    plan_load.argtypes = [ctypes.c_char_p,
                                           ctypes.c_uint32, ctypes.c_uint32,
                                           ctypes.POINTER(ctypes.c_uint32),
                                           ctypes.POINTER(ctypes.c_uint32),
                                           ctypes.c_uint32]
                    plan_load.restype = ctypes.c_int
                plan_strategy = getattr(dll, "hookip_plan_strategy", None)
                if plan_strategy is not None:
                    plan_strategy.argtypes = [
                        ctypes.c_uint32,
                        ctypes.c_char_p, ctypes.c_uint32,
                        ctypes.c_int, ctypes.c_uint32,
                        ctypes.POINTER(_Info),
                        ctypes.POINTER(ctypes.c_uint32),
                        ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
                    plan_strategy.restype = ctypes.c_int
                spring = getattr(dll, "hookip_spring01", None)
                if spring is not None:
                    spring.argtypes = [ctypes.c_double]
                    spring.restype = ctypes.c_double
                selftest = getattr(dll, "hookip_selftest", None)
                if selftest is not None:
                    selftest.argtypes = []
                    selftest.restype = ctypes.c_int
                _dll = dll
                _path = path
                return _dll
            except Exception as exc:  # noqa: BLE001 - optional native path
                _load_error = f"{type(exc).__name__}: {exc}"
    return None


# HOW OFTEN EACH FALLBACK HAPPENS, by reason. Without this the only signal
# was a Python path silently doing the work, so "the helper is fine" and
# "every connection fell back" looked identical from the outside.
_FALLBACKS: dict = {}
_FALLBACK_LOCK = threading.Lock()


# THE FALLBACK VOCABULARY: every kind the counters can hold, written down
# ONCE. It used to live only inside _kind(), which NOTHING called - every
# call site handed _note_fallback() a hand-written string, and a kind that
# was not in the vocabulary ("no plan", "too fragmented", "declined") had
# nowhere to go. _kind() now normalises every kind through this set, so a
# call site cannot invent a bucket and the Diagnostics row always reads
# the same.
_FALLBACK_KINDS = frozenset({
    "retired",              # the helper was refused for this session
    "disabled",             # HOOKIP_NATIVE=0
    "unavailable",          # no DLL, or no such entry point
    "empty input",          # nothing to parse
    "empty sni",            # a hello with an empty hostname
    "no sni",               # a hello without a hostname
    "no plan",              # parsed, but the helper declined to plan
    "rejected",             # the helper said "not mine"
    "invalid native answer",   # a plan that is not lossless, or hides nothing
    "call raised",          # the call itself blew up
    "too fragmented",       # a usable plan with more pieces than allowed
    "declined",             # no plan for this record
    "other",                # anything unmapped
})


def _note_fallback(kind):
    """Count one fallback under a coarse kind (see fallback_report).

    The kind is normalised through _kind(), so the counters only ever
    hold names from _FALLBACK_KINDS: a call site cannot silently invent
    a bucket, and two call sites that mean the same thing land in the
    same one."""
    k = _kind(kind)
    if not k:
        return
    with _FALLBACK_LOCK:
        _FALLBACKS[k] = _FALLBACKS.get(k, 0) + 1


def _kind(reason):
    """Map a reason (or an already-chosen kind) onto ONE coarse kind.

    Order matters: 'native helper retired: <why>' must read as a retirement,
    and 'native rejected the record' as a normal rejection, not a fault.

    A name that is already a kind is returned unchanged - that is what
    makes this the normaliser for _note_fallback()."""
    r = str(reason or "").lower()
    if not r:
        return ""
    if r in _FALLBACK_KINDS:
        return r
    if r.startswith("native helper retired"):
        return "retired"
    if "disabled by" in r:
        return "disabled"
    if "unavailable" in r:
        return "unavailable"
    if "empty input" in r:
        return "empty input"
    if "empty sni" in r:
        return "empty sni"
    if "no sni" in r:
        return "no sni"
    if "rejected" in r:
        return "rejected"
    if "invalid" in r or "not lossless" in r or "whole-sni" in r:
        return "invalid native answer"
    if "raised" in r:
        return "call raised"
    return "other"


def fallback_report():
    """{kind: count} - why the Python path ran, and how often."""
    with _FALLBACK_LOCK:
        return dict(sorted(_FALLBACKS.items(), key=lambda kv: -kv[1]))


def reset_fallback_counters():
    """Test hook: forget the fallback counters."""
    with _FALLBACK_LOCK:
        _FALLBACKS.clear()


def available():
    if _REFUSED:
        return False
    return _load() is not None


def path():
    _load()
    return _path


def load_error():
    _load()
    return _load_error


def last_reason():
    """Why the most recent native helper call fell back (for diagnostics)."""
    return _last_reason


# ---- STARTUP VERIFICATION -------------------------------------------
# The app runs selfcheck() ONCE before the first connection so a broken or
# missing DLL is a named, actionable message instead of a silent
# "everything is slow" (every ClientHello then pays the Python path and
# the user has no idea why).
# A DLL that loaded but FAILED its own self-test (damaged, AV-modified,
# or another project exposing the same ABI) must stop being used. The
# warning used to say "HookIP keeps working on the Python parser" while
# the loader kept handing the broken DLL to every connection.
_REFUSED = ""          # reason the helper must not be used ("" = fine)
_LOAD_LEVEL = 0           # last CPU/RAM verdict mirrored into the DLL


def refuse(reason):
    """Stop using the native helper for the rest of this session."""
    global _REFUSED, _LOAD_LEVEL
    if _REFUSED:
        return              # keep the FIRST cause, never a cascade
    _REFUSED = str(reason or "refused")
    _LOAD_LEVEL = 0         # the mirror must not outlive the helper


def refused_reason():
    return _REFUSED


def reset_refusal():
    """Test hook: forget a refusal (the app never calls this)."""
    global _REFUSED, _FAULTS, _LOAD_LEVEL
    _REFUSED = ""
    _FAULTS = 0
    # the mirror must not outlive the helper it described
    _LOAD_LEVEL = 0


# RUNTIME FALLBACK BREAKER: a DLL that loads and passes its self-test can
# still misbehave LATER (an antivirus shim, a saved-state corruption, a
# hook that mangles one argument). Every such call already falls back to
# Python for that connection - but nothing retired the helper, so the next
# connection paid the same broken native call again, forever, with no log
# line. Three consecutive HARD faults (a raise, or data that cannot come
# from a real ClientHello) and the helper is retired for the session:
# available() turns False, every caller's cheap gate switches to Python.
# A normal rejection (no SNI, truncated record, empty input) is NOT a
# fault - that is the DLL correctly saying "not mine".
_FAULTS = 0
_FAULT_LIMIT = 3
_FAULT_LOCK = threading.Lock()   # every proxy worker can report a fault


def faults():
    """How many consecutive hard faults the helper has produced."""
    return _FAULTS


# C0 controls, the space-or-below range, DEL and C1 controls: the bytes
# that would break a log line or a host field. Everything else - every
# non-ASCII letter - is a legitimate name.
_INVISIBLE = re.compile("[\x00-\x20\x7f-\x9f]")



def _decode_sni_host(raw):
    """The ClientHello host_name as a displayable, comparable string.

    UTF-8 FIRST, ASCII ONLY AS A FALLBACK: an IDN label arrives as raw
    UTF-8 (b"b\xc3\xbccher.de"). Decoding it as ASCII with "replace"
    produced U+FFFD, and the printable-only guard then blanked the
    WHOLE host - a perfectly displayable name was reported as none.

    The guard exists to keep control characters and newlines out of a
    log line and a host field, so it rejects INVISIBLE bytes (C0
    controls, DEL, C1 controls), not non-ASCII letters. The offsets
    stay valid either way: fragmentation never depends on this.
    """
    if not raw:
        return ""
    try:
        host = raw.decode("utf-8").lower()
    except UnicodeDecodeError:
        host = raw.decode("ascii", "replace").lower()
    if len(host) > 253 or _INVISIBLE.search(host):
        return ""
    return host



def _ok():
    global _FAULTS
    with _FAULT_LOCK:
        _FAULTS = 0


def _fault(reason):
    """Record a native misbehaviour; retire the helper on repeats."""
    global _FAULTS, _last_reason
    with _FAULT_LOCK:
        _FAULTS += 1
        n = _FAULTS
        _last_reason = str(reason)
    if n >= _FAULT_LIMIT:
        refuse(f"{reason} ({n} in a row)")


_DLL_REQUIRED = ("hookip_native_abi", "hookip_parse_client_hello")
_DLL_OPTIONAL = ("hookip_fragment_chunk", "hookip_plan", "hookip_split_copy",
                 "hookip_plan_load", "hookip_set_load", "hookip_load_level",
                 "hookip_spring01", "hookip_plan_strategy")
_DLL_MIN_BYTES = 8 * 1024

# THE C++/PYTHON CONTRACT, in one table: every exported helper the DLL
# offers has exactly ONE Python wrapper here. api_report() proves both
# directions still agree - a C++ function added without a wrapper is dead
# code nobody calls, and a wrapper expected by Python that the DLL no
# longer exports is a broken build.
_API_MAP = {
    "hookip_native_abi": "selfcheck",
    "hookip_parse_client_hello": "parse_client_hello",
    "hookip_plan": "plan_smart",
    "hookip_plan_strategy": "plan_any_strategy",
    "hookip_fragment_chunk": "fragment_chunk",
    "hookip_split_copy": "split_copy",
    "hookip_set_load": "set_load",
    "hookip_load_level": "load_level",
    "hookip_plan_load": "plan_under_load",
    "hookip_spring01": "spring01",
    "hookip_selftest": "selfcheck",
}

# WHICH WRAPPERS THE RUNNING APP ACTUALLY REACHES. A wrapper existing is
# not the same as it being used: split_copy() was correct, tested, and
# called by nothing on the connection path, so the app had a zero-copy
# splitter that never copied anything while api_report() called it wired.
# These are the wrappers with a live caller (tlsfrag.fragment/_cost_first,
# the app's resource tick, the launch animation); everything else in the
# table above exists for the native self-test and the C++ test binary.
# test_native_fallback.py proves the live set matches the call graph, so a
# wrapper that loses its caller is reported instead of silently rotting.
_LIVE_WRAPPERS = frozenset({"selfcheck", "plan_any_strategy",
                            "plan_under_load", "load_level", "set_load",
                            "spring01"})


def api_report():
    """Parity report between the C++ exports and this bridge.

    Returns {"present", "missing", "unwrapped", "unreached", "dll"}:
      present    mapped symbols the DLL really exports
      missing    wrappers Python expects that the DLL does NOT export
                 (a version mismatch - the caller falls back, but it is a
                 real build problem worth naming)
      unwrapped  symbols the DLL exports that NO wrapper maps to: a C++
                 function nothing calls (dead code, or a forgotten binding)
      unreached  wrappers that HAVE no caller in the running app (the C++
                 side may be tested and correct and still never run)
      heuristic  True when the export list came from the DLL BYTES instead
                 of ctypes, i.e. when `missing` and `unwrapped` cannot be
                 trusted (see below)

    THE EXPORT LIST IS ASKED OF ctypes FIRST. The byte scan is only the
    fallback for a DLL that loaded yet cannot be asked: the export table
    stores the names as ASCII, but so does ordinary code, and a string
    literal mentioning "hookip_..." therefore looked like an export. That
    is exactly what happened - a healthy DLL reported all 11 symbols
    "present" including one export and one literal that no wrapper maps,
    while `unwrapped` stayed empty because `present` and `unwrapped` were
    both derived from the same untrustworthy set. `_LIVE_WRAPPERS` proves
    it from the other side: an export listed as present that no wrapper
    can actually reach is the contradiction this report exists to catch,
    so it is now flagged instead of being reported as a healthy parity."""
    global _last_reason
    dll = _load()
    found = set()
    path = _path
    heuristic = False
    if dll is not None:
        found, reliable = _exported_symbols(dll)
        # `heuristic` means "this list is a BYTE SCAN", not "the DLL had no
        # exports". Setting it from the call's SUCCESS flag made a healthy
        # DLL report as a guess on its first use, and only then (the later
        # calls bypassed the reassignment) - which is why the same DLL read
        # as trustworthy on the second call.
        heuristic = not reliable
    elif path:
        # THE LOADER REJECTED EVERY CANDIDATE, so the bridge has no helper
        # to talk about. Scanning the file anyway would list the names it
        # happens to CONTAIN as if they were exports - the report then calls
        # a stale/foreign DLL "fine" and contradicts itself (every wrapper
        # present, yet the proxy runs in Python). There is no honest way to
        # name this DLL's exports without loading it, so say exactly that.
        _last_reason = _last_reason or "native helper could not be loaded"
        return {"present": [], "missing": sorted(_API_MAP),
                "unwrapped": [], "unreached": [], "heuristic": False,
                "dll": ""}
    if not found and dll is not None and path and os.path.isfile(path):
        # the DLL loaded but refused to name its exports: fall back to the
        # byte scan, and SAY that the verdict is only a heuristic.
        heuristic = True
        try:
            with open(path, "rb") as fh:
                blob = fh.read()
            import re
            for m in re.finditer(rb"hookip_[a-z0-9_]+", blob):
                found.add(m.group(0).decode("ascii"))
        except OSError:
            _last_reason = "could not read the DLL for the API report"
    present = sorted(s for s in _API_MAP if s in found)
    missing = sorted(s for s in _API_MAP if s not in found)
    unwrapped = sorted(s for s in found if s not in _API_MAP)
    unreached = sorted({w for w in _API_MAP.values()
                        if w not in _LIVE_WRAPPERS})
    return {"present": present, "missing": missing,
            "unwrapped": unwrapped, "unreached": unreached,
            "heuristic": heuristic,
            "dll": path if dll is not None else ""}


def _exported_symbols(dll):
    """(names, reliable?) for the loaded DLL, read from its EXPORT TABLE.

    `dll` is the ctypes CDLL the bridge already loaded; `dll._handle` is
    the HMODULE, and GetProcAddress answers for exactly the symbols the
    DLL exports - so a name is "present" only when Windows itself can
    resolve it. Nothing is scanned in the file, so an ASCII string inside
    the code can no longer be mistaken for an export. Anything that goes
    wrong returns (set(), False) and the caller falls back to the byte
    scan, which it then MARKS as a heuristic."""
    names = set()
    try:
        import ctypes
        from ctypes import wintypes as _wt
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetProcAddress.argtypes = [_wt.HMODULE, ctypes.c_char_p]
        k32.GetProcAddress.restype = ctypes.c_void_p
        handle = getattr(dll, "_handle", None)
        if not handle:
            return names, False
        for name in _API_MAP:
            try:
                if k32.GetProcAddress(handle, name.encode("ascii")):
                    names.add(name)
            except (OSError, UnicodeEncodeError, ctypes.ArgumentError):
                return names, False
    except (ImportError, OSError, AttributeError):
        return set(), False
    return names, bool(names)


def _describe_load_failure():
    """Human sentence for the LAST load failure (never raises).

    Maps a ctypes/OS error to the one thing the user can act on, so an
    antivirus quarantine reads as "allow it in your AV" instead of
    "WinError 193"."""
    err = str(_load_error or "").lower()
    # 193 = "not a valid Win32 application": a TRUNCATED/DAMAGED file or a
    # 32/64-bit mismatch - not an antivirus block (a quarantined file is
    # either gone or access-denied). The old mapping sent every 193 to
    # "allow it in your antivirus", so a corrupted download looked like an
    # AV fight the user could never win. 225 IS the AV verdict ("contains a
    # virus or potentially unwanted software") and used to fall through to
    # the generic sentence.
    if "193" in err:
        return ("HookIPNative.dll is damaged, blocked by antivirus, or "
                "built for the wrong CPU (32/64-bit mismatch). Reinstall "
                "HookIP; if your antivirus quarantined it, allow it first.")
    if ("access" in err or "denied" in err or "1114" in err
            or "225" in err or "virus" in err):
        return ("HookIPNative.dll could not be loaded: blocked or "
                "quarantined by antivirus, or by a security policy. Allow "
                "it in your antivirus, then reinstall HookIP.")
    if "abi mismatch" in err:
        return ("HookIPNative.dll is from a different HookIP version. "
                "Reinstall HookIP so the two match.")
    return ("HookIPNative.dll could not be loaded (" + str(_load_error) +
            "). Reinstall HookIP.")


def selfcheck():
    """Verify the native helper BEFORE using it.

    Returns {"ok", "state", "detail", "found", "missing_symbols",
    "message"}. ok=True means the accelerated path is usable; any other
    state carries a user-facing sentence. Never raises."""
    return _selfcheck_with(_load)


def _selfcheck_with(loader, error=None):
    """selfcheck() body with an injectable loader (tests simulate a
    blocked/quarantined/stale DLL without breaking the real module).
    `error` overrides the recorded load error."""
    global _load_error
    if error is not None:
        _load_error = error
    report = {"ok": False, "state": "missing", "detail": "", "found": "",
              "missing_symbols": [], "message": ""}
    if str(os.environ.get("HOOKIP_NATIVE", "")).strip().lower() in (
            "0", "off", "false", "no", "disabled"):
        report["state"] = "disabled"
        return report
    if _REFUSED:
        # The helper was retired DURING this session (self-test failure or
        # the runtime breaker). Reporting "ok" here would contradict the
        # parser that actually runs - the Diagnostics row must say so.
        report["state"] = "refused"
        report["detail"] = _REFUSED
        report["found"] = _path
        report["message"] = (
            "HookIPNative.dll was retired this session ("
            + _REFUSED + "). HookIP keeps working on the pure-Python "
            "path; restart HookIP (or reinstall it) to try the C++ "
            "helper again.")
        return report
    present = [p for p in _candidates() if p and os.path.isfile(p)]
    if not present:
        report["state"] = "missing"
        report["message"] = (
            "HookIPNative.dll is missing from this installation. HookIP "
            "still works on its Python fallback, but each connection is "
            "slower. Reinstall HookIP to restore it.")
        return report
    try:
        dll = loader()
    except Exception as exc:   # noqa: BLE001 - report, never raise
        if not _load_error:
            _load_error = f"{type(exc).__name__}: {exc}"
        dll = None
    if dll is not None:
        missing = [n for n in _DLL_REQUIRED + _DLL_OPTIONAL
                   if getattr(dll, n, None) is None]
        required_missing = [n for n in missing if n in _DLL_REQUIRED]
        report["found"] = _path
        report["missing_symbols"] = sorted(missing)
        if required_missing:
            refuse("missing entry point(s): " + ", ".join(required_missing))
            report["state"] = "abi"
            report["detail"] = ("missing entry point(s): "
                                + ", ".join(required_missing))
            report["message"] = (
                "HookIPNative.dll does not match this HookIP version ("
                + ", ".join(required_missing) + " missing). Reinstall "
                "HookIP.")
        elif missing:
            report["ok"] = True
            report["state"] = "partial"
            report["detail"] = ("optional entry point(s) absent: "
                                + ", ".join(missing))
        else:
            report["ok"] = True
            report["state"] = "ok"
        # IN-BINARY SELF-TEST: a DLL can load, expose every symbol and
        # still be damaged (or be a DIFFERENT project's DLL with the same
        # ABI). The C++ side verifies its own parser/planner/curve on a
        # built-in hello; a failure is a broken install, not a nuance.
        _self = getattr(dll, "hookip_selftest", None)
        if _self is not None:
            try:
                _rc = int(_self())
            except Exception as exc:      # noqa: BLE001 - report, never raise
                _rc = -1
                report["detail"] = (str(report.get("detail") or "")
                                    + f" selftest raised {type(exc).__name__}")
            if _rc != 0:
                # REFUSE, not just warn: a helper that fails its own
                # self-test is not used for a single connection
                refuse(f"native self-test failed (code {_rc})")
                report["ok"] = False
                report["state"] = "selftest"
                report["detail"] = (f"native self-test failed (code {_rc})"
                                    + (" · " + str(report["detail"])
                                       if report.get("detail") else ""))
                report["message"] = (
                    "HookIPNative.dll loaded but FAILED its own self-test - "
                    "it is damaged or not really HookIP's helper. Reinstall "
                    "HookIP; if your antivirus replaced/quarantined it, "
                    "allow HookIP first.")
        return report
    victim = ""
    for p in present:
        try:
            if os.path.getsize(p) < _DLL_MIN_BYTES:
                victim = p
                break
        except OSError:
            continue
    if victim:
        report["found"] = victim
        report["state"] = "corrupt"
        report["detail"] = "file is too small (truncated or replaced)"
        report["message"] = (
            "HookIPNative.dll in the HookIP folder is damaged (too small). "
            "Reinstall HookIP to replace it; if your antivirus quarantined "
            "it, allow HookIP first.")
        return report
    _err = str(_load_error or "").lower()
    if "193" in _err:
        state = "corrupt"            # damaged / wrong architecture
    elif ("access" in _err or "denied" in _err or "1114" in _err
          or "225" in _err or "virus" in _err):
        state = "blocked"            # antivirus / policy, actionable
    elif "abi mismatch" in _err:
        state = "abi"
    else:
        state = "corrupt"
    report["found"] = present[0]
    report["state"] = state
    report["detail"] = str(_load_error)
    report["message"] = (_describe_load_failure()
                         or "HookIPNative.dll could not be loaded; "
                            "reinstall HookIP.")
    return report

def parse_client_hello(data, allow_partial=False):
    """Return the same dict as tlsfrag.parse_client_hello, or None when the
    native parser is unavailable/rejects the record (caller falls back)."""
    global _last_reason
    if _REFUSED:
        _last_reason = "native helper retired: " + _REFUSED
        _note_fallback("retired")
        return None
    dll = _load()
    if dll is None:
        _last_reason = "native DLL unavailable"
        _note_fallback("unavailable")
        return None
    if not data:
        _last_reason = "empty input"
        return None
    try:
        raw = bytes(data)
    except (TypeError, ValueError):
        return None
    if len(raw) > _UINT32_MAX:
        return None
    # ZERO-COPY handoff: a ClientHello is immutable bytes for the duration
    # of the call, so the C++ parser can read it in place. The old
    # from_buffer_copy allocated and copied the whole multi-KB hello on
    # EVERY connection before the native call even started.
    buf = raw          # c_char_p accepts the bytes buffer directly: the
                       # former cast(cast(x)) cost ~1 us per call
    info = _Info()
    try:
        rc = dll.hookip_parse_client_hello(
            buf, len(raw), 1 if allow_partial else 0, ctypes.byref(info))
    except Exception as exc:  # noqa: BLE001 - native failure means fallback
        _fault(f"native parser raised ({type(exc).__name__})")
        _note_fallback("call raised")
        return None
    if rc != 1:
        _last_reason = "native rejected the record"
        _note_fallback("rejected")
        return None
    total = int(info.total)
    if total < 0 or total > len(raw):
        _fault("native returned an invalid total")
        _note_fallback("invalid native answer")
        return None
    if info.has_sni:
        s, e = int(info.sni_start), int(info.sni_end)
        if not (0 <= s <= e <= len(raw)) or (s == e and s == 0):
            _fault("native returned invalid SNI offsets")
            _note_fallback("invalid native answer")
            return None
        if s == e:
            # ZERO-LENGTH host_name sentinel (same shape as the Python
            # parser): explicit empty SNI, never a fabricated neighbour.
            host = ""
        else:
                        # one decode rule for every native surface
            host = _decode_sni_host(raw[s:e])
    else:
        s = e = None
        host = None
    _last_reason = ""
    _ok()
    return {"total": total, "sni_start": s, "sni_end": e, "host": host}


def plan_smart(data, allow_partial=True, chunk_size=2):
    """Parse AND plan the "smart" split in ONE native call.

    Returns ({"total", "sni_start", "sni_end", "host"}, parts) where
    `parts` is None when no split is needed/possible (the caller then
    sends the record as one piece), or None when the native planner is
    unavailable. Same validation as parse_client_hello / fragment_chunk:
    a bad native answer falls back to Python rather than losing bytes.
    """
    global _last_reason
    if _REFUSED:
        _last_reason = "native helper retired: " + _REFUSED
        _note_fallback("retired")
        return None
    dll = _load()
    if dll is None:
        _last_reason = "native DLL unavailable"
        _note_fallback("unavailable")
        return None
    fn = getattr(dll, "hookip_plan", None)
    if fn is None or not data:
        _last_reason = "native planner unavailable"
        _note_fallback("unavailable")
        return None
    try:
        raw = bytes(data)
    except (TypeError, ValueError):
        return None
    if not raw or len(raw) > _UINT32_MAX:
        return None
    cap = min(4096, len(raw) + 4)
    offs = (ctypes.c_uint32 * cap)()
    lens = (ctypes.c_uint32 * cap)()
    info = _Info()
    buf = raw          # c_char_p accepts the bytes buffer directly: the
                       # former cast(cast(x)) cost ~1 us per call
    try:
        n = max(1, min(255, int(chunk_size)))
        rc = int(fn(0, buf, len(raw), 1 if allow_partial else 0, n,
                    ctypes.byref(info), offs, lens, cap))
    except Exception as exc:  # noqa: BLE001 - native failure means fallback
        _fault(f"native planner raised ({type(exc).__name__})")
        _note_fallback("call raised")
        return None
    if rc < 1:
        _last_reason = "native rejected the record"
        _note_fallback("rejected")
        return None
    total = int(info.total)
    if total < 0 or total > len(raw):
        _fault("native planner returned an invalid total")
        _note_fallback("invalid native answer")
        return None
    host = None
    s = e = None
    if info.has_sni:
        s, e = int(info.sni_start), int(info.sni_end)
        if s == e:
            # ZERO-LENGTH host_name sentinel: a real hello with nothing to
            # split. NOT corruption - the Python planner must decide (it
            # falls back to the emergency split); say so instead of
            # reporting "invalid SNI offsets", which reads like a bad DLL.
            _last_reason = "empty SNI (no hostname to split)"
            _note_fallback("empty sni")
            return None
        if not (0 < s < e <= len(raw)):
            _fault("native planner returned invalid SNI offsets")
            _note_fallback("invalid native answer")
            return None
        # ONE decode rule (see _decode_sni_host): a UTF-8 IDN label is a
        # valid hostname, an invisible byte is not. Refusing the whole
        # native answer for a displayable name would silently fall back
        # to the Python planner on every IDN site.
        host = _decode_sni_host(raw[s:e])
        if not host:
            _last_reason = "native returned an invalid hostname"
            _note_fallback("invalid native answer")
            return None
    parts = None
    count = rc - 1
    if count > 0:
        parts = []
        pos = 0
        for i in range(count):
            off, ln = int(offs[i]), int(lens[i])
            if off != pos or ln <= 0 or off + ln > len(raw):
                _fault("native plan is not lossless")
                _note_fallback("invalid native answer")
                return None
            parts.append(raw[off:off + ln])
            pos = off + ln
        if pos != len(raw):
            _fault("native plan is not lossless")
            _note_fallback("invalid native answer")
            return None
    if parts is None:
        # parsed, but the helper produced no plan at all: the Python
        # planner owns this record (normally a hello it cannot split).
        # The reason is KEPT - a fallback happened, and the Diagnostics
        # row reads it to tell "the helper is not there" from "the helper
        # answered without a plan". It used to be set and then cleared on
        # the next line, so nobody ever saw it.
        _last_reason = "native produced no plan"
        _note_fallback("no plan")
    else:
        _last_reason = ""
    _ok()
    return ({"total": total, "sni_start": s, "sni_end": e, "host": host},
            parts)


def split_copy(data, offsets, lengths, out):
    """GIL-FREE split: copy the planned chunks of `data` into `out`.

    Returns a list of memoryview slices INTO `out` (zero-copy, no Python
    work per connection beyond one call) or None when the helper is
    unavailable - or the plan is not disjoint/ordered/in bounds, in which
    case the caller must use the plain slicing path.
    """
    # COLD-START BUG: this used to read the module global `_dll` directly,
    # so the FIRST call in a process (before any parse/plan) saw None and
    # reported "native unavailable" while the DLL was perfectly loadable.
    if _REFUSED:
        _note_fallback("retired")
        return None
    dll = _load()
    fn = getattr(dll, "hookip_split_copy", None) if dll is not None else None
    if fn is None:
        _note_fallback("unavailable")
        return None
    try:
        raw = bytes(data)
        offs = list(offsets)
        lens = list(lengths)
    except (TypeError, ValueError):
        return None
    count = len(offs)
    if count == 0 or count != len(lens):
        return None
    # `len(out)` USED TO RAISE when out was None (measured: TypeError escapes
    # the documented "None means slice in Python" contract on the connection
    # path - every other malformed input returns None). An unusable buffer is
    # a malformed call, not a crash.
    try:
        if out is None or len(out) < len(raw):
            return None
    except TypeError:
        return None
    try:
        # A NON-INTEGER ENTRY IS A MALFORMED PLAN, NOT A CRASH: this sits
        # on the connection path, where the contract is "None means slice
        # in Python". The ctypes conversion used to raise TypeError.
        off_arr = (ctypes.c_uint32 * count)(*offs)
        len_arr = (ctypes.c_uint32 * count)(*lens)
    except (TypeError, ValueError, OverflowError):
        _note_fallback("invalid native answer")
        return None
    pos_arr = (ctypes.c_uint32 * count)()
    out_arr = (ctypes.c_uint32 * count)()
    src = raw      # c_char_p takes the bytes buffer directly
    # a MUTABLE buffer view: c_char_p(bytes(out)) silently made a COPY,
    # so the call "succeeded" while the caller's buffer stayed empty.
    # A bytearray/memoryview supports the writable buffer protocol.
    try:
        _dst = (ctypes.c_ubyte * len(out)).from_buffer(out)
    except (TypeError, BufferError):
        _dst = (ctypes.c_ubyte * len(out)).from_buffer_copy(bytes(out))
    try:
        total = int(fn(src, len(raw), off_arr, len_arr, count, _dst,
                       len(out), pos_arr, out_arr))
    except Exception as exc:  # noqa: BLE001 - fall back to Python slicing
        _fault(f"native split raised ({type(exc).__name__})")
        _note_fallback("call raised")
        return None
    if total == 0:
        _note_fallback("invalid native answer")   # plan refused: slice in Python
        return None
    _ok()
    return [(pos_arr[i], out_arr[i]) for i in range(count)], total


def set_load(level):
    """Mirror the app's own CPU/RAM verdict into the native helper.

    0 cold, 1 warm, 2 hot. The OS sampling lives in Python (one place);
    the DLL keeps an atomic copy so the native planner can pick the
    cheap path under load. Returns the stored level (0 when unavailable).
    """
    # _load(), not the _dll global: the bare global is None until the first
    # parse/plan, so a Start that sampled CPU before any connection reported
    # "level 0" while the DLL was perfectly loadable (the same cold-start
    # bug split_copy already had fixed).
    if _REFUSED:
        return 0
    dll = _load()
    if dll is None:
        return 0
    fn = getattr(dll, "hookip_set_load", None)
    if fn is None:
        return 0
    try:
        lvl = int(fn(int(level)))
    except Exception:      # noqa: BLE001 - optional accelerator
        _fault("native set_load raised")
        return 0
    # THE LAST VERDICT, KEPT IN PYTHON TOO. The hot path must decide
    # "is the machine loaded?" ~10k times a minute, and a ctypes crossing
    # to re-read an atomic measured 0.40 us - more than the whole
    # coarse-strategy plan it was guarding. set_load runs only when the
    # verdict CHANGES (four times a session at most), so mirroring it here
    # makes the hot-path question a plain dict-free module read.
    global _LOAD_LEVEL
    _LOAD_LEVEL = lvl
    return lvl


def load_level():
    """The CPU/RAM verdict currently mirrored into the DLL (0/1/2).

    Answered from the Python mirror set_load() keeps: a ctypes crossing
    to re-read the same atomic measured 0.40 us, and the hot path asks
    this on every connection.
    """
    if _REFUSED:
        return 0
    return int(_LOAD_LEVEL)


def plan_under_load(data, sni=None):
    """Cost-first split while the app is loaded: parts or None.

    Returns None both when the helper is unavailable and when it declines
    (lint: the caller keeps its normal strategy). Never trusts a native
    plan that is not contiguous and lossless.

    ``sni`` is the (start, end) byte range of the hostname, when the
    caller knows it. The plan is then checked with the SAME
    no-whole-hostname rule every other plan is checked with: the
    under-load plan used to be validated for losslessness ONLY, so a
    helper that answered a wrong plan here would have put the whole
    hostname on the wire exactly while the machine was busy - the one
    moment nobody is watching the shape of the first flight.
    """
    if _REFUSED:
        _note_fallback("retired")
        return None
    dll = _load()
    if dll is None or not data:
        _note_fallback("unavailable")
        return None
    fn = getattr(dll, "hookip_plan_load", None)
    if fn is None:
        _note_fallback("unavailable")
        return None
    try:
        raw = bytes(data)
    except (TypeError, ValueError):
        return None
    # CAPACITY: see _load_plan_capacity. A hand-rolled bound here drifted
    # from the planner's own piece count and silently dropped the cheap
    # plan (the capacity is a hard refusal in C++).
    cap = _load_plan_capacity(len(raw))
    offs = (ctypes.c_uint32 * cap)()
    lens = (ctypes.c_uint32 * cap)()
    buf = raw          # c_char_p accepts the bytes buffer directly: the
                       # former cast(cast(x)) cost ~1 us per call
    try:
        rc = int(fn(buf, len(raw), 2, offs, lens, cap))
    except Exception as exc:  # noqa: BLE001 - fall back to the caller
        _fault(f"native load planner raised ({type(exc).__name__})")
        _note_fallback("call raised")
        return None
    count = rc - 1
    if count <= 0:
        _note_fallback("no plan")        # declined (cold) - not a fault
        return None
    parts = []
    lengths = []
    pos = 0
    for i in range(count):
        off, ln = int(offs[i]), int(lens[i])
        if off != pos or ln <= 0 or off + ln > len(raw):
            _fault("native load plan is not lossless")
            _note_fallback("invalid native answer")
            return None
        parts.append(raw[off:off + ln])
        lengths.append(ln)
        pos = off + ln
    if pos != len(raw):
        _fault("native load plan is not lossless")
        _note_fallback("invalid native answer")
        return None
    if sni is not None:
        # NARROWED, not just parsed: the TYPE CHECKER cannot see that the
        # None fallback is excluded by the guard that follows, and the
        # contract of pieces_carry_hostname is two ints.
        s: int | None
        e: int | None
        try:
            s, e = int(sni[0]), int(sni[1])
        except (TypeError, ValueError, IndexError):
            s, e = None, None
        if s is not None and e is not None \
                and hotpath.pieces_carry_hostname(lengths, s, e):
            _fault("native load plan carries the whole hostname")
            _note_fallback("invalid native answer")
            return None
    _ok()
    return parts


_ANY_SAFE = 65543           # 5 + 3 + up to 65535: the structural ceiling
_ANY_LOCK = threading.Lock()       # the scratch buffers are per-process
_ANY_BUF = {"offs": None, "lens": None, "info": None, "cap": 0}


def _strategy_buffers(cap):
    """Reusable ctypes scratch buffers for plan_any_strategy.

    Allocating two 4096-entry arrays per connection cost ~0.9 us of the
    call and produced two throwaway Python lists. Plans are consumed
    immediately by the caller, so one buffer pair (grown on demand) is
    enough; a lock keeps concurrent workers off each other.
    """
    if _ANY_BUF["cap"] < cap:
        _ANY_BUF["offs"] = (ctypes.c_uint32 * cap)()
        _ANY_BUF["lens"] = (ctypes.c_uint32 * cap)()
        _ANY_BUF["cap"] = cap
    if _ANY_BUF["info"] is None:
        _ANY_BUF["info"] = _Info()
    return _ANY_BUF["offs"], _ANY_BUF["lens"], _ANY_BUF["info"]


def plan_any_strategy(data, strategy, chunk_size=2, allow_partial=True):
    """Parse AND plan ANY strategy in one call; (info, parts) or None.

    One planner for smart/chunk/random/coarse. Before this, only smart and
    chunk had a native implementation: 'random' and 'coarse' planned in
    Python on every connection even with a healthy DLL (measured: ~70
    randint calls for 'random'), and 'chunk' was additionally gated behind
    HOOKIP_NATIVE_FRAG. The Python side re-validates every plan, so this
    can never put a wrong byte on the wire.

    Returns ``(info, parts)`` where ``parts`` is None when the record needs
    no split, or None when the helper cannot serve this record (the caller
    then plans in Python).
    """
    global _last_reason
    if _REFUSED:
        _last_reason = "native helper retired: " + _REFUSED
        _note_fallback("retired")
        return None
    dll = _load()
    if dll is None:
        _last_reason = "native DLL unavailable"
        _note_fallback("unavailable")
        return None
    fn = getattr(dll, "hookip_plan_strategy", None)
    if fn is None:
        _last_reason = "native planner unavailable"
        _note_fallback("unavailable")
        return None
    if not data:
        return None
    try:
        raw = bytes(data)
        sid = int(strategy)
        n = max(1, min(255, int(chunk_size)))
    except (TypeError, ValueError, OverflowError):
        return None
    if not raw or len(raw) > _UINT32_MAX:
        return None
    cap = min(_ANY_SAFE, len(raw) + 4)
    nraw = len(raw)
    with _ANY_LOCK:
        offs, lens, info = _strategy_buffers(cap)
        buf = raw      # c_char_p takes the bytes buffer directly
        try:
            rc = int(fn(sid, buf, nraw, 1 if allow_partial else 0, n,
                        ctypes.byref(info), offs, lens, cap))
        except Exception as exc:  # noqa: BLE001 - native failure = fallback
            _fault(f"native strategy planner raised ({type(exc).__name__})")
            _note_fallback("call raised")
            return None
        if rc < 1:
            _last_reason = "native rejected the record"
            _note_fallback("rejected")
            return None
        total = int(info.total)
        is_sni = int(info.has_sni)
        s, e = int(info.sni_start), int(info.sni_end)
        count = rc - 1
        # "PARSED, NO PLAN" IS NOT A FAULT. The combined planner's own
        # contract is 0 = declined, but the older hookip_plan answers 1 for
        # "parsed and nothing to plan". The old code read that 1 as "the
        # plan lost bytes", counted a HARD fault and - after three such
        # answers - retired the helper for the whole session, over a
        # reply that was perfectly correct.
        no_plan = count == 0
        off_list = len_list = ()
        parts = []
        pos = 0
        if not no_plan:
            # ONE pass, consumed INSIDE the lock: the offsets are only
            # valid until the next caller overwrites the shared buffers.
            #
            # BULK-DECODE the two arrays instead of indexing them per
            # element. memoryview() does not support ctypes arrays on this
            # build ("<L" is rejected), and arr[i] hands back a ctypes
            # proxy that int() then unboxes - measured 2.4 us per 47-piece
            # plan, 9.3 us inside the loop once slicing is included.
            # struct.unpack over the array's bytes is the same values in
            # 0.6 us.
            off_list = struct.unpack(f"<{count}I", bytes(offs)[:count * 4])
            len_list = struct.unpack(f"<{count}I", bytes(lens)[:count * 4])
            for ln, off in zip(len_list, off_list):
                if ln <= 0 or off != pos or pos + ln > nraw:
                    _fault("native strategy plan is not lossless")
                    return None
                parts.append(raw[pos:pos + ln])
                pos += ln
    if total < 0 or total > nraw:
        _fault("native strategy planner returned an invalid total")
        return None
    hs = v = None
    if is_sni:
        if 0 < s < e <= nraw:
            v = _decode_sni_host(raw[s:e])
        elif s == 0 and e == 0:
            v = ""                       # zero-length host_name sentinel
        else:
            # implausible offsets: report "no hostname" rather than steer a
            # split with them (the plan is still validated above)
            s = e = None
            is_sni = 0
    if no_plan:
        # The helper parsed the record and declined to plan it: the Python
        # planner owns it. That is a fallback, so the reason is KEPT (it
        # used to be set and then cleared on the next line, so the
        # Diagnostics row never saw it).
        _last_reason = "native produced no plan"
        _note_fallback("no plan")
    else:
        if pos != nraw:
            _fault("native strategy plan is not lossless")
            return None
        # THE ONE no-whole-hostname rule (hotpath), applied to the
        # piece lengths this call already decoded - no len() call per
        # piece. The rule used to be written out here AND in tlsfrag,
        # so a fix could land on one copy only.
        if (is_sni and s is not None and e is not None
                and hotpath.pieces_carry_hostname(len_list, s, e)):
            _fault("native strategy plan carries the whole hostname")
            return None
        _last_reason = ""
    _ok()
    return ({"total": total, "sni_start": s, "sni_end": e, "host": v},
            parts or None)


def _spring_py(t):
    """Python fallback for the C++ critically damped spring curve."""
    try:
        x = 8.0 * min(1.0, max(0.0, float(t)))
        import math
        return min(1.0, max(0.0, 1.0 - (1.0 + x) * math.exp(-x)))
    except (TypeError, ValueError, OverflowError):
        return 0.0


def spring01(t):
    """Normalized 0..1 spring curve; use C++ only if ALREADY loaded.

    Do not load the DLL from the Tk animation frame: a packaged onefile
    has to extract it first, and animation must never block the first
    paint. The Python fallback is identical, so the launch animation is
    safe before the proxy's first ClientHello loads the DLL in its worker
    thread.
    """
    dll = None if _REFUSED else _dll
    if dll is not None:
        fn = getattr(dll, "hookip_spring01", None)
        if fn is not None:
            try:
                x = float(t)          # a bad CALLER value is not a DLL fault
            except (TypeError, ValueError, OverflowError):
                return _spring_py(t)
            try:
                return min(1.0, max(0.0, float(fn(x))))
            except (TypeError, ValueError, OverflowError):
                _fault("native spring curve raised")
    return _spring_py(t)


def fragment_chunk(data, chunk_size=2):
    """Return native chunk-strategy parts, or None for Python fallback.

    The C++ plan uses absolute offsets and enforces the no-whole-SNI rule.
    Validate every offset/count before slicing so a bad native plan can
    never lose, duplicate, or reorder bytes.
    """
    global _last_reason
    if _REFUSED:
        _last_reason = "native helper retired: " + _REFUSED
        _note_fallback("retired")
        return None
    dll = _load()
    if dll is None:
        _last_reason = "native DLL unavailable"
        _note_fallback("unavailable")
        return None
    if not data:
        _last_reason = "empty input"
        return None
    frag = getattr(dll, "hookip_fragment_chunk", None)
    if frag is None:
        _last_reason = "native planner unavailable"
        _note_fallback("unavailable")
        return None
    try:
        raw = bytes(data)
        n = int(chunk_size)
    except (TypeError, ValueError, OverflowError):
        return None
    if not raw or len(raw) > _UINT32_MAX:
        return None
    info = parse_client_hello(raw)
    if info is None or info.get("sni_start") is None:
        _last_reason = "native planner: no SNI"
        _note_fallback("no sni")
        return None
    # The C++ planner may split the one chunk that held the whole
    # hostname into two, and append trailing bytes as one final chunk.
    # A capacity of exactly len(raw) made the n=1 plan fail in C++ with
    # a "no room" result even though the CLI/test allocates len+4.
    cap = len(raw) + 4
    buf = raw          # c_char_p accepts the bytes buffer directly: the
                       # former cast(cast(x)) cost ~1 us per call
    offs = (ctypes.c_uint32 * cap)()
    lens = (ctypes.c_uint32 * cap)()
    try:
        count = int(frag(buf, len(raw), n, offs, lens, cap))
    except Exception as exc:  # noqa: BLE001 - native failure means fallback
        _fault(f"native fragmenter raised ({type(exc).__name__})")
        _note_fallback("call raised")
        return None
    if count <= 0 or count > cap:
        _last_reason = "native fragmenter declined"
        _note_fallback("no plan")
        return None

    parts = []
    lengths = []
    pos = 0
    for i in range(count):
        off, size = int(offs[i]), int(lens[i])
        if size <= 0 or off != pos or off + size > len(raw):
            _fault("native fragment plan is not lossless")
            _note_fallback("invalid native answer")
            return None
        parts.append(raw[off:off + size])
        lengths.append(size)
        pos += size
    if pos != len(raw):
        _fault("native fragment plan is not lossless")
        _note_fallback("invalid native answer")
        return None
    s, e = info["sni_start"], info["sni_end"]
    # THE ONE no-whole-hostname rule (hotpath) - the same one the combined
    # planner and the Python planner are checked with.
    if hotpath.pieces_carry_hostname(lengths, s, e):
        _fault("native planner returned a whole-SNI chunk")
        _note_fallback("invalid native answer")
        return None
    _last_reason = ""
    _ok()
    return parts
