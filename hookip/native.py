"""Optional C++ accelerator for the TLS ClientHello parser.

The DLL is built by packaging/build_native.bat and shipped next to the
Python code (or in PyInstaller's _MEIPASS/assets). When it is missing or
rejects a record, tlsfrag falls back to the pure-Python parser, so source
runs and unsupported machines keep working.
"""
from __future__ import annotations

import ctypes
import os
import sys
import threading

_UINT32_MAX = 0xFFFFFFFF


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
                fn.argtypes = [ctypes.POINTER(ctypes.c_ubyte),
                               ctypes.c_uint32, ctypes.c_int,
                               ctypes.POINTER(_Info)]
                fn.restype = ctypes.c_int
                frag = getattr(dll, "hookip_fragment_chunk", None)
                if frag is not None:
                    frag.argtypes = [ctypes.POINTER(ctypes.c_ubyte),
                                     ctypes.c_uint32, ctypes.c_uint32,
                                     ctypes.POINTER(ctypes.c_uint32),
                                     ctypes.POINTER(ctypes.c_uint32),
                                     ctypes.c_uint32]
                    frag.restype = ctypes.c_int
                plan = getattr(dll, "hookip_plan", None)
                if plan is not None:
                    plan.argtypes = [ctypes.c_uint32,
                                     ctypes.POINTER(ctypes.c_ubyte),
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
                        ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint32,
                        ctypes.POINTER(ctypes.c_uint32),
                        ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32,
                        ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint32,
                        ctypes.POINTER(ctypes.c_uint32),
                        ctypes.POINTER(ctypes.c_uint32)]
                    split_copy.restype = ctypes.c_uint32
                plan_load = getattr(dll, "hookip_plan_load", None)
                if plan_load is not None:
                    plan_load.argtypes = [ctypes.POINTER(ctypes.c_ubyte),
                                           ctypes.c_uint32, ctypes.c_uint32,
                                           ctypes.POINTER(ctypes.c_uint32),
                                           ctypes.POINTER(ctypes.c_uint32),
                                           ctypes.c_uint32]
                    plan_load.restype = ctypes.c_int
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


def refuse(reason):
    """Stop using the native helper for the rest of this session."""
    global _REFUSED
    if _REFUSED:
        return              # keep the FIRST cause, never a cascade
    _REFUSED = str(reason or "refused")


def refused_reason():
    return _REFUSED


def reset_refusal():
    """Test hook: forget a refusal (the app never calls this)."""
    global _REFUSED, _FAULTS
    _REFUSED = ""
    _FAULTS = 0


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
                 "hookip_spring01")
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
    "hookip_fragment_chunk": "fragment_chunk",
    "hookip_split_copy": "split_copy",
    "hookip_set_load": "set_load",
    "hookip_load_level": "load_level",
    "hookip_plan_load": "plan_under_load",
    "hookip_spring01": "spring01",
    "hookip_selftest": "selfcheck",
}


def api_report():
    """Parity report between the C++ exports and this bridge.

    Returns {"present", "missing", "unwrapped", "dll"}:
      present    mapped symbols the DLL really exports
      missing    wrappers Python expects that the DLL does NOT export
                 (a version mismatch - the caller falls back, but it is a
                 real build problem worth naming)
      unwrapped  symbols the DLL exports that NO wrapper maps to: a C++
                 function nothing calls (dead code, or a forgotten binding)

    The export list is read from the DLL bytes (the export table stores
    the names as ASCII). Heuristic by design: it detects a C++ addition
    that was never wired to Python, which is the failure this exists for.
    """
    global _last_reason
    dll = _load()
    found = set()
    path = _path
    if dll is not None and path and os.path.isfile(path):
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
    return {"present": present, "missing": missing,
            "unwrapped": unwrapped, "dll": path if dll is not None else ""}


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
        return None
    dll = _load()
    if dll is None:
        _last_reason = "native DLL unavailable"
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
    buf = ctypes.cast(ctypes.c_char_p(raw),
                      ctypes.POINTER(ctypes.c_ubyte))
    info = _Info()
    try:
        rc = dll.hookip_parse_client_hello(
            buf, len(raw), 1 if allow_partial else 0, ctypes.byref(info))
    except Exception as exc:  # noqa: BLE001 - native failure means fallback
        _fault(f"native parser raised ({type(exc).__name__})")
        return None
    if rc != 1:
        _last_reason = "native rejected the record"
        return None
    total = int(info.total)
    if total < 0 or total > len(raw):
        _fault("native returned an invalid total")
        return None
    if info.has_sni:
        s, e = int(info.sni_start), int(info.sni_end)
        if not (0 <= s <= e <= len(raw)) or (s == e and s == 0):
            _fault("native returned invalid SNI offsets")
            return None
        if s == e:
            # ZERO-LENGTH host_name sentinel (same shape as the Python
            # parser): explicit empty SNI, never a fabricated neighbour.
            host = ""
        else:
            host = raw[s:e].decode("ascii", "replace").lower()
            # STRING HYGIENE, same as the Python parser: keep the valid
            # offsets for fragmentation but blank a control-character/
            # newline hostname instead of rejecting the whole parse.
            if len(host) > 253 or any(
                    ord(c) < 33 or ord(c) > 126 for c in host):
                host = ""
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
        return None
    dll = _load()
    if dll is None:
        _last_reason = "native DLL unavailable"
        return None
    fn = getattr(dll, "hookip_plan", None)
    if fn is None or not data:
        _last_reason = "native planner unavailable"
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
    buf = ctypes.cast(ctypes.c_char_p(raw),
                      ctypes.POINTER(ctypes.c_ubyte))
    try:
        n = max(1, min(255, int(chunk_size)))
        rc = int(fn(0, buf, len(raw), 1 if allow_partial else 0, n,
                    ctypes.byref(info), offs, lens, cap))
    except Exception as exc:  # noqa: BLE001 - native failure means fallback
        _fault(f"native planner raised ({type(exc).__name__})")
        return None
    if rc < 1:
        _last_reason = "native rejected the record"
        return None
    total = int(info.total)
    if total < 0 or total > len(raw):
        _fault("native planner returned an invalid total")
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
            return None
        if not (0 < s < e <= len(raw)):
            _fault("native planner returned invalid SNI offsets")
            return None
        host = raw[s:e].decode("ascii", "replace").lower()
        if not host or len(host) > 253 or any(
                ord(c) < 33 or ord(c) > 126 for c in host):
            _last_reason = "native returned an invalid hostname"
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
                return None
            parts.append(raw[off:off + ln])
            pos = off + ln
        if pos != len(raw):
            _fault("native plan is not lossless")
            return None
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
        return None
    dll = _load()
    fn = getattr(dll, "hookip_split_copy", None) if dll is not None else None
    if fn is None:
        return None
    try:
        raw = bytes(data)
        offs = list(offsets)
        lens = list(lengths)
    except (TypeError, ValueError):
        return None
    count = len(offs)
    if count == 0 or count != len(lens) or len(out) < len(raw):
        return None
    off_arr = (ctypes.c_uint32 * count)(*offs)
    len_arr = (ctypes.c_uint32 * count)(*lens)
    pos_arr = (ctypes.c_uint32 * count)()
    out_arr = (ctypes.c_uint32 * count)()
    src = ctypes.cast(ctypes.c_char_p(raw), ctypes.POINTER(ctypes.c_ubyte))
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
        return None
    if total == 0:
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
        return int(fn(int(level)))
    except Exception:      # noqa: BLE001 - optional accelerator
        _fault("native set_load raised")
        return 0


def load_level():
    if _REFUSED:
        return 0
    dll = _load()
    fn = getattr(dll, "hookip_load_level", None) if dll is not None else None
    if fn is None:
        return 0
    try:
        return int(fn())
    except Exception:      # noqa: BLE001
        _fault("native load_level raised")
        return 0


def plan_under_load(data):
    """Cost-first split while the app is loaded: parts or None.

    Returns None both when the helper is unavailable and when it declines
    (lint: the caller keeps its normal strategy). Never trusts a native
    plan that is not contiguous and lossless.
    """
    if _REFUSED:
        return None
    dll = _load()
    if dll is None or not data:
        return None
    fn = getattr(dll, "hookip_plan_load", None)
    if fn is None:
        return None
    try:
        raw = bytes(data)
    except (TypeError, ValueError):
        return None
    cap = 8
    offs = (ctypes.c_uint32 * cap)()
    lens = (ctypes.c_uint32 * cap)()
    buf = ctypes.cast(ctypes.c_char_p(raw),
                      ctypes.POINTER(ctypes.c_ubyte))
    try:
        rc = int(fn(buf, len(raw), 2, offs, lens, cap))
    except Exception as exc:  # noqa: BLE001 - fall back to the caller
        _fault(f"native load planner raised ({type(exc).__name__})")
        return None
    count = rc - 1
    if count <= 0:
        return None                      # declined (cold) - not a fault
    parts = []
    pos = 0
    for i in range(count):
        off, ln = int(offs[i]), int(lens[i])
        if off != pos or ln <= 0 or off + ln > len(raw):
            _fault("native load plan is not lossless")
            return None
        parts.append(raw[off:off + ln])
        pos = off + ln
    if pos != len(raw):
        _fault("native load plan is not lossless")
        return None
    _ok()
    return parts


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
        return None
    dll = _load()
    if dll is None:
        _last_reason = "native DLL unavailable"
        return None
    if not data:
        _last_reason = "empty input"
        return None
    frag = getattr(dll, "hookip_fragment_chunk", None)
    if frag is None:
        _last_reason = "native planner unavailable"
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
        return None
    # The C++ planner may split the one chunk that held the whole
    # hostname into two, and append trailing bytes as one final chunk.
    # A capacity of exactly len(raw) made the n=1 plan fail in C++ with
    # a "no room" result even though the CLI/test allocates len+4.
    cap = len(raw) + 4
    buf = ctypes.cast(ctypes.c_char_p(raw),
                      ctypes.POINTER(ctypes.c_ubyte))
    offs = (ctypes.c_uint32 * cap)()
    lens = (ctypes.c_uint32 * cap)()
    try:
        count = int(frag(buf, len(raw), n, offs, lens, cap))
    except Exception as exc:  # noqa: BLE001 - native failure means fallback
        _fault(f"native fragmenter raised ({type(exc).__name__})")
        return None
    if count <= 0 or count > cap:
        return None

    parts = []
    pos = 0
    for i in range(count):
        off, size = int(offs[i]), int(lens[i])
        if size <= 0 or off != pos or off + size > len(raw):
            _fault("native fragment plan is not lossless")
            return None
        parts.append(raw[off:off + size])
        pos += size
    if pos != len(raw):
        _fault("native fragment plan is not lossless")
        return None
    s, e = info["sni_start"], info["sni_end"]
    if e - s >= 2:
        pos = 0
        for p in parts:
            if pos <= s and e <= pos + len(p):
                _fault("native planner returned a whole-SNI chunk")
                return None
            pos += len(p)
    _last_reason = ""
    _ok()
    return parts
