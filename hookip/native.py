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
                _dll = dll
                _path = path
                return _dll
            except Exception as exc:  # noqa: BLE001 - optional native path
                _load_error = f"{type(exc).__name__}: {exc}"
    return None


def available():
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


def parse_client_hello(data, allow_partial=False):
    """Return the same dict as tlsfrag.parse_client_hello, or None when the
    native parser is unavailable/rejects the record (caller falls back)."""
    global _last_reason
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
    except Exception:  # noqa: BLE001 - native failure means fallback
        return None
    if rc != 1:
        _last_reason = "native rejected the record"
        return None
    total = int(info.total)
    if total < 0 or total > len(raw):
        _last_reason = "native returned an invalid total"
        return None
    if info.has_sni:
        s, e = int(info.sni_start), int(info.sni_end)
        if not (0 <= s <= e <= len(raw)) or (s == e and s == 0):
            _last_reason = "native returned invalid SNI offsets"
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
    except Exception:  # noqa: BLE001 - native failure means fallback
        return None
    if rc < 1:
        _last_reason = "native rejected the record"
        return None
    total = int(info.total)
    if total < 0 or total > len(raw):
        _last_reason = "native returned an invalid total"
        return None
    host = None
    s = e = None
    if info.has_sni:
        s, e = int(info.sni_start), int(info.sni_end)
        if not (0 < s < e <= len(raw)):
            _last_reason = "native returned invalid SNI offsets"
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
                _last_reason = "native plan is not lossless"
                return None
            parts.append(raw[off:off + ln])
            pos = off + ln
        if pos != len(raw):
            _last_reason = "native plan is not lossless"
            return None
    _last_reason = ""
    return ({"total": total, "sni_start": s, "sni_end": e, "host": host},
            parts)


def split_copy(data, offsets, lengths, out):
    """GIL-FREE split: copy the planned chunks of `data` into `out`.

    Returns a list of memoryview slices INTO `out` (zero-copy, no Python
    work per connection beyond one call) or None when the helper is
    unavailable - or the plan is not disjoint/ordered/in bounds, in which
    case the caller must use the plain slicing path.
    """
    dll = _dll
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
    except Exception:      # noqa: BLE001 - fall back to Python slicing
        return None
    if total == 0:
        return None
    return [(pos_arr[i], out_arr[i]) for i in range(count)], total


def set_load(level):
    """Mirror the app's own CPU/RAM verdict into the native helper.

    0 cold, 1 warm, 2 hot. The OS sampling lives in Python (one place);
    the DLL keeps an atomic copy so the native planner can pick the
    cheap path under load. Returns the stored level (0 when unavailable).
    """
    dll = _dll
    if dll is None:
        return 0
    fn = getattr(dll, "hookip_set_load", None)
    if fn is None:
        return 0
    try:
        return int(fn(int(level)))
    except Exception:      # noqa: BLE001 - optional accelerator
        return 0


def load_level():
    dll = _dll
    fn = getattr(dll, "hookip_load_level", None) if dll is not None else None
    if fn is None:
        return 0
    try:
        return int(fn())
    except Exception:      # noqa: BLE001
        return 0


def plan_under_load(data):
    """Cost-first split while the app is loaded: parts or None.

    Returns None both when the helper is unavailable and when it declines
    (lint: the caller keeps its normal strategy). Never trusts a native
    plan that is not contiguous and lossless.
    """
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
    except Exception:      # noqa: BLE001 - fall back to the caller
        return None
    count = rc - 1
    if count <= 0:
        return None
    parts = []
    pos = 0
    for i in range(count):
        off, ln = int(offs[i]), int(lens[i])
        if off != pos or ln <= 0 or off + ln > len(raw):
            return None
        parts.append(raw[off:off + ln])
        pos = off + ln
    if pos != len(raw):
        return None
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
    dll = _dll
    if dll is not None:
        fn = getattr(dll, "hookip_spring01", None)
        if fn is not None:
            try:
                return min(1.0, max(0.0, float(fn(float(t)))))
            except (TypeError, ValueError, OverflowError):
                pass
    return _spring_py(t)


def fragment_chunk(data, chunk_size=2):
    """Return native chunk-strategy parts, or None for Python fallback.

    The C++ plan uses absolute offsets and enforces the no-whole-SNI rule.
    Validate every offset/count before slicing so a bad native plan can
    never lose, duplicate, or reorder bytes.
    """
    global _last_reason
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
    except Exception:  # noqa: BLE001 - native failure means fallback
        return None
    if count <= 0 or count > cap:
        return None
    parts = []
    pos = 0
    for i in range(count):
        off, size = int(offs[i]), int(lens[i])
        if size <= 0 or off != pos or off + size > len(raw):
            return None
        parts.append(raw[off:off + size])
        pos += size
    if pos != len(raw):
        return None
    s, e = info["sni_start"], info["sni_end"]
    if e - s >= 2:
        pos = 0
        for p in parts:
            if pos <= s and e <= pos + len(p):
                _last_reason = "native planner returned a whole-SNI chunk"
                return None
            pos += len(p)
    _last_reason = ""
    return parts
