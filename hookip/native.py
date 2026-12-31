"""Optional native accelerator for the TLS ClientHello parser.

The helper is built by packaging/build_native.bat (a Rust cdylib after the
port) and shipped next to the Python code (or in PyInstaller's _MEIPASS /
assets). It may be either of two implementations - the C++ helper or the
Rust one - which share one ABI; `nativeinfo` names the one that loaded and
describes the two handlers (native, Python) that serve a request. When the
helper is missing or rejects a record, tlsfrag falls back to the pure-Python
parser, so source runs and unsupported machines keep working.
"""
from __future__ import annotations

import array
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
# WHICH HELPER IS LOADED, and the two handlers that serve a request. The
# identity lives in its own module so a report (or a test) can name the
# helper without importing this bridge or touching the DLL.
from . import nativeinfo

_UINT32_MAX = 0xFFFFFFFF
# THE LARGEST PANE/COLUMN DIMENSION hookip_layout_cols accepts (mirror of
# HOOKIP_LAYOUT_MAX_DIM in native/hookip_native.h): far beyond any screen, so
# a real call always passes and an overflowed/negative one is refused.
_LAYOUT_MAX_DIM = 1 << 20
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
# THE SHORT-PLAN FAST HANDLE. ctypes.CDLL releases the GIL around every C
# call; for a ~microsecond planner call that release/reacquire handshake
# causes a worker-thread convoy: measured with the real Rust helper on a
# 6 KB hello, CDLL managed ~42-49k plans/s at 2-8 threads while the same
# work under PyDLL (GIL held, no handshake) reached ~72-78k/s, matching its
# single-thread 66k/s. Only short records use it (a huge record could hold
# the GIL too long); long records keep the CDLL entry point.
_PLAN_FAST = None
_PLAN_PYDLL = None
_PLAN_FAST_SOURCE = None
_PYPLAN_MAX_BYTES = 8192
# Kept open for the process lifetime: os.add_dll_directory returns a handle
# that releases the search directory when closed. Without these, a frozen
# build's helper in _MEIPASS\\assets cannot resolve its CRT dependency
# (VCRUNTIME140.dll, api-ms-win-crt-*.dll) that PyInstaller places in
# _MEIPASS, and the helper would silently fall back to Python.
_DLL_DIR_HANDLES = []
_DLL_DIRS_ADDED = set()


def _add_dll_search_dirs():
    """Let the loaded helper find the CRT DLLs next to the runtime.

    The helper lives in `_MEIPASS\\assets` while PyInstaller extracts
    python315.dll / VCRUNTIME140.dll into `_MEIPASS` itself. Adding the
    extraction root and this process's own directory to the DLL search
    path makes that layout explicit instead of relying on the bootloader's
    SetDllDirectory. Best effort; a failed add must never block loading."""
    if os.name != "nt":
        return
    add = getattr(os, "add_dll_directory", None)
    if add is None:
        return
    dirs = []
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        dirs.append(meipass)
    try:
        dirs.append(os.path.dirname(os.path.abspath(sys.executable)))
    except OSError:
        pass
    for d in dirs:
        if not d:
            continue
        try:
            key = os.path.normcase(os.path.abspath(d))
            if key in _DLL_DIRS_ADDED or not os.path.isdir(key):
                continue
            handle = add(key)
        except OSError:
            continue
        _DLL_DIRS_ADDED.add(key)
        if handle is not None:
            _DLL_DIR_HANDLES.append(handle)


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
    global _PLAN_FAST, _PLAN_PYDLL, _PLAN_FAST_SOURCE
    # THE CHOKE POINT: a refused helper must be invisible to EVERY caller
    # (parse, plan, split_copy, set_load, spring). Checking only in
    # available() left a self-test failure still answering real lookups.
    if _REFUSED:
        return None
    # "LOADED" MUST MEAN "THE ANSWER IS READY", NOT "SOMEONE STARTED".
    # `_loaded` is set at the top of the loader (inside the lock) but `_dll`
    # is only assigned at the very end of it, so this unlocked fast path
    # returned None to every thread that arrived mid-load: measured with a
    # slowed loader, 6 of 6 concurrent callers got None and their
    # connections silently used the Python planner while the DLL was
    # perfect. Requiring a verdict (`_dll` or a recorded error) makes the
    # mid-load caller fall through to the lock and WAIT, which is what it
    # wanted all along.
    if _loaded and (_dll is not None or _load_error):
        return _dll
    # Concurrent proxy handlers may parse their first hello at the same
    # time. Load once; the old unlocked flag let another thread see
    # _loaded=True with _dll still None and silently use Python forever
    # for that connection (correct, but needless and easy to avoid).
    with _load_lock:
        if _loaded:
            return _dll
        # Escape hatch for a field parser problem: HOOKIP_NATIVE=0 forces
        # the proven pure-Python path without editing settings or removing
        # the DLL. Checked UNDER THE LOCK and before the `_loaded` verdict:
        # an unlocked check raced the first worker to win, so one thread
        # could latch "disabled" while another loaded the DLL (or a
        # disabled env was ignored because _dll was already loaded).
        if str(os.environ.get("HOOKIP_NATIVE", "")).strip().lower() in (
                "0", "off", "false", "no", "disabled"):
            _loaded = True
            _load_error = "disabled by HOOKIP_NATIVE"
            return None
        _loaded = True
        for path in _candidates():
            if not path or not os.path.isfile(path):
                continue
            try:
                _add_dll_search_dirs()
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
                # WHICH IMPLEMENTATION THIS IS (Rust or C++), an optional
                # export an older helper does not have: read it when it is
                # there and leave it to GetProcAddress to say "absent".
                impl_fn = getattr(dll, "hookip_native_impl", None)
                if impl_fn is not None:
                    impl_fn.argtypes = []
                    impl_fn.restype = ctypes.c_int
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
                settier = getattr(dll, "hookip_set_tier", None)
                if settier is not None:
                    settier.argtypes = [ctypes.c_int]
                    settier.restype = ctypes.c_int
                gettier = getattr(dll, "hookip_tier", None)
                if gettier is not None:
                    gettier.restype = ctypes.c_int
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
                shades_fill = getattr(dll, "hookip_shades_fill", None)
                if shades_fill is not None:
                    shades_fill.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                            ctypes.c_uint32,
                                            ctypes.POINTER(ctypes.c_uint32)]
                    shades_fill.restype = ctypes.c_int
                shade_at = getattr(dll, "hookip_shade_at", None)
                if shade_at is not None:
                    shade_at.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                         ctypes.c_double]
                    shade_at.restype = ctypes.c_uint32
                shade_warm = getattr(dll, "hookip_shade_warm", None)
                if shade_warm is not None:
                    shade_warm.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                           ctypes.c_uint32]
                    shade_warm.restype = ctypes.c_int
                shade_lookup = getattr(dll, "hookip_shade_lookup", None)
                if shade_lookup is not None:
                    shade_lookup.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                             ctypes.c_uint32, ctypes.c_int,
                                             ctypes.c_uint32]
                    shade_lookup.restype = ctypes.c_uint32
                shade_steps_tier = getattr(dll, "hookip_shade_steps_tier",
                                           None)
                if shade_steps_tier is not None:
                    shade_steps_tier.argtypes = [ctypes.c_int, ctypes.c_uint32]
                    shade_steps_tier.restype = ctypes.c_int
                shade_clear = getattr(dll, "hookip_shade_clear", None)
                if shade_clear is not None:
                    shade_clear.argtypes = []
                    shade_clear.restype = None
                shades_pack = getattr(dll, "hookip_shades_pack", None)
                if shades_pack is not None:
                    shades_pack.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                            ctypes.c_uint32,
                                            ctypes.POINTER(ctypes.c_ubyte),
                                            ctypes.c_uint32]
                    shades_pack.restype = ctypes.c_int
                spark_frame = getattr(dll, "hookip_spark_frame", None)
                if spark_frame is not None:
                    spark_frame.argtypes = [
                        ctypes.POINTER(ctypes.c_float), ctypes.c_uint32,
                        ctypes.c_uint32, ctypes.c_float, ctypes.c_float,
                        ctypes.c_float,
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.POINTER(ctypes.c_double), ctypes.c_uint32]
                    spark_frame.restype = ctypes.c_int
                spark_peak = getattr(dll, "hookip_spark_peak", None)
                if spark_peak is not None:
                    spark_peak.argtypes = [ctypes.POINTER(ctypes.c_float),
                                           ctypes.c_uint32]
                    spark_peak.restype = ctypes.c_float
                # THE SPARKLINE RING (optional exports: an older helper
                # answers None from getattr and the app keeps its flat
                # frame path).
                spark_push = getattr(dll, "hookip_spark_push", None)
                if spark_push is not None:
                    spark_push.argtypes = [ctypes.c_float, ctypes.c_float]
                    spark_push.restype = ctypes.c_int32
                spark_clear = getattr(dll, "hookip_spark_clear", None)
                if spark_clear is not None:
                    spark_clear.argtypes = []
                    spark_clear.restype = ctypes.c_uint32
                spark_ring_info = getattr(dll, "hookip_spark_ring_info", None)
                if spark_ring_info is not None:
                    spark_ring_info.argtypes = [
                        ctypes.POINTER(ctypes.c_uint32),
                        ctypes.POINTER(ctypes.c_uint32)]
                    spark_ring_info.restype = ctypes.c_int32
                spark_ring_peak = getattr(dll, "hookip_spark_ring_peak", None)
                if spark_ring_peak is not None:
                    spark_ring_peak.argtypes = []
                    spark_ring_peak.restype = ctypes.c_float
                spark_ring_sig = getattr(dll, "hookip_spark_ring_sig", None)
                if spark_ring_sig is not None:
                    spark_ring_sig.argtypes = [ctypes.c_uint32]
                    spark_ring_sig.restype = ctypes.c_uint64
                spark_ring_frame = getattr(dll, "hookip_spark_ring_frame",
                                           None)
                if spark_ring_frame is not None:
                    spark_ring_frame.argtypes = [
                        ctypes.c_uint32, ctypes.c_float, ctypes.c_float,
                        ctypes.c_float,
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.POINTER(ctypes.c_double), ctypes.c_uint32]
                    spark_ring_frame.restype = ctypes.c_int32
                layout_cols = getattr(dll, "hookip_layout_cols", None)
                if layout_cols is not None:
                    layout_cols.argtypes = [
                        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                        ctypes.c_uint32,
                        ctypes.POINTER(ctypes.c_uint32),
                        ctypes.POINTER(ctypes.c_int32)]
                    layout_cols.restype = ctypes.c_int
                spring = getattr(dll, "hookip_spring01", None)
                if spring is not None:
                    spring.argtypes = [ctypes.c_double]
                    spring.restype = ctypes.c_double
                # THE SMOOTH-RESIZE PREVIEW: every entry point takes plain
                # integers/pointers so an older helper (no such exports)
                # simply answers None from getattr and the helper stays off.
                for _rname, _rargs in (
                        ("hookip_resize_warm", [ctypes.c_void_p]),
                        ("hookip_resize_arm", [ctypes.c_void_p,
                                               ctypes.c_void_p]),
                        ("hookip_resize_step", [ctypes.c_int32,
                                                ctypes.c_int32]),
                        ("hookip_resize_end", []),
                        ("hookip_resize_phase", []),
                        ("hookip_resize_available", []),
                        ("hookip_resize_release", []),
                        ("hookip_resize_install", [ctypes.c_void_p,
                                                   ctypes.c_void_p]),
                        ("hookip_resize_uninstall", [])):
                    _rfn = getattr(dll, _rname, None)
                    if _rfn is not None:
                        _rfn.argtypes = _rargs
                        _rfn.restype = (None if _rname.endswith("_release")
                                        else ctypes.c_int)
                selftest = getattr(dll, "hookip_selftest", None)
                if selftest is not None:
                    selftest.argtypes = []
                    selftest.restype = ctypes.c_int
                plan_fast = None
                plan_pydll = None
                if plan_strategy is not None:
                    try:
                        plan_pydll = ctypes.PyDLL(path)
                        plan_fast = getattr(plan_pydll,
                                            "hookip_plan_strategy", None)
                        if plan_fast is not None:
                            plan_fast.argtypes = [
                                ctypes.c_uint32,
                                ctypes.c_char_p, ctypes.c_uint32,
                                ctypes.c_int, ctypes.c_uint32,
                                ctypes.POINTER(_Info),
                                ctypes.POINTER(ctypes.c_uint32),
                                ctypes.POINTER(ctypes.c_uint32),
                                ctypes.c_uint32]
                            plan_fast.restype = ctypes.c_int
                    except Exception:  # noqa: BLE001 - optional fast handle
                        plan_fast = None
                        plan_pydll = None
                _PLAN_FAST = plan_fast
                _PLAN_PYDLL = plan_pydll
                _PLAN_FAST_SOURCE = dll
                _dll = dll
                _path = path
                # A later candidate that loads successfully must not keep
                # the earlier candidate's failure as the helper's error;
                # load_error() would report a broken install while every
                # native call is actually succeeding.
                _load_error = ""
                return _dll
            except Exception as exc:  # noqa: BLE001 - optional native path
                _load_error = f"{type(exc).__name__}: {exc}"
        if not _load_error:
            # NO CANDIDATE FOUND AT ALL. Record a verdict so the fast path
            # above has one to answer with, instead of taking the lock on
            # every connection of a broken install.
            _load_error = "HookIPNative.dll not found"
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
    """True when the helper may be used: not retired, and it loaded."""
    if _REFUSED:
        return False
    return _load() is not None


def path():
    """Filesystem path the helper was loaded from ('' when none loaded)."""
    _load()
    return _path


def load_error():
    """Why the helper could not be loaded, in the user's words ('' = fine)."""
    _load()
    return _load_error


def last_reason():
    """Why the most recent native helper call fell back (for diagnostics)."""
    return _last_reason


# ---- WHICH HELPER IS LOADED, AND THE TWO HANDLERS -------------------------
# Two implementations satisfy this ABI (the C++ helper and the Rust one), and
# until now nothing could tell them apart: same exports, same answers, same
# ABI number. `nativeinfo` asks the helper for its own identity and describes
# the two handlers that serve a request. These wrappers pass the LOADED
# helper through so a report never triggers a load of its own.

def helper_info():
    """Identity + capabilities of the LOADED helper (see nativeinfo.describe).

    Never loads the DLL: a helper that was not loaded answers an empty
    report (``impl_name == "unknown"``, ``abi == 0``). That is deliberate -
    asking "what is loaded?" must not cause something to be loaded.

    ``impl_name`` is ``"rust"`` or ``"cpp"`` for a current helper, and
    ``"unknown"`` for one that predates the identity export. Never raises."""
    try:
        dll = None if _REFUSED else _dll
        return nativeinfo.describe(dll)
    except Exception:      # noqa: BLE001 - a report must never raise
        return nativeinfo.describe(None)


def helper_kind():
    """``"rust"``, ``"cpp"``, ``"unknown"`` or ``""`` (no helper loaded).

    The one-word answer a log line or a diagnostics row can print without
    reaching for a nested dict."""
    info = helper_info()
    if not info.get("abi"):
        return ""
    return str(info.get("impl_name") or "unknown")


def handlers(chunk_size=None):
    """The two handlers that serve a request: native and Python.

    See nativeinfo.handlers: ``{"native": {...}, "python": {...}, "route":
    {...}}``. Reflects the CURRENT state - a helper that was refused (self-
    test failure, fault breaker) is described as unavailable, and every
    strategy then routes to the Python handler. Pass ``chunk_size`` to narrow
    the route the way the router does. Never raises."""
    try:
        dll = None if _REFUSED else _dll
        return nativeinfo.handlers(dll, usable=bool(dll is not None),
                                   refused=_REFUSED, chunk_size=chunk_size)
    except Exception:      # noqa: BLE001
        return nativeinfo.handlers(None, usable=False, refused=_REFUSED,
                                   chunk_size=chunk_size)


def strategy_handler(strategy, chunk_size=None):
    """Which handler plans ``strategy`` right now: ``"native"`` or ``"python"``.

    THE ROUTER'S QUESTION, so it uses the router's own availability rule
    (``available()``, which loads the helper): a report that asked "what is
    loaded?" must not load, but a ROUTER that answers "which handler?" must
    not say "python" merely because the first connection has not arrived
    yet - that would route every early request to the slow handler and the
    helper would never be used at all.

    ``chunk_size`` applies the router's piece-size rule (see
    nativeinfo.NATIVE_MAX_CHUNK).

    Never raises: an unknown strategy or a missing/retired helper answers
    ``"python"``, the handler that can always plan."""
    try:
        if not available():
            return "python"
        return nativeinfo.route_for(strategy, _dll, usable=True,
                                    refused=_REFUSED, chunk_size=chunk_size)
    except Exception:      # noqa: BLE001
        return "python"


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
_HW_TIER = -1             # machine tier mirrored by set_tier (-1 = never set)


def refuse(reason):
    """Stop using the native helper for the rest of this session."""
    global _REFUSED, _LOAD_LEVEL, _HW_TIER
    _r = str(reason or "refused")
    # two workers can reach the breaker at once; keep the FIRST cause
    try:
        with _FAULT_LOCK:
            if _REFUSED:
                return          # keep the FIRST cause, never a cascade
            _REFUSED = _r
            _LOAD_LEVEL = 0     # the mirrors must not outlive the helper
            _HW_TIER = -1
    except Exception:      # noqa: BLE001 - lock failure must not skip refusal
        if _REFUSED:
            return
        _REFUSED = _r
        _LOAD_LEVEL = 0
        _HW_TIER = -1


def refused_reason():
    return _REFUSED


def reset_refusal():
    """Test hook: forget a refusal (the app never calls this)."""
    global _REFUSED, _FAULTS, _LOAD_LEVEL, _HW_TIER
    _REFUSED = ""
    _FAULTS = 0
    # the mirrors must not outlive the helper they described
    _LOAD_LEVEL = 0
    _HW_TIER = -1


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
    # The hot path is almost always clean: skip the lock entirely when the
    # counter is already zero (a GIL-atomic int read). Only a thread that
    # observed a fault pays the lock to clear it.
    if not _FAULTS:
        return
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
                 "hookip_set_tier", "hookip_tier",
                 "hookip_spring01", "hookip_plan_strategy",
                 "hookip_shades_fill", "hookip_shade_at",
                 "hookip_shades_pack", "hookip_shade_warm",
                 "hookip_shade_lookup", "hookip_shade_steps_tier",
                 "hookip_shade_clear", "hookip_spark_frame",
                 "hookip_spark_peak",
                 "hookip_spark_push", "hookip_spark_clear",
                 "hookip_spark_ring_info", "hookip_spark_ring_peak",
                 "hookip_spark_ring_sig", "hookip_spark_ring_frame",
                 "hookip_layout_cols",
                 "hookip_resize_warm", "hookip_resize_arm",
                 "hookip_resize_step", "hookip_resize_end",
                 "hookip_resize_phase", "hookip_resize_available",
                 "hookip_resize_release", "hookip_resize_install",
                 "hookip_resize_uninstall",
                 "hookip_native_impl")
_DLL_MIN_BYTES = 8 * 1024

# THE C++/PYTHON CONTRACT, in one table: every exported helper the DLL
# offers has exactly ONE Python wrapper here. api_report() proves both
# directions still agree - a C++ function added without a wrapper is dead
# code nobody calls, and a wrapper expected by Python that the DLL no
# longer exports is a broken build.
_API_MAP = {
    "hookip_native_abi": "selfcheck",
    "hookip_native_impl": "helper_info",
    "hookip_parse_client_hello": "parse_client_hello",
    "hookip_plan": "plan_smart",
    "hookip_plan_strategy": "plan_any_strategy",
    "hookip_fragment_chunk": "fragment_chunk",
    "hookip_split_copy": "split_copy",
    "hookip_set_load": "set_load",
    "hookip_load_level": "load_level",
    "hookip_set_tier": "set_tier",
    "hookip_tier": "hw_tier",
    "hookip_plan_load": "plan_under_load",
    "hookip_spring01": "spring01",
    "hookip_shades_fill": "shades",
    "hookip_shade_at": "shade_at",
    "hookip_shades_pack": "spark_band",
    "hookip_shade_warm": "shade_warm",
    "hookip_shade_lookup": "shade_lookup",
    "hookip_shade_steps_tier": "shade_steps_tier",
    "hookip_shade_clear": "_shade_clear",
    "hookip_spark_frame": "spark_frame",
    "hookip_spark_peak": "spark_peak",
    "hookip_spark_push": "spark_push",
    "hookip_spark_clear": "spark_clear",
    "hookip_spark_ring_info": "spark_ring_info",
    "hookip_spark_ring_peak": "spark_ring_peak",
    "hookip_spark_ring_sig": "spark_ring_sig",
    "hookip_spark_ring_frame": "spark_ring_frame",
    "hookip_layout_cols": "layout_cols",
    "hookip_resize_warm": "resize_warm",
    "hookip_resize_arm": "resize_arm",
    "hookip_resize_step": "resize_step",
    "hookip_resize_end": "resize_end",
    "hookip_resize_phase": "resize_phase",
    "hookip_resize_available": "resize_available",
    "hookip_resize_release": "resize_release",
    "hookip_resize_install": "resize_install",
    "hookip_resize_uninstall": "resize_uninstall",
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
# spring01 KEEPS ITS EXPORT (the C++ self-test and the standalone suite
# still call it, and an older bridge may ask for it) but THE APP NO LONGER
# USES IT: the bloom table now comes from shades(), whose table curve is an
# ease-out - the spring saturated before the last steps and wasted frames.
# Leaving it in the live set made api_report() claim a caller it does not
# have; test_native_fallback proves both directions.
# WHAT THE RUNNING APP REACHES. The launch bloom builds its table with ONE
# `shades()` call (measured: 4.9 us vs 14 us for six warm lookups across the
# FFI), and `shade_steps_tier()` picks the size from the CPU/RAM tier.
#
# The helper's WARM RING (shade_warm / shade_lookup / _shade_clear) and the
# one-shot shade_at / spark_band keep their exports and are exercised by
# tests/test_native_shader.py and the C++ suite, but the app has no per-frame
# gradient to read from them - so they are listed as UNREACHED rather than
# pretending a caller exists. A wrapper only counts as live when a real
# call site in hookip/ uses it.
#
# resize_arm / resize_step / resize_end keep their wrappers and exports (the
# live resize probe in tests/test_native_resize.py and the helper's own
# window proc call them directly), but the app does not call them from
# Python any more: the helper's own window proc (resize_wndproc in
# resize.rs, installed with resize_install) drives the whole gesture
# natively - see hookip/nativewin.py for why a Python ctypes WNDPROC cannot
# be used.
_LIVE_WRAPPERS = frozenset({"selfcheck", "plan_any_strategy",
                            "plan_under_load", "load_level", "set_load",
                            "set_tier", "hw_tier",
                            "shades", "shade_steps_tier", "spark_frame",
                            # THE SPARKLINE RING: proxy.py pushes each
                            # stats tick (spark_push / spark_clear on reset)
                            # and app.py draws the graph from the mirrored
                            # ring (spark_ring_info / _peak / _sig / _frame).
                            "spark_push", "spark_clear",
                            "spark_ring_info", "spark_ring_peak",
                            "spark_ring_sig", "spark_ring_frame",
                            "layout_cols",
                            "resize_warm", "resize_phase",
                            "resize_available", "resize_release",
                            "resize_install", "resize_uninstall",
                            # helper_kind() calls helper_info() and app.py /
                            # proxy.py call helper_kind() (the startup splash
                            # line and the retired-helper warning); listing
                            # helper_info as unreached was a false claim.
                            "helper_info"})


def format_unreached(names, limit=6):
    """Render the wrapped-but-unreachable list without an invisible cut.

    Diagnostics used to join only the first six names: with fifteen
    unreachable wrappers the row looked like those six were all, and the
    report under-stated its own evidence. Keep the short list and add the
    exact remainder count so the row never hides names.
    """
    names = [str(n) for n in (names or ())]
    if not names:
        return ""
    shown = ", ".join(names[:limit])
    more = len(names) - limit
    return shown + (f" (+{more} more)" if more > 0 else "")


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
    dll = _dll if _REFUSED else _load()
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
                "dll": "",
                "impl": nativeinfo.IMPL_UNKNOWN,
                "impl_name": "unknown", "language": "",
                "refused": _REFUSED or ""}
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
    # WHICH HELPER THIS IS (rust / cpp / unknown). A parity report that names
    # only a path cannot say which of the two implementations the numbers
    # came from - and "the Rust helper passed" vs "the C++ helper passed"
    # are different facts when BOTH satisfy the same ABI.
    _ident = nativeinfo.probe(dll)
    return {"present": present, "missing": missing,
            "unwrapped": unwrapped, "unreached": unreached,
            "heuristic": heuristic,
            "dll": path if dll is not None else "",
            "impl": _ident.get("impl", nativeinfo.IMPL_UNKNOWN),
            "impl_name": _ident.get("impl_name", "unknown"),
            "language": _ident.get("language", ""),
            "refused": _REFUSED or ""}


def _pe_export_table_names(path):
    """EVERY name in the PE export table of `path`, or an empty set.

    Read from the file with bounds checks on every offset (a malformed or
    truncated DLL gives what it safely can, never an exception). Only the
    export directory's own name-pointer array is followed - this is not a
    byte scan for "hookip_" strings, so a literal inside the code can
    never become an export. Used to find exports the bridge has NO wrapper
    for: GetProcAddress can only answer for names we already know."""
    names = set()
    try:
        with open(path, "rb") as fh:
            img = fh.read()
        if len(img) < 0x40 or img[:2] != b"MZ":
            return names
        pe = struct.unpack_from("<I", img, 0x3C)[0]
        if pe + 24 > len(img) or img[pe:pe + 4] != b"PE\x00\x00":
            return names
        nsec = struct.unpack_from("<H", img, pe + 6)[0]
        opt_size = struct.unpack_from("<H", img, pe + 20)[0]
        opt = pe + 24
        if opt_size < 112 or opt + opt_size > len(img):
            return names
        magic = struct.unpack_from("<H", img, opt)[0]
        if magic == 0x20B:
            ddir = opt + 112
        elif magic == 0x10B:
            ddir = opt + 96
        else:
            return names
        if ddir + 8 > len(img):
            return names
        exp_rva, exp_size = struct.unpack_from("<II", img, ddir)
        if not exp_rva or exp_size < 40:
            return names
        secs = []
        so = opt + opt_size
        for i in range(min(nsec, 96)):
            if so + i * 40 + 40 > len(img):
                return names
            vsize, vrva, rsize, rptr = struct.unpack_from(
                "<IIII", img, so + i * 40 + 8)
            secs.append((vrva, max(vsize, rsize), rptr))

        def _off(rva):
            for vrva, span, rptr in secs:
                if vrva <= rva < vrva + span:
                    off = rptr + (rva - vrva)
                    return off if 0 <= off < len(img) else None
            return None

        eo = _off(exp_rva)
        if eo is None or eo + 40 > len(img):
            return names
        nnames = struct.unpack_from("<I", img, eo + 24)[0]
        names_rva = struct.unpack_from("<I", img, eo + 32)[0]
        no = _off(names_rva)
        if no is None or nnames > 65536:
            return names
        for i in range(nnames):
            if no + i * 4 + 4 > len(img):
                break
            nrva = struct.unpack_from("<I", img, no + i * 4)[0]
            o = _off(nrva)
            if o is None:
                continue
            end = img.find(b"\x00", o)
            if end < 0 or end - o > 512:
                continue
            try:
                names.add(img[o:end].decode("ascii"))
            except UnicodeDecodeError:
                continue
    except (OSError, struct.error, ValueError):
        return names
    return names


def _exported_symbols(dll):
    """(names, reliable?) for the loaded DLL, read from its EXPORT TABLE.

    `dll` is the ctypes CDLL the bridge already loaded; `dll._handle` is
    the HMODULE, and GetProcAddress answers for exactly the symbols the
    DLL exports - so a name is "present" only when Windows itself can
    resolve it. Nothing is scanned in the file, so an ASCII string inside
    the code can no longer be mistaken for an export. The module's OWN
    export table is also read (from the file the loader names for the
    handle), so an export the bridge has NO wrapper for shows up in
    `unwrapped` - GetProcAddress alone can only ever confirm the names we
    already know, which made `unwrapped` impossible to fill. Anything that
    goes wrong returns (set(), False) and the caller falls back to the
    byte scan, which it then MARKS as a heuristic."""
    names = set()
    try:
        import ctypes
        from ctypes import wintypes as _wt
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetProcAddress.argtypes = [_wt.HMODULE, ctypes.c_char_p]
        k32.GetProcAddress.restype = ctypes.c_void_p
        k32.GetModuleFileNameW.argtypes = [_wt.HMODULE, _wt.LPWSTR, _wt.DWORD]
        k32.GetModuleFileNameW.restype = _wt.DWORD
        handle = getattr(dll, "_handle", None)
        if not handle:
            return names, False
        for name in _API_MAP:
            try:
                if k32.GetProcAddress(handle, name.encode("ascii")):
                    names.add(name)
            except (OSError, UnicodeEncodeError, ctypes.ArgumentError):
                return names, False
        try:
            _buf = ctypes.create_unicode_buffer(32768)
            if k32.GetModuleFileNameW(handle, _buf, 32768):
                names |= _pe_export_table_names(_buf.value)
        except (OSError, ValueError, ctypes.ArgumentError):
            pass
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
              "missing_symbols": [], "message": "",
              "impl": nativeinfo.IMPL_UNKNOWN, "impl_name": "unknown",
              "language": ""}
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
        # NAME THE HELPER: this used to say "the C++ helper" whatever was
        # loaded - and the shipping helper is the Rust one now. A retired
        # helper keeps its identity from the module that was retired.
        _id = nativeinfo.probe(_dll)
        report["impl"] = _id.get("impl", nativeinfo.IMPL_UNKNOWN)
        report["impl_name"] = _id.get("impl_name", "unknown")
        report["language"] = _id.get("language", "")
        _what = str(report["language"] or "native")
        report["message"] = (
            "HookIPNative.dll was retired this session ("
            + _REFUSED + "). HookIP keeps working on the pure-Python "
            "path; restart HookIP (or reinstall it) to try the " + _what
            + " helper again.")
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
        # WHICH IMPLEMENTATION THIS IS (rust / cpp / unknown) - reported so
        # a diagnostics row names the helper that actually loaded, not a
        # guess from the DLL's filename.
        _id = nativeinfo.probe(dll)
        report["impl"] = _id.get("impl", nativeinfo.IMPL_UNKNOWN)
        report["impl_name"] = _id.get("impl_name", "unknown")
        report["language"] = _id.get("language", "")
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
        _note_fallback("empty input")
        return None
    try:
        raw = bytes(data)
    except (TypeError, ValueError, OverflowError):
        # OverflowError: bytes(10**30) cannot allocate that length; a bad
        # caller value is a fallback, never an exception from this wrapper.
        _last_reason = "bad input"
        _note_fallback("other")
        return None
    if len(raw) > _UINT32_MAX:
        _last_reason = "bad input"
        _note_fallback("other")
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
    sends the record as one piece), or the whole return is None when the
    native planner is unavailable or rejected the record (the caller's
    Python path takes over). Same validation as parse_client_hello /
    fragment_chunk: a bad native answer falls back to Python rather than
    losing bytes.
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
    if fn is None:
        _last_reason = "native planner unavailable"
        _note_fallback("unavailable")
        return None
    if not data:
        _last_reason = "empty input"
        _note_fallback("empty input")
        return None
    try:
        raw = bytes(data)
    except (TypeError, ValueError, OverflowError):
        _last_reason = "bad input"
        _note_fallback("other")
        return None
    if not raw or len(raw) > _UINT32_MAX:
        _last_reason = "bad input"
        _note_fallback("other")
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
    # A COUNT BEYOND THE BUFFER WE HANDED THE HELPER IS A BROKEN ANSWER
    # (a shimmed/foreign DLL): indexing `offs[i]` past the ctypes array
    # raised IndexError out of this wrapper, which the connection path
    # reads as "plan in Python" only by luck. Refuse it the same way
    # plan_any_strategy does - before any indexing.
    if count < 0 or count > cap:
        _fault("native planner returned an invalid count")
        _note_fallback("invalid native answer")
        return None
    if count > 0:
        parts = []
        lengths = []
        pos = 0
        for i in range(count):
            off, ln = int(offs[i]), int(lens[i])
            if off != pos or ln <= 0 or off + ln > len(raw):
                _fault("native plan is not lossless")
                _note_fallback("invalid native answer")
                return None
            parts.append(raw[off:off + ln])
            lengths.append(ln)
            pos = off + ln
        if pos != len(raw):
            _fault("native plan is not lossless")
            _note_fallback("invalid native answer")
            return None
        # THE ONE no-whole-hostname rule (hotpath): plan_smart validated
        # losslessness only, so a hostile/foreign DLL could return one piece
        # covering the whole record (hostname included). Match
        # plan_any_strategy / fragment_chunk.
        if (info.has_sni and s is not None and e is not None
                and hotpath.pieces_carry_hostname(lengths, s, e)):
            _fault("native planner returned a whole-SNI chunk")
            _note_fallback("invalid native answer")
            return None
    if parts is None:
        # Parsed, but the helper produced NO plan. Same rule as the
        # combined planner below: for a record that needs NO split (no
        # hostname, or the zero-length sentinel) that is the helper doing
        # its job, not a fallback; only a record with a real hostname that
        # still got no plan is a genuine "no plan" fallback.
        if not info.has_sni or not host:
            _last_reason = ""
        else:
            _last_reason = "native produced no plan"
            _note_fallback("no plan")
    else:
        _last_reason = ""
    _ok()
    return ({"total": total, "sni_start": s, "sni_end": e, "host": host},
            parts)


def split_copy(data, offsets, lengths, out):
    """GIL-FREE split: copy the planned chunks of `data` into `out`.

    Returns ``([(out_offset, length), ...], total_bytes_copied)``: the
    chunks were written INTO the caller's writable buffer `out` and the
    pairs say where each landed (a tuple of positions, not memoryview
    objects - the old docstring promised "a list of memoryview slices"
    that the function never returned). None when the helper is
    unavailable, the ask is malformed (no helper, non-integer entries, an
    unwritable buffer), or the plan is not disjoint/ordered/in bounds -
    in which case the caller must use the plain slicing path.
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
    except (TypeError, ValueError, OverflowError):
        return None
    count = len(offs)
    if count == 0 or count != len(lens):
        return None
    # RANGE GUARD: ctypes c_uint32 MASKS huge/negative offsets and lengths
    # (2**32 became 0, -2**32 became 0), so a malformed plan copied from
    # offset 0 and reported success. Every entry must be an integer in
    # 0..UINT32_MAX; anything else is a malformed ask (None -> slice in
    # Python).
    try:
        offs = [int(v) for v in offs]
        lens = [int(v) for v in lens]
    except (TypeError, ValueError, OverflowError):
        return None
    if (any(v < 0 or v > _UINT32_MAX for v in offs)
            or any(v < 0 or v > _UINT32_MAX for v in lens)):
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
    # AN UNWRITABLE BUFFER (bytes, a read-only memoryview) IS REFUSED: the
    # old `from_buffer_copy` fallback wrote into a throwaway copy and still
    # returned success, so the caller's `out` stayed unchanged while the
    # answer claimed the record was copied into it. None means "slice in
    # Python", the contract every other malformed ask follows.
    try:
        _dst = (ctypes.c_ubyte * len(out)).from_buffer(out)
    except (TypeError, BufferError):
        return None
    try:
        total = int(fn(src, len(raw), off_arr, len_arr, count, _dst,
                       len(out), pos_arr, out_arr))
    except Exception as exc:  # noqa: BLE001 - fall back to Python slicing
        _fault(f"native split raised ({type(exc).__name__})")
        _note_fallback("call raised")
        return None
    if total == 0 or total > len(out):
        _note_fallback("invalid native answer")   # plan refused: slice in Python
        return None
    # validate the native output pairs before trusting them (a foreign DLL
    # could return positions past the caller's buffer)
    pairs = []
    for i in range(count):
        po, pl = int(pos_arr[i]), int(out_arr[i])
        if po < 0 or po + pl > len(out):
            _fault("native split returned an invalid pair")
            _note_fallback("invalid native answer")
            return None
        pairs.append((po, pl))
    _ok()
    return pairs, total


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
    # A BAD CALLER VALUE IS NOT A DLL FAULT: converting it inside the try
    # counted the caller's TypeError/OverflowError as a native failure and
    # three of them retired a healthy helper (same rule as spring01()).
    try:
        want = int(level)
    except (TypeError, ValueError, OverflowError):
        return 0
    try:
        lvl = int(fn(want))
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
    _ok()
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


# ---- THE MACHINE'S HARDWARE TIER ------------------------------------------
# 0 weak, 1 mid, 2 strong - the perf profile's low/mid/high, mirrored into
# the helper ONCE at startup. NOT the runtime load level above: the two are
# opposite ideas that share the numbers 0..2. The helper uses the tier to
# pick a cheaper shape on a weak machine (see hookip_native.h) and to answer
# hookip_shade_steps_tier(-1, base) without the caller passing a tier.
# The name <-> number mapping lives in nativeinfo (one source).
_TIER_NAMES = nativeinfo.TIER_NAMES


def set_tier(tier):
    """Mirror the machine's CPU/RAM HARDWARE tier into the helper.

    0 weak, 1 mid, 2 strong. Called once at startup from perf.Profile.
    Returns the stored tier, or -1 when the helper is unavailable or older
    than this export (the caller then keeps its own rule, exactly as it did
    before the tier existed)."""
    if _REFUSED:
        return -1
    dll = _load()
    if dll is None:
        return -1
    fn = getattr(dll, "hookip_set_tier", None)
    if fn is None:
        return -1
    # A BAD CALLER VALUE IS NOT A DLL FAULT (see set_load above).
    try:
        want = int(tier)
    except (TypeError, ValueError, OverflowError):
        return -1
    try:
        got = int(fn(want))
    except Exception:      # noqa: BLE001 - optional accelerator
        _fault("native set_tier raised")
        return -1
    global _HW_TIER
    _HW_TIER = got
    _ok()
    return got


def hw_tier():
    """The hardware tier the helper currently holds.

    Answered from the Python mirror set_tier() keeps (a ctypes crossing for
    a one-word read is more than the answer is worth), falling back to the
    live call when the mirror was never set. -1 means unknown / unavailable."""
    if _REFUSED:
        return -1
    if _HW_TIER >= 0:
        return int(_HW_TIER)
    # _load(), not the bare `_dll`: like set_load() above, the first caller
    # in a fresh process must not see "unknown" merely because nothing else
    # loaded the helper yet (the DLL's own default tier is mid = 1).
    dll = _load()
    if dll is None:
        return -1
    fn = getattr(dll, "hookip_tier", None)
    if fn is None:
        return -1
    try:
        got = int(fn())
    except Exception:      # noqa: BLE001
        return -1
    _ok()
    return got


def hw_tier_name():
    """``"low"``, ``"mid"``, ``"high"`` or ``"unknown"`` - a label for a log."""
    return nativeinfo.tier_name(hw_tier())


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
    if dll is None:
        _note_fallback("unavailable")
        return None
    fn = getattr(dll, "hookip_plan_load", None)
    if fn is None:
        _note_fallback("unavailable")
        return None
    if not data:
        _last_reason = "empty input"
        _note_fallback("empty input")
        return None
    try:
        raw = bytes(data)
    except (TypeError, ValueError, OverflowError):
        _last_reason = "bad input"
        _note_fallback("other")
        return None
    if len(raw) > _UINT32_MAX:
        _last_reason = "bad input"
        _note_fallback("other")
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
    if rc < 0 or count > cap:
        # A malformed/foreign helper can report more pieces than the buffer
        # it was handed; indexing past `cap` used to raise IndexError out of
        # this wrapper and bypass the fault breaker.
        _fault("native load planner returned an invalid count")
        _note_fallback("invalid native answer")
        return None
    if count <= 0:
        _ok()                           # valid decline (cold) - not a fault
        _note_fallback("no plan")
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
        except (TypeError, ValueError, OverflowError, IndexError):
            s, e = None, None
        if s is not None and e is not None \
                and hotpath.pieces_carry_hostname(lengths, s, e):
            _fault("native load plan carries the whole hostname")
            _note_fallback("invalid native answer")
            return None
    _ok()
    return parts


_ANY_SAFE = 65543           # 5 + 3 + up to 65535: the structural ceiling
# PER-THREAD SCRATCH BUFFERS. plan_any_strategy runs on every proxy worker
# thread. One shared buffer pair needed a lock around the native call, which
# serialised every worker (measured: 1 thread 87k plans/s, 2 threads 46k/s,
# 8 threads 50k/s - slower than the pure-Python fallback under load). Each
# thread now owns its pair, so native calls run in parallel. Persistent
# growth is capped at _ANY_TL_MAX entries (two uint32 arrays = 64 KB per
# thread); a larger record allocates ephemeral arrays for that call only.
_ANY_LOCAL = threading.local()
_ANY_TL_MAX = 8192

# WHERE THE CHEAP ARRAY COPY STOPS BEING CHEAP. `bytes(arr)` copies the
# whole capacity, so its cost grows with the LARGEST record this thread
# ever planned (the scratch buffers never shrink). Measured crossover on
# this build: below ~4096 entries the full copy wins by 0.2-0.4 us, above
# it string_at wins and by 8000 entries the copy is already slower. The
# two produce IDENTICAL tuples (asserted in test_native.py), so the
# choice is purely cost.
_ARRAY_COPY_MAX = 4096


def _array_bytes(arr, count, cap):
    """The first ``count`` entries of a ctypes array, as raw bytes.

    Two ways to read it, and the size decides which is cheaper:
    ``bytes(arr)`` copies the WHOLE array then slices, ``ctypes.string_at``
    copies only what is asked for. On a small array the first is faster;
    on one grown by a big record it is catastrophically slower (32.5 us
    against 1.2 us at the 64 KB ceiling, on EVERY later connection)."""
    if cap <= _ARRAY_COPY_MAX:
        return bytes(arr)[:count * 4]
    return ctypes.string_at(arr, count * 4)


def _strategy_buffers(cap):
    """Per-thread reusable ctypes scratch buffers for plan_any_strategy.

    Allocating two 4096-entry arrays per connection cost ~0.9 us of the
    call and produced two throwaway Python lists. Plans are consumed
    immediately by the caller, so one buffer pair per thread (grown on
    demand) is enough and needs no lock. Persistent growth stops at
    _ANY_TL_MAX entries; a larger record gets ephemeral arrays for that
    call, keeping worst-case worker memory bounded.
    """
    buf = getattr(_ANY_LOCAL, "buf", None)
    if buf is None:
        buf = {"offs": None, "lens": None, "info": _Info(), "cap": 0}
        _ANY_LOCAL.buf = buf
    if cap > _ANY_TL_MAX:
        return ((ctypes.c_uint32 * cap)(), (ctypes.c_uint32 * cap)(),
                buf["info"])
    if buf["cap"] < cap:
        buf["offs"] = (ctypes.c_uint32 * cap)()
        buf["lens"] = (ctypes.c_uint32 * cap)()
        buf["cap"] = cap
    return buf["offs"], buf["lens"], buf["info"]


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

    ADAPTIVE SWITCHING (the helper degrades, the Python path keeps the
    bypass on): a ctypes call that RAISES - a corrupted stack, an AV shim
    mangling arguments, a wrong calling convention in a foreign DLL - is
    not retried on every connection. The first hard failure retires the
    helper for the session through ``refuse()`` (the same switch the self-
    test failure uses; ``_fault()`` still counts it, so Diagnostics shows
    the cause), and every later connection goes straight to Python until
    the app restarts. A malformed ANSWER (a non-lossless plan) still needs
    the full ``_FAULT_LIMIT`` consecutive faults, because it can be one
    odd record rather than a broken DLL.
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
    cdll_fn = getattr(dll, "hookip_plan_strategy", None)
    if cdll_fn is None:
        _last_reason = "native planner unavailable"
        _note_fallback("unavailable")
        return None
    if not data:
        # AN EMPTY RECORD IS A REAL INPUT, not a caller bug: the proxy
        # asks fragment() about a zero-length first flight and gets [b'']
        # back. Returning None silently left the Diagnostics row saying
        # "Python path used: (nothing)" while the helper had declined,
        # which is indistinguishable from "the helper is missing".
        _last_reason = "empty input"
        _note_fallback("empty input")
        return None
    try:
        raw = bytes(data)
        sid = int(strategy)
        n = max(1, min(255, int(chunk_size)))
    except (TypeError, ValueError, OverflowError):
        _last_reason = "bad input"
        _note_fallback("other")
        return None
    if not raw or len(raw) > _UINT32_MAX:
        _last_reason = "bad input"
        _note_fallback("other")
        return None
    cap = min(_ANY_SAFE, len(raw) + 4)
    nraw = len(raw)
    # Short plans hold the GIL (PyDLL) to avoid the release/reacquire
    # convoy measured under worker concurrency; long records keep CDLL so a
    # pathological huge plan cannot stall other threads. A test-injected
    # fake DLL is not _PLAN_FAST_SOURCE and therefore always uses its own
    # hookip_plan_strategy.
    fn = cdll_fn
    _h = getattr(dll, "_handle", None)
    if (_PLAN_FAST is not None and _h is not None
            and _h == getattr(_PLAN_FAST_SOURCE, "_handle", None)
            and nraw <= _PYPLAN_MAX_BYTES):
        fn = _PLAN_FAST
    offs, lens, info = _strategy_buffers(cap)
    # The per-thread buffers NEVER shrink, so after one large record `cap`
    # (this record's own bound) is much smaller than the ctypes arrays'
    # actual capacity. `_array_bytes` chooses its copy strategy by the ARRAY
    # size; passing the requested `cap` made every later small record take
    # the whole-array `bytes()` copy again - the exact 27x slowdown the
    # grown-buffer optimisation exists to avoid.
    buf_cap = len(offs)
    # THE STRUCT IS REUSED, SO CLEAR IT FIRST. `info` still holds whatever
    # the PREVIOUS record on this thread parsed to. The decline check below
    # reads `total` to tell "parsed but not plannable" from "not a
    # ClientHello", and a helper that returned 0 without writing the struct
    # at all (an early return on a null/zero-capacity argument, or a
    # different build) would otherwise leave the PREVIOUS record's offsets
    # in place - reporting the wrong reason, or worse, attributing a decline
    # to a record that never parsed. Zeroing costs four stores and makes the
    # test independent of what the helper wrote.
    info.total = 0
    info.sni_start = 0
    info.sni_end = 0
    info.has_sni = 0
    buf = raw      # c_char_p takes the bytes buffer directly
    try:
        rc = int(fn(sid, buf, nraw, 1 if allow_partial else 0, n,
                    ctypes.byref(info), offs, lens, cap))
    except Exception as exc:  # noqa: BLE001 - native failure = fallback
        _fault(f"native strategy planner raised ({type(exc).__name__})")
        _note_fallback("call raised")
        # A RAISING ctypes call is a BROKEN helper, not a bad record:
        # retire it now instead of paying the same failing call on the
        # next connection (and the next) until three faults accumulate.
        # refuse() keeps the first cause and resets the load/tier mirrors.
        refuse(f"native call raised ({type(exc).__name__})")
        return None
    if rc < 1:
        # A DECLINE IS NOT A REJECTION. `hookip_plan_strategy` answers
        # 0 both for "this is not a ClientHello" and for "I parsed it
        # but will not plan it" (no SNI, a zero-length host_name, a
        # record shorter than the planner's own minimum). The two are
        # told apart by the struct the parse left behind - the parser
        # zeroes it on entry and fills it on success, so a parse
        # failure leaves total == 0 and a decline leaves a VALID
        # parse. This holds for BOTH implementations of the helper
        # (the C++ source and the Rust crate); the fix lives here, in
        # the one bridge they share, so they cannot drift apart.
        #
        # The bridge used to call both "rejected the record", so an
        # ordinary IP-literal host or ECH-only client reported a
        # BROKEN RECORD on every connection and the Diagnostics row
        # pointed at a fault that was never there. The vocabulary
        # already has a "no sni" bucket for exactly this case.
        if int(info.total) > 0:
            if int(info.has_sni) == 0:
                _last_reason = "native planner declined a no-SNI record"
                _note_fallback("no sni")
            else:
                # parsed WITH a hostname but still unplannable: the
                # hostname is empty or the record is too short for a
                # plan. Keep the specific kind so the Diagnostics row
                # names it.
                if int(info.sni_end) <= int(info.sni_start):
                    _last_reason = "native planner declined an empty SNI"
                    _note_fallback("empty sni")
                else:
                    _last_reason = "native produced no plan"
                    _note_fallback("no plan")
        else:
            _last_reason = "native rejected the record"
            _note_fallback("rejected")
        return None
    total = int(info.total)
    is_sni = int(info.has_sni)
    s, e = int(info.sni_start), int(info.sni_end)
    count = rc - 1
    # A count beyond the buffer we handed the helper is a broken
    # answer (a shimmed/foreign DLL): reading it would unpack past
    # the end of the ctypes array. Treat as a fault and fall back.
    if count < 0 or count > cap:
        _fault("native strategy planner returned an invalid count")
        _note_fallback("invalid native answer")
        return None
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
        # ONE pass, consumed before the next call on this thread can
        # overwrite the buffers (they are thread-local, so no other worker
        # can touch them).
        #
        # BULK-DECODE the two arrays instead of indexing them per
        # element. memoryview() does not support ctypes arrays on this
        # build ("<L" is rejected), and arr[i] hands back a ctypes
        # proxy that int() then unboxes - measured 2.4 us per 47-piece
        # plan, 9.3 us inside the loop once slicing is included.
        # struct.unpack over the array's bytes is the same values in
        # 0.6 us.
        #
        # HOW THE ARRAY'S BYTES ARE READ DEPENDS ON ITS SIZE, and that
        # is not a micro-optimisation. `bytes(offs)` materialises the
        # WHOLE array - whose capacity grew to the LARGEST record this
        # thread ever planned and never shrinks - then slices the
        # first count*4 bytes. After one 64 KB record every later
        # connection paid that copy for nothing: measured 32.5 us
        # against 1.2 us for ctypes.string_at, i.e. 27x slower on the
        # hot path, forever. string_at is slower on a SMALL array
        # (0.9 us vs 0.5), so the cheap copy is kept exactly where it
        # wins and swapped out where it does not.
        off_list = struct.unpack(f"<{count}I",
                                 _array_bytes(offs, count, buf_cap))
        len_list = struct.unpack(f"<{count}I",
                                 _array_bytes(lens, count, buf_cap))
        # THE CONTIGUOUS CASE IS THE COMMON ONE. Every native plan
        # walks the record from 0 with no gaps, so the second offset
        # is the only "is it contiguous" test needed: if the first
        # piece starts at 0 and the second starts where the first
        # ends, the remaining boundaries are checked by the slicing
        # loop below (which reconstructs the same prefix). Anything
        # else takes the strict per-piece path - a shortcut, never a
        # relaxation: both paths enforce "no gaps, no overlap, every
        # piece positive, the pieces rebuild the record exactly".
        # EVERY offset is checked against the cumulative lengths, not just
        # the first two: a foreign helper could return valid first offsets
        # and corrupt later ones, which the old two-field shortcut ignored.
        if count == 1:
            expected_offs = (0,)
        else:
            from itertools import accumulate
            expected_offs = (0,) + tuple(accumulate(len_list[:-1]))
        contiguous = off_list == expected_offs
        if contiguous:
            pos = 0
            for ln in len_list:
                if ln <= 0 or pos + ln > nraw:
                    _fault("native strategy plan is not lossless")
                    _note_fallback("invalid native answer")
                    return None
                parts.append(raw[pos:pos + ln])
                pos += ln
        else:
            for ln, off in zip(len_list, off_list):
                if ln <= 0 or off != pos or pos + ln > nraw:
                    _fault("native strategy plan is not lossless")
                    _note_fallback("invalid native answer")
                    return None
                parts.append(raw[pos:pos + ln])
                pos += ln
    if total < 0 or total > nraw:
        _fault("native strategy planner returned an invalid total")
        _note_fallback("invalid native answer")
        return None
    v = None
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
        # The helper parsed the record and produced NO pieces. That is a
        # normal answer for a record that needs NO split (no hostname, or
        # the zero-length host_name sentinel): the caller sends it whole
        # and nothing fell back. Counting those as "no plan" painted every
        # IP-literal / ECH-only handshake in Diagnostics as "Python path
        # used" while the helper had done the entire job. Only a record
        # that HAS a real hostname (decoded to a non-empty `v`) and still
        # got no plan is a genuine fallback.
        if not v:
            _last_reason = ""
        else:
            _last_reason = "native produced no plan"
            _note_fallback("no plan")
    else:
        if pos != nraw:
            _fault("native strategy plan is not lossless")
            _note_fallback("invalid native answer")
            return None
        # THE ONE no-whole-hostname rule (hotpath), applied to the
        # piece lengths this call already decoded - no len() call per
        # piece. The rule used to be written out here AND in tlsfrag,
        # so a fix could land on one copy only.
        if (is_sni and s is not None and e is not None
                and hotpath.pieces_carry_hostname(len_list, s, e)):
            _fault("native strategy plan carries the whole hostname")
            _note_fallback("invalid native answer")
            return None
        _last_reason = ""
    _ok()
    return ({"total": total, "sni_start": s, "sni_end": e, "host": v},
            parts or None)


def _spring_py(t):
    """Python fallback for the native critically damped spring curve.

    BIT-IDENTICAL TO hookip_spring01 in BOTH native builds: t <= 0 and NaN
    are 0.0, t >= 1 is 1.0 EXACTLY, and the formula only runs between.
    The old fallback clamped the INPUT to 1.0 and then ran the formula
    there, which is 1 - 9*e^-8 = 0.9969808363488774 - NOT 1.0. So a source
    run (no DLL yet -> this function) and a packaged run (the DLL) disagreed
    about the last frame of the launch animation, and the curve's documented
    endpoint "1 at t=1" was false in the fallback. The two native builds
    already return 1.0 here; this was the only copy that did not.
    """
    try:
        v = float(t)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if not (v > 0.0):            # <= 0, and NaN (every compare is false)
        return 0.0
    if v >= 1.0:
        return 1.0
    import math
    x = 8.0 * v
    r = 1.0 - (1.0 + x) * math.exp(-x)
    if not (r > 0.0):
        r = 0.0
    if r > 1.0:
        r = 1.0
    return r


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
                val = min(1.0, max(0.0, float(fn(x))))
            except (TypeError, ValueError, OverflowError):
                _fault("native spring curve raised")
            else:
                _ok()
                return val
    return _spring_py(t)


# The warm ring's sentinel: a lookup that answers this is not in the cache.
_SHADE_LOOKUP_COLD = 0xFFFFFFFF


def shade_warm(from_rgb, to_rgb, steps):
    """PRE-REDRAW ONCE: build and keep the gradient table in the helper.

    Returns the number of steps (== the clamped steps) or None when the
    helper is unavailable / the ring was busy. After this returns, every
    frame of the gradient is `shade_lookup` - one array read in C++, no
    formula and no per-frame table.

    NOTE: the app has no per-frame gradient and does not call this. Its one
    gradient (the launch bloom) is built once with `shades()`; six lookups
    across the FFI measured slower than that one call. This is a native API
    the suite exercises for any caller that really redraws a gradient.
    """
    a = _shade_rgb_arg(from_rgb, "from_rgb")
    b = _shade_rgb_arg(to_rgb, "to_rgb")
    n = _shade_steps(steps)
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_shade_warm", None) if dll is not None else None
    if fn is None:
        return None
    try:
        got = int(fn(a, b, n))
    except (TypeError, ValueError, OverflowError):
        _fault("native warm shade raised")
        return None
    if got != n:
        return None
    _ok()
    return got


def shade_lookup(from_rgb, to_rgb, steps, index, fraction=False):
    """REDRAW from the warm table: one array read, or a fraction shade.

    `fraction=False`: `index` is a step index (clamped to the table).
    `fraction=True`:  `index` is a 0..65535 weight - the curve's fill wants
    a colour at an arbitrary height, not at a step; the answer is the same
    ease-out at that t.

    Returns 0xRRGGBB, or None when the helper is missing / the table is
    cold / a bad argument was passed (the caller then uses _shade_py).
    """
    try:
        a = _shade_rgb_arg(from_rgb, "from_rgb")
        b = _shade_rgb_arg(to_rgb, "to_rgb")
        n = _shade_steps(steps)
    except (TypeError, ValueError, OverflowError):
        # docstring contract: a bad argument returns None (caller uses
        # _shade_py) - it used to raise ValueError out of this wrapper
        return None
    try:
        idx = int(index)
    except (TypeError, ValueError, OverflowError):
        return None
    if fraction:
        idx = 0 if idx < 0 else (65535 if idx > 65535 else idx)
    else:
        # CLAMP to the table before crossing: a huge index wrapped at the
        # ctypes c_uint32 boundary and returned the FIRST shade instead of
        # the last one (the table is n entries: 0..n-1).
        idx = 0 if idx < 0 else (n - 1 if idx >= n else idx)
    dll = None if _REFUSED else _load()
    fn = (getattr(dll, "hookip_shade_lookup", None)
          if dll is not None else None)
    if fn is None:
        return None
    try:
        got = int(fn(a, b, n, 1 if fraction else 0, idx))
    except (TypeError, ValueError, OverflowError):
        _fault("native warm shade lookup raised")
        return None
    if got == _SHADE_LOOKUP_COLD:
        _ok()
        return None
    _ok()
    return got & 0xFFFFFF


def shade_steps_tier(level, base_steps):
    """The table resolution this CPU/RAM HARDWARE tier can afford.

    `level` is the perf profile's tier: 0 = weak, 1 = mid, 2 = strong - NOT
    the runtime LOAD level set_load mirrors (0 idle .. 2 struggling). The
    two share the numbers 0..2 and mean opposite things; keep them apart.

    The ladder is measured, not guessed (see the Rust table): the launch
    gradient shows 3 distinct shades at 3 steps with NO wasted repaint, and
    5 distinct at 6 steps (the design size) with one. Past 6 every extra
    step costs a repaint per card for one colour level at most, so strong
    does NOT buy a finer table - weak gets the lean 3-step table, mid and
    strong keep the design size. Falls back to the identical Python rule
    when the helper is unavailable.

    A NEGATIVE `level` MEANS "THIS MACHINE": the answer comes from the
    hardware tier set with set_tier(), NOT from the argument (the helper
    does the same, and the fallback resolves it through hw_tier() so both
    sides agree).
    """
    try:
        n = _shade_steps(base_steps)
        lvl = int(level)
    except (TypeError, ValueError, OverflowError):
        return None
    if lvl < 0:
        lvl = hw_tier()
        if lvl < 0:
            lvl = 1             # unknown machine: the mid rung's rule
    # BOUND the tier before crossing: a huge level wrapped at c_uint32 (2**40
    # arrived as 0 = weak) and disagreed with the Python fallback below.
    if lvl > 2:
        lvl = 2
    dll = None if _REFUSED else _load()
    fn = (getattr(dll, "hookip_shade_steps_tier", None)
          if dll is not None else None)
    if fn is not None:
        try:
            got = int(fn(lvl, n))
        except (TypeError, ValueError, OverflowError):
            _fault("native shade tier raised")
        else:
            # THE HEADER PROMISES 2..HOOKIP_SHADE_MAX_STEPS. A foreign or
            # damaged helper answering outside that is refused and counted,
            # and the Python rule below answers instead of handing the app
            # a step count it would index a table with.
            if 2 <= got <= _SHADE_MAX_STEPS:
                _ok()
                return got
            _fault("native shade tier returned an out-of-range step count")
    out = 3 if (lvl == 0 and n >= 4) else n
    return 2 if out < 2 else (_SHADE_MAX_STEPS if out > _SHADE_MAX_STEPS
                              else out)


def _shade_clear():
    """Drop every warm table (the test/proof seam for a cold lookup)."""
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_shade_clear", None) if dll is not None else None
    if fn is None:
        return False
    try:
        fn()
    except (TypeError, ValueError, OverflowError):
        _fault("native shade clear raised")
        return False
    _ok()
    return True


def spark_band(a_rgb, b_rgb):
    """A 3-step R,G,B band for a gradient fill (`#rrggbb` strings, or None).

    The packed-table reader: all nine bytes in ONE crossing, then slice and
    format. The app's graph does NOT use this - its baseline is the plain
    theme.SPARK_BASE colour it always had, and an earlier 3-shade band
    silently changed the picture. Kept as the packed-table export the
    suite tests.
    Falls back to the identical Python arithmetic when the helper is
    unavailable."""
    table = None
    if not _REFUSED:
        try:
            table = shades_packed(a_rgb, b_rgb, 3)
        except ValueError:
            table = None
    if table is None:
        try:
            rgb3 = [_shade_py(a_rgb, b_rgb, k / 2.0) for k in range(3)]
        except (TypeError, ValueError, OverflowError):
            return None
        return tuple("#%06x" % c for c in rgb3)
    return tuple("#%06x" % ((table[k * 3] << 16) | (table[k * 3 + 1] << 8)
                            | table[k * 3 + 2]) for k in range(3))


def _ease_out01(t):
    """Python fallback for the native table curve: 1 - (1-t)^3."""
    try:
        x = min(1.0, max(0.0, float(t)))
    except (TypeError, ValueError, OverflowError):
        return 0.0
    u = 1.0 - x
    return 1.0 - u * u * u


def _shade_py(from_rgb, to_rgb, t):
    """One blended 0xRRGGBB shade - the EXACT arithmetic the DLL uses.

    Round-half-up per channel on a 0..255 mix, with the curve clamped to
    0..1 first. Kept byte-identical to _mix_channel() in the C++ so a source
    run and a packaged run cannot animate different colours.
    """
    k = _ease_out01(t)
    out = 0
    for shift in (16, 8, 0):
        a = (int(from_rgb) >> shift) & 0xFF
        b = (int(to_rgb) >> shift) & 0xFF
        v = a + (b - a) * k
        ch = 0 if not v > 0.0 else (255 if v >= 255.0 else int(v + 0.5))
        out |= ch << shift
    return out


def _shade_rgb_arg(value, name):
    """Validate a 0xRRGGBB colour, or raise ValueError."""
    try:
        rgb = int(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"{name} must be a 0xRRGGBB integer") from None
    if not 0 <= rgb <= 0xFFFFFF:
        raise ValueError(f"{name} must be a 0xRRGGBB integer")
    return rgb


# The DLL's documented clamp (HOOKIP_SHADE_MAX_STEPS); the Python path
# applies the SAME rule so a table never has a different length by path.
_SHADE_MAX_STEPS = 64


def _shade_steps(steps):
    try:
        n = int(steps)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("steps must be an integer") from None
    return 2 if n < 2 else (_SHADE_MAX_STEPS if n > _SHADE_MAX_STEPS else n)


def shades(from_rgb, to_rgb, steps):
    """PRE-REDRAW: the whole shade table in ONE call.

    Returns a list of `steps` 0xRRGGBB ints, or None when the helper is not
    available (the caller then builds the identical table with _shade_py).
    Every colour is validated here, so a bad argument is the CALLER's
    ValueError whichever path runs - never a silent zero table.
    """
    a = _shade_rgb_arg(from_rgb, "from_rgb")
    b = _shade_rgb_arg(to_rgb, "to_rgb")
    n = _shade_steps(steps)
    # _load() (not the bare global): the first shade after startup must not
    # report "native unavailable" just because nothing loaded the helper
    # yet - the cold-start bug this file already fixed once for split_copy.
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_shades_fill", None) if dll is not None else None
    if fn is None:
        return None
    buf = (ctypes.c_uint32 * n)()
    try:
        got = int(fn(a, b, n, buf))
    except (TypeError, ValueError, OverflowError):
        _fault("native shade table raised")
        return None
    if got != n:
        # a short/odd answer is a broken helper, not something to index past
        _fault("native shade table returned the wrong length")
        return None
    _ok()
    return [int(buf[i]) for i in range(n)]


def shade_at(from_rgb, to_rgb, t):
    """REDRAW: the shade for ONE frame, or None when the helper is absent."""
    a = _shade_rgb_arg(from_rgb, "from_rgb")
    b = _shade_rgb_arg(to_rgb, "to_rgb")
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_shade_at", None) if dll is not None else None
    if fn is None:
        return None
    try:
        f = float(t)
    except (TypeError, ValueError, OverflowError):
        return None                 # a bad t is the caller's, not the DLL's
    try:
        got = int(fn(a, b, f)) & 0xFFFFFF
    except (TypeError, ValueError, OverflowError):
        _fault("native frame shade raised")
        return None
    _ok()
    return got


def shades_packed(from_rgb, to_rgb, steps):
    """PRE-REDRAW for a pixel consumer: one bytes() of R,G,B per step.

    The layout PhotoImage.put()/a canvas fill list wants, produced in C++
    with no per-entry Python object. None when the helper is unavailable.
    """
    a = _shade_rgb_arg(from_rgb, "from_rgb")
    b = _shade_rgb_arg(to_rgb, "to_rgb")
    n = _shade_steps(steps)
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_shades_pack", None) if dll is not None else None
    if fn is None:
        return None
    buf = (ctypes.c_ubyte * (n * 3))()
    try:
        got = int(fn(a, b, n, buf, n * 3))
    except (TypeError, ValueError, OverflowError):
        _fault("native packed shade table raised")
        return None
    if got != n:
        _fault("native packed shade table returned the wrong length")
        return None
    _ok()
    return bytes(buf)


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
        _note_fallback("empty input")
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
        _last_reason = "bad input"
        _note_fallback("other")
        return None
    # same clamp as plan_smart / plan_any_strategy: negative or >255 chunk
    # sizes used to reach the DLL as their u32 wrap (2**32 -> 0, -1 ->
    # 0xFFFFFFFF) and disagree with the Python fallback
    n = max(1, min(255, n))
    if not raw:
        _last_reason = "empty input"
        _note_fallback("empty input")
        return None
    if len(raw) > _UINT32_MAX:
        _last_reason = "bad input"
        _note_fallback("other")
        return None
    info = parse_client_hello(raw)
    if info is None:
        # parse_client_hello already recorded its OWN fallback reason/count;
        # overwriting it with 'no sni' double-counted the same record
        return None
    if info.get("sni_start") is None:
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
    if count < 0 or count > cap:
        # MORE PIECES THAN THE CAPACITY WE HANDED THE HELPER IS A BROKEN
        # ANSWER, not a decline (a decline is exactly 0). Count it as the
        # fault it is instead of hiding it under "no plan".
        _fault("native fragmenter returned an invalid count")
        _note_fallback("invalid native answer")
        return None
    if count == 0:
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


# THE SPARKLINE FRAME: the plot box cannot carry more points than this
# (mirrors HOOKIP_SPARK_MAX_POINTS in native/hookip_native.h).
_SPARK_MAX_POINTS = 512


def _spark_flat(samples):
    """The ring as one flat `array('f')` of (up, down, up, down, ...).

    Measured: `array('f', [flattened list])` is 35 us for 720 samples, the
    cheapest conversion this side can do - the tuple-of-tuples ring has to
    become C floats once per frame for the native path to win (the Python
    frame it replaces costs ~160 us). None on a bad/unconvertible ring so
    the caller keeps the Python frame.
    """
    try:
        count = len(samples)
        flat = array.array("f", [v for pair in samples for v in pair])
    except (TypeError, ValueError, OverflowError):
        return None
    # EXACTLY TWO FLOATS PER SAMPLE: the native call reads `2 * count`
    # values from this buffer, so a short buffer is an out-of-bounds read
    # and a longer one (a row with three numbers) silently pairs the wrong
    # columns into the curve. Both mean "not a ring" -> keep the Python
    # frame instead of drawing a different picture.
    if count < 1 or len(flat) != count * 2:
        return None
    return flat


def spark_frame(samples, max_points, w, h, peak):
    """PRE-REDRAW + REDRAW for the throughput graph: ONE call per frame.

    `samples` is the stats ring (a sequence of (up, down) pairs), `w`/`h`
    are the plot box in pixels (already minus the 8 px padding, exactly as
    `_draw_spark` measures them) and `peak` is the caller's hysteresis
    scale (>= 1).

    Returns `(coords_up, coords_down)` - two flat `x, y, x, y, ...` float
    lists ready for Tk's `create_line` - or None when the helper is
    unavailable or refused (the caller then keeps its Python frame).
    Never raises: a bad ring is the caller's fallback, not an app crash.
    """
    try:
        n = len(samples)
        target = int(max_points)
        wf = float(w)
        hf = float(h)
        pk = float(peak)
    except (TypeError, ValueError, OverflowError):
        return None
    if n < 2 or target <= 0 or n > _UINT32_MAX or target > _UINT32_MAX:
        # max_points past u32 USED to wrap at the ctypes boundary (2**32+180
        # arrived as 180) and returned a frame for a bogus target
        return None
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_spark_frame", None) if dll is not None else None
    if fn is None:
        return None
    flat = _spark_flat(samples)
    if flat is None:
        return None
    cap = min(target, _SPARK_MAX_POINTS, n)
    if cap <= 0:
        return None
    # `cast` to the array's own buffer: the array stays alive for the call,
    # and the pointer costs ~1 us (a c_float array copy would cost 60+ us).
    src = ctypes.cast(flat.buffer_info()[0], ctypes.POINTER(ctypes.c_float))
    ou = (ctypes.c_double * (cap * 2))()
    od = (ctypes.c_double * (cap * 2))()
    try:
        got = int(fn(src, n, target, wf, hf, pk, ou, od, cap))
    except (TypeError, ValueError, OverflowError):
        _fault("native spark frame raised")
        return None
    # A ZERO IS THE DOCUMENTED REFUSAL, NOT A FAULT: the header promises 0
    # when the series cannot be drawn (a ring that does not fit the caller's
    # buffers, a decimation target above HOOKIP_SPARK_MAX_POINTS, a
    # zero/NaN plot box) and the caller keeps its Python frame. Counting
    # that as a helper fault retired a HEALTHY helper after three refused
    # calls ("native spark frame returned a bad point count (3 in a row)") -
    # the same caller-argument misattribution spring01 already avoids.
    if got == 0:
        _ok()
        return None
    # ONE point is a VALID answer (a ring shorter than the target with a
    # tiny target): treating it as a fault would blame the DLL for a
    # caller's argument too. Only a NEGATIVE or IMPOSSIBLE (> cap) count
    # is a broken answer.
    if got < 0 or got > cap:
        _fault("native spark frame returned a bad point count")
        return None
    _ok()
    # array('d').frombytes is the fast decode: ~5 us for 360 doubles vs
    # ~26 us for list(ctypes_array).
    stride = got * 2 * 8
    cu = array.array("d")
    cu.frombytes(ctypes.string_at(ou, stride))
    cd = array.array("d")
    cd.frombytes(ctypes.string_at(od, stride))
    return list(cu), list(cd)


def spark_peak(samples):
    """The graph's scale: max(up, down) over the ring (contract parity).

    NOT ROUTED BY THE APP: measured, the native scan is SLOWER than the
    Python `max()` (54 us vs 38 us for 720 samples) because the ring has
    to be flattened into a float buffer first - the flatten alone costs
    more than the generator it would replace. The export stays for ABI
    parity and the native tests, and is listed as unreached by api_report.

    Returns a float (>= 0, always finite) or None when the helper is
    unavailable or refused.
    """
    try:
        n = len(samples)
    except TypeError:
        return None
    if n <= 0 or n > _UINT32_MAX:
        return None
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_spark_peak", None) if dll is not None else None
    if fn is None:
        return None
    flat = _spark_flat(samples)
    if flat is None:
        return None
    src = ctypes.cast(flat.buffer_info()[0], ctypes.POINTER(ctypes.c_float))
    try:
        got = float(fn(src, n))
    except (TypeError, ValueError, OverflowError):
        _fault("native spark peak raised")
        return None
    _ok()
    return got if got >= 0.0 else 0.0


# --- THE SPARKLINE RING: the 720-pair mirror inside the helper -------------
# Stats.samples lives in Python (the source of truth; tests and probes read
# it directly) and the helper keeps a MIRROR of the same pairs so a graph
# frame needs no Python flatten, peak scan or activity scan. proxy.py pushes
# every stats tick and clears on reset; app.py checks the two rings agree
# (count + revision) and falls back to the flat/Python path when they do not.
# See hookip_native.h for the ABI contract.

_SPARK_RING = 720


def spark_push(up, down):
    """Append one (up, down) sample to the helper's ring: count 1..720.

    Returns the new count, or None when the helper is unavailable/refused
    (the caller then keeps its Python ring only). Never raises.
    """
    try:
        u = float(up)
        d = float(down)
    except (TypeError, ValueError, OverflowError):
        return None
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_spark_push", None) if dll is not None else None
    if fn is None:
        return None
    try:
        got = int(fn(u, d))
    except (TypeError, ValueError, OverflowError):
        _fault("native spark push raised")
        return None
    if got < 1 or got > _SPARK_RING:
        _fault("native spark push returned a bad count")
        return None
    _ok()
    return got


def spark_clear():
    """Empty the helper's ring; returns the NEW revision, or None."""
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_spark_clear", None) if dll is not None else None
    if fn is None:
        return None
    try:
        rev = int(fn()) & _UINT32_MAX
    except (TypeError, ValueError, OverflowError):
        _fault("native spark clear raised")
        return None
    _ok()
    return rev


def spark_ring_info():
    """(count, revision) of the helper's ring, or None when unavailable."""
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_spark_ring_info", None) if dll is not None else None
    if fn is None:
        return None
    cnt = ctypes.c_uint32(0)
    rev = ctypes.c_uint32(0)
    try:
        ok = int(fn(ctypes.byref(cnt), ctypes.byref(rev)))
    except (TypeError, ValueError, OverflowError):
        _fault("native spark ring info raised")
        return None
    if ok != 1:
        _ok()
        return None
    _ok()
    return int(cnt.value), int(rev.value)


def spark_ring_peak():
    """max(up, down) over the helper's ring (0 when empty), or None."""
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_spark_ring_peak", None) if dll is not None else None
    if fn is None:
        return None
    try:
        got = float(fn())
    except (TypeError, ValueError, OverflowError):
        _fault("native spark ring peak raised")
        return None
    # A non-finite answer is never a scale (the Python scan is finite by
    # construction: rates are sanitized to >= 0 before they enter the ring).
    _ok()
    if got != got:
        return 0.0
    return got if got >= 0.0 else 0.0


def spark_ring_sig(window):
    """Activity key over the last `window` pairs of the helper's ring.

    0 means "no non-zero pair in that window" (a flat tail, or an empty
    ring): the identical-frame skip key. Returns None when the helper is
    unavailable or the window is out of range.
    """
    try:
        w = int(window)
    except (TypeError, ValueError, OverflowError):
        return None
    if w < 0 or w > _UINT32_MAX:
        return None
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_spark_ring_sig", None) if dll is not None else None
    if fn is None:
        return None
    try:
        sig = int(fn(w))
    except (TypeError, ValueError, OverflowError):
        _fault("native spark ring sig raised")
        return None
    _ok()
    return sig


def spark_ring_frame(max_points, w, h, peak):
    """The sparkline frame from the helper's ring: same contract as spark_frame.

    Returns `(coords_up, coords_down)` (flat x, y, ... float lists), or None
    when the helper is unavailable or refused (the caller keeps its Python
    or flat-ring frame). Never raises.
    """
    try:
        target = int(max_points)
        wf = float(w)
        hf = float(h)
        pk = float(peak)
    except (TypeError, ValueError, OverflowError):
        return None
    if target <= 0 or target > _UINT32_MAX:
        return None
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_spark_ring_frame", None) if dll is not None else None
    if fn is None:
        return None
    cap = min(target, _SPARK_MAX_POINTS)
    if cap <= 0:
        return None
    ou = (ctypes.c_double * (cap * 2))()
    od = (ctypes.c_double * (cap * 2))()
    try:
        got = int(fn(target, wf, hf, pk, ou, od, cap))
    except (TypeError, ValueError, OverflowError):
        _fault("native spark ring frame raised")
        return None
    # 0 is the documented refusal (fewer than 2 samples, a target above
    # HOOKIP_SPARK_MAX_POINTS, a zero/NaN plot box): the caller falls back,
    # this is never a helper fault.
    if got == 0:
        _ok()
        return None
    if got < 0 or got > cap:
        _fault("native spark ring frame returned a bad point count")
        return None
    _ok()
    stride = got * 2 * 8
    cu = array.array("d")
    cu.frombytes(ctypes.string_at(ou, stride))
    cd = array.array("d")
    cd.frombytes(ctypes.string_at(od, stride))
    return list(cu), list(cd)


# --- TAB LAYOUT: the Diagnostics column widths + sideways-bar verdict -------

def _layout_args(avail, check, result, details_min, details_want,
                 details_cap, slack):
    """The accepted domain of hookip_layout_cols, normalized ONCE.

    Returns the seven integers the helper receives, or None for an
    impossible ask. Shared by the native call and the Python fallback so
    the two paths cannot disagree about what is a valid ask, and so a
    negative Python int cannot reach the DLL as its u32 wrap-around and
    read as a small VALID number (ctypes masks c_uint32, it never raises).

    `avail`, `check`, `result`, `details_min`, `details_cap` and `slack`
    must sit in 0.._LAYOUT_MAX_DIM (avail > 0). `details_want` is a
    measured text width with NO upper bound - the cap clips it inside the
    formula - so it is SATURATED to u32 (anything negative or above
    UINT32_MAX becomes UINT32_MAX and the cap clips it; the old wrap sent
    2**32 to 0, beat the cap and returned the wide column).
    """
    try:
        avail_i = int(avail)
        check_i = int(check)
        result_i = int(result)
        dmin_i = int(details_min)
        dwant_i = int(details_want)
        dcap_i = int(details_cap)
        slack_i = int(slack)
    except (TypeError, ValueError, OverflowError):
        return None
    if (avail_i <= 0 or avail_i > _LAYOUT_MAX_DIM
            or check_i < 0 or check_i > _LAYOUT_MAX_DIM
            or result_i < 0 or result_i > _LAYOUT_MAX_DIM
            or dmin_i < 0 or dmin_i > _LAYOUT_MAX_DIM
            or dcap_i < 0 or dcap_i > _LAYOUT_MAX_DIM
            or slack_i < 0 or slack_i > _LAYOUT_MAX_DIM):
        return None
    if dwant_i < 0 or dwant_i > _UINT32_MAX:
        dwant_i = _UINT32_MAX
    return (avail_i, check_i, result_i, dmin_i, dwant_i,
            dcap_i, slack_i)


def _layout_cols_py(avail, check, result, details_min, details_want,
                    details_cap, slack):
    """THE PYTHON FALLBACK for hookip_layout_cols - the same formula.

    app._fit_diag_cols' original inline math, kept here so a missing or
    refusing helper produces the identical widths and verdict:
      want  = max(details_min, min(details_want, details_cap))
      share = max(details_min, avail - check - result - slack)
      width = max(want, share)
      fits  = (check + result + width) <= avail
    Returns (check, result, width, fits) or None for an impossible ask
    (see _layout_args for the domain both paths share).
    """
    args = _layout_args(avail, check, result, details_min, details_want,
                        details_cap, slack)
    if args is None:
        return None
    avail_i, check_i, result_i, dmin_i, dwant_i, dcap_i, slack_i = args
    want = max(dmin_i, min(dwant_i, dcap_i))
    share = max(dmin_i, avail_i - check_i - result_i - slack_i)
    width = max(want, share)
    return (check_i, result_i, width, (check_i + result_i + width) <= avail_i)


def _layout_cols_native(avail, check, result, details_min, details_want,
                        details_cap, slack):
    """ONLY the helper: `(check, result, details, fits)` or None.

    None means "the helper is unavailable, refused the ask, or raised" -
    the caller then runs the Python fallback. Kept separate from
    `layout_cols` so the parity tests can compare BOTH paths. The ask is
    validated by `_layout_args` FIRST, so an out-of-domain value is
    answered None here exactly as the fallback answers it - never sent to
    the DLL to wrap into a valid-looking number.
    """
    args = _layout_args(avail, check, result, details_min, details_want,
                        details_cap, slack)
    if args is None:
        return None
    avail_i, check_i, result_i, dmin_i, dwant_i, dcap_i, slack_i = args
    dll = None if _REFUSED else _load()
    fn = getattr(dll, "hookip_layout_cols", None) if dll is not None else None
    if fn is None:
        return None
    widths = (ctypes.c_uint32 * 3)()
    fits = ctypes.c_int32(0)
    try:
        ok = int(fn(avail_i, check_i, result_i, dmin_i, dwant_i, dcap_i,
                    slack_i, widths, ctypes.byref(fits)))
    except (TypeError, ValueError, OverflowError, ctypes.ArgumentError):
        _fault("native layout fit raised")
        return None
    if ok == 1:
        _ok()
        return (int(widths[0]), int(widths[1]), int(widths[2]),
                bool(fits.value))
    if ok == 0:
        _ok()
    else:
        _fault("native layout fit returned a bad verdict")
    return None


def layout_cols(avail, check, result, details_min, details_want, details_cap,
                slack):
    """THE DIAGNOSTICS COLUMN FIT, computed natively with a Python fallback.

    The table re-fits on every <Configure> and every streamed batch. The
    native helper (`hookip_layout_cols`, Rust + C++ reference) returns
    `(check, result, details, fits)`; when the DLL is missing, older or
    refuses the ask (a null/zero/absurd dimension), the SAME formula runs
    here (`_layout_cols_py`), so the layout can never change with the
    helper's presence. Never raises: an impossible ask returns None.
    """
    got = _layout_cols_native(avail, check, result, details_min,
                              details_want, details_cap, slack)
    if got is not None:
        return got
    return _layout_cols_py(avail, check, result, details_min, details_want,
                           details_cap, slack)


# --- SMOOTH RESIZE: the Direct2D preview while the user drags the window ---
#
# The app hands the helper its toplevel HWND and Tk child HWND and, when it
# answers 1, suppresses the OS resize messages for the length of the gesture
# (hookip/nativewin.py owns the subclass). Every wrapper below is the thin
# ctypes edge for one export in the header; when the DLL is absent or older
# (no such exports) every call answers "no", which leaves Tk's normal
# resize in place - the behavior that ships today. Nothing here raises.

def _resize_fn(name):
    """The loaded export `name`, or None - never loads the DLL itself."""
    if _REFUSED:
        return None
    dll = _load()
    if dll is None:
        return None
    fn = getattr(dll, name, None)
    return fn if callable(fn) else None


def _call_resize(name, *args):
    fn = _resize_fn(name)
    if fn is None:
        return None
    try:
        got = fn(*args)
    except (TypeError, ValueError, OverflowError, ctypes.ArgumentError):
        _fault("native resize helper raised")
        return None
    if not isinstance(got, int):
        return None
    _ok()
    return got


def resize_available():
    """True when the helper can preview a drag on this machine (D2D1 +
    DirectWrite loadable). False when the helper is absent, older, or the
    OS cannot provide them."""
    return _call_resize("hookip_resize_available") == 1


def resize_warm(top_hwnd=None):
    """Warm the D2D factories - and, when a toplevel window handle is given,
    the render target - at app start. The render target costs ~170 ms to
    bring up in a new process and ~0.3 ms to reuse, so warming it here while
    the window is still opening keeps that out of the user's first drag.
    Returns True when the helper is usable."""
    try:
        top = int(top_hwnd or 0)
    except (TypeError, ValueError, OverflowError):
        top = 0
    # c_void_p(huge) SILENTLY BECOMES NULL instead of raising, so a value
    # that is not a pointer-sized handle is normalized to "no window" here.
    if top < 0 or top > 0xFFFFFFFFFFFFFFFF:
        top = 0
    return _call_resize("hookip_resize_warm", ctypes.c_void_p(top)) == 1


def resize_arm(top_hwnd, child_hwnd):
    """Arm the preview for the toplevel `top_hwnd` whose Tk child is
    `child_hwnd`. True when the capture succeeded and the preview is on."""
    try:
        top = int(top_hwnd) or 0
        child = int(child_hwnd) or 0
    except (TypeError, ValueError, OverflowError):
        return False
    if not top or top > 0xFFFFFFFFFFFFFFFF:
        return False
    if child < 0 or child > 0xFFFFFFFFFFFFFFFF:
        return False
    return _call_resize("hookip_resize_arm",
                        ctypes.c_void_p(top),
                        ctypes.c_void_p(child)) == 1


def resize_step(w, h):
    """Draw one preview frame for the client size `w` x `h`. True when the
    frame was drawn (the caller then suppresses the message from Tk)."""
    try:
        wi = int(w)
        hi = int(h)
    except (TypeError, ValueError, OverflowError):
        return False
    # The helper takes int32_t: a value outside that range is not a client
    # size, and the ctypes conversion would silently wrap it into one.
    if wi <= 1 or hi <= 1 or wi > 0x7FFFFFFF or hi > 0x7FFFFFFF:
        return False
    return _call_resize("hookip_resize_step", wi, hi) == 1


def resize_end():
    """Finish the gesture: restore the Tk child and replay the final
    geometry to Tk once. True when the helper had a gesture to finish."""
    return _call_resize("hookip_resize_end") == 1


def resize_phase():
    """0 idle / 1 armed / 2 preview / 3 settling (see the header)."""
    got = _call_resize("hookip_resize_phase")
    return got if isinstance(got, int) else 0


def resize_release():
    """Drop the cached D2D/DirectWrite resources (app shutdown)."""
    fn = _resize_fn("hookip_resize_release")
    if fn is None:
        return
    try:
        fn()
    except (TypeError, ValueError, OverflowError, ctypes.ArgumentError):
        return
    _ok()


def resize_install(top_hwnd, child_hwnd):
    """Subclass the toplevel `top_hwnd` (whose Tk child is `child_hwnd`) with
    the helper's own window proc. True when installed (also when this window
    is already subclassed). The whole gesture then runs in native code: this
    is what keeps a Python callback (and the CPython 3.15 ctypes-callback
    abort that follows when Tk runs a Python `after` callback from inside
    it) out of the dispatcher. False when the helper cannot preview or
    refuses the handle - the app then keeps Tk's normal resize."""
    try:
        top = int(top_hwnd) or 0
        child = int(child_hwnd) or 0
    except (TypeError, ValueError, OverflowError):
        return False
    if not top or top > 0xFFFFFFFFFFFFFFFF:
        return False
    if child < 0 or child > 0xFFFFFFFFFFFFFFFF:
        return False
    return _call_resize("hookip_resize_install",
                        ctypes.c_void_p(top),
                        ctypes.c_void_p(child)) == 1


def resize_uninstall():
    """Restore the window proc Tk installed (settles a gesture in flight).
    True when a subclass was removed, False when there was none."""
    return _call_resize("hookip_resize_uninstall") == 1
