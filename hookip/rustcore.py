"""Rust helper for HookIP's converted pure-logic modules.

`HookIPCore.dll` is the zero-dependency Rust crate under
`native/hookip_core/`. It serves directlist, asciiart, the pure hotpath
rules, the adapter-kind classifier, dnsmsg, faq, tzinfo, the netblock
WLAN parser, the pure UWP helpers, the update engine (version rule,
release JSON/asset pairing and the WinInet fetch), reachability
classification, toast XML/script building, the hardware-tier budget
planner, the pure proxy request/exclusion/upstream helpers, firewall
rule predicates/formatters, and upload policy/failure prose. Every caller
keeps its complete pure-Python implementation: a missing DLL, a wrong
ABI, a refusal or a broken pointer path returns `None` from this bridge
and the caller falls back to Python, so HookIP never depends on the
helper being present.

The four `hookip_core_update_*` exports, the reach/notify/perf extension
exports and the stage-3 proxy/firewall/diag-policy exports are additive
and bound as optional groups: an older HookIPCore.dll without them still
serves every original export, the update engine falls back to Python
when its four exports are absent, the reach/notify/perf group falls back
together to Python when any of its seven exports is missing, and the
stage-3 group (27 exports) falls back together when any of its exports
is missing.

The C ABI uses one string-buffer protocol: an export returns the required
UTF-8 byte count, copies into `out` when `out` is non-null and `cap` is
large enough, and returns `-1` for a refused input. This module does the
two-call sizing query and validates the result before decoding it.
"""
from __future__ import annotations

import array
import ctypes
import os
import sys
import threading
from typing import Optional, Sequence

_ABI_VERSION = 1
_MAX_RESULT = 16 * 1024 * 1024
_i32_min = -(1 << 31)
_i32_max = (1 << 31) - 1

_dll = None
_loaded = False
_load_error = ""
_path = ""
_load_lock = threading.Lock()
_update_ready = False
_ext_ready = False
_stage3_ready = False
# Kept open for the process lifetime: os.add_dll_directory returns a handle
# that releases the search directory when closed. The frozen layout puts
# HookIPCore.dll in _MEIPASS\\assets and its CRT dependencies
# (VCRUNTIME140.dll, api-ms-win-crt-*.dll) in _MEIPASS itself.
_DLL_DIR_HANDLES: list = []
_DLL_DIRS_ADDED: set[str] = set()


def _add_dll_search_dirs() -> None:
    """Make the frozen extraction root and this process's directory
    searchable for the helper's dependent DLLs. Best effort; never raises."""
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


def _candidates() -> list[str]:
    """Where HookIPCore.dll may live, shipped copy first for frozen runs."""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    out: list[str] = []
    try:
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    except OSError:
        exe_dir = ""
    if getattr(sys, "frozen", False):
        if exe_dir:
            out.append(os.path.join(exe_dir, "HookIPCore.dll"))
            out.append(os.path.join(exe_dir, "assets", "HookIPCore.dll"))
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass:
            out.append(os.path.join(meipass, "assets", "HookIPCore.dll"))
            out.append(os.path.join(meipass, "HookIPCore.dll"))
    out.append(os.path.join(root, "native", "build", "HookIPCore.dll"))
    out.append(os.path.join(root, "assets", "HookIPCore.dll"))
    if not getattr(sys, "frozen", False) and exe_dir:
        out.append(os.path.join(exe_dir, "HookIPCore.dll"))
        out.append(os.path.join(exe_dir, "assets", "HookIPCore.dll"))
    return out


def _disabled() -> bool:
    return str(os.environ.get("HOOKIP_CORE", "")).strip().lower() in (
        "0", "off", "false", "no", "disabled")


def _configure(dll: ctypes.CDLL) -> None:
    abi = dll.hookip_core_abi
    abi.argtypes = []
    abi.restype = ctypes.c_uint32

    fn = dll.hookip_core_direct_matches
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_direct_host
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_direct_pac_rules
    fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_ascii_pieces
    fn.argtypes = [ctypes.c_int32, ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_ascii_caption
    fn.argtypes = [ctypes.c_uint64, ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_ascii_detail
    fn.argtypes = [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_ascii_render
    fn.argtypes = [ctypes.c_int32, ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_max_piece_hostname
    fn.argtypes = [ctypes.POINTER(ctypes.c_int32), ctypes.c_size_t,
                   ctypes.c_int32, ctypes.c_int32]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_pieces_carry_hostname
    fn.argtypes = [ctypes.POINTER(ctypes.c_int32), ctypes.c_size_t,
                   ctypes.c_int32, ctypes.c_int32]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_slices_check
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.POINTER(ctypes.c_int32),
                   ctypes.POINTER(ctypes.c_int32),
                   ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_netif_kind
    fn.argtypes = [ctypes.c_int32, ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_dnsmsg_is_truncated
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_dnsmsg_response_matches
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int32]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_dnsmsg_parse_response
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_faq_parse
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_tzinfo_label
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_int32, ctypes.c_int32,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_tzinfo_fmt_offset
    fn.argtypes = [ctypes.c_int32, ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_netblock_parse_wlan
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_uwp_parse_exemptions
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_uwp_parse_packages
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_uwp_is_os_package
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_char_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_uwp_describe
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32

    fn = dll.hookip_core_uwp_advice
    fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                   ctypes.c_void_p, ctypes.c_size_t]
    fn.restype = ctypes.c_int32


def _configure_update(dll: ctypes.CDLL) -> bool:
    """Configure the updater exports when present.

    They were added after the first core DLL shipped, so an old helper
    still serves every other module and only the updater falls back to
    Python. This is deliberately optional, unlike _configure's original
    contract.
    """
    global _update_ready
    try:
        fn = dll.hookip_core_update_ver_tuple
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_update_rule
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_int32, ctypes.c_int32, ctypes.c_int32]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_update_release
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int32,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_update_check
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int32,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_int32, ctypes.c_int32,
                       ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32
    except (AttributeError, OSError):
        _update_ready = False
        return False
    _update_ready = True
    return True


def _configure_extensions(dll: ctypes.CDLL) -> bool:
    """Configure the reach/notify/perf exports when present.

    They are additive to the 28-symbol ABI that existed before this
    group, so an older helper still serves the original modules while
    these three modules use their Python fallbacks. All seven are bound
    as one group.
    """
    global _ext_ready
    try:
        fn = dll.hookip_core_reach_classify
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_int32, ctypes.c_int32, ctypes.c_uint32,
                       ctypes.c_int32, ctypes.c_int32, ctypes.c_int32,
                       ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_reach_looks_html
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_reach_to_self
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_notify_esc
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_notify_state_reason
        fn.argtypes = [ctypes.c_int32, ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_notify_script
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_int32, ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32

        fn = dll.hookip_core_perf_plan
        fn.argtypes = [ctypes.c_int32, ctypes.c_double, ctypes.c_int32,
                       ctypes.c_void_p, ctypes.c_size_t]
        fn.restype = ctypes.c_int32
    except (AttributeError, OSError):
        _ext_ready = False
        return False
    _ext_ready = True
    return True


def _configure_stage3(dll: ctypes.CDLL) -> bool:
    """Configure the stage-3 proxy/firewall/diag-policy exports when present.

    They are additive to the 35-symbol ABI that existed before this group,
    so an older helper still serves every original module while these
    domains use their Python fallbacks. All 27 exports bind as one group.
    """
    global _stage3_ready
    try:
        u8p = ctypes.c_char_p
        vp = ctypes.c_void_p
        i32 = ctypes.c_int32

        fn = dll.hookip_core_proxy_norm_domain
        fn.argtypes = [u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_is_loopback
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_catchall
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_shexp_match
        fn.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_upstream_target
        fn.argtypes = [u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_upstream_field_error
        fn.argtypes = [u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_masked_up
        fn.argtypes = [u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_host_header
        fn.argtypes = [u8p, ctypes.c_size_t, i32, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_link_local
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_ipv6_only
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_parse_hostport
        fn.argtypes = [u8p, ctypes.c_size_t, i32, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_split_abs_target
        fn.argtypes = [u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_valid_authority_host
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_is_ip_literal
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_proxy_host_flags
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32

        fn = dll.hookip_core_fw_port_scope_has
        fn.argtypes = [u8p, ctypes.c_size_t, i32]
        fn.restype = i32
        fn = dll.hookip_core_fw_rule_scope
        fn.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t,
                       u8p, ctypes.c_size_t, u8p, ctypes.c_size_t,
                       u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_fw_allow_covers
        fn.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t,
                       u8p, ctypes.c_size_t, u8p, ctypes.c_size_t,
                       u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_fw_rule_profile_hit
        fn.argtypes = [u8p, ctypes.c_size_t, i32]
        fn.restype = i32
        fn = dll.hookip_core_fw_out_block_on_active
        fn.argtypes = [u8p, ctypes.c_size_t, i32]
        fn.restype = i32
        fn = dll.hookip_core_fw_is_python_exe
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_fw_ps_quote
        fn.argtypes = [u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32

        fn = dll.hookip_core_diag_is_self_report
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_diag_is_blocking
        fn.argtypes = [u8p, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_diag_clip_context
        fn.argtypes = [u8p, ctypes.c_size_t, i32, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_diag_repeat_key
        fn.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t,
                       u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32
        fn = dll.hookip_core_diag_failure_text
        fn.argtypes = [u8p, ctypes.c_size_t, vp, ctypes.c_size_t]
        fn.restype = i32
    except (AttributeError, OSError):
        _stage3_ready = False
        return False
    _stage3_ready = True
    return True


def _load():
    global _dll, _loaded, _load_error, _path, _update_ready, _ext_ready
    global _stage3_ready
    # `_loaded` is published ONLY after loading has completely finished
    # (success or final failure). Setting it before the candidate loop made
    # a concurrent caller take the fast path and see a transient
    # `_load_error` from an earlier candidate while the loader was still
    # trying a later valid one, flapping availability to False.
    if _loaded:
        return _dll
    with _load_lock:
        if _loaded:
            return _dll
        if _disabled():
            _dll = None
            _update_ready = False
            _ext_ready = False
            _stage3_ready = False
            _load_error = "disabled by HOOKIP_CORE"
            _loaded = True
            return None
        try:
            candidates = _candidates()
        except Exception as exc:          # noqa: BLE001 - fallback contract
            _dll = None
            _load_error = f"{type(exc).__name__}: {exc}"
            _loaded = True
            return None
        for path in candidates:
            if not path or not os.path.isfile(path):
                continue
            try:
                _add_dll_search_dirs()
                dll = ctypes.CDLL(path)
                _configure(dll)
                if int(dll.hookip_core_abi()) != _ABI_VERSION:
                    _load_error = "ABI mismatch"
                    continue
                _configure_update(dll)
                _configure_extensions(dll)
                _configure_stage3(dll)
                _dll = dll
                _path = path
                _load_error = ""
                _loaded = True
                return _dll
            except Exception as exc:      # noqa: BLE001 - fallback contract
                _load_error = f"{type(exc).__name__}: {exc}"
        if not _load_error:
            _load_error = "HookIPCore.dll not found"
        _dll = None
        _update_ready = False
        _ext_ready = False
        _stage3_ready = False
        _loaded = True
        return None


def _reset() -> None:
    """Forget the loaded helper (used by tests and a reloadable fallback)."""
    global _dll, _loaded, _load_error, _path, _update_ready, _ext_ready
    global _stage3_ready
    with _load_lock:
        _dll = None
        _loaded = False
        _load_error = ""
        _path = ""
        _update_ready = False
        _ext_ready = False
        _stage3_ready = False


def available() -> bool:
    return _load() is not None


def path() -> str:
    _load()
    return _path


def load_error() -> str:
    _load()
    return _load_error


def impl() -> str:
    return "rust" if _load() is not None else "none"


def _enc(text: str) -> tuple[bytes, ctypes.c_char_p]:
    data = str(text).encode("utf-8")
    # A non-null pointer is essential for an empty string in the exports
    # where NULL means "use the default": c_char_p(b"") keeps it non-null.
    return data, ctypes.c_char_p(data)


def _output_string(fn, args: tuple) -> Optional[str]:
    """Run a string export through the two-call buffer protocol."""
    need = int(fn(*args, None, 0))
    if need < 0 or need > _MAX_RESULT:
        return None
    if need == 0:
        return ""
    buf = ctypes.create_string_buffer(need)
    written = int(fn(*args, ctypes.cast(buf, ctypes.c_void_p), need))
    if written != need:
        return None
    try:
        return bytes(buf.raw[:written]).decode("utf-8")
    except UnicodeDecodeError:
        return None


def _i32(value) -> Optional[int]:
    try:
        if isinstance(value, bool):
            return int(value)
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if n < _i32_min or n > _i32_max:
        return None
    return n


def _i32_array(values):
    """Strict C int32 array (array('i') rejects floats and overflow)."""
    try:
        blob = array.array("i", values)
    except (TypeError, ValueError, OverflowError):
        return None
    if not blob:
        return blob, None
    carr = (ctypes.c_int32 * len(blob)).from_buffer(blob)
    return blob, carr


def direct_host(host: str) -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    try:
        data, ptr = _enc(host)
        return _output_string(dll.hookip_core_direct_host,
                              (ptr, len(data)))
    except Exception:                     # noqa: BLE001
        return None


def direct_matches(host: str) -> Optional[bool]:
    dll = _load()
    if dll is None:
        return None
    try:
        data, ptr = _enc(host)
        got = int(dll.hookip_core_direct_matches(ptr, len(data)))
        if got not in (0, 1):
            return None
        return bool(got)
    except Exception:                     # noqa: BLE001
        return None


def direct_pac_rules() -> Optional[list[str]]:
    dll = _load()
    if dll is None:
        return None
    try:
        text = _output_string(dll.hookip_core_direct_pac_rules, ())
        if text is None:
            return None
        return text.split("\n") if text else []
    except Exception:                     # noqa: BLE001
        return None


def ascii_pieces(k: int, host: str) -> Optional[list[str]]:
    dll = _load()
    if dll is None:
        return None
    # The FFI joins pieces with '\n': an empty host or a host containing a
    # newline cannot round-trip through that delimiter ([] vs [""] are both
    # the empty string). Leave those rare cases to the Python fallback.
    if not host or "\n" in host or "\r" in host:
        return None
    ki = _i32(k)
    if ki is None:
        return None
    try:
        data, ptr = _enc(host)
        text = _output_string(dll.hookip_core_ascii_pieces,
                              (ki, ptr, len(data)))
        if text is None:
            return None
        return text.split("\n")
    except Exception:                     # noqa: BLE001
        return None


def ascii_caption(frac: float) -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    try:
        import struct
        bits = struct.unpack("<Q", struct.pack("<d", float(frac)))[0]
        return _output_string(dll.hookip_core_ascii_caption, (bits,))
    except Exception:                     # noqa: BLE001
        return None


def ascii_detail(frac: float, extra: Optional[str] = None) -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    try:
        import struct
        bits = struct.unpack("<Q", struct.pack("<d", float(frac)))[0]
        if extra is None or extra == "":
            ptr, length = None, 0
        else:
            data, p = _enc(extra)
            ptr, length = p, len(data)
        return _output_string(dll.hookip_core_ascii_detail,
                              (bits, ptr, length))
    except Exception:                     # noqa: BLE001
        return None


def ascii_render(step: int, host: str, extra: Optional[str] = None) -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    si = _i32(step)
    if si is None:
        return None
    try:
        data, ptr = _enc(host)
        if extra is None or extra == "":
            eptr, elen = None, 0
        else:
            edata, ep = _enc(extra)
            eptr, elen = ep, len(edata)
        return _output_string(dll.hookip_core_ascii_render,
                              (si, ptr, len(data), eptr, elen))
    except Exception:                     # noqa: BLE001
        return None


def max_piece_hostname(lengths: Sequence[int], start: int,
                       end: int) -> Optional[int]:
    dll = _load()
    if dll is None:
        return None
    si, ei = _i32(start), _i32(end)
    if si is None or ei is None:
        return None
    try:
        made = _i32_array(lengths)
        if made is None:
            return None
        blob, carr = made
        ptr = (ctypes.cast(carr, ctypes.POINTER(ctypes.c_int32))
               if carr is not None else None)
        value = int(dll.hookip_core_max_piece_hostname(ptr, len(blob), si, ei))
        return None if value < 0 else value
    except Exception:                     # noqa: BLE001
        return None


def pieces_carry_hostname(lengths: Sequence[int], start: int,
                          end: int) -> Optional[bool]:
    dll = _load()
    if dll is None:
        return None
    si, ei = _i32(start), _i32(end)
    if si is None or ei is None:
        return None
    try:
        made = _i32_array(lengths)
        if made is None:
            return None
        blob, carr = made
        ptr = (ctypes.cast(carr, ctypes.POINTER(ctypes.c_int32))
               if carr is not None else None)
        got = int(dll.hookip_core_pieces_carry_hostname(ptr, len(blob),
                                                        si, ei))
        if got not in (0, 1):
            return None
        return bool(got)
    except Exception:                     # noqa: BLE001
        return None


def slices_check(data: bytes | bytearray, offsets: Sequence[int],
                 lengths: Sequence[int]) -> Optional[bool]:
    dll = _load()
    if dll is None:
        return None
    try:
        raw = bytes(data)
        if len(raw) > _i32_max:
            return None
        count = min(len(offsets), len(lengths))
        omade = _i32_array(list(offsets)[:count])
        lmade = _i32_array(list(lengths)[:count])
        if omade is None or lmade is None:
            return None
        oblob, ocarr = omade
        lblob, lcarr = lmade
        dbuf = ctypes.create_string_buffer(raw, len(raw) + 1)
        dptr = ctypes.cast(dbuf, ctypes.c_char_p)
        optr = (ctypes.cast(ocarr, ctypes.POINTER(ctypes.c_int32))
                if ocarr is not None else None)
        lptr = (ctypes.cast(lcarr, ctypes.POINTER(ctypes.c_int32))
                if lcarr is not None else None)
        got = int(dll.hookip_core_slices_check(
            dptr, len(raw), optr, lptr, len(oblob)))
        if got not in (0, 1):
            return None
        return bool(got)
    except Exception:                     # noqa: BLE001
        return None


def netif_kind(iftype: int, name: str) -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    ti = _i32(iftype)
    if ti is None:
        return None
    try:
        data, ptr = _enc(name)
        return _output_string(dll.hookip_core_netif_kind,
                              (ti, ptr, len(data)))
    except Exception:                     # noqa: BLE001
        return None


def _dns_bytes(value) -> Optional[bytes]:
    """Bytes-like accepted by dnsmsg (bytes/bytearray/memoryview).

    `bytes(value)` alone would also accept int/list/tuple, making Rust
    parse inputs that the Python fallback rejects with TypeError. Only
    real bytes-like values cross the bridge; anything else falls back so
    both paths behave identically.
    """
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    return None


def dnsmsg_is_truncated(data) -> Optional[bool]:
    dll = _load()
    if dll is None:
        return None
    try:
        raw = _dns_bytes(data)
        if raw is None:
            return None
        got = int(dll.hookip_core_dnsmsg_is_truncated(raw, len(raw)))
        if got not in (0, 1):
            return None
        return bool(got)
    except Exception:                     # noqa: BLE001
        return None


def dnsmsg_response_matches(body, query, case_sensitive: bool = False):
    dll = _load()
    if dll is None:
        return None
    try:
        braw = _dns_bytes(body)
        qraw = _dns_bytes(query)
        if braw is None or qraw is None:
            return None
        got = int(dll.hookip_core_dnsmsg_response_matches(
            braw, len(braw), qraw, len(qraw), 1 if case_sensitive else 0))
        if got not in (0, 1):
            return None
        return bool(got)
    except Exception:                     # noqa: BLE001
        return None


def dnsmsg_parse_response(data, qname=None):
    """(ok, payload): ('ok', rcode, answers) or ('error', message), or None
    when the Rust path cannot serve the input (Python fallback then runs)."""
    dll = _load()
    if dll is None:
        return None
    try:
        raw = _dns_bytes(data)
        if raw is None:
            return None
        if qname is None or qname == "":
            qptr, qlen = None, 0
        elif isinstance(qname, str):
            qraw = qname.encode("ascii")
            qptr, qlen = ctypes.c_char_p(qraw), len(qraw)
        else:
            return None
        text = _output_string(
            dll.hookip_core_dnsmsg_parse_response,
            (ctypes.c_char_p(raw), len(raw), qptr, qlen))
        if text is None:
            return None
        import json
        obj = json.loads(text)
        if not isinstance(obj, dict) or "ok" not in obj:
            return None
        if not obj.get("ok"):
            return ("error", str(obj.get("error") or "malformed DNS message"))
        answers = []
        for item in obj.get("answers") or []:
            if not isinstance(item, list) or len(item) != 4:
                return None
            answers.append((str(item[0]), int(item[1]), int(item[2]),
                            str(item[3])))
        return ("ok", int(obj.get("rcode", 0)), answers)
    except Exception:                     # noqa: BLE001
        return None


def faq_parse(text: str) -> Optional[list]:
    dll = _load()
    if dll is None:
        return None
    try:
        data, ptr = _enc(text)
        raw = _output_string(dll.hookip_core_faq_parse, (ptr, len(data)))
        if raw is None:
            return None
        import json
        obj = json.loads(raw)
        if not isinstance(obj, list):
            return None
        out = []
        for item in obj:
            if not isinstance(item, list) or len(item) != 2:
                return None
            q, answers = item
            if not isinstance(q, str) or not isinstance(answers, list):
                return None
            out.append((q, [str(a) for a in answers]))
        return out
    except Exception:                     # noqa: BLE001
        return None


def tzinfo_label(zone_name: str, dst_active: bool,
                 minutes: int) -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    mi = _i32(minutes)
    if mi is None:
        return None
    try:
        data, ptr = _enc(zone_name)
        return _output_string(dll.hookip_core_tzinfo_label,
                              (ptr, len(data), 1 if dst_active else 0, mi))
    except Exception:                     # noqa: BLE001
        return None


def tzinfo_fmt_offset(minutes: int) -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    mi = _i32(minutes)
    if mi is None:
        return None
    try:
        return _output_string(dll.hookip_core_tzinfo_fmt_offset, (mi,))
    except Exception:                     # noqa: BLE001
        return None


def netblock_parse_wlan(text: str) -> Optional[dict]:
    dll = _load()
    if dll is None:
        return None
    try:
        data, ptr = _enc(text)
        raw = _output_string(dll.hookip_core_netblock_parse_wlan,
                             (ptr, len(data)))
        if raw is None:
            return None
        import json
        obj = json.loads(raw)
        if not isinstance(obj, dict) or obj.get("present") is not True:
            return None
        return {"state": str(obj.get("state") or ""),
                "radio": str(obj.get("radio") or "")}
    except Exception:                     # noqa: BLE001
        return None


def uwp_parse_exemptions(text: str) -> Optional[list[str]]:
    dll = _load()
    if dll is None:
        return None
    try:
        data, ptr = _enc(str(text or ""))
        raw = _output_string(dll.hookip_core_uwp_parse_exemptions,
                             (ptr, len(data)))
        if raw is None:
            return None
        import json
        obj = json.loads(raw)
        if not isinstance(obj, list):
            return None
        out: list[str] = []
        for item in obj:
            if not isinstance(item, str):
                return None
            out.append(item)
        return out
    except Exception:                     # noqa: BLE001
        return None


def uwp_parse_packages(text: str) -> Optional[list[tuple[str, str]]]:
    dll = _load()
    if dll is None:
        return None
    try:
        data, ptr = _enc(str(text or ""))
        raw = _output_string(dll.hookip_core_uwp_parse_packages,
                             (ptr, len(data)))
        if raw is None:
            return None
        import json
        obj = json.loads(raw)
        if not isinstance(obj, list):
            return None
        out: list[tuple[str, str]] = []
        for item in obj:
            if (not isinstance(item, list) or len(item) != 2
                    or not isinstance(item[0], str)
                    or not isinstance(item[1], str)):
                return None
            out.append((item[0], item[1]))
        return out
    except Exception:                     # noqa: BLE001
        return None


def uwp_is_os_package(name, family="") -> Optional[bool]:
    dll = _load()
    if dll is None:
        return None
    try:
        ndata, nptr = _enc(str(name or ""))
        fdata, fptr = _enc(str(family or ""))
        got = int(dll.hookip_core_uwp_is_os_package(
            nptr, len(ndata), fptr, len(fdata)))
        if got not in (0, 1):
            return None
        return bool(got)
    except Exception:                     # noqa: BLE001
        return None


def uwp_describe(name, family="") -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    try:
        ndata, nptr = _enc(str(name or ""))
        fdata, fptr = _enc(str(family or ""))
        return _output_string(
            dll.hookip_core_uwp_describe,
            (nptr, len(ndata), fptr, len(fdata)))
    except Exception:                     # noqa: BLE001
        return None


def uwp_advice(family) -> Optional[str]:
    dll = _load()
    if dll is None:
        return None
    try:
        data, ptr = _enc(str(family or ""))
        return _output_string(dll.hookip_core_uwp_advice,
                              (ptr, len(data)))
    except Exception:                     # noqa: BLE001
        return None


def update_available() -> bool:
    """True when the loaded core DLL carries the updater exports."""
    return _load() is not None and _update_ready


def update_ver_tuple(text: str) -> Optional[tuple[int, ...]]:
    if not isinstance(text, str) or not text.isascii():
        return None
    dll = _load()
    if dll is None or not _update_ready:
        return None
    try:
        data, ptr = _enc(text)
        raw = _output_string(dll.hookip_core_update_ver_tuple,
                             (ptr, len(data)))
        if raw is None:
            return None
        import json
        obj = json.loads(raw)
        if not isinstance(obj, list) or not obj or len(obj) > 4:
            return None
        out: list[int] = []
        for value in obj:
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return None
            out.append(value)
        return tuple(out)
    except Exception:                     # noqa: BLE001
        return None


_RULE_NAMES = {0: "none", 1: "ahead", 2: "current", 3: "prerelease",
               4: "test", 5: "update"}


def update_rule(latest: str, local: str, prerelease: bool,
                manual: bool, test_build: bool) -> Optional[str]:
    if (not isinstance(latest, str) or not isinstance(local, str)
            or not latest.isascii() or not local.isascii()):
        return None
    dll = _load()
    if dll is None or not _update_ready:
        return None
    try:
        ldata, lptr = _enc(latest)
        cdata, cptr = _enc(local)
        code = int(dll.hookip_core_update_rule(
            lptr, len(ldata), cptr, len(cdata),
            1 if prerelease else 0, 1 if manual else 0,
            1 if test_build else 0))
        return _RULE_NAMES.get(code)
    except Exception:                     # noqa: BLE001
        return None


def update_release(json_text: str, manual: bool, arch: str,
                   repo: str) -> Optional[dict]:
    if (not isinstance(json_text, str) or not isinstance(arch, str)
            or not isinstance(repo, str)):
        return None
    dll = _load()
    if dll is None or not _update_ready:
        return None
    try:
        jraw = json_text.encode("utf-8")
        araw, aptr = _enc(arch)
        rraw, rptr = _enc(repo)
        raw = _output_string(dll.hookip_core_update_release,
                             (ctypes.c_char_p(jraw), len(jraw),
                              1 if manual else 0,
                              aptr, len(araw), rptr, len(rraw)))
        if raw is None:
            return None
        import json
        obj = json.loads(raw)
        if not isinstance(obj, dict) or "ok" not in obj:
            return None
        return obj
    except Exception:                     # noqa: BLE001
        return None


def update_check(repo: str, manual: bool, arch: str, local_version: str,
                 test_build: bool, timeout_ms: int = 20000) -> Optional[dict]:
    if (not isinstance(repo, str) or not isinstance(arch, str)
            or not isinstance(local_version, str)):
        return None
    dll = _load()
    if dll is None or not _update_ready:
        return None
    wait = _i32(timeout_ms)
    if wait is None or wait <= 0:
        return None
    wait = max(100, min(60000, wait))
    try:
        rraw, rptr = _enc(repo)
        araw, aptr = _enc(arch)
        lraw, lptr = _enc(local_version)
        raw = _output_string(dll.hookip_core_update_check,
                             (rptr, len(rraw), 1 if manual else 0,
                              aptr, len(araw), lptr, len(lraw),
                              1 if test_build else 0, wait))
        if raw is None:
            return None
        import json
        obj = json.loads(raw)
        if not isinstance(obj, dict) or obj.get("ok") is not True:
            return None
        return obj
    except Exception:                     # noqa: BLE001
        return None


def _ext_dll():
    dll = _load()
    if dll is None or not _ext_ready:
        return None
    return dll


def _safe_utf8(text) -> Optional[str]:
    """Text for the FFI: drop lone surrogates XML 1.0 cannot carry."""
    if not isinstance(text, str):
        try:
            text = str(text)
        except Exception:                     # noqa: BLE001
            return None
    try:
        return text.encode("utf-8", "ignore").decode("utf-8")
    except Exception:                         # noqa: BLE001
        return None


def reach_classify(low: str, stage: str, body_head: str, detail: str,
                   http_status: int, winerr: int, flags: int, has_exc: bool,
                   host_is_local: bool, local_ip_available: bool
                   ) -> Optional[tuple[str, str, str]]:
    dll = _ext_dll()
    if dll is None:
        return None
    if not all(isinstance(v, str)
               for v in (low, stage, body_head, detail)):
        return None
    hi = _i32(http_status)
    wi = _i32(winerr)
    fi = _i32(flags)
    if hi is None or wi is None or fi is None or fi < 0:
        return None
    try:
        ldata, lptr = _enc(low)
        sdata, sptr = _enc(stage)
        bdata, bptr = _enc(body_head)
        ddata, dptr = _enc(detail)
        raw = _output_string(
            dll.hookip_core_reach_classify,
            (lptr, len(ldata), sptr, len(sdata), bptr, len(bdata),
             dptr, len(ddata), hi, wi, fi,
             1 if has_exc else 0, 1 if host_is_local else 0,
             1 if local_ip_available else 0))
        if raw is None:
            return None
        parts = raw.split("\n")
        if len(parts) != 3:
            return None
        return (parts[0], parts[1], parts[2])
    except Exception:                         # noqa: BLE001
        return None


def reach_looks_html(text: str) -> Optional[bool]:
    dll = _ext_dll()
    if dll is None or not isinstance(text, str):
        return None
    try:
        data, ptr = _enc(text)
        got = _output_string(dll.hookip_core_reach_looks_html,
                             (ptr, len(data)))
        if got not in ("0", "1"):
            return None
        return got == "1"
    except Exception:                         # noqa: BLE001
        return None


def reach_to_self(text: str) -> Optional[bool]:
    dll = _ext_dll()
    if dll is None or not isinstance(text, str):
        return None
    try:
        data, ptr = _enc(text)
        got = int(dll.hookip_core_reach_to_self(ptr, len(data)))
        if got not in (0, 1):
            return None
        return got == 1
    except Exception:                         # noqa: BLE001
        return None


def notify_esc(text) -> Optional[str]:
    dll = _ext_dll()
    if dll is None:
        return None
    safe = _safe_utf8(text)
    if safe is None:
        return None
    try:
        data, ptr = _enc(safe)
        return _output_string(dll.hookip_core_notify_esc,
                              (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def notify_state_reason(state: int) -> Optional[str]:
    dll = _ext_dll()
    if dll is None:
        return None
    si = _i32(state)
    if si is None:
        return None
    try:
        return _output_string(dll.hookip_core_notify_state_reason, (si,))
    except Exception:                         # noqa: BLE001
        return None


def notify_script(title, message, expiration: str, aumid: str,
                  silent: bool) -> Optional[str]:
    dll = _ext_dll()
    if dll is None:
        return None
    stitle = _safe_utf8(title)
    smessage = _safe_utf8(message)
    sexp = _safe_utf8(expiration)
    saumid = _safe_utf8(aumid)
    if (stitle is None or smessage is None or sexp is None
            or saumid is None):
        return None
    try:
        tdata, tptr = _enc(stitle)
        mdata, mptr = _enc(smessage)
        edata, eptr = _enc(sexp)
        adata, aptr = _enc(saumid)
        return _output_string(
            dll.hookip_core_notify_script,
            (tptr, len(tdata), mptr, len(mdata), eptr, len(edata),
             aptr, len(adata), 1 if silent else 0))
    except Exception:                         # noqa: BLE001
        return None


_PERF_KEYS = (
    "tier", "max_connections", "doh_pool_per_resolver", "cache_cap",
    "neg_cache_cap", "domain_cap", "dash_interval_ms",
    "idle_dash_interval_ms", "log_buffer", "log_screen_lines",
    "log_render_batch", "accept_backlog",
)


def perf_plan(cores: int, ram_gb: float, physical: int) -> Optional[dict]:
    dll = _ext_dll()
    if dll is None:
        return None
    if (isinstance(cores, bool) or isinstance(physical, bool)
            or not isinstance(cores, int) or not isinstance(physical, int)
            or isinstance(ram_gb, bool)
            or not isinstance(ram_gb, (int, float))):
        return None
    ci = _i32(cores)
    pi = _i32(physical)
    if ci is None or pi is None:
        return None
    try:
        ram = float(ram_gb)
        raw = _output_string(
            dll.hookip_core_perf_plan,
            (ci, ctypes.c_double(ram), pi))
        if raw is None:
            return None
        import json
        obj = json.loads(raw)
        if not isinstance(obj, dict) or set(obj.keys()) != set(_PERF_KEYS):
            return None
        if obj.get("tier") not in ("low", "mid", "high"):
            return None
        for key in _PERF_KEYS[1:]:
            value = obj.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return None
        return obj
    except Exception:                         # noqa: BLE001
        return None


# ---------------------------------------------------------------------------
# Stage 3: pure proxy/firewall/diag-policy helpers (optional 27-export group)
# ---------------------------------------------------------------------------

def _stage3_dll():
    dll = _load()
    if dll is None or not _stage3_ready:
        return None
    return dll


def _s3_bool(fn, args) -> Optional[bool]:
    try:
        got = int(fn(*args))
    except Exception:                         # noqa: BLE001
        return None
    if got not in (0, 1):
        return None
    return bool(got)


def _s3_int(fn, args) -> Optional[int]:
    try:
        got = int(fn(*args))
    except Exception:                         # noqa: BLE001
        return None
    return got if got >= 0 else None


def _s3_text(fn, args) -> Optional[str]:
    try:
        return _output_string(fn, args)
    except Exception:                         # noqa: BLE001
        return None


def _s3_i32(value) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return _i32(value)


# proxy helpers ------------------------------------------------------------

def proxy_norm_domain(text: str) -> Optional[str]:
    if not isinstance(text, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(text)
        return _s3_text(dll.hookip_core_proxy_norm_domain, (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_is_loopback(text: str) -> Optional[bool]:
    if not isinstance(text, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(text)
        return _s3_bool(dll.hookip_core_proxy_is_loopback, (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_catchall(text: str) -> Optional[bool]:
    if not isinstance(text, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(text)
        return _s3_bool(dll.hookip_core_proxy_catchall, (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_shexp_match(pat: str, host: str) -> Optional[bool]:
    if not isinstance(pat, str) or not isinstance(host, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        pdata, pptr = _enc(pat)
        hdata, hptr = _enc(host)
        return _s3_bool(dll.hookip_core_proxy_shexp_match,
                        (pptr, len(pdata), hptr, len(hdata)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_upstream_target(up: str) -> Optional[tuple[str, int]]:
    if not isinstance(up, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(up)
        text = _s3_text(dll.hookip_core_proxy_upstream_target,
                        (ptr, len(data)))
        if text is None:
            return None
        parts = text.split("\n")
        if len(parts) != 2:
            return None
        port = int(parts[1])
        if port < 0:
            return None
        return (parts[0], port)
    except Exception:                         # noqa: BLE001
        return None


def proxy_upstream_field_error(field: str) -> Optional[str]:
    """Empty string means "no error"; None means the bridge is unavailable."""
    if not isinstance(field, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(field)
        return _s3_text(dll.hookip_core_proxy_upstream_field_error,
                        (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_masked_up(up: str) -> Optional[str]:
    if not isinstance(up, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(up)
        return _s3_text(dll.hookip_core_proxy_masked_up, (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_host_header(host: str, port: int) -> Optional[str]:
    if not isinstance(host, str):
        return None
    pi = _s3_i32(port)
    if pi is None:
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(host)
        return _s3_text(dll.hookip_core_proxy_host_header,
                        (ptr, len(data), pi))
    except Exception:                         # noqa: BLE001
        return None


def proxy_link_local(host: str) -> Optional[bool]:
    if not isinstance(host, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(host)
        return _s3_bool(dll.hookip_core_proxy_link_local, (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_ipv6_only(joined_ips: str) -> Optional[bool]:
    if not isinstance(joined_ips, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(joined_ips)
        return _s3_bool(dll.hookip_core_proxy_ipv6_only, (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_parse_hostport(raw: str, default_port: int
                         ) -> Optional[tuple[str, int]]:
    if not isinstance(raw, str):
        return None
    di = _s3_i32(default_port)
    if di is None:
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(raw)
        text = _s3_text(dll.hookip_core_proxy_parse_hostport,
                        (ptr, len(data), di))
        if text is None:
            return None
        parts = text.split("\n")
        if len(parts) != 2:
            return None
        return (parts[0], int(parts[1]))
    except Exception:                         # noqa: BLE001
        return None


def proxy_split_abs_target(target: str) -> Optional[list[str]]:
    """[] = not an absolute target; None = bridge unavailable/refused."""
    if not isinstance(target, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(target)
        text = _s3_text(dll.hookip_core_proxy_split_abs_target,
                        (ptr, len(data)))
        if text is None:
            return None
        if text == "":
            return []
        parts = text.split("\n")
        return parts if len(parts) == 3 else None
    except Exception:                         # noqa: BLE001
        return None


def proxy_valid_authority_host(host: str) -> Optional[bool]:
    if not isinstance(host, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(host)
        return _s3_bool(dll.hookip_core_proxy_valid_authority_host,
                        (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_is_ip_literal(host: str) -> Optional[bool]:
    if not isinstance(host, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(host)
        return _s3_bool(dll.hookip_core_proxy_is_ip_literal,
                        (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def proxy_host_flags(host: str) -> Optional[int]:
    if not isinstance(host, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(host)
        return _s3_int(dll.hookip_core_proxy_host_flags, (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


# firewall helpers ---------------------------------------------------------

def fw_port_scope_has(raw: str, port: int) -> Optional[bool]:
    if not isinstance(raw, str):
        return None
    pi = _s3_i32(port)
    if pi is None:
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(raw)
        return _s3_bool(dll.hookip_core_fw_port_scope_has,
                        (ptr, len(data), pi))
    except Exception:                         # noqa: BLE001
        return None


def fw_rule_scope(proto: str, rports: str, lports: str, raddr: str,
                  svc: str) -> Optional[str]:
    vals = (proto, rports, lports, raddr, svc)
    if not all(isinstance(v, str) for v in vals):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        parts = [_enc(v) for v in vals]
        args = []
        for data, ptr in parts:
            args.extend((ptr, len(data)))
        return _s3_text(dll.hookip_core_fw_rule_scope, tuple(args))
    except Exception:                         # noqa: BLE001
        return None


def fw_allow_covers(proto: str, rports: str, lports: str, raddr: str,
                    svc: str) -> Optional[bool]:
    vals = (proto, rports, lports, raddr, svc)
    if not all(isinstance(v, str) for v in vals):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        parts = [_enc(v) for v in vals]
        args = []
        for data, ptr in parts:
            args.extend((ptr, len(data)))
        return _s3_bool(dll.hookip_core_fw_allow_covers, tuple(args))
    except Exception:                         # noqa: BLE001
        return None


def fw_rule_profile_hit(profiles: str, active_mask: int
                        ) -> Optional[bool]:
    if not isinstance(profiles, str):
        return None
    mi = _s3_i32(active_mask)
    if mi is None:
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(profiles)
        return _s3_bool(dll.hookip_core_fw_rule_profile_hit,
                        (ptr, len(data), mi))
    except Exception:                         # noqa: BLE001
        return None


def fw_out_block_on_active(entry: str, active_mask: int
                           ) -> Optional[bool]:
    if not isinstance(entry, str):
        return None
    mi = _s3_i32(active_mask)
    if mi is None:
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(entry)
        return _s3_bool(dll.hookip_core_fw_out_block_on_active,
                        (ptr, len(data), mi))
    except Exception:                         # noqa: BLE001
        return None


def fw_is_python_exe(path: str) -> Optional[bool]:
    if not isinstance(path, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(path)
        return _s3_bool(dll.hookip_core_fw_is_python_exe,
                        (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def fw_ps_quote(value: str) -> Optional[str]:
    if not isinstance(value, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(value)
        return _s3_text(dll.hookip_core_fw_ps_quote, (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


# diagnostic upload policy helpers -----------------------------------------

def diag_is_self_report(message: str) -> Optional[bool]:
    if not isinstance(message, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(message)
        return _s3_bool(dll.hookip_core_diag_is_self_report,
                        (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def diag_is_blocking(detail: str) -> Optional[bool]:
    if not isinstance(detail, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(detail)
        return _s3_bool(dll.hookip_core_diag_is_blocking,
                        (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None


def diag_clip_context(text: str, limit: int) -> Optional[str]:
    if not isinstance(text, str):
        return None
    li = _s3_i32(limit)
    if li is None or li < 0:
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(text)
        return _s3_text(dll.hookip_core_diag_clip_context,
                        (ptr, len(data), li))
    except Exception:                         # noqa: BLE001
        return None


def diag_repeat_key(msg: str, exc: str, context: str
                    ) -> Optional[tuple[str, str, str]]:
    vals = (msg, exc, context)
    if not all(isinstance(v, str) for v in vals):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        parts = [_enc(v) for v in vals]
        args = []
        for data, ptr in parts:
            args.extend((ptr, len(data)))
        text = _s3_text(dll.hookip_core_diag_repeat_key, tuple(args))
        if text is None:
            return None
        import json
        obj = json.loads(text)
        if (not isinstance(obj, list) or len(obj) != 3
                or not all(isinstance(v, str) for v in obj)):
            return None
        return (obj[0], obj[1], obj[2])
    except Exception:                         # noqa: BLE001
        return None


def diag_failure_text(error: str) -> Optional[str]:
    if not isinstance(error, str):
        return None
    dll = _stage3_dll()
    if dll is None:
        return None
    try:
        data, ptr = _enc(error)
        return _s3_text(dll.hookip_core_diag_failure_text,
                        (ptr, len(data)))
    except Exception:                         # noqa: BLE001
        return None