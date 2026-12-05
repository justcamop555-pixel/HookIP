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

_UINT32_MAX = 0xFFFFFFFF


class _Info(ctypes.Structure):
    _fields_ = [("total", ctypes.c_uint32),
                ("sni_start", ctypes.c_uint32),
                ("sni_end", ctypes.c_uint32),
                ("has_sni", ctypes.c_int32)]


_dll = None
_loaded = False
_load_error = ""
_path = ""


def _candidates():
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    out = []
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", "")
        if meipass:
            out.append(os.path.join(meipass, "assets", "HookIPNative.dll"))
            out.append(os.path.join(meipass, "HookIPNative.dll"))
    out.append(os.path.join(root, "native", "build", "HookIPNative.dll"))
    out.append(os.path.join(root, "assets", "HookIPNative.dll"))
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    out.append(os.path.join(exe_dir, "assets", "HookIPNative.dll"))
    return out


def _load():
    global _dll, _loaded, _load_error, _path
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


def parse_client_hello(data, allow_partial=False):
    """Return the same dict as tlsfrag.parse_client_hello, or None when the
    native parser is unavailable/rejects the record (caller falls back)."""
    dll = _load()
    if dll is None or not data:
        return None
    try:
        raw = bytes(data)
    except (TypeError, ValueError):
        return None
    if len(raw) > _UINT32_MAX:
        return None
    buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    info = _Info()
    try:
        rc = dll.hookip_parse_client_hello(
            buf, len(raw), 1 if allow_partial else 0, ctypes.byref(info))
    except Exception:  # noqa: BLE001 - native failure means fallback
        return None
    if rc != 1:
        return None
    total = int(info.total)
    if total < 0 or total > len(raw):
        return None
    if info.has_sni:
        s, e = int(info.sni_start), int(info.sni_end)
        if not (0 < s < e <= len(raw)):
            return None
        host = raw[s:e].decode("ascii", "replace").lower()
    else:
        s = e = None
        host = None
    return {"total": total, "sni_start": s, "sni_end": e, "host": host}
