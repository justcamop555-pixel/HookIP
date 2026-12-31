"""Rust update-check engine bridge and Python fallback policy.

The heavy lifting lives in `native/hookip_core/src/update.rs`:
  * version tuple / custom update rule
  * GitHub release JSON parsing and arch-correct exe+checksum pairing
  * the HTTPS check through WinInet (current user proxy/PAC/WPAD and the
    Windows certificate store), with the github.com redirect and the
    version-only public relay fallbacks

Every function here returns None when the helper is missing, old, disabled
or refuses the input; callers then run their existing pure-Python path.
`HOOKIP_UPDATE_NATIVE=0` forces the Python path (used by the legacy update
tests so both engines are covered explicitly)."""
from __future__ import annotations

import os
from typing import Optional

from . import rustcore

_OFF_VALUES = ("0", "off", "false", "no", "disabled")


def native_enabled() -> bool:
    if str(os.environ.get("HOOKIP_UPDATE_NATIVE", "")).strip().lower() in _OFF_VALUES:
        return False
    try:
        return bool(rustcore.update_available())
    except Exception:                     # noqa: BLE001 - fallback contract
        return False


def version_tuple(text: object) -> Optional[tuple[int, ...]]:
    try:
        return rustcore.update_ver_tuple(str(text))
    except Exception:                     # noqa: BLE001
        return None


def update_rule(latest: object, local_version: object, prerelease: bool,
                manual: bool, test_build: bool) -> Optional[str]:
    try:
        return rustcore.update_rule(
            str(latest), str(local_version), bool(prerelease),
            bool(manual), bool(test_build))
    except Exception:                     # noqa: BLE001
        return None


def release_info(body: object, manual: bool, arch: str,
                 repo: str) -> Optional[dict]:
    """Parse a release object/array via Rust.

    Returns a dict with `ok` true (fields latest/url/prerelease/body/asset/
    sha_asset), a dict with `ok` false for malformed JSON, or None when the
    helper cannot serve the input and the caller should use Python.
    """
    try:
        if isinstance(body, (bytes, bytearray, memoryview)):
            text = bytes(body).decode("utf-8")
        elif isinstance(body, str):
            text = body
        else:
            return None
        return rustcore.update_release(text, bool(manual), str(arch),
                                       str(repo))
    except UnicodeDecodeError:
        # Let the caller treat invalid UTF-8 as a malformed response.
        return {"ok": False, "why": "bad_json"}
    except Exception:                     # noqa: BLE001
        return None


def native_check(repo: str, manual: bool, arch: str, local_version: str,
                 test_build: bool, timeout_ms: int = 20000) -> Optional[dict]:
    """Run the native HTTPS update check, or None to use Python."""
    if not native_enabled():
        return None
    try:
        result = rustcore.update_check(
            str(repo), bool(manual), str(arch), str(local_version),
            bool(test_build), int(timeout_ms))
    except Exception:                     # noqa: BLE001
        return None
    if not isinstance(result, dict):
        return None
    return result


def transport_exception(err: object) -> BaseException:
    """Turn a native WinInet error record into the closest Python exception.

    reach.classify()/stage_of() already understand these exception shapes,
    so the update label keeps its honest offline/DNS/firewall/TLS wording
    instead of a second, drifting classifier."""
    import socket
    if not isinstance(err, dict):
        return OSError("update check could not reach the network")
    try:
        code = int(err.get("code") or 0)
    except (TypeError, ValueError):
        code = 0
    message = str(err.get("message") or "").strip()
    detail = message or f"WinInet error {code}"
    low = detail.lower()
    if code == 12007:
        return socket.gaierror(11001, "getaddrinfo failed: " + detail)
    if code == 12002:
        return TimeoutError("timed out: " + detail)
    if code in (12030, 12031):
        return ConnectionResetError(10054, detail)
    if code == 12029:
        return ConnectionRefusedError(10061, "actively refused: " + detail)
    if "deadline" in low or "timed out" in low:
        return TimeoutError("timed out: " + detail)
    return OSError(detail)
