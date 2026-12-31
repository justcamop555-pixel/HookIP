"""Identity and capabilities of the loaded native helper.

TWO HELPERS, ONE ABI. HookIP ships a native helper that can be either of two
implementations:

  * the **C++ helper** - ``native/hookip_native.cpp`` (implementation id 1),
  * the **Rust helper** - ``native/hookip_native/src/lib.rs`` (id 2).

They export the same symbols, return the same numbers and satisfy the same
C ABI (``native/hookip_native.h``). To a caller they are interchangeable -
and that is the problem this module exists to solve: without it the bridge
cannot say WHICH helper it loaded, so "the Rust helper passed" and "the C++
helper passed" looked identical in a report, and a diagnostic could name the
wrong one.

Identity is REPORTED, never guessed:

  * ``hookip_native_impl()`` (an export added specifically for this) answers
    the implementation id; an older helper that predates the export answers
    nothing, and is reported as ``unknown`` instead of being assumed.
  * ``PROBE`` reads the DLL's own export table (GetProcAddress on the loaded
    module), so the capabilities listed are what Windows can really resolve,
    not a hopeful list from this file.

Nothing here loads the DLL. ``describe()`` takes an already-loaded helper (or
``None``), so the launch path never triggers a LoadLibrary to learn a name.

The second half of the module is the HANDLER library: ``handlers()`` returns
the two ways every request is served - the NATIVE handler (the helper, when
it is usable) and the PYTHON handler (the pure-Python fallback that must
always work) - as plain dictionaries describing what each one can do. The
Bridge in ``native.py`` uses this to report honestly, and the tests use it to
prove the two handlers stay in step.
"""
from __future__ import annotations

from typing import Any, Optional

# The implementation ids the header documents. Kept as plain integers so a
# report can be compared without importing the bridge (which would be a
# cycle: native.py imports this module).
IMPL_UNKNOWN = 0
IMPL_CPP = 1
IMPL_RUST = 2

# Human-readable names for the ids above. "unknown" is what an older helper
# that predates the export answers - reported, never guessed at.
IMPL_NAMES = {
    IMPL_UNKNOWN: "unknown",
    IMPL_CPP: "cpp",
    IMPL_RUST: "rust",
}

# The ABI the bridge understands. A DLL that answers a different number is
# rejected by the loader before it gets here; this is the constant the
# reporting side names when it describes what WOULD be accepted.
ABI_VERSION = 1

# CAPABILITIES: what a helper can do, by the export that proves it. The
# bridge's own _API_MAP already ties each export to its Python wrapper; this
# table says what each export lets the XML do - in the words a diagnostics
# reader (not a programmer) understands.
CAPABILITIES = {
    "hookip_parse_client_hello": "parse a TLS ClientHello and locate the SNI",
    "hookip_plan": "plan a smart split in one call",
    "hookip_plan_strategy": "plan smart/chunk/random/coarse in one call",
    "hookip_fragment_chunk": "plan a chunked split",
    "hookip_split_copy": "copy the planned pieces without the GIL",
    "hookip_plan_load": "plan the cost-first split under load",
    "hookip_set_load": "mirror the CPU/RAM verdict into the helper",
    "hookip_load_level": "read back the CPU/RAM verdict",
    "hookip_set_tier": "mirror the machine's CPU/RAM hardware tier into the helper",
    "hookip_tier": "read back the machine's hardware tier",
    "hookip_spring01": "evaluate the launch spring curve",
    "hookip_shades_fill": "fill a shade table in one call",
    "hookip_shade_at": "compute one frame's shade",
    "hookip_shades_pack": "fill a shade table as packed RGB",
    "hookip_shade_warm": "build and keep a gradient table",
    "hookip_shade_lookup": "read one shade from the warm table",
    "hookip_shade_steps_tier": "map a CPU/RAM tier to a step count",
    "hookip_shade_clear": "drop the warm gradient tables",
    "hookip_spark_frame": "decimate and map a sparkline frame in one call",
    "hookip_spark_peak": "scan a sparkline ring for its scale peak",
    "hookip_spark_push": "mirror one traffic sample into the helper's sparkline ring",
    "hookip_spark_clear": "empty the helper's sparkline ring on reset",
    "hookip_spark_ring_info": "read the helper's ring count and revision",
    "hookip_spark_ring_peak": "read the graph scale from the helper's ring",
    "hookip_spark_ring_sig": "fingerprint the helper's ring activity for frame skipping",
    "hookip_spark_ring_frame": "draw the sparkline from the helper's ring in one call",
    "hookip_layout_cols": "fit the Diagnostics columns and the sideways-bar verdict",
    "hookip_resize_warm": "warm the Direct2D preview at app start",
    "hookip_resize_arm": "arm the Direct2D preview for a live drag",
    "hookip_resize_step": "draw one preview frame for the new client size",
    "hookip_resize_end": "replay the final geometry to Tk once",
    "hookip_resize_phase": "report where the resize preview is",
    "hookip_resize_available": "report whether this machine can preview a drag",
    "hookip_resize_release": "drop the cached preview resources",
    "hookip_resize_install": "subclass the toplevel with the native resize proc",
    "hookip_resize_uninstall": "restore the toplevel's original window proc",
    "hookip_selftest": "verify the helper against a built-in ClientHello",
    "hookip_native_abi": "report the ABI version",
    "hookip_native_impl": "report which implementation this helper is",
}

# What each implementation IS, for a report. The two builds are written in
# different languages; the text names the source a reader would look at.
IMPLEMENTATIONS = {
    IMPL_CPP: {
        "name": "cpp",
        "language": "C++",
        "source": "native/hookip_native.cpp",
    },
    IMPL_RUST: {
        "name": "rust",
        "language": "Rust",
        "source": "native/hookip_native/src/lib.rs",
    },
    IMPL_UNKNOWN: {
        "name": "unknown",
        "language": "",
        "source": "",
    },
}


def impl_name(impl_value: int) -> str:
    """The canonical name for an implementation id ("cpp", "rust", "unknown")."""
    try:
        return IMPL_NAMES.get(int(impl_value), "unknown")
    except (TypeError, ValueError, OverflowError):
        return "unknown"


# THE MACHINE'S CPU/RAM HARDWARE TIER, in the helper's own numbers: 0 weak,
# 1 mid, 2 strong (the perf profile's low/mid/high). NOT the runtime load
# level (0 cold .. 2 hot) - the two are opposite ideas that share the numbers
# 0..2. ONE source for the name <-> number mapping so the app and the bridge
# cannot drift apart.
TIER_LEVELS = {"low": 0, "mid": 1, "high": 2}
TIER_NAMES = {0: "low", 1: "mid", 2: "high", -1: "unknown"}


def tier_level(tier_name: str) -> int:
    """The helper's number for a perf profile tier name (unknown -> 1 mid)."""
    return TIER_LEVELS.get(str(tier_name or "").strip().lower(), 1)


def tier_name(tier_level_value: int) -> str:
    """The perf profile's tier name for the helper's number ("unknown" for -1)."""
    try:
        return TIER_NAMES.get(int(tier_level_value), "unknown")
    except (TypeError, ValueError, OverflowError):
        return "unknown"


def probe(dll: Optional[Any]) -> dict:
    """What the LOADED helper says about itself - never guesses.

    Returns ``{"impl", "impl_name", "language", "source", "abi", "exports"}``.

    ``exports`` is the set of names the module's EXPORT TABLE really answers
    (via GetProcAddress on the already-loaded module): a capability is listed
    only when Windows can resolve the symbol, so the report cannot claim a
    function the DLL does not offer. ``impl`` is 0/"unknown" when the helper
    is older than the identity export - reported as such, not assumed.

    A missing helper (``dll is None``) answers an empty report rather than
    raising: the caller decides what "no helper" means (it is normal on a
    non-x64 or source run)."""
    out: dict = {
        "impl": IMPL_UNKNOWN,
        "impl_name": IMPL_NAMES[IMPL_UNKNOWN],
        "language": "",
        "source": "",
        "abi": 0,
        "exports": [],
    }
    if dll is None:
        return out
    try:
        abi_fn = getattr(dll, "hookip_native_abi", None)
        if abi_fn is not None:
            out["abi"] = int(abi_fn())
    except Exception:      # noqa: BLE001 - a report must never raise
        pass
    try:
        impl_fn = getattr(dll, "hookip_native_impl", None)
        if impl_fn is not None:
            out["impl"] = int(impl_fn())
    except Exception:      # noqa: BLE001
        pass
    info = IMPLEMENTATIONS.get(out["impl"], IMPLEMENTATIONS[IMPL_UNKNOWN])
    out["impl_name"] = info["name"]
    out["language"] = info["language"]
    out["source"] = info["source"]
    try:
        out["exports"] = sorted(_resolved_exports(dll))
    except Exception:      # noqa: BLE001
        out["exports"] = []
    return out


def _resolved_exports(dll: Any) -> set:
    """The names GetProcAddress really resolves on the loaded module.

    The same authority the bridge's api_report uses: a name is present only
    when Windows itself can find it, so a string literal inside the code
    cannot be mistaken for an export."""
    names = set()
    try:
        import ctypes
        from ctypes import wintypes as _wt
    except Exception:      # noqa: BLE001
        return names
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetProcAddress.argtypes = [_wt.HMODULE, ctypes.c_char_p]
        k32.GetProcAddress.restype = ctypes.c_void_p
        handle = getattr(dll, "_handle", None)
        if not handle:
            return names
        for name in CAPABILITIES:
            try:
                if k32.GetProcAddress(handle, name.encode("ascii")):
                    names.add(name)
            except (OSError, UnicodeEncodeError, ctypes.ArgumentError):
                break
    except (ImportError, OSError, AttributeError):
        return names
    return names


def capabilities(dll: Optional[Any], info: Optional[dict] = None) -> list:
    """The capabilities the loaded helper really offers.

    Each entry is ``{"export", "does", "present"}``: the export, a plain
    sentence for a diagnostics reader, and whether GetProcAddress resolves
    it. Sorted by export name so two runs compare equal.

    ``info`` is an already-computed ``probe(dll)`` result; passing it avoids
    resolving every export a second time (describe() would otherwise probe
    the module twice for the same report)."""
    probe_info = info if info is not None else probe(dll)
    have = set(probe_info.get("exports") or ())
    out = []
    for name in sorted(CAPABILITIES):
        out.append({
            "export": name,
            "does": CAPABILITIES[name],
            "present": name in have,
        })
    return out


def describe(dll: Optional[Any]) -> dict:
    """The complete identity + capability report for a loaded helper.

    Returns ``probe()`` plus ``{"capabilities", "usable", "summary"}`` where
    ``summary`` is a one-line human sentence for a log or a diagnostics row
    (an empty string when there is no helper to describe).

    ``usable`` is True when the helper answers the ABI this bridge accepts
    (``ABI_VERSION``) - not a claim that a particular call will succeed."""
    info = probe(dll)
    caps = capabilities(dll, info)
    info["capabilities"] = caps
    info["usable"] = bool(dll is not None and info.get("abi") == ABI_VERSION)
    info["summary"] = summary(info)
    return info


def summary(info: dict) -> str:
    """One readable line describing a helper report (see describe())."""
    if not info or not info.get("abi"):
        return ""
    impl = str(info.get("impl_name") or "unknown")
    lang = str(info.get("language") or "")
    abi = info.get("abi")
    caps = info.get("capabilities") or []
    have = sum(1 for c in caps if c.get("present"))
    if lang:
        head = f"{lang} helper ({impl}), ABI {abi}"
    else:
        head = f"helper (implementation unknown), ABI {abi}"
    if caps:
        return f"{head}: {have}/{len(caps)} capabilities"
    return head


# --- THE HANDLER LIBRARY ----------------------------------------------------
# TWO HANDLERS SERVE EVERY REQUEST:
#   * the NATIVE handler - the loaded helper (Rust or C++), which parses AND
#     plans in one crossing;
#   * the PYTHON handler - the pure-Python fallback that must always work.
#
# The app NEVER depends on the native handler existing - it is the fast path,
# not the contract. These functions describe both handlers so a report, a
# test, or a future router can reason about them in one place instead of
# re-deriving "can this run?" at each call site.

# The strategies the NATIVE handler plans, in the helper's own ids (see
# hookip_plan_strategy in the header): the shape each one has.
NATIVE_STRATEGIES = {
    "smart": "hostname split 1..n, record whole either side",
    "chunk": "uniform pieces of the configured size",
    "random": "random 1..n pieces through the hostname, coarse after",
    "coarse": "~1400-byte pieces, hostname cut once",
}

# The strategies the PYTHON handler plans. The pure-Python fallback covers
# ALL FOUR (tlsfrag re-plans any strategy in Python when the helper declines),
# even though only the two measured-faster ones are ROUTED to the helper.
PYTHON_STRATEGIES = frozenset(NATIVE_STRATEGIES)

# Which strategy id the helper expects, as the python names above.
STRATEGY_IDS = {"smart": 0, "chunk": 1, "random": 2, "coarse": 3}

# THE ROUTE: which strategies are sent to the helper. Measured, not assumed -
# see tlsfrag._NATIVE_WINS for the numbers. Kept here as a plain set so the
# handler report and the router agree by construction.
NATIVE_WINS = frozenset({"smart", "random"})

# AND ONLY FOR A SMALL PIECE SIZE: the helper's advantage is that ONE call
# replaces a per-piece randint + slice in Python, so it needs ENOUGH pieces
# to pay for the crossing. With a large configured fragment size the Python
# planner is the cheaper side, so those records go to the Python handler.
# The value is measured - see tlsfrag's table for the numbers - and lives
# here so the report and the router test it the same way.
NATIVE_MAX_CHUNK = 16


def handlers(dll: Optional[Any], *, usable: Optional[bool] = None,
             refused: str = "", chunk_size: Optional[int] = None) -> dict:
    """Describe the two handlers that serve a request: native and Python.

    Returns a dict with:
      ``native``  the helper handler: ``{"available", "impl", "strategies",
                  "routes", "max_chunk", "reason"}`` - ``available`` is True
                  only when the helper is present, answers the ABI and is not
                  retired;
      ``python``  the fallback handler: always available, plans every
                  strategy, never fails to load;
      ``route``   which handler a strategy is sent to: ``"native"`` when the
                  helper is available, the strategy is in NATIVE_WINS AND the
                  piece size is small enough (NATIVE_MAX_CHUNK); otherwise
                  ``"python"``.

    ``usable`` overrides the ABI verdict when a caller already decided it (the
    bridge hides the DLL when it refused it); ``refused`` is the retirement
    reason, if any, which makes the native handler unavailable regardless;
    ``chunk_size`` narrows the route the way the router does (with no size
    given the route is the strategy-only answer, i.e. the best case).

    NOTHING HERE CALLS the helper: it is a description, so it is safe to ask
    on any thread, including before the first connection."""
    info = probe(dll)
    if usable is None:
        usable = bool(dll is not None and info.get("abi") == ABI_VERSION)
    available = bool(dll is not None and usable and not refused)
    small_enough = True
    if chunk_size is not None:
        try:
            small_enough = int(chunk_size) <= NATIVE_MAX_CHUNK
        except (TypeError, ValueError, OverflowError):
            # OverflowError is the non-finite value (float("inf")): a bad
            # chunk size is "not small enough", never an exception out of
            # a description that promises never to raise.
            small_enough = False
    native = {
        "available": available,
        "impl": info.get("impl_name", "unknown"),
        "language": info.get("language", ""),
        "strategies": dict(NATIVE_STRATEGIES),
        "routes": sorted(NATIVE_WINS),
        "max_chunk": NATIVE_MAX_CHUNK,
        "reason": str(refused or ""),
    }
    python = {
        "available": True,      # the fallback must always work
        "strategies": sorted(PYTHON_STRATEGIES),
    }
    route = {}
    for name in sorted(NATIVE_STRATEGIES):
        good = available and small_enough and name in NATIVE_WINS
        route[name] = "native" if good else "python"
    return {"native": native, "python": python, "route": route}


def route_for(strategy: str, dll: Optional[Any], *,
              usable: Optional[bool] = None, refused: str = "",
              chunk_size: Optional[int] = None) -> str:
    """Which handler serves ``strategy``: ``"native"`` or ``"python"``.

    The one place a caller asks the question, so the report in ``handlers()``
    and the router in tlsfrag can never disagree: an unknown strategy is
    always the Python handler (it is the only side that can plan anything),
    and so is a piece size above ``NATIVE_MAX_CHUNK``."""
    sid = STRATEGY_IDS.get(str(strategy or "").strip().lower())
    if sid is None:
        return "python"
    table = handlers(dll, usable=usable, refused=refused,
                     chunk_size=chunk_size)
    return str(table["route"].get(str(strategy).strip().lower(), "python"))


def routes_native(strategy: str, chunk_size: Optional[int] = None) -> bool:
    """ELIGIBILITY only: should this request go to the helper if it is usable?

    The router's half of the question - the strategy is in NATIVE_WINS AND
    the piece size is small enough (NATIVE_MAX_CHUNK). It deliberately does
    NOT ask whether a helper is loaded: tlsfrag's router must not gate on
    ``available()`` (that would skip plan_any_strategy's fallback accounting).

    A caller that wants the FULL answer ("which handler will actually serve
    this?") asks route_for() with the loaded helper instead."""
    name = str(strategy or "").strip().lower()
    if name not in NATIVE_WINS:
        return False
    if chunk_size is not None:
        try:
            if int(chunk_size) > NATIVE_MAX_CHUNK:
                return False
        except (TypeError, ValueError, OverflowError):
            # A non-finite size (float("inf")) raised OverflowError out of
            # this eligibility check, so nativehandlers.plan_native - which
            # calls it unguarded - broke its "never raises" contract.
            return False
    return True


def fallback_handler() -> dict:
    """The Python handler alone: what always works, with no helper loaded.

    Named so a report can describe the fallback WITHOUT importing the bridge
    or touching the DLL - a diagnostics row must be able to say "the Python
    handler plans every strategy" even on a machine where no helper exists."""
    return {
        "available": True,
        "strategies": sorted(PYTHON_STRATEGIES),
        "identity": "python",
    }
