"""The two handlers that serve a TLS ClientHello: native and Python.

Every first flight is planned by one of two handlers:

  * the **native handler** - the loaded helper (Rust or C++), which parses
    AND plans in a single boundary crossing;
  * the **Python handler** - the pure-Python planner, which must always work
    (source runs, unsupported machines, a missing or retired helper).

They are not interchangeable in COST - that is the whole reason a router
picks between them - but they ARE interchangeable in RESULT: both obey the
same no-whole-hostname rule (``hotpath.pieces_carry_hostname``) and both
must return pieces that rejoin to the record exactly.

WHY THIS MODULE. Before it, the shape of "which handler" was spread across
the bridge (``plan_any_strategy``), the router (``tlsfrag.native_plan_strategy``)
and the planner (``hotpath.smart_plan``), each with its own fallback story.
``handler_for`` is the ONE place that answers the question, and it answers it
from ``nativeinfo.handlers`` - so the report and the router cannot disagree.

THE CONTRACT EVERY HANDLER FUNCTION KEEPS:

  * NEVER raises: a helper failure, a missing symbol, a malformed plan or a
    bad argument all come back as ``None``, which the caller reads as "the
    other handler plans this";
  * a plan that comes back is PROVEN: the pieces are positive, in order and
    join to the record exactly;
  * no piece may carry the whole hostname (``hotpath`` owns that rule).

Nothing here imports the bridge at module level: ``native.py`` imports
``hotpath``/``nativeinfo`` and a cycle would be a real problem. The bridge
is reached inside the functions that need it.
"""
from __future__ import annotations

from typing import Any, Optional, Sequence

# The strategies the helper plans (ids from hookip_plan_strategy in the
# header), re-exported from nativeinfo so a caller has one import to reach.
from . import nativeinfo
from .nativeinfo import (NATIVE_STRATEGIES, PYTHON_STRATEGIES,  # noqa: F401
                         STRATEGY_IDS, NATIVE_WINS)

# The piece bound shared with hotpath (the router's MAX_PLAN_PARTS). A plan
# bigger than this is refused here too, so a handler cannot return something
# the router would reject later.
from .hotpath import MAX_PLAN_PARTS


def handler_for(strategy: str, chunk_size: Optional[int] = None) -> str:
    """Which handler serves ``strategy`` right now: ``"native"`` or ``"python"``.

    Asked of ``nativeinfo.handlers`` through the bridge's live state - the
    same answer the report shows, so the two cannot drift. ``chunk_size``
    applies the router's piece-size rule (see nativeinfo.NATIVE_MAX_CHUNK).
    Never raises: an unknown strategy or an unavailable helper answers
    ``"python"``, which is the handler that can always plan."""
    try:
        from . import native as _native
        return str(_native.strategy_handler(strategy, chunk_size))
    except Exception:      # noqa: BLE001 - routing must never raise
        return "python"


def handlers_now() -> dict:
    """The current handler table (see nativeinfo.handlers). Never raises.

    ASKS THE ROUTER'S QUESTION, so it uses the router's own availability
    rule (``native.available()``, which loads the helper): a "what serves a
    request?" fact sheet must not say "python" merely because the first
    connection has not arrived yet - it would flip to "native" the moment
    something else loaded the DLL, and a caller would be told two different
    things about the same machine."""
    try:
        from . import native as _native
        _native.available()              # load, exactly as the router does
        return _native.handlers()
    except Exception:      # noqa: BLE001
        return nativeinfo.handlers(None, usable=False)


def native_handler() -> dict:
    """The native handler's description right now."""
    try:
        return dict(handlers_now().get("native") or {})
    except Exception:      # noqa: BLE001 - a description never raises
        return dict(nativeinfo.handlers(None, usable=False).get("native")
                    or {})


def python_handler() -> dict:
    """The Python handler's description (always available)."""
    return nativeinfo.fallback_handler()


def is_lossless(data: bytes, parts: Sequence[bytes]) -> bool:
    """True when the pieces are exactly the record, in order, no gaps.

    The one losslessness rule both handlers are held to: ``b"".join(parts)``
    must reproduce ``data`` byte for byte. A cheap length pre-check refuses
    the impossible case before the join allocates."""
    if parts is None:
        return False
    try:
        if not parts:
            return len(data) == 0
        total = 0
        for p in parts:
            total += len(p)
        if total != len(data):
            return False
        return b"".join(parts) == data
    except Exception:      # noqa: BLE001 - the contract says never raises
        # (an object whose len() raises, a piece that is not bytes-like,
        # a `data` that cannot be compared - all mean "not lossless").
        return False


def _pieces_carry_hostname(pieces: Sequence[bytes], info: Any) -> bool:
    """The no-whole-hostname rule (hotpath), shared by both handlers.

    ONE implementation: the native validator and the Python planner both
    call this, so a change to the rule can only ever land in one place.
    A parse without a usable hostname range has nothing to hide. When the
    rule cannot be evaluated - the parse is not even a dict, or the range or
    piece sizes are unusable - the answer is True (refuse the plan): a check
    that cannot run cannot vouch for the plan."""
    if not isinstance(info, dict):
        return True
    s, e = info.get("sni_start"), info.get("sni_end")
    if s is None or e is None:
        return False
    try:
        from . import hotpath
        return bool(hotpath.pieces_carry_hostname([len(p) for p in pieces],
                                                  int(s), int(e)))
    except Exception:      # noqa: BLE001 - the contract says never raises
        return True


def _validate_native_plan(data: bytes, info: Any,
                          parts: Sequence[bytes]) -> Optional[dict]:
    """Check a native handler's answer before it reaches a socket.

    Returns the normalized ``{"info", "parts"}`` or None when the answer
    fails the contract (a failed answer makes the caller fall back to the
    Python handler). Checks, in order:

      1. every piece is a positive-length bytes-like object;
      2. the pieces rejoin to ``data`` exactly (lossless);
      3. the plan is not bigger than MAX_PLAN_PARTS;
      4. no single piece carries the whole hostname (``hotpath`` rule)."""
    if not isinstance(info, dict):
        return None
    if parts is None:
        # the handler parsed the record and declined to plan it: that is a
        # legitimate "Python plans this" answer, carrying its parse.
        return {"info": info, "parts": None}
    # BYTES-LIKE ONLY, CHECKED BEFORE ANY CONVERSION: bytes(3) is three
    # ZERO bytes, so an answer holding an int piece used to pass as a
    # (zero-filled) plan - or allocate gigabytes for a large int before the
    # lossless check ran. The Python handler's plan_python already requires
    # bytes-like pieces; both handlers now obey the same rule.
    try:
        raw_parts = list(parts)
    except Exception:      # noqa: BLE001 - a hostile iterable is invalid, not fatal
        return None
    if any(not isinstance(p, (bytes, bytearray, memoryview))
           for p in raw_parts):
        return None
    try:
        pieces = [bytes(p) for p in raw_parts]
    except Exception:      # noqa: BLE001 - a bad piece is invalid, not fatal
        return None
    if not pieces or any(len(p) <= 0 for p in pieces):
        return None
    if len(pieces) > MAX_PLAN_PARTS:
        return None
    if not is_lossless(data, pieces):
        return None
    if _pieces_carry_hostname(pieces, info):
        return None
    return {"info": info, "parts": pieces}


def plan_native(data: bytes, strategy: str, chunk_size: int = 2,
                ) -> Optional[dict]:
    """Plan through the NATIVE handler; ``{"info", "parts"}`` or None.

    None means "the Python handler plans this": the helper is unavailable,
    declined the record, or produced an answer that failed the contract.

    The answer is validated by ``_validate_native_plan`` - the pieces are
    proven lossless, within the piece bound and safe about the hostname -
    so a future helper change cannot put a broken flight on the wire.

    ELIGIBILITY FIRST: a strategy the router does not send to the helper
    (``chunk``/``coarse``, or a piece size above ``NATIVE_MAX_CHUNK``) is
    answered ``None`` - "the Python handler plans this" - so this function
    and ``handler_for()`` cannot disagree about which handler serves a
    request."""
    if chunk_size is None:
        # handler_for()/route_for() accept None as "no size constraint" (the
        # strategy-only best case); plan_native() is a planner, so it uses
        # the router's default size instead of handing None to the bridge
        # (which rejects it without a plan) - the two answers must agree.
        chunk_size = 2
    try:
        if not nativeinfo.routes_native(strategy, chunk_size):
            return None
    except Exception:      # noqa: BLE001 - the contract says never raises
        return None
    sid = STRATEGY_IDS.get(str(strategy or "").strip().lower())
    if sid is None or not data:
        return None
    try:
        from . import native as _native
    except Exception:      # noqa: BLE001
        return None
    try:
        got = _native.plan_any_strategy(data, sid, chunk_size)
    except Exception:      # noqa: BLE001
        return None
    if not isinstance(got, tuple) or len(got) != 2:
        return None
    info, parts = got
    return _validate_native_plan(data, info, parts)


def plan_python(data: bytes, strategy: str, info: Any,
                chunk_size: int = 2) -> Optional[list]:
    """Plan through the PYTHON handler: the pieces, or None.

    The fallback every caller can rely on. It plans ANY strategy from a
    parsed ``info`` (the shape ``tlsfrag.parse_client_hello`` returns), and
    the result is held to the same contract as the native one.

    Imported lazily: ``tlsfrag`` owns the Python planning rules and it
    imports this module's neighbours, so the import must not happen at load
    time. None means "no Python plan" (the caller's emergency split applies).
    """
    try:
        from . import tlsfrag
        plan = tlsfrag.python_fragment_plan(data, strategy, info,
                                            chunk_size)
    except Exception:      # noqa: BLE001
        return None
    if plan is None:
        return None
    try:
        pieces = list(plan)
    except Exception:      # noqa: BLE001 - a hostile iterable is invalid, not fatal
        return None
    if not pieces or any(not isinstance(p, (bytes, bytearray, memoryview))
                         for p in pieces):
        return None
    if len(pieces) > MAX_PLAN_PARTS:
        return None
    try:
        out = [bytes(p) for p in pieces]
    except Exception:      # noqa: BLE001 - a bad piece is invalid, not fatal
        return None
    if any(len(p) <= 0 for p in out):
        return None
    if not is_lossless(data, out):
        return None
    # THE SAME NO-WHOLE-HOSTNAME RULE THE NATIVE ANSWER IS HELD TO, via
    # the one shared helper (a rule check that cannot run refuses the
    # plan, exactly as _validate_native_plan does).
    if _pieces_carry_hostname(out, info):
        return None
    return out


def both_agree() -> dict:
    """Self-check the handler pair: are both handlers present and described?

    Returns ``{"native_available", "python_available", "route", "impl"}`` -
    a compact fact sheet for a diagnostics row or a test. It deliberately
    does NOT plan a record (that would be work on the hot path); it asks
    only what the handler table says. Never raises."""
    try:
        table = handlers_now()
    except Exception:      # noqa: BLE001 - a fact sheet never raises
        table = nativeinfo.handlers(None, usable=False)
    native = table.get("native") or {}
    python = table.get("python") or {}
    return {
        "native_available": bool(native.get("available")),
        "python_available": bool(python.get("available")),
        "route": dict(table.get("route") or {}),
        "impl": str(native.get("impl") or "unknown"),
    }
