"""ONE implementation of the C++/Python boundary, shared by every caller.

The accelerator (``HookIPNative.dll``) is optional: the app must run, and
must run CORRECTLY, on the pure-Python path. That contract used to be
copy-pasted into tlsfrag, proxy and native.py in slightly different
shapes, which is how a caller drifts: one helper validated a plan, the
next trusted it; one caught ``Exception``, the next caught two types.

THE LIVE SURFACE - what the running app actually reaches:
  * ``MAX_PLAN_PARTS`` - the piece bound (tlsfrag, native);
  * ``max_piece_in_hostname`` / ``pieces_carry_hostname`` - the ONE
    no-whole-hostname rule, used by the native bridge AND by the Python
    planner (it used to be written out three times: in the bridge, in
    tlsfrag and in the C++ helper, so a fix could land on the wrong copy);
  * ``smart_plan`` - the ONE pure-Python ``smart`` planner (tlsfrag's
    ``_py_smart_plan`` used to be a second, near-identical copy of the
    one that lived here).

WHAT IS NOT HERE ANY MORE: the docstring used to advertise ``Segment``
and ``segments()`` - a segment type and a replay that were removed with
their callers, leaving the module's own summary describing code nobody
could import. ``python_plan`` and ``split_inside`` went the same way:
``python_plan`` was a second copy of the ``smart`` planner (the live one
lives in tlsfrag), and ``split_inside`` claimed to be "the one operation
the no-whole-hostname guarantee is built on" while no caller used it -
and it cut inside a PIECE, not inside the HOSTNAME, so it could not keep
that promise anyway. ``plan()`` itself has no production caller either
(tlsfrag plans through one combined call, native.plan_any_strategy,
which returns the parse AND the plan at once); it stays because its
cache contract is tested and it is the only frozen-plan path should a
caller need one again. Everything the connection path really uses is
exercised by test_native.py and test_native_fallback.py.

THE ONLY STATE is the frozen-plan cache (``_plan_cache``) guarded by
``_plan_lock``: it holds at most ``_PLAN_CACHE_MAX`` records and every
other function here is pure. Nothing here does I/O.
"""
from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any, Callable, Iterable, Optional, Sequence

# A plan is validated against the record it was built from; holding more
# than a handful of records would only grow the cache on long sessions.
_PLAN_CACHE_MAX = 256
# A very small chunk size over a big post-quantum ClientHello can produce
# a plan of many thousands of pieces. The callers used to treat a plan
# over 512 parts as "not usable" and plan in Python instead, so freezing
# such a plan would SILENTLY change what goes on the wire. Keep the
# bound in one place: a plan above it is not cached NOR used.
MAX_PLAN_PARTS = 512

_plan_lock = threading.Lock()
_plan_cache: OrderedDict = OrderedDict()   # insertion/LRU order matters
_plan_hits = 0
_plan_falls = 0


def with_native(fn: Optional[Callable[..., Any]], *args: Any) -> Any:
    """Call a native helper; ANY failure (missing export, a raising
    ctypes call, a broken DLL) returns ``None`` so the caller's Python
    path runs. Never raises - the native call sits on every connection's
    first flight."""
    if fn is None:
        return None
    try:
        return fn(*args)
    except Exception:      # noqa: BLE001 - the fallback IS the contract
        return None


def _slices_of_py(data: bytes | bytearray, offsets: Sequence[int],
                  lengths: Sequence[int]) -> list:
    out = []
    pos = 0
    for off, ln in zip(offsets, lengths):
        off, ln = int(off), int(ln)
        if ln <= 0 or off != pos or off + ln > len(data):
            raise ValueError("plan is not lossless")
        out.append(data[off:off + ln])
        pos = off + ln
    if pos != len(data):
        raise ValueError("plan is not lossless")
    return out


def slices_of(data: bytes | bytearray, offsets: Sequence[int],
              lengths: Sequence[int]) -> list:
    """The replay of a plan: byte slices, validated.

    Raises ValueError on a plan that is not disjoint, ordered and inside
    ``data`` - a native plan with any of those defects must never reach a
    socket (it would drop, duplicate or reorder the ClientHello). The Rust
    core checks the plan first when available; Python keeps the full
    fallback."""
    if (isinstance(data, (bytes, bytearray))
            and isinstance(offsets, (list, tuple))
            and isinstance(lengths, (list, tuple))):
        try:
            from . import rustcore
            if rustcore.available():
                ok = rustcore.slices_check(data, offsets, lengths)
                if ok is False:
                    raise ValueError("plan is not lossless")
                if ok is True:
                    return [data[int(off):int(off) + int(ln)]
                            for off, ln in zip(offsets, lengths)]
        except ValueError:
            raise
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _slices_of_py(data, offsets, lengths)


def joined(parts: Iterable[bytes]) -> bytes:
    return b"".join(parts)


def _load_level() -> int:
    """The CPU/RAM verdict currently mirrored into the helper (0/1/2).

    Read through the bridge's PYTHON mirror (a module-level int) rather
    than a ctypes call: the hot path asks this on every connection and
    the crossing alone costs more than the plan it guards. A missing or
    broken bridge reads as 0 - "not loaded" - which only means the plan
    cache keeps the plain strategy's plans, the safe direction.
    """
    try:
        from . import native as _native
        return int(_native.load_level())
    except Exception:      # noqa: BLE001 - optional accelerator
        return 0


def _plan_key(data: bytes, strategy: str, chunk: int, load: int) -> tuple:
    """The identity of a plan: the record, the strategy, the piece size
    AND the load verdict.

    THE LOAD LEVEL BELONGS IN THE KEY. A cached plan is replayed for the
    same bytes, so leaving the verdict out mixed two different plans: a
    cost-first plan built while the machine was hot (level 2) was served
    as the ordinary scatter plan after it cooled down, and the reverse -
    a scatter plan frozen while idle was replayed at level 2, exactly
    when the cost-first path exists to avoid it. The cache is then wrong
    in both directions for as long as the record stays cached.

    THE BYTES ARE PART OF THE KEY, NOT THEIR HASH. ``hash(data)`` is
    truncated on 64-bit builds and two different records can share it;
    a cached plan served for a colliding record would be replayed
    against the WRONG ClientHello - and because the pieces still join
    to a same-length record, ``plan()``'s losslessness check would pass
    it. The key keeps the exact bytes so a hit can only ever be the
    record the plan was built for.
    """
    return (data, strategy, int(chunk), int(load))


def plan(data: bytes, strategy: str, chunk_size: int,
         native_plan: Optional[Callable[..., Any]]) -> Optional[list]:
    """The DLL's segments for this record, frozen once per record.

    Why cache: a browser retries the same ClientHello several times per
    handshake (DPI kills, reconnect ladders), and every rebuild pays the
    same ctypes boundary crossing plus offset validation. The KEY carries
    the record's EXACT bytes, so a plan can only ever be replayed against
    the very bytes it was planned for.

    Returns ``None`` (caller uses Python) when the helper is unavailable,
    the strategy has no native implementation, or the plan is not
    lossless."""
    if native_plan is None or not data:
        return None
    key = _plan_key(data, strategy, chunk_size, _load_level())
    with _plan_lock:
        hit = _plan_cache.get(key)
        if hit is not None:
            # TRUE LRU: a hit moves the key to the young end, so the
            # records a session actually keeps re-handshaking (a browser
            # retry ladder, a chatty tab) survive while one-off hellos
            # age out. The old code CLEARED the whole cache at the limit,
            # throwing every warmed plan away at once.
            _plan_cache.move_to_end(key)
    if hit is not None:
        _bump(hit=True)
        return list(hit)
    raw = with_native(native_plan, data, strategy, chunk_size)
    parts = None
    # the native bridge already proves a plan is contiguous and lossless
    # (native.py); this re-checks the real invariant here - the pieces ARE
    # the record, in order, nothing missing - so a future bridge change
    # cannot hand a socket a broken plan.
    if isinstance(raw, (list, tuple)) and raw and all(
            isinstance(p, (bytes, bytearray)) for p in raw):
        pieces = [bytes(p) for p in raw]
        if joined(pieces) == data:
            parts = pieces
    if parts is not None and len(parts) > MAX_PLAN_PARTS:
        # A usable native plan that is too fragmented to be worth it: say
        # so, or the caller cannot tell this from "the helper is missing".
        _note_native_fallback("too fragmented")
        parts = None
    _bump(hit=False)
    if not parts:
        if raw is None:
            _note_native_fallback("declined")
        return None
    with _plan_lock:
        while len(_plan_cache) >= _PLAN_CACHE_MAX:
            _plan_cache.popitem(last=False)    # evict the oldest record only
        _plan_cache[key] = tuple(parts)
    return parts


def _bump(hit: bool) -> None:
    # The counters are read under _plan_lock (plan_stats) and bumped from
    # every proxy worker thread: an unlocked += is a read-modify-write the
    # GIL can interleave, so two concurrent cache hits could lose one.
    global _plan_hits, _plan_falls
    with _plan_lock:
        _plan_hits += int(hit)
        _plan_falls += int(not hit)


def _note_native_fallback(kind: str) -> None:
    """Forward one fallback reason to the native bridge's counters.

    Imported lazily: this module is on the hot path and must not drag the
    ctypes bridge in just to count (native.py is already imported by every
    caller that uses a native plan, so in practice this is a dict update).
    """
    try:
        from . import native as _native
        _native._note_fallback(kind)
    except Exception:      # noqa: BLE001 - counting must never break a plan
        pass


def smart_plan(data: bytes, sni: tuple, chunk_size: int,
               rng: Callable[[int, int], int]) -> list:
    """The ``smart`` strategy in pure Python: pre-SNI whole, the hostname
    in 1..n byte pieces, then the rest of the record whole.

    THE ONE implementation. This used to exist TWICE - here (as
    ``python_plan``) and in tlsfrag (as ``_py_smart_plan``) - and the two
    copies could drift: a change to the no-whole-hostname rule reached
    one of them only. tlsfrag's planner calls this, so the shape the
    native planner mirrors is written down exactly once.

    Returns [(offset, length)] - the native planner and this one must
    agree on the SHAPE (never a whole hostname in one piece), which
    ``max_piece_in_hostname`` checks for both."""
    start, end = int(sni[0]), int(sni[1])
    n = max(1, min(255, int(chunk_size)))
    span = []
    if start > 0:
        span.append((0, start))
    i = start
    while i < end:
        size = rng(1, n)
        if size < 1:
            size = 1
        if i + size > end:
            size = end - i
        # NEVER the whole hostname, even when n >= its length
        if i == start and size == end - start and size >= 2:
            size = rng(1, end - start - 1)
        span.append((i, i + size))
        i += size
    if end < len(data):
        span.append((end, len(data)))
    return span


def _max_piece_py(lengths: Sequence[int], start: int,
                  end: int) -> int:
    """The longest single piece that lies INSIDE the hostname range.

    The contract the user's bypass rests on: this must always be smaller
    than the hostname. Returns the hostname length for a plan that puts
    it in one piece.

    ``lengths`` are the piece SIZES in order, not the pieces: the native
    bridge already has them (it decodes the plan's length array once),
    so the rule can be applied without a len() call per piece - the
    per-piece len() calls were the single biggest Python cost in the
    bridge's validation pass.

    STOPS WHEN THE OVERLAP IS ALREADY WHOLE. The old loop walked every
    piece and kept a max, so a fine-grained plan paid O(pieces) EVERY
    time: measured 4.1 us for 47 pieces and 46 us for 400, on the
    connection path, once per connection. The only question any caller
    asks is "does one piece carry the WHOLE hostname (or how big is the
    worst one)", and the answer cannot grow past the hostname length -
    so once a piece covers it, the remaining pieces cannot change the
    result. A plan that never reaches that point still walks once, and
    the returning value is identical either way (the `worst` of the
    pieces that were measured, which is exactly the old max whenever the
    loop runs to the end)."""
    s = int(start)
    e = int(end)
    host = e - s
    if host <= 0:
        return 0
    worst = 0
    pos = 0
    for ln in lengths:
        # int(ln) and no `pos >= e: break` early exit: both preserve the
        # historical public fallback for malformed lengths (negative sizes
        # can move pos backwards, and numeric strings/floats are coerced).
        # The `worst >= host` early return is safe: an overlap with
        # [s, e) can never exceed e - s.
        b = pos + int(ln)
        if b > s:
            lo = pos if pos > s else s
            hi = b if b < e else e
            overlap = hi - lo
            if overlap > worst:
                worst = overlap
                if worst >= host:      # cannot be exceeded: stop early
                    return worst
        pos = b
    return worst


def max_piece_in_hostname(lengths: Sequence[int], start: int,
                          end: int) -> int:
    if isinstance(lengths, (list, tuple)):
        try:
            from . import rustcore
            if rustcore.available():
                got = rustcore.max_piece_hostname(lengths, start, end)
                if got is not None:
                    return got
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _max_piece_py(lengths, start, end)


def _pieces_carry_py(lengths: Sequence[int], start: int,
                     end: int) -> bool:
    """True when ONE piece carries the WHOLE hostname.

    The single no-whole-hostname rule, in one place. It was written out
    three times (in the native bridge, in tlsfrag and - in C++ - in the
    helper), so a fix could land on the wrong copy and the bypass could
    quietly be switched off on one path only. Every plan that reaches a
    socket is checked with THIS.

    A hostname of one byte cannot be split and is not a violation."""
    if start is None or end is None or end - start < 2:
        return False
    return _max_piece_py(lengths, start, end) >= end - start


def pieces_carry_hostname(lengths: Sequence[int], start: int,
                          end: int) -> bool:
    if (isinstance(lengths, (list, tuple))
            and isinstance(start, int) and isinstance(end, int)):
        try:
            from . import rustcore
            if rustcore.available():
                got = rustcore.pieces_carry_hostname(lengths, start, end)
                if got is not None:
                    return got
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _pieces_carry_py(lengths, start, end)


def replay_is_exact(data: bytes, parts: Sequence[bytes]) -> bool:
    """True when the pieces are exactly the record, in order, no gaps."""
    return joined(parts) == data


def plan_stats() -> dict:
    """Counters for diagnostics/tests: how often a plan was reused."""
    with _plan_lock:
        return {"hits": _plan_hits, "misses": _plan_falls,
                "cached": len(_plan_cache)}


def reset_plan_cache() -> None:
    """Test hook: forget frozen plans and their counters."""
    global _plan_hits, _plan_falls
    with _plan_lock:
        _plan_cache.clear()
        _plan_hits = _plan_falls = 0
