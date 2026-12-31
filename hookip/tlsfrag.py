"""TLS ClientHello parsing and fragmentation strategies."""
import os
import random
import re
import struct

from . import hotpath
from . import native as _native
from . import nativeinfo


# C0 controls, space-or-below, DEL and C1 controls: what would break a
# log line or a host field. Every non-ASCII letter is a legitimate name.
_INVISIBLE = re.compile("[\x00-\x20\x7f-\x9f]")


def _parse_client_hello_py(data, allow_partial=False):
    """Parse the first TLS record if it is a ClientHello.

    Returns dict(total, sni_start, sni_end, host) with byte offsets absolute
    in *data*, or None when the payload is not a complete ClientHello record.

    allow_partial=True additionally accepts a TIMEOUT-TRUNCATED record:
    the sniff loop gave up mid-record, but everything up to the cut is
    still real ClientHello bytes. Only structures that fit ENTIRELY inside
    the received bytes are trusted — a host_name entry that itself is cut
    in half yields no SNI (the caller then uses the emergency split).
    """
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        reclen = int.from_bytes(data[3:5], "big")
        total = 5 + reclen
        # degenerate records are not real client hellos — reject so
        # fragment() falls back to the 4096-byte split instead of slicing
        # nonsense offsets. 65540 is the STRUCTURAL maximum (a 2-byte
        # record length cannot exceed 65535); the old 17000 cap here made
        # legitimately padded ClientHellos (>17 KB — some privacy clients
        # pad by design) fall back to an UNFRAGMENTED send, exposing
        # their SNI to DPI. An incomplete record is still rejected by the
        # len(data) < total check below (hello_needed stops waiting at
        # 17 KB, so a truncated stream never reaches a full parse).
        # MINIMUM STRUCTURAL LENGTH: a record shorter than a handshake
        # header + 2-byte version + 32-byte random (39 bytes of body) is
        # not a ClientHello. A TRUNCATED one used to pass this gate, then
        # the fixed p += 2 / p += 32 arithmetic ran past the arrived bytes,
        # body[p] raised IndexError and the caller saw "unparseable" -
        # dropping to the 1-3-byte emergency split instead of the normal
        # strategies. Rejecting it here keeps the intent explicit.
        if reclen < 4 + 2 + 32:
            return None
        if total > 5 + 65535:
            return None
        if len(data) < total:
            if not allow_partial:
                return None
            if len(data) < 6:      # not even the handshake header arrived
                return None
            # partial mode: the head is everything that arrived; every
            # structure below is bounds-checked against the RECEIVED
            # bytes, so a truncated record yields only what is complete
            total = len(data)
        body = data[5:total]
        if body[0] != 0x01:
            return None
        p = 4                    # past handshake header
        p += 2                   # client version
        p += 32                  # random
        if p + 1 > len(body):
            return None
        slen = body[p]           # session id length (1 byte)
        p += 1 + slen
        if p + 2 > len(body):
            return None
        clen = int.from_bytes(body[p:p + 2], "big")
        p += 2 + clen
        if p + 1 > len(body):
            return None
        comp = body[p]
        p += 1 + comp
        if p + 2 > len(body):
            return None
        ext_total = int.from_bytes(body[p:p + 2], "big")
        p += 2
        ext_end = min(p + ext_total, len(body))
        sni_start = sni_end = None
        host = None
        while p + 4 <= ext_end:
            etype, elen = struct.unpack(">HH", body[p:p + 4])
            p += 4
            # server_name (etype 0) extensions are scanned ENTRY BY
            # ENTRY: a list whose first entry is a non-host type (some
            # stacks put other name types first) used to end the search —
            # no SNI found → the hello went out UNFRAGMENTED and the
            # hostname sat in one segment for DPI to read. The first
            # host_name entry in the list (even the second or third)
            # yields the SNI; a second SNI extension never clobbers one
            # we already parsed.
            # BOUNDS: the name list and its entries are checked against
            # ext_end (this extension's declared end), not len(body) —
            # a buggy elen reaching past the extension must not read the
            # FOLLOWING extension's bytes as name entries (a crafted
            # neighbour extension could otherwise plant a fake host_name
            # and steer the fragment split to attacker-chosen offsets).
            if (etype == 0 and sni_start is None and elen >= 5
                    and p + elen <= ext_end):
                # server_name_list: listlen(2) then entries of
                # entrytype(1) namelen(2) name. RESPECT listlen: an
                # extension carrying listlen=0 plus fake host_name-shaped
                # padding used to be parsed as a real SNI (the old loop
                # scanned to the extension end). That fabricated a host and
                # steered the fragment split at attacker-chosen offsets.
                q = p + 2
                data_end = p + elen
                list_len = int.from_bytes(body[p:p + 2], "big")
                list_end = min(q + list_len, data_end)
                while q + 3 <= list_end:
                    etype2 = body[q]
                    nlen = int.from_bytes(body[q + 1:q + 3], "big")
                    if q + 3 + nlen > list_end:
                        break          # malformed — this ext yields nothing
                    if etype2 == 0:    # host_name
                        sni_start = 5 + q + 3
                        sni_end = sni_start + nlen
                        if nlen:
                            # UTF-8 FIRST, ASCII ONLY AS A FALLBACK:
                            # an IDN label arrives as raw UTF-8. The old
                            # decode("ascii", "replace") produced U+FFFD,
                            # which the printable-only guard below then
                            # blanked - so a perfectly displayable name
                            # (b"b\xc3\xbccher.de") was reported as no
                            # host at all.
                            _raw = body[q + 3:q + 3 + nlen]
                            try:
                                host = _raw.decode("utf-8").lower()
                            except UnicodeDecodeError:
                                host = _raw.decode("ascii",
                                                   "replace").lower()
                            # STRING HYGIENE: never put control chars/
                            # newlines into a log line or a host field. The
                            # offsets are still valid for fragmentation;
                            # only the display name is blanked. One regex
                            # search, not one ord() per character: this
                            # path IS the fallback, so it must stay cheap.
                            if (len(host) > 253 or _INVISIBLE.search(host)):
                                host = ""
                        else:
                            host = ""
                        # ZERO-LENGTH: keep the sentinel offsets and
                        # BREAK. Skipping it let the NEXT entry impersonate
                        # the hostname and steered the split. (And not
                        # advancing q here used to hang the parser.)
                        break
                    q += 3 + nlen          # next (non-host) entry
                # a malformed entry length stops this extension only;
                # parsing continues with the next extension
            p += elen
        return {"total": total, "sni_start": sni_start, "sni_end": sni_end, "host": host}
    except (IndexError, ValueError, struct.error):
        return None


# Does the HELPER parse client hellos? Measured: no - see the note
# above parse_client_hello. A caller may flip this after re-measuring.
_NATIVE_PARSES = False



def parse_client_hello(data, allow_partial=False):
    """Parse the first TLS ClientHello, preferring the C++ parser.

    The native result is validated and converted to the exact Python
    shape. Any native rejection/unavailability falls through to the
    pure-Python parser, so a missing DLL never disables fragmentation.
    """
    # PARSE IN PYTHON BY DEFAULT (see _NATIVE_PARSES): measured faster
    # than (or equal to) the DLL across hello sizes, because the ~1.1 us
    # ctypes crossing dwarfs a ClientHello-sized parse.
    if _NATIVE_PARSES and _native.available():
        try:
            got = _native.parse_client_hello(data, allow_partial)
        except Exception:      # noqa: BLE001 - DLL fault means Python
            # A RAISING DLL MUST NEVER ESCAPE: the native call sits on
            # every connection's first flight, and an exception here
            # turned one bad hello into a failed tunnel instead of a
            # fragmented one (the docstring promises the opposite).
            return _parse_client_hello_py(data, allow_partial)
        if got is not None:
            # SAFETY NET: if the native parser reports NO SNI, let the
            # Python parser cross-check. A native edge case must never
            # silently turn fragmentation OFF (the hello would be sent
            # whole and a DPI filter would block every site). The extra
            # parse only runs for no-SNI hellos, not the normal path.
            if got.get("sni_start") is None:
                return _cross_check_sni_less(data, got, allow_partial)
            return got
    return _parse_client_hello_py(data, allow_partial)


def _cross_check_sni_less(data, got, allow_partial):
    """The native answer has no hostname: is that really what the bytes say?

    ONE implementation of the rule for every native caller (the parser and
    the combined planner both reach it). A native edge case must never
    silently turn fragmentation OFF - the hello would then go out whole
    and a DPI filter blocks every site - so a hostname the Python parser
    can still find wins. Returns the native dict itself when Python agrees
    there is no hostname, or cannot parse the record at all."""
    py = _parse_client_hello_py(data, allow_partial)
    if py is not None and py.get("sni_start") is not None:
        return py
    return got


def hello_needed(data):
    """How many more bytes are needed for a complete first TLS record.

    Returns a positive int (at least that many more bytes needed) or
    0 (the record is complete, the data is not TLS at all, or the
    declared record length is oversized garbage — stop waiting).
    It never returns None."""
    if not data:
        return 1
    if data[0] != 0x16:
        return 0
    if len(data) < 5:
        return 5 - len(data)
    reclen = int.from_bytes(data[3:5], "big")
    total = 5 + reclen
    # SAME structural ceiling as parse_client_hello (5 + 65535): the old
    # 17 000 cap STOPPED COLLECTING on a legitimately padded >17 KB
    # ClientHello that arrived across several reads — the incomplete
    # record then failed parse and fell back to the unfragmented 4096-byte
    # send, exposing the SNI to DPI even though parse had been widened to
    # accept big padded hellos. Waiting longer is bounded: the sniff loop
    # stops at 65 540 bytes, and the hello timeout still bounds a stream
    # that never completes.
    if total > 5 + 65535:
        return 0
    return max(0, total - len(data))


def no_hidden_hostname(data, info=None):
    """True when the first flight has no hostname to hide.

    The proxy used to answer this by planning the whole record with
    ``fragment(data, "smart", size)`` and checking ``len(parts) <= 1`` -
    a full parse/plan on every connection just to learn that every
    strategy would send the same bytes, followed by the real plan in
    ``_tunnel_once``. The site label already parsed the record; this rule
    reads that parse instead, so the probe costs no second plan.

    A complete ClientHello without SNI (IP-literal, ECH-only), the
    zero-length host_name sentinel, and non-TLS data all send the same
    bytes under every strategy. A truncated TLS record takes the random
    emergency split and a real hostname is split differently per strategy,
    so both answer False. Never raises on a malformed parse dict."""
    if not data:
        return True
    if data[:1] != b"\x16":
        return True
    if not isinstance(info, dict):
        return False
    s = info.get("sni_start")
    e = info.get("sni_end")
    if s is None or e is None:
        return hello_needed(data) == 0
    # A real serialized ClientHello carrying a ZERO-LENGTH host_name entry
    # parses with sni_start == sni_end == 61 (not 0,0): there is no
    # hostname to hide, so any EMPTY RANGE means no-SNI. An EMPTY host
    # string with a NON-EMPTY range (a control-character SNI that the
    # parser blanked for display) still has hostname bytes on the wire to
    # split, so `host == ""` must NOT be treated as "nothing to hide".
    if s == e:
        return True
    return False


def _ensure_sni_split(parts, head, info):
    """Post-pass guarantee: no single TCP segment may carry the whole
    SNI hostname.

    The configured chunk size can legally be large (up to 255, a
    compatibility knob for middleboxes that choke on tiny segments) —
    with n >= hostname length the per-strategy loops could emit the SNI
    in ONE segment, silently disabling the bypass for a filter that
    reads passively (no reset needed to LOG the hostname). Every part
    that spans [sni_start, sni_end) whole is split at the hostname's
    midpoint. Never makes anything coarser — only finer — so the
    'never coarser than the configured size' contract holds.

    A range that starts at offset 0 (no prefix piece before it) is the
    ZERO-LENGTH host_name sentinel (sni_start == sni_end == 0) or a range
    that cannot belong to a real host_name entry: nothing to split there.
    The old condition matched the sentinel (0 <= 0 and 0 <= b) and called
    randint(1, -1) - an empty range, ValueError straight out of the
    FALLBACK planner for a record the parsers deliberately accept. The
    helper's own planners never treat offset 0 as a hostname (`plan_usable`
    refuses `s == 0`), so the Python planner now refuses it the same way."""
    s, e = info["sni_start"], info["sni_end"]
    if s is None or e is None or s <= 0 or e - s < 2:
        return parts
    out = []
    pos = 0                     # absolute offset of parts[0] in head
    for p in parts:
        a, b = pos, pos + len(p)
        pos = b
        if a <= s and e <= b and (b - a) > 0:
            # split INSIDE the hostname, not at its edges. The split
            # point is RANDOM, not the fixed midpoint: a deterministic
            # cut is itself a fingerprint (every connection splits the
            # hostname at the same relative byte). Both halves stay
            # strictly shorter than the hostname, so the guarantee —
            # no whole hostname in one segment — still holds, and the
            # pass stays never-coarser (only finer).
            split = random.randint(s + 1, e - 1)
            out.append(head[a:split])
            out.append(head[split:b])
        else:
            out.append(p)
    return [p for p in out if p]


# REMOVED: _parts_keep_sni(). It was a THIRD entry point to the
# no-whole-hostname rule (the bridge had one, the C++ helper had one),
# and nothing called it - its docstring promised "a bad C++ plan falls
# back to Python" while that fallback actually lives in the bridge. The
# rule now has ONE implementation (hotpath.pieces_carry_hostname): the
# bridge applies it to every native plan it accepts, and the Python path
# ENFORCES it by construction (_ensure_sni_split splits any piece that
# spans the hostname). A separate verifier in this module could only
# have been a third copy that could drift.


# Max sendall calls for ONE first flight: beyond this the effective
# size grows (outside the SNI) instead of flooding the network with
# hundreds of tiny TCP pushes (post-quantum ClientHellos are ~3x
# larger than pre-2024 ones).
_FRAG_SEND_CAP = 128

# The "ordinary TCP shape" segment size: what an anti-bot host gets after it
# has refused every fragmented handshake AND the unfragmented one. Still not
# a single segment (the filter cannot read the whole SNI in one read), but
# close to what a stock client looks like on the wire. ONE definition, used
# by the "coarse" strategy below and by the proxy's shared coarse rung; the
# two used to carry their own 1400s, and the proxy's copy was reachable as a
# per-connection fragment size that turned this shape into 1400 segments.
COARSE_SEG = 1400


# REMOVED: _native_smart_plan(). It called hotpath.plan(), which froze a
# native smart plan per distinct record behind a hash key. fragment() below
# took over the whole job first (native_plan_strategy returns the plan AND
# the parse from ONE call, for every strategy), so the function had no
# caller left - and hotpath.plan's "frozen plans" counters could never move
# because nothing on the connection path ever called them. Removing the
# wrapper keeps a second, slower entry point from creeping back in; the
# caching machinery in hotpath stays for its own tested contract.


def _cost_first(data, strategy, planned, info=None):
    """Trade the scatter for a coarse split while the machine is loaded.

    The app measures its OWN CPU/RAM share and mirrors the verdict into the
    DLL as a level (0 cold, 1 warm, 2 hot). Only level 2 makes the helper
    answer with a cost-first plan, so this costs one cheap native check and
    returns `planned` unchanged the rest of the time. `coarse`/`chunk`
    already ARE the cheap shapes, and a plan is only replaced by one that is
    strictly cheaper AND still lossless - a busy machine must get a
    weaker-looking-but-correct split, never a broken or unfragmented one.

    `info` is the parse the plan was made from. Its hostname range is
    handed to the helper so the cost-first plan can be checked with the
    same no-whole-hostname rule as every other plan: the under-load plan
    used to be validated for losslessness ONLY, so the one moment nobody
    watches the shape of the first flight (the machine is busy) was also
    the one moment a wrong plan could reach the wire.
    """
    if strategy in ("coarse", "chunk"):
        return planned
    # ONE ATOMIC READ, BEFORE ANY WORK. This used to build the (s, e)
    # tuple first and only then ask the level, so EVERY connection paid a
    # dict lookup pair on a plan it was about to return unchanged ~99% of
    # the time. Below level 2 there is nothing to ask the helper, so the
    # cheapest possible exit comes first.
    if _native.load_level() < 2:
        return planned
    sni = None
    if info:
        s, e = info.get("sni_start"), info.get("sni_end")
        if s is not None and e is not None:
            sni = (int(s), int(e))
    try:
        # ASK THE LEVEL FIRST: plan_under_load() answers None (and counts a
        # "no plan" fallback) below level 2, which would report a Python
        # fallback on every single connection - a false alarm in
        # Diagnostics. The check above already answered it.
        cheap = _native.plan_under_load(data, sni)
    except Exception:      # noqa: BLE001 - the native path is optional
        return planned
    if not cheap or len(cheap) >= len(planned):
        return planned
    if len(cheap) > hotpath.MAX_PLAN_PARTS or b"".join(cheap) != data:
        return planned
    # THE ONE NO-WHOLE-HOSTNAME RULE AGAIN, ON THE FINAL ANSWER. The bridge
    # checked the cost-first plan only when the caller passed `sni`, and
    # `_cost_first` passes None when `info` has no usable range (the
    # cross-check dropped it, or a strategy path ran without one). A
    # cost-first plan is then returned with no no-whole-hostname proof at
    # all, and it REPLACES `planned`, which had passed one. This makes the
    # router the last line for the rule the whole bypass rests on, whatever
    # the bridge or the helper answered.
    if sni is not None and hotpath.pieces_carry_hostname(
            [len(p) for p in cheap], sni[0], sni[1]):
        return planned
    return cheap


# THE STRATEGY TABLE: the ONE place that says which strategies the helper# implements. Before this, the answer was spread over a call site ('smart'
# only, with 'chunk' behind HOOKIP_NATIVE_FRAG), so 'random' and 'coarse'
# silently ran their Python planner on every connection. C++ ids:
# 0 smart, 1 chunk, 2 random, 3 coarse (hookip_plan_strategy).
# ONE SOURCE: the strategy ids and the routing set live in nativeinfo (which
# is what the handler report reads), so the router and the report cannot
# disagree about which strategies the helper plans or which are sent to it.
_NATIVE_STRATEGIES = nativeinfo.STRATEGY_IDS

# WHICH SIDE PLANS EACH STRATEGY: measured, not assumed. A strategy is
# listed only when the helper beat the Python planner by a clear margin
# on this workload; everything else stays in Python, where it is faster
# and costs no ctypes crossing. Re-measure before adding an entry.
#
# 'smart' IS THE DEFAULT STRATEGY, so this entry decides the common case.
# It used to sit in Python: the C++ planner mirrored smart by cutting the
# hostname into 1..n pieces through the same add_uniform loop, and the old
# measurement found a tie, so the table kept the path with no crossing.
# Re-measured 2026-12 (median of interleaved rounds, small hello and a
# 6 KB padded one): the helper is a small win for 'smart' (~5-8 %; ratio
# ~0.92-0.95x) and a clear ~2.1-2.2x win for 'random', while 'chunk' and
# 'coarse' still lose and stay in Python. Numbers are machine-specific;
# re-measure before changing the table.
#
# A strategy listed here is STILL fully guarded: plan_any_strategy
# validates the plan and native_plan_strategy falls back to Python on
# None, and the plan is re-checked for losslessness below.
_NATIVE_WINS = nativeinfo.NATIVE_WINS

# AND ONLY FOR A SMALL PIECE SIZE. The helper's advantage is that ONE
# call replaces a per-piece randint + slice in Python, so it needs ENOUGH
# pieces to pay for the crossing (measured 2.1 us for the call itself,
# plus ~1.3 us of Python-side validation). With a LARGE configured
# fragment size the plan has a handful of pieces and the Python planner
# is the cheaper side - the table used to route those records to the
# helper anyway, so a user on 64-byte fragments paid a crossing to be
# SLOWER than the pure-Python path.
#
# Measured 2026-12-15 on this build (median of 11 rounds x 300 calls,
# realistic 500 B and 1.7 KB post-quantum hellos, three hostnames):
#   piece size  1 / 2 / 4  -> native wins or ties (0.99x - 1.85x)
#   piece size 16         -> a wash (0.93x - 1.21x)
#   piece size 64 / 255   -> PYTHON wins (0.63x - 1.04x)
# The default (2) and the adaptive escalation (1-2) are safely inside.
_NATIVE_MAX_CHUNK = nativeinfo.NATIVE_MAX_CHUNK


def native_plan_strategy(data, strategy, chunk_size):
    """(info, parts) from the ONE combined native planner, or None.

    A usable plan is returned directly. When the helper parsed the record
    but produced no plan (over-fragmented, or a strategy it declines) the
    native parse is still returned with parts=None, so the caller can plan
    in Python without paying a second parse. None means "plan in Python
    from scratch"."""
    # NORMALIZED STRATEGY: "smart" / "SMART" / " smart " are the same
    # strategy to a user, a settings file or the handler report (which
    # lower-cases it) - but the table lookup below was case-sensitive, so
    # a capitalised setting silently SKIPPED the native fast path on every
    # connection while the report said "native". Lower-case once, here.
    # Covers any object with a .strip() returning a string; a non-string
    # strategy is not a strategy at all (None -> Python plans it).
    try:
        strategy = strategy.strip().lower()
    except AttributeError:
        return None
    sid = _NATIVE_STRATEGIES.get(strategy)
    if sid is None:
        return None
    if not data:
        # Count the empty-input fallback HERE too: the early return used to
        # skip plan_any_strategy, so the Diagnostics fallback row stayed
        # empty for empty first flights.
        try:
            _native._last_reason = "empty input"
            _native._note_fallback("empty input")
        except Exception:      # noqa: BLE001 - accounting must not raise
            pass
        return None
    # ONE DECISION: whether this request is ELIGIBLE for the native handler
    # (the strategy table AND the piece-size rule) is answered by nativeinfo
    # - the same table the handler report shows, so the router and the
    # report cannot describe two different systems. Eligibility only: the
    # no-available()-gate rule below still applies, and plan_any_strategy
    # is what records WHY the Python path ran.
    try:
        if not nativeinfo.routes_native(strategy, chunk_size):
            return None
    except Exception:      # noqa: BLE001 - routing must never raise
        return None
    # NO available() GATE HERE. This used to return early when the helper
    # was unavailable, which skipped plan_any_strategy entirely - and that
    # function is the ONE place that records WHY the Python path ran. A
    # retired or missing helper therefore produced NO fallback record at
    # all on the live connection path, so the Diagnostics row said "Python
    # path used: (nothing)" exactly when every connection was in Python.
    # plan_any_strategy still answers None fast in that state (one flag
    # read plus one counter) and reports the reason itself.
    try:
        return _native.plan_any_strategy(data, sid, chunk_size)
    except Exception:      # noqa: BLE001 - the native path is optional
        return None


def _py_smart_plan(data, info, n):
    """Pure-Python ``smart`` plan: [(offset, length)] (see hotpath).

    ONE implementation: hotpath.smart_plan holds it. This used to exist
    twice - here and in hotpath (as python_plan) - and the two copies
    could drift, so a change to the no-whole-hostname rule reached one
    of them only."""
    return hotpath.smart_plan(data, (info["sni_start"], info["sni_end"]),
                               n, random.randint)


def fragment(data, strategy="smart", chunk_size=2):
    """Split *data* (the sniffed ClientHello + any extra bytes) into TCP
    segments so that a DPI filter cannot reassemble the SNI in one piece.

    Returns a list of byte chunks to sendall() in order.
    """
    # NORMALIZE THE STRATEGY ONCE: "SMART" / " Smart " is the same strategy
    # to the planner and to the handler report (nativeinfo.route_for
    # lower-cases it) - the native router below now does the same, and the
    # Python planner compares lower-case names too, so the two paths can
    # never disagree about what a capitalised setting means.
    try:
        strategy = strategy.strip().lower()
    except AttributeError:
        strategy = "smart"
    try:
        n = min(255, max(1, int(chunk_size)))   # 255 = config ceiling: an
        # unbounded size (hand-edited settings, a buggy caller) would send
        # the whole head in ONE segment — silently disabling the bypass
    except (TypeError, ValueError, OverflowError):
        # OverflowError covers float('inf')/Decimal overflow; the old
        # handler let it escape into the proxy's handler as an internal
        # error on a malformed settings value.
        n = 2
    # COMBINED NATIVE FAST PATH (default ON): parse AND plan for EVERY
    # strategy in ONE DLL call, before any Python parse. The old order
    # parsed in Python first "just in case" and then called the DLL, so
    # every connection paid BOTH parsers - and only 'smart' ever used it,
    # so 'random' and 'coarse' were planned in Python on every connection
    # even with a healthy helper.
    #
    # Returns (info, parts). `info` is the native parse: when it is valid
    # but no plan came back (an over-fragmented plan, or a strategy the
    # helper declines) the parse is REUSED, so the Python planner runs
    # without paying a second parse.
    got = native_plan_strategy(data, strategy, n)
    # (info, parts) from this bridge; tolerate anything else (a stubbed or
    # older bridge) as "not planned" instead of raising on the hot path.
    info = parts_n = None
    if isinstance(got, tuple) and len(got) == 2:
        info, parts_n = got
    # THE SAME SAFETY NET AS THE PARSER (one implementation, above): the
    # helper's "no hostname" must not be taken at its word while the
    # Python parser can still find one. 'smart' is routed to the helper,
    # so this is the DEFAULT path - and here the answer was trusted
    # blindly: a helper that missed the SNI produced a plan with no
    # hostname range, which the bridge's "no whole hostname" check cannot
    # police (there is no range to check), so the name could ride one
    # piece and fragmentation silently stopped hiding it.
    #
    # THE PLAN IS DROPPED WHEN THE CROSS-CHECK FINDS A HOSTNAME. A plan
    # made from "no hostname" was not built to hide one; returning it
    # would be trusting a plan whose premise just proved wrong. The parse
    # is kept, so the Python planner below re-plans from it without paying
    # a second parse. Costs one Python parse of an ordinary record, and
    # ONLY when the helper itself reported no hostname - never on the
    # healthy path.
    if isinstance(info, dict) and info.get("sni_start") is None:
        found = _cross_check_sni_less(data, info, allow_partial=True)
        if found is not info and isinstance(found, dict) and \
                found.get("sni_start") is not None:
            info, parts_n = found, None
        else:
            info = found
    # the parts bound lives in hotpath (MAX_PLAN_PARTS), one rule for the
    # cache and for what is allowed onto the wire
    if parts_n and len(parts_n) > hotpath.MAX_PLAN_PARTS:
        # A usable native plan that is TOO FRAGMENTED is dropped and the
        # Python planner runs - record WHY. Without this the Diagnostics
        # row's "too fragmented" explanation could never appear: its only
        # other recorder lived in hotpath.plan(), which has no caller on
        # the connection path any more.
        _native._note_fallback("too fragmented")
    if parts_n and len(parts_n) <= hotpath.MAX_PLAN_PARTS:
        # PROVE THE PLAN BEFORE IT REACHES A SOCKET. The bridge checks the
        # plan twice - the pieces are the record (lossless) and no piece
        # carries the whole hostname (hotpath.pieces_carry_hostname, the
        # ONE rule) - but this branch re-checks the join itself, so a
        # future bridge change, or a helper that returns plausible offsets
        # into the wrong buffer, cannot put a malformed ClientHello on the
        # wire with no Python second opinion. One join compares the pieces
        # to the record the plan was made for; it costs ~0.4 us against
        # the ~5 us call it guards.
        if b"".join(parts_n) != data:
            _native._note_fallback("not lossless")
            # the native parse is still good: reuse it and plan in Python
            # below rather than paying a second parse for the same record.
            parts_n = None
        else:
            if (isinstance(info, dict)
                    and info.get("sni_start") is not None
                    and info.get("sni_start") == info.get("sni_end")):
                # zero-length host_name: there is nothing to hide, so
                # every strategy must send the record whole (the Python
                # planner and no_hidden_hostname make the same rule)
                return [data] if data else [b""]
            parts_n = _cost_first(data, strategy, parts_n, info)
            return parts_n
    # COST-FIRST UNDER LOAD: when the app's own CPU/RAM verdict says the
    # machine is busy, the record rides in a few coarse segments instead of
    # the strategy's scatter. The verdict has been mirrored into the DLL
    # since it was written, but NOTHING on the connection path ever asked
    # for that plan - the load level was set and then never read, so the
    # whole mechanism did nothing. It still splits the hostname (see
    # hookip_plan_load), so this is a cheaper plan, not a weaker one.
    # (A native parse that SUCCEEDED but came with no plan arrives here
    # with info already set and parts_n=None, so this guard does NOT parse
    # again - the helper's parse is reused. Nothing is None here for a
    # record the partial retry below can still read; that branch owns the
    # truncated case.)
    if info is None:
        info = parse_client_hello(data)
    if info is None and data[:1] == b"\x16":
        # TIMEOUT-TRUNCATED hello: the sniff loop gave up mid-record, but
        # everything up to the cut is still real ClientHello — usually
        # WITH the SNI already inside (the hostname sits early in the
        # record). The old fallback sent the whole partial hello in
        # 4096-byte segments: effectively UNFRAGMENTED — the SNI sat in
        # one segment for DPI exactly when the connection was already
        # behaving badly. Partial parse recovers the SNI from the
        # received bytes; the strategies below then split it normally.
        info = parse_client_hello(data, allow_partial=True)
    # (The old env-gated HOOKIP_NATIVE_FRAG branch for 'chunk' was removed:
    # the combined planner above already serves chunk, so the branch could
    # only run after that planner had ALREADY failed, and toggling the
    # variable produced byte-identical plans - 43 parts either way. Dead
    # code on the hot path is worse than none: it reads like a feature.)
    if info is None:
        if data[:1] == b"\x16":
            # EMERGENCY: a TLS record we cannot parse even partially (the
            # record header itself is cut, or the structures are too
            # mangled to locate the SNI). Never send this in 4096-byte
            # chunks — a fragmenting proxy must not be the thing that
            # hands DPI a clean big segment. Random 1–3-byte pieces: no
            # piece can carry a hostname of 4+ chars whole (every real
            # host is ≥ 4). TCP reassembly makes any split correct.
            parts = []
            i = 0
            while i < len(data):
                size = random.randint(1, 3)
                parts.append(data[i:i + size])
                i += size
            return parts or [b""]
        # non-TLS data (SSH/SMTP banners, unknown bytes): keep the coarse
        # 4096-byte relay split — there is no SNI to hide in it
        return [data[i:i + 4096] for i in range(0, len(data), 4096)] or [b""]

    if (isinstance(info, dict)
            and info.get("sni_start") is not None
            and info.get("sni_start") == info.get("sni_end")):
        # zero-length host_name sentinel: no hostname bytes to hide, so no
        # strategy should split the record (previously smart/chunk/random
        # each produced a different split of a record with nothing to hide)
        return [data] if data else [b""]
    plan = python_fragment_plan(data, strategy, info, n)
    if plan is not None:
        return plan
    # the Python planner declined (a malformed info dict, or nothing to
    # do): fall through to the emergency split below, exactly as before.
    if data[:1] == b"\x16":
        parts = []
        i = 0
        while i < len(data):
            size = random.randint(1, 3)
            parts.append(data[i:i + size])
            i += size
        return parts or [b""]
    return ([data[i:i + 4096] for i in range(0, len(data), 4096)]
            or [b""])

def python_fragment_plan(data, strategy, info, chunk_size=2):
    """The PYTHON handler: plan ``data`` from an already-parsed ``info``.

    The same rules ``fragment`` applies after the native fast path has
    declined, exposed as ONE function so ``nativehandlers`` (and a test) can
    drive the Python handler directly instead of re-deriving it. It is the
    fallback every caller can rely on: a source run, an unsupported machine,
    a missing or retired helper.

    ``info`` is the dict ``parse_client_hello`` returns. Returns the list of
    pieces, or None when there is nothing to plan (no parse, or non-TLS
    bytes - the caller's own emergency split covers those). Never raises on
    a bad argument: a planning failure is a None, not an exception on the
    connection path.
    """
    if not data or not isinstance(info, dict):
        return None
    # Same normalization as fragment()/native_plan_strategy(): the
    # strategies below are compared lower-case, so a capitalised name must
    # not fall through to the "smart" else-branch.
    try:
        strategy = strategy.strip().lower()
    except AttributeError:
        strategy = "smart"
    total = info.get("total")
    if not isinstance(total, int) or total <= 0 or total > len(data):
        return None
    try:
        n = min(255, max(1, int(chunk_size)))
    except (TypeError, ValueError, OverflowError):
        n = 2
    # THE SNI RANGE IS VALIDATED, NEVER ASSUMED. The docstring promises
    # "never raises on a bad argument", but the range was read as
    # `info["sni_start"]`: a dict without the key raised KeyError straight
    # out of the FALLBACK planner (the one path that must always work), and
    # a dict whose range is reversed (start > end) was trusted - then
    # hotpath.smart_plan emitted an overlapping prefix (0..start) and
    # suffix (end..len) and the pieces NO LONGER JOINED to the record
    # (measured: a 480-byte hello came back as 490 bytes, ten bytes
    # duplicated onto the wire). Our own parsers always emit a valid range
    # or None, so this is the defensive edge for a caller-built dict: a
    # range that cannot be trusted is REFUSED (None -> the caller's
    # emergency split), never guessed at.
    s_raw = info.get("sni_start")
    e_raw = info.get("sni_end")
    if s_raw is None:
        has_sni = False
    else:
        if e_raw is None:
            return None
        try:
            s, e = int(s_raw), int(e_raw)
        except (TypeError, ValueError, OverflowError):
            # OverflowError is a non-finite float (inf) in a caller-built
            # dict: this planner promises NEVER to raise on a bad argument
            # and it is called unguarded from fragment() on the connection
            # path.
            return None
        if s < 0 or e < s or e > total:
            return None
        if s == 0 and e > 0:
            # A hostname range that starts at offset 0 has no room for the
            # 5-byte record header, the 4-byte handshake header and the
            # client random before it (the earliest a host_name can sit is
            # byte 50-odd): it is a corrupt range, not a hostname. Refused
            # like a reversed range, so _ensure_sni_split can never be
            # handed a zero/negative start.
            return None
        has_sni = True
        # Downstream branches read the dict. Parser results already carry
        # plain ints, so only a caller-built dict with floats/strings pays
        # for a normalized copy (the hot chunk/coarse path skips it).
        if type(s_raw) is not int or type(e_raw) is not int:
            info = {**info, "sni_start": s, "sni_end": e}
    head = data[:info["total"]]
    rest = data[info["total"]:]
    if not has_sni and data[:1] == b"\x16" and hello_needed(data) != 0:
        # truncated record whose SNI never arrived complete — no structure
        # to split at, but a partial hello must not leave the proxy as one
        # big segment either (the tail of the hostname may still be
        # arriving). Same emergency split as below.
        parts = []
        i = 0
        while i < len(data):
            size = random.randint(1, 3)
            parts.append(data[i:i + size])
            i += size
        return parts or [b""]

    if not has_sni:
        # nothing to hide (IP-literal hosts, ECH-only edge cases): every
        # strategy sends the record whole — chopping an SNI-less hello
        # into hundreds of tiny segments only adds latency
        parts = [head]
    elif strategy == "coarse":
        # LEAST-COMPATIBLE DEFAULTS: the whole record in ~1400-byte
        # write-order segments. This is still NOT one segment (the filter
        # cannot read the whole SNI in a single read) but the TCP shape
        # matches an ordinary client far more closely than a 1-2 byte
        # split - for anti-bot systems that score ClientHello
        # fragmentation as a proxy/bot signal, this is the compromise
        # between hiding the SNI and looking ordinary.
        parts = [head[i:i + COARSE_SEG]
                 for i in range(0, len(head), COARSE_SEG)]
    elif strategy == "chunk":
        # POST-QUANTUM HELLO BOUND: Chrome/Edge/Firefox enabled
        # X25519+ML-KEM-768 key shares in 2024 — the ClientHello grew
        # from ~600 B to ~1700+ B. Uniform configured-size pieces over
        # that mean ~900 sendall calls per handshake (a real diagnostics
        # session showed 759 fragments on gnu.org): hundreds of tiny TCP
        # pushes stress small-reassembly middleboxes and low-end
        # machines. Keep the SNI hostname split at the CONFIGURED size
        # (stealth where the DPI needs it) and send the rest in coarse
        # segments — the same shape/bound the DoH first-flight cap uses.
        # (Nothing coarser ever carries the SNI: _ensure_sni_split below
        # still guarantees no segment carries the hostname whole.)
        if len(head) // n > _FRAG_SEND_CAP and has_sni:
            s, e = info["sni_start"], info["sni_end"]
            parts = []
            i = 0
            while i < s:                       # pre-SNI: coarse
                size = min(COARSE_SEG, s - i)
                parts.append(head[i:i + size])
                i += size
            i = s
            while i < e:                       # SNI hostname: configured size
                size = min(n, e - i)
                parts.append(head[i:i + size])
                i += size
            i = e
            while i < len(head):               # post-SNI: coarse
                size = min(COARSE_SEG, len(head) - i)
                parts.append(head[i:i + size])
                i += size
        else:
            parts = [head[i:i + n] for i in range(0, len(head), n)]
    elif strategy == "random":
        # random small sizes from offset 0 THROUGH the whole SNI (the
        # hostname can sit in the second half of the record — Chrome
        # randomizes extension order), then big segments for the rest.
        # The old limit len(head)//2 missed an SNI placed late.
        # NOTE: pre-SNI bytes are deliberately part of the randomized
        # prefix (the shape is the fingerprint) — the 1-byte contract
        # applies to the WHOLE 0..SNI-end range, not just the hostname.
        parts = []
        s, e = info["sni_start"], info["sni_end"]
        i = 0
        # max(1, n) not max(2, n): a user on 1-byte fragments must not
        # get COARSER 1–2-byte pieces here (same contract as the
        # adaptive escalation: never coarser than the configured size)
        while i < e:
            size = min(random.randint(1, max(1, n)), e - i)
            parts.append(head[i:i + size])
            i += size
        while i < len(head):
            size = min(COARSE_SEG, len(head) - i)
            parts.append(head[i:i + size])
            i += size
    else:  # "smart": keep everything before the SNI hostname intact,
        # then send the hostname itself in tiny segments. Sizes vary per
        # connection (1..n bytes) so consecutive connections do not share
        # one identical segment fingerprint. ONE implementation
        # (_py_smart_plan) so the no-whole-hostname rule cannot drift
        # from the native planner's copy of it.
        parts = [head[a:b] for a, b in _py_smart_plan(head, info, n)]
    if has_sni:
        # the hard guarantee, for EVERY strategy (see the helper): with a
        # large configured chunk size the loops above could emit the
        # whole hostname in one segment
        parts = _ensure_sni_split(parts, head, info)
    if rest:
        parts.append(rest)
    return [p for p in parts if p]
