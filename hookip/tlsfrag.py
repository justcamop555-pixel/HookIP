"""TLS ClientHello parsing and fragmentation strategies."""
import os
import random
import struct

from . import native as _native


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
                            host = body[q + 3:q + 3 + nlen].decode(
                                "ascii", "replace").lower()
                            # STRING HYGIENE: never put control chars/
                            # newlines into a log line or a host field. The
                            # offsets are still valid for fragmentation;
                            # only the display name is blanked.
                            if (len(host) > 253 or any(
                                    ord(c) < 33 or ord(c) > 126
                                    for c in host)):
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


def parse_client_hello(data, allow_partial=False):
    """Parse the first TLS ClientHello, preferring the C++ parser.

    The native result is validated and converted to the exact Python
    shape. Any native rejection/unavailability falls through to the
    pure-Python parser, so a missing DLL never disables fragmentation.
    """
    if _native.available():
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
                py = _parse_client_hello_py(data, allow_partial)
                if py is not None and py.get("sni_start") is not None:
                    return py
            return got
    return _parse_client_hello_py(data, allow_partial)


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
    'never coarser than the configured size' contract holds."""
    s, e = info["sni_start"], info["sni_end"]
    if s is None or e is None or e - s < 2:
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


def _parts_keep_sni(parts, info):
    """Validate a native plan before using it: contiguous offsets
    already checked by the bridge; this enforces the no-whole-SNI rule on
    the actual returned chunks. A bad C++ plan falls back to Python."""
    if not parts or info is None:
        return False
    s, e = info.get("sni_start"), info.get("sni_end")
    if s is None or e is None:
        return True
    if e - s < 2:
        return True
    pos = 0
    for p in parts:
        if pos <= s and e <= pos + len(p):
            return False
        pos += len(p)
    return True


# Max sendall calls for ONE first flight: beyond this the effective
# size grows (outside the SNI) instead of flooding the network with
# hundreds of tiny TCP pushes (post-quantum ClientHellos are ~3x
# larger than pre-2024 ones).
_FRAG_SEND_CAP = 128

def fragment(data, strategy="smart", chunk_size=2):
    """Split *data* (the sniffed ClientHello + any extra bytes) into TCP
    segments so that a DPI filter cannot reassemble the SNI in one piece.

    Returns a list of byte chunks to sendall() in order.
    """
    try:
        n = min(255, max(1, int(chunk_size)))   # 255 = config ceiling: an
        # unbounded size (hand-edited settings, a buggy caller) would send
        # the whole head in ONE segment — silently disabling the bypass
    except (TypeError, ValueError, OverflowError):
        # OverflowError covers float('inf')/Decimal overflow; the old
        # handler let it escape into the proxy's handler as an internal
        # error on a malformed settings value.
        n = 2
    # COMBINED NATIVE FAST PATH (default ON): parse + split for the smart
    # strategy in ONE DLL call, BEFORE any Python parse. The old order
    # parsed in Python first "just in case" and then called the DLL, so
    # every connection paid BOTH parsers - the reason the measured native
    # path (11.7 us) lost to pure Python (7.8 us) and the fast path never
    # paid for itself. Now native rejected/unavailable -> the single
    # Python parse below, exactly as before. n=1 keeps Python (a 1-byte
    # config must stay 1-byte inside the SNI). Any rejection - no SNI,
    # truncated, malformed, or a plan that would carry the whole hostname
    # - falls through to the untouched Python paths. HOOKIP_NATIVE=0
    # disables the DLL entirely.
    if strategy == "smart" and n >= 2 and _native.available():
        try:
            _got = _native.plan_smart(data, allow_partial=True, chunk_size=n)
        except Exception:      # noqa: BLE001 - native failure means fallback
            _got = None
        if _got is not None:
            _info_n, _parts_n = _got
            if (_parts_n and len(_parts_n) <= 512
                    and _parts_keep_sni(_parts_n, _info_n)):
                return _parts_n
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
    # Chunk strategy is deterministic: let the C++ planner build the
    # offsets, then validate/reassemble in Python. Smart/random and every
    # malformed/no-SNI/partial case stay in Python (the emergency split is
    # too subtle to duplicate). A native rejection silently falls back.
    # OPT-IN: the C++ planner is correct and covered by C++/parity tests,
    # but for typical 1–3 KB hellos the ctypes call + Python slicing costs
    # more than the Python loop. Default stays Python; set
    # HOOKIP_NATIVE_FRAG=1 to exercise the mixed path in production.
    _native_frag = str(os.environ.get("HOOKIP_NATIVE_FRAG", "")).lower()
    if (strategy == "chunk" and info is not None and _native.available()
            and _native_frag in ("1", "on", "true", "yes")):
        native_parts = _native.fragment_chunk(data, n)
        if native_parts is not None and _parts_keep_sni(native_parts, info):
            return native_parts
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

    head = data[:info["total"]]
    rest = data[info["total"]:]
    has_sni = info["sni_start"] is not None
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
        parts = [head[i:i + 1400] for i in range(0, len(head), 1400)]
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
                size = min(1400, s - i)
                parts.append(head[i:i + size])
                i += size
            i = s
            while i < e:                       # SNI hostname: configured size
                size = min(n, e - i)
                parts.append(head[i:i + size])
                i += size
            i = e
            while i < len(head):               # post-SNI: coarse
                size = min(1400, len(head) - i)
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
            size = min(1400, len(head) - i)
            parts.append(head[i:i + size])
            i += size
    else:  # "smart": keep everything before the SNI hostname intact,
        # then send the hostname itself in tiny segments. Sizes vary per
        # connection (1..n bytes) so consecutive connections do not share
        # one identical segment fingerprint.
        s, e = info["sni_start"], info["sni_end"]
        parts = [head[:s]] if s else []
        i = s
        while i < e:
            size = random.randint(1, n) if n > 1 else 1
            parts.append(head[i:min(i + size, e)])
            i += size
        if e < len(head):
            parts.append(head[e:])
    if has_sni:
        # the hard guarantee, for EVERY strategy (see the helper): with a
        # large configured chunk size the loops above could emit the
        # whole hostname in one segment
        parts = _ensure_sni_split(parts, head, info)
    if rest:
        parts.append(rest)
    return [p for p in parts if p]
