"""Minimal DNS wire-format helpers (stdlib only)."""
import os
import secrets
import struct

TYPE_A = 1
TYPE_AAAA = 28
TYPE_PTR = 12


def encode_query(name, qtype=TYPE_A, randomize_case=False):
    # ONE trailing dot is a legal FQDN form (CONNECT 'Host: example.com.')
    # and must be stripped BEFORE encoding — the ASCII path would else
    # emit an empty label before the terminator and every resolver
    # would answer FormErr/ignore. More than one trailing dot is a name
    # with an empty label and must be rejected below, not silently
    # normalised.
    if name.endswith("."):
        name = name[:-1]
    # strict validation BEFORE encoding: a malformed name (empty, empty
    # label, oversized label/name) used to encode into a garbage wire
    # query that every resolver rejects; the proxy already reports
    # ValueError from here as a malformed request
    if not name:
        raise ValueError("invalid DNS name")
    if any(ord(c) > 127 for c in name):
        # ONE rule (idna_name): the whole-name codec refuses names that are
        # actually valid, e.g. a 63-byte label, and resolvers were then
        # reported as "malformed request" for a real hostname. The label
        # length / FQDN checks below still run on the encoded form.
        try:
            name = idna_name(name).encode("ascii")
        except UnicodeError as exc:
            raise ValueError("invalid DNS name") from exc
    else:
        try:
            name = name.encode("ascii")   # raises UnicodeEncodeError (a
                                          # ValueError) for non-ASCII that
                                          # slipped past the ord() check
        except UnicodeError as exc:
            raise ValueError("invalid DNS name") from exc
    labels_split = name.split(b".")
    if any(not p for p in labels_split):
        raise ValueError("invalid DNS name")      # 'a..b' / '.a' / 'a.'
    if any(len(p) > 63 for p in labels_split):
        raise ValueError("invalid DNS name")      # label > 63 bytes
    if len(name) > 253:
        raise ValueError("invalid DNS name")      # FQDN exceeds 253
    def _case_label(label):
        # DNS 0x20: off-path spoofers must guess each randomized letter
        # case in addition to the 16-bit TXID and source port. Resolvers
        # echo the question verbatim; UDP validation below enforces it.
        if not randomize_case:
            return label
        return bytes((b ^ 0x20) if (65 <= b <= 90 or 97 <= b <= 122)
                     and secrets.randbelow(2) else b for b in label)
    labels = b"".join(bytes([len(p)]) + _case_label(p)
                        for p in labels_split) + b"\x00"
    header = struct.pack(">HHHHHH", int.from_bytes(os.urandom(2), "big"), 0x0100, 1, 0, 0, 0)
    return header + labels + struct.pack(">HH", qtype, 1)


def _is_truncated_py(data):
    return len(data) >= 3 and bool(data[2] & 0x02)


def is_truncated(data):
    """True when the TC bit is set: the answer was CUT at the transport.

    A truncated answer section still parses (whatever records fit), so
    accepting it means silently using a PARTIAL address list - and over
    plaintext UDP a spoofed TC is a cheap way to shove the resolver onto a
    weaker channel. Callers retry over TCP or the next server instead.
    Rust serves it when available; the Python rule stays as the fallback."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.dnsmsg_is_truncated(data)
            if got is not None:
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _is_truncated_py(data)


def _question(data, off=12):
    """Read exactly one question -> (name, qtype, qclass, next_off)."""
    name, off = _read_name(data, off)
    if off + 4 > len(data):
        raise ValueError("truncated question")
    qtype, qclass = struct.unpack(">HH", data[off:off + 4])
    return name, qtype, qclass, off + 4


def _response_matches_query_py(body, query, case_sensitive=False):
    if len(query) < 12 or len(body) < 12:
        return False
    if body[:2] != query[:2]:
        return False
    qflags = int.from_bytes(query[2:4], "big")
    rflags = int.from_bytes(body[2:4], "big")
    if not (rflags & 0x8000):                 # QR must be set
        return False
    if ((qflags >> 11) & 0x0F) != ((rflags >> 11) & 0x0F):
        return False
    qd_q = int.from_bytes(query[4:6], "big")
    qd_r = int.from_bytes(body[4:6], "big")
    if qd_q != 1 or qd_r != 1:
        return False
    try:
        qn, qt, qc, _ = _question(query)
        rn, rt, rc, _ = _question(body)
    except (ValueError, IndexError, struct.error):
        return False
    if case_sensitive:
        # DNS 0x20: the resolver must echo the randomized case from the
        # query. A blind off-path spoofer cannot guess it per letter.
        names_match = str(qn).rstrip(".") == str(rn).rstrip(".")
    else:
        names_match = _norm_name(qn) == _norm_name(rn)
    return names_match and qt == rt and qc == rc


def response_matches_query(body, query, case_sensitive=False):
    """True when a DNS response echoes the query ID/flags/question.

    DoH is already TLS-authenticated, but this rejects a resolver or
    middlebox that swaps in another name answer (cache poisoning), a stale
    response, or a question-less message. Names are compared
    case-insensitively and trailing dots are ignored.
    Rust serves it when available; the Python rule stays as the fallback."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.dnsmsg_response_matches(body, query,
                                                   case_sensitive)
            if got is not None:
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _response_matches_query_py(body, query, case_sensitive)


def _read_name(data, off, limit=None):
    parts = []
    seen = set()
    end = None            # position just after the name in the original stream
    # `limit` bounds bytes consumed BEFORE a compression pointer jumps. A
    # CNAME/PTR RDATA slice must terminate inside its own rdlength; without
    # this the reader ran into the next record's header as if it were a name.
    bound = len(data) if limit is None else min(len(data), limit)
    while True:
        if off < 0 or off >= bound:
            raise ValueError("truncated name")
        length = data[off]
        if length == 0:
            if end is None:
                end = off + 1
            break
        if length & 0xC0 == 0xC0:
            if off + 1 >= bound:
                raise ValueError("truncated pointer")
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if end is None:
                end = off + 2     # caller resumes after the 2-byte pointer
            if ptr in seen:
                raise ValueError("pointer loop")
            seen.add(ptr)
            off = ptr
            bound = len(data)     # after the jump the whole message is readable
        else:
            stop = off + 1 + length
            if stop > bound:
                raise ValueError("truncated name")
            # bytes(...) keeps memoryview inputs working in the Python
            # fallback exactly like the Rust path (memoryview slices have
            # no .decode method).
            parts.append(bytes(data[off + 1: stop])
                         .decode("ascii", "replace"))
            off = stop
    return ".".join(p for p in parts if p), end


def _parse_response_py(data, qname=None):
    try:
        return _parse_response_inner(data, qname)
    except ValueError:
        raise
    except (IndexError, struct.error):
        raise ValueError("malformed DNS message")


def parse_response(data, qname=None):
    """Return (rcode, answers) where answers = [(name, type, ttl, value_str)].

    qname (optional): the question name. When given, only answer records
    that belong to the question are returned — the record's own name must
    equal qname (case-insensitive, trailing dot ignored, IDN-normalized)
    or the current CNAME-chain target. Over DoH this is belt-and-braces;
    over UDP the transaction ID and the connected socket are the only
    other checks, so an answer stuffed with unrelated A records is
    otherwise accepted.
    Malformed/truncated input raises ValueError — never IndexError/
    struct.error (a hostile or corrupt answer must not crash a resolver
    thread). Rust serves the ASCII-name path when available; the Python
    implementation stays as the permanent fallback (including IDNA qnames)."""
    if qname is None or isinstance(qname, str):
        try:
            from . import rustcore
            if rustcore.available():
                got = rustcore.dnsmsg_parse_response(data, qname)
                if got is not None:
                    if got[0] == "error":
                        raise ValueError(str(got[1]))
                    return got[1], got[2]
        except ValueError:
            raise
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _parse_response_py(data, qname)


def idna_label(label):
    """The ASCII (punycode) form of ONE DNS label; the label itself when
    it cannot be encoded.

    IDNA is per LABEL by definition (RFC 3490), and encoding a whole name
    also fails on a valid label just over 63 bytes - so every caller uses
    this one helper instead of copying (and drifting apart in) its own
    try/except. An empty or wildcard label ('*.example.com') is passed
    through untouched: it is a pattern, not a name."""
    s = str(label or "")
    if not s or s.startswith("*") or not any(ord(c) > 127 for c in s):
        return s
    try:
        return s.encode("idna").decode("ascii")
    except (UnicodeError, OSError, ValueError):
        return s


def idna_name(name):
    """The ASCII (punycode) form of a whole name, label by label."""
    return ".".join(idna_label(p) for p in str(name or "").split("."))


def _norm_name(name):
    """Comparable form of a DNS name: no trailing dot, lowercased,
    IDN names converted to their punycode form (same helper as the
    resolver's cache key, so one name has one form everywhere)."""
    n = (name or "").rstrip(".")
    if any(ord(c) > 127 for c in n):
        n = idna_name(n)
    return n.lower()


def _parse_response_inner(data, qname=None):
    if len(data) < 12:
        raise ValueError("short DNS message")
    qd, an, _ns, _ar = struct.unpack(">HHHH", data[4:12])
    rcode = data[3] & 0x0F
    off = 12
    for _ in range(qd):
        _name, off = _read_name(data, off)
        if off + 4 > len(data):
            raise ValueError("truncated question")
        off += 4
    expect = _norm_name(qname) if qname else None

    # Parse every record first, THEN decide ownership. The old filter was
    # single-pass: an A record appearing BEFORE its CNAME in the answer
    # section (legal DNS, and what a caching middlebox or reordered
    # answer can produce) arrived while the alias was still unknown and
    # was silently dropped — the domain then looked like it had 'no
    # addresses' and the proxy refused the connection.
    raw = []
    for _ in range(an):
        name, off = _read_name(data, off)
        if off + 10 > len(data):
            raise ValueError("truncated record header")
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        if len(rdata) < rdlen:
            raise ValueError("truncated record data")
        off += rdlen
        if rtype == TYPE_A and rdlen == 4:
            raw.append((name, rtype, ttl, ".".join(str(b) for b in rdata)))
        elif rtype == TYPE_AAAA and rdlen == 16:
            groups = [rdata[i:i + 2].hex() for i in range(0, 16, 2)]
            raw.append((name, rtype, ttl, _compact_v6(groups)))
        elif rtype == 5:  # CNAME — parse so callers can follow if needed
            rstart = off - rdlen
            cname, name_end = _read_name(data, rstart, limit=off)
            if name_end != off:
                raise ValueError("malformed record data")
            raw.append((name, rtype, ttl, cname))
        elif rtype == TYPE_PTR and rdlen:
            # PTR — used by the DNS self-name probe (doh.self_name_probe:
            # did a resolver answer about ITSELF or hand back a filter's
            # block page?). Without this the answer parsed to nothing and
            # an OpenDNS endpoint answered "no answer", which the probe
            # correctly refuses to call a filter.
            rstart = off - rdlen
            ptr, name_end = _read_name(data, rstart, limit=off)
            if name_end != off:
                raise ValueError("malformed record data")
            raw.append((name, rtype, ttl, ptr))

    if expect is None:
        return rcode, raw

    # Follow the CNAME chain WHEREVER the records appear in the section
    # (order-independent, multi-hop). A/AAAA records under the question
    # name or any chain alias are kept; everything else is dropped.
    aliases = set()
    cur = expect
    changed = True
    while changed:
        changed = False
        for (n, t, _ttl, v) in raw:
            if t == 5 and _norm_name(n) == cur:
                tgt = _norm_name(v)
                if tgt != cur and tgt not in aliases:
                    aliases.add(tgt)
                    cur = tgt
                    changed = True
    allowed = {expect} | aliases
    answers = [rec for rec in raw if _norm_name(rec[0]) in allowed]
    return rcode, answers


def _compact_v6(groups):
    # RFC 5952: compress the longest run of zero groups (>= 2) with "::"
    nums = [int(g, 16) for g in groups]
    best_i, best_len = -1, 1
    i = 0
    while i < 8:
        if nums[i] == 0:
            j = i
            while j < 8 and nums[j] == 0:
                j += 1
            if j - i > best_len:
                best_i, best_len = i, j - i
            i = j
        else:
            i += 1
    if best_i < 0:
        return ":".join(format(n, "x") for n in nums)
    head = ":".join(format(n, "x") for n in nums[:best_i])
    tail = ":".join(format(n, "x") for n in nums[best_i + best_len:])
    return f"{head}::{tail}"


def extract_ips(answers, qtype):
    return [v for (_n, t, _ttl, v) in answers if t == qtype]
