"""Tests for hookip.dnsmsg — wire format, no network.
Run: python tests/test_dnsmsg.py"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import hookip.dnsmsg as dm  # noqa: E402

RESULTS = []


def check(name, cond, extra: object = ""):
    RESULTS.append((name, cond))
    print(("PASS" if cond else "FAIL"), name, extra, flush=True)


def enc_name(name):
    """Encode a name uncompressed (labels + terminator)."""
    out = b""
    for p in name.rstrip(".").split("."):
        b = p.encode("idna") if any(ord(c) > 127 for c in p) else p.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"


def build_resp(qname, records):
    """Minimal DNS response: header + question + uncompressed answers.
    records: (owner-name, rtype, ttl, rdata bytes)."""
    q = enc_name(qname) + struct.pack(">HH", dm.TYPE_A, 1)
    body = b""
    for (owner, rtype, ttl, rdata) in records:
        body += enc_name(owner) + struct.pack(">HHIH", rtype, 1, ttl, len(rdata)) + rdata
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, len(records), 0, 0)
    return header + q + body


# ---- 0. response/question anti-poisoning ------------------------------
def matching_resp(q, name=None, qtype=None, flags=0x8180, qd=1):
    body = bytearray(q)
    body[2:4] = struct.pack(">H", flags)
    body[4:6] = struct.pack(">H", qd)
    if name is not None or qtype is not None:
        qn = name if name is not None else "example.com"
        qt = qtype if qtype is not None else dm.TYPE_A
        question = enc_name(qn) + struct.pack(">HH", qt, 1)
        body[12:] = question
    return bytes(body)

q = dm.encode_query("example.com", dm.TYPE_A)
check("dns validation: matching response accepted",
      dm.response_matches_query(matching_resp(q), q))
check("dns validation: TXID mismatch rejected",
      not dm.response_matches_query(
          matching_resp(bytes([q[0] ^ 1]) + q[1:]), q))
check("dns validation: missing QR bit rejected",
      not dm.response_matches_query(matching_resp(q, flags=0x0100), q))
check("dns validation: different question name rejected",
      not dm.response_matches_query(
          matching_resp(q, name="evil.example"), q))
check("dns validation: different qtype rejected",
      not dm.response_matches_query(
          matching_resp(q, qtype=dm.TYPE_AAAA), q))
check("dns validation: zero-question response rejected",
      not dm.response_matches_query(matching_resp(q, qd=0), q))

# ---- 1. trailing dot --------------------------------------------------
def test_trailing_dot():
    q1 = dm.encode_query("example.com", dm.TYPE_A)
    q2 = dm.encode_query("example.com.", dm.TYPE_A)
    check("trailing dot: identical question section", q1[12:] == q2[12:],
          f"{q1[12:]!r} vs {q2[12:]!r}")
    check("trailing dot: no empty label",
          q1[12:12 + 13] == b"\x07example\x03com\x00", q1[12:26])
    # IDN path keeps working
    q3 = dm.encode_query("exämple.com.", dm.TYPE_A)
    check("trailing dot: IDN path unaffected", b"xn--exmple-cua" in q3, q3[12:40])


# ---- 2. question-name filtering ---------------------------------------
def test_qname_filter():
    # unrelated A records in the answer section are dropped
    resp = build_resp("target.test", [
        ("target.test", dm.TYPE_A, 60, b"\x01\x02\x03\x04"),
        ("evil.test", dm.TYPE_A, 60, b"\x06\x06\x06\x06"),
        ("other.test", dm.TYPE_AAAA, 60, b"\x20" * 16),
    ])
    rcode, answers = dm.parse_response(resp, qname="target.test")
    vals = [v for (_n, t, _ttl, v) in answers if t == dm.TYPE_A]
    check("qname filter drops unrelated records",
          rcode == 0 and vals == ["1.2.3.4"], str(answers))

    # CNAME chain accepted: alias record + address under the alias
    resp2 = build_resp("chain.test", [
        ("chain.test", 5, 300, enc_name("alias.test")),
        ("evil.test", dm.TYPE_A, 60, b"\x06\x06\x06\x06"),
        ("alias.test", dm.TYPE_A, 60, b"\x09\x09\x09\x09"),
    ])
    rcode, answers = dm.parse_response(resp2, qname="chain.test")
    check("qname filter keeps the CNAME chain",
          any(t == 5 for (_n, t, _ttl, _v) in answers)
          and "9.9.9.9" in [v for (_n, t, _ttl, v) in answers if t == dm.TYPE_A],
          str(answers))

    # A record BEFORE the CNAME in the answer section — the old single-pass
    # filter dropped it (alias still unknown) and the domain looked dead
    resp4 = build_resp("chain.test", [
        ("alias.test", dm.TYPE_A, 60, b"\x0c\x0c\x0c\x0c"),   # before CNAME!
        ("chain.test", 5, 300, enc_name("alias.test")),
    ])
    rcode, answers = dm.parse_response(resp4, qname="chain.test")
    vals = [v for (_n, t, _ttl, v) in answers if t == dm.TYPE_A]
    check("A before CNAME kept (order-independent chain)",
          rcode == 0 and vals == ["12.12.12.12"], str(answers))

    # multi-hop chain, records interleaved with unrelated entries
    resp5 = build_resp("hop.test", [
        ("unrelated.test", dm.TYPE_A, 60, b"\x0e\x0e\x0e\x0e"),
        ("hop2.test", dm.TYPE_A, 60, b"\x0f\x0f\x0f\x0f"),
        ("hop.test", 5, 300, enc_name("hop1.test")),
        ("hop1.test", 5, 300, enc_name("hop2.test")),
        ("hop2.test", dm.TYPE_AAAA, 60, b"\x20" * 15 + b"\x01"),
    ])
    rcode, answers = dm.parse_response(resp5, qname="hop.test")
    a = dm.extract_ips(answers, dm.TYPE_A)
    aaaa = dm.extract_ips(answers, dm.TYPE_AAAA)
    check("multi-hop CNAME chain followed across interleaved records",
          rcode == 0 and a == ["15.15.15.15"] and len(aaaa) == 1
          and "unrelated" not in str(answers), str(answers))

    # no qname -> old behavior (all records), tests keep working
    rcode, answers = dm.parse_response(resp)
    check("no qname: all records returned (back-compat)", len(answers) == 3)

    # case + trailing dot in the question do not break matching
    resp3 = build_resp("MiXeD.Test", [("mixed.test", dm.TYPE_A, 60, b"\x07\x07\x07\x07")])
    rcode, answers = dm.parse_response(resp3, qname="mixed.test.")
    check("qname matching is case/dot insensitive", len(answers) == 1, str(answers))


# ---- 3. compression pointers + record shapes -------------------------
def test_compression_pointers():
    """Real resolvers pointer-compress owner names — the answer records
    must decode through 0xC0 pointers (with the resume position right)."""
    q = enc_name("ptr.test")
    # header(12) + question(name+qtype+qclass); answer owner = pointer to
    # the question's name at offset 12
    answer = (b"\xc0\x0c" + struct.pack(">HHIH", dm.TYPE_A, 1, 60, 4)
              + b"\x0a\x0b\x0c\x0d")
    resp = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + q
            + struct.pack(">HH", dm.TYPE_A, 1) + answer)
    rcode, answers = dm.parse_response(resp, qname="ptr.test")
    vals = [v for (_n, t, _ttl, v) in answers if t == dm.TYPE_A]
    check("0xC0 pointer owner name decodes",
          rcode == 0 and vals == ["10.11.12.13"], str(answers))

    # pointer + A record parses right after (resume position exactness)
    q2 = enc_name("ptr2.test")
    resp2 = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + q2
             + struct.pack(">HH", dm.TYPE_A, 1) + (
        b"\xc0\x0c" + struct.pack(">HHIH", dm.TYPE_A, 1, 30, 4) + b"\x01\x02\x03\x04"))
    rcode, answers2 = dm.parse_response(resp2, qname="ptr2.test")
    check("pointer + A record parses after", rcode == 0
          and [v for (_n, t, _ttl, v) in answers2 if t == dm.TYPE_A] == ["1.2.3.4"],
          str(answers2))

    # truncated packet must raise ValueError, not crash the process
    try:
        dm.parse_response(resp[:len(resp) - 2], qname="ptr.test")
        check("truncated packet rejected", False, "no raise")
    except ValueError:
        check("truncated packet rejected", True)

    # compressed RDATA: CNAME/PTR values may be a compression pointer whose
    # two bytes exactly fill rdlength.
    qfull = enc_name("example.com") + struct.pack(">HH", 1, 1)
    hdr2 = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
    ans_cn = (b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, 2) + b"\xc0\x0c")
    ans_a = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
             + b"\x01\x02\x03\x04")
    rcode, answers_c = dm.parse_response(hdr2 + qfull + ans_cn + ans_a,
                                         qname="example.com")
    vals_c = [(t, v) for (_n, t, _ttl, v) in answers_c]
    check("compressed CNAME RDATA decodes to the question name",
          rcode == 0 and (5, "example.com") in vals_c
          and (1, "1.2.3.4") in vals_c, str(answers_c))
    hdr1 = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    ans_ptr = (b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 60, 2) + b"\xc0\x0c")
    rcode, answers_p = dm.parse_response(hdr1 + qfull + ans_ptr,
                                         qname="example.com")
    check("compressed PTR RDATA decodes to the question name",
          rcode == 0 and any(t == 12 and v == "example.com"
                             for (_n, t, _ttl, v) in answers_p),
          str(answers_p))


def test_rcode_and_aaaa():
    resp = build_resp("gone.test", [])
    # flip rcode to 3 (NXDOMAIN) in the header
    resp = resp[:2] + struct.pack(">H", 0x8183) + resp[4:]
    rcode, answers = dm.parse_response(resp, qname="gone.test")
    check("NXDOMAIN rcode surfaces as 3", rcode == 3 and answers == [])

    resp6 = build_resp("v6.test", [
        ("v6.test", dm.TYPE_AAAA, 120,
         bytes.fromhex("26064700470000000000000000000011"))])
    rcode, answers = dm.parse_response(resp6, qname="v6.test")
    ips = dm.extract_ips(answers, dm.TYPE_AAAA)
    check("AAAA extracted, zero-compressed",
          ips == ["2606:4700:4700::11"], str(ips))

    # TTL comes through parseable
    ttl = [t for (_n, _t, t, _v) in answers if _t == dm.TYPE_AAAA][0]
    check("AAAA ttl parsed", ttl == 120)


# Invoke the function-based checks. These four were accidentally left UNCALLED:
# run_all.py was green while only the inline checks below actually ran.
for _test in (test_trailing_dot, test_qname_filter,
              test_compression_pointers, test_rcode_and_aaaa):
    _test()

# ---- strict encode_query validation -------------------------------------
# valid forms still encode
try:
    q = dm.encode_query("example.com.", dm.TYPE_A)
    check("valid: trailing dot encodes", len(q) > 17)
except ValueError as exc:
    check("valid: trailing dot encodes", False, exc)
try:
    q = dm.encode_query("exämple.com", dm.TYPE_A)
    check("valid: IDN encodes (punycode labels)", b"xn--" in q)
except ValueError as exc:
    check("valid: IDN encodes (punycode labels)", False, exc)
try:
    q = dm.encode_query("a" * 63 + ".com", dm.TYPE_A)
    check("valid: 63-byte label encodes", len(q) > 17)
except ValueError as exc:
    check("valid: 63-byte label encodes", False, exc)

# each invalid case raises ValueError (the proxy reports it as malformed)
for label, bad in [
        ("empty name", ""),
        ("only dots", "."),
        ("empty label a..b", "a..b"),
        ("double trailing dot", "example.com.."),
        ("only two dots", ".."),
        ("trailing dot hides empty label", "a.b.."),
        ("leading dot", ".a.com"),
        ("64-byte label", "a" * 64 + ".com"),
        ("254-byte name", "b" * 63 + "." + "c" * 63 + "." +
         "d" * 63 + "." + "e" * 63 + ".com"),
        ("IDN that fails idna", "exämple..com")]:
    try:
        dm.encode_query(bad, dm.TYPE_A)
        check(f"invalid: {label} raises ValueError", False, "no exception")
    except ValueError:
        check(f"invalid: {label} raises ValueError", True)
    except Exception as exc:
        check(f"invalid: {label} raises ValueError", False, repr(exc))

# round trip: hand-built response where the CNAME appears AFTER its A record
# (order-independent chain, then extract_ips) — plus qname filter drops
# unrelated A records
resp = (b"\xab\xcd\x81\x80\x00\x01\x00\x03\x00\x00\x00\x00"
        b"\x07example\x03com\x00\x00\x01\x00\x01"
        # answer 1: unrelated A (web.test) — must be DROPPED
        b"\x03web\x04test\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x09\x09\x09\x09"
        # answer 2: A for example.com (appears BEFORE the CNAME)
        b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04"
        # answer 3: CNAME example.com -> alias.test (AFTER its A record)
        # RDATA is 12 wire bytes: 1+5 alias + 1+4 test + root.
        b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x0c"
        b"\x05alias\x04test\x00")
rcode, answers = dm.parse_response(resp, qname="example.com")
check("round trip: rcode 0, 2 owned records",
      rcode == 0 and len(answers) == 2, str((rcode, answers)))
check("round trip: CNAME after its A record is followed",
      dm._norm_name(answers[1][3]) == "alias.test" and
      answers[0][3] == "1.2.3.4", str(answers))
check("round trip: unrelated A record dropped by the qname filter",
      "9.9.9.9" not in str(answers))
check("round trip: extract_ips returns only A values",
      dm.extract_ips(answers, dm.TYPE_A) == ["1.2.3.4"],
      str(dm.extract_ips(answers, dm.TYPE_A)))

# ---- one IDNA rule for every caller (idna_label / idna_name) ----------
# A name is encoded per LABEL (RFC 3490), and one helper owns that rule.
# Before it, three modules rolled their own try/except around the
# whole-name codec: one DROPPED a configured bypass entry when the codec
# refused a name, and another left a MIXED UTF-8/punycode name behind a
# bare `except: pass`, so it never matched the resolver's cache key.
long_ascii = "a" * 63 + ".com"          # exactly at the wire limit
check("idna: a valid 63-byte ASCII label is queried, not refused",
      dm.idna_name(long_ascii) == long_ascii
      and len(dm.encode_query(long_ascii)) > 12, "")
from hookip import proxy as _proxy   # noqa: E402
mixed_in = "bücher.example.com"
check("idna: the proxy normalizer applies the rule to EVERY label",
      _proxy._norm_domain(mixed_in)
      == _proxy._norm_domain("xn--bcher-kva.example.com")
      == "xn--bcher-kva.example.com", _proxy._norm_domain(mixed_in))
check("idna: the proxy never keeps a half-encoded name",
      "bücher" not in _proxy._norm_domain(mixed_in), "")
check("idna: a long ASCII label followed by an IDN is a valid query",
      len(dm.encode_query("a" * 63 + ".bücher.de")) > 12
      and dm.idna_name("a" * 63 + ".bücher.de")
      == "a" * 63 + ".xn--bcher-kva.de", "")
check("idna: a real IDN becomes punycode on the wire",
      dm.idna_name("bücher.example.com") == "xn--bcher-kva.example.com"
      and len(dm.encode_query("bücher.example.com")) > 12, "")
check("idna: label-wise output equals the whole-name output when the"
      " codec accepts the name",
      dm.idna_name("münchen.de") == "münchen.de".encode("idna").decode(),
      dm.idna_name("münchen.de"))
check("idna: wildcard and empty labels pass through untouched",
      dm.idna_name("*.münchen.de") == "*.xn--mnchen-3ya.de"
      and dm.idna_name("") == "" and dm.idna_label("*") == "*", "")
check("idna: an unmappable label comes back unchanged (never raises)",
      dm.idna_label("\ud800") == "\ud800", "")
check("idna: comparison keys are built from the same rule",
      dm._norm_name("Bücher.DE.") == dm._norm_name("xn--bcher-kva.de"),
      f"{dm._norm_name('Bücher.DE.')!r}")
for bad, why in (("a..b", "empty label"), ("x" * 64 + ".com", "64-byte label"),
                 ("", "empty name"), ("ü" * 300, "FQDN too long")):
    try:
        dm.encode_query(bad)
        refused = False
    except ValueError:
        refused = True
    check(f"idna: a malformed query is still refused ({why})", refused, "")

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
