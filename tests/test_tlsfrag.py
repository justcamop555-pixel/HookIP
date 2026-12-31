"""Tests for hookip.tlsfrag — hand-built ClientHello fixtures, no network.
Run: python tests/test_tlsfrag.py (skips on non-Windows is not needed —
pure stdlib, runs anywhere, but the suite is targeted at the proxy's
Windows use; it runs fine cross-platform).
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import hotpath  # noqa: E402
from hookip import tlsfrag as tf  # noqa: E402

RESULTS = []


def keeps_sni(parts, info):
    """The ONE no-whole-hostname rule (hotpath), applied to real pieces.

    The module-level helper this used to call is gone: the rule now has
    ONE implementation, and the bridge and the Python planner both use
    it."""
    if not parts or info is None:
        return False
    s, e = info.get("sni_start"), info.get("sni_end")
    if s is None or e is None:
        return True
    return not hotpath.pieces_carry_hostname([len(p) for p in parts], s, e)


def check(name, cond, extra=""):
    RESULTS.append((name, cond))
    print(("PASS" if cond else "FAIL"), name, extra, flush=True)


def build_hello(host=None, sni_last=False, extra_ext=True, reclen_override=None):
    """Assemble a TLS record: ClientHello with a configurable extension
    order. Layout (matching the parser): rec hdr 5 | hs type 1 + len 3 |
    ver 2 | random 32 | sidlen 1 (0) | clen 2 | ciphers 2 | comp 1 (0) |
    ext_total 2 | extensions."""
    exts = []
    if host is not None:
        name = host.encode("ascii")
        sni_ext = (struct.pack(">H", len(name) + 3)    # server_name_list len
                   + b"\x00"                             # host_name type
                   + struct.pack(">H", len(name))
                   + name)
        exts.append((0, sni_ext))
    if extra_ext:
        exts.append((0x0017, b""))            # extension_type 23, len 0
        exts.append((0x000a, b"\x00\x02\x00\x1d"))  # supported groups
    if sni_last:
        exts.reverse()
    ext_blob = b"".join(struct.pack(">HH", t, len(v)) + v for t, v in exts)
    hs_body = (b"\x03\x03"                   # client version
               + b"\x11" * 32                # random
               + b"\x00"                     # session id len 0
               + b"\x00\x02\x13\x01"         # cipher suites: len 2, 2 bytes
               + b"\x01\x00"                 # compression: 1 method
               + struct.pack(">H", len(ext_blob)) + ext_blob)
    hs = b"\x01" + struct.pack(">I", len(hs_body))[1:] + hs_body
    reclen = len(hs)
    if reclen_override is not None:
        reclen = reclen_override
    return b"\x16\x03\x01" + struct.pack(">H", reclen) + hs


# ---- 1/2/4: round-trip for every strategy and chunk size -------------
hellos = {
    "with SNI": build_hello("example.com"),
    "SNI last": build_hello("example.com", sni_last=True),
    "no SNI": build_hello(None),
    "no SNI no extra": build_hello(None, extra_ext=False),
    "long name": build_hello("a" * 200 + ".example.com"),
}
for label, rec in hellos.items():
    for strat in ("smart", "chunk", "random"):
        for cs in (1, 2, 5):
            parts = tf.fragment(rec, strat, cs)
            joined = b"".join(parts)
            ok = (parts and all(parts) and joined == rec
                  and len(parts) >= 1)
            check(f"round-trip {label} {strat} cs={cs}", ok,
                  f"{len(parts)} parts")

def _two_entry(first_type, first_name):
    name = b"example.com"
    lb = (bytes([first_type]) + struct.pack(">H", len(first_name))
          + first_name)
    lb += b"\x00" + struct.pack(">H", len(name)) + name
    se = struct.pack(">H", len(lb)) + lb
    eb = struct.pack(">HH", 0, len(se)) + se
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
            + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(eb)) + eb)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs

_zero = _two_entry(0, b"")
_zi = tf.parse_client_hello(_zero)
check("zero-length host_name yields an EMPTY sni, not the next entry",
      _zi is not None and _zi["sni_start"] is not None
      and _zi["sni_end"] == _zi["sni_start"] and _zi["host"] == "",
      str(_zi))
check("zero-length host_name hello still round-trips",
      b"".join(tf.fragment(_zero, "smart", 2)) == _zero)
_ctl = _two_entry(0, b"bad\nhost")
_ci = tf.parse_client_hello(_ctl)
check("control-character SNI is blanked, offsets stay valid",
      _ci is not None and _ci["host"] == ""
      and _ci["sni_start"] is not None
      and _ci["sni_end"] > _ci["sni_start"], str(_ci))
check("control-character SNI hello still round-trips",
      b"".join(tf.fragment(_ctl, "smart", 2)) == _ctl)
_skip = _two_entry(0x99, b"aaaa")
_si = tf.parse_client_hello(_skip)
check("non-host first entry still finds the real name",
      _si is not None and _si["host"] == "example.com", str(_si))

# trailing bytes after the hello must ride along untouched
rec = build_hello("example.com")
# UNKNOWN strategy: a hand-edited/old settings value must not crash the
# proxy; unknown names fall through to the smart split (the safe path).
_unknown = tf.fragment(rec, "future-strategy", 2)
_ui = tf.parse_client_hello(rec)
check("unknown fragmentation strategy falls back safely",
      bool(_unknown) and b"".join(_unknown) == rec
      and keeps_sni(_unknown, _ui), str(len(_unknown)))
tagged = rec + b"\x17\x03\x03\x00\x05hello"
for strat in ("smart", "chunk", "random"):
    parts = tf.fragment(tagged, strat, 2)
    check(f"trailing bytes ride along ({strat})",
          b"".join(parts) == tagged and all(parts))
info = tf.parse_client_hello(rec)
check("parse offsets sane",
      info is not None and rec[info["sni_start"]:info["sni_end"]] == b"example.com"
      and info["host"] == "example.com" and info["total"] == len(rec))
check("plan safety: a whole-SNI chunk is rejected",
      info is not None and not keeps_sni([rec], info))
if info is not None:
    _s, _e = info["sni_start"], info["sni_end"]
    _safe = [rec[:_s + 1], rec[_s + 1:_e], rec[_e:]]
    check("plan safety: split-SNI chunks accepted",
          keeps_sni(_safe, info) and b"".join(_safe) == rec)

# SAFETY NET: a native parser that wrongly reports no SNI must not turn
# fragmentation off for a valid hello. Force that native result and verify
# the Python cross-check recovers the hostname/offsets.
if tf._native.available():
    _native_parse = tf._native.parse_client_hello
    try:
        tf._native.parse_client_hello = lambda data, partial=False: {
            "total": len(data), "sni_start": None, "sni_end": None,
            "host": None}
        cross = tf.parse_client_hello(rec)
        check("native no-SNI result is cross-checked by Python",
              cross is not None and cross["host"] == "example.com"
              and cross["sni_start"] is not None, str(cross))
    finally:
        tf._native.parse_client_hello = _native_parse
else:
    print("SKIP native no-SNI cross-check: DLL not built")

# THE SAME NET ON THE PLANNER PATH (the default one: 'smart' is routed to
# the helper). If the helper plans a record but reports NO hostname, its
# plan cannot be hiding the name - and the answer used to be trusted
# blindly, so fragmentation silently stopped protecting the SNI. The
# bridge's own "whole hostname" rule cannot catch this either: with no
# hostname reported there is no range to check, so the plan looks legal.
if tf._native.available():
    _native_any = tf._native.plan_any_strategy
    try:
        def _no_sni_plan(data, strategy, chunk_size=2, allow_partial=True):
            # a REAL plan (contiguous, lossless) plus an info dict that
            # denies any hostname - the exact shape the bug produced
            parts = [data[i:i + 9] for i in range(0, len(data), 9)]
            return ({"total": len(data), "sni_start": None,
                     "sni_end": None, "host": None}, parts)
        _no_sni_plan = tf._native.plan_any_strategy

        # A piece that SWALLOWS the hostname whole (a coarse split), which
        # is what a planner that knows no hostname produces: the name sits
        # inside one 24-byte piece, so the plan cannot be hiding it.
        def _no_hostname(data, strategy, chunk_size=2, allow_partial=True):
            return ({"total": len(data), "sni_start": None,
                     "sni_end": None, "host": None},
                    [data[0:24], data[24:]])
        tf._native.plan_any_strategy = _no_hostname
        try:
            _planned = tf.fragment(rec, "smart", 2)
            _py = tf._parse_client_hello_py(rec, False)
            # the plan built from the BROKEN answer: it swallows the whole
            # hostname in one piece, so it must never reach the socket
            _bad = _no_hostname(rec, 0, 2)[1]
            _bad_carries = not keeps_sni(_bad, _py)
            check("a native plan with NO hostname is cross-checked by Python",
                  bool(_planned) and b"".join(_planned) == rec
                  and _py.get("sni_start") is not None
                  and keeps_sni(_planned, _py)
                  # the broken answer's own plan really was unsafe, so the
                  # assertion above is not vacuous
                  and _bad_carries,
                  f"{len(_planned)} pieces, host="
                  f"{_py.get('host') if _py else None}, "
                  f"trusted-plan-unSafe={_bad_carries}")
        finally:
            tf._native.plan_any_strategy = _no_sni_plan
    finally:
        tf._native.plan_any_strategy = _native_any
else:
    print("SKIP native plan no-SNI cross-check: DLL not built")

# A native planner exception must fall back to Python, never escape into
# the proxy connection handler (one bad DLL call would kill the site).
if tf._native.available():
    _native_plan = tf._native.plan_smart
    try:
        def _boom(*a, **k):
            raise RuntimeError("simulated native planner failure")
        tf._native.plan_smart = _boom
        _fp = tf.fragment(rec, "smart", 2)
        check("native planner exception falls back to Python",
              bool(_fp) and b"".join(_fp) == rec
              and keeps_sni(_fp, info),
              str(len(_fp)))
    finally:
        tf._native.plan_smart = _native_plan
else:
    print("SKIP native planner exception fallback: DLL not built")

# ---- 0: chunk_size is capped at the config ceiling (255) ---------------
# An unbounded size would send the whole head in ONE segment — silently
# disabling the bypass (a hand-edited settings.json used to be able to
# reach this via a huge fragment_size before the config layer bounded it).
# a malformed settings value can be an infinite float; the handler must
# fall back to 2 bytes instead of letting OverflowError escape into the
# proxy handler.
parts_inf = tf.fragment(rec, "smart", float("inf"))  # pyright: ignore[reportArgumentType]
check("infinite chunk_size handled (2-byte fallback, no crash)",
      bool(parts_inf) and b"".join(parts_inf) == rec, str(len(parts_inf)))

for strat in ("smart", "chunk", "random"):
    parts = tf.fragment(rec, strat, 100000)
    check(f"huge chunk_size capped at 255 ({strat})",
          b"".join(parts) == rec and
          (len(parts) == 1 or max(len(p) for p in parts) <= 255),
          f"{[len(p) for p in parts]}")
rec_big = build_hello("a" * 300 + ".example.com")   # head > 255 bytes
for strat in ("smart", "chunk", "random"):
    parts = tf.fragment(rec_big, strat, 100000)
    check(f"huge chunk_size on a long hello fragments ({strat})",
          len(parts) >= 2 and b"".join(parts) == rec_big and
          max(len(p) for p in parts) <= 255,
          f"{len(parts)} parts")
check("huge chunk_size with NO sni: whole record (nothing to hide)",
      tf.fragment(build_hello(None), "smart", 100000) == [build_hello(None)])

# chunk_size=1 on 'random': sizes stay 1..2 (randint(1, max(2, n)) — the
# floor keeps the sizes from being a constant, matching the docstring)
parts = tf.fragment(rec, "random", 1)
check("random with chunk_size 1 still splits within the SNI",
      len(parts) >= 2 and b"".join(parts) == rec, f"{len(parts)} parts")

# ---- 1: 'random' with SNI LAST — hostname never whole in one segment --
rec_last = build_hello("example-hostname-12345.com", sni_last=True)
info_last = tf.parse_client_hello(rec_last)
sname = b"example-hostname-12345.com"
violations = 0
for _ in range(50):
    parts = tf.fragment(rec_last, "random", 2)
    if any(sname in p for p in parts):
        violations += 1
check("random: SNI-last never whole in one segment (50 runs)",
      violations == 0, f"{violations}/50 violations")

# ---- 'smart' and 'chunk' split the SNI across segments ---------------
for strat in ("smart", "chunk", "random"):
    parts = tf.fragment(rec, strat, 2)
    whole = any(b"example.com" in p for p in parts)
    check(f"{strat}: SNI hostname split across segments", not whole)

# ---- 2: hello WITHOUT SNI -> [head] (+ rest as its own part) ---------
rec_nosni = build_hello(None)
for strat in ("smart", "chunk", "random"):
    parts = tf.fragment(rec_nosni, strat, 2)
    tagged = rec_nosni + b"trailer"
    parts_t = tf.fragment(tagged, strat, 2)
    check(f"no-SNI {strat}: [head] (+rest)",
          parts == [rec_nosni] and len(parts_t) == 2 and parts_t[1] == b"trailer",
          f"{[len(p) for p in parts_t]}")

# The no-split rule reads the parse already made for the site label; it
# must agree with what fragment() would produce, without doing a second plan.
_nosni_info = tf.parse_client_hello(rec_nosni)
check("no_hidden_hostname: complete no-SNI hello is recognised",
      tf.no_hidden_hostname(rec_nosni, _nosni_info) is True, str(_nosni_info))
check("no_hidden_hostname: no-SNI hello with a trailer still has no split",
      tf.no_hidden_hostname(rec_nosni + b"trailer",
                            tf.parse_client_hello(rec_nosni + b"trailer"))
      is True, "")
check("no_hidden_hostname: a real hostname needs splitting",
      tf.no_hidden_hostname(rec, tf.parse_client_hello(rec)) is False, "")
check("no_hidden_hostname: non-TLS data has no hostname",
      tf.no_hidden_hostname(b"GET / HTTP/1.1\r\n\r\n") is True, "")
_nosni_cut = rec_nosni[:40]
check("no_hidden_hostname: a truncated TLS record is not treated as no-SNI",
      tf.no_hidden_hostname(
          _nosni_cut,
          tf.parse_client_hello(_nosni_cut, allow_partial=True)) is False, "")
check("no_hidden_hostname: zero-length host_name sentinel is no-split",
      tf.no_hidden_hostname(rec, {"sni_start": 0, "sni_end": 0}) is True, "")

# ---- 4: truncated / non-TLS / empty / reclen 0 / oversized -----------
for label, blob in (("truncated hello", build_hello("example.com")[:40]),
                    ("non-TLS data", b"GET / HTTP/1.1\r\n\r\n"),
                    ("empty input", b""),
                    ("reclen 0", b"\x16\x03\x01\x00\x00"),
                    ("oversized reclen", b"\x16\x03\x01\xff\xff" + b"\x00" * 20)):
    for strat in ("smart", "chunk", "random"):
        try:
            parts = tf.fragment(blob, strat, 2)
            check(f"fallback {label} ({strat})",
                  b"".join(parts) == blob and not any(None == p for p in parts))
        except Exception as e:
            check(f"fallback {label} ({strat})", False, repr(e))

# malformed SNI length: no raise, host None
rec_bad = bytearray(build_hello("example.com"))
# fixed layout: ext_total at 49-50, SNI ext header at 51 (etype 2,
# elen 2), listlen 55-56, type 57, namelen 58-59, name at 60
rec_bad[58:60] = b"\xff\xff"
info = tf.parse_client_hello(bytes(rec_bad))
check("malformed SNI length -> host None, no raise",
      info is not None and info["host"] is None
      and info["sni_start"] is None, str(info))
for strat in ("smart", "chunk", "random"):
    parts = tf.fragment(bytes(rec_bad), strat, 2)
    check(f"malformed SNI fragments fine ({strat})",
          b"".join(parts) == bytes(rec_bad) and all(parts))

# ---- 3/4: hello_needed values ----------------------------------------
check("hello_needed empty -> 1", tf.hello_needed(b"") == 1)
check("hello_needed non-TLS -> 0", tf.hello_needed(b"GET / HTTP/1.1\r\n") == 0)
check("hello_needed partial header -> remaining",
      tf.hello_needed(b"\x16\x03\x01") == 2)
full = build_hello("example.com")
check("hello_needed complete -> 0", tf.hello_needed(full) == 0)
check("hello_needed partial body -> remaining",
      tf.hello_needed(full[:30]) == len(full) - 30)
# a full-length declared record (reclen 0xFFFF = the structural maximum)
# is WAITED for now: the old 17 000 cap stopped collecting on legitimately
# padded >17 KB hellos, whose incomplete record then fell back to the
# UNFRAGMENTED 4096-byte send (SNI exposed). hello_needed matches
# parse_client_hello's ceiling; the sniff is bounded at 65 540 bytes.
check("hello_needed full-length declared -> keeps waiting",
      tf.hello_needed(b"\x16\x03\x01\xff\xff" + b"\x00" * 10) == 65525)

# a >17 KB padded ClientHello arriving across several reads is now
# collected to completion, parsed, and fragmented (SNI hidden) instead of
# falling back to the unfragmented 4096-byte send
full_padded = build_hello("padded.example.com", extra_ext=True)
# extend with a padding extension (etype 21) to push past 17 KB: the
# declared record length lives at bytes [3:5]
pad_ext = struct.pack(">HH", 21, 20000) + b"\x00" * 20000
pad_hello = (full_padded[:3]
             + struct.pack(">H", int.from_bytes(full_padded[3:5], "big")
                           + len(pad_ext))
             + full_padded[5:] + pad_ext)
info_p = tf.parse_client_hello(pad_hello)
check("padded >17KB hello parses with SNI",
      info_p is not None and info_p["host"] == "padded.example.com",
      str(info_p and info_p["host"]))
check("padded hello completes exactly", tf.hello_needed(pad_hello) == 0)
check("padded hello partial -> still waiting",
      tf.hello_needed(pad_hello[:10000]) == len(pad_hello) - 10000,
      str(tf.hello_needed(pad_hello[:10000])))
parts_p = tf.fragment(pad_hello, "smart", 2)
check("padded hello fragmented, stream round-trips",
      len(parts_p) > 1 and b"".join(parts_p) == pad_hello)

# ---- chunk_size non-int fallback -------------------------------------
for strat in ("smart", "chunk", "random"):
    for bad in (None, "2"):
        try:
            parts = tf.fragment(rec, strat, bad)  # pyright: ignore[reportArgumentType]  # deliberate non-int
            check(f"chunk_size {bad!r} ({strat})",
                  b"".join(parts) == rec and all(parts))
        except Exception as e:
            check(f"chunk_size {bad!r} ({strat})", False, repr(e))

# reclen 0 / oversized are rejected by parse (fragment falls back)
check("parse rejects reclen 0", tf.parse_client_hello(b"\x16\x03\x01\x00\x00") is None)
check("parse rejects oversized", tf.parse_client_hello(
    b"\x16\x03\x01\xff\xff" + b"\x00" * 20) is None)

# ---- 5: SNI entry-type + duplicate-extension FALSE POSITIVES ----------
# helper mirroring build_hello's tail but taking raw extension tuples

def hello_from_exts(exts):
    ext_blob = b"".join(struct.pack(">HH", t, len(v)) + v for t, v in exts)
    hs_body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
               + b"\x00\x02\x13\x01" + b"\x01\x00"
               + struct.pack(">H", len(ext_blob)) + ext_blob)
    hs = b"\x01" + struct.pack(">I", len(hs_body))[1:] + hs_body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def sni_ext(name):
    b = name.encode("ascii")
    return struct.pack(">H", len(b) + 3) + b"\x00" + struct.pack(">H", len(b)) + b


# a server_name extension whose FIRST list entry is NOT host_name (type
# 0) must not yield a 'host' — the old parser read the length bytes of
# ANY first entry as if it were the hostname (false positive: the
# fragmenter would then split garbage offsets)
rec_wrong_type = hello_from_exts(
    [(0, struct.pack(">H", 3 + 4) + b"\x01" + struct.pack(">H", 4) + b"abcd")])
info = tf.parse_client_hello(rec_wrong_type)
check("non-host_name SNI entry -> no host, no offsets",
      info is not None and info["host"] is None
      and info["sni_start"] is None, str(info))

# listlen=0 with fake host_name-shaped padding INSIDE the extension:
# the parser used to scan to the extension end and fabricate an SNI from
# bytes outside the declared name list. Must yield no host and no offsets.
rec_list0 = hello_from_exts(
    [(0, b"\x00\x00" + b"\x00" + struct.pack(">H", 4) + b"evil")])
info = tf.parse_client_hello(rec_list0)
check("SNI listlen=0 ignores padding outside the declared list",
      info is not None and info["host"] is None
      and info["sni_start"] is None, str(info))

# a SECOND server_name extension must not clobber one already parsed
# (the old loop overwrote sni offsets on every etype==0 hit)
rec_two_sni = hello_from_exts([(0, sni_ext("first.example")),
                               (0, sni_ext("second.example"))])
info = tf.parse_client_hello(rec_two_sni)
check("first SNI extension wins, second does not clobber",
      info is not None and info["host"] == "first.example", str(info))

# ---- 6: >17 KB ClientHello records are still fragmented ----------------
# hello_needed stops waiting past 17 KB (truncated-stream guard), but
# parse used to ALSO reject such records — a legitimately PADDED hello
# (some privacy clients pad by design) fell back to an UNFRAGMENTED
# 4096-byte send that exposed the SNI to DPI.
base = build_hello("example.com")
reclen = len(base) - 5
pad = 17020 - reclen                       # total becomes 17025 > 17000
rec_big = base + b"\x00" * pad
rec_big = rec_big[:3] + struct.pack(">H", reclen + pad) + rec_big[5:]
info = tf.parse_client_hello(rec_big)
check("padded >17 KB hello parses with its SNI",
      info is not None and info["host"] == "example.com", str(info))
check("hello_needed still stops waiting past 17 KB",
      tf.hello_needed(rec_big) == 0)
parts = tf.fragment(rec_big, "smart", 2)
check("padded >17 KB hello still gets its SNI fragmented",
      b"".join(parts) == rec_big and len(parts) > 1, str(len(parts)))

# ---- 7: 'random' honours a 1-byte user config (never coarser) ----------
hello = build_hello("example.com", sni_last=True)
info = tf.parse_client_hello(hello)
assert info is not None and info["sni_end"] is not None
e = info["sni_end"]
parts = tf.fragment(hello, "random", 1)
cum = 0
viol = []
for p in parts:
    if cum >= e:
        break
    if len(p) > 1:
        viol.append(len(p))
    cum += len(p)
check("random with chunk_size=1 splits 0..SNI-end into 1-byte pieces",
      not viol and cum >= e, f"viol={viol} cum={cum} e={e}")

# ---- hard guarantee: no segment carries the whole hostname ------------
# a large configured chunk size (compatibility knob, up to 255) used to
# emit the whole hostname in ONE segment with every strategy — silently
# disabling the bypass for a filter that reads passively
host = "subdomain.example-long-name.com"
hello = build_hello(host)
info = tf.parse_client_hello(hello)
assert info is not None, "a valid ClientHello must parse"
s, e = info["sni_start"], info["sni_end"]
for strat in ("smart", "chunk", "random"):
    for n in (2, 32, 255):
        parts = tf.fragment(hello, strat, n)
        # walk absolute offsets; find any single part covering [s,e)
        pos = 0
        whole = False
        for p in parts:
            if pos <= s and s + (e - s) <= pos + len(p):
                whole = True
            pos += len(p)
        check(f"no whole-SNI segment ({strat}, n={n})", not whole,
              f"parts={[len(p) for p in parts]} s={s} e={e}")
        # reassembly must still equal the original bytes
        check(f"reassembly intact ({strat}, n={n})",
              b"".join(parts) == hello, "bytes lost or duplicated")
# ... and the guarantee never makes anything COARSER: a 1-byte config
# still produces all-1-byte pieces inside the SNI span
parts = tf.fragment(hello, "smart", 1)
pos = 0
sizes = []
for p in parts:
    if pos >= s and pos < e:
        sizes.append(len(p))
    pos += len(p)
check("guarantee never coarsens (n=1 stays 1-byte)",
      sizes and max(sizes) == 1, str(sizes))

# ---- multi-entry server_name_list: non-host first entry ---------------
# some stacks put another name type first; the old parser stopped at the
# first entry, found no SNI, and the hello went out UNFRAGMENTED
mname = "hidden.example.net"
nb = mname.encode()
# list length covers BOTH entries: non-host (1+2+2=5) + host
# (1+2+len) = len+8. The old fixture wrote len+5 (host entry excluded);
# the parser only passed because it ignored listlen entirely.
sni_ext_raw = (struct.pack(">H", len(nb) + 8)     # list: TWO entries
               + b"\x02" + struct.pack(">H", 2) + b"ab"   # non-host entry
               + b"\x00" + struct.pack(">H", len(nb))
               + nb)                              # host_name second
# (named _raw: `sni_ext` is the helper FUNCTION defined above — rebinding
# it to bytes is what the type checker rightly refused)
ext_blob = struct.pack(">HH", 0, len(sni_ext_raw)) + sni_ext_raw
hs_body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
           + b"\x00\x02\x13\x01" + b"\x01\x00"
           + struct.pack(">H", len(ext_blob)) + ext_blob)
hs = b"\x01" + struct.pack(">I", len(hs_body))[1:] + hs_body
hello2 = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
info2 = tf.parse_client_hello(hello2)
check("second-entry host_name is parsed as the SNI",
      info2 and info2["host"] == mname and info2["sni_start"] is not None,
      str(info2))
parts2 = tf.fragment(hello2, "smart", 2)
check("second-entry SNI is still fragmented",
      any(len(p) <= 2 for p in parts2) and b"".join(parts2) == hello2,
      f"{[len(p) for p in parts2]}")


# ---- 8: TIMEOUT-TRUNCATED hello — the SNI must not leak whole ---------
# the sniff loop gives up mid-record on a stalled client; the partial
# bytes are still a real ClientHello (the hostname sits early). fragment()
# used to fail the full parse and send the WHOLE partial hello in 4096-
# byte chunks — effectively unfragmented, SNI in one segment.
full_hello = build_hello("truncated.example.com")
info_full = tf.parse_client_hello(full_hello)
sni_s, sni_e = info_full["sni_start"], info_full["sni_end"]
# cut the stream INSIDE the record, after the hostname is complete
cut = sni_e + 8                      # a few bytes past the hostname end
partial = full_hello[:cut]
check("precondition: partial is really incomplete",
      tf.parse_client_hello(partial) is None)
info_p = tf.parse_client_hello(partial, allow_partial=True)
check("partial parse recovers the SNI",
      info_p is not None and info_p["host"] == "truncated.example.com"
      and info_p["total"] == cut, str(info_p))
for strat in ("smart", "chunk", "random"):
    pp = tf.fragment(partial, strat, 2)
    joined = b"".join(pp)
    check(f"partial hello ({strat}): no segment carries the whole hostname",
          not any(partial[sni_s:sni_e] in p for p in pp),
          f"{[len(x) for x in pp]}")
    check(f"partial hello ({strat}): bytes preserved in order",
          joined == partial, "" )
# the hostname ITSELF truncated → no SNI parseable → emergency split
half_cut = sni_s + (sni_e - sni_s) // 2
partial2 = full_hello[:half_cut]
info_p2 = tf.parse_client_hello(partial2, allow_partial=True)
check("host_name-cut partial parse yields no SNI",
      info_p2 is not None and info_p2["host"] is None
      and info_p2["total"] == half_cut, str(info_p2))
pp2 = tf.fragment(partial2, "smart", 2)
check("host_name-cut partial → emergency 1–3 byte pieces",
      all(len(p) <= 3 for p in pp2) and b"".join(pp2) == partial2,
      f"{[len(x) for x in pp2]}")


# ---- 9: unparseable TLS record → emergency split, never 4096 ----------
# a TLS-record-looking blob that is NOT a parseable hello must not go out
# in 4096-byte chunks from a FRAGMENTING proxy (the non-TLS 4096 relay
# split is only for data with no TLS header at all)
for blob in (b"\x16\x03\x01\x00\x05\x99",          # rec hdr cut mid-handshake
             b"\x16\x03\x01\x00\x08\x02" + b"\xff" * 3,  # mangled structures
             b"\x16" + bytes(range(1, 200))):       # garbage body
    em = tf.fragment(blob, "smart", 2)
    check("emergency: TLS-looking blob split small (never 4096)",
          all(len(p) <= 3 for p in em) and b"".join(em) == blob,
          f"{[len(x) for x in em]}")
# non-TLS data keeps the relay 4096 split
nt = b"SSH-2.0-OpenSSH_test\r\n"
nt_p = tf.fragment(nt, "smart", 2)
check("non-TLS data keeps 4096 relay split",
      nt_p == [nt], str([len(x) for x in nt_p]))


# ---- 10: randomized split point in the guarantee post-pass -----------
# the old deterministic midpoint split was itself a fingerprint: every
# connection cut the hostname at the same relative byte
big_hello = build_hello("a" * 60 + ".example.com")
bi = tf.parse_client_hello(big_hello)
bs, be = bi["sni_start"], bi["sni_end"]
splits = set()
for _ in range(60):
    bp = tf._ensure_sni_split([big_hello[:bi["total"]]],
                              big_hello[:bi["total"]], bi)
    # first hostname segment ends somewhere in (s, e)
    s0 = 0
    for seg in bp:
        if s0 < bs + (be - bs) and s0 + len(seg) > bs:
            if s0 + len(seg) < be:
                splits.add(s0 + len(seg) - bs)
            break
        s0 += len(seg)
check("guarantee split point varies across connections",
      len(splits) >= 10, f"{sorted(splits)[:8]} (n={len(splits)})")
# contract holds for every randomized split: both halves shorter than the
# hostname → never the whole hostname in one segment
bp2 = tf.fragment(big_hello, "chunk", 255)
check("randomized split still keeps the whole-hostname guarantee",
      not any(big_hello[bs:be] in p for p in bp2))


# ---- POST-QUANTUM HELLO: chunk strategy send-count bound ----------------
def _pq_hello(host, pad):
    """A structurally valid ClientHello with a ~1.8 KB record
    (post-quantum sized: Chrome/Edge/Firefox enabled X25519+ML-KEM-768
    key shares in 2024, growing the hello from ~600 B to ~1700+ B)."""
    name = host.encode()
    sni_ext = struct.pack(">HHH", 0, len(name) + 5,
                          len(name) + 3) + struct.pack(">BH",
                          0, len(name)) + name
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
            + struct.pack(">H", 2) + b"\x13\x01"
            + b"\x01\x00"
            + struct.pack(">H", len(sni_ext)) + sni_ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    rec = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    return rec + b"\x00" * pad

def test_chunk_strategy_pq_bound():
    """Uniform configured-size pieces over a 1.8 KB hello meant ~900
    sendall calls per handshake (a real diagnostics session showed 759
    fragments on gnu.org). The chunk strategy now keeps the SNI hostname
    split at the CONFIGURED size and sends the rest coarse - bounded
    sends, same stealth at the SNI (mirrors the DoH first-flight cap)."""
    host = "example-for-pq.test"
    hello = _pq_hello(host, 1700)
    info = tf.parse_client_hello(hello)
    check("pq hello parses (sni offsets found)",
          hello[info["sni_start"]:info["sni_end"]] == host.encode(),
          str(info))
    parts = tf.fragment(hello, "chunk", 2)
    check("pq chunk@2: sends bounded (< 128, was ~890)",
          len(parts) < 128, str(len(parts)))
    check("pq chunk@2: lossless tiling",
          b"".join(parts) == hello, "")
    check("pq chunk@2: no segment carries the SNI whole",
          not [p for p in parts if host.encode() in p], "")
    check("pq chunk@2: the SNI is still split at the configured size",
          any(len(p) == 2 for p in parts), "")
    small = _pq_hello(host, 0)
    parts_small = tf.fragment(small, "chunk", 2)
    check("small hello chunk@2: uniform as before (no bound triggered)",
          len(parts_small) == (len(small) + 1) // 2,
          f"{len(parts_small)} vs {(len(small) + 1) // 2}")
    parts_smart = tf.fragment(hello, "smart", 2)
    check("pq smart@2: still bounded and safe",
          len(parts_smart) < 128
          and not [p for p in parts_smart if host.encode() in p], "")

test_chunk_strategy_pq_bound()


# ---- 9: the SAME fixtures against the native parsers (Rust + C++) -------
# The suite above exercises the pure-Python parser. Every fixture here must
# parse IDENTICALLY in the shipped Rust helper and in the C++ reference: a
# disagreement is the "one path fragments, the other sends it whole" bug.
_nat_corpus = [rec, tagged, _zero, _ctl, _skip, rec_wrong_type, rec_list0,
               rec_two_sni, rec_big, hello, build_hello(None),
               build_hello("a" * 200 + ".example.com")]
_nat_corpus += [b[:k] for b in (rec, rec_big, rec_two_sni)
                for k in (0, 1, 4, 5, 6, 20, 44, len(b) - 1)]

if not tf._native.available():
    print("SKIP native parser agreement: HookIPNative.dll not built",
          flush=True)
else:
    _nat_py_bad = []
    for _blob in _nat_corpus:
        for _partial in (False, True):
            _p = tf._parse_client_hello_py(_blob, _partial)
            _n = tf._native.parse_client_hello(_blob, _partial)
            if _p != _n:
                _nat_py_bad.append((len(_blob), _partial, _p, _n))
    check("native: every fixture parses identically in Python and Rust",
          not _nat_py_bad, str(_nat_py_bad[:1]))

# ...and in the C++ reference DLL, driven directly.
_cpp_path = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "native", "build", "HookIPNativeCpp.dll")
if not os.path.isfile(_cpp_path):
    print("SKIP native cpp parser agreement: HookIPNativeCpp.dll not built",
          flush=True)
else:
    import ctypes as _ct
    try:
        _cppdll = _ct.CDLL(_cpp_path)

        class _CInf(_ct.Structure):
            _fields_ = [("total", _ct.c_uint32),
                        ("sni_start", _ct.c_uint32),
                        ("sni_end", _ct.c_uint32),
                        ("has_sni", _ct.c_int32)]

        _cp = _cppdll.hookip_parse_client_hello
        _cp.argtypes = [_ct.c_char_p, _ct.c_uint32, _ct.c_int,
                        _ct.POINTER(_CInf)]
        _cp.restype = _ct.c_int
        _cpp_bad = []
        for _blob in _nat_corpus:
            for _partial in (False, True):
                _p = tf._parse_client_hello_py(_blob, _partial)
                _inf = _CInf()
                _rc = int(_cp(_blob, len(_blob),
                              1 if _partial else 0, _ct.byref(_inf)))
                _nv = None
                if _rc == 1:
                    _nv = {"total": int(_inf.total),
                           "sni_start": (int(_inf.sni_start)
                                         if _inf.has_sni else None),
                           "sni_end": (int(_inf.sni_end)
                                       if _inf.has_sni else None)}
                if _p is None:
                    if _nv is not None:
                        _cpp_bad.append((len(_blob), _partial, "native-only"))
                elif _nv is None:
                    _cpp_bad.append((len(_blob), _partial, "py-only"))
                elif (_p["total"] != _nv["total"]
                        or _p["sni_start"] != _nv["sni_start"]
                        or _p["sni_end"] != _nv["sni_end"]):
                    _cpp_bad.append((len(_blob), _partial, _p, _nv))
        check("native cpp: every fixture parses identically in Python and C++",
              not _cpp_bad, str(_cpp_bad[:1]))
    except OSError as _exc:
        check("native cpp: HookIPNativeCpp.dll loads", False, str(_exc))

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
