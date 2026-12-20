"""The C++ helper / Python fallback COMBINATION, end to end.

The accelerator is optional, so the product's real contract is not "the
DLL works" but "every record still gets a correct plan, whether the helper
answers, declines, lies, or is not there at all". Each check here fails
against a concrete defect that shipped:

  * a native plan reached the socket after only a part COUNT was checked
    (a truncated plan put a malformed ClientHello on the wire);
  * a plan frozen under one CPU/RAM verdict was replayed under another;
  * 'smart' - the DEFAULT strategy - planned in Python on every
    connection while the helper sat healthy and faster;
  * wrappers existed, were tested, and had no caller at all, so
    api_report() called them wired.

Run: python tests/test_native_fallback.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import hotpath, native, tlsfrag               # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (" " + str(detail)
                                                   if detail else ""))


def make_hello(host="www.example.com", pad=0):
    """A realistic TLS 1.3 ClientHello: record header, handshake header,
    version, random, session id, ciphers, compression, then extensions
    that really carry the host_name."""
    sn = host.encode()
    ext_sni = (b"\x00\x00" + struct.pack(">H", len(sn) + 5)
               + struct.pack(">H", len(sn) + 3) + b"\x00"
               + struct.pack(">H", len(sn)) + sn)
    exts = ext_sni + b"\x00\x2b\x00\x03\x02\x03\x04"
    if pad:
        # a private extension carrying `pad` bytes of padding: what a
        # padded (post-quantum) hello looks like, and what makes the
        # chunk strategy's 128-send cap matter
        exts += b"\x00\x15" + struct.pack(">H", pad) + b"\x00" * pad
    body = (b"\x01\x00\x00\x00\x03\x03" + b"\x11" * 32
            + b"\x20" + b"\x22" * 32 + b"\x00\x04\x13\x01\x13\x02"
            + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    body = b"\x01" + len(body).to_bytes(3, "big") + body[4:]
    return b"\x16\x03\x01" + struct.pack(">H", len(body)) + body


REC = make_hello()
REC_BIG = make_hello(pad=6000)
STRATEGIES = ("smart", "chunk", "random", "coarse")


def make_hello_late_sni(host="www.example.com", pad=4000):
    """A padded hello whose SNI sits AFTER the padding.

    That is the shape that makes the 'random' strategy draw hundreds of
    pieces: its randomised prefix runs from offset 0 through the END of
    the hostname, so a late hostname puts the whole padding in that range.
    """
    sn = host.encode()
    ext_sni = (b"\x00\x00" + struct.pack(">H", len(sn) + 5)
               + struct.pack(">H", len(sn) + 3) + b"\x00"
               + struct.pack(">H", len(sn)) + sn)
    pad_ext = b"\x00\x15" + struct.pack(">H", pad) + b"\x00" * pad
    exts = pad_ext + ext_sni
    body = (b"\x01\x00\x00\x00\x03\x03" + b"\x11" * 32
            + b"\x20" + b"\x22" * 32 + b"\x00\x04\x13\x01\x13\x02"
            + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    body = b"\x01" + len(body).to_bytes(3, "big") + body[4:]
    return b"\x16\x03\x01" + struct.pack(">H", len(body)) + body


def main():
    available = native.available()
    print(f"# native helper: {'loaded (' + str(len(native.api_report()['present'])) + ' exports)' if available else 'NOT available - fallback-only run'}")

    # ---- 1. the fallback IS correct: no helper, same guarantees -------
    # With the helper refused, every strategy must still produce a
    # lossless plan that never carries the whole hostname.
    native.reset_fallback_counters()
    native.refuse("test: forced Python-only run")
    try:
        check("fallback: a refused helper reports unavailable",
              native.available() is False and native.load_level() == 0,
              native.refused_reason())
        info = tlsfrag.parse_client_hello(REC)
        for strat in STRATEGIES:
            parts = tlsfrag.fragment(REC, strat, 2)
            joined = b"".join(parts)
            worst = hotpath.max_piece_in_hostname(
                [len(p) for p in parts], info["sni_start"], info["sni_end"])
            check(f"fallback: '{strat}' without the helper is lossless",
                  joined == REC, f"{len(parts)} pieces")
            check(f"fallback: '{strat}' without the helper hides the host",
                  worst < info["sni_end"] - info["sni_start"],
                  f"longest in-hostname piece {worst} of "
                  f"{info['sni_end'] - info['sni_start']}")
    finally:
        native.reset_refusal()
    check("fallback: the forced refusal is counted as 'retired'",
          native.fallback_report().get("retired", 0) > 0
          or native.last_reason().startswith("native helper retired"),
          f"{native.fallback_report()} last_reason={native.last_reason()!r}")

    # ---- 2. a LYING helper never reaches the wire --------------------
    # A helper that drops the last piece of an otherwise valid plan used
    # to be caught only by the part COUNT check, so a truncated plan was
    # returned to fragment() and sent.
    if available:
        real = native.plan_any_strategy
        for strat in ("smart", "random"):
            native.reset_fallback_counters()

            def truncating(*a, **k):
                got = real(*a, **k)
                if got and got[1] and len(got[1]) > 1:
                    return (got[0], got[1][:-1])
                return got

            native.plan_any_strategy = truncating
            tlsfrag._native.plan_any_strategy = truncating
            try:
                parts = tlsfrag.fragment(REC, strat, 2)
            finally:
                native.plan_any_strategy = real
                tlsfrag._native.plan_any_strategy = real
            check(f"combine: a truncated '{strat}' plan is never sent",
                  b"".join(parts) == REC, f"{len(parts)} pieces")
            # The kind is "invalid native answer": the bridge's vocabulary
            # folds "not lossless" into it (one rule, one bucket), so the
            # Diagnostics row still flags a rejected plan as a WARN.
            check(f"combine: the '{strat}' lossless gate really fires",
                  native.fallback_report().get("invalid native answer", 0) == 1,
                  str(native.fallback_report()))
        # ...and a HEALTHY helper reports no fallback for the same call,
        # or the gate would be firing on good plans (a silent slowdown).
        native.reset_fallback_counters()
        parts = tlsfrag.fragment(REC, "smart", 2)
        check("combine: a healthy plan collects no lossless fallback",
              native.fallback_report().get("not lossless", 0) == 0
              and b"".join(parts) == REC, str(native.fallback_report()))

    # ---- 3. the plan cache keys on the LOAD VERDICT ------------------
    # A plan built while the machine was hot is cost-first; replaying it
    # after the machine cooled served a coarser plan than asked for, and
    # the reverse replayed a scatter plan at level 2 - the exact plan the
    # cost-first path exists to avoid.
    check("cache: the plan key carries the load level",
          hotpath._plan_key(REC, "smart", 2, 0)
          != hotpath._plan_key(REC, "smart", 2, 2), "")
    hotpath.reset_plan_cache()
    calls = []

    def planner(rec, strategy, chunk):
        calls.append((strategy, chunk, hotpath._load_level()))
        return [rec[i:i + 4] for i in range(0, len(rec), 4)] or None

    real_load = hotpath._load_level
    try:
        hotpath._load_level = lambda: 0
        hotpath.plan(REC, "smart", 4, planner)
        hotpath._load_level = lambda: 2
        hotpath.plan(REC, "smart", 4, planner)
        hotpath._load_level = lambda: 0
        hotpath.plan(REC, "smart", 4, planner)
    finally:
        hotpath._load_level = real_load
    check("cache: a verdict change re-plans instead of replaying",
          len(calls) == 2, f"{len(calls)} native builds: {calls}")
    check("cache: the same verdict still replays the frozen plan",
          hotpath.plan_stats()["hits"] >= 1, str(hotpath.plan_stats()))

    # ---- 3b. api_report asks WINDOWS, it does not grep the file -------
    # The old report scanned the DLL's BYTES for "hookip_...", so ordinary
    # text looked like an export, and because `present` and `unwrapped`
    # both came from that one set, the two checks built on it could not
    # fail on any file. This reproduces the reported failure exactly: a
    # file whose bytes contain an export name must NOT produce that name
    # unless Windows really exports it.
    import tempfile as _tf
    _fake_dir = _tf.mkdtemp(prefix="hookip_apireport_")
    _fake = os.path.join(_fake_dir, "HookIPNative.dll")
    with open(_fake, "wb") as _fh:
        _fh.write(b"MZ" + b"\x00" * 60
                  + b"hookip_exported\x00"
                  + b"hookip_phantom_only_in_a_string\x00")
    _saved_path = native._path
    _saved_dll = native._dll
    _saved_loaded = native._loaded
    _saved_cands = native._candidates
    try:
        # _load() walks _candidates(), NOT _path: stubbing only the path
        # left the real DLL loaded and made the report answer for it.
        native._candidates = lambda: [_fake]
        native._dll = None
        native._loaded = False
        native._path = _fake
        _fp = native.api_report()
    finally:
        native._path = _saved_path
        native._candidates = _saved_cands
        native._dll = _saved_dll
        native._loaded = _saved_loaded
        shutil_shim = __import__("shutil")
        shutil_shim.rmtree(_fake_dir, ignore_errors=True)
    check("api report: a name that only exists in the bytes is NOT present",
          "hookip_phantom_only_in_a_string" not in _fp["present"]
          and "hookip_phantom_only_in_a_string" not in _fp["unwrapped"],
          str(_fp["present"] + _fp["unwrapped"]))
    check("api report: an unloadable DLL is reported honestly, not as OK",
          _fp["present"] == [] and _fp["missing"] != [],
          f"present={_fp['present']} missing={len(_fp['missing'])}")
    # A DLL that will not LOAD is reported as empty + missing, so its bytes
    # are never consulted at all - there is nothing to mark heuristic. The
    # heuristic flag exists for the one case that still scans bytes: the
    # library loads but Windows cannot name its exports.
    check("api report: an unusable DLL never becomes a byte-scan verdict",
          _fp["heuristic"] is False and _fp["present"] == [],
          f"heuristic={_fp.get('heuristic')} present={_fp['present']}")
    _h = getattr(_saved_dll, "_handle", None)
    if _h:
        _names, _reliable = native._exported_symbols(_saved_dll)
        check("api report: a loaded DLL is read from its export table",
              _reliable is True and len(_names) == len(native._API_MAP),
              f"reliable={_reliable} names={len(_names)}")

    # ---- 3c. the two sources MUST disagree somewhere -------------------
    # Everything above can pass on a healthy build where the naive byte
    # scan happens to find the same names - so it proves nothing on its
    # own. Build a REAL DLL that exports NOTHING but whose bytes mention a
    # wrapper name, and require the report to call it MISSING. The old
    # byte scan called that same file "present" (this is the reported bug).
    import shutil as _sh
    import struct as _st
    _dir = _tf.mkdtemp(prefix="hookip_fakedll_")
    _path = os.path.join(_dir, "HookIPNative.dll")
    _forged = False
    try:
        _real_dll = next((p for p in native._candidates()
                          if p and os.path.isfile(p)), None)
        if _real_dll:
            with open(_real_dll, "rb") as _fh:
                _img = bytearray(_fh.read())
            _pe = _st.unpack_from("<I", _img, 0x3C)[0]
            _opt = _pe + 24
            _magic = _st.unpack_from("<H", _img, _opt)[0]
            _ddir = _opt + (112 if _magic == 0x20B else 96)
            # data directory 0 = the export table: zero its RVA and size,
            # so the image still LOADS but exports nothing at all.
            _st.pack_into("<II", _img, _ddir, 0, 0)
            _img += b"\x00hookip_selftest\x00hookip_plan\x00"
            with open(_path, "wb") as _fh:
                _fh.write(_img)
            _forged = True
    except (OSError, IndexError, _st.error):
        _forged = False
    if _forged:
        _sc, _sp, _sd, _sl = (native._candidates, native._path,
                              native._dll, native._loaded)
        try:
            # the forged image LOADS (only its export table is blank), so
            # this is the one state where the byte-scan fallback really
            # runs - exactly where the old report called a planted name
            # "present" and no wrapper "missing".
            native._candidates = lambda: [_path]
            native._dll = None
            native._loaded = False
            _nr = native.api_report()
        finally:
            native._candidates = _sc
            native._path, native._dll, native._loaded = _sp, _sd, _sl
        # HONEST SCOPE: with _path left empty by a rejected candidate, the
        # OLD byte scan also had nothing to read, so these three checks do
        # not reach back and fail the old code. They pin the state that
        # matters instead: a DLL the loader refused is reported as empty +
        # missing, never as "every wrapper present" and never blamed as C++
        # dead code. The report's real source is pinned above by
        # "read from its export table" and by api_report's 'present'
        # equalling what GetProcAddress itself resolves.
        check("api report: a DLL that will not load is never described by "
              "its bytes",
              _nr["present"] == []
              and {"hookip_selftest", "hookip_plan"} <= set(_nr["missing"]),
              f"present={_nr['present'][:4]} missing={len(_nr['missing'])}")
        check("api report: ...and it is not blamed as C++ dead code",
              not ({"hookip_selftest", "hookip_plan"}
                   & set(_nr["unwrapped"])),
              str(_nr["unwrapped"][:4]))
        check("api report: planted byte strings never become exports",
              "hookip_selftest" not in _nr["present"],
              str(_nr["present"][:4]))
    else:
        print("SKIP api report: could not forge an export-free DLL")
    _sh.rmtree(_dir, ignore_errors=True)

    # ---- 4. the routing table matches the call graph -----------------
    # The table must name the DEFAULT strategy or the measured win is
    # never collected; chunk/coarse must stay out (they lose the
    # crossing). Both halves are falsifiable.
    check("routing: the default strategy plans natively",
          "smart" in tlsfrag._NATIVE_WINS, str(sorted(tlsfrag._NATIVE_WINS)))
    check("routing: chunk and coarse stay in Python",
          not ({"chunk", "coarse"} & set(tlsfrag._NATIVE_WINS)),
          str(sorted(tlsfrag._NATIVE_WINS)))
    if available:
        seen = []
        real = native.plan_any_strategy

        def spy(*a, **k):
            seen.append(a[1] if len(a) > 1 else None)
            return real(*a, **k)

        native.plan_any_strategy = spy
        tlsfrag._native.plan_any_strategy = spy
        try:
            for strat in STRATEGIES:
                seen.clear()
                tlsfrag.fragment(REC, strat, 2)
                reached = bool(seen)
                want = strat in tlsfrag._NATIVE_WINS
                check(f"routing: '{strat}' reaches the helper == table",
                      reached == want, f"table={want} reached={reached}")
        finally:
            native.plan_any_strategy = real
            tlsfrag._native.plan_any_strategy = real
        # the combined planner really serves every listed strategy, and
        # every plan it returns is validated and lossless
        for sid, strat in enumerate(STRATEGIES):
            got = native.plan_any_strategy(REC, sid, 2)
            ok = (got is None or got[1] is None
                  or (b"".join(got[1]) == REC
                      and len(got[1]) <= hotpath.MAX_PLAN_PARTS))
            check(f"combine: the helper's '{strat}' plan is lossless",
                  ok, "None" if got is None else f"{len(got[1] or [])} pieces")
        # A NATIVE PLAN OVER THE PIECE BOUND IS COUNTED, NOT JUST DROPPED.
        # fragment() refuses a native plan above hotpath.MAX_PLAN_PARTS and
        # re-plans in Python; without a counter the Diagnostics row's
        # "too fragmented" line could never appear (its only other recorder
        # lived in hotpath.plan(), which has no caller on the connection path
        # any more). The late-SNI padded hello guarantees a plan above the
        # bound even on a weak tier (4-byte floor -> >1000 pieces).
        late = make_hello_late_sni(pad=4000)
        native.reset_fallback_counters()
        late_parts = tlsfrag.fragment(late, "random", 2)
        late_report = native.fallback_report()
        check("combine: an over-bound native plan is counted as too "
              "fragmented",
              late_report.get("too fragmented", 0) >= 1
              and b"".join(late_parts) == late,
              str(late_report))

    # ---- 5. no wrapper claims to be wired when nothing calls it ------
    # Every entry in _API_MAP needs a Python wrapper, and every wrapper in
    # _LIVE_WRAPPERS needs a caller in hookip/. A wrapper that exists but
    # is unreachable is REPORTED (api_report()["unreached"]) rather than
    # counted as an active feature.
    #
    # A REAL CALL GRAPH, NOT A TEXT SCAN. The old check asked "does the
    # string 'plan_smart(' appear in some file?" - a mention in a comment
    # or a docstring satisfied it, so a wrapper that had lost its caller
    # could still pass the gate. This walks the AST and looks at actual
    # Call nodes.
    import ast as _ast
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pkg = os.path.join(root, "hookip")
    called = set()
    for name in sorted(os.listdir(pkg)):
        if not name.endswith(".py") or name == "native.py":
            continue
        with open(os.path.join(pkg, name), encoding="utf-8") as fh:
            tree = _ast.parse(fh.read(), filename=name)
        for node in _ast.walk(tree):
            if not isinstance(node, _ast.Call):
                continue
            fn = node.func
            if isinstance(fn, _ast.Attribute):
                called.add(fn.attr)
            elif isinstance(fn, _ast.Name):
                called.add(fn.id)
    check("api: every live wrapper has a REAL caller in hookip/",
          all(w in called for w in native._LIVE_WRAPPERS),
          str(sorted(w for w in native._LIVE_WRAPPERS if w not in called)))
    check("api: the report names the wrapped-but-unreachable wrappers",
          available and isinstance(native.api_report().get("unreached"), list)
          or not available, str(native.api_report().get("unreached")))
    # every exported symbol that has a wrapper is either live or reported
    report = native.api_report()
    overlap = set(report["unreached"]) & set(native._LIVE_WRAPPERS)
    check("api: a live wrapper is never also reported unreached",
          not overlap, str(sorted(overlap)))

    # ---- 6. no fallback path returns success while doing nothing -----
    # Every wrapper that can decline must say WHY, so a user reading
    # Diagnostics can tell "the helper is not there" from "the helper
    # answered wrong". An empty reason on a None answer is a silent no-op.
    native.reset_fallback_counters()
    native.refuse("test: silence check")
    try:
        before = set(native.fallback_report())
        for probe in (lambda: native.plan_any_strategy(REC, 0, 2),
                      lambda: native.plan_under_load(REC),
                      lambda: native.split_copy(REC, [0], [len(REC)],
                                                bytearray(len(REC)))):
            probe()
        after = native.fallback_report()
    finally:
        native.reset_refusal()
    kinds = set(after) - before
    check("silence: every declining wrapper records a reason kind",
          kinds == {"retired"}, str(sorted(kinds)))
    check("silence: the reason is user-readable text",
          native.last_reason().startswith("native")
          or native.last_reason() == "", repr(native.last_reason()))

    # ---- 7. the vocabulary is ONE place -------------------------------
    # Every kind the counters can hold is written down once, and a kind
    # that is not in the vocabulary is folded into "other" instead of
    # inventing a bucket. The old _kind() mapped reason sentences but
    # NOTHING called it, so the call sites hand-wrote their strings and
    # three kinds ("no plan", "too fragmented", "declined") had nowhere
    # to go.
    check("vocabulary: every kind the bridge can record is listed",
          all(k in native._FALLBACK_KINDS
              for k in ("retired", "disabled", "unavailable", "empty input",
                        "empty sni", "no sni", "no plan", "rejected",
                        "invalid native answer", "call raised",
                        "too fragmented", "declined", "other")), "")
    check("vocabulary: a kind survives the round trip unchanged",
          all(native._kind(k) == k for k in native._FALLBACK_KINDS), "")
    check("vocabulary: a reason sentence still maps onto a kind",
          native._kind("native rejected the record") == "rejected"
          and native._kind("native plan is not lossless")
          == "invalid native answer"
          and native._kind("native helper retired: x") == "retired"
          and native._kind("something nobody mapped") == "other", "")
    native.reset_fallback_counters()
    native._note_fallback("no plan")
    native._note_fallback("a kind nobody listed")
    _fb = native.fallback_report()
    check("vocabulary: an unknown kind cannot invent a bucket",
          _fb.get("no plan") == 1 and _fb.get("other") == 1, str(_fb))

    # ---- 8. "parsed, no plan" is NOT a broken plan -------------------
    # The combined planner answers 0 when it declines, but the older
    # hookip_plan answers 1 for "parsed, nothing to plan". The bridge
    # used to read that 1 as "the plan lost bytes", counted a HARD fault
    # and retired the helper after three such answers - over a reply
    # that was perfectly correct.
    class _AnswersOne:
        """A helper that answers 1 = 'parsed, no plan'."""

        def hookip_plan_strategy(self, sid, buf, n, partial, chunk, infop,
                                 offs, lens, cap):
            info = infop._obj
            info.total = len(buf)
            info.sni_start = 0
            info.sni_end = 0
            info.has_sni = 0
            return 1

    _real_load = native._load
    native.reset_fallback_counters()
    native._load = lambda: _AnswersOne()
    try:
        got = native.plan_any_strategy(REC, 0, 2)
    finally:
        native._load = _real_load
    check("no-plan: 'parsed, no plan' is answered, not counted as broken",
          got is not None and got[1] is None, str(got))
    check("no-plan: 'parsed, no plan' is NOT a fault",
          native.faults() == 0, str(native.faults()))
    check("no-plan: 'parsed, no plan' says why",
          native.fallback_report().get("no plan") == 1
          and "no plan" in native.last_reason(),
          f"{native.fallback_report()} {native.last_reason()!r}")

    # ---- 9. the under-load plan hides the hostname too ---------------
    # The cost-first plan (used while the machine is busy) used to be
    # checked for losslessness ONLY. A helper that answered a plan
    # carrying the whole hostname would have put it on the wire exactly
    # when nobody is watching the shape of the first flight.
    if available:
        # A TWO-BYTE hostname makes the cost-first cut DETERMINISTIC: the
        # helper picks a random point INSIDE the hostname, and a 2-byte
        # name has exactly one interior point. With a longer name the cut
        # moves per call and the check below would race it.
        rec2 = make_hello(host="ab")
        native.set_load(2)
        try:
            _under = native.plan_under_load(rec2)
        finally:
            native.set_load(0)
        check("load: the helper answers with a plan under load",
              bool(_under), "")
        if _under:
            check("load: the cost-first plan is lossless",
                  b"".join(_under) == rec2, f"{len(_under)} pieces")
            # a hostname range that exactly covers the FIRST piece makes
            # that piece carry the whole "hostname" -> must be refused
            native.reset_fallback_counters()
            native.set_load(2)          # the helper only plans when hot
            try:
                _bad = native.plan_under_load(rec2, (0, len(_under[0])))
            finally:
                native.reset_refusal()      # the fault must not retire it
                native.set_load(0)
            check("load: a cost-first plan carrying the whole hostname "
                  "is refused", _bad is None, str(_bad))
            check("load: the refusal is counted as an invalid answer",
                  native.fallback_report().get("invalid native answer", 0) >= 1,
                  str(native.fallback_report()))

    # ---- 10. the helper is used only where it WINS -------------------
    # The routing table is measured, and the measurement depends on the
    # piece size: with a large configured fragment size the plan has a
    # handful of pieces and the pure-Python planner is the cheaper side.
    check("routing: a large fragment size stays in Python",
          tlsfrag.native_plan_strategy(REC, "smart",
                                       tlsfrag._NATIVE_MAX_CHUNK + 1) is None,
          f"max={tlsfrag._NATIVE_MAX_CHUNK}")
    if available:
        check("routing: the default piece size still uses the helper",
              tlsfrag.native_plan_strategy(REC, "smart", 2) is not None, "")

    # ---- 11. a DECLINE is not a REJECTION -----------------------------
    # The combined planner answers 0 for two different things: "this is
    # not a ClientHello" and "I parsed it but will not plan it" (no SNI,
    # a zero-length host_name). The bridge called BOTH "rejected the
    # record", so an ordinary IP-literal host or ECH-only client reported
    # a broken record on every connection and the Diagnostics row pointed
    # at a fault that was never there. The parse left in the struct is
    # what tells them apart.
    def _no_sni_hello():
        """A structurally valid ClientHello with NO server_name ext."""
        exts = b"\x00\x2b\x00\x03\x02\x03\x04"     # supported_versions
        body = (b"\x01\x00\x00\x00\x03\x03" + b"\x11" * 32
                + b"\x20" + b"\x22" * 32
                + b"\x00\x04\x13\x01\x13\x02"
                + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
        body = b"\x01" + len(body).to_bytes(3, "big") + body[4:]
        return b"\x16\x03\x01" + struct.pack(">H", len(body)) + body

    _ns = _no_sni_hello()
    native.reset_fallback_counters()
    _got_ns = native.plan_any_strategy(_ns, 0, 2)
    check("decline: a no-SNI hello is answered with no plan",
          _got_ns is None or _got_ns[1] is None, str(_got_ns))
    check("decline: a no-SNI hello is NOT counted as a rejected record",
          native.fallback_report().get("rejected", 0) == 0,
          str(native.fallback_report()))
    check("decline: a no-SNI hello is counted as 'no sni'",
          native.fallback_report().get("no sni", 0) == 1,
          str(native.fallback_report()))
    check("decline: a no-SNI decline is NOT a fault",
          native.faults() == 0, str(native.faults()))

    # A record that is NOT a ClientHello at all stays a rejection: the
    # parser zeroes the struct it hands back, which is the signal the
    # bridge uses to tell the two apart.
    native.reset_fallback_counters()
    _got_junk = native.plan_any_strategy(b"not a tls record at all", 0, 2)
    check("decline: a non-ClientHello is still 'rejected'",
          _got_junk is None
          and native.fallback_report().get("rejected", 0) == 1,
          str(native.fallback_report()))

    # An empty record is a REAL input (fragment() returns [b''] for it),
    # and it must say so instead of leaving the Diagnostics row blank.
    native.reset_fallback_counters()
    _got_empty = native.plan_any_strategy(b"", 0, 2)
    check("decline: an empty record is counted, not silent",
          _got_empty is None
          and native.fallback_report().get("empty input", 0) == 1,
          str(native.fallback_report()))

    # ---- 10. the PYTHON planner's own defensive contract --------------
    # python_fragment_plan documents "never raises on a bad argument: a
    # planning failure is a None". It used to read info["sni_start"]
    # directly - a dict without the key raised KeyError straight out of the
    # FALLBACK path - and it trusted a reversed range (start > end): then
    # hotpath.smart_plan emitted an overlapping prefix (0..start) and a
    # suffix (end..len) and the pieces NO LONGER JOINED to the record
    # (measured: a 480-byte hello came back as 490 bytes, ten bytes
    # duplicated onto the wire). Our own parsers always emit a valid range
    # or None; this pins the defensive edge for a caller-built dict.
    _info = tlsfrag.parse_client_hello(REC)
    _bad_infos = {
        "missing sni": {"total": len(REC)},
        "missing end": {"total": len(REC), "sni_start": _info["sni_start"]},
        "reversed": {"total": len(REC), "sni_start": 70, "sni_end": 60},
        "end past total": {"total": len(REC), "sni_start": 61,
                           "sni_end": len(REC) + 50},
        "negative": {"total": len(REC), "sni_start": -5, "sni_end": 60},
        "non-int": {"total": len(REC), "sni_start": "x", "sni_end": "y"},
    }
    _raised = []
    _lossy = []
    for _label, _inf in _bad_infos.items():
        for _strat in STRATEGIES:
            try:
                _p = tlsfrag.python_fragment_plan(REC, _strat, _inf, 2)
            except Exception as _exc:   # noqa: BLE001
                _raised.append((_label, _strat, type(_exc).__name__))
                continue
            if _p is not None and b"".join(_p) != REC:
                _lossy.append((_label, _strat, sum(map(len, _p)), len(REC)))
    check("fallback plan: a malformed parse never raises",
          not _raised, str(_raised[:3]))
    check("fallback plan: a malformed parse never yields a lossy plan",
          not _lossy, str(_lossy[:3]))
    check("fallback plan: a reversed SNI range is REFUSED, not planned",
          tlsfrag.python_fragment_plan(
              REC, "smart",
              {"total": len(REC), "sni_start": 70, "sni_end": 60}, 2) is None,
          "")
    # the valid parse still plans normally after the validation
    _ok_plan = tlsfrag.python_fragment_plan(REC, "smart", _info, 2)
    check("fallback plan: a valid parse still plans (lossless)",
          _ok_plan is not None and b"".join(_ok_plan) == REC, "")

    # ---- 11. a REJECTED native answer must say WHY on the hot path ----
    # plan_any_strategy is the ONE planner the proxy calls on every
    # connection. Its four "the answer is wrong" branches called _fault()
    # and returned None WITHOUT a fallback note, so - unlike plan_smart,
    # fragment_chunk and plan_under_load, which all pair _fault with
    # _note_fallback("invalid native answer") - the Diagnostics row showed
    # no reason and no fallback count when the helper answered nonsense on
    # the live path: the worst place to be blind.
    class _LyingHelper:
        """Answers rc=2 with a zero-length first piece (not lossless)."""

        def hookip_plan_strategy(self, sid, buf, n, partial, chunk, infop,
                                 offs, lens, cap):
            info = infop._obj
            info.total = len(buf)
            info.sni_start = 0
            info.sni_end = 0
            info.has_sni = 0
            offs[0] = 0
            lens[0] = 0
            offs[1] = 0
            lens[1] = len(buf)
            return 2

    _real_load = native._load
    native.reset_refusal()
    native.reset_fallback_counters()
    native._load = lambda: _LyingHelper()
    try:
        _bad = native.plan_any_strategy(REC, 0, 2)
        _report = dict(native.fallback_report())
    finally:
        native._load = _real_load
        native.reset_refusal()
        native.reset_fallback_counters()
    check("hot path: a lossy native strategy plan is refused",
          _bad is None, str(_bad))
    check("hot path: the refusal records the fallback kind",
          _report.get("invalid native answer", 0) == 1, str(_report))

    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
