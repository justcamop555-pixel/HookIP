"""The shared C++/Python hot-path module (hookip.hotpath).

The accelerator is optional, so the ONE thing that must never drift is
what a plan is and when it may be used. These checks fail against the
copy-pasted code the module replaced, and they also prove the plan cache
cannot replay a plan against different bytes.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import hotpath  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (" " + str(detail)
                                                   if detail else ""))


def main():
    hotpath.reset_plan_cache()
    # ---- with_native: any failure IS the fallback --------------------
    check("hotpath: a missing export returns None",
          hotpath.with_native(None, b"x") is None, "")

    def boom(*a):
        raise RuntimeError("boom")

    check("hotpath: a raising helper returns None, never raises",
          hotpath.with_native(boom, b"x") is None, "")
    check("hotpath: a working helper's value passes through",
          hotpath.with_native(lambda v: v + 1, 41) == 42, "")
    # ---- slices_of: the plan contract -------------------------------
    data = b"abcdefghij"
    check("hotpath: a contiguous plan replays the bytes",
          hotpath.slices_of(data, [0, 3], [3, 7]) == [b"abc", b"defghij"], "")
    bad = [([0, 5], [4, 5]),      # gap
           ([0, 6], [2, 4]),      # overlap (not ordered)
           ([0, 8], [3, 3]),      # ends early
           ([0, 9], [2, 3]),      # out of bounds
           ([0], [0])]            # empty piece
    for offs, lens in bad:
        try:
            hotpath.slices_of(data, offs, lens)
            ok = False
        except ValueError:
            ok = True
        check(f"hotpath: {offs}/{lens} is refused", ok, "")
    check("hotpath: joined() is the record",
          hotpath.joined([b"abc", b"de"]) == b"abcde", "")
    check("hotpath: replay_is_exact is a byte comparison",
          hotpath.replay_is_exact(data, [b"abcdefghij"])
          and not hotpath.replay_is_exact(data, [b"abcdefghi"]), "")
    # ---- plan: frozen per record, never per call --------------------
    calls = []

    def planner(rec, strategy, chunk):
        calls.append((rec, strategy, chunk))
        return [rec[i:i + 4] for i in range(0, len(rec), 4)] or None

    first = hotpath.plan(data, "smart", 4, planner)
    second = hotpath.plan(data, "smart", 4, planner)
    check("hotpath: the same record is planned ONCE", len(calls) == 1,
          str(len(calls)))
    check("hotpath: every later call replays the frozen plan",
          first == second == [b"abcd", b"efgh", b"ij"], str(first))
    other = hotpath.plan(b"abcdefghi", "smart", 4, planner)
    check("hotpath: different bytes are planned separately", len(calls) == 2,
          str(len(calls)))
    check("hotpath: the other record gets its own plan",
          other == [b"abcd", b"efgh", b"i"], str(other))
    check("hotpath: a different chunk size is a different plan",
          hotpath.plan(data, "smart", 2, planner) is not None
          and len(calls) == 3, str(len(calls)))
    stats = hotpath.plan_stats()
    check("hotpath: the counters report hits and misses",
          stats["hits"] >= 1 and stats["misses"] == 3, str(stats))
    # a broken plan is refused, not cached
    hotpath.reset_plan_cache()
    bad_plan = hotpath.plan(data, "smart", 4,
                            lambda *a: [b"abc", b"xyz"])
    check("hotpath: a plan that does not match the record is refused",
          bad_plan is None and hotpath.plan_stats()["cached"] == 0,
          str(bad_plan))
    check("hotpath: a plan over MAX_PLAN_PARTS is not frozen",
          hotpath.plan(b"x" * 600, "smart", 1,
                       lambda r, s, c: [b"x"] * 600) is None, "")
    check("hotpath: a non-list answer is refused",
          hotpath.plan(data, "smart", 4, lambda *a: 7) is None, "")
    # ---- the pure-Python smart plan ---------------------------------
    rec = b"0123456789"
    sni = (2, 8)
    span = hotpath.smart_plan(rec, sni, 2, lambda a, b: b)
    check("hotpath: the smart plan covers the record once",
          all(span[i][1] == span[i + 1][0] for i in range(len(span) - 1))
          and span[0][0] == 0 and span[-1][1] == len(rec), str(span))
    check("hotpath: the smart plan keeps the hostname in pieces",
          max(b - a for a, b in span if a >= 2 and b <= 8) < 6, str(span))
    check("hotpath: the smart plan NEVER puts the whole hostname in one "
          "piece (n >= the hostname length)",
          not hotpath.pieces_carry_hostname(
              [b - a for a, b in
               hotpath.smart_plan(rec, sni, 8, lambda a, b: b)], 2, 8), "")
    check("hotpath: max_piece_in_hostname measures the hostname span",
          hotpath.max_piece_in_hostname([2, 6, 2], 2, 8) == 6
          and hotpath.max_piece_in_hostname([2, 2, 2, 2, 2], 2, 8) == 2, "")
    check("hotpath: overlap rule stops after the hostname and ignores "
          "empty/invalid ranges",
          hotpath.max_piece_in_hostname([2, 6, 4], 2, 8) == 6
          and hotpath.max_piece_in_hostname([10], 2, 8) == 6
          and hotpath.max_piece_in_hostname([2, 2], 8, 8) == 0
          and hotpath.max_piece_in_hostname([2, 2], 8, 2) == 0, "")
    check("hotpath: pieces_carry_hostname is the ONE no-whole-hostname rule",
          hotpath.pieces_carry_hostname([2, 6], 2, 8)
          and not hotpath.pieces_carry_hostname([2, 2, 2, 2, 2], 2, 8)
          and not hotpath.pieces_carry_hostname([2, 6], 2, 3), "")
    # ---- the native helpers obey the SAME plan contract ----------------
    # This module's rules (exact replay, the piece bound, the one no-whole-
    # hostname predicate) must hold for plans produced by the native helper
    # as well as for the Python planner. Driven through tlsfrag.fragment
    # (the router) when the helper is loaded, and through the pure-Python
    # planner with hotpath.plan when it is not.
    from hookip import native, tlsfrag
    import struct as _struct

    def _hp_hello(host="www.example.com"):
        sn = host.encode("ascii")
        entry = b"\x00" + _struct.pack(">H", len(sn)) + sn
        ext = _struct.pack(">H", len(entry)) + entry
        sni = b"\x00\x00" + _struct.pack(">H", len(ext)) + ext
        exts = sni + b"\x00\x2b\x00\x03\x02\x03\x04"
        body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
                + b"\x00\x02\x13\x01" + b"\x01\x00"
                + _struct.pack(">H", len(exts)) + exts)
        hs = b"\x01" + _struct.pack(">I", len(body))[1:] + body
        return b"\x16\x03\x01" + _struct.pack(">H", len(hs)) + hs

    _rec_hp = _hp_hello()
    _inf_hp = tlsfrag.parse_client_hello(_rec_hp)
    _s, _e = _inf_hp["sni_start"], _inf_hp["sni_end"]
    if not native.available():
        print("SKIP hotpath native: HookIPNative.dll is not available - the "
              "routed-plan contract is only checked on the Python planner",
              flush=True)
    else:
        _hp_bad = []
        for _st in ("smart", "chunk", "random", "coarse"):
            for _cs in (2, 8, 40):
                _parts = tlsfrag.fragment(_rec_hp, _st, _cs)
                _lens = [len(p) for p in _parts]
                if (not hotpath.replay_is_exact(_rec_hp, _parts)
                        or len(_parts) > hotpath.MAX_PLAN_PARTS
                        or hotpath.pieces_carry_hostname(_lens, _s, _e)):
                    _hp_bad.append((_st, _cs, len(_parts)))
        check("hotpath: routed native/Python plans pass the shared contract",
              not _hp_bad, str(_hp_bad[:3]))

    # The pure-Python planner behind hotpath.plan: frozen once, replayed
    # byte-exact, and the frozen answer satisfies the same hostname rule.
    hotpath.reset_plan_cache()
    _py_calls = []

    def _py_planner(r, strategy, chunk):
        _py_calls.append(1)
        info = tlsfrag.parse_client_hello(r)
        return tlsfrag.python_fragment_plan(r, strategy, info, chunk)

    _p1 = hotpath.plan(_rec_hp, "smart", 2, _py_planner)
    _p2 = hotpath.plan(_rec_hp, "smart", 2, _py_planner)
    check("hotpath: the pure-Python planner's plan is frozen and replayed",
          _p1 is not None and _p1 == _p2 and len(_py_calls) == 1
          and hotpath.replay_is_exact(_rec_hp, _p1)
          and not hotpath.pieces_carry_hostname(
              [len(p) for p in _p1], _s, _e),
          f"calls={len(_py_calls)} parts={None if _p1 is None else len(_p1)}")
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"Summary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
