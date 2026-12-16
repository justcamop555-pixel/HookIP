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
    check("hotpath: pieces_carry_hostname is the ONE no-whole-hostname rule",
          hotpath.pieces_carry_hostname([2, 6], 2, 8)
          and not hotpath.pieces_carry_hostname([2, 2, 2, 2, 2], 2, 8)
          and not hotpath.pieces_carry_hostname([2, 6], 2, 3), "")
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"Summary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
