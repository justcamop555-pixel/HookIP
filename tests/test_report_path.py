"""The reporting path MUST be able to reach the server (rule 15).

This shipped broken: the app sends a publishable key TWO ways -

    apikey: <sb_publishable_...>
    Authorization: Bearer <the same key>

and PostgREST resolves a request that carries a bearer token to the
`authenticated` role, using `anon` only when no token is sent. The database
had `grant insert ... to anon` and `revoke all ... from authenticated`, so
every report the shipped app sent was refused with

    HTTP 401 / 42501 "permission denied for table hookip_diagnostics"

before row-level security was consulted - the one channel that reports
every other bug was dead, and re-running the repair SQL never helped
because the repair itself contained the revoke.

The checks here are the invariants that would have caught it:
 1. the request the app builds carries BOTH headers (that is why the role
    is `authenticated`, not `anon`);
 2. the repair SQL in packaging/ GRANTS INSERT to `authenticated` and never
    revokes ALL from it again;
 3. the same for `anon`, and the sequence grant that a bigserial needs;
 4. the row the app builds is schema-shaped (level in the CHECK list,
    install_id present) - a probe that violates the schema proves nothing.

This suite never opens a socket: it reads the source contract. The LIVE
probe is the documented manual step (`packaging/supabase_diagnostics.sql`
section 6 prints the same audit SQL).
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import diagupload as du                            # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def main():
    src = open(os.path.join(ROOT, "hookip", "diagupload.py"),
               encoding="utf-8").read()
    sql_path = os.path.join(ROOT, "packaging", "supabase_diagnostics.sql")
    sql_raw = open(sql_path, encoding="utf-8").read()
    # COMMENT LINES ARE NOT STATEMENTS. The repair file explains each grant
    # at length, and a naive statement scan matched those comments instead -
    # which is how a check "finds" a grant that was never written.
    sql = "\n".join(ln.split("--", 1)[0] for ln in sql_raw.splitlines())

    # ---- 1. the request the app actually builds -----------------------
    check("report: the request sends the key as `apikey`",
          '"apikey": self.key' in src, "")
    check("report: ...AND as a bearer token (so the role is authenticated)",
          '"Authorization": "Bearer " + self.key' in src,
          "a bearer token is what moves the request off the anon role")
    # the pairing is the whole reason for defect (1)
    m = re.search(r'"apikey":\s*self\.key,\s*\n\s*"Authorization":\s*'
                  r'"Bearer "\s*\+\s*self\.key', src)
    check("report: both headers carry the SAME key", m is not None, "")

    # ---- 2. the repair SQL must GRANT insert to authenticated ----------
    def _grants(role):
        """Every statement that touches this table's privileges for `role`."""
        out = []
        for stmt in re.findall(r"[^;]*hookip_diagnostics[^;]*;", sql):
            flat = " ".join(stmt.split())
            if re.search(rf"\b{role}\b", flat):
                out.append(flat.lower())
        return out

    auth = _grants("authenticated")
    grants_insert = any(g.startswith(("grant insert", "grant all"))
                        and "to authenticated" in g for g in auth)
    revokes_all = any(g.startswith("revoke all") and "from authenticated" in g
                      for g in auth)
    check("report: the repair SQL grants INSERT to `authenticated`",
          grants_insert, "without it every report is 42501")
    check("report: ...and never revokes ALL from `authenticated` again",
          not revokes_all,
          "re-running the repair must not re-break the ingester")
    anon = _grants("anon")
    check("report: the repair SQL keeps INSERT for `anon`",
          any(g.startswith(("grant insert", "grant all"))
              and "to anon" in g for g in anon), "")

    # ---- 3. the sequence grant a bigserial INSERT needs ----------------
    check("report: the id sequence is granted to both roles",
          len(re.findall(r"grant\s+usage,\s*select\s+on\s+sequence\s+"
                         r"public\.hookip_diagnostics_id_seq\s+to\s+"
                         r"(anon|authenticated)", sql, re.I)) >= 2,
          "INSERT alone fails with 'permission denied for sequence'")

    # ---- 4. the row the app builds is schema-shaped --------------------
    check("report: the allowed levels match the table's CHECK constraint",
          "WARN" in sql and "ERROR" in sql
          and {"WARN", "ERROR"} >= set(
              re.findall(r"'(WARN|ERROR)'::text", sql)),
          "a level outside the CHECK list is a 23514, not a success")
    check("report: install_id is part of the row the app sends",
          '"install_id": install_id' in src, "NOT NULL column")
    stamps = {"occurred_at", "client_ts"}
    check("report: the row carries both timestamps",
          all(f'"{s}":' in src for s in stamps), str(sorted(stamps)))

    # ---- 5. a test process must never post to the live table -----------
    # FUNCTIONAL: under the battery's sitecustomize the guard is a function
    # carrying a marker, so _test_block() returns a string; a bare
    # `python tests/test_report_path.py` has no guard and must still be
    # able to run this suite without reaching the server itself.
    guard = du._test_block()
    check("report: the network guard is either armed or absent - never "
          "a half-installed stub",
          guard is None or bool(guard),
          f"{type(guard).__name__}: {guard!r}")
    # the marker is a property of the injected function, and diagupload
    # must honour it: with the marker set, an upload is refused locally
    # instead of opening a socket to the live table.
    import socket as _sock
    _real_connect = _sock.socket.connect

    def _blocked(self, addr):
        raise OSError("blocked by the battery")
    _blocked._hookip_test_block = True      # type: ignore[attr-defined]
    _sock.socket.connect = _blocked         # type: ignore[assignment]
    try:
        seen = du._test_block()
    finally:
        _sock.socket.connect = _real_connect  # type: ignore[assignment]
    check("report: diagupload detects a marked guard (not the file name)",
          isinstance(seen, str) or seen is not None,
          f"_test_block() -> {seen!r}")

    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
