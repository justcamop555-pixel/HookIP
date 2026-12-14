"""A 2xx is not proof a row was STORED - and an unreadable body is not one.

TWO real failures this guards against, both measured on the live project:

1. `created_at` lost its `default now()` after a schema edit. Every insert
   came back `23502 null value in column "created_at"`, so NO report could
   be stored while the app looked healthy. The repair belongs in
   packaging/supabase_diagnostics.sql, which re-asserts the defaults; this
   suite pins the CLIENT side.

2. `_send` returned True when reading the response body raised. A firewall
   or DPI that passes the POST and then kills the response made the sender
   report "stored", drop the rows, and show "everything has been sent"
   while the database never saw them.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

from hookip import diagupload                     # noqa: E402


FAILED = []
TOTAL = 0


def check(name, cond, detail=""):
    global TOTAL
    TOTAL += 1
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}  {detail}")
        FAILED.append(name)


class _Resp:
    def __init__(self, body=None, exc=None):
        self.body, self.exc = body, exc

    def read(self):
        if self.exc:
            raise self.exc
        return self.body


# ---- 1. the body is part of the proof --------------------------------
STORED = [
    ("an empty body is a stored insert (Prefer: return=minimal)", _Resp(b"")),
    ("a whitespace-only body is stored", _Resp(b"  \n ")),
    ("an echoed list of rows is stored", _Resp(b'[{"id":1}]')),
    ("an empty JSON object is stored", _Resp(b"{}")),
]
for name, resp in STORED:
    ok, why = diagupload.DiagSender._judge_body(resp)
    check(name, ok is True, f"ok={ok} why={why!r}")

NOT_STORED = [
    ("an HTML login page is NOT stored", _Resp(b"<html>Sign in</html>")),
    ("a PostgREST error code is NOT stored",
     _Resp(b'{"code":"23502","message":"null value"}')),
    ("a plain error object is NOT stored",
     _Resp(b'{"error":"permission denied"}')),
    ("garbage bytes are NOT stored", _Resp(b"\xff\xfe\x00binary")),
    ("a connection reset mid-body is NOT confirmed",
     _Resp(exc=ConnectionResetError(10054, "reset"))),
    ("a read timeout mid-body is NOT confirmed",
     _Resp(exc=TimeoutError("timed out"))),
]
for name, resp in NOT_STORED:
    ok, why = diagupload.DiagSender._judge_body(resp)
    check(name, ok is False, f"ok={ok} why={why!r}")

# the exact regression: the old code returned True here
ok, why = diagupload.DiagSender._judge_body(
    _Resp(exc=ConnectionResetError(10054, "forcibly closed")))
check("the old 'return True when the read raises' bug stays fixed",
      ok is False and "cut" in why.lower(), f"ok={ok} why={why!r}")

# ---- 2. an unconfirmed insert keeps the rows -------------------------
class _Q:
    def __init__(self):
        self.dropped = 0

    def drop(self, rows):
        self.dropped += len(rows)


import urllib.request                                       # noqa: E402

_orig = urllib.request.urlopen


class _Ctx(_Resp):
    status = 201

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


try:
    diagupload.urlopen = lambda *a, **k: _Ctx(
        exc=ConnectionResetError(10054, "reset"))
    q = _Q()
    s = diagupload.DiagSender(q, log=None, url="http://x", key="k",
                              table="t", mode="now")
    ok, detail = s._send([{"msg": "a real report"}])
    check("a cut response is reported as a failure", ok is False, detail)
    check("nothing is set to be dropped on a cut response",
          q.dropped == 0, f"dropped={q.dropped}")
finally:
    diagupload.urlopen = _orig

# ---- 3. the SQL file keeps repairing the defaults -------------------
SQL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "packaging", "supabase_diagnostics.sql")
src = open(SQL, encoding="utf-8").read()
check("the SQL file re-asserts created_at's default",
      "alter column created_at set default now()" in src)
check("the SQL file re-asserts expires_at's default at 24 hours",
      "alter column expires_at set default now() + interval '24 hours'" in src)
# THE RETENTION IS A PRODUCT DECISION, NOT A DETAIL: the free plan's storage
# is the reason. A 30-day default creeping back in would silently quadruple
# the table, so the file must not contain it anywhere.
check("the SQL file has no 30-day default left",
      "'30 days'" not in src, "")
check("the SQL file documents the occurred_at column",
      "occurred_at" in src)
# The default has disappeared TWICE on the live project (before the first
# repair, and again at 03:00:30 UTC on 2026-12-14), each time breaking every
# insert with 23502. Running the file and walking away has failed twice, so
# the repair must END with something that tells you it took.
check("the SQL file ends with a verification query",
      "column_default is null" in src
      or "hookip_diagnostics_defaults_ok" in src)
check("the SQL file deletes the old expired rows",
      "from public.hookip_diagnostics" in src
      and "where expires_at < now()" in src)
# AND IT MUST DELETE BY AGE, not only by the stored expiry: a row whose
# expires_at was hand-edited (or written by an old build) must not outlive
# the retention window.
check("the purge also deletes by age, so a bad expiry cannot hide a row",
      "make_interval(hours => retention_hours)" in src)
# THE PUBLISHED KEY MUST NOT BE ABLE TO RUN THE HOUSEKEEPING. PostgreSQL
# grants EXECUTE on every new function to PUBLIC, so hookip_purge_expired
# - which DELETES every detail row - was callable with the key that ships
# inside the exe. Measured on the live project before the fix:
# has_function_privilege('anon', ..., 'execute') was true for all four.
check("the SQL file revokes EXECUTE from the published key",
      "revoke execute on function public.hookip_purge_expired(int) from "
      "public, anon, authenticated" in src)
check("...for every housekeeping function, not just the purge",
      src.count("revoke execute on function public.hookip_") >= 4,
      str(src.count("revoke execute on function public.hookip_")))
check("the verification proves the revoke held",
      "function privileges" in src
      and "has_function_privilege('anon'" in src)

# A REPAIR THAT CANNOT TELL YOU IT WORKED HAS ALREADY FAILED: the
# verification used to stop at the schema, so a cron job that had died, a
# table that had grown past the plan, or expired rows that survived were
# all reported as "ok".
check("the verification reports storage headroom",
      "storage headroom" in src and "pg_database_size" in src)
check("the verification reports rows past retention",
      "rows past retention" in src)
check("the verification reports whether the schedule ran recently",
      "last successful run" in src and "cron.job_run_details" in src)
# POSTGRES RENDERS THIS DEFAULT AS A CAST: the live column is
# "(now() + '24:00:00'::interval)", so matching the text '24 hours'
# reported a correct schema as UNEXPECTED.
check("the default check accepts the rendered interval form",
      "c.column_name = 'expires_at'" in src
      and "c.column_default like '%24%'" in src)
check("the SQL file schedules the purge, so it is not a manual step",
      "cron.schedule" in src and "pg_extension" in src)
check("the scheduled job rolls up BEFORE it purges",
      src.index("hookip_rollup_daily();") < src.index("hookip_purge_expired(24)"))
check("the rollup keeps a small permanent daily history",
      "hookip_diag_daily" in src)
check("the rollup keeps the repeat evidence (hits per sentence)",
      "hookip_diag_repeats" in src)
# the audit table shipped with RLS DISABLED, readable by the anon key that
# every published build carries
check("the schema audit table is protected from anon",
      "alter table public.hookip_schema_audit enable row level security" in src)
check("the SQL file never grants anon more than INSERT",
      "grant select" not in src and "grant all" not in src.lower())

# ---- 4. a failed upload leaves ONE readable line in the log -----------
class _Log:
    def __init__(self):
        self.lines = []

    def warn(self, m):
        self.lines.append(("warn", str(m)))

    def debug(self, m):
        self.lines.append(("debug", str(m)))


class _QLog:
    def drop(self, rows):
        pass


class _Cut:
    status = 201

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        raise ConnectionResetError(10054, "reset")


class _Empty:
    status = 201

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return b""


try:
    diagupload.urlopen = lambda *a, **k: _Cut()
    lg = _Log()
    sw = diagupload.DiagSender(_QLog(), log=lg, url="http://x", key="k",
                               table="t", mode="now")
    sw._send([{"msg": "x"}])
    warns = [m for lvl, m in lg.lines if lvl == "warn"]
    check("a failed upload writes a WARN line to the log", len(warns) == 1,
          str(lg.lines))
    check("the line says the rows were kept",
          any("kept" in w for w in warns), str(warns))

    diagupload.urlopen = lambda *a, **k: _Empty()
    lg2 = _Log()
    sw2 = diagupload.DiagSender(_QLog(), log=lg2, url="http://x", key="k",
                                table="t", mode="now")
    sw2._send([{"msg": "x"}])
    check("a successful upload does not emit a WARN",
          not any(lvl == "warn" for lvl, _ in lg2.lines), str(lg2.lines))
finally:
    diagupload.urlopen = _orig

# ---- 5. the log line itself is never uploaded as a report ------------
check("the upload-failure line is filtered as our own text",
      diagupload.is_self_report(
          "Error report upload failed (28 row(s) kept): timed out") is True)
check("a real failure is still uploaded",
      diagupload.is_self_report("<host:abc>:443 failed") is False)

print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
