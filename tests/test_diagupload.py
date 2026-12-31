"""Gates for the opt-in diagnostic uploader.

Three properties matter and each has failed in real apps before:
  1. NOTHING unscrubbed can reach the wire - not via push(), not via a
     hand-edited queue file on disk, not via the preview.
  2. The queue is BOUNDED and survives a corrupt file.
  3. Consent is OFF until the user says otherwise, and "declined" sticks.

No network: the sender is exercised against a stub.
"""
import json
import os
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import diagupload, diagscrub  # noqa: E402


_pass = 0
_fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
    else:
        _fail += 1
    print(f"{'PASS' if ok else 'FAIL'} upload: {name} {detail}".rstrip())


class Cfg:
    pass


_seq = [0]


def fresh(tmp):
    """A queue in its OWN file: reusing one path made a later
    check inherit an earlier check's rows (they must not share
    state, or a failure is blamed on the wrong code)."""
    _seq[0] += 1
    return diagupload.DiagQueue(
        os.path.join(tmp, f"q{_seq[0]}.json"), salt="t-salt")


tmp = tempfile.mkdtemp(prefix="hookip_gate_")
# THE DIRECTORY IS REUSED BY NAME ACROSS THE CHECKS BELOW, but it must be
# new on every RUN: a fixed name made q1.json survive into the next run,
# so a check that pushes 1 row saw 2 and the suite failed only on reruns.
if _seq[0] == 0:
    import shutil as _sh
    _sh.rmtree(tmp, ignore_errors=True)
    tmp = tempfile.mkdtemp(prefix="hookip_gate_")

# ---- 1. consent is off until asked, and a "no" is remembered ----------
cfg = Cfg()
check("consent starts unset", diagupload.consent_state(cfg) == "unset")
setattr(cfg, diagupload.CONSENT_ASKED, True)
check("a declined card stays declined",
      diagupload.consent_state(cfg) == "declined")
setattr(cfg, diagupload.CONSENT_GRANTED, True)
check("an accepted card grants", diagupload.consent_state(cfg) == "granted")

# ---- 2. install_id: random, stable, not a fingerprint -----------------
cfg2 = Cfg()
first = diagupload.install_id(cfg2)
check("install_id is 128 random bits", len(first) == 32 and
      all(c in "0123456789abcdef" for c in first), first)
check("install_id is stable across calls",
      diagupload.install_id(cfg2) == first)
check("a second install gets a different id",
      diagupload.install_id(Cfg()) != first)
_machine_bits = [os.environ.get("USERNAME", ""),
                 os.environ.get("COMPUTERNAME", "")]
check("install_id is not derived from the machine",
      len(first) == 32
      and all(b.lower() not in first.lower()
              for b in _machine_bits if b), first)

# ---- 3. push() scrubs before the row exists ---------------------------
q = fresh(tmp)
q.push("ERROR", "www.youtube.com:443 refused; alice@school.edu",
       app_version="1.3.0", install_id="i1")
rows = q.snapshot()
blob = json.dumps(rows)
check("push kept the row", len(rows) == 1)
for secret in ("youtube", "alice", "school.edu"):
    check(f"'{secret}' never reaches the queue", secret not in blob, blob[:80])

# ---- 4. only problems are uploadable ----------------------------------
q2 = fresh(tmp)
for lvl in ("INFO", "OK", "DEBUG"):
    q2.push(lvl, "www.youtube.com:443 refused", "1.3.0", "i1")
check("INFO/OK/DEBUG are never queued", len(q2) == 0, str(len(q2)))

# ---- 5. a HAND-EDITED queue file cannot smuggle an identifier ---------
bad_path = os.path.join(tmp, "bad.json")
with open(bad_path, "w", encoding="utf-8") as f:
    json.dump([
        {"app_version": "1", "level": "ERROR", "exc": None,
         "msg": "www.youtube.com leaked in by hand", "redactions": 0,
         "install_id": "i1"},
        {"app_version": "1", "level": "ERROR", "msg": "clean row",
         "redactions": 0, "install_id": "i1"},
        {"app_version": "1", "level": "INFO", "msg": "wrong level"},
        {"evil": "extra column"},
        "not a dict",
    ], f)
q3 = diagupload.DiagQueue(bad_path, salt="t-salt")
kept = q3.snapshot()
check("an edited file is re-validated on load",
      len(kept) == 2, json.dumps(kept)[:160])
check("...and the smuggled hostname was scrubbed",
      any("youtube" in json.dumps(k) for k in kept) is False,
      json.dumps(kept)[:120])
check("...a valid level and shape survives", len(kept) == 2, str(len(kept)))

# ---- 6. the queue is BOUNDED -----------------------------------------
q4 = fresh(tmp)
for i in range(diagupload.MAX_QUEUE + 40):
    q4.push("ERROR", f"host{i}.example:443 refused", "1.3.0", "i1")
check("the queue never exceeds its cap",
      len(q4) == diagupload.MAX_QUEUE, f"{len(q4)}")
_blob = json.dumps(q4.snapshot())
# The stored text is scrubbed, so the raw name never appears even for a kept
# row; compare the actual scrubbed token of the oldest frame instead.
_first_tok = diagscrub.scrub_message(
    "host0.example:443 refused", "t-salt")[0]
check("the OLDEST rows are dropped, not the newest",
      _first_tok not in _blob, f"{_first_tok[:40]} / {_blob[:60]}")
check("...and the newest row survived",
      len(q4.snapshot()) == diagupload.MAX_QUEUE, str(len(q4)))
_last_tok = diagscrub.scrub_message(
    f"host{diagupload.MAX_QUEUE + 39}.example:443 refused", "t-salt")[0]
check("...and the newest row is really the newest",
      _last_tok in _blob, _last_tok)

# ---- 7. a corrupt queue file is quarantined, not fatal ---------------
corrupt = os.path.join(tmp, "corrupt.json")
with open(corrupt, "w", encoding="utf-8") as f:
    f.write("{not json at all")
q5 = diagupload.DiagQueue(corrupt, salt="t-salt")
check("a corrupt queue starts empty", len(q5) == 0)
check("...and is moved aside, not silently overwritten",
      os.path.exists(corrupt + ".bad"))
q5.push("ERROR", "x.example:443 refused", "1.3.0", "i1")
check("...and the queue works again", len(q5) == 1)

# ---- 7b. a queue that CANNOT be written must not claim "kept" ---------
# The old _save() swallowed every error and push() returned True, so the
# app promised "Nothing is lost; kept on this PC" for rows that were gone
# at the next launch. The failure must be injected AFTER construction:
# _load() moves an unreadable path aside (".bad"), which would otherwise
# free the very name the save is supposed to fail on.
q7 = fresh(tmp)                        # its own file, own rows
_blocker = os.path.join(tmp, "blocker")
os.makedirs(_blocker, exist_ok=True)
q7.path = _blocker                     # a directory: os.replace fails
# THE BATTERY'S NETWORK GUARD ALSO MAKES _save A NO-OP BY DESIGN ("a test
# process owns nothing on disk"), which would answer True here and make
# this check inspect nothing. Pin the guard off for the assertion only.
_guard = diagupload._test_block
with mock.patch.object(diagupload, "_test_block", lambda: None):
    check("an unwritable queue reports the save failure",
          q7._save() is False and bool(q7.last_save_error),
          q7.last_save_error)
    kept = q7.push("ERROR", "c.example:443 refused", "1.3.0", "i1")
check("...and push() never claims the row was kept", kept is False, str(kept))
check("...while the row is still held in memory for this session",
      len(q7) == 1)
check("...and no half-written temp file is left behind",
      not os.path.exists(_blocker + ".tmp"))
# WHICHEVER MODE THIS PROCESS IS IN, _save MUST AGREE WITH ITSELF: under
# the battery's guard a test process owns nothing on disk, so the answer
# is True; a plain run must report the real (failing) result.
_guarded = _guard() is not None
check("...and _save stays consistent with the test guard",
      (q7._save() is True) == _guarded, f"guarded={_guarded}")
# A memory-only queue (the consent-card preview) has nothing to persist
# and must stay a success, not a warning.
q8 = diagupload.DiagQueue("", salt="t-salt")
check("a memory-only queue is not a failure",
      q8._save() is True
      and q8.push("ERROR", "d.example:443 refused", "1.3.0", "i1") is True)

# ---- 8. clear() really clears (the delete-my-data path) --------------
n = q5.clear()
check("clear() reports what it removed", n == 1, str(n))
check("clear() leaves the queue empty", len(q5) == 0)
check("clear() is durable", len(diagupload.DiagQueue(
    corrupt, salt="t-salt")) == 0)

# ---- 9. the sender only drops rows the server ACKNOWLEDGED -----------
q6 = fresh(tmp)
q6.push("ERROR", "a.example:443 refused", "1.3.0", "i1")
q6.push("ERROR", "b.example:443 refused", "1.3.0", "i1")
sender = diagupload.DiagSender(q6)


class _Resp:
    status = 201

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        # A REAL "Prefer: return=minimal" reply is an EMPTY body. This stub
        # used to omit read() entirely; a response whose body cannot be read
        # is now (correctly) an unconfirmable insert, so the stub must model
        # the real thing rather than a response that never sends bytes.
        return b""


import urllib.request  # noqa: E402
_real_urlopen = urllib.request.urlopen
_real_open = _real_urlopen   # same object, both names
try:
    diagupload.urlopen = lambda *a, **k: _Resp()
    ok, detail = sender._send(q6.snapshot())
finally:
    diagupload.urlopen = _real_open
check("a 201 counts as delivered", ok, detail)

# THE PROXY-FREE RETRY IS A SECOND SEAM. _send falls back to a direct
# connection when the proxied attempt dies with a transport error (a dead
# local HookIP port must not read as "no internet"), so a stub on urlopen
# alone would be bypassed by a REAL socket and the live server would answer.
# Both seams go offline here.
_saved_direct = getattr(sender, "_open_direct", None)


def _boom_direct(*a, **k):
    raise OSError(10051, "network is down")


try:
    def _boom(*a, **k):
        raise OSError("network is down")
    diagupload.urlopen = _boom
    sender._open_direct = _boom_direct
    ok2, detail2 = sender._send(q6.snapshot())
finally:
    diagupload.urlopen = _real_open
    sender._open_direct = _saved_direct
check("an offline send reports failure, not success", not ok2, detail2)

# a failed send must NOT delete the rows - actually exercise the failure
before = len(q6)
_fail_sender = diagupload.DiagSender(q6)
_saved_fail_open = getattr(_fail_sender, "_open_direct", None)
_ok_fail = True
try:
    diagupload.urlopen = _boom
    _fail_sender._open_direct = _boom_direct
    _ok_fail, _ = _fail_sender._send(q6.snapshot())
finally:
    diagupload.urlopen = _real_open
    _fail_sender._open_direct = _saved_fail_open
check("a failed send keeps every row",
      not _ok_fail and len(q6) == before, str(len(q6)))

# ---- 10. blocking errors are classified, transient ones are not ------
check("a 401 blocks the session",
      diagupload._is_blocking("HTTP 401 permission denied"))
check("a missing table blocks the session",
      diagupload._is_blocking("HTTP 404 PGRST205 table not found"))
check("a timeout does NOT block",
      not diagupload._is_blocking("TimeoutError: timed out"))
check("an offline error does NOT block",
      not diagupload._is_blocking("OSError: network unreachable"))

# ---- 11. a new error is sent PROMPTLY, and a burst is ONE request -----
# The sender used to sleep a fixed 60 s between polls and wake() was never
# called from anywhere, so a report sat on disk for up to a minute after the
# error it described. Waking it naively then posted one request PER LINE.
# Both properties are asserted here against a stubbed transport.
import threading  # noqa: E402
import time as _time  # noqa: E402
import urllib.request as _ur  # noqa: E402

_SETTLE = diagupload.SETTLE
check("the settle window is short enough to feel immediate",
      0 < _SETTLE <= 5.0, str(_SETTLE))

_posts = []


class _Ok:
    status = 201

    def read(self):
        return b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


# The ORIGINAL urlopen, captured once at import - never a binding taken
# after a stub was installed. Restoring to such a binding is what let a
# fake outlive this file and push real rows to the live table.
_real_open = urllib.request.urlopen


def _spy(req, timeout=None):
    _posts.append(req.data.decode())
    return _Ok()


_prev_open = _real_open  # block-local restore target
try:
    diagupload.urlopen = _spy
    _q = fresh(os.path.join(tmp, "prompt"))
    _s = diagupload.DiagSender(_q, url="https://x.invalid", key="k",
                               table="t")
    _s.start()
    _t0 = _time.time()
    for _i in range(6):
        _q.push("ERROR", f"www.site{_i}.com:443 ConnectionResetError", "1.3",
                "a" * 32)
        _s.wake()
        _time.sleep(0.05)
    _deadline = _t0 + _SETTLE + 8
    while _time.time() < _deadline and not _posts:
        _time.sleep(0.05)
    _latency = _time.time() - _t0
    _time.sleep(_SETTLE + 2)      # would expose a second request
    _s.stop()
    check("a new error is sent without waiting for the 60 s tick",
          bool(_posts) and _latency < _SETTLE + 6, f"{_latency:.1f}s")
    check("a burst of 6 errors is ONE request", len(_posts) == 1,
          f"{len(_posts)} request(s)")
    check("the burst uploads every row", _posts
          and sum(p.count('"level"') for p in _posts) == 6,
          str([p.count('"level"') for p in _posts]))
finally:
    diagupload.urlopen = _prev_open

# ---- 12. on_log actually wakes the sender ----------------------------
_src_ctl = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hookip", "diagctl.py"),
    encoding="utf-8").read()
check("the log hook wakes the sender (wake() is not dead code)",
      "sender.wake()" in _src_ctl, "")

# ---- 13. a 2xx is NOT proof of storage (captive portals / proxies) ----
# A school or hotel network answers with its own HTML login page and
# "200 OK". Counting that as sent DELETED every row while the user thought
# reporting worked. Detection cannot use "Prefer: return=representation"
# (that needs SELECT, and the app's key is INSERT-only on purpose:
# measured 201 with minimal, 401 with representation), so a real insert
# replies with an EMPTY body and any body is suspicious.


class _Intercept:
    def __init__(self, payload, status=200):
        self.status = status
        self._payload = payload

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_ok_url = diagupload.urlopen   # whatever block 11 restored
try:
    diagupload.urlopen = lambda *a, **k: _Intercept(
        b"<!DOCTYPE html><html>Sign in to WiFi</html>")
    _q2 = fresh(os.path.join(tmp, "portal"))
    _q2.push("ERROR", "www.example.com:443 TimeoutError", "1.3", "a" * 32)
    _ok2, _d2 = diagupload.DiagSender(_q2)._send(_q2.snapshot())
    check("a captive portal (200 + HTML) is NOT counted as sent", not _ok2,
          _d2[:50])
    check("the captive-portal rows stay queued", len(_q2.snapshot()) == 1,
          str(len(_q2.snapshot())))
    check("a captive portal does not kill the session (it is transient)",
          not diagupload._is_blocking(_d2), _d2[:40])

    # a real insert replies empty; that must still count as success
    diagupload.urlopen = lambda *a, **k: _Intercept(b"")
    _q3 = fresh(os.path.join(tmp, "empty200"))
    _q3.push("ERROR", "www.example.com:443 TimeoutError", "1.3", "a" * 32)
    _ok3, _ = diagupload.DiagSender(_q3)._send(_q3.snapshot())
    check("an empty 200 (a real minimal insert) counts as sent", _ok3)
finally:
    # ALWAYS put back the REAL urlopen, even if a check above raised.
    diagupload.urlopen = _ok_url

# THE PATCH MUST NOT OUTLIVE THIS FILE.
# It used to be restored to `_ok_url`, a binding captured AFTER an earlier
# block had already installed a fake - so the fake survived to the end of
# the process. Every later suite (and every sender they start) then posted
# to the PRODUCTION table: measured 3 real inserts from test_diag_stuck.py
# alone, and the live project filled with "a firewalled resolver is
# unreachable" - a string that exists only in that test file.
check("urlopen is the real one again, not a stub",
      diagupload.urlopen is _ur.urlopen is _real_open,
      f"{diagupload.urlopen!r}")

# a missing table is reported as a bare 404: it must STOP the session
check("a bare HTTP 404 (table dropped) stops the session",
      diagupload._is_blocking("HTTP 404 "), "")
check("a proxy login page does not stop the session",
      not diagupload._is_blocking(
          "not JSON (intercepted?): <!DOCTYPE html>"), "")

# ---- 13. ANTI-SPAM: repeats are merged, not re-sent -------------------
# Measured on the live table before this existed: one install posted the SAME
# "DoH failed ... WinError 10013" sentence a dozen times in two minutes, and
# the table burned through 85 rows for 37 installs. A repeat is now counted
# on the row the queue already holds, at the ONE door to the wire.
_qr = diagupload.DiagQueue("", salt="s")
_SAME = ("DoH failed for x: Cloudflare: no reachable endpoint "
         "([WinError 10013] an attempt was made to access a socket)")
for _ in range(12):
    _qr.push("WARN", _SAME, "1.3.0.0", "i" * 32)
_rows = _qr.snapshot()
check("12 identical failures upload as ONE row", len(_rows) == 1, str(len(_rows)))
check("the row carries the repeat count",
      _rows[0].get("repeats") == 12, str(_rows[0].get("repeats")))
check("the count is visible in the message text",
      _rows[0]["msg"].endswith("(x12)"), _rows[0]["msg"][-12:])
check("only ONE repeat suffix, however many merges",
      _rows[0]["msg"].count("(x") == 1, _rows[0]["msg"][-24:])

# the key is level + message + exception + context: each difference is a
# DIFFERENT report and must not be swallowed by the merge
_qr.push("ERROR", _SAME, "1.3.0.0", "i" * 32)
check("a different LEVEL is a different report",
      len(_qr.snapshot()) == 2, str(len(_qr.snapshot())))
_qr.push("WARN", "a genuinely different sentence", "1.3.0.0", "i" * 32)
check("a different message is a different report",
      len(_qr.snapshot()) == 3, str(len(_qr.snapshot())))
_qr.push("WARN", _SAME, "1.3.0.0", "i" * 32,
         context="random,manual,doh on")
check("a different context is a different report",
      len(_qr.snapshot()) == 4, str(len(_qr.snapshot())))
_qr.push("WARN", _SAME, "1.3.0.0", "i" * 32,
         context="random,manual,doh on")
check("the same report with the same context merges again",
      len(_qr.snapshot()) == 4, str(len(_qr.snapshot())))

# THE KEY MUST NOT DEPEND ON THE SUFFIX. The first implementation read
# `repeats` to decide what to strip; after one merge the stored text ended in
# "(x2)" and the NEXT merge appended a second suffix - " (x2) (x2)".
_bumped = diagupload._bump_repeat(_rows[0])
check("a merged row keeps matching the same key",
      diagupload._repeat_key(_bumped) == diagupload._repeat_key(
          {"msg": _SAME, "exc": None, "context": ""}),
      repr(diagupload._repeat_key(_bumped)))

# THE QUEUE FILE IS ON DISK AND CAN BE EDITED. A count that is not a positive
# int (or is a bool, which is an int subclass) must be rejected on load, so it
# cannot smuggle text into the column the Table Editor shows.
_bad_row: dict = {"msg": "x", "level": "WARN", "repeats": "evil text"}
check("a hand-edited repeat count is rejected", not _qr._acceptable(_bad_row))
_bad_row["repeats"] = True          # bool is an int subclass
check("a boolean is not a repeat count", not _qr._acceptable(_bad_row))
_bad_row["repeats"] = 0
check("a zero repeat count is rejected", not _qr._acceptable(_bad_row))
_bad_row["repeats"] = 3
check("a real repeat count is accepted", _qr._acceptable(_bad_row))

# client_ts is written by us and must not be forgeable through the file: a
# hand-set date would re-file old reports under a day they never happened.
_ts_row = {"msg": "x", "level": "WARN", "client_ts": "yesterday"}
check("a hand-edited client_ts is rejected",
      not _qr._acceptable(_ts_row))
_ts_row["client_ts"] = "2026-12-14T06:05:00.123456Z"
check("a real ISO-8601 UTC stamp is accepted", _qr._acceptable(_ts_row))

# Numeric-offset zone labels are clocks, not identifiers: scrubbing them
# used to reject every row from a UTC/unknown-zone machine.
_valid_row = {"app_version": "1.3.3", "level": "WARN", "exc": None,
              "msg": "clean sentence", "redactions": 0,
              "install_id": "a" * 32}
_zone_ok = True
for _stamp in ("Sun Dec 13, 2026 08:16:51 PM UTC+05:30",
               "Sun Dec 13, 2026 08:16:51 PM UTC+00:00",
               "Sun Dec 13, 2026 08:16:51 PM UTC-04:00",
               "Sun Dec 13, 2026 08:16:51 PM EST",
               "Sun Dec 13, 2026 08:16:51 PM UTC"):
    if not _qr._acceptable({**_valid_row, "occurred_at": _stamp}):
        _zone_ok = False
check("numeric UTC offset zone labels are accepted", _zone_ok, "")

# Every string/metadata field is validated/re-scrubbed on load.
_ctx_row = {**_valid_row, "context": "https://secret.example/internal"}
_ctx_ok = _qr._acceptable(_ctx_row)
check("hand-edited context is scrubbed on load",
      _ctx_ok and "secret" not in _ctx_row["context"]
      and "example" not in _ctx_row["context"], str(_ctx_row.get("context")))
_bad_fields = []
for _field, _val in (("context", 123), ("app_version", 123),
                     ("install_id", ["x"]), ("redactions", "3"),
                     ("exc", "https://evil.example/x"),
                     ("msg", "a <tag> x")):
    if _qr._acceptable({**_valid_row, _field: _val}):
        _bad_fields.append((_field, _val))
check("malformed metadata fields are rejected on load", not _bad_fields,
      str(_bad_fields[:2]))
_bad_nl = []
for _field, _val in (
        ("app_version", "1.3.3\n"),
        ("install_id", "abc\n"),
        ("client_ts", "2026-12-14T06:05:00Z\n"),
        ("occurred_at", "Sun Dec 13, 2026 08:16:51 PM UTC+05:30\n")):
    if _qr._acceptable({**_valid_row, _field: _val}):
        _bad_nl.append((_field, _val))
check("trailing newline cannot bypass metadata validation", not _bad_nl,
      str(_bad_nl))

# A long context may place a scrubbed token across the 40-char cut: it
# must truncate BEFORE the token, not leave an orphan '<' and reject.
_qtok = fresh(tmp)
_ok_tok = _qtok.push("WARN", "clean sentence", "1.3.3", "a" * 32,
                     context="z" * 21 + " www.example.com")
_tok_rows = _qtok.snapshot()
_tok_ctx = _tok_rows[0].get("context", "") if _tok_rows else ""
check("context cut before a safe token is accepted, not orphaned",
      _ok_tok and len(_tok_rows) == 1 and len(_tok_ctx) <= 40
      and "<" not in _tok_ctx and ">" not in _tok_ctx
      and _tok_ctx == "z" * 21 + " ",
      f"{_ok_tok} {_tok_ctx!r}")

# drop() removes the exact acknowledged occurrence, never another
# duplicate. A row that merged while its batch was in flight shares the
# key and is removed with that ack (the acknowledged row already carries
# the failure; keeping it would upload a duplicate server record, so the
# in-flight increment is folded into the ack).
_dup_path = os.path.join(tmp, "dup.json")
with open(_dup_path, "w", encoding="utf-8") as _f:
    json.dump([dict(_valid_row, msg="duplicate sentence"),
               dict(_valid_row, msg="duplicate sentence")], _f)
_qd = diagupload.DiagQueue(_dup_path, salt="s")
_ds = _qd.snapshot()
_qd.drop([_ds[0]])
check("drop removes only the acknowledged duplicate",
      len(_qd.snapshot()) == 1, str(len(_qd.snapshot())))
_ds2 = _qd.snapshot()
_qd.drop([_ds2[0]])
check("drop removes the remaining duplicate on its own ack",
      len(_qd.snapshot()) == 0, str(len(_qd.snapshot())))
_qm = fresh(tmp)
_qm.push("WARN", "merge.example:443 failed", "1.3.3", "i1")
_snap_m = _qm.snapshot()
_qm.push("WARN", "merge.example:443 failed", "1.3.3", "i1")
_qm.drop(_snap_m)
check("drop removes a row that merged while the batch was in flight "
      "(no duplicate re-upload)",
      len(_qm.snapshot()) == 0, str(len(_qm.snapshot())))

# A blocked sender's cooldown is not cancelled by ordinary log wakes.
_qb = fresh(os.path.join(tmp, "blocked"))
_qb.push("WARN", "blocked.example:443 failed", "1.3.3", "i1")
_sb = diagupload.DiagSender(_qb, url="https://x.invalid", key="k", table="t")
_b_calls = []


def _b_send(_rows):
    _b_calls.append(1)
    return (False, "HTTP 403 forbidden") if len(_b_calls) == 1 else (True, "")


setattr(_sb, "_send", _b_send)
_old_retry, _old_settle = diagupload._BLOCKED_RETRY, diagupload.SETTLE
try:
    diagupload._BLOCKED_RETRY = 5.0
    diagupload.SETTLE = 0.05
    _sb.start()
    _deadline = _time.time() + 2.0
    while _time.time() < _deadline and not _sb.blocked():
        _time.sleep(0.01)
    for _ in range(8):
        _sb.wake()
        _time.sleep(0.01)
    _time.sleep(0.15)
    check("blocked cooldown ignores ordinary wake()",
          len(_b_calls) == 1 and _sb.blocked(),
          f"calls={len(_b_calls)} blocked={_sb.blocked()}")
    _sb.expedite()
    _deadline = _time.time() + 2.0
    while _time.time() < _deadline and len(_b_calls) < 2:
        _time.sleep(0.01)
    check("expedite() ends the blocked cooldown", len(_b_calls) >= 2,
          f"calls={len(_b_calls)}")
finally:
    diagupload._BLOCKED_RETRY, diagupload.SETTLE = _old_retry, _old_settle
    _sb.stop()

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
