"""Opt-in diagnostic upload: the queue and the sender.

Nothing here is called unless the user ticked consent at first launch, and
nothing leaves the machine unscrubbed - every row goes through
diagscrub.scrub_line() on the way IN to the queue, so an unscrubbed string
can never reach disk, a preview, or the network.

DESIGN RULES (each one is a way this feature usually goes wrong):
  * OFF BY DEFAULT, and a "no" is remembered - we never re-ask.
  * The queue is BOUNDED. An offline machine must not grow a 500 MB file.
  * A log write NEVER waits for the network or the disk: enqueue() only
    appends to memory, a background thread does the rest.
  * Sending is best-effort and silent: no retry storm, no error dialog,
    exponential backoff, and it gives up for the session when blocked.
  * Nothing is deleted until the server has acknowledged it.
"""
from __future__ import annotations

import json
import os
import random
import threading
import time

from . import diagscrub, tzinfo

# The HTTP call, as a MODULE global on purpose: the test suites
# shadow this name to supply a fake reply, and _send must go through
# the name so that works. It is the real function otherwise.
import urllib.request as _ur_mod
urlopen = _ur_mod.urlopen

# ---------------------------------------------------------------------------
# Where the user's choices live.

CONSENT_ASKED = "diag_consent_asked"     # we have shown the card once
CONSENT_GRANTED = "diag_consent"         # the answer itself
INSTALL_ID_KEY = "diag_install_id"

_SUPABASE_URL = "https://tgsciqnpaoxrenyltmsz.supabase.co"
_SUPABASE_KEY = "sb_publishable_BygVCMV5lAjaplFNzmEong_E8cfOSjA"
_TABLE = "hookip_diagnostics"

MAX_QUEUE = 500            # rows kept on disk
BATCH = 25                 # rows per request
MAX_ATTEMPTS = 4           # per row, then it is dropped (not silently lost)
# REPEAT ENFORCEMENT. A repeat is one sentence (after scrubbing) at one
# level, whatever the timestamp says: an outage that lasts an hour must not
# put the same row on the wire again every retry. The queue counts the
# repeats on the row it already holds, and the uploaded message carries the
# count as a trailing "xN", so the table shows ONE row that says how often
# it happened.
REPEAT_SUFFIX = "x%d"
# How long the sender waits after being woken, so a burst of errors from one
# failing connection becomes ONE request instead of one request per line.
SETTLE = 3.0
# The batching window for autosend="hourly". Not exactly an hour: a value
# that long makes the queue grow and never drain on a machine that is only
# awake for short sessions.
HOURLY = 900.0             # 15 minutes
# How long a sender that was REFUSED (401/403/404) or INTERCEPTED (captive
# portal) waits before trying again. It used to wait forever, which froze
# uploads for the rest of the session after a single refusal.
_BLOCKED_RETRY = 300.0     # 5 minutes

# "Sun Dec 13, 2026 08:16:51 PM EST" - the only shape occurred_at may take.
# Anything else (a host, a path, a name pasted into the queue file) is
# rejected before it can reach the server.
import re                                                  # noqa: E402
_WHEN_RE = re.compile(
    r"^[A-Z][a-z]{2} [A-Z][a-z]{2} \d{2}, \d{4} "
    r"\d{2}:\d{2}:\d{2} (?:AM|PM)(?: [A-Z]{2,5}| UTC[+-]\d{2}:\d{2})?$")
# "2026-12-14T06:05:00.123456Z" - the only shape client_ts may take.
_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")


class _Blocked(OSError):
    """Raised when a test battery's network guard is installed."""


def _utc_stamp() -> str:
    """Now, as an ISO-8601 UTC instant the database can parse exactly."""
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ")


def _repeat_key(row) -> tuple:
    """What makes two rows THE SAME report, ignoring when and how often.

    occurred_at is dropped because it is the one field that always differs,
    and a repeat count is dropped so the key of a counted row still matches
    the next occurrence of the same sentence. context is kept: the same
    timeout under "doh on" and under "doh off" is a different report.
    """
    msg = str(row.get("msg") or "")
    # STRIP THE COUNT FROM THE MESSAGE ITSELF, whatever the row says. The
    # first version read `repeats` to decide what to strip, so after ONE
    # merge the stored message ended in "(x2)" while `repeats` was 2 - and a
    # later merge wrote "(x2) (x2)". The suffix is a property of the text.
    _tail = msg.rpartition(" (")
    if _tail[1] and _tail[2].endswith(")"):
        inner = _tail[2][:-1]
        if len(inner) > 1 and inner[0] == "x" and inner[1:].isdigit():
            msg = _tail[0]
    # ONE KEY, ONE SPELLING. The first version used str(row.get(...)), so a
    # row written with "exc": None and a fresh row with exc="" hashed to
    # different keys and the dedupe silently never matched.
    def _s(name):
        return str(row.get(name) or "")
    return (msg, _s("exc"), _s("context"))


def _bump_repeat(row) -> dict:
    """The same row with its repeat count raised by one.

    A HAND-EDITED QUEUE FILE CANNOT FAKE THIS: the message is rebuilt from
    the key (which already strips any " (xN)" tail), so the stored text is
    always the clean sentence plus exactly one suffix.
    """
    out = dict(row)
    n = int(out.get("repeats") or 1) + 1
    out["repeats"] = n
    out["msg"] = f"{_repeat_key(out)[0]} ({REPEAT_SUFFIX % n})"
    return out


def _test_block():
    """The battery's guard, when one is active, else None.

    tests/run_all.py injects a sitecustomize that replaces
    socket.connect with a function carrying this marker. Checking the
    MARKER (not the module name) means a real user who happens to have a
    file called sitecustomize cannot disable reporting for the app.
    """
    import socket
    fn = getattr(socket.socket, "connect", None)
    if fn is not None and getattr(fn, "_hookip_test_block", False):
        return fn
    return None


def install_id(cfg) -> str:
    """A random per-install id - NOT a machine fingerprint.

    Random 128 bits, generated once, stored in settings. It exists so one
    install's failures can be read as one story; it says nothing about the
    person or the hardware, and it never changes unless the user clears it.
    """
    cur = str(getattr(cfg, INSTALL_ID_KEY, "") or "")
    if len(cur) == 32 and all(c in "0123456789abcdef" for c in cur):
        return cur
    fresh = "%032x" % random.getrandbits(128)
    try:
        setattr(cfg, INSTALL_ID_KEY, fresh)
        save = getattr(cfg, "save", None)
        if callable(save):
            save()
    except Exception:      # noqa: BLE001 - the id is optional, never fatal
        pass
    return fresh


#: Lines the diagnostics path writes ABOUT ITSELF. They must never be
#: queued: a blocked upload would otherwise report its own failure to send,
#: grow the queue while it fails, and ship the previous complaint on every
#: retry. Measured: one button press produced three queued self-reports.
_SELF_REPORT = (
    "sending ", "still trying to send", "could not send",
    "could not start the upload", "nothing is waiting to send",
    "sent ", "error reports are", "error reports turned",
    "anonymous error reports", "deleted ", "waiting error report",
    "could not save the error-report choice",
    "could not change the send setting",
    # the per-attempt line this module writes itself: without these the
    # sender would upload its own "upload failed" lines, and every retry
    # would ship the previous complaint
    "error report upload failed", "diag: stored",
)


def is_self_report(message: str) -> bool:
    """True when `message` is diagnostics feedback, not a real failure."""
    low = str(message or "").strip().lower()
    if not low:
        return False
    return low.startswith(_SELF_REPORT)


def consent_state(cfg) -> str:
    """'unset' | 'granted' | 'declined'."""
    if bool(getattr(cfg, CONSENT_GRANTED, False)):
        return "granted"
    if bool(getattr(cfg, CONSENT_ASKED, False)):
        return "declined"
    return "unset"


# ---------------------------------------------------------------------------
# The queue.

class DiagQueue:
    """Bounded, on-disk, crash-safe queue of already-scrubbed rows."""

    def __init__(self, path: str, salt: str, log=None):
        self.path = path
        self.salt = salt
        self.log = log
        self._lock = threading.Lock()
        self._rows: list[dict] = []
        self._load()

    # -- disk ------------------------------------------------------------
    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                # A row that is not a dict, or that still carries an
                # identifier, is dropped on the way back in: the file is on
                # disk and could have been edited.
                self._rows = [r for r in data if self._acceptable(r)][-MAX_QUEUE:]
        except FileNotFoundError:
            self._rows = []
        except Exception:      # noqa: BLE001 - a corrupt queue is not fatal
            self._rows = []
            try:
                os.replace(self.path, self.path + ".bad")
            except OSError:
                pass

    def _save(self) -> None:
        # NO PATH = MEMORY ONLY. The consent card builds a sample row
        # through push() so the preview cannot drift from the wire; with an
        # empty path the old code wrote a stray ".tmp" into the working
        # directory (and os.replace then failed silently).
        if not self.path:
            return
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._rows, f)
            os.replace(tmp, self.path)   # atomic: a crash mid-write leaves
                                          # the previous file intact
        except Exception:      # noqa: BLE001 - never break a log write
            pass

    # -- validation ------------------------------------------------------
    def _acceptable(self, row) -> bool:
        if not isinstance(row, dict):
            return False
        if set(row) - {"app_version", "level", "exc", "msg",
                       "redactions", "install_id", "context", "occurred_at",
                       "repeats", "client_ts"}:
            return False
        # repeats is OURS: an int >= 1. A hand-edited queue file must not be
        # able to smuggle text (a host, a name) into the column the editor
        # displays next to the message.
        rep = row.get("repeats")
        # bool is an int subclass: True would otherwise pass as a count
        if rep is not None and (isinstance(rep, bool)
                                or not isinstance(rep, int) or rep < 1):
            return False
        # client_ts is OURS too: strict ISO-8601 UTC or nothing, so a
        # hand-edited file cannot inject a date that re-files old reports.
        ts = row.get("client_ts")
        if ts is not None:
            if not isinstance(ts, str) or not _UTC_RE.match(ts):
                return False
        # occurred_at is WRITTEN BY US, shape-checked here, and STILL
        # SCRUBBED: a hand-edited queue file must not be able to smuggle a
        # host or a path into the one field the editor shows verbatim. The
        # only accepted form is the timestamp tzinfo builds.
        when = row.get("occurred_at")
        if when is not None:
            if not isinstance(when, str) or not _WHEN_RE.match(when):
                return False
            # Scrub only the ZONE LABEL, not the whole stamp: the scrubber
            # treats "08:16:51" as host:port and "2026" as a dotted IPv4
            # (20.26), so scrubbing a timestamp wholesale mangles it. The
            # date and time parts are shape-checked above and carry no
            # identity; the label is the only free text.
            tag = when.rsplit(" ", 1)
            if len(tag) == 2 and diagscrub.scrub_message(
                    tag[1], self.salt)[0] != tag[1]:
                return False
        if row.get("level") not in ("WARN", "ERROR"):
            return False
        msg = row.get("msg")
        if not isinstance(msg, str) or not msg:
            return False
        # RE-SCRUB ON THE WAY IN: the queue file is on disk and could be
        # hand-edited, written by an older build, or restored from a
        # backup. Shape-checking alone let "www.youtube.com leaked in by
        # hand" through verbatim. Scrubbing is idempotent, so a row that
        # was already clean comes back unchanged.
        clean, _n = diagscrub.scrub_message(msg, self.salt)
        if not clean or clean != msg:
            row["msg"] = clean
        return bool(clean)

    # -- api -------------------------------------------------------------
    def push(self, level: str, msg: str, app_version: str,
             install_id: str, context: str = "") -> bool:
        """Scrub and enqueue ONE log line. Returns True when it was kept."""
        rec = diagscrub.scrub_line(level, msg, self.salt)
        if not rec:
            return False
        row = {
            "app_version": app_version,
            "level": rec["level"],
            "exc": rec["exc"],
            "msg": rec["msg"],
            "redactions": rec["redactions"],
            "install_id": install_id,
            # THE OWNER'S READING TIME. Supabase's Table Editor renders a
            # timestamptz column as UTC whatever the database timezone is,
            # so a report written at 8:16 PM Eastern arrived as "01:16 AM
            # the next day". This column is TEXT: the editor shows it
            # verbatim, the day and the AM/PM included, and the coarse zone
            # label ("EST") supplies the offset that created_at alone loses.
            "occurred_at": tzinfo.stamp_for(tzinfo.system_zone()),
            # THE SAME INSTANT, MACHINE-READABLE. occurred_at is for a human
            # reading the Table Editor; the daily rollup needs a real
            # timestamp to file a row under the DAY THE USER SAW IT rather
            # than the day a queued row finally drained (an offline laptop
            # can deliver yesterday's failure today). UTC, explicit offset,
            # no timezone guessing on the server.
            "client_ts": _utc_stamp(),
        }
        if context:
            # WHICH STRATEGY/MODE WAS ACTIVE is what makes a TimeoutError
            # reproducible. Callers pass bare product nouns ("random/manual,
            # doh on"), never a host or a user, and it is scrubbed anyway.
            row["context"] = diagscrub.scrub_message(str(context), self.salt)[0][:40]
        if not self._acceptable(row):
            return False
        with self._lock:
            # ONE ROW PER DISTINCT FAILURE PER OUTAGE - enforced HERE, at the
            # only door to the wire, not only in the caller. The sender's
            # dedupe is a 5 minute window, and a machine that is offline for
            # an hour therefore sent the SAME five rows every five minutes:
            # measured on the live table, 37 installs produced 85 rows, and
            # single sessions repeated one sentence a dozen times within two
            # minutes. A repeat is counted on the row we already hold, so the
            # count survives restarts and still tells the story, while the
            # table gets one row instead of a stream of them.
            # _repeat_key ALREADY RETURNS the whole key tuple. Indexing it
            # again ([0]) compared the first ELEMENT (the message string)
            # against the whole tuple - never equal, so the merge silently
            # never fired and every repeat was appended as a new row.
            _k = (_repeat_key(row), row.get("level"))
            for _i, _r in enumerate(self._rows):
                if _repeat_key(_r) == _k[0] and _r.get("level") == _k[1]:
                    self._rows[_i] = _bump_repeat(_r)
                    over = len(self._rows) - MAX_QUEUE
                    if over > 0:                 # bounded, as before
                        del self._rows[:over]
                    self._save()
                    return True
            self._rows.append(row)
            # BOUNDED: drop the oldest, never grow without limit
            if len(self._rows) > MAX_QUEUE:
                del self._rows[:len(self._rows) - MAX_QUEUE]
            self._save()
        return True

    def snapshot(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._rows]

    def drop(self, rows) -> None:
        """Remove exactly the rows the server acknowledged."""
        with self._lock:
            keep = [r for r in self._rows if r not in rows]
            self._rows = keep
            self._save()

    def clear(self) -> int:
        with self._lock:
            n = len(self._rows)
            self._rows = []
            self._save()
            return n

    def __len__(self) -> int:
        with self._lock:
            return len(self._rows)


# ---------------------------------------------------------------------------
# The sender.

class DiagSender:
    """Drains the queue in the background. Never raises into the app.

    'blocked' means the server rejected us (bad key, RLS, missing table):
    retrying every record would be a request storm, so the session stops
    trying and Diagnostics can report that honestly.
    """

    def __init__(self, queue, log=None, url=_SUPABASE_URL,
                 key=_SUPABASE_KEY, table=_TABLE, mode="now"):
        self.q = queue
        self.log = log
        # AUTO-SEND MODE: "now" uploads a few seconds after an error,
        # "hourly" batches it, "manual" waits for the user to ask. The
        # queue is identical in all three - nothing is lost by waiting.
        self.mode = mode if mode in ("now", "hourly", "manual") else "now"
        self.url = url.rstrip("/")
        self.key = key
        self.table = table
        # TRUE ONLY WHILE A POST IS ON THE WIRE. The GUI asks this to stay
        # out of the way of a drag (see App._upload_live): the send itself is
        # on this thread, but everything it logs is painted on the UI one.
        self._inflight = False
        self._stop = threading.Event()
        self._thread = None
        self._backoff = 0.0
        self.sent = 0
        self.failed = 0
        self.streak = 0          # consecutive failures, reset by a success
        self.told_unreachable = False   # a toast was already shown for this outage
        self.last_error = ""
        self._blocked = False
        self._wake = threading.Event()

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="hookip-diag", daemon=True)
        self._thread.start()

    def stop(self, timeout=2.0):
        self._stop.set()
        self._wake.set()
        t = self._thread
        if t and t.is_alive():
            t.join(timeout)

    def wake(self):
        self._wake.set()

    def expedite(self):
        """End the current retry wait: try again on the next turn.

        The retry wait doubles after every failure (60 s, 120 s, ...) and
        nothing shortened it, so pressing "Send now" again while the
        network was still down did nothing at all for up to an hour,
        while the button promised to try now. The attempt itself is
        counted by the caller (DiagController.note_attempt).
        """
        self._backoff = 0.0
        self._blocked = False
        self._wake.set()

    def blocked(self) -> bool:
        return self._blocked

    def _run(self):
        # A blocked or broken sender is retried on a SCHEDULE, not never:
        # `_blocked` used to be a one-way latch, so one 401/403/404 or one
        # captive portal froze uploads until the process restarted, while
        # Settings still promised the queue would drain.
        while not self._stop.is_set():
            rows = self.q.snapshot()[:BATCH]
            if not rows:
                self._wake.wait(60.0)
                self._wake.clear()
                continue
            if self.mode == "manual":
                # the user decides when; power-cycled here, not busy-looped
                self._wake.wait(60.0)
                self._wake.clear()
                continue
            if self._blocked:
                # the last attempt was refused/intercepted: keep the rows in
                # the queue, say so, and after a cooldown try again
                self._wake.wait(_BLOCKED_RETRY)
                self._wake.clear()
                self._blocked = False
                continue
            # COALESCE A BURST INTO ONE REQUEST: wake() fires on every
            # WARN/ERROR, and a failing connection logs several lines in a
            # row. Sending on the first one and again on each of the others
            # would be one HTTP request per line.
            #
            # SLEEP THE WHOLE WINDOW, do not wait on the event: the event is
            # ALREADY SET (that is why this iteration is running), so
            # _wake.wait(SETTLE) returned instantly and every burst was
            # posted line-by-line. A plain sleep lets the burst accumulate;
            # the clear() afterwards drops the wakes that arrived during it.
            #
            # THE SLEEP MUST BE INTERRUPTIBLE. A plain sleep(SETTLE) kept the
            # thread working for up to HOURLY (15 min in 'hourly' mode) after
            # stop() returned, and stop() only joins for 2 s - so a sender
            # that was told to stop still posted afterwards. Measured in the
            # test battery: rows of a finished suite reached the live
            # diagnostics table. Waiting on the stop event instead makes
            # stop() immediate, which is what its name promises.
            if self._stop.wait(SETTLE if self.mode == "now" else HOURLY):
                break
            self._wake.clear()
            rows = self.q.snapshot()[:BATCH]
            if not rows:
                continue
            self._inflight = True
            try:
                ok, detail = self._send(rows)
            finally:
                # ALWAYS cleared: a flag left set would keep the GUI in its
                # "uploading" posture for the rest of the session.
                self._inflight = False
            if ok:
                self.q.drop(rows)
                self.sent += len(rows)
                self._backoff = 0.0
                self.last_error = ""
                # A SUCCESS ENDS THE OUTAGE. Without this the counter only
                # ever grew, so after three old failures every later blip
                # looked like a fresh outage and would re-announce it.
                self.failed = 0
                self.streak = 0
                self.told_unreachable = False
                # BACK TO IDLE: without this the loop re-snapshotted at once
                # and posted the next row in its own request - a burst of 6
                # became 3 requests. A row that arrived during the send is
                # picked up by the next wake() or the 60 s tick.
                continue
            self.failed += 1
            # CONSECUTIVE failures, which is what the user is told about:
            # `failed` is a session total kept for diagnostics.
            self.streak = int(getattr(self, "streak", 0)) + 1
            self.last_error = detail
            if _is_blocking(detail):
                self._blocked = True
                continue            # the top of the loop waits cooldown
            # HONOUR THE BACKOFF: it used to be set, reported as the retry
            # delay, and then skipped, because a pre-set Event made wait()
            # return instantly - a firewalled host was retried every ~3 s
            # forever. Sleep a plain interval while still reacting to stop().
            self._backoff = min(3600.0, max(30.0, self._backoff * 2 or 60.0))
            stop_at = time.monotonic() + self._backoff
            while not self._stop.is_set() and time.monotonic() < stop_at:
                # 0.25 s slices: short enough that a press reacts at once,
                # long enough that an idle sender costs nothing
                if self._wake.wait(0.25):
                    # AN EXPLICIT WAKE MEANS TRY NOW (expedite() also clears
                    # the backoff), unless it was just a new line arriving
                    if self._backoff <= 0.0:
                        break
                    self._wake.clear()
                    time.sleep(min(0.75, max(0.0, stop_at - time.monotonic())))
            self._wake.clear()

    def _log_send(self, ok, rows, why, ms):
        """One line in the Activity log per ATTEMPT, so a failure is visible.

        THE LOG HAD NO RECORD OF A FAILED UPLOAD. The sender logged only a
        debug line on success - and `debug` is hidden unless Verbose is on -
        so "Send now" that failed left the session log empty and the user
        had nothing to read or attach to a bug report.
        """
        if self.log is None:
            return
        try:
            n = len(rows)
            if ok:
                self.log.debug(f"diag: stored {n} row(s) in {ms:.0f} ms")
            else:
                # WARN, so it shows with the default filter. The text is
                # ours: never the raw server body, which can echo the key.
                self.log.warn(f"Error report upload failed ({n} row(s) kept): "
                              f"{why[:160]}")
        except Exception:      # noqa: BLE001 - logging must never break
            pass

    def _send(self, rows):
        """POST one batch. Returns (ok, detail). Never raises.

        A 2xx is NOT proof of storage. School, hotel and airport networks
        answer with their OWN page: a captive portal returns "200 OK" and an
        HTML login form, treating that as success DROPS every row while the
        user thinks reporting works.

        Detection must not use "Prefer: return=representation": that asks
        PostgREST to echo the rows back, which needs SELECT - and the app's
        key has INSERT only ON PURPOSE (measured: 201 with minimal, 401 with
        representation). The body is therefore empty on success, so a
        non-empty body is the signal: a real insert replies with nothing,
        an intercepting page replies with HTML.
        """
        import urllib.error
        import urllib.request
        # WHICH urlopen IS THIS? `_send` calls the module global `urlopen`,
        # which a test can shadow to supply a fake reply - several suites
        # rely on that ("an empty 200 counts as sent" has no other way to
        # exist). In a TEST process (the battery installs the guard) a fake
        # is fine, because a fake cannot open a socket; a REAL urlopen is
        # refused outright. That is what stops a finished suite's leftover
        # thread, or a stub nobody restored, from posting to the live table.
        test_guard = _test_block() is not None
        _real_open = getattr(urllib.request, "urlopen", None)
        if test_guard and urlopen is _real_open:
            return False, "test guard: network disabled in this process"
        body = json.dumps(rows).encode()
        req = urllib.request.Request(
            f"{self.url}/rest/v1/{self.table}", data=body, method="POST",
            headers={"apikey": self.key,
                     "Authorization": "Bearer " + self.key,
                     "Content-Type": "application/json",
                     "Prefer": "return=minimal"})
        import time as _time
        _t0 = _time.monotonic()
        try:
            with urlopen(req, timeout=20) as resp:
                if not (200 <= resp.status < 300):
                    return False, f"HTTP {resp.status}"
                ok, why = self._judge_body(resp)
                self._log_send(ok, rows, why, (_time.monotonic() - _t0) * 1000)
                return ok, why
        except urllib.error.HTTPError as exc:
            try:
                txt = exc.read().decode(errors="replace")[:200]
            except Exception:      # noqa: BLE001
                txt = ""
            why = f"HTTP {exc.code} {txt}"
            self._log_send(False, rows, why, (_time.monotonic() - _t0) * 1000)
            return False, why
        except Exception as exc:   # noqa: BLE001 - offline is normal
            why = f"{type(exc).__name__}: {exc}"
            self._log_send(False, rows, why, (_time.monotonic() - _t0) * 1000)
            return False, why
    @staticmethod
    def _judge_body(resp):
        """(ok, detail) from the response body. A 2xx alone is NOT enough.

        THIS USED TO RETURN True WHEN THE READ RAISED. A firewall or DPI
        that lets the POST through and then kills the response - a reset
        mid-transfer, a timeout while reading the body - produced
        ok=True, so the rows were DROPPED while Settings said "everything
        has been sent". The read is part of the proof: if the body cannot
        be read, the insert cannot be confirmed, so the rows stay queued.
        """
        try:
            raw = resp.read()
        except Exception as exc:   # noqa: BLE001
            return False, (f"response cut after the headers "
                           f"({type(exc).__name__}) - nothing is confirmed")
        if not raw or not raw.strip():
            return True, ""            # Prefer: return=minimal -> empty body
        if raw[:1] in (b"<", b"\n<"):
            head = raw[:60].decode("utf-8", "replace").strip()
            return False, f"not JSON (intercepted?): {head}"
        try:
            parsed = json.loads(raw.decode("utf-8", "replace"))
        except (ValueError, UnicodeDecodeError):
            head = raw[:60].decode("utf-8", "replace").strip()
            return False, f"not JSON (intercepted?): {head}"
        if isinstance(parsed, list):
            return True, ""            # a server configured to echo rows
        if isinstance(parsed, dict):
            if parsed.get("code") or parsed.get("error"):
                return False, f"unexpected JSON reply: {str(parsed)[:90]}"
            # `{}` or a metadata object: nothing said the rows were refused
            return True, ""
        return True, ""


def _is_blocking(detail: str) -> bool:
    """'Stop trying this session' versus transient?"""
    d = detail.lower()
    if "401" in d or "403" in d or "permission denied" in d:
        return True
    if "42p01" in d or "pgrst205" in d:      # the table is missing
        return True
    # A dropped table comes back as a BARE "HTTP 404" (PostgREST never sees
    # the table, so there is no PostgreSQL code to match). Without this the
    # sender retried a permanently broken endpoint with exponential backoff
    # for the whole session.
    if "http 404" in d:
        return True
    # A captive portal ("Sign in to WiFi") is TRANSIENT: the rows are kept
    # and the backoff retries them once the user logs in. It must NOT stop
    # the session, or a single login page would mute reporting until the
    # app is restarted.
    return False
