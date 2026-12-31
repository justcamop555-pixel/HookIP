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
from typing import Any, Callable

from . import diagscrub, tzinfo

# The HTTP call, as a MODULE global on purpose: the test suites
# shadow this name to supply a fake reply, and _send must go through
# the name so that works. It is the real function otherwise.
#
# LOADED LAZILY, NOT AT IMPORT. `urllib.request` costs ~100 ms to import
# (ssl + http.client + email), and this module is imported during App()
# start-up, before the window appears - while every machine that has not
# granted consent never sends anything at all. The proxy resolves the
# name on first use instead, so start-up pays nothing for a feature it
# does not use. _send() imports urllib.request itself, so by then the
# resolver returns the real function, and a test that assigned a stub to
# this name still wins: only an unset name reaches the loader.
urlopen = None


def _default_urlopen():
    """The real urlopen - imported on first use, cached afterwards."""
    global urlopen
    import urllib.request as _ur_mod
    # only replace the sentinel: a suite that already planted a stub
    # (or the function itself, after the first call) keeps it
    if urlopen is None:
        urlopen = _ur_mod.urlopen
    return urlopen


def __getattr__(name):
    # module-level fallback, reached only when the attribute is missing
    # (PEP 562) - `urlopen = None` above would shadow it, so _send reads
    # the name through this helper instead of relying on the fallback
    if name == "urlopen":
        return _default_urlopen()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _open_call():
    """The urlopen THIS module should call right now.

    Never cached: the point of the seam is that a test can replace the
    module name at any moment and the next send picks the stub up. It
    resolves the lazy binding on first use, so the cost is paid on the
    first upload instead of at start-up."""
    fn = globals().get("urlopen")
    return fn if fn is not None else _default_urlopen()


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


def _stage3_call(name, *args):
    """Call an optional Rust stage-3 helper; None means use the Python path."""
    try:
        from . import rustcore
        if rustcore.available():
            fn = getattr(rustcore, name, None)
            if fn is not None:
                return fn(*args)
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return None


# \Z (not $) so a trailing newline cannot slip through .match().
_WHEN_RE = re.compile(
    r"^[A-Z][a-z]{2} [A-Z][a-z]{2} \d{2}, \d{4} "
    r"\d{2}:\d{2}:\d{2} (?:AM|PM)(?: [A-Z]{2,5}| UTC[+-]\d{2}:\d{2})?\Z")
# "2026-12-14T06:05:00.123456Z" - the only shape client_ts may take.
_UTC_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z\Z")
# A structured UTC offset in occurred_at is a clock label, not an identifier:
# scrubbing it would rewrite "UTC+05:30" as "UTC+<host:...>:30" and reject the
# row before it could ever be queued.
_UTC_OFFSET_RE = re.compile(r"^UTC[+-]\d{2}:\d{2}\Z")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{0,127}\Z")
_EXC_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,63}\Z")
_SAFE_TOKEN_RE = re.compile(r"<host:[0-9a-f]{12}>|<redacted>")


def _clip_context_py(text: str, limit: int = 40) -> str:
    """Truncate without splitting a safe token (leaving an orphan '<')."""
    if len(text) <= limit:
        return text
    cut = limit
    for m in _SAFE_TOKEN_RE.finditer(text):
        if m.start() < cut < m.end():
            cut = m.start()
            break
    return text[:cut]


def _clip_context(text: str, limit: int = 40) -> str:
    if (isinstance(text, str) and isinstance(limit, int)
            and not isinstance(limit, bool)):
        got = _stage3_call("diag_clip_context", text, limit)
        if got is not None:
            return got
    return _clip_context_py(text, limit)


class _QueueRow(dict):
    """A queue row dict carrying an in-memory identity used by drop().

    The identity is never serialized (dict keys are the only payload columns);
    it lets an acknowledgement remove the exact occurrence even when duplicate
    rows exist. If a repeat merged into the row while a batch was in flight,
    the acknowledgement removes that row too (it shares the same key): the
    acknowledged copy already represents the failure and re-uploading would
    create a duplicate server row, so the in-flight increment is folded in.
    """

    def __init__(self, data, rid):
        super().__init__(data)
        self.rid = rid


class _Blocked(OSError):
    """Raised when a test battery's network guard is installed."""


def _utc_stamp() -> str:
    """Now, as an ISO-8601 UTC instant the database can parse exactly."""
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ")


def _repeat_key_py(row) -> tuple:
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


def _repeat_key(row) -> tuple:
    try:
        msg = str(row.get("msg") or "")
        exc = str(row.get("exc") or "")
        context = str(row.get("context") or "")
    except Exception:      # noqa: BLE001
        return _repeat_key_py(row)
    if msg.isascii() and exc.isascii() and context.isascii():
        got = _stage3_call("diag_repeat_key", msg, exc, context)
        if got is not None:
            return got
    return _repeat_key_py(row)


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
    "error reporting could not",
    # the per-attempt line this module writes itself: without these the
    # sender would upload its own "upload failed" lines, and every retry
    # would ship the previous complaint
    "error report upload failed", "diag: stored",
)


def is_self_report_py(message: str) -> bool:
    """True when `message` is diagnostics feedback, not a real failure."""
    low = str(message or "").strip().lower()
    if not low:
        return False
    return low.startswith(_SELF_REPORT)


def is_self_report(message: str) -> bool:
    if isinstance(message, str) and message.isascii():
        got = _stage3_call("diag_is_self_report", message)
        if got is not None:
            return got
    return is_self_report_py(message)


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
        self._rows: list[_QueueRow] = []
        self._rid_seq = 0
        # WHY THE LAST SAVE FAILED ("" = it worked). Read by push() and by
        # the consent/send toasts so "kept on this PC" is never a guess.
        self.last_save_error = ""
        self._load()

    def _next_rid(self) -> str:
        self._rid_seq += 1
        return f"r{self._rid_seq}"

    def _wrap(self, row: dict) -> _QueueRow:
        if isinstance(row, _QueueRow) and getattr(row, "rid", None):
            return row
        return _QueueRow(row, self._next_rid())

    # -- disk ------------------------------------------------------------
    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                # A row that is not a dict, or that still carries an
                # identifier, is dropped on the way back in: the file is on
                # disk and could have been edited.
                self._rows = [self._wrap(r) for r in data
                              if self._acceptable(r)][-MAX_QUEUE:]
        except FileNotFoundError:
            self._rows = []
        except Exception:      # noqa: BLE001 - a corrupt queue is not fatal
            self._rows = []
            try:
                os.replace(self.path, self.path + ".bad")
            except OSError:
                pass

    def _save(self) -> bool:
        """Persist the queue. True when the rows are really on disk.

        THIS RETURN VALUE IS THE POINT. It used to swallow every error, so
        push() could answer True ("kept") for a row that was never written:
        a read-only profile, a locked/AV-held file, a full disk or a
        synced folder that refuses the rename left the queue empty on disk
        while the app promised "Nothing is lost; kept on this PC". The
        reports - the only channel that says something is broken - then
        vanished at the next launch with no line explaining why.

        A memory-only queue (`path` empty) and a test process are NOT
        failures: there is nothing to persist by design, so both answer
        True (the row is genuinely held, just not for the next run).
        """
        # NO PATH = MEMORY ONLY. The consent card builds a sample row
        # through push() so the preview cannot drift from the wire; with an
        # empty path the old code wrote a stray ".tmp" into the working
        # directory (and os.replace then failed silently).
        if not self.path:
            return True
        # A TEST PROCESS OWNS NOTHING ON DISK (see push): its rows may be
        # read, asserted and thrown away, but they must never reach the
        # user's real queue file.
        if _test_block() is not None:
            return True
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._rows, f)
            os.replace(tmp, self.path)   # atomic: a crash mid-write leaves
                                          # the previous file intact
            return True
        except Exception as exc:   # noqa: BLE001 - never break a log write
            # REMEMBER WHY, so the caller can tell the user instead of
            # claiming the row was kept. Never raises: a failing save must
            # not break logging.
            self.last_save_error = f"{type(exc).__name__}: {exc}"
            try:
                if self.path and os.path.exists(self.path + ".tmp"):
                    os.remove(self.path + ".tmp")
            except OSError:
                pass
            return False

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
        # The remaining columns are typed/token-shaped too: a hand-edited
        # row must not be able to poison a PostgREST batch or carry free text
        # into metadata the scrubber does not touch.
        for key, pat in (("app_version", _VERSION_RE),
                         ("install_id", _ID_RE),
                         ("exc", _EXC_RE)):
            val = row.get(key)
            if val is not None and (not isinstance(val, str)
                                    or not pat.match(val)):
                return False
        red = row.get("redactions")
        if red is not None and (isinstance(red, bool)
                                or not isinstance(red, int)
                                or red < 0 or red > 10_000_000):
            return False
        ctx = row.get("context")
        if ctx is not None:
            if not isinstance(ctx, str) or len(ctx) > 500:
                return False
            clean_ctx, _cn = diagscrub.scrub_message(ctx, self.salt)
            leftover_ctx = _SAFE_TOKEN_RE.sub("", clean_ctx)
            if "<" in leftover_ctx or ">" in leftover_ctx:
                return False
            clean_ctx = _clip_context(clean_ctx, 40)
            if clean_ctx != ctx:
                row["context"] = clean_ctx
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
            # identity; the label is the only free text. A structured UTC
            # offset is a clock label, not an identifier, and must survive.
            tag = when.rsplit(" ", 1)
            if len(tag) == 2 and not _UTC_OFFSET_RE.match(tag[1]) \
                    and diagscrub.scrub_message(tag[1], self.salt)[0] != tag[1]:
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
        if not clean:
            return False
        leftover = _SAFE_TOKEN_RE.sub("", clean)
        if "<" in leftover or ">" in leftover:
            return False
        if clean != msg:
            row["msg"] = clean
        return True

    # -- api -------------------------------------------------------------
    def push(self, level: str, msg: str, app_version: str,
             install_id: str, context: str = "") -> bool:
        """Scrub and enqueue ONE log line. Returns True when it was kept.

        A TEST PROCESS MUST NEVER FILL A REAL QUEUE. The battery installs
        the network guard (socket.connect refuses), and _send correctly
        refuses to post under it - but "refused to post" used to mean "the
        row stays queued", so every suite that exercised a network-failure
        path left its SYNTHETIC rows in the user's own
        diagnostics_queue.json. Measured on the maintainer's machine: 12 of
        29 pending reports were fabricated ("the test suite tried to reach
        ...", "...lf...:443 failed", "Direct unproxied internet probe
        failed"), and the next real app run would have uploaded all of them
        to the live table as if a user had hit those errors. A test process
        keeps its findings in memory only: the queue is not persisted, so
        nothing can survive the process.
        """
        rec = diagscrub.scrub_line(level, msg, self.salt)
        if not rec:
            return False
        row = self._wrap({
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
        })
        if context:
            # WHICH STRATEGY/MODE WAS ACTIVE is what makes a TimeoutError
            # reproducible. Callers pass bare product nouns ("random/manual,
            # doh on"), never a host or a user, and it is scrubbed anyway.
            _clean_ctx = diagscrub.scrub_message(str(context), self.salt)[0]
            _left_ctx = _SAFE_TOKEN_RE.sub("", _clean_ctx)
            if "<" in _left_ctx or ">" in _left_ctx:
                return False
            row["context"] = _clip_context(_clean_ctx, 40)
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
                    rid = getattr(_r, "rid", None) or self._next_rid()
                    self._rows[_i] = _QueueRow(_bump_repeat(_r), rid)
                    over = len(self._rows) - MAX_QUEUE
                    if over > 0:                 # bounded, as before
                        del self._rows[:over]
                    # A MERGE IS KEPT ONLY IF THE UPDATED FILE IS ON DISK:
                    # the count is meaningless if the next launch reads an
                    # older file (or none).
                    return self._save()
            self._rows.append(row)
            # BOUNDED: drop the oldest, never grow without limit
            if len(self._rows) > MAX_QUEUE:
                del self._rows[:len(self._rows) - MAX_QUEUE]
            saved = self._save()
            # THE ROW STAYS IN MEMORY EITHER WAY, so the running session
            # still tries to upload it; `False` only means "not on disk".
            return saved

    def snapshot(self) -> list[dict]:
        with self._lock:
            out: list[dict] = []
            for r in self._rows:
                if not isinstance(r, _QueueRow) or not getattr(r, "rid", None):
                    r = self._wrap(r)
                out.append(_QueueRow(dict(r), r.rid))
            return out

    def drop(self, rows) -> None:
        """Remove exactly the rows the server acknowledged."""
        with self._lock:
            ids = {getattr(r, "rid", None) for r in rows}
            ids.discard(None)
            plain = [dict(r) for r in rows if getattr(r, "rid", None) is None]
            keep: list[_QueueRow] = []
            for r in self._rows:
                rid = getattr(r, "rid", None)
                if rid is not None and rid in ids:
                    continue
                if plain:
                    # Fallback for callers passing plain dicts: remove ONE
                    # equal occurrence per acknowledged row, never every
                    # duplicate in the queue.
                    matched = False
                    for i, p in enumerate(plain):
                        if p == dict(r):
                            del plain[i]
                            matched = True
                            break
                    if matched:
                        continue
                keep.append(r)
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
                 key=_SUPABASE_KEY, table=_TABLE, mode="now", cfg=None):
        self.q = queue
        self.log = log
        # THE SETTINGS, SO THE SECURE-DNS FALLBACK CAN READ THEM. Without a
        # config the last-resort resolver call raised on a missing
        # cfg.doh_enabled and the retry silently gave up - the exact
        # "cannot send the report that reports I cannot send reports" case.
        # Optional: a sender built without one still works, it just cannot
        # use the DoH answer.
        self.cfg = cfg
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
        # Test seam: when tests replace the module's urlopen with a stub to
        # fake an outage, the proxy-free retry must go through the SAME
        # seam instead of opening a real socket. None means "open one",
        # and it returns (status, body) like an http.client exchange.
        self._open_direct: Callable[..., Any] | None = None
        self._stop = threading.Event()
        self._thread = None
        self._backoff = 0.0
        self.sent = 0
        self.failed = 0
        self.streak = 0          # consecutive failures, reset by a success
        self.told_unreachable = False   # a toast was already shown for this outage
        self.last_error = ""
        self._blocked = False
        self._expedite = False
        self._wake = threading.Event()

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="hookip-diag", daemon=True)
        self._thread.start()

    def running(self) -> bool:
        """True while the drain thread is alive. The controller uses this
        to avoid promising delivery from a sender whose thread died."""
        t = self._thread
        return bool(t is not None and t.is_alive())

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
        self._expedite = True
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
                # the queue, say so, and after a cooldown try again. Ordinary
                # wake() calls (a new log line) must NOT cancel the cooldown:
                # only its deadline or an explicit expedite() does.
                deadline = time.monotonic() + _BLOCKED_RETRY
                while not self._stop.is_set() and time.monotonic() < deadline:
                    if self._expedite:
                        break
                    self._wake.wait(min(0.25, max(0.0, deadline - time.monotonic())))
                    self._wake.clear()
                self._expedite = False
                if self._stop.is_set():
                    break
                if time.monotonic() >= deadline:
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
            #
            # THE CEILING IS 5 MINUTES, NOT AN HOUR. An offline or
            # captive-portal failure clears the moment the network is back,
            # and a report about a failure is worth little an hour later.
            # Combined with the per-link retry below, this is what made
            # "could not send reports while Ethernet and Wi-Fi are both on"
            # last so long: one transient route pick during the handover
            # cost a full hour of not trying.
            self._backoff = min(300.0, max(30.0, self._backoff * 2 or 60.0))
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

    def _target_is_local(self) -> bool:
        """Is the FAILING attempt aimed at this machine's own proxy?

        Only then may a bare `TimeoutError("timed out")` be called a local
        problem. Windows gives no address in that exception (measured), so
        guessing from the message alone would mislabel a real remote
        timeout - and the UI would tell the user to restart HookIP over
        what is actually a filtered network.
        """
        try:
            from .winproxy import read_current
            cur = read_current() or {}
            srv = str(cur.get("ProxyServer") or "").lower()
            return any(h in srv for h in ("127.0.0.1", "localhost",
                                          "::1", "0.0.0.0"))
        except Exception:      # noqa: BLE001 - a hint must never raise
            return False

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
        _opener = _open_call()
        if test_guard and _opener is _real_open:
            # NOT A FAILURE: a test process simply has no network on
            # purpose. Reporting it as a failure made every suite that
            # touches the uploader log "could not send" and (before the
            # push()/save guard) queue a synthetic row for the next real
            # run to upload.
            return True, ""
        # POSTGREST REFUSES A MIXED BATCH: "All object keys must match"
        # (PGRST102, HTTP 400). PostgREST builds ONE `insert into ... values
        # (...)` for the whole array, so every row must carry the SAME
        # columns. Rows queued by an older build (or merged "repeats" by a
        # newer one) differ by that one key - and the result was the field
        # report: 11 perfectly good rows, an HTTP 400 that the caller cannot
        # act on, and the user told "could not send" forever while the
        # network was fine. Measured against the real table: 2 rows without
        # `repeats` -> 201, 2 rows with it -> 201, ONE OF EACH -> 400
        # PGRST102 (the shipped state), all-equal -> 201.
        #
        # `repeats` carries a table default of 1, so an explicit 1 is the
        # exact semantics of the absent key: filling it in changes no
        # meaning and makes the batch uniform.
        rows = _uniform_rows(rows)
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
            with _opener(req, timeout=20) as resp:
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
            # PGRST102 STILL MEANS "ONE BATCH, TWO SHAPES". `_uniform_rows`
            # fills in the keys whose default is known; if a FUTURE key is
            # added to only some rows, one whole batch would still fail and
            # every report would sit on the disk forever. Send the shapes
            # separately instead: the rows go out, only the batching
            # changes.
            if exc.code == 400 and "PGRST102" in txt:
                batches = _split_by_shape(rows)
                if len(batches) > 1:
                    all_ok = True
                    last_why = why
                    for group in batches:
                        ok, w = self._post_group(group, _t0, _opener)
                        if not ok:
                            all_ok = False
                            last_why = w
                    self._log_send(all_ok, rows, "" if all_ok else last_why,
                                   (_time.monotonic() - _t0) * 1000)
                    # log may be None (a headless sender) - every other
                    # logging path here goes through _log_send, which
                    # checks; this one did not.
                    if all_ok and self.log is not None:
                        self.log.debug(
                            "Error reports sent in "
                            f"{len(batches)} batches: the queue held "
                            "rows with different columns (PostgREST "
                            "refuses a mixed insert). Nothing was lost.")
                    return all_ok, ("" if all_ok else last_why)
            self._log_send(False, rows, why, (_time.monotonic() - _t0) * 1000)
            return False, why
        except Exception as exc:   # noqa: BLE001 - offline is normal
            # A CONNECTION TO THIS MACHINE'S OWN PROXY IS NOT "THE NETWORK".
            # Windows raises a bare `TimeoutError("timed out")` for a port
            # that no longer listens, with no address to read - so the hint
            # has to come from here, which knows the system proxy in use.
            why = f"{type(exc).__name__}: {exc}"
            _local = self._target_is_local()
            # A DEAD OR STALE LOCAL PROXY IS NOT "NO INTERNET". urllib
            # follows the Windows system proxy, and while HookIP runs that
            # proxy IS HookIP: if the listener was stopped, the port was
            # taken, the restore failed, or a stale registry value points at
            # a session that no longer exists, the POST dies with WinError
            # 10061 on a PERFECT Ethernet/Wi-Fi connection - and the user was
            # told "This PC has no working connection right now" (the
            # maintainer's own screenshot). Try ONCE more with no proxy at
            # all: reporting must work whenever the machine has internet,
            # running proxy or not.
            direct = self._send_direct(req, rows, _t0)
            if direct is not None:
                # THE DIRECT ATTEMPT OWNS THE ANSWER. When it ran, ITS
                # reason is the honest one: the first error usually just
                # says "the local proxy refused" (a stopped HookIP
                # listener), while the retry actually tests the internet
                # path the user cares about. Returning (False, direct)
                # unchanged is what let a classified firewall reason reach
                # failure_text() at all.
                return direct
            # THE RETRY ITSELF COULD NOT RUN (cancelled or short-circuited).
            # The first failure is then all there is - classify it, and say
            # so when it was our own listener, instead of handing the user a
            # raw "URLError: <urlopen error ...>".
            try:
                from .reach import classify, stage_of
                _k, _s, _a = classify(exc, stage=stage_of(exc),
                                      host_is_local=_local)
                why = f"{_k}: {_s}" + (f" — {_a}" if _a else "")
            except Exception:      # noqa: BLE001
                pass
            self._log_send(False, rows, why, (_time.monotonic() - _t0) * 1000)
            return False, why

    def _post_group(self, rows, t0, opener):
        """_post_rows with the SAME transport as the failed attempt.

        The rescue used to call _post_rows(), which re-resolved the opener
        and went back through the system proxy. So a batch that failed
        because the proxy is dead was retried ON that dead proxy, once per
        shape group, and the attempt that finally worked (the direct path)
        was used only after the rescue had already re-failed in the
        business path. On a corporate machine behind a broken local proxy
        - the one case this whole rescue is for - every split batch failed
        twice. When the first attempt was the DIRECT opener, the rescue now
        also bypasses the proxy and explains a failure with the same
        classification the normal path uses."""
        try:
            if opener is _open_call():
                return self._post_rows_via(rows, t0, opener)
        except Exception:      # noqa: BLE001 - fall through to the retry
            pass
        # A DIRECT opener: the retry path already does proxy-free HTTP with
        # the same HTTPS context in _send_direct, so reuse it instead of
        # hand-rolling a second one.
        try:
            import urllib.request
            body = json.dumps(_uniform_rows(rows)).encode()
            req = urllib.request.Request(
                f"{self.url}/rest/v1/{self.table}", data=body, method="POST",
                headers={"apikey": self.key,
                         "Authorization": "Bearer " + self.key,
                         "Content-Type": "application/json",
                         "Prefer": "return=minimal"})
            got = self._send_direct(req, rows, t0)
            if got is not None:
                return got
        except Exception as exc:   # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"
        return self._post_rows_via(rows, t0, opener)

    def _post_rows_via(self, rows, t0, opener):
        """_post_rows with the opener given, so the direct retry can reuse
        it. THE DIRECT PATH USED TO SKIP THIS ENTIRELY (no proxy, journal
        claim, classification), so the SAME failure was explained one way
        normally and another way right after a split batch."""
        import urllib.error
        import urllib.request
        try:
            body = json.dumps(_uniform_rows(rows)).encode()
            req = urllib.request.Request(
                f"{self.url}/rest/v1/{self.table}", data=body, method="POST",
                headers={"apikey": self.key,
                         "Authorization": "Bearer " + self.key,
                         "Content-Type": "application/json",
                         "Prefer": "return=minimal"})
            with opener(req, timeout=20) as resp:
                if not (200 <= resp.status < 300):
                    return False, f"HTTP {resp.status}"
                return self._judge_body(resp)
        except urllib.error.HTTPError as exc:
            try:
                txt = exc.read().decode(errors="replace")[:200]
            except Exception:      # noqa: BLE001
                txt = ""
            return False, f"HTTP {exc.code} {txt}"
        except Exception as exc:   # noqa: BLE001
            why = f"{type(exc).__name__}: {exc}"
            try:
                from .reach import classify, stage_of
                _k, _s, _a = classify(exc, stage=stage_of(exc),
                                      host_is_local=self._target_is_local())
                why = f"{_k}: {_s}" + (f" — {_a}" if _a else "")
            except Exception:      # noqa: BLE001
                pass
            return False, why

    def _send_direct(self, req, rows, t0):
        """Retry the POST with NO proxy. Returns (ok, why) or None.

        Only used after the system-proxy attempt failed for a transport
        reason. The site is reached exactly as a browser with the proxy off
        would reach it, so this cannot sidestep a user's own firewall - it
        only skips the LOCAL proxy HookIP sits behind.

        `build_opener(ProxyHandler({}))` IS NOT ENOUGH: an EMPTY
        ProxyHandler falls back to the environment/registry lookup, so the
        retry took the same dead proxy and failed identically (measured).
        The connection is therefore opened here, directly, and HTTPS wrapped
        by hand - the same route the direct internet probe uses.
        """
        import http.client
        import ssl
        import time as _time
        import urllib.parse
        try:
            # THE SAME OVERRIDE POINT AS _send. A test that stubs the
            # uploader to be offline must not be bypassed by the retry
            # reaching the real server (measured: a suite that fakes
            # "Network is unreachable" got ok=True from this path and
            # failed its own assertion).
            open_direct = getattr(self, "_open_direct", None)
            parts = urllib.parse.urlsplit(req.full_url)
            host = parts.hostname or ""
            path = parts.path + (("?" + parts.query) if parts.query else "")
            ctx = ssl.create_default_context()
            if open_direct is None:
                # SECURE NAME RESOLUTION AS THE LAST STEP. On a network that
                # blocks or hijacks plain DNS the OS lookup fails and this
                # retry died with gaierror - so the user could not send the
                # report about being unable to send reports, while HookIP's
                # own DoH resolver had the address all along. Only used
                # when the OS lookup actually fails; the name still rides
                # in the Host header and SNI, so the server sees no change.
                connect_to = host
                try:
                    from .app import App
                    _ip = App._secure_ip_if_os_dns_fails(
                        host, getattr(self, "cfg", None), self.log)
                    if _ip:
                        connect_to = _ip
                except Exception:      # noqa: BLE001 - a fallback, never a gate
                    connect_to = host
                _hdrs = dict(req.header_items())
                if connect_to != host:
                    _hdrs.setdefault("Host", host)
                # Python's HTTPConnection host parser expects IPv6 literals
                # bracketed; keep the raw IP for the dial override below.
                ctor_host = (f"[{connect_to}]"
                             if ":" in connect_to
                             and not connect_to.startswith("[")
                             else connect_to)
                if parts.scheme == "https":
                    conn = http.client.HTTPSConnection(
                        ctor_host, parts.port or 443, timeout=20, context=ctx)
                else:
                    conn = http.client.HTTPConnection(
                        ctor_host, parts.port or 80, timeout=20)
                if connect_to != host:
                    conn.host = host     # SNI + cert check use the NAME
                    # http.client dials (conn.host, conn.port) in connect()
                    # AND derives TLS server_hostname from conn.host. Keep
                    # conn.host = NAME for SNI/Host, but override the socket
                    # dial so the TCP connect goes to the DoH-resolved IP
                    # instead of re-resolving the blocked OS name.
                    dial = getattr(conn, "_create_connection", None)
                    if callable(dial):
                        def _dial_addr(_addr, _timeout=None,
                                       _source_address=None, _dial=dial,
                                       _ip=connect_to,
                                       _port=parts.port or (443 if parts.scheme == "https" else 80)):
                            return _dial((_ip, _port), _timeout,
                                         _source_address)
                        setattr(conn, "_create_connection", _dial_addr)
                try:
                    conn.request("POST", path, body=req.data, headers=_hdrs)
                    resp = conn.getresponse()
                    status = resp.status
                    raw = resp.read()
                finally:
                    try:
                        conn.close()
                    except Exception:      # noqa: BLE001
                        pass
            else:
                status, raw = open_direct(req)
            if not (200 <= status < 300):
                return False, f"HTTP {status}"
            ok, why = self._judge_raw(raw)
            self._log_send(ok, rows, why, (_time.monotonic() - t0) * 1000)
            return ok, why
        except Exception as exc:   # noqa: BLE001 - genuinely offline
            # KEEP THE REASON. This used to `except Exception: return None`
            # with the exception thrown away, so when the direct retry was
            # the ONLY attempt the caller had nothing to report and the user
            # saw the generic "Could not send the reports." - the exact
            # "we know nothing what causes it" report. The classified cause
            # is returned as the detail so failure_text() can explain it.
            try:
                from .reach import classify, stage_of
                _k, _s, _a = classify(exc, stage=stage_of(exc),
                                      host_is_local=self._target_is_local())
                detail = f"{_k}: {_s}" + (f" — {_a}" if _a else "")
            except Exception:      # noqa: BLE001 - a diagnosis must not raise
                detail = f"{type(exc).__name__}: {exc}"
            # A LOCAL BLOCK OVERRIDES THE SOCKET SYMPTOM. If Windows
            # Firewall holds an outbound BLOCK rule for this exe, or the
            # network is a sign-in page with the radio off, then "timed
            # out" is only the symptom - and the user cannot fix a symptom.
            # Users said HookIP never detected exactly this.
            try:
                from .app import App
                _local = App._local_block_note()
                if _local:
                    detail = (f"{_local.get('kind') or 'blocked'}: "
                              f"{_local.get('why') or ''}"
                              + (f" — {_local.get('action')}" if
                                 _local.get("action") else ""))
            except Exception:      # noqa: BLE001 - never mask the real error
                pass
            self._log_send(False, rows, detail,
                           (_time.monotonic() - t0) * 1000)
            return False, detail

    @staticmethod
    def _judge_raw(raw):
        """_judge_body for a body already read (the direct path)."""

        class _R:
            def __init__(self, b):
                self._b = b

            def read(self):
                return self._b

        return DiagSender._judge_body(_R(raw))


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


def _uniform_rows(rows):
    """Give every row in one POST the SAME keys (PostgREST requires it).

    PostgREST turns a JSON array into ONE multi-row `insert`, so a mixed
    batch is refused with PGRST102 "All object keys must match" and NOTHING
    is stored. Rows differ in practice because a queue survives upgrades
    (a build that wrote `repeats` next to one that did not) and because
    `repeats` is only added once a line repeats.

    The union of the keys is used for every row. A key that is absent from
    a row is filled with the column's own default rather than a guess, so
    the stored meaning is exactly what "absent" meant:
      repeats  -> 1   (the table's `not null default 1`)
    Any OTHER key that only some rows carry cannot be guessed safely, so
    when that happens the batch is SPLIT by shape instead (see
    `_split_by_shape`) - correctness first, one extra request second.
    Returns the rows it was given when they already agree.
    """
    if not rows:
        return rows
    try:
        keysets = {frozenset(r) for r in rows if isinstance(r, dict)}
    except TypeError:
        return rows
    if len(keysets) <= 1:
        return rows
    # only a key we KNOW the default of may be filled in
    known = {"repeats": 1}
    out = []
    for r in rows:
        if not isinstance(r, dict):
            out.append(r)
            continue
        r = dict(r)
        for k in set().union(*keysets):
            if k not in r and k in known:
                r[k] = known[k]
        out.append(r)
    return out


def _split_by_shape(rows):
    """Group rows by their exact key set (PostgREST needs uniform batches).

    Order is preserved inside each group so the newest rows still go first
    within their shape; the groups themselves are sent in the order their
    first row appeared, so the newest batch is attempted first.
    """
    groups: dict = {}
    for r in rows:
        k = tuple(sorted(r)) if isinstance(r, dict) else ("",)
        groups.setdefault(k, []).append(r)
    return list(groups.values())


def _is_blocking_py(detail: str) -> bool:
    """'Stop trying this session' versus transient?

    A SUBSRING TEST ON "403" IS NOT AN HTTP STATUS. `d = detail.lower()` and
    `"403" in d` also matches a WinError, a port number, a byte count or a
    timestamp that happens to contain those digits - and a single such
    false match muted reporting for the WHOLE session, which is how a user
    with a working connection kept seeing "could not send". The status is
    now read where it actually is (the `HTTP <code>` prefix `_send` writes).

    An upstream proxy's 407 or a transient 401/403 is NOT proof that the key
    is wrong, so it must not latch the session either: the rows stay queued
    and the normal backoff retries them.
    """
    d = detail.strip().lower()
    if d.startswith("http "):
        try:
            code = int(d[5:8])
        except ValueError:
            code = 0
        # 401/403 = the key was refused; 404 = no table. Those are config
        # faults the retry cannot fix.
        if code in (401, 403, 404):
            return True
        # 400 (a bad row), 407 (proxy auth), 409, 429 (rate limit) and 5xx
        # are transient or per-row: keep the rows and keep trying.
        return False
    if "permission denied" in d or "42p01" in d or "pgrst205" in d:
        return True
    return False


def _is_blocking(detail: str) -> bool:
    if isinstance(detail, str) and detail.isascii():
        got = _stage3_call("diag_is_blocking", detail)
        if got is not None:
            return got
    return _is_blocking_py(detail)
