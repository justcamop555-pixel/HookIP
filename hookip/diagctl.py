"""The bridge between HookIP's log stream and the opt-in uploader.

Kept out of app.py so the consent rule has exactly ONE implementation: the
UI only calls grant()/decline()/clear() and renders status(), and cannot
accidentally start sending by flipping an unrelated variable.

NOTHING is sent until consent == "granted". While it is unset or declined
this object holds no queue and opens no file, so a user who said no has no
diagnostic artifacts on disk at all.
"""
from __future__ import annotations

import os
import sys
import time

from . import diagscrub, diagupload

# How long an identical WARN/ERROR is suppressed after it was queued. The
# same failure repeats on every query, and a resolver outage used to fill
# the server with hundreds of copies of one sentence.
#
# FIVE MINUTES ONLY HELD FOR A FIVE-MINUTE OUTAGE. An hour offline re-sent the
# same sentences twelve times (measured on the live table: ids 1..329 for 85
# live rows at the moment it was checked). A repeat is now suppressed for an
# HOUR, and the queue itself merges repeats per outage, so the server sees one
# row that carries the count.
_DEDUPE_WINDOW = 3600.0     # 1 hour

# A hard ceiling per session. Consent is given once and kept forever, so a
# machine with a permanently broken config could otherwise upload on every
# launch until the free plan's storage was gone. 60 DISTINCT failures in one
# run of the app is already far past "a bug report"; past it the app stops
# uploading, keeps logging locally, and says so in Settings.
_MAX_UPLOADS_PER_SESSION = 60

# A toast is raised only after this many consecutive failed attempts, so a
# dropped connection that the next retry fixes cannot nag the user.
_UNREACH_TOAST_AFTER = 3

# AN EXPLICIT ATTEMPT NEEDS NO STREAK. The rule above exists to keep the
# BACKGROUND uploader quiet, and it is right there: a blip the next retry
# fixes is not news. It is wrong for a button press, where the user said
# "send this now" and is owed an answer: with the network gone before the
# upload, the first two presses produced NO toast - the app only logged
# "Could not send" and waited for a poll that may never come.


def _immediate(detail: str) -> bool:
    """Is a failure worth announcing on the FIRST attempt?"""
    # A REFUSAL is a configuration problem that no retry will fix, so it
    # is news at once. A timeout may be a two-second dropout: let the
    # background path count it.
    from .diagupload import _is_blocking
    return _is_blocking(str(detail or ""))

APP_VERSION_FALLBACK = "0.0.0"


def app_version() -> str:
    """The build a record should be grouped under: "1.3.0.0", not "1.3".

    __version__ is the marketing string ("1.3"); the PE FileVersion is what
    a bug report actually needs to tell two builds apart. When frozen we
    read the PE resource; from source we fall back to __version__, since
    there is no file version to read. Duplicated (rather than imported from
    app.py) to keep this module importable without the whole app.
    """
    exe = getattr(sys, "executable", "")
    if getattr(sys, "frozen", False) and exe:
        ver = _pe_file_version(exe)
        if ver:
            return ver
    try:
        from . import __version__
        v = str(__version__).strip()
    except Exception:      # noqa: BLE001 - version is cosmetic here
        v = APP_VERSION_FALLBACK
    # diagnostics group on one string: "/" and whitespace never belong
    return v.replace("/", ".").replace(" ", "") or APP_VERSION_FALLBACK


def _pe_file_version(path: str) -> str:
    """PE FileVersion as x.y.z.w, or "" when it cannot be read."""
    try:
        import ctypes
        import struct
        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(str(path), None)
        if not size:
            return ""
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return ""
        ptr = ctypes.c_void_p()
        ln = ctypes.c_uint()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr),
                                  ctypes.byref(ln)):
            return ""
        if not ptr.value:
            return ""
        raw = ctypes.string_at(ptr, min(int(ln.value), 64))
        if len(raw) < 16:
            return ""
        if struct.unpack_from("<I", raw, 0)[0] != 0xFEEF04BD:
            return ""
        ms, ls = struct.unpack_from("<II", raw, 8)
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    except Exception:      # noqa: BLE001 - best effort by design
        return ""


class DiagController:
    """Owns the queue and the sender for one app session."""

    def __init__(self, cfg, log_dir: str, log=None):
        self.cfg = cfg
        self.log = log
        self.log_dir = log_dir
        self.queue = None
        self.sender = None
        self._salt = _load_salt(log_dir)
        # the ids already queued this session: the same failure (a resolver
        # down, a firewalled socket) logged once per query used to fill the
        # server with hundreds of identical rows
        self._seen: dict[str, float] = {}
        self.enabled_errors = 0
        # HOW MANY DISTINCT FAILURES THIS RUN HAS QUEUED. Consent is given
        # once and kept, so without a ceiling a machine with a broken config
        # uploads on every launch forever. Counted per session, not stored:
        # a restart is a fresh, fair chance to report.
        self.uploaded_this_session = 0
        self.capped = False
        # WHY THE LAST OPEN/START FAILED ("" = fine) and whether the user
        # was already told. A failed fallback must not drop failures in
        # silence: the row can still be queued when the queue exists, and
        # the log gets ONE readable line either way.
        self._open_error = ""
        self._open_warned = False

    @staticmethod
    def _sender_running(s) -> bool:
        """Is `s` a live sender? A missing probe counts as live for
        duck-typed test doubles; a raising probe is treated as dead."""
        if s is None:
            return False
        try:
            return bool(getattr(s, "running", lambda: True)())
        except Exception:      # noqa: BLE001
            return False

    # -- state -----------------------------------------------------------
    def state(self) -> str:
        return diagupload.consent_state(self.cfg)

    def queued(self) -> int:
        return len(self.queue) if self.queue is not None else 0

    def status(self) -> dict:
        """Everything the Diagnostics tab may show, and nothing more."""
        send = self.sender
        # A FAILING SENDER IS INVISIBLE OTHERWISE: status() is polled by the
        # Settings row and the Diagnostics tab, so this is the one place
        # that reliably runs while the app is open. It must run for EVERY
        # failure, not only for `blocked()`: a timeout is exactly what a
        # firewall produces, and it is never "blocked", so the announcement
        # was unreachable and the user saw nothing.
        if send is not None and (send.blocked()
                                  or int(getattr(send, "streak", 0)) > 0):
            self._tell_blocked()
        return {
            "state": self.state(),
            "queued": self.queued(),
            "sent": send.sent if send else 0,
            "failed": send.failed if send else 0,
            "blocked": bool(send.blocked()) if send else False,
            "last_error": send.last_error if send else "",
            "mode": self.autosend(),
            # active: is anything able to send right now? The Settings row
            # must not promise delivery when no sender exists OR its thread
            # failed to start (a non-None sender that is not running used to
            # read as active and the row promised "sending shortly").
            "active": self._sender_running(send),
            # capped: this run hit the per-session ceiling. Shown in
            # Settings so "why did nothing arrive" has an answer.
            "capped": self.capped,
            "cap": _MAX_UPLOADS_PER_SESSION,
        }

    # -- consent ---------------------------------------------------------
    def grant(self) -> None:
        """The user said yes. Idempotent."""
        self.cfg.diag_consent = True
        self.cfg.diag_consent_asked = True
        self._save()
        self._open()

    def decline(self) -> None:
        """The user said no. Remembered; we never ask again."""
        self.cfg.diag_consent = False
        self.cfg.diag_consent_asked = True
        self._save()
        self.close()
        if self.queue is not None:
            self.queue.clear()
        self.queue = None

    def clear(self) -> int:
        """Delete-my-data: drop everything queued."""
        n = self.queue.clear() if self.queue is not None else 0
        return n

    def preview(self, limit: int = 5) -> list[dict]:
        """Exactly what would be sent, for the consent card and Settings."""
        return self.queue.snapshot()[:limit] if self.queue is not None else []

    # -- lifecycle -------------------------------------------------------
    def start(self) -> None:
        """Called at app launch: open the queue and sender if consent exists."""
        if self.state() == "granted":
            self._open()

    def ensure_open(self) -> bool:
        """Make sure the queue/sender exist whenever consent is granted.

        `start()` runs once, at launch. With "Remember settings" off, the
        consent is not persisted, so the app is constructed with the
        DEFAULT config (state "unset"), start() skips _open(), and the user
        then answers the card YES - which called grant() -> _open(). That
        path worked, but any other way into a granted state (an older
        settings file, the row's toggle after a failed open) left
        state=="granted" with self.sender is None: the row said "On",
        on_log() silently dropped every line, and nothing was ever sent.
        Returns True when a sender is available.
        """
        if self.state() != "granted":
            return False
        if self.queue is None or self.sender is None:
            try:
                self._open()
            except Exception as exc:   # noqa: BLE001 - a broken queue must
                self._open_error = f"{type(exc).__name__}: {exc}"
                return False           # not take the log hook down with it
        if self.sender is not None and not self._sender_running(self.sender):
            try:
                self.sender.start()
            except Exception as exc:   # noqa: BLE001
                self._open_error = f"{type(exc).__name__}: {exc}"
                return False
        if not self._sender_running(self.sender):
            if not self._open_error:
                self._open_error = "the uploader is not running"
            return False
        self._open_error = ""
        return True

    def stop(self) -> None:
        self.close()

    def close(self) -> None:
        if self.sender is not None:
            try:
                self.sender.stop()
            except Exception:      # noqa: BLE001
                pass
            self.sender = None

    # -- the log hook ----------------------------------------------------
    def on_log(self, level: str, _ts, message: str) -> None:
        """Subscribe() callback. Must be cheap and must never raise.

        Only WARN/ERROR are ever considered; the scrubber then decides
        whether the line is safe to keep. This runs on whatever thread
        logged, so it does no I/O beyond the queue's atomic write.
        Grants may arrive late (the consent card, or the row's toggle), so
        this must be able to open the sender on demand instead of dropping
        the line whenever start() happened to run before the answer.
        """
        if self.state() != "granted":
            return
        if (self.queue is None or self.sender is None
                or not self._sender_running(self.sender)):
            opened = self.ensure_open()
            if not opened:
                # NEVER RETURN BEFORE QUEUEING WHEN THE QUEUE EXISTS: the old
                # early return threw away the failure even though keeping it
                # on disk was still possible. With no queue at all the row
                # cannot be saved, so count it and say so once.
                self._warn_open_failed()
                if self.queue is None:
                    self.enabled_errors += 1
                    return
        # RETURN EARLY: a message this controller produced ABOUT ITSELF
        # ("Sending 28 waiting error report(s) now…", "Still trying to send…")
        # must never become a report. It used to be queued like any other
        # WARN, so a blocked upload fed itself: the button was pressed once
        # and produced four "Sending…" lines in one second, then a warning
        # every second for two minutes - each of them a new row to send.
        if diagupload.is_self_report(str(message or "")):
            return
        try:
            lvl = str(level or "").lower()
            if lvl not in ("warn", "error"):
                return
            # ONE REPORT PER DISTINCT FAILURE PER WINDOW. A resolver that is
            # down or a socket the firewall refuses logs the SAME sentence
            # for every query - measured on a live install: 145 rows, of
            # which ~110 were four identical "DoH failed ... WinError 10013"
            # lines repeated over and over. Repeats are counted, not queued.
            key = f"{lvl}\x00{diagscrub.scrub_message(str(message), self._salt)[0][:160]}"
            now = time.monotonic()
            last = self._seen.get(key)
            if last is not None and now - last < _DEDUPE_WINDOW:
                self.enabled_errors += 1        # counted, still not resent
                return
            self._seen[key] = now
            if len(self._seen) > 512:            # bounded: a long session
                cutoff = now - _DEDUPE_WINDOW     # must not leak memory
                for k in [k for k, v in self._seen.items() if v < cutoff]:
                    self._seen.pop(k, None)
            q = self.queue
            if q is None:                        # narrowed for the checker
                return
            # THE CEILING. Checked BEFORE the queue so this run can never
            # grow past its budget, and counted only for rows the queue
            # actually kept (a merged repeat is not a new upload).
            if self.uploaded_this_session >= _MAX_UPLOADS_PER_SESSION:
                self.enabled_errors += 1
                if not self.capped:
                    self.capped = True
                    # `log` is legitimately optional (a headless controller
                    # has none), so narrow it instead of hoping.
                    _log = self.log
                    try:
                        if _log is not None:
                            _log.warn(
                                f"Error reporting: {_MAX_UPLOADS_PER_SESSION} "
                                "distinct failures this session — further "
                                "ones are kept in the activity log only. "
                                "Restart HookIP to report again.")
                    except Exception:      # noqa: BLE001
                        pass
                return
            _before = len(q)
            kept = q.push(lvl, message, app_version(),
                          diagupload.install_id(self.cfg), self._context())
            if len(q) > _before:                 # a NEW row, not a merge
                self.uploaded_this_session += 1
            # A REPORT THAT IS NOT ON DISK IS LOST AT THE NEXT LAUNCH, and
            # every toast in this module promises "nothing is lost". The
            # row still lives in memory for this session, so this is a
            # warning, not a failure - but the user must hear it while
            # there is still time to act (free space, unlock the file,
            # leave a synced folder). ONCE PER SESSION: a failing disk
            # would otherwise log a line per error.
            if kept is False and not getattr(self, "_queue_save_warned", False):
                self._queue_save_warned = True
                _log = self.log          # optional: a headless controller
                try:
                    if _log is not None:
                        _log.warn("Error reports could not be written to "
                                  "this PC's queue ("
                                  + (getattr(q, "last_save_error", "")
                                     or "unknown error")
                                  + "). This session still holds them, but "
                                  "they will not survive a restart.")
                except Exception:      # noqa: BLE001
                    pass
            # TELL THE SENDER THERE IS WORK. Without this the 60 s idle wait
            # in DiagSender._run() had to expire first, so a report sat on
            # disk for up to a minute after the error it describes - and
            # wake() was never called from anywhere (dead code). It only
            # sets an Event, so it is still cheap enough for the log path.
            sender = self.sender
            if sender is not None:
                sender.wake()
        except Exception:      # noqa: BLE001 - logging must never break
            self.enabled_errors += 1

    def _warn_open_failed(self) -> None:
        """Say ONCE why error reports cannot start sending right now.

        Starts with the self-report prefix so the warning cannot itself be
        queued as a bug report.
        """
        if self._open_warned:
            return
        self._open_warned = True
        _log = self.log
        if _log is None:
            return
        try:
            if self.queue is None:
                _log.warn(
                    "Error reporting could not open its report queue ("
                    + (self._open_error or "unknown error")
                    + "); failures stay in the activity log only.")
            else:
                _log.warn(
                    "Error reporting could not start the uploader ("
                    + (self._open_error or "unknown error")
                    + "); failures are still kept on this PC, and restarting "
                    "HookIP retries sending them.")
        except Exception:      # noqa: BLE001 - logging must never raise
            pass

    # -- internals -------------------------------------------------------
    def request_send(self) -> int:
        """Ask the uploader to try NOW. Returns how many rows wait.

        A FAILING SENDER SLEEPS. After one failed attempt the retry wait
        doubles (60 s, 120 s, ...), and pressing "Send now" again never
        shortened it - the app's own button could not do what it says.
        Clearing the marker makes the next wait a normal one; the
        explicit attempt itself is counted by note_attempt().
        """
        s = self.sender
        if s is None or not self._sender_running(s):
            if self.state() == "granted":
                self.ensure_open()
            s = self.sender
        if s is None or not self._sender_running(s):
            return self.queued()
        try:
            s.expedite()
        except AttributeError:
            pass
        try:
            s.wake()
        except Exception:      # noqa: BLE001
            pass
        return self.queued()

    def note_attempt(self, ok: bool, detail: str = "") -> bool:
        """Count an EXPLICIT attempt and announce it if it failed.

        The sender counts its own background attempts; a press must be
        counted here or it would be invisible to the announcement rule
        above (three failures), which is exactly how the first press
        stayed silent.
        """
        s = self.sender
        if s is None:
            return False
        try:
            if ok:
                s.failed = 0
                s.streak = 0
                s.told_unreachable = False
                s.last_error = ""
                return False
            s.failed = int(getattr(s, "failed", 0)) + 1
            s.streak = int(getattr(s, "streak", 0)) + 1
            s.last_error = detail or getattr(s, "last_error", "")
            # A WAKE LEFT SET IS A STALE "TRY NOW". The background loop
            # clears it before each attempt, but nothing else does, so a
            # pressed button would leave it set and shorten an unrelated
            # sleep later in the session - the "a press frees rows that
            # were not asked for" kind of surprise.
            try:
                s._wake.clear()
            except AttributeError:
                pass
            return self._tell_blocked(explicit=True)
        except Exception:      # noqa: BLE001 - must never break a send
            return False

    def announce_outage(self) -> bool:
        """Raise the "cannot send" toast NOW. True when it was raised.

        THE HALF THAT WAS MISSING. The announcement used to live only
        inside status(), a poll the Settings row and the Diagnostics tab
        happen to run - so the one moment a user is certainly watching
        (pressing "Send now") was the one moment nothing was said: the
        app logged "Could not send: ..." and waited for a poll that may
        not come for minutes, or never. Measured before the fix: one
        explicit send on a dead network raised ZERO toasts, and so did
        the second press; only the automatically retried path spoke,
        after three consecutive failures.
        """
        try:
            return bool(self._tell_blocked())
        except Exception:      # noqa: BLE001 - a toast never breaks a send
            return False

    def _tell_blocked(self, explicit: bool = False) -> bool:
        """Tell the user when reports are NOT getting through.

        TWO failures matter and only one used to be announced:

          * REFUSED - the server answered 401/403/404. `blocked()`.
          * UNREACHABLE - a timeout, a refused socket, no DNS. The report
            the user is looking at says "Still trying to send - the
            reporting server has not answered" and NO toast was ever
            raised for it, because `blocked()` is False for a timeout. The
            user asked for exactly this: "notification didn't send failed
            message that it couldn't reach server".

        Once per cause per session, and never for a transient failure the
        next retry fixes: it waits for _UNREACH_TOAST_AFTER failures.
        """
        s = self.sender
        if s is None:
            return False
        blocked = bool(s.blocked())
        if not blocked:
            # THREE failures keep the BACKGROUND path quiet through a
            # blip. An explicit press is already an explicit request: the
            # user said "try now" and is owed the outcome of THAT try, so
            # it is announced on its first failure. A refusal is a
            # configuration problem either way and is never a blip.
            _need = (1 if explicit
                     or _immediate(str(s.last_error or ""))
                     else _UNREACH_TOAST_AFTER)
            if int(getattr(s, "streak", 0)) < _need:
                return False
        # A REFUSAL is remembered ACROSS SESSIONS (it is a configuration
        # problem, not a network blip). An unreachable server is not: it is
        # its own state for the life of the sender, and a success clears it.
        # The two are kept apart so the notify() cooldown key (title, body)
        # cannot swallow one behind the other.
        told = (bool(self.cfg.diag_told_blocked) if blocked
                else bool(getattr(s, "told_unreachable", False)))
        if told:
            return False
        detail = str(s.last_error or "")
        # NEVER put the server's own text in a toast: it can echo the key
        if blocked:
            title = "HookIP — error reports cannot be sent"
            body = ("The reporting server refused HookIP, so new error "
                    "reports stay on this PC instead. Nothing is lost. "
                    "Turn error reports off in Settings to stop retrying.")
        else:
            title = "HookIP — cannot reach the reporting server"
            # THE REASON MUST NOT REPEAT THE NEXT SENTENCE. It used to
            # render as "Could not send the reports. Reports stay on this
            # PC and are retried automatically. Reports stay on this PC
            # and are retried automatically — nothing is lost."
            reason = self._unreachable_reason(detail)
            # DROP ONLY THE REPEATED PART. Cutting everything from the
            # promise onwards also deleted the CAUSE ("This PC has no
            # working connection right now") and left a toast that said
            # nothing useful.
            _cut = reason.lower().find("reports stay on this pc")
            if _cut >= 0:
                reason = reason[:_cut].strip()
            body = (((reason + " ") if reason else "")
                    + "Reports stay on this PC and are retried "
                    "automatically — nothing is lost.")
        try:
            from . import notify
            notify.notify(title, body, silent=True, expiration_min=30)
        except Exception:      # noqa: BLE001 - a toast must never break
            return False
        try:
            if blocked:
                self.cfg.diag_told_blocked = True
                save = getattr(self.cfg, "save", None)
                if callable(save):
                    save()
            else:
                # on the SENDER, so a success clears it with the streak
                s.told_unreachable = True
        except Exception:      # noqa: BLE001
            pass
        self._last_blocked_detail = detail[:120]
        return True

    @staticmethod
    def _unreachable_reason(detail: str) -> str:
        """Name the CAUSE in words a user can act on."""
        from .diagui import failure_text
        why = failure_text({"last_error": detail})
        return why or "The reporting server did not answer."

    def _context(self) -> str:
        """Bare product nouns: what was active when the line was logged.

        WITHOUT THIS a report says "TimeoutError on :443" and nothing can be
        reproduced - the strategy and mode decide almost everything about
        how HookIP behaves. Deliberately NEVER includes a host, an IP, a
        password or a user: only words from a fixed vocabulary that the app
        itself uses. Best-effort, because a logger must never break the app.
        """
        try:
            c = self.cfg
            bits = [str(getattr(c, "strategy", "") or "?")]
            bits.append(str(getattr(c, "proxy_mode", "") or "?"))
            # THE SETTING IS `doh_enabled` (Config.DEFAULTS + doh.py). The
            # old attribute `doh` does not exist on Config, so getattr's
            # False default labelled EVERY uploaded report "doh off" —
            # including rows whose own message said "DoH failed" /
            # "Secure DNS (DoH) unreachable". A duck-typed test config may
            # still use `doh`, so fall back to it only when doh_enabled is
            # absent.
            _doh = getattr(c, "doh_enabled", None)
            if _doh is None:
                _doh = getattr(c, "doh", False)
            bits.append("doh on" if _doh else "doh off")
            return ",".join(b for b in bits if b)[:40]
        except Exception:      # noqa: BLE001
            return ""

    def _open(self) -> None:
        if self.queue is None:
            self.queue = diagupload.DiagQueue(
                os.path.join(self.log_dir, "diagnostics_queue.json"),
                salt=self._salt, log=self.log)
        if self.sender is None:
            sender = diagupload.DiagSender(
                self.queue, log=self.log, mode=self.autosend(),
                cfg=getattr(self, "cfg", None))
            self.sender = sender
            try:
                sender.start()
            except Exception:
                # a half-started sender is NOT a live sender: keep it from
                # reading as active and make the next attempt build a fresh
                # one instead of being skipped because sender is not None.
                self.sender = None
                raise

    def install_id(self) -> str:
        """The random per-install id a real row would carry.

        Exposed so the consent card shows the TRUE payload: the preview
        used to substitute a fake id, which is a small lie in the one place
        that must not lie.
        """
        try:
            return diagupload.install_id(self.cfg)
        except Exception:      # noqa: BLE001
            return ""

    def autosend(self) -> str:
        """'now' | 'hourly' | 'manual' - the user's auto-send choice."""
        try:
            mode = str(getattr(self.cfg, "diag_autosend", "now") or "now")
        except Exception:      # noqa: BLE001
            return "now"
        return mode if mode in ("now", "hourly", "manual") else "now"

    def set_autosend(self, mode: str) -> None:
        """Change the mode live: no restart, no lost rows."""
        if mode not in ("now", "hourly", "manual"):
            return
        try:
            self.cfg.diag_autosend = mode
            self._save()
        except Exception:      # noqa: BLE001
            pass
        s = self.sender
        if s is not None:
            s.mode = mode
            # a switch to "now" should not wait for the next 60 s tick
            if mode != "manual":
                s.wake()

    def flush(self) -> int:
        """Send everything waiting right now, whatever the mode.

        Returns how many rows are queued. The sender does the work on its
        own thread, so a slow or offline network cannot freeze the UI.
        """
        s = self.sender
        if s is None or not self._sender_running(s):
            if self.state() == "granted":
                self.ensure_open()
            s = self.sender
        if s is None or not self._sender_running(s):
            return self.queued()
        s.mode = "now"
        s.wake()
        return self.queued()

    def _save(self) -> None:
        try:
            save = getattr(self.cfg, "save", None)
            if callable(save):
                save()
        except Exception:      # noqa: BLE001 - a failed save is surfaced
            pass               # by Config itself, not by us


def _load_salt(log_dir: str) -> str:
    """A per-install salt for the host tokens - random, stored locally.

    It NEVER leaves the machine: the same host hashes identically here, but
    the value cannot be reconstructed by anyone who obtains the data. If the
    file is lost the salt is replaced, which only means future tokens no
    longer group with past ones.
    """
    path = os.path.join(log_dir, "diag_salt.bin")
    try:
        with open(path, "rb") as f:
            salt = f.read().strip()
        if len(salt) >= 16:
            return salt.decode("ascii", "ignore")
    except OSError:
        pass
    salt = os.urandom(16).hex()
    try:
        os.makedirs(log_dir, exist_ok=True)
        with open(path, "w", encoding="ascii") as f:
            f.write(salt)
    except OSError:
        pass
    return salt
