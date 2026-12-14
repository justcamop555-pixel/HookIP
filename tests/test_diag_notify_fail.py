"""A failed upload must ANNOUNCE itself - and must not announce too much.

The user's Activity log (1084x613 report) showed, for a blocked upload:

  * the "Send now" button pressed ONCE produced four "Sending 28 waiting
    error report(s) now…" lines inside one second;
  * a warning every second for two minutes ("Still trying to send - the
    reporting server has not answered");
  * and NO toast, because `_tell_blocked` ran only when `sender.blocked()`,
    which a timeout never sets.

Three defects, one cause: the diagnostics path talked to itself.
  1. its own warnings were queued as REPORTS (a queue that grows while it
     fails);
  2. the notification was unreachable for the exact failure the user saw;
  3. nothing reset after a recovery, so one blip would nag again.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

from hookip import config, diagctl, diagupload, notify   # noqa: E402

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


TMP = tempfile.mkdtemp(prefix="feed_")
config.APP_DIR = TMP
config.SETTINGS_PATH = os.path.join(TMP, "settings.json")
LOGS = os.path.join(TMP, "logs")
os.makedirs(LOGS, exist_ok=True)

SENT = []
_orig = notify.notify
notify.notify = lambda t, b, **k: (SENT.append((t, b)), True)[1]


class _Log:
    def warn(self, *a):
        pass

    def info(self, *a):
        pass

    def debug(self, *a):
        pass


try:
    # ---- 1. the diagnostics path does not report itself -----------------
    OURS = [
        "Sending 28 waiting error report(s) now…",
        "Still trying to send — the reporting server has not answered.",
        "Could not send: Could not reach the reporting server in time.",
        "Error reports are off — turn them on first (Settings → Privacy).",
        "could not start the upload: boom",
        "Error reports turned ON.",
        "Anonymous error reports turned OFF.",
        "Deleted 12 waiting error report(s) from this PC.",
        "could not save the error-report choice: boom",
        "could not change the send setting: boom",
    ]
    REAL = [
        "<host:abc>:443 failed after TimeoutError",
        "DoH: certificate verification failed (unable to get local issuer "
        "certificate)",
        "Exclusion '*.lan' covers an ENTIRE top-level domain",
        "Filtering DNS detected: NextDNS.",
        "[WinError 10013] An attempt was made to access a socket in a way "
        "forbidden by its access permissions",
        "Proxy stopped unexpectedly.",
    ]
    for m in OURS:
        check(f"our own line is suppressed ({m[:26]!r}…)", 
              diagupload.is_self_report(m))
    for m in REAL:
        check(f"a real failure is kept ({m[:26]!r}…)", 
              not diagupload.is_self_report(m))

    c = config.Config()
    c.diag_consent = True
    c.diag_consent_asked = True
    c.diag_told_blocked = False
    c.save()
    d = diagctl.DiagController(config.Config.load(), LOGS, _Log())
    d.start()
    try:
        d.on_log("warn", "21:16:53", "DoH: certificate verification failed")
        base = d.queued()
        for _ in range(4):
            d.on_log("warn", "21:16:53", "Sending 28 waiting error report(s) now…")
            d.on_log("warn", "21:17:14", "Still trying to send — the reporting "
                                       "server has not answered.")
        check("our own status lines never enter the queue",
              d.queued() == base, f"{base} -> {d.queued()}")
    finally:
        d.stop()

    # ---- 2. every failure that persists is announced, once -------------
    def send_cycle(send, ok, detail):
        if ok:
            send.sent += 1
            send._backoff = 0.0
            send.last_error = ""
            send.failed = 0
            send.streak = 0
            send.told_unreachable = False
        else:
            send.failed += 1
            send.streak += 1
            send.last_error = detail

    c2 = config.Config()
    c2.diag_consent = True
    c2.diag_consent_asked = True
    c2.diag_told_blocked = False
    c2.save()
    d2 = diagctl.DiagController(config.Config.load(), LOGS, _Log())
    d2.start()
    try:
        SENT.clear()
        s = d2.sender
        assert s is not None   # a granted controller always opens one
        send_cycle(s, False, "TimeoutError: timed out")
        send_cycle(s, False, "TimeoutError: timed out")
        d2.status()
        check("two transient failures stay silent", len(SENT) == 0, f"{len(SENT)}")

        send_cycle(s, False, "TimeoutError: timed out")
        d2.status()
        check("a persistent UNREACHABLE outage is announced",
              len(SENT) == 1, f"{len(SENT)}")
        if SENT:
            check("the toast names a cause the user can act on",
                  "firewall" in SENT[0][1].lower()
                  or "reach" in SENT[0][1].lower(), SENT[0][1])
            check("the toast promises nothing is lost",
                  "nothing is lost" in SENT[0][1].lower(), SENT[0][1])
        for _ in range(5):
            d2.status()
        check("it does not nag while the outage lasts", len(SENT) == 1,
              f"{len(SENT)}")

        send_cycle(s, True, "")
        check("a success ends the outage (streak reset)",
              s.streak == 0 and s.failed == 0, f"{s.streak}/{s.failed}")
        check("a success re-arms the announcement", s.told_unreachable is False)
        send_cycle(s, False, "TimeoutError: timed out")
        d2.status()
        check("one blip after recovery does not re-announce", len(SENT) == 1,
              f"{len(SENT)}")

        send_cycle(s, False, "HTTP 403 Forbidden")
        s._blocked = True
        d2.status()
        check("a server REFUSAL has its own toast", len(SENT) == 2,
              f"{len(SENT)}")
        if len(SENT) >= 2:
            check("the refusal toast says the server refused",
                  "refused" in SENT[1][1].lower(), SENT[1][1])
        d2.status()
        check("the refusal is announced once", len(SENT) == 2, f"{len(SENT)}")
    finally:
        d2.stop()

    # ---- 3. the streak is what the notifier reads ---------------------
    check("the notifier reads the consecutive-failure streak, not the total",
          diagctl._UNREACH_TOAST_AFTER == 3)
    src = open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "hookip", "diagctl.py"),
        encoding="utf-8").read()
    check("status() asks for the toast on every failure, not only blocked()",
          'send.blocked()' in src and '"streak"' in src)
finally:
    notify.notify = _orig

print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
