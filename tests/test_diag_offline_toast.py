"""A failed report upload must SAY SO - on the attempt the user asked for.

Reported: "notification didnt sent new failed message when disconnect network
before sending bug report". Measured before the fix, with the network gone:

  * pressing "Send now" once -> one log line, ZERO toasts;
  * pressing it a second time -> still ZERO toasts (the announcement needed
    three CONSECUTIVE failures and lived inside status(), a poll that may
    not run for minutes);
  * only the automatically retried path spoke, after three attempts.

Also pinned here: the toast text no longer repeats its own sentence, a press
really shortens the doubling retry wait, and a refusal is news at once.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import urllib.error                                         # noqa: E402

from hookip import diagctl, diagupload, notify             # noqa: E402

_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
    else:
        _fail += 1
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())


toasts = []
_orig_notify = notify.notify


def _capture(title, body, **kw):
    toasts.append((title, body))
    return True


notify.notify = _capture


class Cfg:
    remember = False
    diag_consent = "granted"
    diag_told_blocked = False
    strategy = "smart"
    proxy_mode = "manual"
    doh = True

    def save(self):
        pass


def _offline(*a, **k):
    raise urllib.error.URLError(OSError(10051, "Network is unreachable"))


def _offline_direct(req):
    """The proxy-free retry must be offline too, or the test proves nothing.

    _send retries WITHOUT the system proxy (a dead local HookIP port must
    not be reported as "no internet"), so a stub on urlopen alone is
    bypassed by a real socket. Measured: this test got ok=True from the
    live server while asserting an outage.
    """
    raise OSError(10051, "Network is unreachable")


tmp = tempfile.mkdtemp(prefix="notify_")
_saved_open = diagupload.urlopen
diagupload.urlopen = _offline
try:
    ctl = diagctl.DiagController(Cfg(), tmp)
    q = diagupload.DiagQueue(os.path.join(tmp, "q.json"), salt="s")
    snd = diagupload.DiagSender(q, mode="now")
    snd._open_direct = _offline_direct
    ctl.sender = snd

    # ---- 1. the press the user asked for is announced ----------------
    q.push("ERROR", "a probe failure sentence", "1.3.0.0", "i" * 32)
    ok, why = snd._send(q.snapshot()[:diagupload.BATCH])
    check("the stubbed attempt really failed", not ok, str(why)[:40])
    spoke = ctl.note_attempt(False, why)
    check("ONE failed explicit send announces itself",
          spoke is True and len(toasts) == 1,
          f"spoke={spoke} toasts={len(toasts)}")

    # ---- 2. it does not nag -------------------------------------------
    ctl.note_attempt(False, why)
    check("a second press does not nag (one toast per outage)",
          len(toasts) == 1, f"{len(toasts)}")

    # ---- 3. the text is read once -------------------------------------
    if toasts:
        body = toasts[0][1].lower()
        check("the toast does not repeat its own sentence",
              body.count("reports stay on this pc") == 1, toasts[0][1])
        check("the toast promises nothing is lost",
              "nothing is lost" in body, toasts[0][1])
        check("the toast names a cause",
              any(w in body for w in ("no working connection", "offline",
                                      "firewall", "reach")),
              toasts[0][1][:70])

    # ---- 4. a BLIP stays silent for the background path ---------------
    snd.streak = 1
    snd.told_unreachable = False
    snd.last_error = "TimeoutError: timed out"
    before = len(toasts)
    ctl._tell_blocked()
    check("one background timeout is still a blip (no toast)",
          len(toasts) == before, f"{len(toasts) - before} raised")
    snd.streak = diagctl._UNREACH_TOAST_AFTER
    ctl._tell_blocked()
    check("three consecutive background timeouts ARE announced",
          len(toasts) == before + 1, f"{len(toasts) - before} raised")
    ctl._tell_blocked()
    check("...once", len(toasts) == before + 1, f"{len(toasts) - before}")

    # ---- 5. a refusal needs no streak ---------------------------------
    snd2 = diagupload.DiagSender(diagupload.DiagQueue(
        os.path.join(tmp, "q2.json"), salt="s"), mode="now")
    ctl.sender = snd2
    ctl.cfg = Cfg()
    snd2._blocked = True
    snd2.streak = 1
    snd2.last_error = "HTTP 403 Forbidden"
    before = len(toasts)
    ctl._tell_blocked()
    check("a server REFUSAL is announced on the first attempt",
          len(toasts) == before + 1, f"{len(toasts) - before}")
    if toasts:
        check("the refusal toast says the server refused",
              "refused" in toasts[-1][1].lower(), toasts[-1][1][:60])

    # ---- 6. a press ends the doubling retry wait ----------------------
    snd2._backoff = 600.0
    snd2._blocked = True
    snd2.expedite()
    check("a press clears the retry wait (600 s -> 0)",
          snd2._backoff == 0.0 and snd2._blocked is False,
          f"{snd2._backoff}")
    check("...and asks the sender to try now", snd2._wake.is_set())
    ctl.sender = snd
    n = ctl.request_send()
    check("request_send() reports what is waiting", isinstance(n, int), str(n))
    # THE WAKE MUST BE SET BY THE PRESS, NOT LEFT OVER. This check used to
    # read `not snd._wake.is_set() or True`, which is unconditionally true:
    # it asserted nothing at all. What the press must guarantee is that the
    # sender is woken for the next turn even when it was not already
    # expedited; `ctl.request_send()` calls expedite() then wake(), so a
    # sender whose retry wait is 600 s ends up with the wake set.
    snd._wake.clear()
    ctl.request_send()
    check("...and the press really wakes the sender for the next turn",
          snd._wake.is_set())

    # ---- 7. success clears the outage state --------------------------
    snd.streak = 4
    snd.failed = 7
    snd.told_unreachable = True
    ctl.note_attempt(True)
    check("a successful press clears the failure streak",
          snd.streak == 0 and snd.failed == 0 and not snd.told_unreachable,
          f"{snd.streak}/{snd.failed}")

    # ---- 8. the app really calls it -----------------------------------
    src = open(os.path.join(REPO, "hookip", "app.py"), encoding="utf-8").read()
    check("the Send-now path counts its own attempt",
          'note(False, str(getattr(s, "last_error", "")' in src, "")
    check("...and requests an immediate retry, not just a wake",
          "request_send()" in src, "")
finally:
    diagupload.urlopen = _saved_open
    notify.notify = _orig_notify
    try:
        notify.reset_cooldown()
    except AttributeError:
        pass

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
