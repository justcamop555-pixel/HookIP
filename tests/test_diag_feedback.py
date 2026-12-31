"""The upload must TELL the user when it cannot get through.

A firewall blocking the reporting host is silent by nature: the socket
never answers. The Settings row used to read "sending shortly" forever,
and "Send now" logged one line and then said nothing at all, so a user
whose reports were all being dropped believed reporting worked. Measured
in the shipped build: status said "On - 3 waiting, sending shortly" with
last_error "TimeoutError: timed out".
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

from hookip import diagupload, diagui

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


class _Ctl:
    def __init__(self, **kw):
        self._st = kw

    def status(self):
        return self._st


BASE = {"state": "granted", "queued": 3, "sent": 0, "failed": 1,
        "blocked": False, "last_error": "", "mode": "now"}

# ---- 1. every failure cause produces a sentence a user can act on --------
CAUSES = [
    ("TimeoutError: timed out", "firewall"),
    ("URLError: <urlopen error [Errno 11001] getaddrinfo failed>", "offline"),
    ("SSLError: certificate verify failed", "intercepted"),
    ("not JSON (intercepted?): <html>Sign in to WiFi</html>", "login or filter"),
    ("unexpected JSON reply: {'code': 'PGRST'}", "error instead"),
    ("HTTP 401 Unauthorized", "refused"),
    ("HTTP 403 Forbidden", "refused"),
    ("HTTP 404 Not Found", "no place to store"),
]
for err, want in CAUSES:
    txt = diagui.status_text(_Ctl(**{**BASE, "last_error": err}))
    check(f"a firewalled user is told why ({want})",
          want in txt.lower() and "sending shortly" not in txt.lower(), txt)

# the exact frozen-build symptom: "sending shortly" while every send fails
stuck = diagui.status_text(_Ctl(**BASE))
check("'sending shortly' is gone once a send has failed",
      "sending shortly" not in stuck.lower(), stuck)
check("a failing queue promises the data is kept",
      "stay on this pc" in stuck.lower() or "retried" in stuck.lower(), stuck)

# ---- 2. a healthy queue still says it is fine ---------------------------
ok = diagui.status_text(_Ctl(**{**BASE, "failed": 0, "queued": 2}))
check("a healthy queue still says it will send",
      "sending shortly" in ok.lower(), ok)
done = diagui.status_text(_Ctl(**{**BASE, "failed": 0, "queued": 0}))
check("an empty healthy queue says everything was sent",
      "everything has been sent" in done.lower(), done)

# ---- 3. the sender RETRIES a refused endpoint instead of latching ------
class _Q:
    """A queue that never empties, so the sender keeps trying."""

    def __init__(self):
        self.rows = [{"app_version": "t", "level": "ERROR", "msg": "m",
                      "install_id": "0" * 32}]
        self.dropped = 0

    def snapshot(self):
        return list(self.rows)

    def drop(self, rows):
        self.dropped += len(rows)


tries = {"n": 0}


def send_403(rows):
    tries["n"] += 1
    return False, "HTTP 403 Forbidden"


old_settle, old_retry = diagupload.SETTLE, diagupload._BLOCKED_RETRY
try:
    diagupload.SETTLE = 0.05
    diagupload._BLOCKED_RETRY = 0.3
    s = diagupload.DiagSender(_Q(), log=None, url="http://127.0.0.1:9",
                              key="k", table="t", mode="now")
    s._send = send_403
    s.start()
    time.sleep(3.0)
    blocked_now = s.blocked()
    s.stop()
finally:
    diagupload.SETTLE, diagupload._BLOCKED_RETRY = old_settle, old_retry

check("a 403 is retried instead of muting the session", tries["n"] >= 2,
      f"attempts={tries['n']}")
check("the blocked flag does not stay latched forever",
      not blocked_now or tries["n"] >= 2, f"blocked={blocked_now}")

# ---- 4. the backoff is honoured (no retry storm) -----------------------
calls = []


def send_timeout(rows):
    calls.append(time.monotonic())
    return False, "TimeoutError: timed out"


try:
    diagupload.SETTLE = 0.05
    s2 = diagupload.DiagSender(_Q(), log=None, url="http://127.0.0.1:9",
                               key="k", table="t", mode="now")
    s2._send = send_timeout
    s2.start()
    time.sleep(2.5)
    s2.stop()
finally:
    diagupload.SETTLE = old_settle

check("a timeout backs off instead of retrying every 3 s",
      1 <= len(calls) <= 2, f"{len(calls)} requests in 2.5 s")

print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
