"""Gates for auto-send mode + the blocked-sender notification."""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(encoding="utf-8", errors="replace")

from hookip import config, diagctl, diagupload, diagui


_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
        print(f"PASS {name}" + (f"  {detail}" if detail else ""))
    else:
        _fail += 1
        print(f"FAIL {name}" + (f"  {detail}" if detail else ""))


def ctl_for(mode=None):
    tmp = tempfile.mkdtemp(prefix="auto_")
    config.APP_DIR = tmp
    config.SETTINGS_PATH = os.path.join(tmp, "settings.json")
    c = config.Config()
    c.diag_consent = True
    c.diag_consent_asked = True
    if mode:
        c.diag_autosend = mode
    d = diagctl.DiagController(c, os.path.join(tmp, "logs"))
    d.start()
    return d


# ---- the three modes exist and are honoured --------------------------
d = ctl_for()
check("the default mode is 'now'", d.autosend() == "now", d.autosend())
assert d.sender is not None
check("the sender starts in that mode", d.sender.mode == "now", d.sender.mode)

for mode in ("hourly", "manual", "now"):
    d.set_autosend(mode)
    check(f"set_autosend('{mode}') reaches the sender",
          d.autosend() == mode and d.sender is not None
          and d.sender.mode == mode,
          f"{d.autosend()}/{d.sender.mode if d.sender else '?'}")

d.set_autosend("nonsense")
check("an unknown mode is refused, not stored",
      d.autosend() == "now", d.autosend())

# a mode stored by an older/newer build must not crash the sender
bad = ctl_for()
bad.cfg.diag_autosend = "sometimes"
check("a corrupt stored mode falls back to 'now'",
      bad.autosend() == "now", bad.autosend())
bad.stop()
d.stop()

# ---- manual mode must not send on its own ----------------------------
m = ctl_for("manual")
posted = []
import urllib.request as _ur
_real = _ur.urlopen


class _Ok:
    status = 201

    def read(self):
        return b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


try:
    diagupload.urlopen = lambda *a, **k: (posted.append(1) or _Ok())
    m.on_log("error", 0, "www.example.com:443 TimeoutError")
    import time
    time.sleep(diagupload.SETTLE + 4)
    check("manual mode sends NOTHING on its own", not posted, str(len(posted)))
    check("manual mode still QUEUES the row", m.queued() == 1, str(m.queued()))
    m.flush()
    deadline = time.time() + diagupload.SETTLE + 8
    while time.time() < deadline and not posted:
        time.sleep(0.2)
    check("'Send now' uploads it", bool(posted), str(len(posted)))
finally:
    diagupload.urlopen = _real
m.stop()

# ---- the blocked sender speaks up, exactly once ----------------------
b = ctl_for()
assert b.sender is not None
b.sender._blocked = True
b.sender.last_error = "HTTP 401 permission denied"
told = []
import hookip.notify as _n
_real_notify = _n.notify
try:
    def _cap_notify(*a, **k):
        told.append((a, k))
        return True
    _n.notify = _cap_notify
    b.status()
    b.status()
    b.status()
    check("a blocked sender notifies the user", len(told) == 1, str(len(told)))
    _t_args = told[0][0] if told else ()
    _t_kw = told[0][1] if told else {}
    title = _t_args[0] if _t_args else ""
    msg = _t_args[1] if len(_t_args) > 1 else ""
    check("the toast says reports cannot be sent",
          "cannot be sent" in title.lower(), title)
    check("the toast promises nothing is lost", "nothing is lost" in msg.lower(),
          msg[:60])
    check("the toast never echoes the server error or the key",
          "401" not in msg and "sb_" not in msg and "permission" not in msg,
          msg[:60])
    check("the toast is silent (it is not an alarm)",
          bool(told) and _t_kw.get("silent") is True, repr(told[:1]))
    check("the user is not told again on a later launch",
          b.cfg.diag_told_blocked is True)
finally:
    _n.notify = _real_notify
b.stop()

# ---- the status line names the mode ---------------------------------
for mode, want in (("now", "shortly"), ("hourly", "15 min"),
                   ("manual", "Send now")):
    s = ctl_for(mode)
    s.on_log("error", 0, "www.example.com:443 TimeoutError")
    txt = diagui.status_text(s)
    check(f"status text explains '{mode}'", want.lower() in txt.lower(), txt)
    s.stop()

# ---- anti-spam: the dedupe window and the per-session ceiling --------
# A five-minute dedupe window only covers a five-minute outage. The live
# table showed the SAME sentence arriving 12 times inside two minutes and
# 85 rows from 37 installs, so the window is an hour now.
check("an identical failure is suppressed for an hour, not five minutes",
      diagctl._DEDUPE_WINDOW >= 3600.0, str(diagctl._DEDUPE_WINDOW))

w = ctl_for()
w.on_log("error", 0, "www.example.com:443 TimeoutError")
_after_first = w.queued()
check("the first distinct failure is queued", _after_first == 1, str(_after_first))
for _ in range(20):
    w.on_log("error", 0, "www.example.com:443 TimeoutError")
check("20 more of the SAME failure add no rows",
      w.queued() == 1, str(w.queued()))
check("...but they are counted for the status line",
      w.enabled_errors >= 20, str(w.enabled_errors))
w.stop()

# A CEILING. Consent is granted once and kept, so a machine with a permanent
# misconfiguration would upload on every launch until the free plan's storage
# was gone. Counted per session, and only for rows that actually landed.
cap = ctl_for()
_real_cap = diagctl._MAX_UPLOADS_PER_SESSION
diagctl._MAX_UPLOADS_PER_SESSION = 5
try:
    for i in range(12):
        cap.on_log("error", 0, f"failure number {i} happened")
    kept = cap.queued()
    check("the per-session ceiling stops the queue growing", kept == 5, str(kept))
    check("...and the status says it was capped",
          cap.status().get("capped") is True, str(cap.status().get("capped")))
finally:
    diagctl._MAX_UPLOADS_PER_SESSION = _real_cap
cap.stop()

# a restart is a fresh, fair chance: the count is per session, not stored
fresh_ctl = ctl_for()
check("a new session starts with a full budget",
      fresh_ctl.uploaded_this_session == 0
      and fresh_ctl.status().get("capped") is False, "")
fresh_ctl.stop()

print(f"\nSummary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
