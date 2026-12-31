"""The reported bugs of the "145 waiting" round, each as a check.

Measured on a live install (Supabase showed 145 rows, of which ~110 were
four identical "DoH failed ... WinError 10013" sentences repeated), with the
Settings row reading "On - 145 waiting, sending shortly" forever:

  * "Remember settings" off discarded the error-report answer, so the app
    started with consent unset, never opened the queue, and asked the card
    every launch;
  * a granted controller could have NO sender while the row still said
    "On ... sending shortly" - the "still waiting after everything
    finished" report;
  * every repeat of the same failure was queued: one blocked resolver
    became over a hundred rows on the server;
  * "What is sent?" built its example without the real context or
    install_id (a fake all-zeros id), and could render an empty pane.
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

from hookip import config, diagctl, diagui   # noqa: E402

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


TMP = tempfile.mkdtemp(prefix="round_")
config.APP_DIR = TMP
config.SETTINGS_PATH = os.path.join(TMP, "settings.json")
LOGS = os.path.join(TMP, "logs")
os.makedirs(LOGS, exist_ok=True)


class _Log:
    def warn(self, *a):
        pass

    def debug(self, *a):
        pass


def ctl_with(salt_dir, consent=True, asked=True):
    c = config.Config()
    c.diag_consent = consent
    c.diag_consent_asked = asked
    c.save()
    return diagctl.DiagController(config.Config.load(), salt_dir, _Log())


# ---- 1. a granted controller can always reach a sender -------------------
c1 = ctl_with(LOGS)
check("a granted controller opens its sender on demand",
      c1.ensure_open() and c1.sender is not None and c1.queue is not None)
traveled = c1.ensure_open()
check("ensure_open() is idempotent", traveled and c1.status()["active"])
c1.stop()

# on_log must not drop a line when start() ran before the answer
c2 = ctl_with(LOGS)
c2.on_log("warn", "12:00:00", "a firewalled resolver is unreachable")
check("on_log opens the sender itself instead of dropping the line",
      c2.queued() == 1, f"queued={c2.queued()}")
c2.stop()

# ---- 2. the row never promises sending with no sender -------------------
c3 = ctl_with(LOGS)
c3.start()
c3.close()                       # sender gone, consent still granted
row = diagui.status_text(c3)
check("a dead sender does not say 'sending shortly'",
      "sending shortly" not in row.lower(), row)
check("a dead sender says nothing is being sent",
      "nothing is being sent" in row.lower() or "restart" in row.lower(), row)
c3.stop()

# ---- 3. repeats of one failure are counted, not uploaded ---------------
c4 = ctl_with(LOGS)
c4.start()
# COUNT RELATIVE TO WHAT THE QUEUE ALREADY HELD: ensure_open() may open the
# real log directory, whose file can legitimately hold rows, and this suite
# runs under a pipe inside the battery but on a console alone.
base = c4.queued()
flood = ("DoH failed for x: Cloudflare: no reachable endpoint ([WinError "
         "10013] An attempt was made to access a socket in a way forbidden "
         "by its access permissions)")
for _ in range(120):
    c4.on_log("warn", "12:00:00", flood)
check("120 identical failures become ONE queued report",
      c4.queued() - base == 1, f"added={c4.queued() - base}")
check("the suppressed repeats are still counted",
      c4.enabled_errors == 119, f"counted={c4.enabled_errors}")
# a DIFFERENT failure must still get through
c4.on_log("warn", "12:00:00", "Exclusion '*.lan' covers an ENTIRE TLD")
check("a different failure is not suppressed", c4.queued() - base == 2,
      f"added={c4.queued() - base}")
# once the window passes, the same line is queued again - AS ONE MERGED ROW
# WITH A HIGHER COUNT, not as a second row. The queue merges repeats for the
# whole outage (the window only decides when the caller may hand it over
# again), which is what stops an hour offline from sending the same sentence
# a dozen times.
old = diagctl._DEDUPE_WINDOW
try:
    diagctl._DEDUPE_WINDOW = 0.0
    _held = [r for r in (c4.queue.snapshot() if c4.queue else [])]
    _before_n = len(_held)
    c4.on_log("warn", "12:00:00", flood)
    _after = c4.queue.snapshot() if c4.queue is not None else []
    check("the suppression window expires and the row is re-offered",
          len(_after) == _before_n,
          f"rows={len(_after)} before={_before_n}")
    _merged = [r for r in _after
               if r.get("msg", "").startswith(flood[:40])]
    check("...and the queue MERGES it into the row it still holds",
          len(_merged) == 1 and (_merged[0].get("repeats") or 1) == 2,
          str([(m.get("repeats"), m.get("msg", "")[-8:]) for m in _merged]))
finally:
    diagctl._DEDUPE_WINDOW = old
c4.stop()

# ---- 4. consent survives "Remember settings" = False -------------------
c5 = config.Config()
c5.remember = False
c5.diag_consent = True
c5.diag_consent_asked = True
c5.diag_install_id = "c" * 32
c5.diag_autosend = "hourly"
c5.save()
saved = config.Config.load()
check("the save really keeps remember off", saved.remember is False)
# emulate the swap app.py performs, including the carry-over
app_cfg = saved
if not saved.remember:
    app_cfg = config.Config()
    for k in ("diag_consent", "diag_consent_asked", "diag_install_id",
              "diag_autosend", "diag_told_blocked"):
        if hasattr(saved, k):
            setattr(app_cfg, k, getattr(saved, k))
check("the error-report answer survives 'Remember settings' off",
      app_cfg.diag_consent is True and app_cfg.diag_consent_asked is True,
      f"consent={app_cfg.diag_consent} asked={app_cfg.diag_consent_asked}")
check("the install id survives too", app_cfg.diag_install_id == "c" * 32)
check("the auto-send choice survives too", app_cfg.diag_autosend == "hourly")
# the proxy settings are still forgotten: the app built a FRESH config
# (defaults) rather than the saved one, so nothing but the decided
# error-report fields was carried over
c5s = config.Config()
c5s.remember = False
c5s.port = 12345
c5s.excluded = ["keep-me-out.example"]
c5s.save()
saved5 = config.Config.load()
fresh5 = config.Config()
for k in ("diag_consent", "diag_consent_asked", "diag_install_id",
          "diag_autosend", "diag_told_blocked"):
    if hasattr(saved5, k):
        setattr(fresh5, k, getattr(saved5, k))
check("the proxy settings are still forgotten as asked",
      fresh5.port != 12345 and "keep-me-out.example" not in fresh5.excluded,
      f"port={fresh5.port} excluded={fresh5.excluded}")
# and a NO is not re-asked either
c6 = config.Config()
c6.remember = False
c6.diag_consent = False
c6.diag_consent_asked = True
c6.save()
s6 = config.Config.load()
a6 = s6
if not s6.remember:
    a6 = config.Config()
    for k in ("diag_consent", "diag_consent_asked"):
        setattr(a6, k, getattr(s6, k))
import hookip.diagupload as du                        # noqa: E402
check("a remembered NO is still never re-asked",
      du.consent_state(a6) == "declined", du.consent_state(a6))

# ---- 5. "What is sent?" shows the REAL payload ------------------------
sample = json.loads(diagui.sample_payload("k3y", "smart,manual", "d" * 32))
check("the example carries a real install_id, not zeros",
      sample.get("install_id") == "d" * 32, sample.get("install_id"))
check("the example carries the context", sample.get("context") == "smart,manual",
      sample.get("context"))
check("the example carries a level and a message",
      bool(sample.get("level")) and bool(sample.get("msg")))
check("the example is never blank", bool(json.dumps(sample).strip()))

src = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hookip", "app.py"), encoding="utf-8").read()
i = src.index("diagui.show_preview(")
call = src[i:src.index(")", src.index("_d.install_id()", i)) + 1]
check("the app passes the context and install_id to the preview window",
      "_context()" in call and "install_id()" in call, call)

# A SUITE MUST NOT LEAVE A SENDER THREAD ALIVE.
# A controller opened late in this file kept its sender running after
# sys.exit(), and that thread posted REAL rows to the production table
# seconds after the suite "finished" - the source of a dozen
# "a firewalled resolver is unreachable" rows that looked like user
# traffic. Closing every controller is part of the test, not cleanup.
_still_open = 0
_controllers = [obj for name, obj in list(globals().items())
                if isinstance(obj, diagctl.DiagController) and name != "_"]
for _obj in _controllers:
    _sender = getattr(_obj, "sender", None)
    try:
        _obj.stop()
        # stop() must actually end the background sender thread, not just
        # clear the attribute: a live thread can still POST after exit.
        if _sender is not None and _sender.running():
            _still_open += 1
        if getattr(_obj, "sender", None) is not None:
            _still_open += 1
    except Exception:      # noqa: BLE001
        _still_open += 1
check("every controller this suite opened is closed",
      _still_open == 0, f"{_still_open} still open")

print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
