"""Gates for the app-side diagnostics controller.

The two properties a user actually cares about:
  * answering "no" leaves NO diagnostic artifact on disk, and is remembered;
  * answering "yes" survives a restart (the flag must be in DEFAULTS, or
    Config.load() silently drops it - the failure mode this gate exists for).
"""
import json
import os
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import config, diagctl, diagui  # noqa: E402

_pass = 0
_fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
    else:
        _fail += 1
    print(f"{'PASS' if ok else 'FAIL'} diagctl: {name} {detail}".rstrip())


tmp = tempfile.mkdtemp(prefix="hookip_ctl_")

# ---- the flags must be DECLARED, or load() discards them --------------
for flag in ("diag_consent", "diag_consent_asked", "diag_install_id"):
    check(f"'{flag}' is a persisted default", flag in config.DEFAULTS)

cfg = config.Config()
check("consent defaults to off", cfg.diag_consent is False)
check("the card has not been shown yet", cfg.diag_consent_asked is False)

ctl = diagctl.DiagController(cfg, tmp)
check("state starts unset", ctl.state() == "unset")

# ---- NO means no: no queue, no file ----------------------------------
ctl.decline()
check("declining is remembered", ctl.state() == "declined")
check("declining opens no queue", ctl.queue is None)
check("declining starts no sender", ctl.sender is None)
ctl.on_log("error", 0, "www.youtube.com:443 refused")
check("a declined machine records nothing", ctl.queued() == 0)
qpath = os.path.join(tmp, "diagnostics_queue.json")
check("no queue file was created", not os.path.exists(qpath))
check("nothing to preview", ctl.preview() == [])

# ...and it stays declined across a restart
cmap = {"diag_consent": ctl.cfg.diag_consent,
        "diag_consent_asked": ctl.cfg.diag_consent_asked}
restored = config.Config(dict(config.DEFAULTS, **cmap))
check("a decline survives a restart",
      diagctl.DiagController(restored, tmp).state() == "declined")

# ---- YES: queue opens, logs are scrubbed, nothing unscrubbed remains --
cfg2 = config.Config()
ctl2 = diagctl.DiagController(cfg2, tmp)
ctl2.grant()
check("granting opens the queue", ctl2.queue is not None)
check("granting starts the sender", ctl2.sender is not None)
check("granting is remembered", ctl2.state() == "granted")
ctl2.on_log("warn", 0,
            "www.youtube.com:443 refused for alice@school.edu")
ctl2.on_log("info", 0, "www.youtube.com blocked")       # not uploadable
snap = ctl2.preview()
check("only the WARN reached the queue", len(snap) == 1, str(len(snap)))
blob = json.dumps(snap)
for secret in ("youtube", "alice", "school.edu"):
    check(f"'{secret}' is scrubbed at the app boundary", secret not in blob,
          blob[:70])
check("the payload carries the app version",
      bool(snap and snap[0].get("app_version")), str(snap[:1]))

# ...and yes survives a restart too
check("a grant survives a restart",
      diagctl.DiagController(
          config.Config(dict(config.DEFAULTS,
                              diag_consent=True,
                              diag_consent_asked=True)), tmp).state()
      == "granted")

# ---- the install id is random, stable and persisted ------------------
iid = ctl2.cfg.diag_install_id
check("an install id was generated", len(iid) == 32, iid)
check("it is not derived from the machine",
      iid == diagctl.DiagController(cfg2, tmp).cfg.diag_install_id)
check("a fresh install gets a different id",
      diagctl.diagupload.install_id(config.Config()) != iid)

# ---- delete-my-data really deletes -----------------------------------
n = ctl2.clear()
check("clear() reports the rows removed", n == 1, str(n))
check("clear() empties the queue", ctl2.queued() == 0)

# ---- a broken log line never propagates ------------------------------
for junk in ("None", "", "x" * 10000, "\x00\x01"):
    try:
        ctl2.on_log("error", 0, junk)
        ok = True
    except Exception as exc:      # noqa: BLE001
        ok = False
        print(f"    raised: {exc}")
    check(f"on_log survives {str(junk)[:12]!r}", ok)

# ---- status is honest ------------------------------------------------
st = ctl2.status()
check("status reports the consent state", st["state"] == "granted", str(st))
check("status reports a queue depth", isinstance(st["queued"], int), str(st))
check("status: a started sender reports its thread running",
      ctl2.sender is not None and ctl2.sender.running() is True,
      str(st))


class _WarnLog:
    def __init__(self):
        self.warns = []

    def warn(self, msg, *a, **k):
        self.warns.append(str(msg))

    def debug(self, *a, **k):
        pass

    def info(self, *a, **k):
        pass


# ---- a failed sender start keeps the queue and tells the user ---------
# The fallback that failed must not do nothing: when the queue exists the
# failure row is still kept on disk, and ONE readable warning says why the
# uploader is not running (the old on_log returned and dropped the row).
tmp2 = tempfile.mkdtemp(prefix="hookip_ctl2_")
cfg3 = config.Config()
cfg3.diag_consent = True
cfg3.diag_consent_asked = True
wlog = _WarnLog()
ctl3 = diagctl.DiagController(cfg3, tmp2, wlog)


def _broken_open(self):
    # The queue opens fine; the SENDER start fails. Keep the same queue
    # object across retries so the test does not depend on disk persistence
    # (a test process deliberately keeps queue rows in memory only).
    if self.queue is None:
        self.queue = diagctl.diagupload.DiagQueue(
            os.path.join(tmp2, "diagnostics_queue.json"),
            salt=self._salt, log=self.log)
    raise RuntimeError("sender start failed")


with mock.patch.object(diagctl.DiagController, "_open", _broken_open):
    ctl3.on_log("error", 0, "www.example.com:443 refused")
    ctl3.on_log("error", 0, "api.example.com:443 timed out")
check("fallback: a failed sender still keeps the failure row on disk",
      ctl3.queued() == 2, f"queued={ctl3.queued()}")
check("fallback: the sender failure is explained once in the log",
      len(wlog.warns) == 1
      and "could not start the uploader" in wlog.warns[0]
      and "sender start failed" in wlog.warns[0],
      str(wlog.warns))
check("fallback: the warning is self-report filtered, not queued as a bug",
      diagctl.diagupload.is_self_report(wlog.warns[0]),
      str(wlog.warns))
check("fallback: a non-running sender is not reported active",
      ctl3.status()["active"] is False, str(ctl3.status()))
check("fallback: the row does not promise sending with a dead sender",
      "nothing is being sent" in diagui.status_text(ctl3).lower(),
      diagui.status_text(ctl3))

# ---- no queue at all: counted, logged once, never dropped silently ----
tmp3 = tempfile.mkdtemp(prefix="hookip_ctl3_")
cfg4 = config.Config()
cfg4.diag_consent = True
cfg4.diag_consent_asked = True
wlog4 = _WarnLog()
ctl4 = diagctl.DiagController(cfg4, tmp3, wlog4)
with mock.patch.object(diagctl.DiagController, "_open",
                       side_effect=RuntimeError("queue denied")):
    ctl4.on_log("warn", 0, "www.example.com:443 refused")
    ctl4.on_log("warn", 0, "api.example.com:443 timed out")
check("fallback: an unavailable queue counts the dropped failures",
      ctl4.enabled_errors == 2, str(ctl4.enabled_errors))
check("fallback: an unavailable queue is reported ONCE",
      len(wlog4.warns) == 1
      and "could not open its report queue" in wlog4.warns[0]
      and "queue denied" in wlog4.warns[0],
      str(wlog4.warns))
check("fallback: an unavailable queue keeps nothing on disk",
      ctl4.queued() == 0, str(ctl4.queued()))

# ---- a sender whose thread is dead is not 'active' --------------------
tmp4 = tempfile.mkdtemp(prefix="hookip_ctl4_")
cfg5 = config.Config()
cfg5.diag_consent = True
cfg5.diag_consent_asked = True
ctl5 = diagctl.DiagController(cfg5, tmp4, _WarnLog())


class _DeadSender:
    streak = 0
    sent = 0
    failed = 0
    last_error = ""

    def running(self):
        return False

    def blocked(self):
        return False


ctl5.sender = _DeadSender()  # type: ignore[assignment]
check("fallback: a non-None dead sender is not reported active",
      ctl5.status()["active"] is False, str(ctl5.status()))
check("fallback: status text says nothing is being sent",
      "nothing is being sent" in diagui.status_text(ctl5).lower(),
      diagui.status_text(ctl5))

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
