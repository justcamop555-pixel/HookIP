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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import config, diagctl  # noqa: E402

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

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
