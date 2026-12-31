"""Gate: the consent preview must equal what the app actually sends.

The card showed a hand-written 4-field dict while the app sent 7 fields -
app_version, install_id and context were invisible to the user at the
moment they were asked to consent. This asserts shape equality against a
row built by the REAL path, so adding a field to the row fails here until
the preview shows it too.
"""
import json
import os
import sys
import tempfile
import types

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

from hookip import config, diagctl, diagui

_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
        print(f"PASS {name}" + (f"  {detail}" if detail else ""))
    else:
        _fail += 1
        print(f"FAIL {name}" + (f"  {detail}" if detail else ""))


tmp = tempfile.mkdtemp(prefix="prev_")
config.APP_DIR = tmp
config.SETTINGS_PATH = os.path.join(tmp, "settings.json")

cfg = config.Config()
cfg.diag_consent = True
cfg.diag_consent_asked = True
ctl = diagctl.DiagController(cfg, os.path.join(tmp, "logs"))
ctl.start()
ctl.on_log("error", 0,
           "www.youtube.com:443 failed after TimeoutError; "
           "signed in as alice@school.edu on C:\\Users\\alice\\Desktop")
assert ctl.queue is not None, "the queue must be open while consent is granted"
real = ctl.queue.snapshot()[0]
shown = json.loads(diagui.sample_payload(ctl._salt, ctl._context(),
                                         ctl.install_id()))
ctl.stop()

check("the preview has exactly the fields a real row has",
      set(shown) == set(real),
      f"missing={sorted(set(real) - set(shown))} extra={sorted(set(shown) - set(real))}")
check("the preview shows the context", "context" in shown, str(shown.get("context")))
check("the preview shows the install id", "install_id" in shown)
check("the preview shows the app version", "app_version" in shown)
check("the preview shows the error class", shown.get("exc") == "TimeoutError")
check("the preview is scrubbed like the real thing",
      "youtube" not in json.dumps(shown) and "alice" not in json.dumps(shown),
      shown.get("msg", "")[:60])
check("the preview is valid JSON a user can read", isinstance(shown, dict))

# the install id in the preview must be the REAL one, not a placeholder
check("the preview does not fake the install id",
      shown.get("install_id") == real.get("install_id"),
      f"{shown.get('install_id')} vs {real.get('install_id')}")

# THE CONTEXT MUST READ THE REAL SETTING NAME. Config has `doh_enabled`
# (default True); _context() asked for `doh`, so getattr's False default
# labelled EVERY uploaded report "doh off" — including rows whose own
# message said "DoH failed for ..." / "Secure DNS (DoH) unreachable".
check("the context reports DoH ON when the config enables it",
      "doh on" in ctl._context(), ctl._context())
cfg.doh_enabled = False
check("the context reports DoH off when the config disables it",
      "doh off" in ctl._context(), ctl._context())
cfg.doh_enabled = True
# a duck-typed config that only carries the old `doh` attribute still works
_old_cfg = ctl.cfg
ctl.cfg = types.SimpleNamespace(strategy="smart", proxy_mode="manual",
                                doh=True)
check("the context still accepts a config with only the old doh flag",
      "doh on" in ctl._context(), ctl._context())
ctl.cfg = _old_cfg

# building the sample must not touch the disk
stray = [f for f in os.listdir(os.getcwd()) if f.endswith(".tmp")]
check("building the preview writes no stray file", not stray, str(stray))

print(f"\nSummary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
