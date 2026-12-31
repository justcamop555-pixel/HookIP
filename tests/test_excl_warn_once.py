"""Gate: a configuration warning is given ONCE, not once per launch.

Rows 2-5 in the user's table were four IDENTICAL "*.local covers a TLD"
warnings from two launches. With error reporting on, a repeated warning is
also a repeated upload.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from hookip import config

tmp = tempfile.mkdtemp(prefix="warnonce_")
config.APP_DIR = tmp
config.SETTINGS_PATH = os.path.join(tmp, "settings.json")

import hookip.app as appmod

_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
        print(f"PASS {name}" + (f"  {detail}" if detail else ""))
    else:
        _fail += 1
        print(f"FAIL {name}" + (f"  {detail}" if detail else ""))


class _Log:
    def __init__(self):
        self.warns = []

    def warn(self, m):
        self.warns.append(m)

    def info(self, m):
        pass


def launch(pats):
    """One Start: a FRESH config, as a real relaunch would read."""
    cfg = config.Config.load()
    app = appmod.App.__new__(appmod.App)
    fake_log = _Log()
    # setattr: App declares these as its own types, so a direct assignment
    # of a stand-in is a type error even though the runtime is fine.
    object.__setattr__(app, "cfg", cfg)
    object.__setattr__(app, "log", fake_log)
    object.__setattr__(app, "_unusable_in_pac", lambda p: False)
    app._report_exclusions.__func__.__get__(app)(pats)
    return fake_log.warns


# REAL public TLDs. This fixture used to be ["*.local", "*.lan"] - the two
# entries shipped in DEFAULTS["excluded"] - so the suite proved that a
# stock install warns about its own defaults. Measured on the live project:
# 6 of 23 user reports were exactly those two sentences.
bad = ["*.com", "*.zip"]
w1 = launch(bad)
check("a TLD-wide exclusion warns on the first launch", len(w1) == 2,
      str(len(w1)))
w2 = launch(bad)
check("the SAME warning is not repeated on the next launch", not w2,
      f"{len(w2)} repeated")
w3 = launch(["localhost", "*.zip"])
check("a removed exclusion goes quiet", not w3, f"{len(w3)} warn(s)")
w4 = launch(bad)
check("re-adding a bad exclusion warns again", len(w4) == 1, str(len(w4)))

# the STOCK defaults must never warn: a fresh install has nothing wrong
with_defaults = launch(["localhost", "*.local", "*.lan", "127.0.0.1"])
check("the shipped default exclusions are quiet",
      not with_defaults, str(with_defaults)[:120])

# the advice must still reach the user the FIRST time, verbatim useful
check("the warning still explains the fix",
      w1 and "full domain" in w1[0], (w1[0][:60] if w1 else ""))
# globs that CLI NO_PROXY / ProxyOverride cannot express must warn too
_globs = launch(["example.*", "exa?ple", "a*.com"])
check("unrepresentable '*'/'?' exclusion globs warn",
      len(_globs) == 3
      and any("CLI NO_PROXY" in w and "'*'" in w for w in _globs)
      and any("'?'" in w and "CLI NO_PROXY" in w for w in _globs),
      str(_globs))
check("a clean '*.domain' exclusion is portable and does not warn",
      not launch(["*.example.com"]), str(launch(["*.example.com"])))

print(f"Summary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
