"""ISOLATION for a suite that constructs a REAL App() - direct runs too.

tests/run_all.py's injected sitecustomize redirects hookip.config.APP_DIR
to a private Temp folder for every battery suite. A suite started by hand
(`python tests/<name>.py`) has no such backstop, and App() calls
Config.load() on the REAL %LOCALAPPDATA%\\HookIP\\settings.json: with an
isolated data-guard key the blob fails to decrypt and the user's file is
QUARANTINED to settings.json.bad.<ts> (measured: dozens of quarantines in
one day from the five App-building suites).

Call `isolate_app_dir("tag")` after the sys.path setup and BEFORE any
App is constructed. It is a no-op when the runner's backstop (or the
suite's own sandbox) already redirected the folder.
"""
import atexit
import os
import shutil
import sys
import tempfile


def stub_update_check():
    """Neutralise the quiet launch update check in a test process.

    App.__init__ arms `_update_recheck_tick` 6 s after start. A suite that
    pumps `root.update()` for longer than that (the header width/state gate
    runs ~10 s) and was started by hand - without the battery's netblock -
    let the tick reach GitHub for real, and the "v<version>" pill it set
    took header room. Measured: `python tests\\test_gesture_lag.py` on its
    own opened a connection to 140.82.112.5. A test must never touch the
    network (rule 15) and must not depend on what a live GitHub answered.
    The stub keeps the method's signature; call it again is a no-op."""
    from hookip import app as appmod
    if getattr(appmod.App.check_updates, "_hookip_test_stub", False):
        return

    def _no_check(self, manual=False) -> bool:
        return False

    _no_check._hookip_test_stub = True      # type: ignore[attr-defined]
    appmod.App.check_updates = _no_check


def isolate_app_dir(tag=""):
    """Point hookip.config at a private Temp folder unless already isolated.

    Returns the folder in use."""
    stub_update_check()
    from hookip import config as cfgmod
    local = os.environ.get("LOCALAPPDATA") or ""
    cur = os.path.abspath(str(cfgmod.APP_DIR))
    real = os.path.join(local, "HookIP") if local else ""
    # THE REAL FOLDER IS THE ONE _detect_app_dir() WOULD RETURN: the user's
    # %LOCALAPPDATA%\HookIP. A suite's own sandbox - or the runner's
    # backstop (a hookip_suite_data_* Temp folder) - sits elsewhere and is
    # kept as is. No LOCALAPPDATA: the app fell back to the home folder,
    # so redirect unconditionally.
    if real and os.path.normcase(cur) != os.path.normcase(
            os.path.abspath(real)):
        return cur
    d = tempfile.mkdtemp(prefix="hookip_suite_data_%s_" % (tag or "app"))
    atexit.register(shutil.rmtree, d, True)
    cfgmod.APP_DIR = d
    cfgmod.SETTINGS_PATH = os.path.join(d, "settings.json")
    appmod = sys.modules.get("hookip.app")
    if appmod is not None:
        setattr(appmod, "_APP_DIR", d)
        setattr(appmod, "SETTINGS_PATH", cfgmod.SETTINGS_PATH)
    return d
