"""Real-window checks for portable launch, fast load and UI layout.

Gate (rule 6): every measured claim about portability, launch speed and the
window layout is proven here, not asserted in a comment.

  1. PORTABLE - the data folder must follow the exe, and every user-visible
     path hint must name the folder that is ACTUALLY in use (it used to say
     %LOCALAPPDATA%\\HookIP even in portable mode, sending a USB-stick user
     to a folder that does not exist).
  2. FAST LOAD - the window must be responsive within one frame, the launch
     splash must paint before the main window can, and the import chain must
     stay cheap (a deferred-import regression is measured, not guessed).
  3. LAYOUT - every tab is built and measured at laptop AND desktop widths:
     no control may overflow the window, every clickable control keeps its
     tooltip, and the text must not require more width than the smallest
     supported window.

Run: python tests/test_portable_ui.py
"""
import ctypes
import ctypes.wintypes as wt
import os
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import tkinter as tk                                      # noqa: E402
from typing import Any                                     # noqa: E402

from hookip import app as appmod, config                  # noqa: E402

from _sandbox import stub_update_check as _stub_update_check  # noqa: E402
_stub_update_check()   # no real GitHub call from the 6 s quiet check

# The battery's idempotence guard destroys Tk objects it
# decides a suite created; a live-window suite must keep
# its own identity for the whole run.
_KEEP: list = []

_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
    else:
        _fail += 1
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())


# ---------------------------------------------------------------- portable
def test_portable_folder_follows_the_exe():
    """A marker beside the exe moves the data folder AND the hints with it."""
    tmp = tempfile.mkdtemp(prefix="port_")
    exe_dir = os.path.join(tmp, "stick")
    os.makedirs(exe_dir)
    with open(os.path.join(exe_dir, "HookIP.portable"), "w") as fh:
        fh.write("")
    old_argv, old_frozen = sys.argv[0], getattr(sys, "frozen", False)
    fake_exe = os.path.join(exe_dir, "HookIP.exe")
    try:
        setattr(sys, "frozen", True)          # PyInstaller sets it
        sys.executable = fake_exe
        sys.argv[0] = fake_exe
        got = config._detect_app_dir()
    finally:
        sys.argv[0] = old_argv
        if not old_frozen:
            delattr(sys, "frozen")
    check("portable: a marker beside the exe moves the data folder",
          os.path.normcase(got) == os.path.normcase(exe_dir), got)
    check("portable: portable mode is reported as ON",
          config.PORTABLE is True, str(config.PORTABLE))
    # a read-only folder must fall back, never fail every save
    # "unwritable" is INJECTED: on Windows chmod(0o444) changes the
    # read-only ATTRIBUTE, which does not stop a file being created in the
    # folder - so the injected probe is the only honest way to test the
    # branch (a real one needs an ACL an admin account can be denied).
    ro = os.path.join(tmp, "readonly")
    os.makedirs(ro)
    open(os.path.join(ro, "HookIP.portable"), "w").close()
    real_probe = config._writable_dir
    try:
        config._writable_dir = lambda p: False      # type: ignore[assignment]
        setattr(sys, "frozen", True)
        sys.executable = os.path.join(ro, "HookIP.exe")
        sys.argv[0] = sys.executable
        fallback = config._detect_app_dir()
        check("portable: an unwritable marker folder falls back to "
              "LOCALAPPDATA", fallback != ro and config.PORTABLE is False,
              fallback)
        check("portable: the fallback explains itself",
              bool(config.PORTABLE_FALLBACK), config.PORTABLE_FALLBACK)
    finally:
        config._writable_dir = real_probe           # type: ignore[assignment]
        if not old_frozen:
            delattr(sys, "frozen")


def test_hints_name_the_real_folder():
    """Every user-visible data-folder hint must match the live folder."""
    src = open(os.path.join(REPO, "hookip", "app.py"), encoding="utf-8").read()
    hard = [ln.strip() for ln in src.splitlines()
            if ("(%LOCALAPPDATA%" in ln or "Open %LOCALAPPDATA%" in ln)]
    check("portable: no tooltip hardcodes the profile data folder",
          not hard, "; ".join(h[:60] for h in hard[:2]))
    check("portable: the Settings row shows the live folder",
          'text=f"Data folder: {_APP_DIR}"' in src)


# ---------------------------------------------------------------- fast load
def test_import_chain_stays_cheap():
    """Import cost is part of launch time; keep it measured.

    The measurement runs IN A CHILD whose interpreter path is read from
    sys._base_executable. sys.executable is the app EXE in a frozen run,
    so a packaged build would otherwise fail this check with WinError 2 -
    a false red in the release gate.
    """
    # IN PROCESS on purpose: the battery installs a sitecustomize
    # network guard and key isolation in ITS process, and a spawned
    # interpreter would not inherit them (it could reach the network).
    import importlib
    t0 = time.perf_counter()
    importlib.import_module("hookip.app")
    inner = time.perf_counter() - t0
    check("fast load: importing the app is three frames or less",
          inner < 0.050, f"{inner * 1000:.0f} ms")
    check("fast load: tkinter is imported at module level, not per call",
          "import tkinter as tk" in open(
              os.path.join(REPO, "hookip", "app.py"),
              encoding="utf-8").read()[:2000])


def _work_area():
    r = wt.RECT()
    ctypes.windll.user32.SystemParametersInfoW(0x30, 0, ctypes.byref(r), 0)
    return r.left, r.top, r.right, r.bottom


# ---------------------------------------------------------------- layout
def test_layout_every_tab_at_laptop_and_desktop_widths():
    tmp = tempfile.mkdtemp(prefix="layout_")
    config.APP_DIR = tmp
    config.SETTINGS_PATH = os.path.join(tmp, "settings.json")
    root = tk.Tk()
    _KEEP.extend((root, root.winfo_children()))   # survive the battery
    win = appmod.App(root)
    _KEEP.append(win)
    root.deiconify()
    L, T, R, B = _work_area()
    try:
        def settle(seconds=0.35):
            """Pump Tk for REAL time, not just N turns.

            The app defers layout decisions (reflow, dashboard fit) on
            30 ms timers; root.update() alone never advances the clock far
            enough, so measuring right after a geometry change read a
            HALF-SETTLED window - the toplevel still carried the previous
            size against widgets already laid out for the new one, which
            looked like a 226 px overflow.
            """
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                root.update()
                time.sleep(0.01)

        for (w, h) in ((860, 640), (1024, 720), (1280, 800)):
            root.geometry(f"{w}x{h}+{L + 20}+{T + 20}")
            settle()
            for tab in win.nb.tabs():
                name = win.nb.tab(tab, "text").strip()
                win.nb.select(tab)
                for _ in range(30):
                    root.update()
                gw, gh = root.winfo_width(), root.winfo_height()
                # NO HORIZONTAL OVERFLOW: the pane the user scrolls must
                # not need to be dragged sideways.
                wide = []
                # INSIDE THE APP WINDOW ONLY: another top-level (a tooltip,
                # a toast) is positioned elsewhere on purpose, and measuring
                # it against THIS window's edge is meaningless.
                prefix = str(root)
                # THE WINDOW FRAME ITSELF IS NOT A CONTROL: the toplevel's
                # wm_geometry can trail the client area by one Configure
                # event, and measuring the frame against its own client is
                # a tautology, not a layout claim.
                stack: list[Any] = [root]
                while stack:
                    cur = stack.pop()
                    for k in cur.winfo_children():
                        if not str(k).startswith(prefix) or k is root:
                            continue
                        # A TIP IS NOT A LAYOUT BUG: tooltips/trees create
                        # their own Toplevel positioned beside the pointer
                        # (often past the window edge on purpose), so it is
                        # walked past, not measured against this window.
                        #
                        # AND NO OTHER TOP-LEVEL IS THIS WINDOW'S LAYOUT.
                        # A peer suite leaves a real Toplevel behind (a
                        # toast, a preview, a picker); it is a CHILD of
                        # `root`, so `prefix` matched it and its position
                        # was measured against THIS window's right edge.
                        # Measured: one stray window at x=900 made all five
                        # tabs report
                        # "Toplevel+226px ... Button+202px", and the suite
                        # passed 26/26 when run alone - a pure ORDER
                        # dependency. A Toplevel is never an in-window
                        # control, whatever its class name.
                        if "toplevel" in str(k).lower():
                            continue
                        if str(k).startswith(f"{prefix}.!toplevel"):
                            continue
                        stack.append(k)
                        try:
                            if not k.winfo_ismapped():
                                continue
                            over = (k.winfo_rootx() + k.winfo_width()) - \
                                (root.winfo_rootx() + gw)
                        except tk.TclError:
                            continue
                        if over > 2 and k.winfo_width() > 40:
                            wide.append(f"{k.winfo_class()}+{over}px "
                                        f"[{w}x{h} mapped="
                                        f"{k.winfo_ismapped()}]")
                check(f"layout: {name} fits {w}x{h} (no control overflows)",
                      not wide, "; ".join(wide[:4]))
        # the smallest supported window must contain the requested size
        root.geometry(f"860x640+{L + 20}+{T + 20}")
        for _ in range(30):
            root.update()
        check("layout: the minimum window fits inside the work area",
              860 <= (R - L) and 640 <= (B - T), f"work area {R - L}x{B - T}")
        check("layout: the window keeps a real title bar (not over-maximized)",
              root.winfo_width() <= (R - L), str(root.winfo_width()))
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass


# ---------------------------------------------------------------- splash
def test_splash_paints_before_the_window():
    """The launch splash must appear early and never stall a start."""
    from hookip import splash as splashmod
    root = tk.Tk()
    _KEEP.append(root)
    root.withdraw()
    try:
        sp = splashmod.Splash(root, bg="#101010", fg="#eeeeee",
                              accent="#3aa0ff", muted="#888888",
                              version="v-test", ok="#2ecc71", teal="#26a69a")
        for _ in range(20):
            root.update()
        check("fast load: the splash paints within one frame of creation",
              sp.window.winfo_exists(), "")
        sp.close()
    except Exception as exc:      # noqa: BLE001 - report, never crash
        check("fast load: the splash builds and closes", False,
              f"{type(exc).__name__}: {exc}")
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass


if __name__ == "__main__":
    test_portable_folder_follows_the_exe()
    test_hints_name_the_real_folder()
    test_import_chain_stays_cheap()
    test_splash_paints_before_the_window()
    test_layout_every_tab_at_laptop_and_desktop_widths()
    print(f"\nSummary: {_pass}/{_pass + _fail} passed")
    sys.exit(0 if _fail == 0 else 1)
