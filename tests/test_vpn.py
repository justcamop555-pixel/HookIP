"""Tests for hookip.vpn (WARP detection), notify cooldown, and the
tooltip disabled-widget policy.

vpn.detect is tested with stubbed subprocess (tasklist / warp-cli) so
the real machine's state never matters; the verified output wordings
('Status update: Connected', 'Mode: WarpWithDnsOverHttps') are taken
from the installed CLI.
"""
import os
import re
import shutil as _shutil
import sys
import tempfile
import threading
import types
import unittest.mock as mock

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import vpn as vpndetect   # noqa: E402
from hookip import notify             # noqa: E402

# The suite stubs subprocess (tasklist/warp-cli): force the fallback
# path so the real native snapshot does not decide test outcomes.
vpndetect._NATIVE_ENUM = False


def fake_run(images=(), warp_status=None, settings_out=None, fail=False):
    """vpn.subprocess.run stub. warp_status is the REAL wording of
    `warp-cli status`; fail=True simulates a command crash (raise)."""
    def run(cmd, **kw):
        if fail:
            raise OSError("spawn failed")
        if cmd and cmd[0] == "tasklist":
            rows = "".join(
                f'"{img}","123","Console","1","1,000 K"\n' for img in images)
            return types.SimpleNamespace(returncode=0, stdout=rows)
        if cmd and cmd[1] == "status":
            if warp_status is None:
                raise OSError("no warp-cli")   # CLI missing
            return types.SimpleNamespace(returncode=0, stdout=warp_status, stderr="")
        # warp-cli settings
        return types.SimpleNamespace(returncode=0, stdout=settings_out or "",
                                     stderr="")
    return run


CONNECTED = "Status update: Connected\nNetwork: healthy\nSuccess"
DISCONNECTED = "Status update: Disconnected\nReason: Settings Changed\nSuccess"
OLD_CONNECTED = "Status: Connected\nSuccess"          # older CLI wording
SETTINGS_FULL = "(user set)\tMode: WarpWithDnsOverHttps\n"


# ---- 1. detection: nothing, installed-but-off, connected, unknown -------
with mock.patch.object(vpndetect.subprocess, "run", fake_run(images=())):
    check("no VPN processes -> None", vpndetect.detect(force=True) is None)

for img in vpndetect._WARP_IMAGES:
    with mock.patch.object(
            vpndetect.subprocess, "run",
            fake_run(images=(img,), warp_status=CONNECTED,
                     settings_out=SETTINGS_FULL)):
        st = vpndetect.detect(force=True)
        check(f"WARP CONNECTED detected via {img}", st is not None and
              st["kind"] == "cloudflare-warp", str(st))
        check(f"full-tunnel mode parsed ({img})", (st or {}).get("mode") == "full")
        break

# service running but VPN switched OFF must NOT claim anything is up
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("warp-svc.exe",), warp_status=DISCONNECTED)):
    st = vpndetect.detect(force=True)
    check("running service + disconnected -> neutral 'off' state",
          st is not None and st.get("mode") == "off" and
          st.get("detail") == "installed, not connected", str(st))
    check("off-state why says HookIP does the real work",
          "doing the real work" in vpndetect.why_text(st))

# service running but status UNKNOWABLE (CLI missing / weird output):
# say nothing rather than guess
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("Cloudflare WARP.exe",), warp_status=None)):
    check("warp-cli missing -> None (never guess)",
          vpndetect.detect(force=True) is None)
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("Cloudflare WARP.exe",),
                 warp_status="some future output format")):
    check("unrecognized status wording -> None (never guess)",
          vpndetect.detect(force=True) is None)

with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("chrome.exe", "explorer.exe"))):
    check("unrelated processes -> None", vpndetect.detect(force=True) is None)

# proxy mode: connected + WarpProxy settings marker
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("warp-svc.exe",), warp_status=CONNECTED,
                 settings_out="Mode: WarpProxy")):
    st = vpndetect.detect(force=True)
    check("WARP proxy mode parsed", (st or {}).get("mode") == "proxy", str(st))
    check("proxy-mode why admits SOCKS5, does NOT advertise chaining",
          "SOCKS5" in vpndetect.why_text(st) and
          "Upstream proxy" not in vpndetect.why_text(st),
          vpndetect.why_text(st))

# connected but mode unreadable -> own neutral text, NEVER full-tunnel text
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("warp-svc.exe",), warp_status=CONNECTED,
                 settings_out="totally different format")):
    st = vpndetect.detect(force=True)
    check("unknown mode kept distinct", (st or {}).get("mode") is None, str(st))
    w = vpndetect.why_text(st)
    check("unknown mode gets NEUTRAL text (not the full-tunnel claim)",
          "mode could not be determined" in w and
          "add nothing" not in w, w)

# old CLI wording still recognized
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("warp-svc.exe",), warp_status=OLD_CONNECTED,
                 settings_out=SETTINGS_FULL)):
    check("older CLI 'Status: Connected' recognized",
          vpndetect.detect(force=True) is not None and
          (vpndetect.detect() or {}).get("mode") == "full")

# subprocess crash paths: TimeoutExpired (SubprocessError) and OSError
# must BOTH yield None — the old code let TimeoutExpired escape
class FakeTimeout(Exception):
    pass


def crashing_run(cmd, **kw):
    raise subprocess.TimeoutExpired(cmd=cmd, timeout=1)


import subprocess  # noqa: E402
with mock.patch.object(vpndetect.subprocess, "run", crashing_run):
    check("TimeoutExpired swallowed (tasklist + warp-cli)",
          vpndetect.detect(force=True) is None)
with mock.patch.object(vpndetect.subprocess, "run",
                       fake_run(images=("warp-svc.exe",), fail=True)):
    check("spawn OSError swallowed", vpndetect.detect(force=True) is None)


# ---- 2. cache: confident 5 min, failure 20 s, single in-flight probe ----
calls = {"n": 0}
base = fake_run(images=(), warp_status=None)


def counting_run(cmd, **kw):
    calls["n"] += 1
    return base(cmd, **kw)


with mock.patch.object(vpndetect.subprocess, "run", counting_run):
    vpndetect.detect(force=True)          # confident no-VPN: 5 min TTL
    first = calls["n"]
    vpndetect.detect()                    # cached
    check("confident result cached (no re-probe)", calls["n"] == first)
    vpndetect.detect(force=True)
    check("force=True re-probes", calls["n"] > first)

# a FAILED probe (tasklist crash) must expire in ~20 s, not 5 min
calls["n"] = 0
with mock.patch.object(vpndetect.subprocess, "run",
                       fake_run(images=("warp-svc.exe",), fail=True)):
    vpndetect.detect(force=True)          # None, NOT confident -> 20 s
    # honest assertion (the old `is None or True` was a literal
    # always-true false positive): a failed probe must not leave a
    # stale or confident answer reachable through peek()
    check("failed probe returns None", vpndetect.peek() is None,
          str(vpndetect.peek()))
import time as _time
# simulate the 20 s TTL passing by poking the cache timestamps
with mock.patch.object(vpndetect, "subprocess", types.SimpleNamespace(
        run=fake_run(images=("warp-svc.exe",), warp_status=CONNECTED,
                     settings_out=SETTINGS_FULL))):
    with vpndetect._cache_lock:
        assert vpndetect._cache is not None   # detect() above populated it
        state, at, _ttl = vpndetect._cache
        vpndetect._cache = (state, at - 25.0, _ttl)   # expire the failure
    st = vpndetect.detect()
    check("failed answer expires fast: VPN noticed 25 s later",
          st is not None and st.get("mode") == "full", str(st))

# single in-flight probe: N threads on an expired cache -> ONE probe
calls["n"] = 0
slow_base = fake_run(images=(), warp_status=None)


def slow_run(cmd, **kw):
    calls["n"] += 1
    _time.sleep(0.05)
    return slow_base(cmd, **kw)


with mock.patch.object(vpndetect.subprocess, "run", slow_run):
    vpndetect.detect(force=True)
    calls["n"] = 0
    with vpndetect._cache_lock:
        st0, at0, ttl0 = vpndetect._cache
        vpndetect._cache = (st0, at0 - 999.0, ttl0)   # expire
    results = []
    def worker():
        results.append(vpndetect.detect())
    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    check("8 concurrent waiters -> ONE probe", calls["n"] == 1,
          str(calls["n"]))
    check("all waiters got the same answer",
          all(r is None for r in results), str(results))


# ---- 3. why_text honesty -------------------------------------------------
check("full-tunnel why says encryption already handled",
      "already encrypted" in vpndetect.why_text(
          {"kind": "cloudflare-warp", "mode": "full", "detail": "full tunnel"})
      and "add nothing" in vpndetect.why_text(
          {"kind": "cloudflare-warp", "mode": "full", "detail": "full tunnel"}))
check("why_text(None) empty", vpndetect.why_text(None) == "")


# ---- 4. notify cooldown --------------------------------------------------
fired = []
with mock.patch.object(notify.subprocess, "Popen",
                       lambda *a, **k: fired.append(a)), \
       mock.patch.object(notify.os, "remove", lambda p: None), \
       mock.patch.object(notify.threading, "Thread",
                         lambda **k: types.SimpleNamespace(
                             start=lambda: None)):
    notify._live_ps.clear() # a test must never count real children
    notify.reset_cooldown()
    notify.reset_cooldown()
    ok1 = notify.notify("T", "same message")
    ok2 = notify.notify("T", "same message")
    ok3 = notify.notify("T", "different message")
    ok4 = notify.notify("T", "same message", force=True)
    check("first toast fires", ok1 is True)
    check("identical toast within cooldown suppressed", ok2 is False)
    check("different message still fires", ok3 is True)
    check("force=True bypasses cooldown", ok4 is True)
    ok5 = notify.notify("T", "same message", cooldown_s=0)
    check("cooldown_s=0 disables dedupe", ok5 is True)
    notify.reset_cooldown()
    ok6 = notify.notify("T", "same message")
    check("reset_cooldown allows again", ok6 is True)

# ---- 4b. notify script content (EncodedCommand - the weak-spot round
# removed the temp .ps1: the script rides base64 on the command line)
import base64 as _b64
_captures = []
try:
    def _capture(*args, **kw):
        _captures.append(args[0] if args else kw.get("args", []))

    with mock.patch.object(notify.subprocess, "Popen", _capture):
        def script(n_expected):
            assert len(_captures) == n_expected, (len(_captures), n_expected)
            args = _captures[-1]
            assert "-EncodedCommand" in args, args
            enc = args[args.index("-EncodedCommand") + 1]
            return _b64.b64decode(enc).decode("utf-16-le")

        notify.reset_cooldown()
        check("toast with expiration fires",
              notify.notify("E", "b", expiration_min=15) is True)
        txt = script(1)
        check("expiration line present in the encoded script",
              "$toast.ExpirationTime = [System.DateTimeOffset]::Now."
              "AddMinutes(15.0)" in txt, txt[-300:])
        check("no-expiration toast omits the line",
              notify.notify("E2", "b") is True
              and "ExpirationTime" not in script(2))
        check("control chars stripped from message",
              notify.notify("E3 \x00\x07bad", "m \x01") is True
              and "\x00" not in script(3) and "\x07" not in script(3)
              and "\x01" not in script(3))
        # legal whitespace survives the strip: tab kept in the script
        check("tab kept, C0 controls gone",
              notify.notify("E4", "a\tb\nc") is True
              and "a\tb\nc" in script(4))
        # a FAILED spawn must not burn the cooldown (the dedupe record is
        # written only after the toast actually went out)
        notify.reset_cooldown()
        def _failing(*a, **k):
            raise OSError("no powershell")
        with mock.patch.object(notify.subprocess, "Popen", _failing):
            check("failed spawn reports False",
                  notify.notify("F", "m") is False)
        check("retry after failed spawn still fires",
              notify.notify("F", "m") is True)

        # silent=True: the audio element is replaced, script still valid
        notify.reset_cooldown()
        check("silent toast fires", notify.notify("S", "m", silent=True))
        stxt = script(len(_captures))
        check("silent toast embeds silent audio",
              '<audio silent="true"/>' in stxt and
              "Notification.Default" not in stxt, stxt[-200:])
        check("normal toast keeps the default sound",
              notify.notify("S2", "m") is True and
              'ms-winsoundevent:Notification.Default' in script(len(_captures)))
finally:
    pass   # no temp files to clean (EncodedCommand writes nothing)

# ensure_protocol: a missing exe must be skipped, not registered (a toast
# click then popped Windows' 'How do you want to open this?' error)
try:
    import winreg
    opened = []
    class _K:
        def __enter__(self): opened.append(1); return self
        def __exit__(self, *a): return False
    with mock.patch("winreg.CreateKey", lambda *a, **k: _K()),          mock.patch("winreg.SetValueEx", lambda *a, **k: None):
        r_missing = notify.ensure_protocol(
            os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "does_not_exist.exe"))
        check("ensure_protocol skips a missing exe", r_missing is False
              and not opened, str(opened))
        r_ok = notify.ensure_protocol(__file__)
    check("ensure_protocol registers an existing exe",
          r_ok is True and opened == [1, 1], str(opened))
except ImportError:
    print("SKIP ensure_protocol checks (no winreg)")

# sys_executable: the dev run resolves the PROJECT HookIP.exe (so the
# toast protocol points at the built exe, not python.exe); a frozen run
# resolves the RUNNING exe
# sys.frozen is set by the pyinstaller bootloader, not declared in
# sysmodule.c — go through __dict__ so the type checker does not flag it
_old_frozen = getattr(sys, "frozen", None)
try:
    sys.__dict__.pop("frozen", None)
    dev = notify.sys_executable()
    check("sys_executable (dev) points at the project exe",
          os.path.basename(dev) == "HookIP.exe" and
          dev.startswith(os.path.dirname(os.path.dirname(
              os.path.abspath(notify.__file__)))), dev)
    sys.__dict__["frozen"] = True
    frozen = notify.sys_executable()
    check("sys_executable (frozen) points at the running exe",
          frozen == sys.executable, frozen)
finally:
    if _old_frozen is not None:
        sys.__dict__["frozen"] = _old_frozen
    else:
        sys.__dict__.pop("frozen", None)

# ---- 5. tooltip policy: DISABLED widgets still get their tip ------------
try:
    import tkinter as tk
    from tkinter import ttk
    assert tk is not None
    from hookip.tooltips import Tooltip
    root = tk.Tk()
    root.withdraw()
    btn = tk.Button(root, text="x", state="disabled")
    tip = Tooltip(btn, "helpful text")
    tip._show()
    check("disabled widget shows its tooltip", tip._tip is not None)
    if tip._tip:
        lbl = tip._tip.children[list(tip._tip.children)[0]]
        tip._hide()
        tip2 = Tooltip(btn, "normal", disabled_text="why disabled")
        tip2._show()
        assert tip2._tip is not None           # _show() created it
        lbl2 = tip2._tip.children[list(tip2._tip.children)[0]]
        check("disabled_text override used",
              "why disabled" in lbl2.cget("text"), lbl2.cget("text"))
        tip2._hide()
    btn2 = tk.Button(root, text="y")
    tip3 = Tooltip(btn2, "enabled tip")
    tip3._show()
    check("enabled widget unchanged", tip3._tip is not None)
    tip3._hide()
    # empty tooltip text must NOT open an empty hover box (the stat
    # cards use tips.get(key, "") — a missing entry used to render a
    # blank rectangle on hover)
    tip4 = Tooltip(tk.Button(root, text="z"), "")
    tip4._show()
    check("empty tooltip text renders nothing", tip4._tip is None)
    tip5 = Tooltip(tk.Button(root, text="z"), "   ")
    tip5._show()
    check("whitespace-only tooltip renders nothing", tip5._tip is None)
    # NotebookTips._show must never raise — even after the notebook is
    # destroyed between the schedule and the callback (its docstring
    # promises this; the unguarded version took the app down on teardown)
    from hookip.tooltips import NotebookTips
    nb = ttk.Notebook(root)
    nbtips = NotebookTips(nb, ["tab one", "tab two"])
    # cancel the pending fade/hide 'after' timers FIRST: firing them after
    # destroy makes Tk print 'invalid command name' noise to stderr on
    # every battery run (the callbacks belong to destroyed widgets)
    for aid in root.tk.call("after", "info"):
        try:
            root.after_cancel(aid)
        except Exception:
            pass
    root.destroy()          # notebook gone; the scheduled callback may still fire
    try:
        nbtips._show(0)     # must be swallowed, not raised
        check("NotebookTips._show after destroy raises nothing", True)
    except Exception as exc:
        check("NotebookTips._show after destroy raises nothing", False, repr(exc))
except Exception as exc:        # headless CI (ImportError or TclError): skip, never fail
    print("SKIP tkinter tooltip checks:", exc)

# ---- 5b. animated tooltips: fade completes, internal crossings, orphans --
try:
    import tkinter as tk
    import time as _time
    import types as _types
    import unittest.mock as _umock
    from hookip import tooltips as _tt
    from hookip.tooltips import Tooltip as _Tooltip
    _root2 = tk.Tk()
    _root2.withdraw()

    # 1) the fade finishes at full opacity (an interrupted fade must not
    #    leave a ghost tip invisible at alpha 0)
    _tipa = _Tooltip(tk.Button(_root2, text="fade"), "animated")
    _tipa._show()
    _win = _tipa._tip
    check("animated tip exists", _win is not None)
    if _win:
        # the first fade step runs synchronously inside _show(), so the
        # alpha on return is at most one step in (1/6) — the point of the
        # check is 'did NOT show at full opacity instantly'
        check("fade starts below half opacity",
              _win.wm_attributes("-alpha") <= 0.5,
              str(_win.wm_attributes("-alpha")))
        for _ in range(15):          # ~450 ms of event-loop ticks
            _time.sleep(0.03)
            _root2.update()
        check("fade reaches full opacity",
              _win.wm_attributes("-alpha") == 1.0,
              str(_win.wm_attributes("-alpha")))
        _tipa._hide()

    # 2) Leave-guard: a crossing ONTO A CHILD (dashboard stat card → its
    #    number label) must NOT cancel the tip; a real Leave must
    _frame = tk.Frame(_root2, width=80, height=40)
    _inner = tk.Label(_frame, text="num")
    _ct = _Tooltip(_frame, "card tip")
    _ct._show()
    check("card tip shown", _ct._tip is not None)
    fake_leave = _types.SimpleNamespace(type="Leave", x_root=0, y_root=0)
    with _umock.patch.object(_frame, "winfo_containing",
                             lambda x, y: _inner):
        _ct._hide(fake_leave)
    check("Leave onto an inner child keeps the tip", _ct._tip is not None)
    with _umock.patch.object(_frame, "winfo_containing",
                             lambda x, y: None):
        _ct._hide(fake_leave)
    # HOVER COAST: an exit inside the minimum visible time is not obeyed
    # at once (a 1-pixel drift must not make a tip flicker); the deferred
    # exit check runs after it and, with the pointer really gone, hides it
    for _ in range(40):
        _time.sleep(0.02)
        _root2.update()
    # the window is PARKED (withdrawn) for reuse, not destroyed - "hidden"
    # now means not shown, which is what the user can observe
    check("real Leave (pointer outside) hides the tip",
          not getattr(_ct, "_tip_shown", False))
    check("a hidden tip window is withdrawn, not left on screen",
          _ct._tip is None or not _ct._tip.winfo_viewable())

    # 3) orphan fix: a Toplevel whose construction fails mid-way must be
    #    destroyed, not leaked as an unreferenced ghost window
    class _BadTip(tk.Toplevel):
        # base types the parameter None (its sentinel default) — the
        # override must accept the same
        def wm_overrideredirect(self, boolean=None):
            raise tk.TclError("simulated mid-construction failure")
    _tipx = _Tooltip(tk.Button(_root2, text="x"), "orphan test")
    with _umock.patch.object(_tt.tk, "Toplevel", _BadTip):
        _tipx._show()
    check("failed construction leaves no orphan tip", _tipx._tip is None)
    _root2.destroy()
except Exception as exc:        # headless CI: skip, never fail
    print("SKIP animated tooltip checks:", exc)

# ---- 6. 'tooltips everywhere': dynamic status controls keep their tips --
# A previous build promised tooltips on every control but missed five
# dynamic widgets (update_label, port_hint, port_avail, frag_hint,
# vpn_pill). This scan re-checks each creation site in app.py for a
# Tooltip(self.<attr>, ...) call in the block that follows it — a
# regression (tip deleted in a refactor) fails here.
_app_src = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hookip", "app.py"),
    encoding="utf-8").read()
for _attr in ("update_label", "port_hint", "port_avail", "frag_hint",
              "vpn_pill"):
    _m = re.search(rf"self\.{_attr}\s*=\s*(?:tk|ttk)\.\w+\([^;]*?\)\n",
                   _app_src, re.S)
    _has_tip = False
    if _m:
        _tail = _app_src[_m.end():_m.end() + 900]
        _has_tip = re.search(rf"Tooltip\(\s*self\.{_attr}[,)]", _tail) is not None
    check(f"tooltip present on self.{_attr}", _has_tip)
# diag buttons must not KeyError when a button is added without a tip
check("diag button tips use .get (no KeyError on a missing entry)",
      "Tooltip(b, tips.get(text, text))" in _app_src)

# ---- 7. multi-VPN registry ------------------------------------------------
# The registry recognizes more than WARP; confirmable VPNs are confirmed
# by their own CLI before any 'connected' claim, and everything else is
# reported HONESTLY as 'running, state unknown'.

def reg_run(images, cli_outputs):
    """Stub for the registry probes: tasklist returns `images`; any CLI
    whose basename is a key of `cli_outputs` returns that text."""
    def run(cmd, **kw):
        if cmd and str(cmd[0]).lower().endswith("tasklist"):
            rows = "".join(
                f'"{img}","123","Console","1","1,000 K"\n' for img in images)
            return types.SimpleNamespace(returncode=0, stdout=rows)
        base = os.path.basename(str(cmd[0])).lower()
        for k, v in cli_outputs.items():
            if base.startswith(k):
                if v is None:
                    raise OSError("cli missing")
                return types.SimpleNamespace(returncode=0, stdout=v, stderr="")
        raise OSError("unexpected command")
    return run


def fake_cli_path(mapping):
    return lambda names, fallback_paths=(): mapping.get(names[0])


def reg_detect(images, cli_outputs, cli_map):
    with mock.patch.object(vpndetect.subprocess, "run",
                           reg_run(images, cli_outputs)), \
         mock.patch.object(vpndetect, "_cli_path", fake_cli_path(cli_map)):
        return vpndetect.detect(force=True)


WG = {"wg": r"C:\fake\wg.exe"}
MV = {"mullvad": r"C:\fake\mullvad.exe"}
TS = {"tailscale": r"C:\fake\tailscale.exe"}
PIA = {"piactl": r"C:\fake\piactl.exe"}

# WireGuard: tunnel up / gui-only / CLI missing
st = reg_detect(("wireguard.exe",), {"wg": "interface: home\n  ..."}, WG)
check("wireguard tunnel up -> connected",
      st and st["kind"] == "wireguard" and st["connected"] is True and
      st["mode"] == "full", str(st))
check("wireguard why explains routes-per-config",
      "routes" in vpndetect.why_text(st), vpndetect.why_text(st))
st = reg_detect(("wireguard.exe",), {"wg": ""}, WG)
check("wireguard empty wg show -> installed, not connected",
      st and st["mode"] == "off" and st["connected"] is False, str(st))
st = reg_detect(("wireguard.exe",), {"wg": ""}, {})
check("wireguard CLI missing -> honest state unknown",
      st and st["connected"] is None and "state unknown" in st["detail"],
      str(st))

# Mullvad: connected / disconnected / 'Connecting' stays unknown
st = reg_detect(("mullvadd.exe",),
                {"mullvad": "Connected to se-mma-wg-001"}, MV)
check("mullvad connected -> full tunnel",
      st and st["kind"] == "mullvad" and st["connected"] is True, str(st))
st = reg_detect(("mullvadd.exe",), {"mullvad": "Disconnected"}, MV)
check("mullvad disconnected -> off",
      st and st["mode"] == "off", str(st))
st = reg_detect(("mullvadd.exe",),
                {"mullvad": "Connecting to se-mma-wg-001"}, MV)
check("mullvad 'Connecting' is NOT claimed as connected",
      st and st["connected"] is None, str(st))

# Tailscale: mesh connected / self-offline / logged out / unreadable
st = reg_detect(("tailscaled.exe",),
                {"tailscale": "100.64.0.1  myhost  user@  -"}, TS)
check("tailscale connected -> mesh routing detail",
      st and st["kind"] == "tailscale" and st["connected"] is True and
      "mesh" in st["detail"], str(st))
check("tailscale why explains MESH vs exit node",
      "MESH" in vpndetect.why_text(st) and "exit node" in
      vpndetect.why_text(st), vpndetect.why_text(st))
st = reg_detect(("tailscaled.exe",),
                {"tailscale": "100.64.0.1  myhost  user@  offline"}, TS)
check("tailscale self-offline -> NOT connected",
      st and st["connected"] is False, str(st))
st = reg_detect(("tailscaled.exe",),
                {"tailscale": "Logged out."}, TS)
check("tailscale logged out -> off", st and st["mode"] == "off", str(st))
st = reg_detect(("tailscaled.exe",),
                {"tailscale": "Failed to connect to local Tailscale daemon"},
                TS)
check("tailscale daemon unreadable -> state unknown",
      st and st["connected"] is None, str(st))

# PIA
st = reg_detect(("piactl.exe",), {"piactl": "Connected\n"}, PIA)
check("pia connected -> full tunnel",
      st and st["kind"] == "pia" and st["connected"] is True, str(st))
st = reg_detect(("piactl.exe",), {"piactl": "Disconnected\n"}, PIA)
check("pia disconnected -> off", st and st["mode"] == "off", str(st))

# Presence-only VPNs (no CLI): running, state unknown — never a claim
for kind, img in (("nordvpn", "nordvpn.exe"), ("protonvpn", "protonvpn.exe"),
                  ("expressvpn", "expressvpn.exe"),
                  ("surfshark", "surfshark.exe"),
                  ("openvpn", "openvpn.exe")):
    st = reg_detect((img,), {}, {})
    check(f"{kind} presence-only -> state unknown",
          st and st["kind"] == kind and st["connected"] is None and
          "state unknown" in st["detail"], str(st))
    w = vpndetect.why_text(st)
    check(f"{kind} why stays CONDITIONAL (never a stated claim)",
          "If its full-tunnel mode is on" in w and
          "could not read whether" in w, w)

# registry order: WARP wins when several VPNs run at once (its status
# is confirmed; wireguard.exe's presence never even gets consulted)
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("wireguard.exe", "warp-svc.exe"),
                 warp_status=CONNECTED, settings_out=SETTINGS_FULL)):
    st = vpndetect.detect(force=True)
check("WARP has registry priority over wireguard",
      st is not None and st["kind"] == "cloudflare-warp", str(st))

# WARP stays 'never guess': service present + CLI missing -> None
# (NOT a presence-only answer — the service always runs when installed)
st = reg_detect(("warp-svc.exe",), {"warp-cli": None}, {})
check("warp service without CLI still yields None", st is None, str(st))

# word-boundary fix: a 'disconnected' inside an unrelated error line must
# NOT overrule an actual 'Status: Connected'
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("warp-svc.exe",), warp_status=(
            "Error: the last session was disconnected unexpectedly\n"
            "Status: Connected\n"), settings_out=SETTINGS_FULL)):
    st = vpndetect.detect(force=True)
    check("error-line 'disconnected' does not overrule Connected",
          st is not None and st.get("mode") == "full", str(st))

# an OFF vpn does not hide a CONNECTED one running alongside it
with mock.patch.object(
        vpndetect.subprocess, "run",
        reg_run(("wireguard.exe", "warp-svc.exe"),
                {"wg": "interface: home\n  ...", "warp-cli":
                 "Status update: Disconnected\nSuccess"})), \
     mock.patch.object(vpndetect, "_cli_path",
                       fake_cli_path({"wg": r"C:\fake\wg.exe"})):
    st = vpndetect.detect(force=True)
check("OFF warp does not hide connected wireguard",
      st is not None and st["kind"] == "wireguard" and
      st["connected"] is True, str(st))
# ... and when NOTHING else is up, the confirmed-OFF state is reported.
# warp-cli is resolved through _cli_path now (it is NOT on PATH on a
# normal WARP install), so the fake resolves it like every other CLI.
with mock.patch.object(
        vpndetect.subprocess, "run",
        reg_run(("warp-svc.exe",),
                {"warp-cli": "Status update: Disconnected\nSuccess"})), \
     mock.patch.object(vpndetect, "_cli_path",
                       fake_cli_path({"warp-cli": r"C:\fake\warp-cli.exe"})):
    st = vpndetect.detect(force=True)
check("warp-only off state still reported",
      st is not None and st.get("mode") == "off" and
      st["kind"] == "cloudflare-warp", str(st))
# WARP'S CLI IS NOT ON PATH: it lives in the install folder. A bare
# ["warp-cli", ...] raised FileNotFoundError, the confirm said "unknown",
# and a CONNECTED WARP was never reported ("turned on, not detected").
_seen_args = {}


def _capture_cli(names, fallback_paths=()):
    _seen_args["names"] = list(names)
    _seen_args["paths"] = list(fallback_paths)
    return r"C:\fake\warp-cli.exe"


with mock.patch.object(vpndetect, "_cli_path", _capture_cli):
    _warp_exe = vpndetect._warp_cli()
check("warp: warp-cli is resolved from its install folder",
      _warp_exe is not None and "warp-cli" in _seen_args.get("names", [])
      and any("Cloudflare WARP" in s for s in _seen_args.get("paths", [])),
      str(_seen_args.get("paths"))[:120])
check("warp: the adapter name variant without a space is matched",
      "cloudflarewarp" in vpndetect._ADAPTER_MARKERS["cloudflare-warp"],
      str(vpndetect._ADAPTER_MARKERS["cloudflare-warp"]))
# an UNREGISTERED VPN is still noticed when its tunnel adapter is UP
_vendor_out = (
    "Windows IP Configuration\r\n\r\n"
    "Unknown adapter Windscribe VPN:\r\n\r\n"
    "   Connection-specific DNS Suffix  . :\r\n"
    "   IPv4 Address. . . . . . . . . . . : 10.68.0.2\r\n"
    "   Default Gateway . . . . . . . . . : 0.0.0.0\r\n"
    "\r\n")
with mock.patch.object(vpndetect.subprocess, "run",
                       lambda *a, **k: types.SimpleNamespace(
                           returncode=0, stdout=_vendor_out, stderr="")):
    _vend = vpndetect._vendor_adapter_up()
check("vpn: an unregistered vendor adapter that is UP is detected",
      _vend is not None and "Windscribe" in _vend[0], str(_vend))
#... and an adapter that is DOWN is not claimed
_vendor_down = _vendor_out.replace("10.68.0.2", "169.254.10.10")
with mock.patch.object(vpndetect.subprocess, "run",
                       lambda *a, **k: types.SimpleNamespace(
                           returncode=0, stdout=_vendor_down, stderr="")):
    _vend2 = vpndetect._vendor_adapter_up()
# An APIPA address means the adapter is NOT a live tunnel. It is still
# EVIDENCE that the VPN is installed — that is what makes "installed but
# not connected" reportable — so the answer is (name, up=False), never
# None and never True. (None here would silently drop the very fact the
# Diagnostics tab needs: this machine HAS that VPN.)
check("vpn: an APIPA (media disconnected) adapter is not claimed up",
      _vend2 is not None and _vend2[1] is False, str(_vend2))
# an unreadable WARP status does not hide a presence-only answer either
st = reg_detect(("nordvpn.exe", "warp-svc.exe"), {"warp-cli": None}, {})
check("unreadable warp does not hide nordvpn presence answer",
      st is not None and st["kind"] == "nordvpn" and
      st["connected"] is None, str(st))

# peek() must return a COPY (the old version handed out the shared
# cache dict — a caller mutation silently corrupted the cache)
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("warp-svc.exe",), warp_status=CONNECTED,
                 settings_out=SETTINGS_FULL)):
    vpndetect.detect(force=True)
shared = vpndetect.peek()
check("peek returns a state", shared is not None)
assert shared is not None      # narrows Optional for the mutation below
shared["mode"] = "tampered"
again = vpndetect.peek()
check("peek result mutation does not corrupt the cache",
      again is not None and again.get("mode") != "tampered",
      str(again))

# ---- bug-fix regressions: presence-only never hides a confirmed-up -----
# a CLI-less WireGuard GUI running alongside a CONNECTED Mullvad used to
# return 'WireGuard, state unknown' and never probe Mullvad at all
st = reg_detect(("wireguard.exe", "mullvadd.exe"),
                {"wg": None, "mullvad": "Connected to se-mma-wg-001"},
                {"wg": r"C:\fake\wg.exe", "mullvad":
                 r"C:\fake\mullvad.exe"})
check("CLI-less WireGuard does NOT hide a connected Mullvad",
      st is not None and st["kind"] == "mullvad" and
      st["connected"] is True, str(st))
# ... and with nothing confirmed up, the weak answer still wins
st = reg_detect(("wireguard.exe", "mullvadd.exe"),
                {"wg": None, "mullvad": "Connecting to se-mma-wg-001"},
                {"wg": r"C:\fake\wg.exe", "mullvad":
                 r"C:\fake\mullvad.exe"})
check("unreadable first entry still reported when nothing stronger exists",
      st is not None and st["kind"] == "wireguard" and
      st["connected"] is None, str(st))
# 'state unknown' beats confirmed-off: something MIGHT be up — never say
# 'off' while an unreadable app is running
st = reg_detect(("mullvadd.exe", "wireguard.exe"),
                {"mullvad": "Disconnected", "wg": None},
                {"mullvad": r"C:\fake\mullvad.exe",
                 "wg": r"C:\fake\wg.exe"})
check("unknown-state app outranks a confirmed-OFF VPN",
      st is not None and st["kind"] == "wireguard" and
      st["connected"] is None, str(st))

# ---- bug-fix regression: 'offline' inside a HOSTNAME is not a state ----
st = reg_detect(("tailscaled.exe",),
                {"tailscale": "100.64.0.1  my-offline-box  user@  -"}, TS)
check("tailscale hostname containing 'offline' stays CONNECTED",
      st is not None and st["connected"] is True, str(st))
st = reg_detect(("tailscaled.exe",),
                {"tailscale": "100.64.0.1  myhost  user@  offline"}, TS)
check("tailscale trailing offline token still reads as disconnected",
      st is not None and st["connected"] is False, str(st))

# ---- installed(): registry-based, sees CLOSED-and-stopped VPNs ---------
def make_fake_winreg(uninstall, services, ras_profiles=None):
    """A fake winreg module. `uninstall` maps hive->list of uninstall
    entries: (key_name, display_name) pairs; `services` maps
    hive->list of service-key name strings; `ras_profiles` maps
    hive->list of Windows VPN provider/profile names (RasMan Profiles).
    Note OpenKey's first arg is the PARENT key object for subkey opens
    (not a hive) - the fake tracks the parent context on each key."""
    ras_profiles = ras_profiles or {}
    class FakeKey:
        def __init__(self, subs, display=None, pairs=None):
            self._subs = subs           # names for EnumKey
            self._display = display     # DisplayName value (or None)
            self._pairs = pairs or []   # (name, display) for subkey opens
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    import collections
    counts = collections.Counter()
    reg = types.SimpleNamespace()
    reg.HKEY_LOCAL_MACHINE = 0x80000002
    reg.HKEY_CURRENT_USER = 0x80000001

    def open_key(hive, path, *a, **k):
        counts["open"] += 1
        if isinstance(hive, FakeKey):
            # subkey open (the code opens EnumKey results by bare name)
            for n, d in hive._pairs:
                if path == n:
                    return FakeKey([], display=d)
            return FakeKey([])
        if path.endswith("Uninstall"):
            return FakeKey([n for n, _ in uninstall.get(hive, [])],
                           pairs=uninstall.get(hive, []))
        if path.endswith("Profiles"):
            # Windows' own VPN profiles (RasMan). Absent unless a test
            # asks for them: a real machine without a VPN has either
            # none or only the Microsoft-shipped providers.
            if not ras_profiles.get(hive):
                raise OSError("no Profiles key")
            return FakeKey(ras_profiles.get(hive, []))
        if "Services" in path:
            return FakeKey(services.get(hive, []))
        return FakeKey([])

    reg.OpenKey = open_key
    reg.EnumKey = lambda k, i: k._subs[i]
    reg.QueryInfoKey = lambda k: (len(k._subs), 0, 0)

    def query(sub, name):
        counts["query"] += 1
        if sub._display is None:
            raise OSError("no value")
        return (sub._display, "REG_SZ")
    reg.QueryValueEx = query
    reg.call_counts = counts
    return reg


UNINSTALL_HKLM = 0x80000002
with mock.patch.dict(sys.modules, {"winreg": make_fake_winreg(
        {UNINSTALL_HKLM: [("WireGuard", "WireGuard")]}, {})}) as _m:
    found = vpndetect.installed(force=True)
check("installed(): uninstall DisplayName 'WireGuard' -> WireGuard",
      found == ["WireGuard"], str(found))
with mock.patch.dict(sys.modules, {"winreg": make_fake_winreg(
        {}, {UNINSTALL_HKLM: ["WireGuardTunnel$home", "CloudflareWARP"]})}) \
        as _m:
    found = vpndetect.installed(force=True)
check("installed(): service keys count (tunnel + CloudflareWARP)",
      found == ["Cloudflare WARP", "WireGuard"], str(found))
with mock.patch.dict(sys.modules, {"winreg": make_fake_winreg(
        {UNINSTALL_HKLM: [("oly", "Olympia graphics tool"),
                          ("noti", "Notifier")]},
        {UNINSTALL_HKLM: ["NetHarness"]})}) as _m:
    found = vpndetect.installed(force=True)
check("installed(): unrelated software does NOT match the markers",
      found == [], str(found))

class _BrokenWinreg:
    HKEY_LOCAL_MACHINE = 0x80000002
    HKEY_CURRENT_USER = 0x80000001
    @staticmethod
    def OpenKey(*a, **k):
        raise OSError("registry locked")
with mock.patch.dict(sys.modules, {"winreg": _BrokenWinreg()}):
    found = vpndetect.installed(force=True)
check("installed(): unreadable registry -> [] (never raises)",
      found == [], str(found))

# ---- transition_note(): the ON/OFF watcher's rules ---------------------
WARP_ON = {"kind": "cloudflare-warp", "name": "Cloudflare WARP",
           "mode": "full", "detail": "full tunnel", "connected": True}
WARP_OFF = {"kind": "cloudflare-warp", "name": "Cloudflare WARP",
            "mode": "off", "detail": "installed, not connected",
            "connected": False}
UNKNOWN = {"kind": "nordvpn", "name": "NordVPN", "mode": None,
           "detail": "running, state unknown", "connected": None}

check("transition: first observation is the BASELINE (no event)",
      vpndetect.transition_note(None, WARP_ON) is None, "")
check("transition: nothing detected twice -> nothing",
      vpndetect.transition_note(None, None) is None, "")
n = vpndetect.transition_note(WARP_ON, WARP_OFF)
check("transition: VPN turned OFF -> ok-level note saying HookIP works",
      n is not None and n[0] == "ok" and "doing the real work" in n[2]
      and "Cloudflare WARP" in n[1], str(n))
n = vpndetect.transition_note(WARP_OFF, WARP_ON)
check("transition: VPN turned ON -> info-level note with the WHY",
      n is not None and n[0] == "info" and "already encrypted" in n[2],
      str(n))
check("transition: unknown-state flapping changes NOTHING",
      vpndetect.transition_note(UNKNOWN, dict(UNKNOWN)) is None, "")
n = vpndetect.transition_note(UNKNOWN, dict(WARP_ON))
check("transition: unknown -> connected fires once the CLI answers",
      n is not None and n[0] == "info", str(n))
check("transition: connected -> unreadable is still an OFF event",
      vpndetect.transition_note(WARP_ON, UNKNOWN) is not None, "")
n = vpndetect.transition_note(
    {"kind": "mullvad", "name": "Mullvad VPN", "mode": "full",
     "detail": "full tunnel", "connected": True},
    dict(WARP_ON))
check("transition: swapping VPNs is reported with the switch named",
      n is not None and "Switched from Mullvad" in n[2], str(n))
check("transition: same VPN twice -> nothing",
      vpndetect.transition_note(WARP_ON, dict(WARP_ON)) is None, "")
check("transition: empty dicts are safe",
      vpndetect.transition_note({}, {}) is None, "")

# ---- warp-cli status fix: a live 'Status: Connecting' must not be
# overruled by an error line mentioning 'disconnected' -------------------
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("warp-svc.exe",), warp_status=(
            "Status: Connecting\n"
            "Error: the last session was disconnected unexpectedly\n"))):
    check("'Status: Connecting' stays UNKNOWN despite error noise",
          vpndetect._warp_status() is None, "")
with mock.patch.object(
        vpndetect.subprocess, "run",
        fake_run(images=("warp-svc.exe",), warp_status=(
            "Error: the last session was disconnected unexpectedly\n"))):
    check("bare 'disconnected' (no status line) still reads OFF",
          vpndetect._warp_status() == "disconnected", "")

print()

# ---- running-vs-installed: adapter evidence + PIA registry guard ------
UP_NORD = """Windows IP Configuration

Ethernet adapter NordLynx:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 10.5.0.2
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 0.0.0.0
"""
DOWN_NORD = """Windows IP Configuration

Ethernet adapter NordLynx:

   Media State . . . . . . . . . . . : Media disconnected
"""
DOWN_NORD_DNS = """Windows IP Configuration

Ethernet adapter NordLynx:

   Connection-specific DNS Suffix  . :
   Default Gateway . . . . . . . . . : 10.5.0.1
   DNS Servers . . . . . . . . . . . : 1.1.1.1
"""
UP_NORD_IPV6 = """Windows IP Configuration

Ethernet adapter NordLynx:

   IPv6 Address. . . . . . . . . . . : 2a00:1450:4001:800::200e
   Default Gateway . . . . . . . . . : fe80::1
"""
UP_WARP = """Windows IP Configuration

Ethernet adapter Cloudflare WARP:

   IPv4 Address. . . . . . . . . . . : 172.16.0.2
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
"""

def fake_vpn_run(images=(), ipconfig="", cli_missing=True):
    def run(cmd, **kw):
        if cmd and cmd[0] == "tasklist":
            rows = "".join(f'"{img}","1","Console","1","1 K"\n'
                           for img in images)
            return types.SimpleNamespace(returncode=0, stdout=rows)
        if cmd and cmd[0] == "ipconfig":
            return types.SimpleNamespace(returncode=0, stdout=ipconfig)
        if cli_missing:
            raise OSError("no CLI")
        return types.SimpleNamespace(returncode=0, stdout="")
    return run

# presence-only VPN: a branded adapter WITH an address = tunnel up
with mock.patch.object(vpndetect.subprocess, "run",
                       fake_vpn_run(("nordvpn.exe",), UP_NORD)):
    st = vpndetect.detect(force=True)
check("presence-only VPN: an UP branded adapter is detected as running",
      st is not None and st.get("connected") is True
      and "adapter" in str(st.get("detail")), str(st))

with mock.patch.object(vpndetect.subprocess, "run",
                       fake_vpn_run(("nordvpn.exe",), UP_NORD_IPV6)):
    st = vpndetect.detect(force=True)
check("presence-only VPN: IPv6-only tunnel adapter is detected",
      st is not None and st.get("connected") is True, str(st))

# same process, adapter present but media disconnected = installed/off
with mock.patch.object(vpndetect.subprocess, "run",
                       fake_vpn_run(("nordvpn.exe",), DOWN_NORD)):
    st = vpndetect.detect(force=True)
check("presence-only VPN: an idle branded adapter is NOT reported running",
      st is not None and st.get("connected") is False
      and st.get("mode") == "off", str(st))

# DNS/gateway lines are also IPv4 text: they must NOT make an idle
# branded adapter look connected (false VPN pill/toast).
with mock.patch.object(vpndetect.subprocess, "run",
                       fake_vpn_run(("nordvpn.exe",), DOWN_NORD_DNS)):
    st = vpndetect.detect(force=True)
check("presence-only VPN: leftover DNS/gateway is not adapter-up",
      st is not None and st.get("connected") is False, str(st))

# no branded adapter evidence at all: stay honestly unknown
with mock.patch.object(vpndetect.subprocess, "run",
                       fake_vpn_run(("nordvpn.exe",), "")):
    st = vpndetect.detect(force=True)
check("presence-only VPN: no adapter evidence -> state unknown",
      st is not None and st.get("connected") is None, str(st))

# a confirmable VPN whose CLI is missing can still use its adapter
with mock.patch.object(vpndetect.subprocess, "run",
                       fake_vpn_run(("warp-svc.exe",), UP_WARP)):
    st = vpndetect.detect(force=True)
check("confirmable VPN: adapter evidence survives a missing CLI",
      st is not None and st.get("connected") is True
      and st.get("kind") == "cloudflare-warp", str(st))

# installed(): the old PIA marker matched 'Olympia-...' by substring
with mock.patch.object(vpndetect, "_registry_strings",
                       lambda: ({"olympia tools"}, set(), 0)):
    names = vpndetect.installed(force=True)
check("installed: PIA does not match an Olympia DisplayName",
      "Private Internet Access" not in names, str(names))
with mock.patch.object(vpndetect, "_registry_strings",
                       lambda: ({"olympia tools"}, {"pia"}, 0)):
    names = vpndetect.installed(force=True)
check("installed: the exact PIA service name IS detected",
      "Private Internet Access" in names, str(names))



# ---- native process snapshot: no tasklist process, same image names ----
def test_native_process_enum():
    """The production path uses Toolhelp instead of spawning tasklist
    every probe. It must see THIS process (and be a clean no-op off
    Windows, so the subprocess fallback stays the only path there)."""
    old = vpndetect._NATIVE_ENUM
    vpndetect._NATIVE_ENUM = True
    try:
        names = vpndetect._native_tasklist_images()
    finally:
        vpndetect._NATIVE_ENUM = old
    if os.name == "nt":
        check("native process snapshot sees this Python process",
              bool(names) and any(n.endswith("python.exe") for n in names),
              f"{None if names is None else len(names)} names")
    else:
        check("native process snapshot is a no-op off Windows",
              names is None, str(names))


test_native_process_enum()


# ---- VPN DETECTION COVERAGE: the adapters users actually have ---------
def vendor(ipconfig):
    return vpndetect._vendor_adapter_up(ipconfig)


# WINDOWS' OWN VPN (IKEv2/L2TP/PPTP/SSTP): the adapter is called
# "WAN Miniport (IKEv2)" — no vendor name, no "VPN" word, so the old
# keyword list missed every built-in Windows VPN.
WIN_IKEV2 = """Windows IP Configuration

PPP adapter VPN Corp:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 10.8.0.6
   Subnet Mask . . . . . . . . . . . : 255.255.255.255
"""
WIN_IKEV2_DESC = """Windows IP Configuration

Unknown adapter WAN Miniport (IKEv2):

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : WAN Miniport (IKEv2)
   IPv4 Address. . . . . . . . . . . : 10.8.0.6
"""
check("adapter: a 'VPN ...' connection name is detected",
      vendor(WIN_IKEV2) == ("Vpn Corp", True), str(vendor(WIN_IKEV2)))
check("adapter: a 'WAN Miniport (IKEv2)' description is detected",
      vendor(WIN_IKEV2_DESC) is not None, str(vendor(WIN_IKEV2_DESC)))

# The one name that beats every vendor list: "VPN" spelled on the adapter.
CORP_VPN = """Windows IP Configuration

Ethernet adapter Corporate VPN:

   Media State . . . . . . . . . . . : Media disconnected
   Connection-specific DNS Suffix  . :
"""
check("adapter: an installed-idle 'Corporate VPN' is reported as INSTALLED",
      vendor(CORP_VPN) == ("Corporate Vpn", False), str(vendor(CORP_VPN)))

# A user-made tunnel with a generic Windows name ("MyConnection") is still
# recognised through the WAN Miniport DESCRIPTION.
RENAMED = """Windows IP Configuration

Unknown adapter MyConnection:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : WAN Miniport (L2TP)
   Media State . . . . . . . . . . . : Media disconnected
   Comment . . . . . . . . . . . . . : WAN Miniport (L2TP)
"""
check("adapter: a RENAMED connection is found via its WAN Miniport type",
      vendor(RENAMED) == ("Myconnection", False), str(vendor(RENAMED)))

for name, up, why in (
        ("Ethernet adapter Mullvad:", "10.64.0.2", True),
        ("Ethernet adapter Tailscale:", "100.101.5.7", True),
        ("OpenVPN Wintun adapter OpenVPN Wintun:", "10.8.0.2", True),
        ("Ethernet adapter WireGuard:", "10.7.0.5", True),
        ("Ethernet adapter NordLynx:", "10.5.0.2", True),
        ("Ethernet adapter Windscribe:", "10.255.255.2", True),
        ("Ethernet adapter ProtonVPN:", "10.2.0.2", True)):
    dump = ("Windows IP Configuration\n\n" + name + "\n\n"
            "   IPv4 Address. . . . . . . . . . . : " + up + "\n")
    got = vendor(dump)
    check(f"adapter: {name.split(' adapter ')[-1].rstrip(':')} detected",
          got is not None and got[1] is True, str(got))

# FALSE POSITIVES ARE WORSE THAN A MISS: Windows' own virtual adapters
# match "tap-"/"vpn"-ish text but are NOT tunnels.
for name in ("Microsoft Wi-Fi Direct Virtual Adapter",
             "Microsoft Wi-Fi Direct Virtual Adapter #2",
             "Teredo Tunneling Pseudo-Interface",
             "isatap.{1234}",
             "vEthernet (Default Switch)",
             "Ethernet adapter Ethernet"):
    dump = ("Windows IP Configuration\n\n" + name + ":\n\n"
            "   IPv4 Address. . . . . . . . . . . : 192.168.1.9\n")
    check(f"adapter: '{name[:34]}' is NOT reported as a VPN",
          vendor(dump) is None, str(vendor(dump)))

# A disconnected adapter must never read as UP, and a live one never as
# DOWN — the same parser answers both questions.
MEDIA_DISCONNECTED = """Windows IP Configuration

Ethernet adapter Corporate VPN:

   Media State . . . . . . . . . . . : Media disconnected
   Autoconfiguration Enabled . . . . : Yes
"""
check("adapter: 'Media disconnected' is DOWN even in a VPN block",
      vendor(MEDIA_DISCONNECTED) == ("Corporate Vpn", False),
      str(vendor(MEDIA_DISCONNECTED)))

UNINSTALL_HKLM = 0x80000002
# installed(): a machine whose only evidence is a Windows phonebook
# entry. Point %APPDATA%/%PROGRAMDATA% at an empty temp dir so the REAL
# user's VPN connections never decide a check.
_pbk_tmp = tempfile.mkdtemp(prefix="hookip_vpn_pbk_")
_pbk_env = {"APPDATA": _pbk_tmp, "PROGRAMDATA": _pbk_tmp}
with mock.patch.dict(os.environ, _pbk_env), \
        mock.patch.dict(sys.modules, {"winreg": make_fake_winreg(
            {}, {}, {UNINSTALL_HKLM: ["kbwrapib"]})}):
    names = vpndetect.installed(force=True)
check("installed: no Windows phonebook -> no Windows VPN claimed",
      names == [], str(names))

import shutil as _pbk_shutil   # noqa: E402 - local helper, cleaned up below
# The REAL format: a .pbk is an INI list; only sections that declare a
# VPN (VPN=1 or a VpnStrategy) count — a dial-up/PPPoE entry does not.
_pbk_dir = os.path.join(_pbk_tmp, "Microsoft", "Network", "Connections", "Pbk")
os.makedirs(_pbk_dir, exist_ok=True)
with open(os.path.join(_pbk_dir, "rasphone.pbk"), "w", encoding="utf-8") as f:
    f.write("[Corp VPN]\r\nEncoding=1\r\nType=2\r\n"
            "VPN=1\r\nVpnStrategy=5\r\nPhoneNumber=corp.example.com\r\n\r\n"
            "[Dialup]\r\nType=0\r\nPhoneNumber=5551234\r\n\r\n"
            "[PPPoE]\r\nType=5\r\nPhoneNumber=\r\n")
with mock.patch.dict(os.environ, _pbk_env), \
        mock.patch.dict(sys.modules, {"winreg": make_fake_winreg({}, {}, {})}):
    names = vpndetect.installed(force=True)
check("installed: a Windows phonebook VPN connection IS detected",
      names == ["Windows VPN (built-in)"], str(names))
_pbk_shutil.rmtree(_pbk_tmp, ignore_errors=True)

with mock.patch.dict(sys.modules, {"winreg": make_fake_winreg(
        {UNINSTALL_HKLM: [("ws", "Windscribe")]}, {})}):
    names = vpndetect.installed(force=True)
check("installed: vendors the adapter scan knows are named, not 'none'",
      names == ["Windscribe"], str(names))

# ---- FALSE POSITIVES the sweep found (each one was MEASURED) -----------
# 1. "WAN Miniport (PPPOE)" is a broadband session and "(Modem)" is a
#    phone line: Windows files both under the same prefix as the VPN
#    types, and the PPPoE one was reported as a live tunnel.
for _bad in ("PPPOE", "Modem"):
    _dump = ("Windows IP Configuration\n\nPPP adapter Link:\n\n"
             "   Description . . . . . . . . . . . : WAN Miniport (" + _bad + ")\n"
             "   IPv4 Address. . . . . . . . . . . : 100.64.1.9\n")
    check(f"adapter: WAN Miniport ({_bad}) is NOT a VPN tunnel",
          vendor(_dump) is None, str(vendor(_dump)))

# 2. A Docker network named "vpn" made the Hyper-V switch look like a
#    live tunnel (the driver DESCRIPTION carried the match).
_HYPERV_DOCKER = """Windows IP Configuration

Ethernet adapter vEthernet (DockerVPN network):

   Description . . . . . . . . . . . : Hyper-V Virtual Ethernet Adapter
   IPv4 Address. . . . . . . . . . . : 172.18.0.1
"""
check("adapter: a vEthernet switch named '...VPN...' is NOT a tunnel",
      vendor(_HYPERV_DOCKER) is None, str(vendor(_HYPERV_DOCKER)))

# 3. An idle VPN listed ABOVE a live one used to win ("installed, not
#    connected" while a tunnel was up).
_IDLE_THEN_LIVE = """Windows IP Configuration

Ethernet adapter Corporate VPN:

   Media State . . . . . . . . . . . : Media disconnected

PPP adapter Office:

   Description . . . . . . . . . . . : WAN Miniport (IKEv2)
   IPv4 Address. . . . . . . . . . . : 10.8.0.6
"""
check("adapter: a LIVE tunnel wins over an idle one listed first",
      vendor(_IDLE_THEN_LIVE) == ("Office", True), str(vendor(_IDLE_THEN_LIVE)))

# 4. The pill showed the raw header, colon included ("Ivpn: — not ...").
check("adapter name: the header colon is not part of the name",
      vpndetect._adapter_name("ethernet adapter ivpn:") == "Ivpn",
      vpndetect._adapter_name("ethernet adapter ivpn:"))

# 5. A connection RENAMED to anything keeps its type in the description.
_RENAMED_DOWN = """Windows IP Configuration

PPP adapter Office:

   Description . . . . . . . . . . . : WAN Miniport (L2TP)
   Media State . . . . . . . . . . . : Media disconnected
"""
check("adapter: a renamed connection still reports INSTALLED when down",
      vendor(_RENAMED_DOWN) == ("Office", False), str(vendor(_RENAMED_DOWN)))

print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
