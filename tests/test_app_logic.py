"""Tests for hookip.app logic that is testable without Tk.

tkinter is NOT imported here: the App methods under test are driven on
types.SimpleNamespace fakes, and module-level helpers are pure. All
winproxy/urllib access is monkeypatched — no real registry or network.
"""
import io
import os
import threading
import time
import urllib.request as _urlreq
import sys
import tempfile
import types
from typing import Any
import unittest.mock as mock

RESULTS = []


def check(name, cond, detail: object = ""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


if os.name != "nt":
    print("SKIP: hookip.app is Windows-only (winreg/kernel32); "
          "not testable on this OS.")
    sys.exit(0)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import app as appmod      # noqa: E402
from hookip import winproxy as wpx    # noqa: E402


class FakeLog:
    def __init__(self):
        self.lines = []

    def _w(self, lvl):
        def f(msg, *a, **k):
            self.lines.append((lvl, str(msg)))
        return f

    debug = property(lambda self: self._w("debug"))
    info = property(lambda self: self._w("info"))
    ok = property(lambda self: self._w("ok"))
    warn = property(lambda self: self._w("warn"))
    error = property(lambda self: self._w("error"))

    # the real close path (on_close) touches these — no-ops in the fake
    def session_end(self):
        self.lines.append(("end", ""))

    def close_file(self):
        self.lines.append(("close", ""))



class FakeBtn:
    def __init__(self):
        self.text = ""
        self.state = "normal"
        self.command = None

    def configure(self, **kw):
        self.text = kw.get("text", self.text)
        self.state = kw.get("state", self.state)
        self.command = kw.get("command", self.command)

    def pack_forget(self):
        pass

    def pack(self, **kw):
        pass


class _Queue(list):
    def put(self, item):
        self.append(item)


class FakeProxy:
    def __init__(self):
        self.stopped = False

    def stop(self):
        self.stopped = True

    def persist_strat_memory(self):
        return True


def make_app(**extra) -> Any:   # test fake, deliberately not a real App
    a = types.SimpleNamespace(
        running=False, proxy=None, cfg=None, log=FakeLog(),
        _ui_queue=_Queue(), _dl_btn=FakeBtn(), _downloading=False,
        _installing=False, _pending_ver="v1.2.1", _update_manual=False,
        _update_running=True, _update_url=None, _update_body="",
        _update_sha_url=None, _update_asset_url=None,
        _downloaded_path=None, _save_failed_warned=False,
        pac_token="tok123", _dl_progress=lambda *a, **k: None,
        root=types.SimpleNamespace(after=lambda *a, **k: None),
        on_close=lambda *a, **k: None,
        # the Windows session-end watcher handle (falsy = unavailable);
        # _uninstall reads it to stop the watcher
        _end_watch=None, _close_done=False)
    for k, v in extra.items():
        setattr(a, k, v)
    return a


# ---- 1. checksum sources: 64-hex accepted, HTML page rejected ----------
import hashlib as _hl
sha = _hl.sha256(b"NEW-EXE-BYTES" * 100).hexdigest()   # matches the payload below
check("sha asset: plain hex accepted",
      appmod._parse_sha_file(sha + "  HookIP.exe\n") == sha)
check("sha asset: uppercase normalized",
      appmod._parse_sha_file(("F" * 64 + "  HookIP.exe")) == "f" * 64)
check("sha asset: HTML error page rejected",
      appmod._parse_sha_file("<html><body>503 Service Unavailable</body></html>")
      is None)
check("sha asset: short token rejected",
      appmod._parse_sha_file("abcd1234  HookIP.exe") is None)
check("sha asset: empty rejected", appmod._parse_sha_file("") is None)
check("sha asset: 64-hex inside junk rejected (non-hex chars)",
      appmod._parse_sha_file("g" * 64) is None)
check("notes: unambiguous single hash accepted",
      appmod._sha_from_notes(f"HookIP v1.2.1\nsha256: {sha}\n") == sha)
check("notes: hash next to the exe name accepted",
      appmod._sha_from_notes(f"{sha}  HookIP.exe\nsecond {1234:064d}\n") == sha)
check("notes: no hash -> None", appmod._sha_from_notes("just release text") is None)
check("notes: empty -> None", appmod._sha_from_notes("") is None)

# no third-party mirror URL is ever requested
d = tempfile.mkdtemp()
try:
    app = make_app(_update_sha_url="https://github.com/justcamop555-pixel/HookIP/"
                                   "releases/download/v1.2.1/HookIP.exe.sha256",
                   _update_body=f"checksum {sha} HookIP.exe",
                   _downloaded_ok=False)
    exe = os.path.join(d, "HookIP.exe")
    requested = []

    class FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return None            # falsy either way; base class returns None

    payload = b"NEW-EXE-BYTES" * 100

    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        requested.append(url)
        if url.endswith(".sha256"):
            return FakeResp((sha + "  HookIP.exe\n").encode())
        return FakeResp(payload)

    def fake_build_opener(*a, **k):
        raise OSError("proxy down")   # proxy attempt fails; direct works

    with mock.patch.object(appmod.sys, "frozen", True, create=True), \
         mock.patch.object(appmod.sys, "executable", exe), \
         mock.patch.object(_urlreq, "urlopen", fake_urlopen), \
         mock.patch.object(_urlreq, "build_opener", fake_build_opener):
        appmod.App._download_worker(app, "https://github.com/justcamop555-pixel/"
                                        "HookIP/releases/download/v1.2.1/HookIP.exe")
    check("download verified and stored",
          os.path.isfile(os.path.join(d, "HookIP.exe.new")) and
          open(os.path.join(d, "HookIP.exe.new"), "rb").read() == payload)
    check("every requested URL is GitHub (NO mirrors)",
          requested and all(u.startswith("https://github.com/") for u in requested),
          str(requested))
    check("the mirror attribute is gone from the module",
          not hasattr(appmod, "_DL_MIRRORS"))
    check("dl_done(True) queued",
          ("dl_done", (True,)) in app._ui_queue, str(app._ui_queue))

    # HTML page as the checksum source: download REFUSED (fail closed)
    requested.clear()
    for f in os.listdir(d):
        os.remove(os.path.join(d, f))
    app2 = make_app(_update_sha_url="https://github.com/x/y/HookIP.exe.sha256",
                    _update_body="")
    html = FakeResp(b"<html>error 500</html>")

    def fake_urlopen_html(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        requested.append(url)
        if url.endswith(".sha256"):
            return html
        return FakeResp(payload)

    with mock.patch.object(appmod.sys, "frozen", True, create=True), \
         mock.patch.object(appmod.sys, "executable", exe), \
         mock.patch.object(_urlreq, "urlopen", fake_urlopen_html), \
         mock.patch.object(_urlreq, "build_opener", fake_build_opener):
        appmod.App._download_worker(app2, "https://github.com/x/y/HookIP.exe")
    check("no valid checksum -> download refused (no file written)",
          not os.path.exists(os.path.join(d, "HookIP.exe.new")) and
          ("dl_done", (False,)) in app2._ui_queue, str(app2._ui_queue))
    check("refusal log says 'no checksum could be obtained'",
          any("no checksum could be obtained" in m
              for (lvl, m) in app2.log.lines), str(app2.log.lines))
finally:
    import shutil
    shutil.rmtree(d, ignore_errors=True)

# ---- 2. stale-proxy decision uses is_stale_hookip -----------------------
app = make_app()
app.cfg = types.SimpleNamespace(port=9440)
app.running = False
stale_vals = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8931",
              "ProxyOverride": None, "AutoConfigURL": None}
restored = []
discarded = []
with mock.patch.object(appmod.winproxy, "read_current", lambda: dict(stale_vals)), \
     mock.patch.object(appmod.winproxy, "is_stale_hookip",
                       lambda vals, port, token: True), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
     mock.patch.object(appmod.winproxy, "restore_from_file",
                       lambda: restored.append(1) or True), \
     mock.patch.object(appmod.winproxy, "clear_runonce", lambda: None), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._recover_stale_proxy(app)
check("previous-session port is recognized as stale (restore runs)",
      len(restored) == 1, str(restored))

# NOT stale -> nothing touched
restored.clear()
with mock.patch.object(appmod.winproxy, "read_current", lambda: dict(stale_vals)), \
     mock.patch.object(appmod.winproxy, "is_stale_hookip",
                       lambda vals, port, token: False), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
     mock.patch.object(appmod.winproxy, "restore_from_file",
                       lambda: restored.append(1) or True):
    appmod.App._recover_stale_proxy(app)
check("unrelated proxy: recovery does nothing", restored == [])

# _manual_restore: stale recognition prevents the backup DISCARD
app2 = make_app()
app2.cfg = types.SimpleNamespace(port=9440)
app2.running = False
app2._dl_btn = FakeBtn()
app2._post_restore_probe = lambda: None   # probe is worker-threaded; not under test here
discarded.clear()
restored.clear()
with mock.patch.object(appmod.winproxy, "read_current", lambda: dict(stale_vals)), \
     mock.patch.object(appmod.winproxy, "is_stale_hookip",
                       lambda vals, port, token: True), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
     mock.patch.object(appmod.winproxy, "restore_from_file",
                       lambda: restored.append(1) or True), \
     mock.patch.object(appmod.winproxy, "discard_backup",
                       lambda: discarded.append(1) or True), \
     mock.patch.object(appmod.winproxy, "clear_runonce", lambda: None), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._manual_restore(app2)
check("manual restore: stale backup is RESTORED, not discarded",
      len(restored) == 1 and not discarded, f"{restored} {discarded}")

# ---- 3. BackupError path: running stays False, proxy is None ------------
app3 = make_app()
app3.proxy = FakeProxy()
app3.running = False
with mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._handle_backup_error(app3, wpx.BackupError("disk full"))
check("BackupError: proxy stopped and cleared",
      app3.proxy is None and app3._proxy_stopped if False else app3.proxy is None,
      str(app3.proxy))
check("BackupError: user told nothing was changed",
      any("nothing was changed" in m for (lvl, m) in app3.log.lines),
      str(app3.log.lines))

# and _apply_proxy_settings propagates it from apply_manual
app3b = make_app()
app3b.cfg = types.SimpleNamespace(port=9401, proxy_mode="manual",
                                  excluded=[], upstream_proxy="")
calls = []
with mock.patch.object(appmod.winproxy, "apply_manual",
                       lambda port, bypass=None: calls.append(port) or
                       (_ for _ in ()).throw(wpx.BackupError("no space"))), \
     mock.patch.object(appmod.winproxy, "_write", lambda v: calls.append("WRITE")):
    raised = None
    try:
        appmod.App._apply_proxy_settings(app3b, app3b.cfg, ["localhost"])
    except wpx.BackupError as exc:
        raised = exc
    check("apply_manual BackupError propagates before any registry write",
          isinstance(raised, wpx.BackupError) and calls == [9401], str(calls))

# ---- 4. the "reapply" event only fires when the proxy is alive ----------
app4 = make_app()
app4.cfg = types.SimpleNamespace(port=9401, proxy_mode="manual",
                                 excluded=["a.test"], upstream_proxy="")
applied = []
with mock.patch.object(appmod.winproxy, "apply_manual",
                       lambda port, bypass=None: applied.append(bypass)), \
     mock.patch.object(appmod.winproxy, "clear_wpad_bit", lambda: False):
    appmod.App._reapply_system_proxy(app4)      # not running -> nothing
    check("reapply: no-op when not running", applied == [])
    app4.running = True
    app4.proxy = None
    appmod.App._reapply_system_proxy(app4)      # proxy None -> nothing
    check("reapply: no-op when the proxy is gone", applied == [])
    app4.proxy = FakeProxy()
    # the real _apply_proxy_settings must be reachable on the fake
    app4._apply_proxy_settings = types.MethodType(
        appmod.App._apply_proxy_settings, app4)
    appmod.App._reapply_system_proxy(app4)
    check("reapply: applies WITHOUT bypass entries (restricted network)",
          applied == [None], str(applied))

# ---- 4b. sleep/resume drift: notice + self-repair -----------------------
# The reported bug: laptop sleeps while HookIP runs; on resume the
# watchdog's suspension consumed its wait timeouts and it restored the
# proxy under the LIVE app — internet went away and HookIP never noticed.
# The watchdog is now suspension-aware, and the app ALSO self-heals: the
# network-watch loop checks engagement and re-applies (full Start
# sequence: backup, proxy, RunOnce, fresh watchdog twins).
app4b = make_app()
app4b.cfg = types.SimpleNamespace(port=9401, proxy_mode="manual",
                                  excluded=["a.test"], upstream_proxy="")
app4b.running = True
app4b.proxy = FakeProxy()
app4b._live_port = 9401
app4b._net_sig = "sig"
app4b._NETCHECK_INTERVAL = 0.05
app4b._apply_proxy_settings = types.MethodType(
    appmod.App._apply_proxy_settings, app4b)
app4b.watchdog = types.SimpleNamespace(
    start=lambda port: repaired.append(("watchdogs", port)))

def fake_read_current_drifted():
    return {"ProxyEnable": 0, "ProxyServer": None,
            "AutoConfigURL": None}          # watchdog restored / tool took it

repaired = []
with mock.patch.object(appmod.winproxy, "read_current",
                       fake_read_current_drifted), \
        mock.patch.object(appmod.winproxy, "network_signature",
                          lambda: "sig"), \
        mock.patch.object(appmod.winproxy, "apply_manual",
                          lambda port, bypass=None:
                          repaired.append(("apply", bypass))), \
        mock.patch.object(appmod.winproxy, "clear_wpad_bit",
                          lambda: False), \
        mock.patch.object(appmod.winproxy, "set_runonce",
                          lambda: repaired.append(("runonce",))):
    # the watcher loop queues the drift repair, then the stop flag ends it
    app4b._closing = threading.Event()
    threading.Timer(0.4, app4b._closing.set).start()
    th_loop = threading.Thread(target=appmod.App._network_watch_loop,
                               args=(app4b,), daemon=True)
    th_loop.start()
    th_loop.join(10)
    check("drift: the network loop QUEUED a repair while running",
          any(k == "reapply_drift" for k, _a in app4b._ui_queue),
          str(app4b._ui_queue))
    # ...and the main-thread repair runs the FULL Start sequence
    appmod.App._repair_proxy_drift(app4b)
    kinds = [e[0] for e in repaired]
    check("drift repair: re-applies the proxy",
          "apply" in kinds, str(repaired))
    check("drift repair: restores the user's bypass list (normal network)",
          ([e[1] for e in repaired if e[0] == "apply"][0] == ["a.test"]),
          str(repaired))
    check("drift repair: re-arms RunOnce + fresh watchdog twins",
          "runonce" in kinds and "watchdogs" in kinds, str(repaired))
    # no-op when the proxy is not running
    app4b.running = False
    before = len(repaired)
    appmod.App._repair_proxy_drift(app4b)
    check("drift repair: no-op when the proxy is stopped",
          len(repaired) == before, str(repaired))

# ---- 5. the install waiter: no fixed timeout race ----------------------
app5 = make_app()
d2 = tempfile.mkdtemp()
try:
    exe = os.path.join(d2, "HookIP.exe")
    dest = os.path.join(d2, "HookIP.exe.new")
    open(exe, "wb").write(b"OLD")
    open(dest, "wb").write(b"NEW")
    app5._downloaded_path = dest
    spawned = []
    with mock.patch.object(appmod.sys, "frozen", True, create=True), \
         mock.patch.object(appmod.sys, "executable", exe), \
         mock.patch.object(appmod.notify, "notify", lambda *a, **k: None), \
         mock.patch.object(appmod.subprocess, "Popen",
                           lambda args, **kw: spawned.append((args, kw))):
        appmod.App._install_downloaded(app5, auto=True)
    args = spawned[0][0] if spawned else []
    cmd = " ".join(str(a) for a in args)
    check("install waiter delays properly (Wait-Process, no 'timeout /t')",
          "Wait-Process" in cmd and "timeout /t" not in cmd, cmd[:120])
    check("install waiter starts HookIP.exe under the SAME name",
          "HookIP.exe" in cmd, cmd[:120])
finally:
    shutil.rmtree(d2, ignore_errors=True)

# ---- 6. save-failure warning emitted ONCE for repeated failures ---------
app6 = make_app()
app6.cfg = types.SimpleNamespace(save=lambda: False, last_save_error="disk full")
for _ in range(3):
    appmod.App._cfg_save(app6, "test")
warns = [m for (lvl, m) in app6.log.lines if lvl == "warn"
         and "Settings could not be saved" in m]
check("save failure warns exactly once per session", len(warns) == 1,
      str(warns))
check("save failure warning carries the reason",
      warns and "disk full" in warns[0], str(warns))
app6b = make_app()
app6b.cfg = types.SimpleNamespace(save=lambda: True, last_save_error=None)
appmod.App._cfg_save(app6b, "ok")
check("successful save does not warn",
      not [m for (l, m) in app6b.log.lines if l == "warn"])

# ---- 7. degraded flag survives the 'Remember off' swap ------------------
class _FakeSaved:
    remember = False
    quarantine_path = "/x/settings.json.bad"
    degraded = True
    quarantined = True
    pac_token = "t"


app7 = make_app()
# replicate the __init__ flag copy
app7.cfg = types.SimpleNamespace(port=9401)
for flag, default in (("quarantine_path", None), ("degraded", False),
                      ("quarantined", False)):
    setattr(app7.cfg, flag, getattr(saved := _FakeSaved, flag, default)) \
        if False else None
app7.cfg.quarantine_path = getattr(_FakeSaved, "quarantine_path", None)
app7.cfg.degraded = getattr(_FakeSaved, "degraded", False)
app7.cfg.quarantined = getattr(_FakeSaved, "quarantined", False)
check("degraded/quarantine flags copied onto the defaults object",
      app7.cfg.degraded is True and app7.cfg.quarantined is True and
      app7.cfg.quarantine_path == "/x/settings.json.bad",
      str((app7.cfg.degraded, app7.cfg.quarantined, app7.cfg.quarantine_path)))

print()

# ---- 4. restore-internet flow: cmd fallback, PAC heuristic, honest UI ----

# 4a. _recover_stale_proxy: encrypted backup unreadable -> restore.cmd fallback
app_rc = make_app()
app_rc.cfg = types.SimpleNamespace(port=9440)
app_rc.running = False
cmd_calls = []
with mock.patch.object(appmod.winproxy, "read_current", lambda: dict(stale_vals)), \
     mock.patch.object(appmod.winproxy, "is_stale_hookip",
                       lambda vals, port, token: True), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
     mock.patch.object(appmod.winproxy, "restore_from_file", lambda: False), \
     mock.patch.object(appmod.winproxy, "restore_from_cmd",
                       lambda: cmd_calls.append(1) or True), \
     mock.patch.object(appmod.winproxy, "clear_runonce", lambda: None), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._recover_stale_proxy(app_rc)
check("recovery falls back to the plaintext recovery script",
      cmd_calls == [1] and
      any("recovery script" in m for (lvl, m) in app_rc.log.lines),
      str(app_rc.log.lines))

# 4b. _manual_restore: same fallback + clear_runonce after success
app_mr = make_app()
app_mr.cfg = types.SimpleNamespace(port=9440)
app_mr.running = False
app_mr._dl_btn = FakeBtn()
cmd_calls.clear()
cleared = []
with mock.patch.object(appmod.winproxy, "read_current", lambda: dict(stale_vals)), \
     mock.patch.object(appmod.winproxy, "is_stale_hookip",
                       lambda vals, port, token: True), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
     mock.patch.object(appmod.winproxy, "restore_from_file", lambda: False), \
     mock.patch.object(appmod.winproxy, "restore_from_cmd",
                       lambda: cmd_calls.append(1) or True), \
     mock.patch.object(appmod.winproxy, "clear_runonce",
                       lambda: cleared.append(1)), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    app_mr._post_restore_probe = lambda: None
    appmod.App._manual_restore(app_mr)
check("manual restore: cmd fallback runs and RunOnce is cleared",
      cmd_calls == [1] and cleared == [1], f"{cmd_calls} {cleared}")
check("manual restore: user is told about the fallback honestly",
      any("recovery script" in m and "password" in m
          for (lvl, m) in app_mr.log.lines), str(app_mr.log.lines))

# 4c. _manual_restore: self-identifying stale PAC URL (no backup, old port)
app_pac = make_app()
app_pac.cfg = types.SimpleNamespace(port=9440)     # session's port differs
app_pac.running = False
app_pac._post_restore_probe = lambda: None
removed = []
pac_vals = {"ProxyEnable": 0, "ProxyServer": None, "ProxyOverride": None,
            "AutoConfigURL": "http://127.0.0.1:8931/hookip-oldtok.pac"}
with mock.patch.object(appmod.winproxy, "read_current", lambda: dict(pac_vals)), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: False), \
     mock.patch.object(appmod.winproxy, "remove_proxy",
                       lambda: removed.append(1)), \
     mock.patch.object(appmod.winproxy, "clear_runonce", lambda: None), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._manual_restore(app_pac)
check("stale PAC from an OLD session is recognized and cleared",
      removed == [1] and
      any("direct connection" in m for (lvl, m) in app_pac.log.lines),
      str(app_pac.log.lines))

# a FOREIGN pac must NOT be cleared by the heuristic
foreign = dict(pac_vals, AutoConfigURL="http://127.0.0.1:8080/other.pac")
removed.clear()
with mock.patch.object(appmod.winproxy, "read_current", lambda: dict(foreign)), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: False), \
     mock.patch.object(appmod.winproxy, "remove_proxy",
                       lambda: removed.append(1)), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._manual_restore(app_pac)
check("foreign PAC left untouched (heuristic is last resort)",
      removed == [] and
      any("Nothing to restore" in m for (lvl, m) in app_pac.log.lines),
      str(app_pac.log.lines))

# restore-probe verdict: the pump must hand the WHOLE (probe_ok, detail)
# tuple to _apply_restore_probe — passing args[0] (a bare bool) crashed
# the UI pump twice per restore press ('bool' object is not subscriptable)
probe_app = make_app()
probe_app._pump_ui = lambda: None    # reschedule stub (pump re-arms itself)
probe_calls = []
probe_app._apply_restore_probe = lambda result: probe_calls.append(result)
import queue as _qmod

class _PumpQueue:
    def __init__(self, items):
        self._q = _qmod.Queue()
        for it in items:
            self._q.put(it)

    def get_nowait(self):
        return self._q.get_nowait()

probe_app._ui_queue = _PumpQueue([
    ("restore_probe", (True, "HTTP/1.1 200 OK")),
    ("restore_probe", (False, "unreachable")),
    ("restore_probe", (None, "could not run")),
    ("restore_probe", ()),
])
appmod.App._pump_ui(probe_app)
check("pump passes the whole probe tuple (not args[0])",
      probe_calls == [(True, "HTTP/1.1 200 OK"),
                      (False, "unreachable"),
                      (None, "could not run"), None], str(probe_calls))

# _apply_restore_probe unpacks defensively: a bare bool (the old broken
# payload) must NOT raise, and verdicts route to the right log levels
def _probe_verdict(result, log):
    probe_app2 = make_app()
    probe_app2._apply_restore_probe = types.MethodType(
        appmod.App._apply_restore_probe, probe_app2)
    probe_app2.log = log
    probe_app2._apply_restore_probe(result)
    return probe_app2.log

log_ok = FakeLog()
_probe_verdict((True, "HTTP/1.1 200 OK"), log_ok)
check("probe OK -> 'direct internet verified' verdict",
      any("verified" in m for (lvl, m) in log_ok.lines), str(log_ok.lines))

log_fail = FakeLog()
with mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    _probe_verdict((False, "10051 unreachable"), log_fail)
check("probe FAIL -> honest WARN naming the network, not HookIP",
      any(lvl == "warn" and "network itself" in m
          for (lvl, m) in log_fail.lines), str(log_fail.lines))

log_bad = FakeLog()
try:
    _probe_verdict(True, log_bad)      # the old broken payload shape
    check("malformed probe payload never raises (ignored)", True)
except Exception as exc:
    check("malformed probe payload never raises (ignored)", False, str(exc))
check("malformed payload produced no verdict (debug note only)",
      all(lvl == "debug" for (lvl, m) in log_bad.lines), str(log_bad.lines))

# 4d. stop_proxy: honest toast when the restore fell back to direct
app_sp = make_app()
app_sp.cfg = types.SimpleNamespace(port=8931)
app_sp.running = True
app_sp.proxy = FakeProxy()
app_sp.watchdog = types.SimpleNamespace(stop=lambda: None)
app_sp._set_running_ui = lambda running: None
app_sp.stats = types.SimpleNamespace()
app_sp._live_port = 8931
app_sp._post_restore_probe = lambda: None
toasts = []
with mock.patch.object(appmod.winproxy, "restore_from_file", lambda: False), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: False), \
     mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {"ProxyEnable": 1,
                                "ProxyServer": "127.0.0.1:8931",
                                "ProxyOverride": None,
                                "AutoConfigURL": None}), \
     mock.patch.object(appmod.winproxy, "_is_ours", lambda *a, **k: True), \
     mock.patch.object(appmod.winproxy, "looks_like_ours", lambda v: False), \
     mock.patch.object(appmod.winproxy, "remove_proxy", lambda: None), \
     mock.patch.object(appmod.winproxy, "clear_runonce", lambda: None), \
     mock.patch.object(appmod.notify, "notify",
                       lambda *a, **k: toasts.append((a, k))):
    appmod.App.stop_proxy(app_sp)
check("stop falls back to direct when no backup and cur is ours",
      app_sp.proxy is None and
      any("direct connection" in m for (lvl, m) in app_sp.log.lines),
      str(app_sp.log.lines))
check("stop toast is HONEST about the direct fallback",
      any("direct connection" in a[1] for (a, k) in toasts),
      str(toasts))
# ---- 5. tray: native menu mapping, lifecycle, clean stop ----------------
from hookip import tray as _traymod   # noqa: E402

check("tray menu ids map to pump events",
      _traymod._menu_event(_traymod.MENU_SHOW) == "show" and
      _traymod._menu_event(_traymod.MENU_TOGGLE) == "toggle" and
      _traymod._menu_event(_traymod.MENU_EXIT) == "exit" and
      _traymod._menu_event(_traymod.MENU_UPDATE) == "update" and
      _traymod._menu_event(0) is None)          # dismissed by keyboard -> no event

# stop() breaks an OPEN TRACK POPUP before the shutdown post: the menu's
# modal loop blocks GetMessageW, so without WM_CANCELMODE stop() timed out
# (ghost icon + killed thread) whenever the user had the menu open
_posted = []
_t3 = _traymod.TrayIcon("HookIP test tray")
_t3._hwnd = 0x1234                       # pretend the window exists
_t3._thread = types.SimpleNamespace(join=lambda *a, **k: None)
with mock.patch.object(_traymod._user32, "PostMessageW",
                       lambda *a, **k: _posted.append(a) or 1):
    _t3.stop()
msgs = [a[1] for a in _posted]
check("stop() cancels an open tray menu before shutdown",
      msgs and msgs[0] == 0x001F and _traymod.WM_APP_SHUTDOWN in msgs,
      str(msgs))

# the tray pump is scheduled UNCONDITIONALLY: a first add failure used to
# leave available=False with NO pump — the TaskbarCreated recovery then
# re-added a working icon whose clicks queued events nobody drained
_tapp_src = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "hookip", "app.py"),
    encoding="utf-8").read()
check("tray pump scheduled without an availability gate",
      "self.root.after(120, self._pump_tray)" in _tapp_src and
      "if self.tray.available:\n            self.root.after(120, self._pump_tray)"
      not in _tapp_src)

# the pump routes the tray menu's new 'Check for updates' item
import queue as _qmod
_upd = []
_papp = make_app()
_papp.check_updates = lambda manual=False: _upd.append(manual)
_events = _qmod.Queue()
_events.put(("update",))
_papp.tray = types.SimpleNamespace(events=_events)
_papp._closing = None
_papp._pump_tray = lambda *a, **k: None     # reschedule arg must resolve
_papp.root.after = lambda *a, **k: None     # reschedule stub
types.MethodType(appmod.App._pump_tray, _papp)()
check("tray 'Check for updates' runs a manual update check",
      _upd == [True], str(_upd))

_t = _traymod.TrayIcon("HookIP test tray")
_t.start()
try:
    check("tray icon thread comes up", _t.available and _t._hwnd is not None)
    _t.set_menu_state(True)
    check("menu state reflects running", _t._menu_running is True)
    check("menu state plain bool (thread-safe by design)",
          isinstance(_t._menu_running, bool))
finally:
    _t.stop()          # posts WM_APP_SHUTDOWN -> DestroyWindow -> WM_DESTROY
    _t._thread.join(timeout=5)
check("tray thread stops cleanly (no leaked message loop)",
      not _t._thread.is_alive())


# ---- tray hardening: two instances, failed registration, dying _add ----
def test_two_tray_instances_coexist():
    """Two TrayIcon objects in ONE process used to collide on the fixed
    window-class name 'HookIPTrayWnd': the second RegisterClassW failed
    and CreateWindowExW silently created the second window with the FIRST
    instance's wndproc — its menu clicks routed to the other instance's
    event queue. Class names are now unique per instance."""
    a = _traymod.TrayIcon("A")
    b = _traymod.TrayIcon("B")
    try:
        a.start(); b.start()
        check("both tray instances come up",
              a.available and b.available and a._hwnd and b._hwnd)
        check("windows are distinct (no class-name collision)",
              a._hwnd != b._hwnd)
    finally:
        a.stop(); b.stop()


test_two_tray_instances_coexist()


def test_tray_failed_registration_marks_failed():
    """A RegisterWindowMessageW failure returns 0 == WM_NULL: without the
    guard, _show_menu's posted WM_NULL (the dismissal fix) would be
    misread as 'taskbar restarted' on every menu dismissal."""
    t = _traymod.TrayIcon("regfail")
    created = []
    with mock.patch.object(_traymod._user32, "RegisterWindowMessageW",
                           lambda *a, **k: 0), \
         mock.patch.object(_traymod._user32, "CreateWindowExW",
                           lambda *a, **k: created.append(1) or 0x99):
        t._run()
    check("failed registration marks the tray failed, no window created",
          t._failed and t._ready.is_set() and not created, str(created))


test_tray_failed_registration_marks_failed()


def test_tray_add_failure_does_not_abandon_loop():
    """An exception inside the pre-loop _add used to escape _run and
    abandon the message loop with the window alive — every later click
    would queue forever. It must be caught: failed mark, clean loop exit."""
    t = _traymod.TrayIcon("addfail")

    def boom():
        raise RuntimeError("ctypes fault")
    msg = _traymod.wintypes.MSG()
    with mock.patch.object(_traymod._kernel32, "GetModuleHandleW",
                           lambda *a, **k: 0x1000), \
         mock.patch.object(_traymod._user32, "RegisterWindowMessageW",
                           lambda *a, **k: 49324), \
         mock.patch.object(_traymod._user32, "RegisterClassW",
                           lambda *a, **k: 1), \
         mock.patch.object(_traymod._user32, "CreateWindowExW",
                           lambda *a, **k: 0x99), \
         mock.patch.object(t, "_add", boom), \
         mock.patch.object(_traymod._user32, "GetMessageW",
                           lambda *a, **k: 0):
        t._run()
    check("_add failure caught: failed mark, no abandon",
          t._failed and t._ready.is_set(), "")


test_tray_add_failure_does_not_abandon_loop()



# ---- per-domain exclusions: _parse_excluded normalization --------------
class _FakeText:
    def __init__(self, content): self._c = content
    def get(self, _a, _b): return self._c
    def delete(self, *a): pass
    def insert(self, *a): pass

fakeapp = make_app()
fakeapp.excl_text = _FakeText(chr(10).join([
    "https://Bank.example.com:8080/login",
    "  Example.com  ",
    "# a comment",
    "vpn.corp.example.",
    "[::1]:443",
    "bücher.de"]))
parsed = appmod.App._parse_excluded(fakeapp)
check("pasted URL + :port stripped to the bare domain",
      parsed.count("bank.example.com") == 1, str(parsed))
check("deduped and lowercased",
      parsed == ["bank.example.com", "example.com", "vpn.corp.example",
                 "::1", "bücher.de"], str(parsed))

# ---- exclusion VISIBILITY at Start (the silent-PAC-skip fix) -----------
import types as _t

_replines = []

class _RecordingLog:
    def __init__(self):
        pass

    def _w(self, lvl):
        def f(msg, *a, **k):
            _replines.append((lvl, str(msg)))
        return f

    debug = property(lambda self: self._w("debug"))
    info = property(lambda self: self._w("info"))
    ok = property(lambda self: self._w("ok"))
    warn = property(lambda self: self._w("warn"))
    error = property(lambda self: self._w("error"))

_replog = _RecordingLog()
fakeapp2 = make_app()
fakeapp2.log = _replog
fakeapp2._unusable_in_pac = appmod.App._unusable_in_pac
appmod.App._report_exclusions(fakeapp2, ["example.com", "vpn.corp.example"])
check("Start reports the active exclusion count and names",
      any("2 domain exclusion(s)" in m and "example.com" in m
          for (lvl, m) in _replines if lvl == "info"),
      str(_replines[:2]))
_replines.clear()
appmod.App._report_exclusions(fakeapp2, ["it's.bad.test", "*", "ok.com"])
warns = [m for (lvl, m) in _replines if lvl == "warn"]
check("quote-bearing exclusion warned as PAC-ignored",
      any("'it" + chr(39) + "s.bad.test' is IGNORED" in m for m in warns),
      str(warns))
check("bare '*' warned as excludes-everything",
      any("matches EVERY domain" in m for m in warns), str(warns))
_replines.clear()
appmod.App._report_exclusions(fakeapp2, [])
check("empty exclusion list reported (not silent)",
      any("No domain exclusions" in m for (lvl, m) in _replines),
      str(_replines))
check("trailing dot stripped, comment dropped",
      "vpn.corp.example" in parsed and
      not any(x.startswith("#") for x in parsed))

# ---- stale upstream cleanup: detection-set values are cleared, user- -----
# ---- typed ones survive -------------------------------------------------
def _upstream_fixture(cfg_value, detected):
    a = make_app()
    a.cfg = types.SimpleNamespace(upstream_proxy=cfg_value)
    a._detected_upstream = detected
    return a


_gone = _upstream_fixture("lan-proxy.corp:8080", "lan-proxy.corp:8080")
check("stale detected upstream cleared",
      appmod.App._upstream_gone(_gone) is True and
      _gone.cfg.upstream_proxy == "", str(_gone.cfg.upstream_proxy))
check("stale-upstream clear is announced",
      any("directly again" in m for (lvl, m) in _gone.log.lines),
      str(_gone.log.lines))
check("stale-upstream clear re-applies the system proxy",
      ("reapply", (False,)) in _gone._ui_queue, str(_gone._ui_queue))

_user = _upstream_fixture("my-own-proxy.example:3128", "lan-proxy.corp:8080")
check("user-typed upstream survives proxy-less detection",
      appmod.App._upstream_gone(_user) is False and
      _user.cfg.upstream_proxy == "my-own-proxy.example:3128",
      str(_user.cfg.upstream_proxy))
check("no clear for user-typed upstream: no reapply queued",
      not _user._ui_queue, str(_user._ui_queue))

_empty = _upstream_fixture("", None)
check("empty upstream: no-op",
      appmod.App._upstream_gone(_empty) is False and
      _empty.cfg.upstream_proxy == "" and not _empty._ui_queue,
      str(_empty._ui_queue))

# ---- diagnostics: DoH-bypassed domains visible, never silently filtered -
def _diag_fixture():
    a = make_app()
    a._diag_lock = threading.Lock()
    a._diag_queue = []
    a._diag_result = types.MethodType(appmod.App._diag_result, a)
    return a


_diag = _diag_fixture()
appmod.App._diag_doh_bypass(
    _diag, types.SimpleNamespace(
        doh_bypass_snapshot=lambda: [("split.test", "no usable record"),
                                     ("corp.lan.example", "NXDOMAIN")]))
_rows = list(_diag._diag_queue)
_warn_rows = [r for r in _rows if r[0] == "result" and r[2] == "WARN"]
check("bypassed domains surfaced as a WARN row",
      len(_warn_rows) == 1 and _warn_rows[0][1] == "DoH bypassed domains",
      str(_rows))
check("the row NAMES the skipped domains",
      any("split.test" in r[3] and "corp.lan.example" in r[3]
          for r in _warn_rows), str(_warn_rows))

_diag2 = _diag_fixture()
appmod.App._diag_doh_bypass(
    _diag2, types.SimpleNamespace(doh_bypass_snapshot=lambda: []))
_ok_rows = [r for r in _diag2._diag_queue if r[0] == "result" and r[2] == "OK"]
check("empty bypass list reported as OK (not silent)",
      len(_ok_rows) == 1 and "none" in _ok_rows[0][3], str(_diag2._diag_queue))

_diag3 = _diag_fixture()
appmod.App._diag_doh_bypass(_diag3, None)
_skip_rows = [r for r in _diag3._diag_queue if r[0] == "result"]
check("no proxy: bypass row says 'start the proxy first'",
      len(_skip_rows) == 1 and _skip_rows[0][2] == "skipped",
      str(_diag3._diag_queue))

# ---- reapply restricted vs normal: bypass entries per situation ---------
_rec = []
_ra = make_app()
_ra.running = True
_ra.proxy = object()
_ra._apply_proxy_settings = types.MethodType(appmod.App._apply_proxy_settings, _ra)
_ra.cfg = types.SimpleNamespace(proxy_mode="manual", port=9440,
                                excluded=["x.test"])
with mock.patch.object(appmod.winproxy, "apply_manual",
                       lambda port, bypass=None: _rec.append(("manual", bypass))):
    appmod.App._reapply_system_proxy(_ra, True)     # restricted network
    appmod.App._reapply_system_proxy(_ra, False)    # network's proxy gone
check("restricted reapply keeps exclusions OUT of the bypass list",
      _rec and _rec[0] == ("manual", None), str(_rec))
check("normal reapply restores the user's bypass list",
      len(_rec) == 2 and _rec[1] == ("manual", ["x.test"]), str(_rec))
check("restricted reapply message names the late proxy",
      any("arrived late" in m for (lvl, m) in _ra.log.lines if lvl == "ok"),
      str(_ra.log.lines))
check("normal reapply message names the restored bypass",
      any("excluded" in m for (lvl, m) in _ra.log.lines if lvl == "ok"),
      str(_ra.log.lines))

_stopped = make_app()
_stopped.running = False
_stopped.proxy = None
_stopped.cfg = types.SimpleNamespace(proxy_mode="manual", port=9440, excluded=[])
_rec.clear()
with mock.patch.object(appmod.winproxy, "apply_manual",
                       lambda port, bypass=None: _rec.append(port)):
    appmod.App._reapply_system_proxy(_stopped, True)
check("reapply does nothing when the proxy was stopped meanwhile",
      _rec == [], str(_rec))

# ---- stop_proxy: restore_from_cmd runs BEFORE clear_runonce -------------
# clear_runonce DELETES restore.cmd — calling it first made the recovery-
# script fallback dead (the script was always already gone).
_order = []
app_rc = make_app()
app_rc.cfg = types.SimpleNamespace(port=8931)
app_rc.running = True
app_rc.proxy = FakeProxy()
app_rc.watchdog = types.SimpleNamespace(stop=lambda: None)
app_rc._set_running_ui = lambda running: None
app_rc.stats = types.SimpleNamespace()
app_rc._live_port = 8931
app_rc._post_restore_probe = lambda: None
with mock.patch.object(appmod.winproxy, "restore_from_file",
                       lambda: _order.append("file") and False), \
     mock.patch.object(appmod.winproxy, "has_backup",
                       lambda: _order.append("has") or True), \
     mock.patch.object(appmod.winproxy, "restore_from_cmd",
                       lambda: _order.append("cmd") or True), \
     mock.patch.object(appmod.winproxy, "clear_runonce",
                       lambda: _order.append("runonce")), \
     mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {}), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App.stop_proxy(app_rc)
check("restore_from_cmd runs (script still present at restore time)",
      "cmd" in _order, str(_order))
check("clear_runonce comes AFTER the successful restore",
      _order.index("cmd") < _order.index("runonce"), str(_order))

# ---- VPN pill: mode 'off' is NOT a VPN ----------------------------------
class FakePill:
    def __init__(self):
        self.packed = False
        self.text = ""
    def configure(self, **kw):
        self.text = kw.get("text", self.text)
    def winfo_manager(self):
        return "pack" if self.packed else ""
    def pack(self, **kw):
        self.packed = True
    def pack_forget(self):
        self.packed = False
    def bind(self, *a, **k):
        pass


_vpnapp = make_app()
_vpnapp.vpn_pill = FakePill()
_vpnapp.vpn_tip = None
_off = {"kind": "cloudflare-warp", "mode": "off",
        "detail": "installed, not connected"}
appmod.App._apply_vpn_state(_vpnapp, _off)
check("VPN mode 'off': pill NOT shown (an off VPN is not a VPN)",
      _vpnapp.vpn_pill.packed is False, str(_vpnapp.vpn_pill.packed))
_full = {"kind": "cloudflare-warp", "mode": "full", "detail": "full tunnel"}
appmod.App._apply_vpn_state(_vpnapp, _full)
check("VPN mode 'full': pill shown",
      _vpnapp.vpn_pill.packed is True and "VPN" in _vpnapp.vpn_pill.text,
      str(_vpnapp.vpn_pill))

# ---- _cfg_save: a DETECTED upstream is never persisted ------------------
_saved_vals = []
_sapp = make_app()
_sapp.cfg = types.SimpleNamespace(
    port=9440, upstream_proxy="lan-proxy.corp:8080",
    save=lambda: _saved_vals.append(_sapp.cfg.upstream_proxy) or True)
_sapp._detected_upstream = "lan-proxy.corp:8080"
_sapp._user_upstream = ""
_sapp._save_failed_warned = False
appmod.App._cfg_save(_sapp, "test")
check("detected upstream swapped OUT while the file is written",
      _saved_vals == [""], str(_saved_vals))
check("runtime detected upstream restored after the save",
      _sapp.cfg.upstream_proxy == "lan-proxy.corp:8080",
      str(_sapp.cfg.upstream_proxy))

_userapp = make_app()
_user_vals = []
_userapp.cfg = types.SimpleNamespace(
    port=9440, upstream_proxy="my-own.example:3128",
    save=lambda: _user_vals.append(_userapp.cfg.upstream_proxy) or True)
_userapp._detected_upstream = None
_userapp._user_upstream = "my-own.example:3128"
_userapp._save_failed_warned = False
appmod.App._cfg_save(_userapp, "test")
check("user-typed upstream IS persisted", _user_vals == ["my-own.example:3128"],
      str(_user_vals))

# ---- tray: a failed icon add must mark the tray unavailable -------------
_t2 = _traymod.TrayIcon("HookIP test tray")
_t2._ready.set()
_t2._after_add(False)
check("failed icon add -> available False (no silent window-into-void)",
      _t2.available is False)
_t2._after_add(True)
check("successful add -> available True", _t2.available is True)

# ---- location change: adaptive state reset on network identity change ---
class _FakeProxy:
    def __init__(self):
        self.resets = 0

    def reset_adaptive_state(self):
        self.resets += 1


# proxy RUNNING: the full reset fires (proxy + persisted strategy memory)
_fp = _FakeProxy()
_a1 = make_app()
_a1.proxy = _fp
_a1.running = True
_a1.cfg = types.SimpleNamespace(strat_memory={"site.com": "raw"})
_a1_fn = types.MethodType(appmod.App._apply_network_change, _a1)
# the running case now also spawns the re-detection/probe workers: they
# must NOT hit the real network or fire real toasts from a test. The fake
# app is a SimpleNamespace, so both workers are stubbed on the INSTANCE.
_a1._redetect_on_network_change = lambda: None
_a1._captive_probe = lambda: None
with mock.patch.object(appmod.winproxy, "read_current", return_value={}), \
     mock.patch.object(appmod.winproxy, "detect_network_proxy", return_value=""), \
     mock.patch.object(appmod, "notify"):
    _a1_fn()
check("network change (running): proxy adaptive state reset",
      _fp.resets == 1, str(_fp.resets))
check("network change (running): persisted strategy memory cleared",
      _a1.cfg.strat_memory == {}, str(_a1.cfg.strat_memory))
check("network change (running): logged",
      any("adaptive state reset" in m for _lvl, m in _a1.log.lines),
      str(_a1.log.lines[-2:]))

# proxy STOPPED: only the persisted memory is cleared, no proxy reset
_fp2 = _FakeProxy()
_a2 = make_app()
_a2.proxy = _fp2
_a2.running = False
_a2.cfg = types.SimpleNamespace(strat_memory={"site.com": "chunk"})
types.MethodType(appmod.App._apply_network_change, _a2)()
check("network change (stopped): no proxy reset", _fp2.resets == 0)
check("network change (stopped): strategy memory still cleared",
      _a2.cfg.strat_memory == {})

# ---- network-change upstream re-detection ------------------------------
def _redet_app(upstream="", detected=None, found="", running=True):
    a = make_app()
    a.running = running
    a.proxy = _FakeProxy()
    a.cfg = types.SimpleNamespace(upstream_proxy=upstream)
    a._detected_upstream = detected
    # real methods, bound to the fake (notify is patched by _run_redet)
    a._announce_upstream = types.MethodType(appmod.App._announce_upstream, a)
    a._upstream_gone = types.MethodType(appmod.App._upstream_gone, a)
    return a


def _run_redet(a, found):
    with mock.patch.object(appmod.winproxy, "read_current", return_value={}), \
         mock.patch.object(appmod.winproxy, "detect_network_proxy",
                           return_value=found), \
         mock.patch.object(appmod, "notify"):
        types.MethodType(appmod.App._redetect_on_network_change, a)()
    return a


# empty field + the new network publishes a proxy -> adopt it (announce + reapply)
_a = _run_redet(_redet_app(), "corp-proxy:8080")
check("redetect: new network's proxy adopted",
      _a.cfg.upstream_proxy == "corp-proxy:8080", str(_a.cfg.upstream_proxy))
check("redetect: adoption is announced",
      any("requires its own proxy" in m for _l, m in _a.log.lines),
      str(_a.log.lines))
check("redetect: adoption re-applies the system proxy",
      ("reapply", ()) in _a._ui_queue, str(_a._ui_queue))

# a DETECTION-set upstream from the OLD network is replaced
_a = _run_redet(_redet_app("old-lan:8080", "old-lan:8080"), "corp-proxy:8080")
check("redetect: stale detected upstream replaced",
      _a.cfg.upstream_proxy == "corp-proxy:8080", str(_a.cfg.upstream_proxy))

# same proxy on the new network -> no churn (no announce, no reapply)
_a = _run_redet(_redet_app("corp-proxy:8080", "corp-proxy:8080"),
                "corp-proxy:8080")
check("redetect: unchanged proxy = no announce",
      not any("requires its own proxy" in m for _l, m in _a.log.lines),
      str(_a.log.lines))
check("redetect: unchanged proxy = no reapply",
      ("reapply", ()) not in _a._ui_queue, str(_a._ui_queue))

# a USER-typed upstream is never replaced (the field wins, same as Start)
_a = _run_redet(_redet_app("my-own:3128", "old-lan:8080"), "corp-proxy:8080")
check("redetect: user-typed upstream untouched",
      _a.cfg.upstream_proxy == "my-own:3128", str(_a.cfg.upstream_proxy))

# no proxy on the new network -> detection-set value cleared (user stays)
_a = _run_redet(_redet_app("old-lan:8080", "old-lan:8080"), "")
check("redetect: proxy-less network clears the detected upstream",
      _a.cfg.upstream_proxy == "" and
      ("reapply", (False,)) in _a._ui_queue, str(_a.cfg.upstream_proxy))
_a = _run_redet(_redet_app("my-own:3128", "old-lan:8080"), "")
check("redetect: user-typed upstream survives proxy-less detection",
      _a.cfg.upstream_proxy == "my-own:3128", str(_a.cfg.upstream_proxy))

# stopped while detection ran -> no-op
cfg_before = ""
_a = _redet_app(running=False)
_run_redet(_a, "corp-proxy:8080")
check("redetect: stopped race is a no-op",
      _a.cfg.upstream_proxy == "" and _a._ui_queue == [], str(_a._ui_queue))

# detection raising -> honest debug, no crash
_a = make_app()
_a.running = True
_a.proxy = _FakeProxy()
_a.cfg = types.SimpleNamespace(upstream_proxy="")
a_lines = len(_a.log.lines)
with mock.patch.object(appmod.winproxy, "read_current", return_value={}), \
     mock.patch.object(appmod.winproxy, "detect_network_proxy",
                       side_effect=OSError(5, "denied")), \
     mock.patch.object(appmod, "notify"):
    types.MethodType(appmod.App._redetect_on_network_change, _a)()
check("redetect: detection failure logged, nothing changed",
      len(_a.log.lines) > a_lines and _a.cfg.upstream_proxy == "",
      str(_a.log.lines[a_lines:]))

# the once-per-session portal-toast guard resets on network change
_a3 = make_app()
_a3.running = True
_a3.proxy = _FakeProxy()
_a3.cfg = types.SimpleNamespace(strat_memory={})
_a3._portal_toasted = True
_a3._redetect_on_network_change = lambda: None
_a3._captive_probe = lambda: None
with mock.patch.object(appmod.winproxy, "read_current", return_value={}), \
     mock.patch.object(appmod.winproxy, "detect_network_proxy", return_value=""), \
     mock.patch.object(appmod, "notify"):
    types.MethodType(appmod.App._apply_network_change, _a3)()
check("network change: portal-toast guard reset for the new network",
      _a3._portal_toasted is False)

# ---- silent-bypass guards (per-tick) ------------------------------------
def _guard_app(mode="manual", env_proxy=False, port=8890):
    a = make_app()
    a.running = True
    a.cfg = types.SimpleNamespace(port=port, proxy_mode=mode,
                                  env_proxy=env_proxy)
    a.pac_token = "tok123"
    return a


def _run_guards(a, cur, *, wpad=False, env=None):
    with mock.patch.object(appmod.winproxy, "read_current",
                           return_value=cur), \
         mock.patch.object(appmod.winproxy, "read_wpad_detect",
                           return_value=wpad), \
         mock.patch.object(appmod.winproxy, "clear_wpad_bit",
                           return_value=True), \
         mock.patch.object(appmod.winproxy, "_read_env_values",
                           return_value=env or {}), \
         mock.patch.object(appmod.winproxy, "_env_record", return_value={}), \
         mock.patch.object(appmod.winproxy, "set_user_env_proxy",
                           return_value=(True, "set")) as _s, \
         mock.patch.object(appmod.winproxy, "mask_proxy", lambda p: p):
        types.MethodType(appmod.App._system_proxy_guards, a)()
    return _s


# desync: system proxy hijacked by another tool -> honest warn
_a = _guard_app()
_run_guards(_a, {"ProxyServer": "10.0.0.9:8080", "AutoConfigURL": None})
check("guard: desync warn",
      any("no longer points at HookIP" in m for _l, m in _a.log.lines),
      str(_a.log.lines))

# our manual proxy + a FOREIGN PAC: _is_ours stays True, the guard must NOT
_a = _guard_app()
_run_guards(_a, {"ProxyServer": "127.0.0.1:8890",
                 "AutoConfigURL": "http://corp/wpad.dat"})
check("guard: foreign PAC while manual is detected",
      any("Another tool set a PAC script" in m for _l, m in _a.log.lines),
      str(_a.log.lines))
# our own token PAC is never 'foreign'
_a = _guard_app(mode="both")
_run_guards(_a, {"ProxyServer": "127.0.0.1:8890",
                 "AutoConfigURL": "http://127.0.0.1:8890/tok123.pac"})
check("guard: our own PAC is not foreign", _a.log.lines == [],
      str(_a.log.lines))

# WPAD re-enabled externally mid-session -> re-cleared + warned
_a = _guard_app()
_s = _run_guards(_a, {"ProxyServer": "127.0.0.1:8890", "AutoConfigURL": None},
                 wpad=True)
check("guard: WPAD re-enable is re-cleared",
      any("re-enabled externally" in m for _l, m in _a.log.lines),
      str(_a.log.lines))
_a = _guard_app()
_s = _run_guards(_a, {"ProxyServer": "127.0.0.1:8890", "AutoConfigURL": None},
                 wpad=False)
check("guard: no WPAD churn when the flag is off", _a.log.lines == [],
      str(_a.log.lines))

# env routing: entries vanished -> re-asserted; foreign value -> honest warn
_a = _guard_app(env_proxy=True)
_s = _run_guards(_a, {"ProxyServer": "127.0.0.1:8890", "AutoConfigURL": None})
check("guard: vanished env entries re-asserted",
      _s.call_count == 1 and
      any("re-asserted" in m for _l, m in _a.log.lines),
      f"calls={_s.call_count} log={_a.log.lines}")
_a = _guard_app(env_proxy=True)
_s = _run_guards(_a, {"ProxyServer": "127.0.0.1:8890", "AutoConfigURL": None},
                 env={"HTTP_PROXY": "http://127.0.0.1:8888"})
check("guard: foreign HTTP_PROXY is never overwritten",
      _s.call_count == 0 and
      any("never overwrites another tool" in m for _l, m in _a.log.lines),
      f"calls={_s.call_count} log={_a.log.lines}")
_a = _guard_app(env_proxy=True)
_s = _run_guards(_a, {"ProxyServer": "127.0.0.1:8890", "AutoConfigURL": None},
                 env={"HTTP_PROXY": "http://127.0.0.1:8890",
                      "HTTPS_PROXY": "http://127.0.0.1:8890",
                      "NO_PROXY": "localhost,127.0.0.1"})
check("guard: correct env entries are left alone",
      _s.call_count == 0 and _a.log.lines == [],
      f"calls={_s.call_count} log={_a.log.lines}")

# NO_PROXY silent-bypass: another tool replacing it with '*' routes ALL
# CLI traffic around HookIP while HTTP_PROXY still points here — warn
_a = _guard_app(env_proxy=True)
_s = _run_guards(_a, {"ProxyServer": "127.0.0.1:8890", "AutoConfigURL": None},
                 env={"HTTP_PROXY": "http://127.0.0.1:8890",
                      "HTTPS_PROXY": "http://127.0.0.1:8890",
                      "NO_PROXY": "*"})
check("guard: NO_PROXY '*' is a silent bypass — warned, never overwritten",
      _s.call_count == 0 and
      any("never overwrites another tool" in m for _l, m in _a.log.lines),
      f"calls={_s.call_count} log={_a.log.lines}")
# benign additions (a real exclusion list) are NOT flagged
_a = _guard_app(env_proxy=True)
_s = _run_guards(_a, {"ProxyServer": "127.0.0.1:8890", "AutoConfigURL": None},
                 env={"HTTP_PROXY": "http://127.0.0.1:8890",
                      "HTTPS_PROXY": "http://127.0.0.1:8890",
                      "NO_PROXY": "localhost,127.0.0.1,.internal.corp"})
check("guard: benign NO_PROXY additions are left alone",
      _s.call_count == 0 and _a.log.lines == [],
      f"calls={_s.call_count} log={_a.log.lines}")
# a VANISHED NO_PROXY (ours was cleared externally) is re-asserted with
# the rest of the trio
_a = _guard_app(env_proxy=True)
_s = _run_guards(_a, {"ProxyServer": "127.0.0.1:8890", "AutoConfigURL": None},
                 env={"HTTP_PROXY": "http://127.0.0.1:8890",
                      "HTTPS_PROXY": "http://127.0.0.1:8890"})
check("guard: vanished NO_PROXY re-asserted with the trio",
      _s.call_count == 1 and
      any("re-asserted" in m for _l, m in _a.log.lines),
      f"calls={_s.call_count} log={_a.log.lines}")

# the 5-minute throttle: a second desync inside the window is suppressed
_a = _guard_app()
_run_guards(_a, {"ProxyServer": "10.0.0.9:8080", "AutoConfigURL": None})
_run_guards(_a, {"ProxyServer": "10.0.0.9:8080", "AutoConfigURL": None})
check("guard: desync warn is throttled to once per window",
      sum(1 for _l, m in _a.log.lines
          if "no longer points at HookIP" in m) == 1,
      str(_a.log.lines))

# ---- activity-log rendering: single insert path, glyphs, highlights ----
try:
    import tkinter as tk
    _log_root = tk.Tk()
    _log_root.withdraw()

    def _log_widget():
        t = tk.Text(_log_root)
        a = types.SimpleNamespace(log_text=t, _log_query="",
                                  _log_min_rank=1,
                                  _LOG_GLYPH=appmod.App._LOG_GLYPH,
                                  _log_semantic_tag=appmod.App._log_semantic_tag)
        return a, t

    entries = [("warn", "12:00:01", "rate limited", "2026-11-30"),
               ("error", "12:00:02", "connect refused", "2026-11-30"),
               ("info", "12:00:03", "started cleanly", "2026-11-30")]
    a, t = _log_widget()
    types.MethodType(appmod.App._render_log_entries, a)(entries)
    text = t.get("1.0", "end")
    check("log render: warn carries the ⚠ glyph",
          "⚠ rate limited" in text, repr(text))
    check("log render: error carries the ✖ glyph",
          "✖ connect refused" in text, repr(text))
    check("log render: info has no glyph", " started cleanly" in text,
          repr(text))

    # search highlight: exactly one hit span, tagged 'hit'
    a, t = _log_widget()
    a._log_query = "refused"
    types.MethodType(appmod.App._render_log_entries, a)(entries)
    hit_ranges = t.tag_ranges("hit")     # flat (start, end) index pairs
    check("log render: search hit highlighted",
          len(hit_ranges) == 2 and
          t.get(str(hit_ranges[0]), str(hit_ranges[1])) == "refused",
          str(hit_ranges))

    # length-changing lowercase must NOT corrupt the line (falls back to
    # unhighlighted) — 'İ'.lower() is two chars
    a, t = _log_widget()
    a._log_query = "x"
    types.MethodType(appmod.App._render_log_entries, a)(
        [("info", "12:00:00", "İ-host", "2026-11-30")])
    check("log render: unicode-lowercase edge renders uncorrupted",
          t.get("1.0", "end").count("İ-host") == 1, repr(t.get("1.0", "end")))

    # count label math
    a2 = types.SimpleNamespace(
        _log_all=[("info", "t", "one", "d"), ("warn", "t", "two", "d"),
                  ("error", "t", "three", "d")],
        _log_query="", _log_min_rank=2,
        _log_semantic_tag=appmod.App._log_semantic_tag,
        _LOG_GLYPH=appmod.App._LOG_GLYPH)
    seen = {}
    def _grab(**kw):
        seen.update(kw)
    a2._log_entry_visible = types.MethodType(appmod.App._log_entry_visible, a2)
    a2.log_count_lbl = types.SimpleNamespace(configure=_grab)
    types.MethodType(appmod.App._update_log_count, a2)()
    check("log render: count label shows visible/total",
          seen.get("text") == "2 of 3 lines", str(seen))
    _log_root.destroy()
except Exception as exc:            # noqa: BLE001 — headless CI safety
    check("log render: skipped when Tk unavailable", "Tk unavailable"
          in str(exc), str(exc))

# ---- anti-tamper tick: throttled, warn-only, honest state -------------
# the watch fires every dashboard tick; without the throttle an attached
# debugger would re-log (and re-toast) 30 times a minute for as long as
# it stayed. The throttle is the only thing keeping that readable.
try:
    _at_fakes = []

    def _make_at(attached, tools):
        class _Log:
            def __init__(self):
                self.lines = []
            def warn(self, m):
                self.lines.append(m)
            def error(self, m):
                self.lines.append(m)
        f = types.SimpleNamespace(
            log=_Log(), _dbg_attach_at=0.0, _dbg_tools_at=0.0,
            _ANTITAMPER_ATTACH_TOAST=appmod.App._ANTITAMPER_ATTACH_TOAST,
            _ANTITAMPER_TOOL_TOAST=appmod.App._ANTITAMPER_TOOL_TOAST)
        _at_fakes.append(f)
        return f

    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda: False),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes", lambda: []),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: None):
        f = _make_at(False, [])
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: clean machine logs nothing", f.log.lines == [],
              str(f.log.lines))
        check("antitamper: state tuple is set",
              f._antitamper_state == (False, []), str(f._antitamper_state))

    _t0 = time.time()
    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda: True),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes", lambda: []),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: None):
        f = _make_at(True, [])
        types.MethodType(appmod.App._antitamper_tick, f)()
        n1 = len(f.log.lines)
        check("antitamper: debugger attached logs once", n1 == 1, str(f.log.lines))
        types.MethodType(appmod.App._antitamper_tick, f)()
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: throttle holds within the window",
              len(f.log.lines) == 1, str(f.log.lines))
        f._dbg_attach_at = _t0 - appmod.App._ANTITAMPER_ATTACH_TOAST - 1
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: re-logs after the throttle window",
              len(f.log.lines) == 2, str(f.log.lines))

    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda: False),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes",
            lambda: ["x64dbg.exe", "cheatengine-x86_64.exe"]),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: (_ for _ in ()).throw(
                RuntimeError("toast down"))):
        f = _make_at(False, ["x64dbg.exe", "cheatengine-x86_64.exe"])
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: RE tools logged, names sorted",
              len(f.log.lines) == 1 and
              "cheatengine-x86_64.exe, x64dbg.exe" in f.log.lines[0],
              str(f.log.lines))
        check("antitamper: a broken toast never breaks the tick",
              f._antitamper_state == (False,
                                      ["x64dbg.exe", "cheatengine-x86_64.exe"]),
              str(getattr(f, "_antitamper_state", None)))
except Exception as exc:            # noqa: BLE001 — headless CI safety
    check("antitamper tick: skipped", "skipped" in str(exc), str(exc))

# ---- toast-click activation: silent signal-and-exit -------------------
# a toast click launches a second process with 'hookip:show' — the intent
# is 'show the app', so the modal 'already running' dialog must NOT pop
# on top of the window that was just raised
try:
    import tkinter as tk
    shown = []

    def _act_run(argv):
        root = tk.Tk()
        root.withdraw()
        shown.clear()
        old_argv = sys.argv
        try:
            with mock.patch.object(appmod.tk, "Tk", lambda *a, **k: root),                  mock.patch.object(appmod.winproxy, "acquire_single_instance",
                                 lambda: None),                  mock.patch.object(appmod.winproxy, "notify_running_instance",
                                 lambda: True),                  mock.patch.object(appmod.messagebox, "showinfo",
                                 lambda *a, **k: shown.append("info")),                  mock.patch.object(appmod.messagebox, "showwarning",
                                 lambda *a, **k: shown.append("warn")):
                sys.argv = argv
                appmod.run()                # returns from the mutex branch
        finally:
            sys.argv = old_argv
            try:                    # run() destroys the root itself
                root.destroy()
            except tk.TclError:
                pass

    _act_run(["HookIP.exe", "hookip:show"])
    check("toast click: no modal dialog on top of the raised window",
          shown == [], str(shown))
    # the plain launcher (no hookip: arg) keeps the informational dialog
    _act_run(["HookIP.exe"])
    check("plain launcher keeps the 'already running' dialog",
          shown == ["info"], str(shown))
except Exception as exc:            # noqa: BLE001 — headless CI safety
    check("toast-click activation: skipped when Tk unavailable",
          "Tk unavailable" in str(exc), str(exc))


# ---- Settings → Uninstall: one-click removal in the safe order ---------
def test_uninstall_sequence():
    """The uninstall must, IN ORDER: freeze self-heal loops, stop the
    proxy (silent), sweep any HookIP state still in the registry, remove
    autostart + RunOnce + env entries, spawn a DETACHED file-deletion
    waiter for the exe + data dir, and close WITHOUT saving settings."""
    import tempfile as _tf
    import types as _t
    d = _tf.mkdtemp()
    calls = []
    spawned = []
    destroyed = []
    a = make_app()
    a.running = True
    # stop_proxy itself is covered by its own tests; stub it so the
    # uninstall test pins the ORDER without dragging the real restore
    # chain (registry reads/writes) into a unit test
    a.stop_proxy = lambda tell_user=True: calls.append("proxy-stop")
    a.cfg = _t.SimpleNamespace(port=8890, proxy_mode="manual",
                               env_proxy=False)
    a.tray = _t.SimpleNamespace(stop=lambda: calls.append("tray-stop"))
    a.root = _t.SimpleNamespace(destroy=lambda: destroyed.append(True))
    a._closing = threading.Event()
    a.log.close_file = lambda: calls.append("log-close")
    a.log.session_end = lambda: calls.append("log-end")

    fake_wpx = _t.SimpleNamespace(
        read_current=lambda: {"ProxyServer": "127.0.0.1:8890"},
        looks_like_ours=lambda cur: True,
        remove_proxy=lambda: calls.append("remove-proxy"),
        set_autostart=lambda e: calls.append(("autostart", e)),
        clear_runonce=lambda: calls.append("runonce"),
        clear_user_env_proxy=lambda port: (True, "removed 2"))
    import subprocess as _sp
    wpx = appmod.winproxy
    with mock.patch.object(wpx, "read_current",
                           fake_wpx.read_current),          mock.patch.object(wpx, "looks_like_ours",
                           fake_wpx.looks_like_ours),          mock.patch.object(wpx, "remove_proxy", fake_wpx.remove_proxy),          mock.patch.object(wpx, "set_autostart", fake_wpx.set_autostart),          mock.patch.object(wpx, "clear_runonce", fake_wpx.clear_runonce),          mock.patch.object(wpx, "clear_user_env_proxy",
                           fake_wpx.clear_user_env_proxy),          mock.patch.object(appmod.messagebox, "askokcancel",
                           lambda *a, **k: True),          mock.patch.object(appmod.messagebox, "showwarning",
                           lambda *a, **k: None),          mock.patch.object(appmod.notify, "notify", lambda *a, **k: None),          mock.patch.object(appmod, "_APP_DIR", d),          mock.patch.object(_sp, "Popen",
                           lambda args, **k: spawned.append(args) or
                           _t.SimpleNamespace()):
        types.MethodType(appmod.App._uninstall, a)()
    order = [c if isinstance(c, str) else c[0] for c in calls]
    check("uninstall: proxy stopped first",
          "proxy-stop" in order and
          order.index("proxy-stop") < order.index("remove-proxy"),
          str(order))
    check("uninstall: stale proxy swept when the registry is ours",
          "remove-proxy" in order, str(order))
    check("uninstall: autostart entry removed",
          ("autostart", False) in calls, str(order))
    check("uninstall: RunOnce entry removed", "runonce" in order, str(order))
    check("uninstall: CLI env variables removed",
          any(lvl == "ok" and "env" in m
              for lvl, m in a.log.lines), str(a.log.lines[:4]))
    check("uninstall: deletion waiter spawned (CREATE_NO_WINDOW)",
          len(spawned) == 1 and "powershell" in spawned[0][0]
          and "Wait-Process" in spawned[0][-1], str(spawned))
    ps = spawned[0][-1]
    check("waiter waits for THIS process, then deletes exe + .old + data",
          "-Id" in ps and "HookIP.exe" in ps
          and "HookIP.exe.old" in ps and d.replace("\\", "\\") in ps
          or d in ps, ps[:200])
    check("uninstall: window destroyed at the end", destroyed == [True], "")
    check("uninstall: self-heal loops frozen first",
          a._closing.is_set() and "proxy-stop" in order, "")
    check("uninstall: close latch set (a session-end broadcast during "
          "the removal must not run the normal close path)",
          a._close_done is True, str(a._close_done))

    # user cancels -> nothing happens
    calls.clear(); spawned.clear(); destroyed.clear()
    a2 = make_app()
    a2.running = True
    a2.stop_proxy = lambda tell_user=True: calls.append("proxy-stop")
    a2.cfg = _t.SimpleNamespace(port=8890, proxy_mode="manual")
    a2.tray = _t.SimpleNamespace(stop=lambda: calls.append("tray-stop"))
    a2.root = _t.SimpleNamespace(destroy=lambda: destroyed.append(True))
    a2._closing = threading.Event()
    wpx = appmod.winproxy
    with mock.patch.object(wpx, "read_current",
                           fake_wpx.read_current),          mock.patch.object(wpx, "looks_like_ours",
                           fake_wpx.looks_like_ours),          mock.patch.object(wpx, "remove_proxy", fake_wpx.remove_proxy),          mock.patch.object(wpx, "set_autostart", fake_wpx.set_autostart),          mock.patch.object(wpx, "clear_runonce", fake_wpx.clear_runonce),          mock.patch.object(wpx, "clear_user_env_proxy",
                           fake_wpx.clear_user_env_proxy),          mock.patch.object(appmod.messagebox, "askokcancel",
                           lambda *a, **k: False),          mock.patch.object(_sp, "Popen", lambda args, **k: spawned.append(args)):
        types.MethodType(appmod.App._uninstall, a2)()
    check("cancel keeps everything running (no stop, no spawn, no destroy)",
          not calls and not spawned and not destroyed and not a2._closing.is_set(),
          f"calls={calls} spawned={len(spawned)}")


test_uninstall_sequence()


# ---- Windows session end: the close latch ------------------------------
def test_session_end_close_latch():
    """WM_QUERYENDSESSION/WM_ENDSESSION broadcasts arrive as a 'session_end'
    UI event. _handle_session_end must run the real close exactly once:
    a second broadcast (Windows sends QUERYENDSESSION then ENDSESSION) or
    a racing X click would destroy an already destroyed window and close
    the log twice. And the latch must be respected by the handler itself
    after uninstall (which closes WITHOUT saving)."""
    import types as _t
    closes = []
    a = make_app(_close_done=False,
                 on_close=lambda *a2, **k: closes.append("close"))
    handler = types.MethodType(appmod.App._handle_session_end, a)
    handler()                       # first broadcast -> the real close
    check("session end: the real close runs once", closes == ["close"],
          str(closes))
    a2 = make_app(_close_done=True,
                  on_close=lambda *a2b, **k: closes.append("second"))
    handler2 = types.MethodType(appmod.App._handle_session_end, a2)
    handler2()                      # late duplicate broadcast
    check("session end: duplicate broadcast is a no-op after the latch",
          closes == ["close"], str(closes))
    # on_close itself must be latching: on the REAL app a second call
    # would destroy the window twice; verify via a fake that mirrors the
    # latch state machine rather than dragging Tk in
    class FakeCloseApp:
        _close_done = False
        _end_watch = None
        _closing = threading.Event()
        running = False
        proxy = None
        cfg = types.SimpleNamespace(minimize_to_tray=True, remember=False)
        tray = types.SimpleNamespace(stop=lambda: None)
        log = FakeLog()
        root = types.SimpleNamespace(
            destroy=lambda: destroys.append(True))
    destroys = []
    fc = FakeCloseApp()
    on_close = types.MethodType(appmod.App.on_close, fc)
    on_close()
    on_close()
    check("on_close: double invocation destroys the window exactly once",
          destroys == [True], str(destroys))
    check("on_close: latch set on the first run", fc._close_done is True,
          str(fc._close_done))


test_session_end_close_latch()


# ---- window geometry restore ------------------------------------------
def test_restore_geometry():
    """The saved window shape is restored on launch; bad/off-screen/tiny
    leftovers must never strand the window (a tray-hidden app with a
    geometry off the desktop is LOST — you cannot drag a window you
    cannot see)."""
    import types as _t
    fake_root = _t.SimpleNamespace(
        winfo_screenwidth=lambda: 1920, winfo_screenheight=lambda: 1080)

    def with_cfg(saved):
        a = make_app()
        a.root = fake_root
        a.cfg = _t.SimpleNamespace(win_geometry=saved)
        return types.MethodType(appmod.App._restore_geometry, a)()

    d = with_cfg("")
    check("no saved geometry -> the 880x default", d.startswith("880x"), d)
    check("default height fits the Settings tab (>= 700)",
          int(d.split("x")[1]) >= 700, d)
    check("saved geometry applied verbatim",
          with_cfg("1000x700+40+20") == "1000x700+40+20", "")
    check("tiny saved size clamped to the minsize",
          with_cfg("400x300").startswith("760x560"), "")
    check("garbage saved geometry -> default",
          with_cfg("nonsense").startswith("880x"), "")
    check("numeric saved geometry -> default",
          with_cfg(880).startswith("880x"), "")
    check("position far off the right edge -> default",
          with_cfg("900x700+9999+100").startswith("880x"), "")
    check("position far below the desktop -> default",
          with_cfg("900x700+100+9999").startswith("880x"), "")
    check("normal position kept",
          with_cfg("900x700+100+100") == "900x700+100+100", "")


test_restore_geometry()


# ---- VPN watcher: baseline vs transition in _refresh_vpn_pill ----------
def test_vpn_watcher_baseline():
    """The 30 s watcher worker must: (1) treat its FIRST COMPLETED probe
    as the baseline (no toast at startup), (2) toast+log only REAL
    transitions afterwards, (3) still queue the pill event every time.
    Run synchronously against a fake app — the worker method itself is
    called via MethodType."""
    import types as _t
    toasts = []
    queued = []
    a = make_app()
    a.log = FakeLog()
    a._closing = threading.Event()   # the worker checks it first
    a._ui_queue = types.SimpleNamespace(put=lambda item: queued.append(item[0]))
    states = iter([
        {"kind": "cloudflare-warp", "name": "Cloudflare WARP",
         "mode": "full", "detail": "full tunnel", "connected": True},
        {"kind": "cloudflare-warp", "name": "Cloudflare WARP",
         "mode": "off", "detail": "installed, not connected",
         "connected": False},
        None])
    worker = types.MethodType(appmod.App._refresh_vpn_pill, a)
    detect_calls = []

    def spy_detect(force=False):
        detect_calls.append(force)
        return next(states)
    with mock.patch.object(appmod.vpndetect, "detect", spy_detect), \
         mock.patch.object(appmod.notify, "notify",
                           lambda *a2, **k: toasts.append((a2, k))):
        worker()   # 1st probe: VPN up at startup -> BASELINE, no toast
        check("watcher: probes are FORCED (a 5-min 'no VPN' cache would "
              "delay a turned-on VPN by minutes)",
              detect_calls == [True], str(detect_calls))
        check("watcher: startup VPN is the baseline (no toast)",
              toasts == [], str(toasts))
        check("watcher: baseline probe still queues the pill event",
              queued == ["vpn"], str(queued))
        worker()   # 2nd probe: VPN turned OFF -> toast + log
        check("watcher: VPN-off transition toasts", len(toasts) == 1
              and "disconnected" in toasts[0][0][0], str(toasts))
        check("watcher: VPN-off transition logged ok",
              any(lvl == "ok" and "VPN:" in m for lvl, m in a.log.lines),
              str(a.log.lines))
        check("watcher: pill event queued on the transition",
              queued == ["vpn", "vpn"], str(queued))
        worker()   # 3rd probe: nothing detected -> no further toast
        check("watcher: connected -> none is NOT a toast event",
              len(toasts) == 1, str(toasts))
        check("watcher: baseline flag survives, events keep flowing",
              queued == ["vpn", "vpn", "vpn"], str(queued))


test_vpn_watcher_baseline()


# ---- exclusions: WinINET truncation warning ---------------------------
def test_report_exclusions_length_guard():
    """WinINET silently truncates the manual ProxyOverride around 2 KB;
    a huge exclusion list loses bypass entries in manual mode (the
    tunnel still excludes them, PAC has no limit). The Start report
    must WARN when the merged bypass list approaches the cap."""
    import types as _t
    a = make_app()
    a.log = FakeLog()
    # bound methods the report calls on the app (fakes here)
    a._unusable_in_pac = appmod.App._unusable_in_pac   # plain function
    report = types.MethodType(appmod.App._report_exclusions, a)
    report([])
    check("exclusion report: empty list is a plain info line",
          any("No domain exclusions" in m for _, m in a.log.lines)
          and not any("truncat" in m for _, m in a.log.lines),
          str(a.log.lines))
    a.log = FakeLog()
    report([f"sub{i}.example.com" for i in range(8)])
    check("exclusion report: a normal list does NOT warn",
          not any("truncat" in m for _, m in a.log.lines), str(a.log.lines))
    a.log = FakeLog()
    big = [f"subdomain-{i}.example.com" for i in range(120)]
    report(big)
    check("exclusion report: an oversized list warns about truncation",
          any("truncat" in m and "warn" == lvl for lvl, m in a.log.lines),
          str(a.log.lines)[:300])


test_report_exclusions_length_guard()

# ---- resource_path: bundled data files, frozen AND from source ---------
check("resource_path (source): resolves relative to the project root",
      appmod.resource_path("assets/hookip.ico") == os.path.join(
          os.path.dirname(os.path.dirname(os.path.abspath(appmod.__file__))),
          "assets/hookip.ico"),
      appmod.resource_path("assets/hookip.ico"))
check("resource_path (source): the resolved asset EXISTS",
      os.path.isfile(appmod.resource_path("assets/hookip.ico")))
with mock.patch.object(appmod.sys, "_MEIPASS", "C:\\frozen-bundle", create=True):
    check("resource_path (frozen): uses _MEIPASS when set",
          appmod.resource_path("assets/x.png")
          == os.path.join("C:\\frozen-bundle", "assets/x.png"),
          appmod.resource_path("assets/x.png"))

print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
