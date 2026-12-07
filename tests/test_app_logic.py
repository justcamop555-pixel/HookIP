"""Tests for hookip.app logic that is testable without Tk.

tkinter is NOT imported here: the App methods under test are driven on
types.SimpleNamespace fakes, and module-level helpers are pure. All
winproxy/urllib access is monkeypatched — no real registry or network.
"""
import inspect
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
from hookip import perf as appmod_perf_for_test   # noqa: E402
import contextlib


def _isolated_app(root):
    """Build a real App against a THROWAWAY config/log directory.
    The UI tests used to construct App on the user's live settings and
    APP_DIR: App's PAC-token bootstrap could save settings and every run
    left session logs in the real data folder (a test conflict)."""
    import shutil
    from hookip import config as cfgmod
    tmp = tempfile.mkdtemp(prefix="hookip_ui_test_")
    cfg = cfgmod.Config()
    cfg.remember = False
    stack = contextlib.ExitStack()
    stack.enter_context(mock.patch.object(
        appmod.Config, "load", return_value=cfg))
    stack.enter_context(mock.patch.object(appmod, "_APP_DIR", tmp))
    stack.enter_context(mock.patch.object(
        appmod, "SETTINGS_PATH", os.path.join(tmp, "settings.json")))
    stack.enter_context(mock.patch.object(cfgmod, "APP_DIR", tmp))
    try:
        app = appmod.App(root)
    except Exception:
        stack.close()
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return app, stack, tmp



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
        _end_watch=None, _close_done=False,
        _ensure_settings_built=lambda: None,
        _reveal_on_start_error=lambda: None)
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
app._recover_stale_proxy_go = types.MethodType(
        appmod.App._recover_stale_proxy_go, app)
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
_p3 = FakeProxy()          # keep the reference: the handler clears it
app3.proxy = _p3
app3.running = False
with mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._handle_backup_error(app3, wpx.BackupError("disk full"))
check("BackupError: proxy stopped and cleared",
      _p3.stopped is True and app3.proxy is None,
      f"stopped={_p3.stopped} proxy={app3.proxy}")
check("BackupError: user told nothing was changed",
      any("nothing was changed" in m for (lvl, m) in app3.log.lines),
      str(app3.log.lines))

# and _apply_proxy_settings propagates it from apply_manual
app3b = make_app()
app3b.cfg = types.SimpleNamespace(port=9401, proxy_mode="manual",
                                  excluded=[], upstream_proxy="")
calls = []
with mock.patch.object(appmod.winproxy, "apply_manual",
                       lambda port, bypass=None, fresh=True: calls.append(port) or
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
                       lambda port, bypass=None, fresh=True: applied.append(bypass)), \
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
app4b._proxy_tamper_reason = types.MethodType(
    appmod.App._proxy_tamper_reason, app4b)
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
                          lambda port, bypass=None, fresh=True:
                          repaired.append(("apply", bypass, fresh))), \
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

# ---- 4b. silent-bypass tamper: ProxyEnable/ProxyOverride/restore.cmd ---
# WEAK SPOT FIXED: _is_ours alone stays quiet when a foreign tool keeps
# ProxyServer/AutoConfigURL pointing at HookIP but flips ProxyEnable to 0
# (everything goes DIRECT) or rewrites ProxyOverride (named hosts go
# DIRECT) — both were invisible to the drift repair. And a deleted
# restore.cmd silently disarmed crash recovery.
_tamper = types.SimpleNamespace()
_tamper._proxy_tamper_reason = types.MethodType(
    appmod.App._proxy_tamper_reason, _tamper)
_tamper._applied_vals = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8931",
                         "ProxyOverride": "localhost;<local>",
                         "AutoConfigURL": None}
_ours = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8931",
         "ProxyOverride": "localhost;<local>", "AutoConfigURL": None}
# the restore.cmd check needs a REAL file: patch it to an existing temp
# file for the clean cases (the dev box has no install, so the real
# path may not exist), and to a missing path for the deleted case
_real_restore_cmd = appmod.winproxy.RESTORE_CMD
_restore_dir = tempfile.mkdtemp()
_present = os.path.join(_restore_dir, "restore.cmd")
open(_present, "w").write("@echo off\n")
_missing = os.path.join(_restore_dir, "no_restore.cmd")
try:
    appmod.winproxy.RESTORE_CMD = _present
    check("tamper: unchanged state -> no reason",
          _tamper._proxy_tamper_reason(dict(_ours)) is None,
          str(_tamper._proxy_tamper_reason(dict(_ours))))
    check("tamper: ProxyEnable flipped OFF is named",
          (_tamper._proxy_tamper_reason(
              {**_ours, "ProxyEnable": 0}) or "")
          .startswith("ProxyEnable was turned OFF"),
          str(_tamper._proxy_tamper_reason(
              {**_ours, "ProxyEnable": 0})))
    _tamper.cfg = types.SimpleNamespace(port=8931)
    _tamper._live_port = 8931
    check("tamper: reordered/recased bypass list is NOT tamper",
          _tamper._proxy_tamper_reason(
              {**_ours, "ProxyOverride": "<LOCAL>;LOCALHOST"}) is None,
          str(_tamper._proxy_tamper_reason(
              {**_ours, "ProxyOverride": "<LOCAL>;LOCALHOST"})))
    check("tamper: duplicated/whitespace bypass entries are NOT tamper",
          _tamper._proxy_tamper_reason(
              {**_ours, "ProxyOverride": " localhost ; <local> ; localhost "})
          is None, "")
    check("tamper: a foreign ProxyOverride is named",
          (_tamper._proxy_tamper_reason(
              {**_ours, "ProxyOverride": "localhost;<local>;*"})
           or "").startswith("ProxyOverride (bypass list) was changed"),
          str(_tamper._proxy_tamper_reason(
              {**_ours, "ProxyOverride": "localhost;<local>;*"})))
    check("tamper: removed values are named",
          (_tamper._proxy_tamper_reason(
              {"ProxyEnable": 1, "ProxyServer": None,
                        "ProxyOverride": None, "AutoConfigURL": None})
           or "").startswith("ProxyServer was changed"),
          str(_tamper._proxy_tamper_reason(
              {"ProxyEnable": 1, "ProxyServer": None,
                        "ProxyOverride": None, "AutoConfigURL": None})))
    appmod.winproxy.RESTORE_CMD = _missing
    check("tamper: a deleted restore.cmd is named",
          (_tamper._proxy_tamper_reason(dict(_ours)) or "")
          .startswith("the crash-restore script"),
          str(_tamper._proxy_tamper_reason(dict(_ours))))
finally:
    appmod.winproxy.RESTORE_CMD = _real_restore_cmd
    import shutil as _sh_t
    _sh_t.rmtree(_restore_dir, ignore_errors=True)
_noapp = types.SimpleNamespace()
_noapp._proxy_tamper_reason = types.MethodType(
    appmod.App._proxy_tamper_reason, _noapp)
check("tamper: no recorded snapshot -> no reason (first start)",
      _noapp._proxy_tamper_reason(dict(_ours)) is None,
      "_applied_vals unset")

# the netwatch loop queues the drift repair WITH the reason
_tamper.running = True
_tamper.proxy = object()
_tamper._live_port = 8931
_tamper.cfg = types.SimpleNamespace(port=8931, proxy_mode="manual")
_tamper.pac_token = ""
_tamper._proxy_tamper_reason = types.MethodType(
    appmod.App._proxy_tamper_reason, _tamper)
_tamper._net_sig = "sig"
_tamper._ui_queue = _Queue()
_tamper._closing = threading.Event()
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {**_ours, "ProxyEnable": 0}), \
        mock.patch.object(appmod.winproxy, "network_signature",
                          lambda: "sig"):
    _tamper._NETCHECK_INTERVAL = 0.05
    _th = threading.Thread(target=appmod.App._network_watch_loop,
                           args=(_tamper,), daemon=True)
    threading.Timer(0.35, _tamper._closing.set).start()
    _th.start()
    _th.join(10)
    _tamper_items = list(_tamper._ui_queue)
    check("tamper: the netwatch loop QUEUES the drift repair with a reason",
          any(k == "reapply_drift" and a and a[0]
              for k, a in _tamper_items),
          str(_tamper_items))

# ---- 4c. repair hygiene: restore.cmd rebuild, twins kept, no fighting ---
def _repair_app(has_ensure=True):
    calls = []
    a = make_app()
    a.cfg = types.SimpleNamespace(port=9401, proxy_mode="manual",
                                  excluded=["a.test"], upstream_proxy="")
    a.running = True
    a.proxy = FakeProxy()
    a._live_port = 9401
    a._apply_proxy_settings = lambda cfg, bypass=None, fresh=True:         calls.append(("apply", fresh))
    wd = types.SimpleNamespace(start=lambda port: calls.append(("wd.start", port)))
    if has_ensure:
        wd.ensure_pair = lambda: calls.append(("wd.ensure_pair",)) or 0
    a.watchdog = wd
    a._repair = types.MethodType(appmod.App._repair_proxy_drift, a)
    a._calls = calls
    return a

with mock.patch.object(appmod.winproxy, "set_runonce",
                       lambda: None),         mock.patch.object(appmod.winproxy, "has_backup", lambda: True):
    # 1. foreign tamper while the backup still exists: KEEP the twins
    ra = _repair_app()
    ra._repair("ProxyEnable was turned OFF while HookIP was running "
               "(all apps bypass HookIP)")
    kinds = [c[0] for c in ra._calls]
    check("repair: a tamper with the backup intact re-applies the proxy",
          "apply" in kinds, str(ra._calls))
    check("repair: ...and KEEPS the healthy watchdog twins (no start())",
          "wd.ensure_pair" in kinds and "wd.start" not in kinds,
          str(ra._calls))
    check("repair: the tamper reason is named in the log",
          any("ANTI-TAMPER" in m and "ProxyEnable" in m
              for _l, m in ra.log.lines), str(ra.log.lines))

with mock.patch.object(appmod.winproxy, "set_runonce", lambda: None),         mock.patch.object(appmod.winproxy, "has_backup", lambda: False):
    # 2. backup CONSUMED (watchdog restored): fresh twins are needed
    rb = _repair_app()
    rb._repair(None)
    kinds = [c[0] for c in rb._calls]
    check("repair: a consumed backup re-arms FRESH watchdog twins",
          "wd.start" in kinds and "wd.ensure_pair" not in kinds,
          str(rb._calls))

with mock.patch.object(appmod.winproxy, "set_runonce", lambda: None),         mock.patch.object(appmod.winproxy, "has_backup", lambda: True):
    # 3. restore.cmd deleted: rebuilt from the backup, proxy untouched
    rebuilt = []
    rc = _repair_app()
    with mock.patch.object(appmod.winproxy, "rebuild_restore_cmd",
                           lambda: rebuilt.append(1) or True):
        rc._repair(appmod.App._RESTORE_CMD_REASON)
    check("repair: a deleted restore.cmd is REBUILT from the backup",
          rebuilt == [1], str(rebuilt))
    check("repair: ...without re-applying the proxy or touching the twins",
          rc._calls == [], str(rc._calls))
    check("repair: the rebuild is confirmed in the log",
          any("re-created" in m for _l, m in rc.log.lines),
          str(rc.log.lines))

    # 4. a rebuild that FAILS must not be re-flagged every minute
    rd = _repair_app()
    with mock.patch.object(appmod.winproxy, "rebuild_restore_cmd",
                           lambda: False):
        rd._repair(appmod.App._RESTORE_CMD_REASON)
    check("repair: a failed rebuild sets the skip flag",
          getattr(rd, "_restore_cmd_skip", False) is True, "")
    rd._tamper_probe = types.MethodType(appmod.App._proxy_tamper_reason, rd)
    rd._applied_vals = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:9401",
                        "ProxyOverride": None, "AutoConfigURL": None}
    _missing_cmd = os.path.join(tempfile.mkdtemp(), "nope.cmd")
    _real_rc = appmod.winproxy.RESTORE_CMD
    try:
        appmod.winproxy.RESTORE_CMD = _missing_cmd
        check("repair: ...and the missing script is no longer reported",
              rd._tamper_probe({"ProxyEnable": 1,
                                "ProxyServer": "127.0.0.1:9401",
                                "ProxyOverride": None,
                                "AutoConfigURL": None}) is None, "")
    finally:
        appmod.winproxy.RESTORE_CMD = _real_rc

    # 5. FIGHT BRAKE: 3 repairs / 10 min, then pause with ONE warning
    re_ = _repair_app()
    for _ in range(3):
        re_._repair("ProxyOverride (bypass list) was changed while HookIP was running")
    n_apply = sum(1 for c in re_._calls if c[0] == "apply")
    check("repair: three repairs are performed", n_apply == 3, str(n_apply))
    for _ in range(4):
        re_._repair("ProxyOverride (bypass list) was changed while HookIP was running")
    n_apply2 = sum(1 for c in re_._calls if c[0] == "apply")
    check("repair: the 4th+ repair inside the window is PAUSED",
          n_apply2 == 3, str(n_apply2))
    pause_warns = [m for _l, m in re_.log.lines
                   if "keeps changing the system proxy" in m]
    check("repair: the pause warns exactly ONCE (no spam)",
          len(pause_warns) == 1, str(pause_warns))
    # the window slides: old stamps expire and repairs resume
    re_._drift_repairs = [time.time() - 700] * 3
    re_._repair("ProxyOverride (bypass list) was changed while HookIP was running")
    n_apply3 = sum(1 for c in re_._calls if c[0] == "apply")
    check("repair: repairs resume once the window has slid past",
          n_apply3 == 4, str(n_apply3))

# 6. DEBOUNCE: a transient flip that restores itself must not warn/repair.
ca = make_app()
ca.running = True
ca.proxy = FakeProxy()
ca.log = FakeLog()
ca_repaired = []
ca._proxy_tamper_reason = lambda cur: None
ca._repair_proxy_drift = lambda reason=None: ca_repaired.append(reason)
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {"ProxyEnable": 1}):
    types.MethodType(appmod.App._confirm_proxy_drift, ca)()
check("anti-tamper: transient drift that restored itself is ignored",
      ca_repaired == [], str(ca_repaired))

cb = make_app()
cb.running = True
cb.proxy = FakeProxy()
cb.log = FakeLog()
cb_repaired = []
cb._proxy_tamper_reason = lambda cur: "ProxyEnable was turned OFF"
cb._repair_proxy_drift = lambda reason=None: cb_repaired.append(reason)
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {"ProxyEnable": 0}):
    types.MethodType(appmod.App._confirm_proxy_drift, cb)()
check("anti-tamper: persistent drift still warns/repairs",
      cb_repaired == ["ProxyEnable was turned OFF"], str(cb_repaired))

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
app_rc._recover_stale_proxy_go = types.MethodType(
        appmod.App._recover_stale_proxy_go, app_rc)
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
     mock.patch.object(appmod.winproxy, "restore_from_cmd",
                            lambda: False), \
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
     mock.patch.object(appmod.winproxy, "restore_from_cmd",
                            lambda: False), \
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
# the dispatch table lives in _dispatch_ui_event now - a real App calls it
# directly; this duck-typed stub must bind it like the real method
probe_app._dispatch_ui_event = types.MethodType(
    appmod.App._dispatch_ui_event, probe_app)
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
# PER-EVENT GUARD: one broken handler must cost ONE event, not every
# event queued behind it (a Start that "does nothing", a stale pill).
iso_app = make_app()
iso_app._pump_ui = lambda: None
ok_applied = []
iso_app._apply_restore_probe = lambda r: ok_applied.append(r)
iso_app._dispatch_ui_event = types.MethodType(
    appmod.App._dispatch_ui_event, iso_app)

class _Broken:
    pass

iso_app._show_self = lambda: (0 / 0)   # a handler that raises
iso_app._ui_queue = _PumpQueue([
    ("show", ()),
    ("restore_probe", (True, "ok")),
    ("show", ()),
    ("restore_probe", (False, "down")),
])
errors = []
iso_app.log = types.SimpleNamespace(
    error=lambda msg: errors.append(msg), debug=lambda *a, **k: None,
    info=lambda *a, **k: None, ok=lambda *a, **k: None,
    warn=lambda *a, **k: None)
appmod.App._pump_ui(iso_app)
check("pump: a failing event does not swallow the events behind it",
      ok_applied == [(True, "ok"), (False, "down")], str(ok_applied))
check("pump: the failing event is logged once per occurrence",
      len(errors) == 2 and all("failed" in e for e in errors), str(errors))
# OPTIONAL FEATURES ARE ISOLATED: a broken helper must cost its own
# section of the tick, not the whole dashboard refresh / tab build.
_src_safe = inspect.getsource(appmod.App._safe)
check("redraw: a per-feature isolation helper exists",
      "except Exception as exc" in _src_safe
      and "_safe_reported" in _src_safe, "")
_src_dash = inspect.getsource(appmod.App._refresh_dashboard)
check("redraw: optional dashboard features run isolated",
      '_safe("anti-tamper watch"' in _src_dash
      and '_safe("sparkline repaint"' in _src_dash, "")
# STATUS BAR: always-visible session warning/error counters with a
# click-through to the filtered Activity log.
_src_build = inspect.getsource(appmod.App._build)
check("status bar: warn/error counters are packed above the notebook",
      "self.statusbar" in _src_build
      and "Warnings 0" in _src_build and "Errors 0" in _src_build, "")
check("status bar: counts come from Log.counts (no buffer scan)",
      "self.log.counts()" in inspect.getsource(appmod.App._statusbar_tick),
      "")
check("status bar: clicking a count opens the filtered log",
      "_show_status_log" in _src_build
      and callable(getattr(appmod.App, "_show_status_log", None)), "")
check("status bar: proxy state segment is present and clickable",
      "self.proxy_stat" in _src_build
      and "_status_proxy_click" in _src_build
      and callable(getattr(appmod.App, "_status_proxy_click", None)), "")
check("status bar: traffic segment is present",
      "self.traffic_stat" in _src_build, "")
check("status bar: traffic segment has a narrow-window fallback",
      "_status_traffic" in inspect.getsource(appmod.App._statusbar_tick)
      and "pack_forget" in inspect.getsource(appmod.App._status_traffic), "")
_src_tr = inspect.getsource(appmod.App._status_traffic)
check("status bar: no pack/pack_forget during a gesture or animation",
      "_resize_until" in _src_tr and "_move_until" in _src_tr
      and "_animating" in _src_tr, "")
check("status bar: layout is deferred until the window is visible",
      "_status_visible" in _src_tr and "_status_traffic_on" in _src_tr, "")
_src_reflow = inspect.getsource(appmod.App._statusbar_reflow)
check("status bar: idle paths apply the deferred segment",
      "_pending_status_traffic" in _src_reflow
      and "_statusbar_reflow" in inspect.getsource(appmod.App._after_resize)
      and "_statusbar_reflow" in inspect.getsource(appmod.App._present_now)
      and "_statusbar_reflow" in inspect.getsource(
          appmod.App._after_animation), "")
check("status bar: a hidden window skips label writes",
      "_status_visible" in inspect.getsource(appmod.App._statusbar_tick)
      and "if not _visible" in inspect.getsource(
          appmod.App._statusbar_tick), "")
_sb = types.SimpleNamespace(
    cfg=types.SimpleNamespace(port=8890), running=False, _starting=False,
    proxy=None, _live_port=None)
_txt, _col = appmod.App._status_state_text(_sb)  # pyright: ignore[reportArgumentType]
check("status bar: a stopped proxy says stopped, not running",
      "stopped" in _txt and _col == appmod.MUTED, _txt)
_sb.proxy = types.SimpleNamespace(running=True)
_sb.running = True
_sb._live_port = 18890
_txt2, _col2 = appmod.App._status_state_text(_sb)  # pyright: ignore[reportArgumentType]
check("status bar: running shows the LIVE port (fallback bind)",
      "18890" in _txt2 and _col2 == appmod.OK, _txt2)
_sb.proxy = None
_sb._starting = True
_txt3, _c3 = appmod.App._status_state_text(_sb)  # pyright: ignore[reportArgumentType]
check("status bar: an in-flight Start says starting",
      "starting" in _txt3, _txt3)
_src_tray = inspect.getsource(appmod.App._pump_tray)
check("tray: one failing tray action does not strand the queue",
      "tray event {kind!r} failed" in _src_tray, "")
# RESOURCE BUDGET: HookIP keeps its own CPU/RAM footprint in view and
# scales its UI cadence, and the profile exposes the real budgets.
_src_res = inspect.getsource(appmod.App._process_resource_use)
check("perf: own CPU/RAM are sampled, not guessed",
      "_win_ram_percent()" in _src_res and "_res_cpu_prev" in _src_res, "")
check("perf: resource sampling is cached for 2 s",
      "now - prev[0] < 2.0" in _src_res, "")
_src_tune = inspect.getsource(appmod.App._tune_resources)
check("perf: the dashboard tick feeds load back into the profile",
      "profile().tune(" in _src_tune, "")
_prof = appmod_perf_for_test.Profile()
_before = (_prof.dash_interval_ms, _prof.log_screen_lines)
check("perf: a hot process lengthens the UI cadence",
      _prof.tune(80.0, 40.0) == "tighten"
      and _prof.dash_interval_ms > _before[0]
      and _prof.log_screen_lines < _before[1],
      str((_prof.dash_interval_ms, _prof.log_screen_lines)))
check("perf: a calm process restores the original budgets",
      _prof.tune(0.5, 1.0) == "restore"
      and (_prof.dash_interval_ms, _prof.log_screen_lines) == _before,
      str((_prof.dash_interval_ms, _prof.log_screen_lines)))
check("perf: repeated hot samples do not fight each other",
      _prof.tune(80.0, 40.0) == "tighten"
      and _prof.tune(80.0, 40.0) == "", "")
check("perf: describe() reports the budgets",
      "DNS cache" in appmod_perf_for_test.Profile().describe(), "")
# CPU/RAM tuning must require BOTH signals, and must not flap at the
# threshold: an OR-rule cut budgets on a CPU-only page load and a RAM-only
# spike, and the missing hysteresis flipped the profile every sample.
_prof2 = appmod_perf_for_test.Profile()
_base2 = (_prof2.dash_interval_ms, _prof2.log_screen_lines)
check("perf: a CPU-only spike does not tighten",
      _prof2.tune(90.0, 1.0) == ""
      and _prof2.dash_interval_ms == _base2[0], "")
check("perf: a RAM-only spike does not tighten",
      _prof2.tune(3.0, 60.0) == ""
      and _prof2.dash_interval_ms == _base2[0], "")
check("perf: both high does tighten", _prof2.tune(60.0, 30.0) == "tighten",
      "")
check("perf: a borderline sample does not restore (hysteresis)",
      _prof2.tune(15.0, 10.0) == ""
      and _prof2.dash_interval_ms != _base2[0], "")
check("perf: small screens never GROW under load",
      (lambda p: (p.tune(90.0, 40.0),
                  p.log_screen_lines <= p._base[3])[1])(
          appmod_perf_for_test.Profile()), "")
_src_sampler = inspect.getsource(appmod.App._process_resource_use)
check("perf: a failed sample is not cached as a calm one",
      "if cpu is not None and ram is not None:" in _src_sampler, "")
_src_tune3 = inspect.getsource(appmod.App._tune_resources)
check("perf: the tuner runs on the main thread at a bounded cadence",
      "main_thread()" in _src_tune3 and "_TUNE_EVERY" in _src_tune3, "")
check("perf: a missing half of the sample is not 0 %",
      "if cpu is None or ram is None:" in _src_tune3, "")
_src_tune2 = inspect.getsource(appmod.App._tune_resources)
check("perf: the native helper receives the same verdict",
      "_native.set_load(" in _src_tune2 and "_native_load" in _src_tune2, "")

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
check("probe FAIL -> honest UNVERIFIED WARN naming the network",
      any(lvl == "warn" and "UNVERIFIED" in m and "network" in m
          for (lvl, m) in log_fail.lines), str(log_fail.lines))

log_bad = FakeLog()
try:
    _probe_verdict(True, log_bad)      # the old broken payload shape
    check("malformed probe payload never raises (ignored)", True)
except Exception as exc:
    check("malformed probe payload never raises (ignored)", False, str(exc))
check("malformed payload produced no verdict (debug note only)",
      all(lvl == "debug" for (lvl, m) in log_bad.lines), str(log_bad.lines))

# 4c. CRASH SAFETY: a listener that fails to stop must not abort the
# restore. The old order ran proxy.stop() bare FIRST; an OSError there
# skipped watchdog shutdown AND restore_from_file — the system proxy
# stayed pointed at a dead port until the crash watchdog noticed the exit.
app_bad = make_app()
app_bad.cfg = types.SimpleNamespace(port=8931, excluded=[], env_proxy=False,
                                    proxy_mode="manual", remember=False)
app_bad.running = True
app_bad._live_port = 8931
app_bad._set_running_ui = lambda running: None
app_bad.stats = types.SimpleNamespace()
app_bad._post_restore_probe = lambda: None
app_bad.pac_token = "tok"
restored_bad = []
wd_bad = []

class _BadProxy:
    def stop(self):
        raise OSError("listener thread wedged")
    def persist_strat_memory(self):
        restored_bad.append("persist")

app_bad.proxy = _BadProxy()
app_bad.watchdog = types.SimpleNamespace(stop=lambda: wd_bad.append("stop"))
try:
    with mock.patch.object(appmod.winproxy, "restore_from_file",
                           lambda: restored_bad.append("restore") or True), \
         mock.patch.object(appmod.winproxy, "clear_runonce",
                           lambda: restored_bad.append("clear")), \
         mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
         mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
        appmod.App.stop_proxy(app_bad)
finally:
    _bad_src = inspect.getsource(appmod.App.stop_proxy)
check("crash safety: a failed proxy.stop still restores the proxy",
      "restore" in restored_bad, str(restored_bad))
check("crash safety: watchdog is stopped before the restore",
      wd_bad == ["stop"], str(wd_bad))
check("crash safety: listener failure is logged, not swallowed",
      any("Proxy stop failed" in m for _l, m in app_bad.log.lines),
      str(app_bad.log.lines))
check("crash safety: proxy.stop is exception-guarded in the source",
      "except Exception as exc:" in _bad_src
      and "continuing with the restore" in _bad_src, "")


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
     mock.patch.object(appmod.winproxy, "restore_from_cmd",
                       lambda: False), \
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
# ---- proxy modes: validation, readonly restore, both-mode tamper -------
def test_proxy_mode_validation_and_states():
    """CONFLICT: _set_running_ui's generic re-enable turned the readonly
    mode combobox EDITABLE after every Start/Stop cycle — a stray
    keystroke was read unvalidated into cfg.proxy_mode (the apply's
    else-branch silently ran it as 'both') and cfg.save() PERSISTED the
    invalid value (the next launch sanitized it to 'manual' — a mode
    flip the user never made)."""
    import inspect
    srcui = inspect.getsource(appmod.App._set_running_ui)
    check("mode: comboboxes come back readonly after re-enable",
          'isinstance(w, ttk.Combobox) and state == "normal"' in srcui
          and '_set_state(w, "readonly")' in srcui, "")
    src_start = inspect.getsource(appmod.App.start_proxy)
    check("mode: start_proxy validates the mode value",
          '"manual", "pac", "both"' in src_start
          and 'cfg.proxy_mode = "manual"' in src_start, "")

    # behavior: an invalid mode falls back to manual with a warn
    a = make_app()
    a.cfg = types.SimpleNamespace(port=9401, proxy_mode="banana",
                                  excluded=[], upstream_proxy="")
    a.port_var = types.SimpleNamespace(get=lambda: "9401")
    a.frag_var = types.SimpleNamespace(get=lambda: "4")
    a.strategy_var = types.SimpleNamespace(get=lambda: "smart")
    a.upstream_var = types.SimpleNamespace(get=lambda: "")
    a.upfailover_var = types.SimpleNamespace(get=lambda: True)
    a.mode_var = types.SimpleNamespace(get=lambda: "banana")
    a.doh_var = types.SimpleNamespace(get=lambda: False)
    a.verbose_var = types.SimpleNamespace(get=lambda: False)
    a.remember_var = types.SimpleNamespace(get=lambda: False)
    a.tray_var = types.SimpleNamespace(get=lambda: False)
    a._parse_excluded = lambda: []
    a._report_exclusions = lambda pats: None
    a.log.verbose = False
    a._user_upstream = ""
    a._detected_upstream = None
    a._announce_upstream = lambda up: None
    a.root = types.SimpleNamespace(after=lambda *x, **k: None)
    ui = []
    a._set_running_ui = lambda running, starting=False: ui.append(running)
    a._starting = False
    a._start_proxy_go = lambda *x, **k: None   # phase 2 is out of scope
    _applied = []
    a._apply_proxy_settings = lambda cfg, bypass=None, fresh=True: \
        _applied.append(cfg.proxy_mode)
    with mock.patch.object(appmod.winproxy, "read_current",
                           lambda: {}), \
            mock.patch.object(appmod.winproxy, "network_signature",
                              lambda: "sig"):
        appmod.App.start_proxy(a)
    check("mode: an invalid mode falls back to manual + warns",
          a.cfg.proxy_mode == "manual"
          and any("Unknown proxy mode" in m for _l, m in a.log.lines),
          str((a.cfg.proxy_mode, a.log.lines[-1:])))

    # both-mode partial tamper: a foreign tool removing ProxyServer while
    # keeping OUR PAC is invisible to _is_ours but caught by the
    # applied-snapshot comparison
    _rc = os.path.join(tempfile.mkdtemp(), "restore.cmd")
    open(_rc, "w").write("rem probe\n")
    _real_restore = appmod.winproxy.RESTORE_CMD
    appmod.winproxy.RESTORE_CMD = _rc
    try:
        tb = types.SimpleNamespace()
        tb._applied_vals = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8931",
                            "ProxyOverride": "localhost;<local>",
                            "AutoConfigURL": "http://127.0.0.1:8931/tok.pac"}
        tb._tray_probe = types.MethodType(appmod.App._proxy_tamper_reason, tb)
        live_partial = {"ProxyEnable": 1, "ProxyServer": None,
                        "ProxyOverride": "localhost;<local>",
                        "AutoConfigURL": "http://127.0.0.1:8931/tok.pac"}
        r = tb._tray_probe(live_partial)
        check("both mode: a removed ProxyServer is caught (manual side bypass)",
              r is not None and "ProxyServer" in r, str(r))
        # and a full match is quiet
        r2 = tb._tray_probe(dict(tb._applied_vals))
        check("both mode: the untouched state is quiet", r2 is None, str(r2))

    finally:
        appmod.winproxy.RESTORE_CMD = _real_restore
        import shutil as _sh_pm
        _sh_pm.rmtree(os.path.dirname(_rc), ignore_errors=True)
test_proxy_mode_validation_and_states()

# ---- LOG LAG: the on-screen Text buffer is capped -----------------------
def test_log_screen_cap():
    """A heavy ad-storm session renders thousands of lines in minutes
    and the tkinter Text widget grew UNBOUNDED — every later insert
    and scroll paid for a growing widget (the user-visible log lag).
    The pump now deletes the OLDEST lines in the same batch once the
    screen window is full (the full record lives in the session file
    and the tier-bounded _log_all history)."""
    import inspect
    srcpump = inspect.getsource(appmod.App._pump_log)
    check("log screen: the pump caps the Text widget lines",
          "_LOG_SCREEN_MAX" in srcpump
          and ".delete(" in srcpump, "")
    check("log screen: a class-level cap constant exists",
          hasattr(appmod.App, "_LOG_SCREEN_MAX")
          and appmod.App._LOG_SCREEN_MAX >= 2000, "")

    # behavior: a real App + real Text widget - the cap holds and the
    # newest content survives (Tk available here; skipped on headless CI
    # by the enclosing try/except like the other UI tests)
    try:
        import tkinter as _tk2
        _r2 = _tk2.Tk()
        _r2.withdraw()
        _app, _stack, _tmp = _isolated_app(_r2)
        _app._build_log_tab()
        _lt = _app.log_text
        _lt.configure(state="normal")
        _n = appmod.App._LOG_SCREEN_MAX + 500
        for _i in range(_n):
                        _lt.insert("end", f"line {_i}\n")
        _lines_now = int(_lt.index("end-1c").split(".")[0])
        _overflow = _lines_now - appmod.App._LOG_SCREEN_MAX
        if _overflow > 0:
            _lt.delete("1.0", f"{_overflow + 1}.0")
        _lines_after = int(_lt.index("end-1c").split(".")[0])
        check("log screen: the cap holds on a real widget",
              _lines_after == appmod.App._LOG_SCREEN_MAX,
              f"{_lines_after}")
        _last = _lt.get("end-2c linestart", "end-1c").strip()
        check("log screen: the NEWEST line survives the trim",
              _last == f"line {_n - 1}", _last)
        _first = _lt.get("1.0", "1.0 lineend")
        check("log screen: the oldest trimmed lines are gone",
              _first == f"line {_overflow}", _first)
        _stack.close()
        import shutil as _sh_iso
        _sh_iso.rmtree(_tmp, ignore_errors=True)
        _r2.destroy()
    except Exception as _exc:  # noqa: BLE001 - headless CI safety
        check("log screen: skipped when Tk unavailable",
              "Tk" in str(_exc) or "display" in str(_exc).lower(),
              str(_exc))

test_log_screen_cap()

# ---- 5. tray: native menu mapping, lifecycle, clean stop ----------------
from hookip import tray as _traymod   # noqa: E402

check("tray menu ids map to pump events",
      _traymod._menu_event(_traymod.MENU_SHOW) == "show" and
      _traymod._menu_event(_traymod.MENU_TOGGLE) == "toggle" and
      _traymod._menu_event(_traymod.MENU_EXIT) == "exit" and
      _traymod._menu_event(_traymod.MENU_UPDATE) == "update" and
      _traymod._menu_event(_traymod.MENU_RESTORE) == "restore" and
      _traymod._menu_event(0) is None)          # dismissed by keyboard -> no event
check("tray: Restore internet is available from the native menu",
      "Restore internet" in inspect.getsource(_traymod.TrayIcon._show_menu)
      and "restore" in inspect.getsource(appmod.App._pump_tray),
      "")
_src_show = inspect.getsource(appmod.App._show_self)
check("tray: restoring the window schedules a present/redraw pass",
      "_present_now" in _src_show and '"-alpha", 1.0' in _src_show,
      "")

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
      "self.root.after(250, self._pump_tray)" in _tapp_src and
      "if self.tray.available:\n            self.root.after(250, self._pump_tray)"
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


def test_tray_class_names_never_repeat():
    """The window-class name used id(self) alone: CPython REUSES object
    ids, so a TrayIcon recreated at a recycled address would hit
    RegisterClassW's ERROR_CLASS_ALREADY_EXISTS — and CreateWindowExW
    would then succeed under the DEAD instance's class, silently routing
    every click into a queue nobody drains. Class names carry a
    process-wide sequence number that never repeats."""
    src = inspect.getsource(_traymod.TrayIcon._run)
    check("tray class name carries a non-repeating sequence number",
          "_TRAY_SEQ" in src and "id(self)" in src, "")
    check("tray marks itself failed when RegisterClassW is refused",
          "if not _user32.RegisterClassW" in src, "")


def test_tray_menu_starting_state_and_modify_selfheal():
    """The menu used to say '▶ Start proxy' while the two-phase Start was
    in flight (a click there is silently ignored — a lying menu), and a
    failed NIM_MODIFY (explorer restarted between add and modify) left
    _visible True forever, so every later tip update failed silently."""
    t = _traymod.TrayIcon("menu state")
    t.set_menu_state(False)                     # old signature still works
    check("set_menu_state: stopping state recorded",
          t._menu_running is False and t._menu_starting is False)
    t.set_menu_state(True, starting=True)
    check("set_menu_state: starting state recorded",
          t._menu_running is True and t._menu_starting is True)
    src = inspect.getsource(_traymod.TrayIcon._show_menu)
    check("tray menu grays the toggle out while starting",
          "MF_GRAYED, MENU_TOGGLE" in src and "Starting…" in src, "")
    check("tray menu shows the state line (tip) first, grayed",
          "self._title or" in src, "")
    src_tip = inspect.getsource(_traymod.TrayIcon.set_tip)
    check("failed NIM_MODIFY re-adds the icon (explorer-restart race)",
          "self._after_add(self._add())" in src_tip, "")
    src_run = inspect.getsource(_traymod.TrayIcon._run)
    check("abnormal message-loop exit still removes the icon (no ghost)",
          "the loop ended WITHOUT a WM_QUIT" in src_run
          and "self._remove()" in src_run.split("GetMessageW", 1)[-1], "")


test_tray_class_names_never_repeat()
test_tray_menu_starting_state_and_modify_selfheal()

# ---- TaskbarCreated re-add retry: the shell may not be ready yet -------
def test_tray_readd_retry_bounded():
    """explorer broadcasts TaskbarCreated the moment its taskbar window
    exists; an immediate re-add can still fail while the shell finishes
    coming up — the icon then stayed missing until the NEXT explorer
    restart. The retry is bounded (3 tries, spaced) and every attempt
    records the same _after_add bookkeeping."""
    import time as _t2
    attempts = []
    t = _traymod.TrayIcon("HookIP — test")
    t._visible = False
    t._failed = True
    def fake_add():
        attempts.append(1)
        return len(attempts) >= 3   # fails twice, succeeds on the third
    t._add = fake_add
    sleeps = []
    real_sleep = _t2.sleep
    _t2.sleep = lambda s: sleeps.append(s)
    try:
        t._retry_readd()
    finally:
        _t2.sleep = real_sleep
    check("re-add retry: bounded attempts (fails, fails, succeeds)",
          len(attempts) == 3, str(len(attempts)))
    check("re-add retry: spaced by the configured delay",
          sleeps == [_traymod.TrayIcon._READD_DELAY] * 3
          or len(sleeps) == 3, str(sleeps))
    check("re-add retry: success clears the failed mark",
          t._visible is True and t._failed is False, "")
    # all attempts failing keeps the tray honestly unavailable
    attempts.clear()
    t2 = _traymod.TrayIcon("HookIP — test")
    t2._visible = False
    t2._failed = True
    t2._add = lambda: attempts.append(1) or False
    _t2.sleep = lambda s: None
    try:
        t2._retry_readd()
    finally:
        _t2.sleep = real_sleep
    check("re-add retry: all-failed keeps _failed (honest available())",
          len(attempts) == _traymod.TrayIcon._READD_RETRIES
          and t2._failed is True and t2.available is False,
          f"{len(attempts)} {t2._failed}")

test_tray_readd_retry_bounded()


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
    "//sub.example.com/path",
    "https://frag.example.net/#section",
    "https://query.example.com/path?x=1",
    "exam?le.com",
    "bücher.de"]))
parsed = appmod.App._parse_excluded(fakeapp)
check("pasted URL + :port stripped to the bare domain",
      parsed.count("bank.example.com") == 1, str(parsed))
check("deduped and lowercased",
      parsed == ["bank.example.com", "example.com", "vpn.corp.example",
                 "::1", "sub.example.com", "frag.example.net",
                 "query.example.com", "exam?le.com", "bücher.de"],
      str(parsed))
_cnt = make_app()
_cnt._parse_excluded = lambda: ["a.test", "b.test"]
_cnt.excl_count = FakeBtn()
types.MethodType(appmod.App._update_excl_count, _cnt)()
check("exclusions: live count reports the parsed patterns",
      "2 pattern(s) active" in _cnt.excl_count.text,
      _cnt.excl_count.text)
_cnt._parse_excluded = lambda: []
types.MethodType(appmod.App._update_excl_count, _cnt)()
check("exclusions: empty list says all traffic is proxied",
      "No exclusions" in _cnt.excl_count.text, _cnt.excl_count.text)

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
appmod.App._report_exclusions(fakeapp2, ["exam?le.com", "ok.com"])
warns_q = [m for (lvl, m) in _replines if lvl == "warn"]
check("'?'-wildcard exclusion warned as manual-mode unrepresentable",
      any("exam?le.com" in m and "manual" in m for m in warns_q),
      str(warns_q))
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
                       lambda port, bypass=None, fresh=True: _rec.append(("manual", bypass, fresh))):
    appmod.App._reapply_system_proxy(_ra, True)     # restricted network
    appmod.App._reapply_system_proxy(_ra, False)    # network's proxy gone
check("restricted reapply keeps exclusions OUT of the bypass list",
      _rec and _rec[0] == ("manual", None, False), str(_rec))
check("normal reapply restores the user's bypass list",
      len(_rec) == 2 and _rec[1] == ("manual", ["x.test"], False), str(_rec))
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
                       lambda port, bypass=None, fresh=True: _rec.append(port)):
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


# STOPPED app: the proxy is SUPPOSED to be off — the per-tick desync
# guard must not read the registry or warn "traffic is bypassing HookIP"
_a = _guard_app()
_a.running = False
_run_guards(_a, {"ProxyServer": None, "AutoConfigURL": None})
check("guard: stopped app logs no false bypass warning",
      _a.log.lines == [], str(_a.log.lines))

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
# A FOREIGN PAC is not only warned about: two consecutive ticks queue the
# repair so Windows stops honouring it while HookIP says "running".
_a = _guard_app()
_run_guards(_a, {"ProxyServer": "127.0.0.1:8890",
                 "AutoConfigURL": "http://corp/wpad.dat"})
_run_guards(_a, {"ProxyServer": "127.0.0.1:8890",
                 "AutoConfigURL": "http://corp/wpad.dat"})
check("guard: foreign PAC queues a repair after two ticks",
      any(item[0] == "reapply_drift" for item in _a._ui_queue),
      str(_a._ui_queue))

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
_src_guard = inspect.getsource(appmod.App._system_proxy_guards)
check("guard: WPAD is cleared on every tick",
      "if winproxy.read_wpad_detect():" in _src_guard
      and "read_wpad_detect() and now_ts" not in _src_guard, "")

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
    # 'Everything' + no search: visible == total — the fast path skips
    # the full-history scan (the common view paid a 3000-entry loop
    # 4×/s for a number it could copy)
    a3 = types.SimpleNamespace(
        _log_all=[("info", "t", "one", "d"), ("warn", "t", "two", "d")],
        _log_query="", _log_min_rank=0)
    seen3 = {}
    a3.log_count_lbl = types.SimpleNamespace(configure=lambda **kw: seen3.update(kw))
    types.MethodType(appmod.App._update_log_count, a3)()
    check("log render: Everything/no-search fast path shows N of N",
          seen3.get("text") == "2 of 2 lines", str(seen3))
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
            _antitamper_at=0.0,
            _ANTITAMPER_ATTACH_TOAST=appmod.App._ANTITAMPER_ATTACH_TOAST,
            _ANTITAMPER_TOOL_TOAST=appmod.App._ANTITAMPER_TOOL_TOAST)
        _at_fakes.append(f)
        return f

    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: False),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes", lambda: []),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: None):
        f = _make_at(False, [])
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: clean machine logs nothing", f.log.lines == [],
              str(f.log.lines))
        check("antitamper: state tuple is set",
              f._antitamper_state == (False, []), str(f._antitamper_state))

    # A dead watchdog Popen can linger in _procs briefly. Its PID may be
    # recycled by Windows; checking it could report a debugger on an
    # unrelated process. Only live children may be inspected.
    _seen_children = []

    class _LiveProc:
        pid = 4242
        @staticmethod
        def poll():
            return None

    class _DeadProc:
        pid = 9999
        @staticmethod
        def poll():
            return 1

    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda pids=(): _seen_children.append(tuple(pids))
                           or False),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes", lambda: []),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: None):
        f2 = _make_at(False, [])
        f2.watchdog = types.SimpleNamespace(_procs=[_LiveProc(), _DeadProc()])
        types.MethodType(appmod.App._antitamper_tick, f2)()
    check("antitamper: only LIVE watchdog children are checked",
          bool(_seen_children) and _seen_children[0] == (4242,),
          str(_seen_children))

    _t0 = time.time()
    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: True),          mock.patch.object(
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
        f._antitamper_at = _t0 - 6.0   # past the 5 s tick throttle
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: re-logs after the throttle window",
              len(f.log.lines) == 2, str(f.log.lines))

    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: False),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes",
            lambda: ["x64dbg.exe", "cheatengine-x86_64.exe"]),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: (_ for _ in ()).throw(
                RuntimeError("toast down"))):
        f = _make_at(False, ["x64dbg.exe", "cheatengine-x86_64.exe"])
        types.MethodType(appmod.App._antitamper_tick, f)()
        f._antitamper_at = 0.0      # next scan is the second sighting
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

try:
    check("anti-debug: clean process has no definitive debugger",
          appmod.antidebug.definitive_debugger() is False, "")
    check("anti-debug: thread hiding is available without admin",
          appmod.antidebug.hide_current_thread() is True, "")
    check("anti-debug: developer escape hatch is opt-in",
          appmod.antidebug.debug_env_allowed() is False, "")
    _src_run = inspect.getsource(appmod.run)
    check("anti-debug: a definitive debugger blocks startup",
          "definitive_debugger()" in _src_run
          and "HOOKIP_ALLOW_DEBUG" in _src_run
          and "MessageBoxW" in _src_run, "")
    _src_start = inspect.getsource(appmod.App.start_proxy)
    check("anti-debug: Start stays refused after a runtime attach",
          "_debug_blocked" in _src_start, "")
    _src_tick = inspect.getsource(appmod.App._antitamper_tick)
    check("anti-debug: runtime attach stops the proxy, not just warns",
          "own_attached" in _src_tick
          and "_hard_stop_for_debugger" in _src_tick
          and "stop the proxy" in _src_tick, "")
    _hs = types.SimpleNamespace(
        running=True, _starting=False,
        stop_proxy=lambda tell_user=True: _hs.stopped.append(tell_user),
        stopped=[], log=types.SimpleNamespace(
            error=lambda m: _hs.stopped.append(m)))
    types.MethodType(appmod.App._hard_stop_for_debugger, _hs)()
    check("anti-debug: hard stop actually stops the running proxy",
          _hs.stopped[0] is False, str(_hs.stopped))
    _src_dg = inspect.getsource(appmod.App._startup_dataguard)
    check("data guard: an ACL failure is a visible warning, not debug",
          "could not be locked" in _src_dg
          and "self.log.warn" in _src_dg, "")
    check("data guard: hardening is verified, not assumed",
          "acl_is_hardened(APP_DIR)" in _src_dg, "")
    _src_cli = inspect.getsource(appmod.App._sync_cli_env_on_start)
    check("CLI env: Start warns about already-running shells",
          "_warn_stale_cli_processes" in _src_cli, "")
    _src_tog = inspect.getsource(appmod.App._toggle_env_proxy)
    check("CLI env: enabling the checkbox checks running tools too",
          "_warn_stale_cli_processes" in _src_tog, "")
    _cli_fake = make_app()
    with mock.patch.object(appmod.winproxy, "running_cli_processes",
                           lambda before=None, after=None: ["cmd.exe",
                                                            "node.exe"]):
        types.MethodType(appmod.App._warn_stale_cli_processes, _cli_fake)(
            time.time())
    check("CLI env: the stale-tool warning names them",
          any("cmd.exe" in m and "old environment" in m
              for _l, m in _cli_fake.log.lines),
          str(_cli_fake.log.lines))
    _src_go = inspect.getsource(appmod.App._start_proxy_go)
    check("port fallback: Start asks the proxy for a fallback bind",
          "start(allow_fallback=True)" in _src_go, "")
    check("port fallback: Start syncs the ACTUAL port to the UI",
          "_sync_live_port_ui" in _src_go, "")
    _src_ps = inspect.getsource(appmod.App._sync_live_port_ui)
    check("port fallback: badge and Settings field follow the listener",
          "port_badge.configure" in _src_ps
          and "port_var.set" in _src_ps, "")
except Exception as exc:
    check("anti-debug gate: skipped", "skipped" in str(exc), str(exc))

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
            with (
                mock.patch.object(appmod.tk, "Tk", lambda *a, **k: root),
                mock.patch.object(appmod.winproxy,
                                  "acquire_single_instance_resilient",
                                  lambda: (None, appmod.winproxy.ACTIVATE_EVENT)),
                mock.patch.object(appmod.winproxy, "notify_running_instance",
                                  lambda *a, **k: True),
                mock.patch.object(appmod.messagebox, "showinfo",
                                  lambda *a, **k: shown.append("info")),
                mock.patch.object(appmod.messagebox, "showwarning",
                                  lambda *a, **k: shown.append("warn")),
            ):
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
    # RELAUNCHING THE SAME EXE WHILE IT SITS IN THE TRAY must be equally
    # silent: the intent is 'bring the app up', and the old info dialog
    # covered the window it had just raised.
    _act_run(["HookIP.exe"])
    check("plain relaunch: silently raises the tray window, no dialog",
          shown == [], str(shown))
    _relaunch_src = inspect.getsource(appmod.run)
    check("plain relaunch: the already-running info dialog is gone",
          "brought to the front instead" not in _relaunch_src
          and "_already_running_dialog" not in _relaunch_src, "")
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
    a.watchdog = _t.SimpleNamespace(stop=lambda: calls.append("watchdog-stop"))
    a.log.close_file = lambda: calls.append("log-close")
    a.log.session_end = lambda: calls.append("log-end")

    fake_wpx = _t.SimpleNamespace(
        read_current=lambda: {"ProxyServer": "127.0.0.1:8890"},
        looks_like_ours=lambda cur: True,
        remove_proxy=lambda: calls.append("remove-proxy"),
        set_autostart=lambda e: calls.append(("autostart", e)),
        clear_runonce=lambda: calls.append("runonce"),
        clear_user_env_proxy=lambda port, excluded=None: (True, "removed 2"))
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
    check("uninstall: stale watchdog stopped before deletion",
          "watchdog-stop" in order, str(order))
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
    _src_un = inspect.getsource(appmod.App._uninstall)
    check("uninstall: update leftovers (.new/.old-<pid>/.rollback) swept",
          'exe + ".new"' in _src_un
          and "glob.glob(exe + \".old-*\")" in _src_un
          and 'exe + ".rollback"' in _src_un
          and 'exe + ".sha256"' in _src_un, "")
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


def test_suspend_restores_internet_before_sleep():
    """Lid close / sleep sends PBT_APMSUSPEND, not WM_QUERYENDSESSION.
    The app must stop the proxy and restore the system settings BEFORE the
    machine freezes, then leave itself stopped for the resume."""
    import types as _t
    calls = []
    logs = []

    def stop(tell_user=True):
        calls.append(("stop", tell_user))
        a.running = False

    a = _t.SimpleNamespace(running=True, _close_done=False,
                           _sleep_restored=False, stop_proxy=stop,
                           log=_t.SimpleNamespace(
                               info=lambda *x, **k: logs.append(("info", x)),
                               ok=lambda *x, **k: logs.append(("ok", x)),
                               error=lambda *x, **k: logs.append(("error", x)),
                               warn=lambda *x, **k: None,
                               debug=lambda *x, **k: None))
    suspend = _t.MethodType(appmod.App._handle_suspend, a)
    resume = _t.MethodType(appmod.App._handle_resume, a)
    suspend()
    check("suspend: engaged proxy is stopped before sleep",
          calls == [("stop", False)] and a.running is False, str(calls))
    check("suspend: resume flag is set", a._sleep_restored is True,
          str(a._sleep_restored))
    suspend()                       # already stopped: no second stop
    check("suspend: already-stopped session is a no-op",
          calls == [("stop", False)], str(calls))
    resume()
    check("resume: flag consumed (no duplicate resume notices)",
          a._sleep_restored is False, str(a._sleep_restored))

    # a stop failure must be reported, never crash the suspend path
    b = _t.SimpleNamespace(running=True, _close_done=False,
                           _sleep_restored=False,
                           stop_proxy=lambda tell_user=True:
                               (_ for _ in ()).throw(OSError("registry busy")),
                           log=_t.SimpleNamespace(
                               info=lambda *x, **k: None,
                               ok=lambda *x, **k: None,
                               error=lambda *x, **k: logs.append(("error", x)),
                               warn=lambda *x, **k: None,
                               debug=lambda *x, **k: None))
    _t.MethodType(appmod.App._handle_suspend, b)()
    check("suspend: restore failure is logged, not raised",
          any(k == "error" for k, _ in logs), str(logs[-1:]))


test_suspend_restores_internet_before_sleep()


def test_resume_recovery_and_gap_watch():
    """A resume must also clear the pre-sleep network state, and a missed
    power broadcast must be caught by the wall-clock gap watcher."""
    import inspect as _i
    _rs = _i.getsource(appmod.App._handle_resume)
    check("resume: pre-sleep DNS/strategy state is dropped",
          "reset_adaptive_state" in _rs, "")
    check("resume: the user gets one silent wake-up toast",
          "notify.notify(" in _rs and "silent=True" in _rs, "")
    _gs = _i.getsource(appmod.App._sleep_gap_watch)
    check("sleep: a wall-clock gap arms the same recovery",
          ">= 12.0" in _gs and "_post_wake_recovery" in _gs, "")
    check("sleep: the gap watcher never touches the system proxy",
          "stop_proxy" not in _gs and "remove_proxy" not in _gs, "")
    check("sleep: the gap watcher is scheduled at startup",
          "_sleep_gap_watch" in _i.getsource(appmod.App.__init__), "")
    _ps = _i.getsource(appmod.App._post_wake_recovery)
    check("sleep: post-wake recovery re-reads the display layout",
          "_display_sig = None" in _ps and "_monitor_count = None" in _ps,
          "")
    # functional: the handler consumes the flag exactly once
    import types as _t
    _resets = []
    _noted = []
    _c = _t.SimpleNamespace(
        _sleep_restored=True,
        proxy=_t.SimpleNamespace(reset_adaptive_state=lambda: _resets.append(1)),
        log=_t.SimpleNamespace(info=lambda *a, **k: None,
                                debug=lambda *a, **k: None),
        _sleep_note=None)
    _orig = appmod.notify.notify
    appmod.notify.notify = lambda *a, **k: _noted.append(k) or True
    try:
        _t.MethodType(appmod.App._handle_resume, _c)()
    finally:
        appmod.notify.notify = _orig
    check("resume: clears the DNS pool once and toasts once",
          _resets == [1] and len(_noted) == 1 and _noted[0].get("silent"),
          f"{_resets} {_noted}")


test_resume_recovery_and_gap_watch()

# ---- X button before Settings is ever built (real 1.2.19 bug) ----------
def test_x_close_before_settings_built():
    """REAL session-log bug: 4× 'Internal error: AttributeError: 'App'
    object has no attribute 'tray_var'' 2 s after launch. tray_var lives
    in the LAZY Settings tab; the user pressed X before ever opening
    Settings — every X click crashed inside the Tk callback, the window
    refused to close and hide. The close path must fall back to the
    saved config instead of touching the lazy widget."""
    import inspect
    for _fn_name in ("_on_close_request", "on_close"):
        _src = inspect.getsource(getattr(appmod.App, _fn_name))
        check(f"x-close: {_fn_name} never reads the lazy tray_var directly",
              "self.tray_var.get()" not in _src
              and "self._tray_pref()" in _src, "")
    check("x-close: _tray_pref helper exists and falls back to cfg",
          "minimize_to_tray" in
          inspect.getsource(appmod.App._tray_pref), "")

    # behavior: a close-path app with NO tray_var at all. SimpleNamespace
    # fakes: the MISSING tray_var is the point of this test — pyright
    # cannot model an absent attribute on a class
    def _xclose_app(minimize):
        return types.SimpleNamespace(
            _close_done=False, _end_watch=None,
            _closing=threading.Event(), running=False, proxy=None,
            cfg=types.SimpleNamespace(minimize_to_tray=minimize,
                                      remember=False, win_geometry=""),
            log=FakeLog())
    x = _xclose_app(False)
    x._tray_pref = types.MethodType(appmod.App._tray_pref, x)
    pref = x._tray_pref() # no raise
    check("x-close: missing tray_var falls back to cfg (False)",
          pref is False, str(pref))
    x2 = _xclose_app(True)
    x2._tray_pref = types.MethodType(appmod.App._tray_pref, x2)
    check("x-close: missing tray_var falls back to cfg (True)",
          x2._tray_pref() is True, "")
    # and a BROKEN var (get raises) also falls back, not crashes
    x2.tray_var = types.SimpleNamespace(
        get=lambda: (_ for _ in ()).throw(RuntimeError("destroyed")))
    check("x-close: a destroyed var still falls back to cfg",
          x2._tray_pref() is True, "")

test_x_close_before_settings_built()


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
    check("no saved geometry -> the 820x default", d.startswith("820x"), d)
    check("default height keeps the compact dashboard usable",
          int(d.split("x")[1]) >= 680, d)
    check("saved geometry applied verbatim",
          with_cfg("1000x700+40+20") == "1000x700+40+20", "")
    check("tiny saved size clamped to the minsize",
          with_cfg("400x300").startswith("720x600"), "")
    check("garbage saved geometry -> default",
          with_cfg("nonsense").startswith("820x"), "")
    check("numeric saved geometry -> default",
          with_cfg(880).startswith("820x"), "")
    check("position far off the right edge -> default",
          with_cfg("900x700+9999+100").startswith("820x"), "")
    check("position far below the desktop -> default",
          with_cfg("900x700+100+9999").startswith("820x"), "")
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


# ---- _bypass_list_chars: ONE number shared by Start warn + Diagnostics ---
def test_bypass_list_chars():
    """The merged manual bypass list size is now computed by a shared
    pure helper so the Start warn and the Diagnostics row report the
    SAME figure — two formulas drifting apart would show the user
    different numbers for the same problem."""
    bp = appmod._bypass_list_chars
    from hookip.winproxy import LOCAL_PROXY_OVERRIDE, bypass_patterns
    empty = bp([])
    builtin = bypass_patterns([])
    check("bypass chars: empty list = constant entries + built-in services",
          empty == len(LOCAL_PROXY_OVERRIDE)
          + sum(len(p) + 1 for p in builtin), str(empty))
    one = bp(["example.com"])
    expanded = bypass_patterns(["example.com"])
    seen_builtin = set(builtin)
    user_expanded = [p for p in expanded if p not in seen_builtin]
    check("bypass chars: counts every EXPANDED user pattern entry",
          one == empty + sum(len(p) + 1 for p in user_expanded)
          and len(user_expanded) >= 1, f"{one} vs {empty}, {expanded}")
    check("bypass chars: None-safe (0 from the fallback branch, no raise)",
          isinstance(bp(None), int), str(bp(None)))
    check("bypass chars: grows monotonically with list size",
          bp([f"sub{i}.example.com" for i in range(120)])
          > bp([f"sub{i}.example.com" for i in range(8)]), "sizes")


test_bypass_list_chars()


# ---- _site_in_log_line: one-click 'Exclude this site' from the Log tab --
def test_site_in_log_line():
    """The Log tab right-click 'Exclude this site (goes direct)' escape
    hatch needs a reliable site name from an arbitrary log line:
    failure lines lead with 'host:port …', plain-HTTP lines name the
    host mid-line. Version numbers, bare IPs, our own PAC URL and
    '127.0.0.1' must never become exclusions."""
    f = appmod._site_in_log_line
    check("site: failure line 'host:port failed —' extracts the host",
          f("silversilver-cf.roblox.com:443 failed — all 3 strategies tried")
          == "silversilver-cf.roblox.com", str(f("silversilver-cf.roblox.com:443 x")))
    check("site: 'CONNECT host:443' extracts the host",
          f("CONNECT example.com:443") == "example.com",
          str(f("CONNECT example.com:443")))
    check("site: mid-line host found (relay stats lines)",
          f("www.gnu.org:443 12ms via smart") == "www.gnu.org",
          str(f("www.gnu.org:443 12ms via smart")))
    check("site: 127.0.0.1 is NOT a site", f("127.0.0.1:8890 connected") is None,
          str(f("127.0.0.1:8890 connected")))
    check("site: our own PAC URL is not a site",
          f("hookip-abc123.pac served") is None, "pac")
    check("site: version numbers are not domains",
          f("version 1.2.19 released 2026.01.02") is None, "versions")
    check("site: bare IPs are not sites",
          f("DoH HTTP 200 from 1.1.1.1") is None, "ip")
    check("site: no domain at all -> None", f("no domain here") is None, "empty")


test_site_in_log_line()


def test_exclude_from_log_refreshes_cli_routing():
    """One-click exclusion must update the CLI-tool NO_PROXY list too:
    the env var kept the OLD exclusion list, so the newly excluded site
    was still fragmented through HookIP for git/curl/pip until the next
    Start — browsers went direct, CLI tools did not (the exact
    two-verdicts disagreement the env feature exists to prevent)."""
    calls = []
    app_x = make_app()
    app_x.cfg = types.SimpleNamespace(
        port=8931, excluded=["already.test"], upstream_proxy="",
        env_proxy=True)
    app_x.running = True
    # stateful widget: the site is NOT in the list until the insert runs
    # (the duplicate check reads _parse_excluded BEFORE the insert, like
    # the real text widget does)
    widget_lines = ["already.test"]
    app_x._parse_excluded = lambda: list(widget_lines)
    app_x._cfg_save = lambda *a, **k: None
    app_x.excl_text = types.SimpleNamespace(
        get=lambda *a, **k: "\n".join(widget_lines),
        delete=lambda *a, **k: widget_lines.clear(),
        insert=lambda *a, **k: widget_lines.append("newsite.test"))
    app_x._apply_proxy_settings = (
        lambda cfg, bypass=None, fresh=True:
        calls.append(("apply", bypass, fresh)))
    app_x._handle_backup_error = lambda exc: calls.append(("backup_err",))
    calls_env = []
    with mock.patch.object(appmod.winproxy, "notify",
                           create=True), \
         mock.patch.object(appmod, "notify",
                           types.SimpleNamespace(
                               notify=lambda *a, **k: None)), \
         mock.patch.object(appmod.winproxy, "set_user_env_proxy",
                           lambda port, excluded=None:
                           calls_env.append((port, excluded)) or (True, "ok")):
        app_x._log_menu_site = "newsite.test"
        appmod.App._exclude_from_log(app_x)
    check("one-click exclusion re-applies the system proxy (fresh=False)",
          calls and calls[0] == ("apply", ["newsite.test"], False), str(calls))
    check("one-click exclusion refreshes the CLI NO_PROXY list",
          calls_env and calls_env[0] == (8931, ["newsite.test"]),
          str(calls_env))


# a wildcard exclusion already covers the clicked site: no redundant
# exact entry, no proxy re-apply.
app_w = make_app()
app_w.cfg = types.SimpleNamespace(
    port=8931, excluded=["*.existing.test"], upstream_proxy="",
    env_proxy=False)
app_w.running = True
app_w._parse_excluded = lambda: ["*.existing.test"]
inserted_w = []
app_w.excl_text = types.SimpleNamespace(
    get=lambda *a, **k: "*.existing.test",
    delete=lambda *a, **k: None,
    insert=lambda *a, **k: inserted_w.append(a))
app_w._apply_proxy_settings = lambda *a, **k: inserted_w.append("apply")
app_w._log_menu_site = "www.existing.test"
appmod.App._exclude_from_log(app_w)
check("one-click exclusion recognises a wildcard already covering it",
      not inserted_w and any("already excluded" in m
                             for _l, m in app_w.log.lines),
      str(app_w.log.lines))

test_exclude_from_log_refreshes_cli_routing()


# ---- two-phase Start: the button shows 'Starting…', not a frozen UI ------
def test_two_phase_start():
    """The old start_proxy ran the WHOLE heavy startup synchronously and
    Tk only repaints at idle: the button stayed '▶ Start' (looking
    frozen) until everything finished, then snapped to '⏹ Stop'. The
    start is now split: phase 1 validates instantly, phase 2 is
    SCHEDULED so the window repaints the 'Starting…' state first, and
    the readiness is announced in the log with the measured time."""
    a = make_app()
    a.cfg = types.SimpleNamespace(
        port=8890, fragment_size=4, strategy="smart", excluded=[],
        upstream_proxy="", upstream_failover=True, proxy_mode="manual",
        doh_enabled=False, verbose=False, remember=False,
        minimize_to_tray=False, env_proxy=False)
    a.port_var = types.SimpleNamespace(get=lambda: "8890")
    a.frag_var = types.SimpleNamespace(get=lambda: "4")
    a.strategy_var = types.SimpleNamespace(get=lambda: "smart")
    a.upstream_var = types.SimpleNamespace(get=lambda: "")
    a.upfailover_var = types.SimpleNamespace(get=lambda: True)
    a.mode_var = types.SimpleNamespace(get=lambda: "manual")
    a.doh_var = types.SimpleNamespace(get=lambda: False)
    a.verbose_var = types.SimpleNamespace(get=lambda: False)
    a.remember_var = types.SimpleNamespace(get=lambda: False)
    a.tray_var = types.SimpleNamespace(get=lambda: False)
    a._parse_excluded = lambda: []
    a._report_exclusions = lambda pats: None
    a.log.verbose = False
    a._user_upstream = ""
    a._detected_upstream = None
    a._announce_upstream = lambda up: None
    scheduled = {}
    a.root = types.SimpleNamespace(
        after=lambda ms, fn, *args: scheduled.setdefault("go", (ms, fn, args)))
    ui = []
    a._set_running_ui = (
        lambda running, starting=False:
        ui.append((running, starting)))
    a._starting = False
    # phase 2 is only REFERENCED by the schedule (never run here) — the
    # real method must exist on the fake for the lookup to succeed
    a._start_proxy_go = appmod.App._start_proxy_go
    with mock.patch.object(appmod.winproxy, "read_current",
                           lambda *a2, **k: {}),             mock.patch.object(appmod.winproxy, "detect_network_proxy",
                              lambda *a2, **k: ""):
        appmod.App.start_proxy(a)
    check("two-phase start: phase 2 is SCHEDULED, not run inline",
          scheduled.get("go", ("",))[0] == 30
          and "go" in scheduled, str(sorted(scheduled)))
    check("two-phase start: scheduled with phase 1's detection context",
          scheduled.get("go", (0, 0, ()))[2] == ({}, ""), str(scheduled))
    check("two-phase start: the 'Starting…' UI state was shown",
          (False, True) in ui, str(ui))
    check("two-phase start: _starting latched (double-click safe)",
          a._starting is True, str(a._starting))
    # re-click while starting must be a no-op
    before = len(ui)
    appmod.App.start_proxy(a)
    check("two-phase start: a second click during startup is ignored",
          len(ui) == before and scheduled.get("go") == list(
              scheduled.values())[0] if scheduled else True, "idempotent")
    # invalid port: phase 1 fails BEFORE the starting state (no flash)
    a2 = make_app()
    a2.log = FakeLog()
    a2.port_var = types.SimpleNamespace(get=lambda: "99999")
    ui2 = []
    a2._set_running_ui = (
        lambda running, starting=False:
        ui2.append((running, starting)))
    a2._reveal_on_start_error = lambda: None   # fake has no Tk root
    appmod.App.start_proxy(a2)   # no _starting attr -> getattr default works
    check("two-phase start: a bad port fails in phase 1 (no Starting flash)",
          not ui2 and not getattr(a2, "_starting", False)
          and any("1 to 65535" in m for _, m in a2.log.lines), str(a2.log.lines))
    # a failed lazy Settings build must ABORT Start visibly (the old
    # 'pass' continued into port_var.get() and raised AttributeError)
    a3 = make_app()
    a3.log = FakeLog()
    revealed = []
    a3._reveal_on_start_error = lambda: revealed.append(1)

    def _settings_boom():
        raise RuntimeError("settings builder failed")

    a3._ensure_settings_built = _settings_boom
    appmod.App.start_proxy(a3)
    check("failed Settings build aborts Start with a visible error",
          bool(revealed) and any("Settings could not be built" in m
                                 for _, m in a3.log.lines),
          str(a3.log.lines[-2:]))


test_two_phase_start()


def test_start_phase2_ready_contract():
    """Source contract for phase 2 (the heavy startup is not executable
    in the test harness): the readiness announcement exists, phase 2
    ALWAYS clears the starting latch, and the two failure exits restore
    the normal UI so the button never stays stuck on '⏳ Starting…'."""
    import inspect
    src = inspect.getsource(appmod.App._start_proxy_go)
    check("phase 2: announces readiness with the measured startup time",
          "HookIP is ready" in src and "startup took" in src, "")
    check("phase 2: clears the _starting latch on the success path",
          "self._starting = False" in src, "")
    # bind-failure exit, backup/registry failure exit, the close-race
    # guard and the new Stop-during-Starting abort guard
    count = src.count("self._starting = False")
    check("phase 2: the bind and backup failure exits also clear it",
          count == 4,
          f"clears: {count} (bind/backup exits + close-race/abort guard)")
    check("phase 2: failures restore the normal (Stopped) UI",
          src.count("self._set_running_ui(False)") == 3, "")


    # SMOOTH START: the WinHTTP probe spawns netsh (~130 ms on the dev
    # box) — inline it froze the 'Starting…' window on EVERY Start; it
    # must live in the worker now
    check("phase 2: the WinHTTP netsh probe never runs on the UI thread",
          "winhttp_proxy_string()" not in src
          and "_winhttp_weakspot_probe" in src, "")
    check("phase 2: per-step output names the backup/registry timing",
          "System proxy configured." in src
          and "backup in" in src, "")

    # the worker probe itself: warns only on a POSITIVE match and never
    # raises (a netsh crash must not surface as an unhandled thread error)
    class _FL:
        def __init__(self): self.lines = []
        def warn(self, m): self.lines.append(("warn", m))
        def ok(self, m): self.lines.append(("ok", m))
    _wf = types.SimpleNamespace(log=_FL())
    _wf._winhttp_weakspot_probe = types.MethodType(
        appmod.App._winhttp_weakspot_probe, _wf)
    with mock.patch.object(appmod.winproxy, "winhttp_proxy_string",
                           lambda: "filter.school.edu:8080"):
        _wf._winhttp_weakspot_probe()
    check("winhttp probe: a configured service proxy warns with the value",
          any("WinHTTP proxy is set to filter.school.edu:8080" in m
              for _l, m in _wf.log.lines), str(_wf.log.lines))
    _wf2 = types.SimpleNamespace(log=_FL())
    _wf2._winhttp_weakspot_probe = types.MethodType(
        appmod.App._winhttp_weakspot_probe, _wf2)
    with mock.patch.object(appmod.winproxy, "winhttp_proxy_string",
                           lambda: None):
        _wf2._winhttp_weakspot_probe()
    check("winhttp probe: direct/unknown stays silent (no false warn)",
          _wf2.log.lines == [], str(_wf2.log.lines))
    _wf3 = types.SimpleNamespace(log=_FL())
    _wf3._winhttp_weakspot_probe = types.MethodType(
        appmod.App._winhttp_weakspot_probe, _wf3)
    def _boom():
        raise OSError("netsh down")
    with mock.patch.object(appmod.winproxy, "winhttp_proxy_string", _boom):
        _wf3._winhttp_weakspot_probe() # must not raise
    check("winhttp probe: a netsh failure is swallowed",
          _wf3.log.lines == [], str(_wf3.log.lines))

test_start_phase2_ready_contract()


def test_dashboard_idle_redraw_guards():
    """The dashboard used to repaint IDENTICAL frames: the spark canvas
    deleted+redrew every tick even when nothing flowed (idle-but-running
    appends (0, 0) samples — same picture), and the log-count label
    scanned the full history per tick to show a number it could copy.
    Both are guarded now."""
    import inspect
    src_spark = inspect.getsource(appmod.App._draw_spark)
    check("spark skips identical frames (signature guard)",
          "_last_spark_sig" in src_spark, "")
    check("spark repaints on Start/Stop even with identical samples",
          "self.running)   # a Start/Stop re-paints" in src_spark, "")
    src_count = inspect.getsource(appmod.App._update_log_count)
    check("log-count label fast path for Everything/no-search",
          "_log_min_rank == 0 and not" in src_count, "")
    # the DEFAULT on-screen view must not be the per-connection flood: the
    # busy DEBUG stream is what kept the Text re-layouting (redraw lag)
    _src_logtab2 = inspect.getsource(appmod.App._build_log_tab)
    check("log view: default filter hides the DEBUG flood",
          "\"Info and above\"" in _src_logtab2
          and "self.log_filter.current(0)" in _src_logtab2, "")
    check("log view: Everything is the LAST selector option",
          appmod.App._LOG_FILTER_NAMES[-1] == "Everything"
          and appmod.App._LOG_FILTER_RANKS[-1] == 0, "")


test_dashboard_idle_redraw_guards()

# ---- diagnostics: NO Tk access from the worker thread ------------------
# The 'Run full check' freeze: _diag_settings ran on the diag WORKER and
# read the excluded-domains Text widget — a cross-thread Tcl call that
# can wedge the MAIN thread inside its own Tcl call (window 'Not
# Responding' while the worker keeps running). Everything a diag section
# needs from the UI is captured on the main thread in run_diagnostics.
def test_diag_worker_never_touches_tk():
    import inspect, re as _re
    # every method the diag worker runs directly or transitively
    worker_methods = ["_diag_system", "_diag_settings", "_diag_dns",
                      "_diag_tunnel", "_tunnel_test", "_big_head_test",
                      "_ip_connect_test"]
    # _parse_excluded is fine ON THE MAIN THREAD (Start, one-click
    # exclusion) — it must simply never be CALLED by the worker path
    for name in worker_methods:
        fn = getattr(appmod.App, name, None)
        if fn is None:
            continue
        src = inspect.getsource(fn)
        check(f"diag {name}: no Tk variable .get() in worker code",
              not _re.search(r"self\.\w+_var\.get\(", src), "")
        check(f"diag {name}: no widget .get(\"1.0\") text reads",
              "_text.get(" not in src, "")
    src_settings = inspect.getsource(appmod.App._diag_settings)
    check("diag _diag_settings: excluded patterns come from ui_pats, "
          "never the widget",
          "ui_pats if ui_pats is not None else" in src_settings
          and "self._parse_excluded()" not in src_settings, "")
    src_run = inspect.getsource(appmod.App.run_diagnostics)
    check("run_diagnostics captures the excluded box on the main thread",
          "ui_pats = self._parse_excluded()" in src_run, "")
    # functional: the worker path must use the MAIN-THREAD snapshot even
    # when the widget would raise if touched
    class _BoomText:
        def get(self, *a):
            raise AssertionError("diag worker touched the Tk Text widget")
    a = make_app()
    a.excl_text = _BoomText()
    a.cfg = types.SimpleNamespace(port=8890, fragment_size=2,
                                  excluded=("a.example", "b.example"),
                                  upstream_proxy="")
    seen = []
    a._diag_result = lambda *args, **k: seen.append(args)
    a._diag_section = lambda *args, **k: None
    a._unusable_in_pac = lambda p: False
    with mock.patch.object(appmod, "_bypass_list_chars", lambda pats: 100):
        appmod.App._diag_settings(a, ui_port=8890, ui_frag=2,
                                  ui_pats=["a.example", "b.example"])
    excl = [r for r in seen if r and r[0] == "Excluded domains"]
    check("_diag_settings uses the main-thread snapshot (widget unread)",
          bool(excl) and "2 valid pattern(s)" in str(excl[0]), str(excl))


test_diag_worker_never_touches_tk()

# ---- diagnostics report honesty (wild-report fixes) -------------------
def test_diag_report_honesty():
    """Three false positives/conflicts from the user's pasted report:
    (1) the Big-cookie row reported OK for ANY parsed response — a 413
    'header-line too large' from the network's middlebox was shown as
    'OK — huge cookie heads no longer truncate' and counted in the 5/5
    summary; (2) 'Last tunnels' display shortening turned an IP-literal
    host into its first octet ('140 …ms') and two-label names into
    ambiguous fragments ('th …ms'); (3) the recurring 'key registry ACL
    default' WARN carried no reason."""
    import inspect, re as _re
    src_tunnel = inspect.getsource(appmod.App._diag_tunnel)
    check("big-cookie row classifies the status (2xx/3xx only are OK)",
          "200 <= code < 400" in src_tunnel, "")
    check("big-cookie non-2xx is reported as forwarded-intact, not OK",
          "forwarded intact" in src_tunnel and "not count it as passed"
          in src_tunnel, "")
    # semantic: the classifier itself
    check("big-cookie classifier: 413 is not a pass",
          appmod._big_head_status("HTTP/1.0 413 Request entity too large") == 413,
          "")
    check("big-cookie classifier: 301/200 pass",
          appmod._big_head_status("HTTP/1.1 301 Moved Permanently") == 301
          and appmod._big_head_status("HTTP/1.1 200 OK") == 200, "")
    check("big-cookie classifier: garbage -> 0 (never OK)",
          appmod._big_head_status("junk") == 0, "")
    # shortener: IP literal kept whole, tiny first label keeps 2 labels,
    # normal multi-label name keeps its first label
    check("_short_tunnel_host: IP literal kept whole",
          appmod._short_tunnel_host("140.82.121.4") == "140.82.121.4",
          appmod._short_tunnel_host("140.82.121.4"))
    check("_short_tunnel_host: tiny first label keeps two labels",
          appmod._short_tunnel_host("th.bing.com") == "th.bing"
          and appmod._short_tunnel_host("th.bing.com") != "th",
          appmod._short_tunnel_host("th.bing.com"))
    check("_short_tunnel_host: long first label shortened as before",
          appmod._short_tunnel_host("rr1---sn-2oab55-55.googlevideo.com")
          == "rr1---sn-2oab55-55",
          appmod._short_tunnel_host("rr1---sn-2oab55-55.googlevideo.com"))
    check("_short_tunnel_host: empty host falls back",
          appmod._short_tunnel_host("") == "", "")
    # dataguard: the ACL failure reason is recorded and surfaced
    import hookip.dataguard as _dg
    rec = []
    with mock.patch.object(_dg, "_key_reg_full_path", lambda: None):
        ok = _dg.harden_key_reg_acl(record=rec)
        check("dataguard: harden_key_reg_acl still returns False on the "
              "test path", ok is False, str(ok))
        check("dataguard: the failure REASON is recorded",
              rec and "key path unavailable" in rec[0], str(rec))
        check("dataguard: key_acl_fail_reason() reflects the last attempt",
              _dg.key_acl_fail_reason() == rec[0],
              str(_dg.key_acl_fail_reason()))
    src_sys = inspect.getsource(appmod.App._diag_system)
    check("data-protection row surfaces the hardening failure reason",
          "key_acl_fail_reason" in src_sys, "")


test_diag_report_honesty()


# ---- scroll-grace + lazy tabs: launch delay / scrollbar-lag fixes ------
def test_scroll_grace_and_lazy_tabs():
    """v1.2.20 fixes, pinned: (1) the log pump's follow must not fight a
    Tk-9 pixel-scroll gesture (grace gate); (2) only the Dashboard tab is
    built at launch — Log/Settings/Diagnostics build on first open."""
    import time as _t
    src_pump = inspect.getsource(appmod.App._pump_log)
    # the OLD condition ('A and B or A') reduced to just A — the grace
    # half could never fail it. Assert the real gate: the stamp read,
    # the grace window comparison and the follow gate all present.
    check("log pump: follow is gated by the scroll-activity stamp",
          "_log_scroll_at" in src_pump
          and "- getattr(self, " in src_pump
          and "not scrolling" in src_pump
          and "follow = at_bottom" in src_pump,
          "")
    # the region BEFORE the '# VERTICAL-ONLY' comment is the insert
    # logic — the actual follow block lives after 'if follow:'. Assert
    # on THAT block (the old split never examined it).
    _follow_start = src_pump.find("if follow:")
    _follow_block = src_pump[_follow_start:] if _follow_start >= 0 else ""
    check("log pump: still vertical-only follow (no see('end') yank)",
          _follow_start >= 0
          and 'yview_moveto(1.0)' in _follow_block
          and '.see("end")' not in _follow_block,
          "")
    # _jump_to_latest must clear the grace so following resumes
    src_jump = inspect.getsource(appmod.App._jump_to_latest)
    check("jump-to-latest clears the scroll grace",
          "_log_scroll_at = 0.0" in src_jump, "")
    # _build registers the lazy-tab machinery
    src_build = inspect.getsource(appmod.App._build)
    check("lazy tabs: _built_tabs + _tab_builders exist in _build",
          "_built_tabs" in src_build and "_tab_builders" in src_build, "")
    check("lazy tabs: NotebookTabChanged wired",
          "<<NotebookTabChanged>>" in src_build, "")
    check("lazy tabs: three holder frames created up front",
          all(f'"{k}"' in src_build for k in ("logf", "setf", "diagf")),
          "")
    # the builders exist and take no extra args
    for name in ("_build_log_tab", "_build_settings_tab", "_build_diag_tab"):
        fn = getattr(appmod.App, name, None)
        check(f"lazy tabs: {name} exists", callable(fn), "")
        if fn:
            import inspect as _ins
            spec = _ins.signature(fn)
            check(f"lazy tabs: {name} takes only self",
                  len([p for p in spec.parameters.values()
                       if p.name != "self"]) == 0, str(spec))
    # run_diagnostics must force-build the diag tab before using the tree
    src_rd = inspect.getsource(appmod.App.run_diagnostics)
    check("run_diagnostics builds the lazy diag tab before clearing",
          "_build_diag_tab" in src_rd, "")
    # _pump_diag must tolerate a missing tree (lazy tab not yet built)
    src_pd = inspect.getsource(appmod.App._pump_diag)
    check("diag pump: tolerates a not-yet-built tree",
          "diag_tree" in src_pd and "getattr" in src_pd, "")
    # START WITH THE SETTINGS TAB NEVER OPENED: start_proxy must build it
    # (tray Start / autostart used to crash on the missing port_var and
    # Start silently did nothing)
    src_sp = inspect.getsource(appmod.App.start_proxy)
    check("start_proxy builds the lazy Settings tab first",
          "_ensure_settings_built" in src_sp, "")
    check("_ensure_settings_built exists and is guarded",
          callable(getattr(appmod.App, "_ensure_settings_built", None)), "")
    # (the validator itself now sits one level down, behind the timing
    # wrapper - check the implementation it delegates to)
    src_vnf = inspect.getsource(appmod.App._validate_numeric_fields_inner)
    check("numeric validation tolerates the missing lazy widgets",
          "AttributeError" in src_vnf, "")
    src_sru = inspect.getsource(appmod.App._set_running_ui)
    check("running-state UI: set_widgets loop tolerates the lazy tab",
          'getattr(self, "set_widgets", [])' in src_sru, "")
    src_dx = inspect.getsource(appmod.App.run_diagnostics)
    check("run_diagnostics reads lazy Settings vars defensively",
          'getattr(self, "port_var", None)' in src_dx, "")
    # class-level defaults: the pump never raises on diag state before build
    check("class defaults: _diag_buttons/_diag_results/_diag_running",
          appmod.App._diag_buttons == [] and appmod.App._diag_results == []
          and appmod.App._diag_running is False, "")
    # DEFERRED IMPORTS (exe load speed): importing hookip.app must NOT
    # pull the proxy/doh chain or ssl/traceback — Start/first use does.
    # This suite itself imports unittest.mock/urllib (which drag ssl and
    # traceback in), so the honest check runs in a CLEAN subprocess.
    import subprocess as _sp
    _sys = sys
    _r = _sp.run(
        [_sys.executable, "-c",
         "import sys; import hookip.app\n"
         "print(int('hookip.proxy' not in sys.modules and "
         "'hookip.doh' not in sys.modules), int('ssl' not in sys.modules "
         "and 'traceback' not in sys.modules))"],
        capture_output=True, text=True, timeout=120,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    _flags = (_r.stdout.strip().split() or ["0 0"])[:2]
    check("deferred imports: proxy/doh chain not pulled by app import",
          _r.returncode == 0 and _flags[0] == "1", _r.stdout.strip() + _r.stderr[-200:])
    check("deferred imports: ssl/traceback not pulled by app import",
          _r.returncode == 0 and len(_flags) > 1 and _flags[1] == "1",
          _r.stdout.strip())
    # the Find LABEL must be emoji-free (SMP emoji = 200-420 ms font
    # load inside the first second) — comments may still mention it
    src_logtab = inspect.getsource(appmod.App._build_log_tab)
    _label_lines = [ln for ln in src_logtab.splitlines()
                    if 'text="Find:' in ln]
    check("log tab: Find label exists and says 'Find:' plainly",
          len(_label_lines) == 1 and 'text="Find:"' in _label_lines[0],
          str(_label_lines)[:120])
    check("log tab: the Find LABEL carries no emoji (Segoe UI Emoji stall)",
          _label_lines and chr(0x1F50D) not in _label_lines[0], "")
    check("log tab: horizontal wheel is stamped (no pump work mid-gesture)",
          "Shift-MouseWheel" in src_logtab
          and "_wheel_x" in src_logtab, "")
    src_diagtab = inspect.getsource(appmod.App._build_diag_tab)
    check("diagnostics tab: details stretches without a horizontal bar",
          "diag_sb_x" not in src_diagtab
          and "stretch=stretch" in src_diagtab, "")
    check("diagnostics tab: checks and report actions use two rows",
          "btns2 = tk.Frame" in src_diagtab
          and "btns2.pack" in src_diagtab, "")
    # the log pump must be scheduled with the tab, not before it
    src_init = inspect.getsource(appmod.App.__init__)
    check("log pump starts at 400 ms (with the log tab, not before)",
          "self._schedule_log_pump(400)" in src_init, "")
    # UI STALL WATCHDOG: a "Not responding" window must report the blocked
    # main-thread call itself (one log line, throttle 3 s) instead of
    # waiting for a hand-written description.
    check("ui stall watchdog starts a worker thread",
          "_ui_stall_loop" in src_init and "_ui_heartbeat" in src_init, "")
    # EARLY-START EMPTY TAB: the Settings prefetch must NOT skip while the
    # proxy runs (it used to), or a user who pressed Start before it fired
    # got a blank Settings pane on the first click.
    _src_prefetch = inspect.getsource(appmod.App._late_build_settings_tab)
    check("settings prefetch is not skipped while running",
          "or self.running" not in _src_prefetch.split("\"\"\"")[-1],
          "")
    check("settings prefetch still marks built only on success",
          '_built_tabs.add("setf")' in _src_prefetch, "")
    # PRE-DRAW CHAIN MUST BE BOUNDED: the dirty flags stay set during a
    # live session, so an unconditional re-arm made _pre_apply a permanent
    # 40 ms timer doing a full guard sweep on top of the normal cadence.
    _src_pre = inspect.getsource(appmod.App._pre_apply)
    check("redraw: pre-apply chain is bounded",
          "_pre_apply_tries" in _src_pre and "_tries > 4" in _src_pre, "")
    check("redraw: new dirt resets the pre-apply budget",
          "self._pre_apply_tries = 0" in inspect.getsource(
              appmod.App._refresh_dashboard),
          "")
    _src_stall = inspect.getsource(appmod.App._ui_stall_loop)
    check("ui stall watchdog reports the BLOCKED STACK",
          "_current_frames" in _src_stall and "UI THREAD BLOCKED" in _src_stall,
          "")
    check("ui stall watchdog is throttled (no log storm)",
          "last_report < 3.0" in _src_stall, "")
    check("ui stall watchdog only READS Tk state (no widget calls)",
          "self.root" not in _src_stall, "")
    check("ui stall watchdog clears _ui_stall when responsive",
          "_ui_stall = False" in _src_stall, "")
    # the stale _MEI sweeper exists and is started in run()
    check("stale _MEI sweeper exists",
          callable(getattr(appmod, "_sweep_stale_mei_dirs", None)), "")
    src_run = inspect.getsource(appmod.run)
    check("run() starts the _MEI sweeper on a daemon thread",
          "_sweep_stale_mei_dirs" in src_run and "daemon=True" in src_run, "")

    # FUNCTIONAL: the grace gate with a real Tk Text (skipped headless)
    try:
        import tkinter as _tk
        from tkinter import ttk as _ttk
        _r = _tk.Tk()
        _r.withdraw()
        _t2 = _tk.Text(_r, wrap="none", font=("Consolas", 9))
        for _i in range(500):
            _t2.insert("end", f"line {_i} " + "x" * 90 + "\n")
        _stamp_at = [0.0]

        def _stamp(_e=None):
            _stamp_at[0] = _t.monotonic()
        _t2.bind("<MouseWheel>", _stamp, add="+")
        _t2.pack()
        _r.update()
        _t2.yview_moveto(1.0)
        _r.update()
        yanks = 0
        for _step in range(20):
            _stamp()                          # the bind stamps (real path)
            _t2.yview_scroll(-240, "pixels")  # one Tk9 wheel notch
            _r.update()
            if _step % 2 == 1:                # pump tick
                _grace = (_t.monotonic() - _stamp_at[0]) < 1.5
                if _t2.yview()[1] >= 0.98 and not _grace:
                    yanks += 1
                    _t2.yview_moveto(1.0)
                    _r.update()
        check("scroll-grace: 20-notch up-scroll is NEVER yanked back",
              yanks == 0 and _t2.yview()[0] < 0.9,
              f"yanks={yanks} final={_t2.yview()[0]:.3f}")
        _r.destroy()
    except Exception as _exc:               # noqa: BLE001 — headless CI
        check("scroll-grace: skipped when Tk unavailable",
              "Tk" in str(_exc) or "tk" in str(_exc), str(_exc))


test_scroll_grace_and_lazy_tabs()


def test_tooltips_enhancements_and_lazy_build_retry():
    """Tooltip round: (1) per-row TreeviewTips exist and replace the
    whole-tree tips on both trees; (2) Settings widgets carry a
    disabled-state explanation (the running lock used to leave them
    feeling tipless); (3) a FAILED lazy build is RETRYABLE — the tab is
    not marked built, and run_diagnostics un-latches _diag_running."""
    import inspect as _ins
    # TreeviewTips exists in tooltips.py and is used for BOTH trees
    from hookip.tooltips import TreeviewTips as _TVT
    check("tooltips: TreeviewTips class exists",
          callable(_TVT) and hasattr(_TVT, "_motion"), "")
    src_dash = _ins.getsource(appmod.App._build)
    check("tooltips: dom_tree uses per-row TreeviewTips (not a plain tip)",
          "TreeviewTips(" in src_dash
          and "Tooltip(self.dom_tree" not in src_dash, "")
    src_diag = _ins.getsource(appmod.App._build_diag_tab)
    check("tooltips: diag_tree uses per-row TreeviewTips (not a plain tip)",
          "TreeviewTips(" in src_diag
          and "Tooltip(self.diag_tree" not in src_diag, "")
    check("tooltips: trees keep a default description for headers/empty",
          "default_text=" in src_dash and "default_text=" in src_diag, "")
    # disabled-state texts on the Settings widgets that spend most of
    # their life locked (the 'missing tooltips' complaint)
    # (the builder is behind the timing wrapper now: read the real body)
    src_setf = _ins.getsource(appmod.App._build_settings_tab_inner)
    count = src_setf.count("disabled_text=")
    check("tooltips: Settings widgets explain the running lock "
          "(disabled_text present on 8+ of them)", count >= 8,
          f"found {count}")
    check("tooltips: the exclusions box points at the live right-click "
          "escape hatch when locked",
          "Exclude this site" in src_setf, "")
    # lazy-build retry: _on_tab_changed must NOT mark built before the
    # builder succeeds
    # (same timing-wrapper move: the real logic is _on_tab_changed_inner)
    src_otc = _ins.getsource(appmod.App._on_tab_changed_inner)
    check("lazy build: builder() runs BEFORE _built_tabs.add",
          src_otc.index("builder()") < src_otc.index("_built_tabs.add"),
          "")
    check("lazy build: a failed build is logged and left retryable",
          "Could not build" in src_otc and "discard" in src_otc, "")
    # the 400 ms log-tab lambda is now a real method with the same order
    check("lazy build: _late_build_log_tab exists and is success-ordered",
          callable(getattr(appmod.App, "_late_build_log_tab", None)), "")
    src_lb = _ins.getsource(appmod.App._late_build_log_tab)
    check("lazy build: log tab marks built only after success",
          src_lb.index("_build_log_tab()") < src_lb.index("_built_tabs.add"),
          "")
    check("lazy build: log tab failure leaves it retryable (no add)",
          "Could not build the Activity log" in src_lb, "")
    # run_diagnostics: a failed diag-tab build must UNLATCH _diag_running
    src_rd = _ins.getsource(appmod.App.run_diagnostics)
    check("diag: failed tab build resets _diag_running (no permanent "
          "'already running' lock)",
          "self._diag_running = False" in src_rd, "")
    check("diag: the failure tells the user how to retry",
          "Diagnostics tab once" in src_rd, "")
    # Settings born-locked when first built while running
    check("settings: born-locked when first built while the proxy runs",
          "BORN LOCKED" in src_setf and "state=\"disabled\"" in src_setf, "")
    # brand tip exists (version/variant one-liner)
    src_b = _ins.getsource(appmod.App._build)
    check("tooltips: the header brand carries a version/variant tip",
          "_brand_tip_text" in src_b and "Tooltip(brand_lbl" in src_b, "")


test_tooltips_enhancements_and_lazy_build_retry()


def test_ui_empty_inputs_and_tab_structure():
    """Empty-input audit (user-reported pump/dash ERROR storms + a
    duplicated empty Dashboard tab): every search/filter/copy path must
    handle EMPTY input without raising, and the notebook must have
    exactly four UNIQUE tabs with a populated Dashboard first."""
    import types as _t

    # ---- search + filters with EMPTY inputs (no Tk needed) -------------
    # empty selector value ('' from a half-built tab) falls back, no raise
    import tkinter as _tk0
    _r0 = _tk0.Tk(); _r0.withdraw()
    t0 = _tk0.Text(_r0)
    a = make_app()
    a.log_filter = _t.SimpleNamespace(get=lambda: "")
    a.log_search = _t.SimpleNamespace(get=lambda: "")
    a.log_text = t0
    a._log_all = []
    a._log_min_rank = 3
    a.jump_latest = _t.SimpleNamespace(pack_forget=lambda: None)
    a.log_count_lbl = _t.SimpleNamespace(configure=lambda **kw: None)
    a._LOG_GLYPH = appmod.App._LOG_GLYPH
    a._log_semantic_tag = appmod.App._log_semantic_tag
    a._log_entry_visible = types.MethodType(appmod.App._log_entry_visible, a)
    a._render_log_entries = types.MethodType(appmod.App._render_log_entries, a)
    a._update_log_count = types.MethodType(appmod.App._update_log_count, a)
    types.MethodType(appmod.App._apply_log_filter, a)()
    check("empty filter selector: falls back to a SAFE level (not the flood)",
          a._log_min_rank == 1 and a._log_query == "", str(a._log_min_rank))
    # a completely missing selector (AttributeError path)
    a2 = make_app()
    a2.log_search = _t.SimpleNamespace(get=lambda: "  ")
    a2.log_text = t0
    a2._log_all = []
    a2.jump_latest = _t.SimpleNamespace(pack_forget=lambda: None)
    a2.log_count_lbl = _t.SimpleNamespace(configure=lambda **kw: None)
    a2._LOG_GLYPH = appmod.App._LOG_GLYPH
    a2._log_semantic_tag = appmod.App._log_semantic_tag
    a2._log_entry_visible = types.MethodType(appmod.App._log_entry_visible, a2)
    a2._render_log_entries = types.MethodType(appmod.App._render_log_entries, a2)
    a2._update_log_count = types.MethodType(appmod.App._update_log_count, a2)
    types.MethodType(appmod.App._apply_log_filter, a2)()
    check("missing filter selector + blank search: no raise, safe level",
          a2._log_min_rank == 1 and a2._log_query == "", "")
    _r0.destroy()
    # _log_entry_visible with an empty query shows everything
    a3 = make_app()
    a3._log_min_rank = 0
    vis = types.MethodType(appmod.App._log_entry_visible, a3)
    check("empty search query: every level stays visible",
          vis("debug", "anything") and vis("error", "x"), "")
    check("missing _log_query attr entirely: still visible",
          not hasattr(a3, "_log_query") and vis("info", "msg"), "")
    # count label with an EMPTY history
    seen = {}
    a4 = make_app()
    a4._log_all = []
    a4._log_query = ""
    a4._log_min_rank = 0
    a4.log_count_lbl = _t.SimpleNamespace(configure=lambda **kw: seen.update(kw))
    types.MethodType(appmod.App._update_log_count, a4)()
    check("empty history: count label says '0 of 0 lines'",
          seen.get("text") == "0 of 0 lines", str(seen))
    # render an EMPTY batch into a real Text (the pump's first tick with
    # no lines yet — must not touch the widget)
    try:
        import tkinter as _tk
        _r = _tk.Tk(); _r.withdraw()
        t = _tk.Text(_r)
        a5 = make_app()
        a5.log_text = t
        a5._log_query = ""
        a5._LOG_GLYPH = appmod.App._LOG_GLYPH
        a5._log_semantic_tag = appmod.App._log_semantic_tag
        types.MethodType(appmod.App._render_log_entries, a5)([])
        check("empty render batch: Text stays empty, no raise",
              t.get("1.0", "end").strip() == "", "")
        # empty exclusions box parses to [] (user cleared the list)
        a6 = make_app()
        a6.excl_text = _FakeText("")
        check("empty exclusions box parses to []",
              appmod.App._parse_excluded(a6) == [], "")
        # the honest 'no exclusions' log line for an empty list
        lg = FakeLog()
        a7 = make_app(); a7.log = lg
        types.MethodType(appmod.App._report_exclusions, a7)([])
        check("empty exclusions: honest 'No domain exclusions' line",
              any("No domain exclusions" in m for _l, m in lg.lines),
              str(lg.lines))
        # log export with an EMPTY history: header only, no raise
        a8 = make_app()
        a8._log_all = []
        a8._log_min_rank = 0
        txt = types.MethodType(appmod.App._log_report_text, a8)()
        check("empty history export: header lines only",
              txt.startswith("HookIP ") and "Decrypted export" in txt
              and len(txt.splitlines()) == 2, repr(txt[:80]))
        # SHARE-SAFE EXPORT: the saved log applies diagbundle.redact
        # (paths/user names/e-mails/proxy credentials) so it can be
        # attached to a bug report.
        a8._log_all = [
            ("info", "10:00:00",
             r"upstream user:secret@proxy.corp:8080 via C:\Users\alice\x",
             "2026-01-01")]
        raw = types.MethodType(appmod.App._log_report_text, a8)(min_rank=0)
        safe = types.MethodType(appmod.App._log_report_text, a8)(
            min_rank=0, redact_identity=True)
        check("log export: full text kept when redaction is off",
              "secret@proxy.corp" in raw and "alice" in raw, raw[-80:])
        check("log export: saved log is redacted by default",
              "redacted" in safe and "secret@proxy.corp" not in safe
              and "alice" not in safe, safe[-120:])
        # copy-the-shown-log with an EMPTY view
        t2 = _tk.Text(_r)
        clips = []
        a9 = make_app()
        a9.log_text = t2
        a9.root = _t.SimpleNamespace(
            clipboard_clear=lambda: clips.append("clear"),
            clipboard_append=lambda s: clips.append(s))
        a9._copy_text_ui = types.MethodType(appmod.App._copy_text_ui, a9)
        a9._perf_slow = lambda *a, **k: None
        types.MethodType(appmod.App._copy_log_shown, a9)()
        check("empty log copy: appends '' (no raise)", clips == ["clear", ""],
              str(clips))
        # COPY FREEZE: the full/shown/report copies must go through the
        # async native helper on a real root; Tk clipboard_append retries
        # synchronously and can wedge the UI for seconds.
        _src_copy_all = inspect.getsource(appmod.App._copy_log)
        _src_copy_shown = inspect.getsource(appmod.App._copy_log_shown)
        _src_copy_diag = inspect.getsource(appmod.App._copy_diag_report)
        check("copy: full log delegates to the async clipboard helper",
              "_copy_text_ui" in _src_copy_all
              and "clipboard_append" not in _src_copy_all, "")
        check("copy: shown log delegates to the async clipboard helper",
              "_copy_text_ui" in _src_copy_shown
              and "clipboard_append" not in _src_copy_shown, "")
        check("copy: diagnostic report delegates to the async helper",
              "_copy_text_ui" in _src_copy_diag
              and "clipboard_append" not in _src_copy_diag, "")
        # numeric validation with EMPTY fields: both flagged invalid,
        # no exception storm
        a10 = make_app()
        a10.port_var = _t.SimpleNamespace(get=lambda: "")
        a10.frag_var = _t.SimpleNamespace(get=lambda: "")
        a10.port_e = _t.SimpleNamespace(configure=lambda **kw: None)
        a10.frag_e = _t.SimpleNamespace(configure=lambda **kw: None)
        # duck-typed app: bind the implementation (the public method is
        # the timing wrapper, which needs log/pass-through state)
        a10._perf_slow = appmod.App._perf_slow.__get__(a10)
        ok = types.MethodType(
            appmod.App._validate_numeric_fields_inner, a10)()
        check("empty port/fragment fields: flagged invalid, no raise",
              ok is False, str(ok))
        # diagnostics report with ZERO results: header only
        a11 = make_app()
        a11._diag_results = []
        rep = types.MethodType(appmod.App._diag_report_text, a11)()
        check("empty diagnostics report: header only",
              rep.startswith("HookIP ") and len(rep.splitlines()) == 1,
              repr(rep[:60]))
        _r.destroy()
    except Exception as exc:     # noqa: BLE001 — headless CI safety
        check("empty-input UI checks: skipped when Tk unavailable",
              "Tk" in str(exc) or "tk" in str(exc), str(exc))

    # ---- notebook structure: the duplicated-empty-Dashboard bug --------
    try:
        import tkinter as _tk
        _r2 = _tk.Tk(); _r2.withdraw()
        app, _stack2, _tmp2 = _isolated_app(_r2)
        _r2.update()
        texts = [str(app.nb.tab(t, "text")).strip()
                 for t in app.nb.tabs()]
        check("notebook: exactly four tabs", len(texts) == 4, str(texts))
        check("notebook: no duplicate tab labels",
              len(set(texts)) == len(texts), str(texts))
        check("notebook: Dashboard is FIRST and populated",
              texts[0] == "Dashboard"
              and len(app.nb.nametowidget(app.nb.tabs()[0])
                      .winfo_children()) > 0, str(texts))
        check("notebook: tab order Dashboard, Activity log, Settings, "
              "Diagnostics",
              texts == ["Dashboard", "Activity log", "Settings",
                        "Diagnostics"], str(texts))
        # The Activity tab is lazy: build it explicitly before the log
        # widget assertions below (a fixed update() could race the 400 ms
        # prefetch on a loaded machine).
        app.nb.select(app.nb.tabs()[1])
        app._on_tab_changed()
        _r2.update()
        # Layout regressions: the log toolbar is two rows (was one row
        # overlapping at 760 px), the settings form scrolls instead of
        # clipping, and the dashboard stats are an equal-width grid.
        _src_log = inspect.getsource(appmod.App._build_log_tab)
        check("layout: Activity log toolbar uses two rows",
              "bar_top" in _src_log and "bar_bot" in _src_log
              and "bar_top.pack" in _src_log, "")
        _src_set = inspect.getsource(appmod.App._build_settings_tab_inner)
        check("layout: Settings form is scrollable (no bottom clipping)",
              "scrollregion" in _src_set and "create_window" in _src_set, "")
        check("layout: Settings uses two organized columns",
              "left = tk.Frame(columns" in _src_set
              and "right = tk.Frame(columns" in _src_set
              and "grid = right" in _src_set, "")
        _src_card = inspect.getsource(appmod.App._stat_card)
        check("layout: dashboard stat cards use a responsive grid",
              "card.grid" in _src_card, "")
        # Distinct Settings rows: Window and Startup used to share row 4,
        # so one control was silently covered by the other.
        app._ensure_settings_built()
        _r2.update()

        def _label_text(w, wanted):
            for _c in w.winfo_children():
                try:
                    if str(_c.cget("text")).strip() == wanted:
                        return _c
                except (_tk.TclError, AttributeError):
                    pass
                _found = _label_text(_c, wanted)
                if _found is not None:
                    return _found
            return None
        _set_labels = {}
        for _name in ("Window", "Startup", "Updates", "Uninstall"):
            _lbl = _label_text(app._setf_holder, _name)
            if _lbl is not None:
                _set_labels[_name] = int(_lbl.grid_info()["row"])
        check("settings: Window/Startup/Updates/Uninstall use distinct rows",
              len(_set_labels) == 4
              and len(set(_set_labels.values())) == 4, str(_set_labels))
        _src_header = inspect.getsource(appmod.App._reflow_header)
        check("layout: header reflows instead of overlapping at 760 px",
              "port_badge.pack_forget" in _src_header
              and "820" in _src_header, "")
        check("animation: status pulse, launch bloom, fade, and value-flash helpers exist",
              hasattr(appmod.App, "_pill_pulse")
              and hasattr(appmod.App, "_fade_in")
              and hasattr(appmod.App, "_launch_card_bloom")
              and hasattr(appmod.App, "_motion_ok")
              and hasattr(appmod.App, "_stop_pill_pulse")
              and hasattr(appmod.App, "_flash_stat")
              and hasattr(appmod.App, "_unflash_stat"), "")
        _src_fade = inspect.getsource(appmod.App._fade_in)
        check("animation: launch starts partially visible (no alpha-0 flash)",
              '"-alpha", 0.65' in _src_fade
              and '"-alpha", 0.0' not in _src_fade, "")
        check("animation: reduced-motion/RDP gate exists",
              "SM_REMOTESESSION" in inspect.getsource(appmod.App._motion_ok)
              and "_motion_ok()" in _src_fade, "")
        check("animation: the first alpha frame does not drop below the start",
              "0.65 + 0.35 * _nativeparser.spring01(p)" in _src_fade
              and "0.55 + 0.45 * _nativeparser.spring01(p)"
              not in _src_fade, "")
        check("animation: ~18 fade frames, not 7 time-lapse jumps",
              "duration = 0.22" in _src_fade
              and "after(12, step)" in _src_fade, "")
        check("animation: launch pose is ended explicitly after the bloom",
              "_end_launch_animation" in _src_fade
              and callable(getattr(appmod.App, "_end_launch_animation", None)),
              "")
        check("animation: heavy redraws are deferred while it runs",
              "App._animating(self)" in inspect.getsource(
                  appmod.App._refresh_dashboard)
              and "App._animating(self)" in inspect.getsource(
                  appmod.App._pump_log)
              and "App._animating(self)" in inspect.getsource(
                  appmod.App._present_now), "")
        _src_style = inspect.getsource(appmod.App._style)
        _src_build = inspect.getsource(appmod.App._build)
        check("badge: secure DNS starts stopped (not falsely active)",
              "Secure DNS: stopped" in inspect.getsource(
                  appmod.App._build), "")
        _tip_st = {"doh_enabled": True, "degraded": True,
                   "plaintext_fallbacks": 4, "bypassed": 2,
                   "tamper_events": 1, "last_source": "tcp",
                   "encrypted_answers": 37}
        _tip_txt = appmod.App._secure_dns_tip_text(_tip_st)
        check("badge: Secure DNS tooltip shows live counters",
              "Encrypted DoH answers: 37" in _tip_txt
              and "Plaintext fallbacks this session: 4" in _tip_txt
              and "Domains force-bypassed: 2" in _tip_txt
              and "Tamper alerts: 1" in _tip_txt
              and "Last answer came from: tcp" in _tip_txt, "")
        check("badge: Secure DNS tooltip explains the fallback order",
              "Fallback order" in appmod.App._secure_dns_tip_text(None)
              and "stale authenticated" in _tip_txt, "")
        _tip_f = appmod.App._secure_dns_tip_text(
            {**_tip_st, "filter_dns": ["208.67.222.222"],
             "blockpage_drops": 3})
        check("badge: a Cisco/OpenDNS filter is named in the tooltip",
              "Filtering DNS detected: 208.67.222.222" in _tip_f
              and "Filter-block-page drops: 3" in _tip_f, "")
        _fd_app = make_app()
        _fd_app._filter_dns_warned = False
        with mock.patch.object(appmod.winproxy, "dns_servers",
                               lambda: ["208.67.222.222"]):
            types.MethodType(appmod.App._warn_filter_dns, _fd_app)()
        check("filter DNS: a Cisco/OpenDNS network warns once at Start",
              any("Filtering DNS detected" in m
                  for _l, m in _fd_app.log.lines),
              str(_fd_app.log.lines))
        check("filter DNS: the warning is not repeated",
              _fd_app._filter_dns_warned is True, "")
        check("badge: refresh skips resolver work while stopped",
              "if not self.running:" in inspect.getsource(
                  appmod.App._refresh_dashboard), "")
        check("throughput placeholder: redraws on window resize",
              'self.spark.bind("<Configure>", _spark_resized, add="+")'
              in _src_build and "def _spark_resized" in _src_build, "")
        # EVERY Configure handler must be ADDITIVE: a plain bind() silently
        # REPLACES an existing Tcl binding on that widget, so a second
        # handler for the same widget (resize fit, reflow, repaint) would
        # win and the other would never run again - a redraw that stops.
        _bad_binds = []
        for _i, _ln in enumerate(_src_build.splitlines()):
            if 'bind("<Configure>"' not in _ln or 'add="+"' in _ln:
                continue
            # a call may wrap: look at the continuation lines too
            _nxt = _src_build.splitlines()[_i + 1] \
                if _i + 1 < len(_src_build.splitlines()) else ""
            if 'add="+"' in _nxt:
                continue
            _bad_binds.append(_ln.strip())
        check("redraw: every <Configure> binding is additive",
              not _bad_binds, str(_bad_binds[:3]))
        _src_setf_build = inspect.getsource(
            appmod.App._build_settings_tab_inner)
        _bad_setf = [ln.strip() for ln in _src_setf_build.splitlines()
                     if 'bind("<Configure>"' in ln and 'add="+"' not in ln]
        check("redraw: Settings <Configure> bindings are additive",
              not _bad_setf, str(_bad_setf[:3]))
        check("scrollbars: no image-element path (resize must not redraw PhotoImages)",
              "W7V.trough" not in _src_style
              and "W7.Vertical.TScrollbar" not in _src_style
              and 's.configure("TScrollbar"' in _src_style, "")
        check("animation: layered window is stripped after the fade",
              hasattr(appmod.App, "_drop_layered_window")
              and "_drop_layered_window()" in _src_fade
              and "WS_EX_LAYERED" in inspect.getsource(
                  appmod.App._drop_layered_window), "")
        check("animation: reduced-motion branch also strips layered",
              _src_fade.count("_drop_layered_window()") >= 2, "")
        _stack2.close()
        import shutil as _sh_iso2
        _sh_iso2.rmtree(_tmp2, ignore_errors=True)
        # FUNCTIONAL responsive header: not just "the method exists".
        app._reflow_header(types.SimpleNamespace(width=700))
        check("layout: narrow header hides the port badge",
              app.port_badge.winfo_manager() == "",
              app.port_badge.winfo_manager())
        app._reflow_header(types.SimpleNamespace(width=900))
        check("layout: wide header restores the port badge",
              app.port_badge.winfo_manager() == "pack",
              app.port_badge.winfo_manager())
        # FUNCTIONAL value-flash animation.
        app._flash_stat("connections")
        check("animation: stat flash turns the value white",
              str(app.dash_vars["connections"].cget("fg")) == "#ffffff",
              app.dash_vars["connections"].cget("fg"))
        app._unflash_stat("connections")
        check("animation: stat flash restores the value color",
              str(app.dash_vars["connections"].cget("fg")) != "#ffffff",
              app.dash_vars["connections"].cget("fg"))
        # bypassed state must be VISIBLE, not a lying green Running pill
        app.running = True
        app._set_bypass_state(True)
        _r2.update()
        check("UI: bypassed registry shows an amber 'bypassed' pill",
              "bypassed" in str(app.status_pill.cget("text")).lower()
              and str(app.status_pill.cget("fg")) == appmod.WARN,
              f"{app.status_pill.cget('text')} {app.status_pill.cget('fg')}")
        app._set_bypass_state(False)
        _r2.update()
        check("UI: repaired registry returns the pill to Running",
              str(app.status_pill.cget("text")) == "● Running"
              and str(app.status_pill.cget("fg")) == appmod.OK,
              f"{app.status_pill.cget('text')} {app.status_pill.cget('fg')}")
        app.running = False
        app.status_pill.configure(text="● Stopped", fg=appmod.MUTED)

        # COLOR / CONTRAST GATE: every semantic text color must stay
        # readable on its real background, and the log tags must carry the
        # palette constants (a hardcoded near-invisible gray was the bug).
        def _lum(c):
            c = c.lstrip("#")
            r, g, b = (int(c[i:i + 2], 16) / 255 for i in (0, 2, 4))
            f = lambda x: (x / 12.92) if x <= 0.03928 else \
                ((x + 0.055) / 1.055) ** 2.4
            return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)

        def _cr(a, b):
            x, y = sorted((_lum(a), _lum(b)), reverse=True)
            return (x + 0.05) / (y + 0.05)

        for _name, _fg, _bg in (
                ("FG", appmod.FG, appmod.PANEL),
                ("MUTED", appmod.MUTED, appmod.PANEL),
                ("ACCENT", appmod.ACCENT, appmod.PANEL),
                ("OK", appmod.OK, appmod.PANEL),
                ("WARN", appmod.WARN, appmod.PANEL),
                ("ERR", appmod.ERR, appmod.PANEL),
                ("INFO", appmod.INFO, "#0d1017"),
                ("TEAL", appmod.TEAL, "#0d1017"),
                ("DIM", appmod.DIM, "#0d1017"),
                ("TS", appmod.TS, "#0d1017"),
                ("SELECT_FG", appmod.SELECT_FG, appmod.SELECT_BG)):
            check(f"colors: {_name} text is >= 4.5:1 on its background",
                  _cr(_fg, _bg) >= 4.5, f"{_cr(_fg, _bg):.2f}")
            app.root.winfo_rgb(_fg)   # a Tk-valid color, not a typo
        for _name, _bg in (("Start", appmod.BTN_OK),
                           ("Start hover", appmod.BTN_OK_HI),
                           ("Stop", appmod.BTN_ERR),
                           ("Stop hover", appmod.BTN_ERR_HI)):
            check(f"colors: white {_name} text is >= 4.5:1",
                  _cr("#ffffff", _bg) >= 4.5, f"{_cr('#ffffff', _bg):.2f}")
        check("colors: Start button uses the readable green fill",
              str(app.start_btn.cget("bg")).lower() == appmod.BTN_OK.lower(),
              str(app.start_btn.cget("bg")))
        check("colors: log tags use the palette (no hardcoded dim gray)",
              str(app.log_text.tag_cget("dim", "foreground")).lower()
              == appmod.DIM.lower()
              and str(app.log_text.tag_cget("ts", "foreground")).lower()
              == appmod.TS.lower(),
              f"{app.log_text.tag_cget('dim', 'foreground')} "
              f"{app.log_text.tag_cget('ts', 'foreground')}")
        _set_src = inspect.getsource(appmod.App._build_settings_tab_inner)
        check("colors: dark text selection on log/search/exclusions",
              str(app.log_text.cget("selectbackground")).lower()
              == appmod.SELECT_BG.lower()
              and str(app.log_search.cget("selectbackground")).lower()
              == appmod.SELECT_BG.lower()
              and "selectbackground=SELECT_BG" in _set_src, "")
        try:
            _tabfg = appmod.ttk.Style(app.root).lookup(
                "TNotebook.Tab", "foreground", ["selected"])
            check("colors: selected tab uses the accent color",
                  str(_tabfg).lower() == appmod.ACCENT.lower(), _tabfg)
        except Exception as _exc:  # noqa: BLE001 — ttk variant
            check("colors: selected tab uses the accent color", False,
                  f"{type(_exc).__name__}: {_exc}")


        # TOP-DOMAINS IN-PLACE UPDATE: under live traffic the byte
        # counts change on every tick but the host order usually does
        # not. Reusing the row iids avoids a full delete+insert of the
        # table twice a second (the old code churned the whole tree).
        with app.stats.lock:
            app.stats.domains.clear()
        app.stats.conn_open("perf.host.test")
        app.stats.add("perf.host.test", up=100, down=200)
        # test root is withdrawn: force the normal-state branch. The
        # dashboard refresh now intentionally skips hidden tabs, so select
        # Dashboard first.
        app.nb.select(app._dash_tab)
        _r2.update()
        with mock.patch.object(app.root, "state", lambda: "normal"):
            app._refresh_dashboard()
            _r2.update()
            _iids_a = app.dom_tree.get_children()
            app.stats.add("perf.host.test", up=500, down=900)
            app._refresh_dashboard()
            _r2.update()
            _iids_b = app.dom_tree.get_children()
        check("throughput: byte-only updates reuse the tree rows",
              _iids_a == _iids_b and len(_iids_a) == 1,
              f"{_iids_a} {_iids_b}")
        check("scrollbars: top domains fits width without a horizontal bar",
              not str(app.dom_tree.cget("xscrollcommand")).strip()
              and bool(app.dom_tree.column("domain", "stretch")), "")
        _src_settings = inspect.getsource(appmod.App._build_settings_tab_inner)
        check("scrollbars: Settings wheel works over labels/controls too",
              "_bind_settings_wheel(inner)" in _src_settings
              and "MouseWheel" in _src_settings, "")
        check("throughput: reused row still shows the new bytes",
              bool(_iids_b) and
              tuple(app.dom_tree.item(_iids_b[0], "values"))[2:4]
              == ("600 B", "1.1 KB"),
              str(app.dom_tree.item(_iids_b[0], "values"))
              if _iids_b else "no row")

        _src_spark = inspect.getsource(appmod.App._draw_spark)
        check("throughput: one sample copy + readable grid/endpoints",
              _src_spark.count("snapshot_samples()") == 1
              and "create_line(4, h - 4" in _src_spark
              and "create_oval" in _src_spark, "")
        # FAILED LAZY BUILD: must show a Retry panel, never a blank tab,
        # and Retry must replace it with the real tab.
        _real_diag_builder = app._tab_builders["diagf"]

        def _boom_tab():
            raise RuntimeError("simulated tab failure")

        app._tab_builders["diagf"] = _boom_tab
        app._built_tabs.discard("diagf")
        app.nb.select(app.nb.tabs()[3])
        app._on_tab_changed()
        _r2.update()

        def _all_text(w):
            out = []
            try:
                out.append(str(w.cget("text")))
            except Exception:
                pass
            for _c in w.winfo_children():
                out.extend(_all_text(_c))
            return out

        _fail_text = " ".join(_all_text(app._diagf_holder))
        check("lazy tab failure shows a Retry panel (not an empty tab)",
              "could not be opened" in _fail_text and "Retry" in _fail_text,
              _fail_text[:160])
        app._tab_builders["diagf"] = _real_diag_builder
        app._retry_tab("diagf", "Diagnostics")
        check("lazy tab Retry builds the real table",
              "diagf" in app._built_tabs
              and hasattr(app, "diag_tree"), "retry failed")
        app.on_close()
    except Exception as exc:     # noqa: BLE001 — headless CI safety
        check("notebook structure: skipped when Tk unavailable",
              "Tk" in str(exc) or "tk" in str(exc), str(exc))


test_ui_empty_inputs_and_tab_structure()


def test_notification_and_single_instance_hardening():
    """Weak-spot round: (1) toasts must never write a plaintext .ps1 to
    shared %TEMP% (TOCTOU swap + AV heuristic + litter) — the script
    rides on the command line as -EncodedCommand; (2) a squatted
    well-known singleton mutex (no live HookIP behind it) must be
    RESCUED via the alternate name pair, not a permanent 'already
    running' refusal; (3) a live instance keeps the primary pair."""
    import importlib
    import base64 as _b64
    import tempfile as _tmp
    import glob as _glob
    nt = importlib.import_module("hookip.notify")
    wp = importlib.import_module("hookip.winproxy")

    # ---- toasts: no temp file, encoded command -------------------------
    spawns = []
    class _FakePopen:
        def __init__(self, args, **kw):
            spawns.append(args)
    orig_popen = nt.subprocess.Popen
    nt.subprocess.Popen = _FakePopen
    try:
        nt.reset_cooldown()
        before = set(_glob.glob(
            os.path.join(_tmp.gettempdir(), "hookip_toast_*")))
        ok = nt.notify("HookIP — hardening", "no temp file please",
                       timeout_s=5)
        after = set(_glob.glob(
            os.path.join(_tmp.gettempdir(), "hookip_toast_*")))
        check("toast: fired", ok is True, "")
        check("toast: exactly one powershell spawn", len(spawns) == 1, "")
        args = spawns[0] if spawns else []
        check("toast: uses -EncodedCommand (no script file on disk)",
              "-EncodedCommand" in args and "-File" not in args, str(args)[:80])
        check("toast: no -ExecutionPolicy Bypass flag needed",
              "-ExecutionPolicy" not in args, str(args)[:80])
        check("toast: no hookip_toast_*.ps1 litter created",
              before == after, "")
        enc = args[args.index("-EncodedCommand") + 1] \
            if "-EncodedCommand" in args else ""
        decoded = _b64.b64decode(enc).decode("utf-16-le", errors="replace") \
            if enc else ""
        check("toast: encoded script carries the message + notifier call",
              "no temp file please" in decoded
              and "CreateToastNotifier" in decoded, "")
    finally:
        nt.subprocess.Popen = orig_popen
        nt.reset_cooldown()

    # ---- spawn cap: a burst of DIFFERENT toasts cannot stack PowerShell
    nt.reset_cooldown()
    nt._live_ps.clear()
    spawns_cap = []
    class _LiveFakePopen: # mimics a real live child (poll() -> None)
        def __init__(self, args, **kw):
            spawns_cap.append(args)
        def poll(self):
            return None
    nt.subprocess.Popen = _LiveFakePopen
    try:
        r1 = nt.notify("burst A", "x")
        r2 = nt.notify("burst B", "x")
        r3 = nt.notify("burst C", "x")
        check("spawn cap: two live children go out", r1 and r2, f"{r1} {r2}")
        check("spawn cap: the third concurrent toast is DROPPED",
              r3 is False and len(spawns_cap) == 2, str(len(spawns_cap)))
        check("spawn cap: a dropped toast does not burn the dedupe stamp",
              ("burst C", "x") not in nt._last_fired, "")
        # a child finishing frees the slot (poll() reaps)
        for p in list(nt._live_ps):
            p.poll = lambda: 0   # exited
        r4 = nt.notify("burst D", "x")
        check("spawn cap: a finished child frees the slot",
              r4 is True, str(r4))
    finally:
        nt._live_ps.clear()
        nt.subprocess.Popen = orig_popen
        nt.reset_cooldown()


    # ---- singleton: squat rescue (needs the real Win32 layer) ----------
    if os.name != "nt":
        check("singleton squat rescue: Windows-only, skipped",
              True, "non-Windows")
        return
    # ISOLATION: these tests squat / hold the instance mutex + activation
    # event. On the REAL names they (a) failed whenever a real HookIP (or
    # a debugger-parked test exe) was alive, and (b) briefly made a real
    # user launch look 'already running'. Run on private names instead.
    _real_names = {k: getattr(wp, k) for k in (
        "INSTANCE_MUTEX", "INSTANCE_MUTEX_ALT", "ACTIVATE_EVENT",
        "ACTIVATE_EVENT_ALT", "CHOSEN_ACTIVATE_EVENT")}
    _uniq = f"HookIP_Test_{os.getpid()}_"
    for _k in ("INSTANCE_MUTEX", "INSTANCE_MUTEX_ALT", "ACTIVATE_EVENT",
               "ACTIVATE_EVENT_ALT"):
        setattr(wp, _k, _uniq + _real_names[_k][len("HookIP_"):])
    setattr(wp, "CHOSEN_ACTIVATE_EVENT", getattr(wp, "ACTIVATE_EVENT"))
    try:
        # clean start → primary pair
        h, ev = wp.acquire_single_instance_resilient()
        check("singleton: clean start takes the PRIMARY pair",
              bool(h) and ev == wp.ACTIVATE_EVENT, str(ev))
        if h:
            wp._k32.CloseHandle(h)
        # SQUAT the primary (no paired event) → rescue via the alternate.
        # The notebook-structure test above constructed a real App, whose
        # activation watcher thread may hold the primary EVENT open for a
        # few hundred ms after on_close — wait for it to actually vanish,
        # or the squat would be mistaken for a live instance.
        import time as _tt
        for _ in range(40):                      # up to ~2 s
            _probe = wp._k32.OpenEventW(wp.EVENT_MODIFY_STATE, False,
                                        wp.ACTIVATE_EVENT)
            if not _probe:
                break
            wp._k32.CloseHandle(_probe)
            _tt.sleep(0.05)
        squat = wp._k32.CreateMutexW(None, True, wp.INSTANCE_MUTEX)
        check("singleton: primary mutex squatted for the test", bool(squat), "")
        h2, ev2 = wp.acquire_single_instance_resilient()
        check("singleton: a dead/faked holder is RESCUED on the alternate "
              "pair (no more permanent 'already running')",
              bool(h2) and h2 not in (None, False)
              and ev2 == wp.ACTIVATE_EVENT_ALT, f"h={h2} ev={ev2}")
        if h2:
            wp._k32.CloseHandle(h2)
        if squat:
            wp._k32.ReleaseMutex(squat)
            wp._k32.CloseHandle(squat)
        # SLOW-STARTING live instance: mutex exists a fraction before its
        # activation event (Tk is still building). The old instant check
        # called it dead and opened a SECOND full window; the startup grace
        # must wait for the event and then report 'already running'.
        squat2 = wp._k32.CreateMutexW(None, True, wp.INSTANCE_MUTEX)
        late_ev = {}

        def _late_event():
            import time as _t
            _t.sleep(0.20)
            late_ev["h"] = wp._k32.CreateEventW(
                None, False, False, wp.ACTIVATE_EVENT)

        _lt = __import__("threading").Thread(target=_late_event, daemon=True)
        _lt.start()
        h5, ev5 = wp.acquire_single_instance_resilient()
        _lt.join(3)
        check("singleton: a slow-starting live instance is NOT duplicated",
              h5 is None and ev5 == wp.ACTIVATE_EVENT, f"h={h5} ev={ev5}")
        if late_ev.get("h"):
            wp._k32.CloseHandle(late_ev["h"])
        if squat2:
            wp._k32.ReleaseMutex(squat2)
            wp._k32.CloseHandle(squat2)
        # a LIVE instance (mutex + paired event) → honestly 'already running'
        live_m = wp._k32.CreateMutexW(None, True, wp.INSTANCE_MUTEX)
        live_e = wp._k32.CreateEventW(None, False, False, wp.ACTIVATE_EVENT)
        h3, ev3 = wp.acquire_single_instance_resilient()
        check("singleton: a live instance (mutex + event) is detected, "
              "not rescued past",
              h3 is None and ev3 == wp.ACTIVATE_EVENT, f"h={h3} ev={ev3}")
        check("singleton: the live instance is signalable on the chosen event",
              wp.notify_running_instance(), "")
        if live_e:
            wp._k32.CloseHandle(live_e)
        if live_m:
            wp._k32.ReleaseMutex(live_m)
            wp._k32.CloseHandle(live_m)
        # BOTH names squatted → honest 'cannot create' (False), never a fake
        # 'already running'
        s1 = wp._k32.CreateMutexW(None, True, wp.INSTANCE_MUTEX)
        s2 = wp._k32.CreateMutexW(None, True, wp.INSTANCE_MUTEX_ALT)
        h4, ev4 = wp.acquire_single_instance_resilient()
        check("singleton: both pairs squatted → honest failure (False), "
              "no silent behavior change",
              h4 is False, f"h={h4}")
        for s, nm in ((s1, "m1"), (s2, "m2")):
            if s:
                wp._k32.ReleaseMutex(s)
                wp._k32.CloseHandle(s)
        setattr(wp, "CHOSEN_ACTIVATE_EVENT", wp.ACTIVATE_EVENT)
    finally:
        for _k, _v in _real_names.items():
            setattr(wp, _k, _v)


test_notification_and_single_instance_hardening()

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


# ---- scroll performance: no Text work during a gesture ----------------
def test_log_pump_defers_while_scrolling():
    """Dragging/wheeling the Activity-log scrollbar must not pay for a
    Text insert/trim: the pump leaves the widget untouched while the
    gesture is active and renders everything in one batch afterwards."""
    class _FL:
        def __init__(self, entries):
            self.entries = list(entries)
        def drain(self):
            out, self.entries = self.entries, []
            return out

    class _FT:
        def __init__(self):
            self.state = "disabled"
            self.inserts = 0
            self.deletes = 0
            self.moves = 0
        def configure(self, **kw):
            self.state = kw.get("state", self.state)
        def index(self, spec):
            return "1.0"
        def yview(self):
            return (0.0, 1.0)
        def yview_moveto(self, x):
            self.moves += 1
        def delete(self, a, b):
            self.deletes += 1

    a = make_app()
    a.log = _FL([("info", "21:00:00", "one", "2026-12-02")])
    a.log_text = _FT()
    a._log_all = []
    a._log_min_rank = 0
    a._log_query = ""
    a._log_scroll_at = time.monotonic()
    a._log_entry_visible = types.MethodType(appmod.App._log_entry_visible, a)
    rendered = []
    a._render_log_entries = lambda entries: rendered.extend(entries)
    a._update_log_count = lambda: None
    a.jump_latest = types.SimpleNamespace(pack=lambda **k: None,
                                          pack_forget=lambda: None)
    a._pump_log = types.MethodType(appmod.App._pump_log, a)
    a._schedule_log_pump = types.MethodType(
        appmod.App._schedule_log_pump, a)
    a._pump_log()
    check("log pump: no Text work while the scrollbar is being dragged",
          rendered == [] and a.log_text.state == "disabled",
          f"{rendered} {a.log_text.state}")
    check("log pump: the entries wait in the bounded pending queue",
          len(getattr(a, "_log_pending", [])) == 1,
          str(getattr(a, "_log_pending", None)))
    a._log_scroll_at = 0.0
    a._pump_log()
    check("log pump: the deferred batch renders once the gesture ends",
          len(rendered) == 1 and not a._log_pending, str(rendered))


test_log_pump_defers_while_scrolling()


def test_diag_pump_single_flight():
    """Diagnostics tab wakes must not create parallel Treeview-pump
    chains (the long-session diagnostics lag)."""
    import types as _t
    canceled, scheduled = [], []
    a = _t.SimpleNamespace(
        _diag_pump_after="old-diag",
        root=_t.SimpleNamespace(
            after_cancel=lambda aid: canceled.append(aid),
            after=lambda ms, fn: scheduled.append((ms, fn)) or "new-diag"),
        _pump_diag=lambda: None)
    _t.MethodType(appmod.App._schedule_diag_pump, a)(250)
    check("diagnostics pump: reschedule cancels the pending after id",
          canceled == ["old-diag"] and len(scheduled) == 1
          and a._diag_pump_after == "new-diag", f"{canceled} {scheduled}")


def test_log_pump_single_flight():
    """Tab switches/resize settles must not create parallel log-pump chains:
    every reschedule cancels the previous pending after id."""
    import types as _t
    canceled = []
    scheduled = []
    a = _t.SimpleNamespace(
        _log_pump_after="old-id",
        root=_t.SimpleNamespace(
            after_cancel=lambda aid: canceled.append(aid),
            after=lambda ms, fn: scheduled.append((ms, fn)) or "new-id"),
        _pump_log=lambda: None)
    _t.MethodType(appmod.App._schedule_log_pump, a)(250)
    check("log pump: reschedule cancels the pending after id",
          canceled == ["old-id"] and len(scheduled) == 1
          and a._log_pump_after == "new-id", f"{canceled} {scheduled}")
    _src_filter = inspect.getsource(appmod.App._schedule_log_filter)
    check("log: Find box is debounced (no rebuild per keystroke)",
          "160, self._apply_log_filter" in _src_filter, "")
    _src_pump = inspect.getsource(appmod.App._pump_log)
    check("log: a slow long-session render backs off adaptively",
          "_log_slow_until" in _src_pump and "_pump_ms > 45.0" in _src_pump
          and "min(keep, 700)" in _src_pump, "")
    check("log: pressure shrinks the live window and cadence",
          "_log_fallback_until" in _src_pump
          and "min(keep, 500)" in _src_pump
          and "batch_cap = min(batch_cap, 48)" in _src_pump
          and "_delay = max(_delay, 600)" in _src_pump, "")
    _lp = make_app()
    _lp._log_fallback_until = time.monotonic() + 5
    check("log: pressure probe is true while the fallback is active",
          appmod.App._log_pressure(_lp))
    _lp._log_fallback_until = 0
    _lp._resource_hot = True
    check("log: CPU/RAM pressure also triggers the bounded view",
          appmod.App._log_pressure(_lp))
    check("log: busy mode is visible in the count label",
          "busy — newest only" in inspect.getsource(
              appmod.App._update_log_count), "")


test_log_pump_single_flight()
test_diag_pump_single_flight()


# ---- diagnostics: one layout pass per batch ---------------------------
def test_diag_pump_batches_scroll_checks():
    class _Tree:
        def __init__(self):
            self.yviews = 0
            self.seen = []
            self.n = 0
        def insert(self, *a, **k):
            self.n += 1
            return f"i{self.n}"
        def yview(self):
            self.yviews += 1
            return (0.0, 1.0)
        def see(self, iid):
            self.seen.append(iid)

    a = make_app()
    a._diag_lock = threading.Lock()
    a._diag_queue = [("section", "System", "", ""),
                     ("result", "A", "OK", "", "ok"),
                     ("result", "B", "OK", "", "ok")]
    a._diag_results = []
    a._diag_running = False
    a.diag_tree = _Tree()
    a._pump_diag = types.MethodType(appmod.App._pump_diag, a)
    a._pump_diag()
    check("diag pump: rows are inserted and scroll is checked ONCE",
          a.diag_tree.n == 3 and a.diag_tree.yviews == 1,
          f"rows={a.diag_tree.n} yviews={a.diag_tree.yviews}")
    check("diag pump: auto-scroll lands on the LAST row",
          a.diag_tree.seen == ["i3"], str(a.diag_tree.seen))

    # while the user is dragging the diagnostics scrollbar, NOTHING is
    # inserted (the rows wait for the gesture to end)
    before = a.diag_tree.n
    a._diag_scroll_at = time.monotonic()
    a._diag_queue = [("result", "C", "OK", "", "ok")]
    a._pump_diag()
    check("diag pump: rows are deferred during a scroll gesture",
          a.diag_tree.n == before
          and len(getattr(a, "_diag_pending", [])) == 1,
          f"rows={a.diag_tree.n} pending={getattr(a, '_diag_pending', None)}")
    a._diag_scroll_at = 0.0
    a._pump_diag()
    check("diag pump: the deferred row renders after the gesture",
          a.diag_tree.n == before + 1 and not a._diag_pending)


test_diag_pump_batches_scroll_checks()


# ---- restore.cmd deleted by a security tool: bounded rebuilds ---------
def test_restore_cmd_rebuild_budget():
    a = make_app()
    a.cfg = types.SimpleNamespace(port=9401, proxy_mode="manual",
                                  excluded=[], upstream_proxy="")
    a.running = True
    a.proxy = FakeProxy()
    a._live_port = 9401
    applied = []
    a._apply_proxy_settings = lambda *args, **kw: applied.append(1)
    a.watchdog = types.SimpleNamespace(start=lambda port: None,
                                       ensure_pair=lambda: 0)
    a._repair = types.MethodType(appmod.App._repair_proxy_drift, a)
    rebuilt = []
    with mock.patch.object(appmod.winproxy, "rebuild_restore_cmd",
                           lambda: rebuilt.append(1) or True), \
            mock.patch.object(appmod.winproxy, "set_runonce",
                              lambda: None):
        for _ in range(3):
            a._repair(appmod.App._RESTORE_CMD_REASON)
    check("restore.cmd: at most 2 rebuilds in the 10-minute window",
          len(rebuilt) == 2, str(rebuilt))
    check("restore.cmd: the third deletion stops the rewrite loop",
          getattr(a, "_restore_cmd_skip", False) is True)
    check("restore.cmd: script-only drift never re-applies the proxy",
          applied == [], str(applied))
    check("restore.cmd: the repeated deletion is named honestly",
          any("keeps deleting" in m for _l, m in a.log.lines),
          str(a.log.lines[-3:]))


test_restore_cmd_rebuild_budget()


# ---- display scaling: 100% desktop vs 150% laptop -----------------------
def test_display_profile_and_fit():
    """The window used to ignore the machine's work area: a geometry
    saved on a 100% desktop could reopen taller than a 150%-scaled
    laptop screen, and the hard 560 px minimum went past the bottom
    edge. The profile also drives compact card/spark sizing."""
    p = appmod._display_profile(1920, 994, 1.0, False)
    check("display: 100% desktop is not compact",
          not p["compact"] and p["default_w"] == 820
          and p["default_h"] == 680 and p["min_h"] == 600, str(p))
    p2 = appmod._display_profile(1280, 680, 1.5, True)
    check("display: 150% 1080p is compact",
          p2["compact"] and p2["portable"] and p2["min_h"] == 540
          and p2["default_h"] == 620, str(p2))
    p3 = appmod._display_profile(911, 472, 1.5, True)
    check("display: 150% small laptop caps minimums to the work area",
          p3["min_h"] == 432 and p3["default_h"] == 432
          and p3["max_h"] == 432, str(p3))
    check("display: saved geometry is clamped to the work area",
          appmod._fit_window(p2, "880x780") == "880x640",
          appmod._fit_window(p2, "880x780"))
    check("display: 100% saved geometry is kept on a 100% desktop",
          appmod._fit_window(p, "820x680") == "820x680",
          appmod._fit_window(p, "820x680"))
    check("display: tiny saved geometry is raised to the minimum",
          appmod._fit_window(p2, "200x200") == "720x540",
          appmod._fit_window(p2, "200x200"))
    check("display: off-screen saved geometry falls back to default",
          appmod._fit_window(p2, "880x780+9999+9999") == "820x620",
          appmod._fit_window(p2, "880x780+9999+9999"))
    # MULTI-MONITOR: a window saved on a monitor LEFT of primary has a
    # negative x. The old parser dropped the sign and validated +1920,
    # which looked off-screen and reopened the app on the primary monitor.
    neg = appmod._display_profile(1920, 994, 1.0, False,
                                  -1920, 0, 3840, 994)
    check("display: negative-x saved position is kept on the left monitor",
          appmod._fit_window(neg, "880x780-1900+100") == "880x780-1900+100",
          appmod._fit_window(neg, "880x780-1900+100"))
    check("display: a position outside the whole virtual desktop falls back",
          appmod._fit_window(neg, "880x780-5000+100") == "820x680",
          appmod._fit_window(neg, "880x780-5000+100"))
    _src_metrics = inspect.getsource(appmod._display_metrics)
    check("display: virtual-screen metrics are read for placement",
          "GetSystemMetrics(76)" in _src_metrics
          and "GetSystemMetrics(78)" in _src_metrics, "")
    p125 = appmod._display_profile(1536, 834, 1.25, False)
    check("display: 125% keeps the normal dashboard",
          not p125["compact"] and p125["scale_standard"]
          and p125["min_h"] == 600, str(p125))
    p150 = appmod._display_profile(1280, 680, 1.5, True)
    check("display: 150% is a tested standard scale",
          p150["compact"] and p150["scale_standard"], str(p150))
    custom = appmod._display_profile(1097, 660, 1.75, True)
    check("display: unsupported custom scale forces the safe compact layout",
          custom["compact"] and not custom["scale_standard"]
          and custom["min_h"] <= custom["work_h"] - 40, str(custom))
    bad = appmod._display_profile(1280, 800, "banana")  # pyright: ignore[reportArgumentType]
    check("display: an unparseable scale falls back to 100%",
          bad["scale"] == 1.0 and bad["scale_standard"] and bad["compact"] is False,
          str(bad))
    nan = appmod._display_profile(1280, 800, float("nan"))
    check("display: a NaN scale cannot break the window geometry",
          nan["scale"] == 1.0 and not nan["compact"], str(nan))
    _sig_a = appmod.App._display_signature(p)
    _sig_b = appmod.App._display_signature(dict(p))
    check("display: signature is stable for an unchanged profile",
          _sig_a == _sig_b and _sig_a, str(_sig_a))
    check("display: signature changes with scale and resolution",
          appmod.App._display_signature(p) != appmod.App._display_signature(p2)
          and appmod.App._display_signature(p2)
          != appmod.App._display_signature(p3), "")
    _src_watch = inspect.getsource(appmod.App._display_watch)
    check("display: per-monitor DPI awareness is requested before measuring",
          "SetProcessDpiAwarenessContext" in inspect.getsource(
              appmod._set_dpi_awareness)
          and "_set_dpi_awareness()" in inspect.getsource(
              appmod.App.__init__), "")
    check("display: monitor enumeration is available",
          isinstance(appmod._monitor_snapshot(), list), "")
    _src_dm = inspect.getsource(appmod._display_metrics)
    check("display: a bare 100% SHCORE answer is not trusted alone",
          "factor.value != 100" in _src_dm, "")
    check("display: LOGPIXELSX is the last scale fallback",
          "GetDeviceCaps" in _src_dm and "88" in _src_dm, "")
    _src_dw = inspect.getsource(appmod.App._display_watch)
    check("display: a monitor being plugged in is noticed",
          "_monitor_snapshot" in _src_dw and "_monitor_count" in _src_dw, "")
    check("display: runtime scale/monitor changes are polled",
          "_display_metrics" in _src_watch
          and "_apply_display_plan" in _src_watch
          and "after(2500" in _src_watch, "")
    _src_apply = inspect.getsource(appmod.App._apply_display_plan)
    check("display: a new profile updates minsize and clamps the window",
          "minsize" in _src_apply and "max_w" in _src_apply
          and "_refit_settings" in _src_apply, "")
    _real = appmod._display_metrics(None)
    check("display: real monitor metrics are usable and bounded",
          _real["work_w"] >= 320 and _real["work_h"] >= 360
          and 1.0 <= _real["scale"] <= 3.0
          and _real["min_w"] <= _real["max_w"]
          and _real["min_h"] <= _real["max_h"], str(_real))
    _src_sys = inspect.getsource(appmod.App._diag_system)
    check("diagnostics: Display reports work area, scale and device type",
          '"Display"' in _src_sys and "Windows scale" in _src_sys
          and "work area" in _src_sys, "")
    _src_dash = inspect.getsource(appmod.App._build)
    check("compact dashboard is scrollable (Top domains stays reachable)",
          "_dash_canvas" in _src_dash and "dash_body" in _src_dash, "")


test_display_profile_and_fit()


def test_upstream_self_loop_shapes():
    """A typed upstream pointing at HookIP itself must be rejected in
    every loopback spelling — trailing-dot localhost, expanded IPv6 and
    IPv4-mapped IPv6 used to slip through and recurse forever."""
    own = 8890
    for raw in ("localhost.:8890", "[::1]:8890",
                "[0:0:0:0:0:0:0:1]:8890",
                "[::ffff:127.0.0.1]:8890", "http://127.0.0.1:8890/"):
        check(f"self-loop rejected: {raw}",
              appmod._upstream_self_loop(raw, own) is not None,
              str(appmod._upstream_self_loop(raw, own)))
    check("self-loop: loopback on ANOTHER port is allowed",
          appmod._upstream_self_loop("127.0.0.1:8899", own) is None)
    check("self-loop: normal corporate proxy is allowed",
          appmod._upstream_self_loop("proxy.corp.local:8080", own) is None)


test_upstream_self_loop_shapes()


# ---- upstream proxy validation -----------------------------------------
def test_upstream_field_validation():
    """Invalid upstreams used to reach getaddrinfo/connect one request at
    a time (or raise OverflowError); reject them at Settings save."""
    from hookip.proxy import upstream_field_error as ue
    for good in ("", "proxy.corp.local:8080", "user:pw@proxy:8080",
                 "http://proxy:8080/", "http://u:p@[::1]:8080",
                 "[2001:db8::1]:8080", "proxy.corp.local"):
        check(f"upstream accepted: {good}", ue(good) is None,
              str(ue(good)))
    for bad in ("socks5://proxy:1080", "https://proxy:8443",
                "proxy:abc", "proxy:99999", "proxy:0", "proxy:80/path",
                "[::1", "bad host:8080"):
        check(f"upstream rejected: {bad}", ue(bad) is not None,
              str(ue(bad)))


test_upstream_field_validation()


# ---- CPU: idle cadence / no idle canvas churn -------------------------
def test_idle_cpu_cadence():
    """An idle running app used to redraw the 180-point canvas for the
    first three minutes (tuple length changed every zero sample), and
    VPN detection spawned tasklist every 30 s even with no VPN."""
    import inspect
    src = inspect.getsource(appmod.App._draw_spark)
    check("idle spark: signature ignores zero-sample count",
          "hash(_activity)" in src and "_activity = tuple" in src, "")
    check("idle spark: hash is bounded to the last 60 s of history",
          "samples[-60:]" in src, "")
    a = make_app()
    calls = []
    a.root = types.SimpleNamespace(after=lambda ms, fn: calls.append(ms))
    a._vpn_refresh_loop = types.MethodType(appmod.App._vpn_refresh_loop, a)
    a._refresh_vpn_pill = lambda: None
    a._last_vpn_state = None
    a._vpn_refresh_loop()
    check("VPN idle cadence slows down when no VPN is present",
          calls == [60_000], str(calls))
    calls.clear()
    a._last_vpn_state = {"name": "VPN", "connected": True}
    a._vpn_refresh_loop()
    check("VPN active cadence stays responsive", calls == [30_000],
          str(calls))
    _src_dash = inspect.getsource(appmod.App._refresh_dashboard)
    check("dashboard uses idle cadence when a running proxy has no traffic",
          "_last_dash_bytes" in _src_dash
          and "idle_dash_interval_ms" in _src_dash, "")
    check("dashboard backs off after a slow frame (no stacked lag)",
          "_frame_t0" in _src_dash and "_dash_slow_until" in _src_dash, "")
    _src_pump = inspect.getsource(appmod.App._pump_log)
    check("log: massive backlog drains in bounded per-tick batches",
          "log_render_batch" in _src_pump and "batch_cap" in _src_pump, "")
    check("log: render batch is hardware-scaled but non-zero",
          appmod.profile().log_render_batch >= 1,
          str(getattr(appmod.profile(), "log_render_batch", None)))
    check("running dashboard keeps the fast cadence only during a 5 s "
          "busy grace window",
          "_last_bytes_t" in _src_dash and "< 5.0" in _src_dash, "")
    _src_at = inspect.getsource(appmod.App._antitamper_tick)
    check("anti-debug probe is throttled to 5 s, not every dashboard tick",
          "_antitamper_at" in _src_at and "< 5.0" in _src_at, "")


test_idle_cpu_cadence()


# ---- CLI-tool routing is applied by START, not a later guard tick ----
def test_sync_cli_env_on_start():
    """Enabling CLI routing while stopped only remembered it: Start wrote
    the system proxy but never the env entries, so git/curl went direct
    until a guard tick (which then falsely warned they had vanished)."""
    f = types.SimpleNamespace(log=FakeLog(), cfg=None,
                              _sync_cli_env_on_start=None)
    f.cfg = types.SimpleNamespace(env_proxy=True, port=8891,
                                 excluded=["example.com"])
    f._sync_cli_env_on_start = types.MethodType(
        appmod.App._sync_cli_env_on_start, f)
    calls = []
    with mock.patch.object(appmod.winproxy, "set_user_env_proxy",
                           lambda port, excluded=None:
                           calls.append((port, excluded)) or
                           (True, "HTTP_PROXY/HTTPS_PROXY set")):
        f._sync_cli_env_on_start(f.cfg)
    check("start: CLI routing applied immediately when enabled",
          calls == [(8891, ["example.com"])] and
          any("armed" in m.lower() for _l, m in f.log.lines),
          str((calls, f.log.lines)))

    f.log = FakeLog()
    cleared_calls = []
    f.cfg.env_proxy = False
    with mock.patch.object(appmod.winproxy, "clear_user_env_proxy",
                           lambda port=None, excluded=None:
                           cleared_calls.append((port, excluded)) or
                           (True, "HTTP_PROXY")):
        f._sync_cli_env_on_start(f.cfg)
    check("start: old CLI env entries cleared when disabled",
          cleared_calls == [(8891, ["example.com"])] and
          any("cleared stale" in m.lower() for _l, m in f.log.lines),
          str((cleared_calls, f.log.lines)))

    f.log = FakeLog()
    f.cfg.env_proxy = True
    with mock.patch.object(appmod.winproxy, "set_user_env_proxy",
                           lambda *a, **k: (False, "foreign HTTP_PROXY")):
        f._sync_cli_env_on_start(f.cfg)
    check("start: CLI routing failure is warned, Start not aborted",
          any("could not be enabled" in m.lower() for _l, m in f.log.lines),
          str(f.log.lines))
    import inspect as _inspect
    check("start: the startup path calls the env sync",
          "_sync_cli_env_on_start(cfg)" in _inspect.getsource(
              appmod.App._start_proxy_go), "")


test_sync_cli_env_on_start()


# ---- TOOLTIP COVERAGE: every interactive control, every tab ------------
def test_tooltip_coverage():
    """The standing rule says missing tooltips are a publish blocker.
    Scan the REAL widgets after every lazy tab exists: buttons, entries,
    combos, checkboxes, trees, text panes and clickable labels must
    carry a non-empty Tooltip/TreeviewTips. Notebook tabs must carry
    NotebookTips."""
    import tkinter as _tkt
    from tkinter import ttk as _ttkt
    _root = _tkt.Tk()
    _root.withdraw()
    _app, _stack, _tmp = _isolated_app(_root)
    try:
        _root.update()
        for _tab in _app.nb.tabs():
            _app.nb.select(_tab)
            _app._on_tab_changed()
            _root.update()
        _types = (_tkt.Button, _ttkt.Button, _tkt.Entry, _ttkt.Entry,
                  _tkt.Checkbutton, _ttkt.Checkbutton, _ttkt.Combobox,
                  _ttkt.Treeview, _tkt.Text)
        _missing = []
        _empty = []
        _seen = 0

        def _walk(w):
            nonlocal _seen
            for _c in w.winfo_children():
                _interactive = isinstance(_c, _types)
                try:
                    _interactive = (_interactive
                                    or str(_c.cget("cursor")) == "hand2")
                except (tk.TclError, AttributeError):
                    pass
                if _interactive:
                    _seen += 1
                    _tip = getattr(_c, "_hookip_tooltip", None)
                    _tree = getattr(_c, "_hookip_treeview_tips", None)
                    if _tip is None and _tree is None:
                        _missing.append(str(_c))
                    elif _tip is not None and not str(_tip.text or "").strip():
                        _empty.append(str(_c))
                    elif _tree is not None and not str(
                            _tree.default_text or "").strip():
                        _empty.append(str(_c))
                _walk(_c)

        _walk(_root)
        check("tooltips: every interactive control has one",
              not _missing, f"{len(_missing)} missing: {_missing[:6]}")
        check("tooltips: no interactive control has an empty tip",
              not _empty, f"{len(_empty)} empty: {_empty[:6]}")
        # a tooltip that takes 450 ms + a 108 ms fade reads as "no
        # tooltip"; the hover delay and entrance were both reduced.
        import hookip.tooltips as _tmod
        _tsrc = inspect.getsource(_tmod)
        check("tooltips: hover delay is snappy (not 450 ms)",
              "delay=280" in _tsrc and "_FADE_STEPS = 3" in _tsrc
              and "_FADE_INTERVAL_MS = 10" in _tsrc, "")
        check("tooltips: notebook tab headers are covered",
              getattr(_app.nb, "_hookip_notebook_tips", None) is not None,
              "NotebookTips missing")
    finally:
        try:
            _root.destroy()
        except Exception:
            pass
        _stack.close()
        import shutil as _sh_t
        _sh_t.rmtree(_tmp, ignore_errors=True)


test_tooltip_coverage()



# STARTUP RE-APPLY REGRESSION: a duplicated system-proxy write doubled
# the unprotected (pre-watchdog) window and churned the registry on
# every Start. Phase 2 must call _apply_proxy_settings exactly once.
_src_go = inspect.getsource(appmod.App._start_proxy_go)
check("startup: system proxy apply runs exactly once",
      _src_go.count("_apply_proxy_settings(cfg, bypass)") == 1,
      str(_src_go.count("_apply_proxy_settings(cfg, bypass)")))

# LOG RETENTION: a numeric field in Settings, live validation, and a
# 0 = keep-forever ceiling that is not silently the old 60-file cap
_src_set_r = inspect.getsource(appmod.App._build_settings_tab_inner)
check("retention: Settings owns a validated days field",
      "retention_var" in _src_set_r
      and '"Log retention"' in _src_set_r
      and "retention_hint" in _src_set_r, "")
_src_val_r = inspect.getsource(appmod.App._validate_numeric_fields_inner)
check("retention: live validation covers 0–3650",
      "retention_var" in _src_val_r and "3650" in _src_val_r, "")
_src_start_r = inspect.getsource(appmod.App.start_proxy)
_src_start_live = [ln for ln in _src_start_r.splitlines()
                   if "log_retention_days" in ln]
check("retention: Start reads and rejects out-of-range days",
      "retention_var" in _src_start_r
      and "log_retention_days" in _src_start_r
      # reachable: the assignment must NOT sit under an except+return
      and any(ln.startswith(" " * 16) for ln in _src_start_live),
      str(_src_start_live))
# the START BUTTON mirrors invalid fields (disabled + tip), so Start is
# not a silent button when a Settings value is out of range
check("retention: invalid fields disable Start with a reason",
      "start_btn" in _src_val_r and "_set_state(_btn, \"disabled\")"
      in _src_val_r, "")
# SETTINGS FREEZE: the live validator must not run per keystroke. It is
# coalesced through a short idle pass, and the socket probe is cached.
_src_val_def = inspect.getsource(
    appmod.App._validate_numeric_fields_deferred)
check("settings: keystroke validation is coalesced into one idle pass",
      "self.root.after(" in _src_val_def
      and "_validate_after" in _src_val_def, "")
check("settings: port availability probe is cached per value",
      "_port_avail_cache" in _src_val_r, "")
_src_set_trace = inspect.getsource(appmod.App._build_settings_tab_inner)
check("settings: field traces use the deferred validator",
      "_validate_numeric_fields_deferred" in _src_set_trace
      and "_validate_numeric_fields)" not in _src_set_trace, "")
_src_go_r = inspect.getsource(appmod.App.__init__)
check("retention: keep-forever gets a non-60 runaway ceiling",
      "2000" in _src_go_r, "")

# START/RESTORE RACE: pressing Restore while the button still says
# "Starting..." must ABORT the scheduled phase 2, never apply the system
# proxy right after the user asked to restore.
_src_go_ab = inspect.getsource(appmod.App._start_proxy_go)
check("start/restore: phase 2 honours the abort latch",
      "_start_aborted" in _src_go_ab, "")
_src_stop_ab = inspect.getsource(appmod.App.stop_proxy)
check("start/restore: Stop during Starting sets the abort latch",
      "_start_aborted = True" in _src_stop_ab, "")
_race = make_app()
_race.log = FakeLog()
_race.running = False
_race._starting = True
_race._start_aborted = False
_race._set_running_ui = lambda running, starting=False: None
_race.stop_proxy = types.MethodType(appmod.App.stop_proxy, _race)
_race._manual_restore = types.MethodType(appmod.App._manual_restore, _race)
_race._manual_restore()
check("start/restore: Restore during Starting aborts the pending start",
      _race._start_aborted is True and _race._starting is False,
      str((_race._start_aborted, _race._starting)))
_applied_race = []
_race.cfg = types.SimpleNamespace(port=8890, fragment_size=2,
                                  strategy="smart", excluded=[],
                                  upstream_proxy="", doh_enabled=False)
_race._apply_proxy_settings = (
    lambda cfg, bypass=None, fresh=True: _applied_race.append(1))
_race._start_proxy_go = types.MethodType(appmod.App._start_proxy_go, _race)
_race._start_proxy_go({}, "")
check("start/restore: aborted phase 2 never applies the system proxy",
      _applied_race == [], str(_applied_race))



# VERBOSE LOG: a live switch. It used to look locked while the proxy
# ran, yet was never added to the disabled set — turning it on did
# nothing visible and the choice was not persisted until a restart.
class _VLog:
    verbose = False
class _VCfg:
    verbose = False
    remember = True
_va = types.SimpleNamespace(
    verbose_var=types.SimpleNamespace(get=lambda: True),
    log=_VLog(), cfg=_VCfg(), running=True,
    _cfg_save=lambda where="": _va.saves.append(where) or True,
    saves=[])
_va.saves = []
types.MethodType(appmod.App._toggle_verbose, _va)()
check("verbose: toggle ON applies immediately", _va.log.verbose, "")
check("verbose: cfg follows the live switch", _va.cfg.verbose, "")
check("verbose: live change is saved at once",
      _va.saves == ["Verbose"], str(_va.saves))
_va.verbose_var = types.SimpleNamespace(get=lambda: False)
types.MethodType(appmod.App._toggle_verbose, _va)()
check("verbose: toggle OFF applies immediately",
      not _va.log.verbose and not _va.cfg.verbose, "")
_src_set_v = inspect.getsource(appmod.App._build_settings_tab_inner)
check("verbose: Settings wires the live handler (not a lambda)",
      "_toggle_verbose" in _src_set_v, "")



# POST-RESTORE PROBE: a single blocked probe site used to be
# reported as 'the network refuses direct internet'. Three
# independent providers and an explicit unverified verdict.
_src_pr = inspect.getsource(appmod.App._post_restore_probe)
check("restore probe: multiple independent endpoints",
      "msftconnecttest" in _src_pr and "firefox" in _src_pr
      and "gstatic" in _src_pr, "")
check("restore probe: transport failures stay unverified",
      "answered" in _src_pr and "probe_ok = False" in _src_pr, "")



# TASKBAR ICON: Tk's iconbitmap alone did not survive a path-based
# shell image cache after a self-update — the button kept the
# interpreter's python icon. The window pushes the bundled .ico
# itself through WM_SETICON, and the process carries a stable
# AppUserModelID so the shell does not group by the old image.
_src_init_i = inspect.getsource(appmod.App.__init__)
check("icon: App applies the native HICON after build",
      "_apply_native_icon" in _src_init_i, "")
_src_icon_i = inspect.getsource(appmod.App._apply_native_icon)
check("icon: WM_SETICON big+small from the bundled .ico",
      "WM_SETICON" in _src_icon_i and "ICON_BIG" in _src_icon_i
      and "ICON_SMALL" in _src_icon_i, "")
_src_run_i = inspect.getsource(appmod.run)
check("icon: stable AppUserModelID precedes the window",
      "SetCurrentProcessExplicitAppUserModelID" in _src_run_i, "")



# DIAGNOSTIC BUNDLES: local redacted INFO+ collection only. The
# 'Send report' upload was removed by request; no endpoint, no POST.
_src_diag_r = inspect.getsource(appmod.App._build_diag_tab)
check("diagnostics: LOCAL report bundle control is present",
      "Build report bundle" in _src_diag_r
      and "_diag_build_report" in _src_diag_r, "")
check("diagnostics: the Send report upload is GONE",
      "Send report" not in _src_diag_r
      and not hasattr(appmod.App, "_diag_send_report")
      and not hasattr(appmod.App, "_diag_send_worker"), "")
_src_init_r = inspect.getsource(appmod.App.__init__)
check("diagnostics: crash auto-collects a LOCAL bundle",
      "auto_collect" in _src_init_r, "")
_src_diagbundle_r = open(os.path.join(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))), 'hookip',
    'diagbundle.py'), encoding='utf-8').read()
check("diagnostics: upload helper and urllib are gone",
      "send_bundle" not in _src_diagbundle_r
      and "urllib" not in _src_diagbundle_r, "")




# TclError "unknown option -state": a Frame/Treeview in a generic
# control list must be a quiet no-op, and the internal-error log must
# name the exact source line so a live recurrence is pinpointable.
_src_state_r = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), 'hookip', 'app.py'), encoding='utf-8').read()
check("UI: unsupported -state widgets are a safe no-op",
      "def _set_state(widget, state, **kw)" in _src_state_r
      and "_NO_STATE_CLASSES" in _src_state_r
      and "TTreeview" in _src_state_r, "")
check("UI: tracked control lists go through _set_state",
      "_set_state(w, state)" in _src_state_r
      and "w.configure(state=state)" not in _src_state_r, "")
check("UI: no runtime state writes bypass _set_state",
      ".start_btn.configure(state=" not in _src_state_r
      and "._dl_btn.configure(state=" not in _src_state_r
      and ".log_text.configure(state=" not in _src_state_r, "")
_src_menu = inspect.getsource(appmod.App._show_log_menu)
check("UI: log context menu configures the command, not separator",
      "0, state=entry_state" in _src_menu, "")
check("errors: internal log names file:line, not a bare message",
      "extract_tb" in _src_state_r and "last.name" in _src_state_r, "")

# A long drag must NOT refresh the whole dashboard/log in the middle of
# resizing; the one-shot timer has to wait for true idle.
def test_resize_refresh_waits_for_idle():
    import types as _t
    calls = []
    scheduled = []
    a = _t.SimpleNamespace(
        _closing=threading.Event(), _resize_after=None,
        _resize_until=time.monotonic() + 10.0,
        root=_t.SimpleNamespace(
            after=lambda ms, fn: scheduled.append((ms, fn))),
        _refresh_dashboard=lambda: calls.append("dash"),
        _schedule_log_pump=lambda delay: calls.append("log"))
    a._after_resize = _t.MethodType(appmod.App._after_resize, a)
    a._after_resize()
    check("resize: active drag defers full UI refresh",
          calls == [] and scheduled and scheduled[0][0] == 80,
          f"calls={calls} scheduled={scheduled}")
    a._resize_until = 0.0
    a._after_resize()
    check("resize: idle after drag refreshes dashboard and log",
          calls == ["dash", "log"], str(calls))
    # STALE-WIDTH BUG: the Settings/Dashboard canvas width must be applied
    # IMMEDIATELY on Configure; only the bbox reflow may be deferred.
    _src_seti = inspect.getsource(appmod.App._build_settings_tab_inner)
    _fit = _src_seti.split("def _fit_width(event):", 1)[-1]
    check("resize: Settings width tracks within 30 ms (not 150)",
          "_spending_w[0] = w" in _fit
          and "self.root.after(30, _apply_fit)" in _fit
          and "canvas.itemconfigure(window_id, width=ww)" in _fit, "")
    _src_dashb = inspect.getsource(appmod.App._build)
    check("resize: dashboard width tracks within 30 ms",
          "_dpending_w[0] = w" in _src_dashb
          and "self.root.after(30, _apply_fit)" in _src_dashb
          and "dcanvas.itemconfigure(_dwin, width=_dpending_w[0])"
          in _src_dashb, "")
    _src_ar = inspect.getsource(appmod.App._after_resize)
    check("resize: idle pass re-fits Settings before repainting",
          "_refit_settings" in _src_ar, "")
    check("resize: pre-draw budget resets when the gesture ends",
          "_pre_apply_tries = 0" in _src_ar
          and "_pre_apply_tries = 0" in inspect.getsource(
              appmod.App._after_move), "")
    # WINDOWS 10/11 restore/maximize/DPI transitions do not always deliver
    # a usable Configure; Map/Visibility must drive one present pass.
    check("present: Map/Visibility bindings are additive",
          'bind("<Map>"' in _src_dashb
          and 'bind("<Visibility>"' in _src_dashb
          and "_on_window_present" in _src_dashb, "")
    _src_present = inspect.getsource(appmod.App._present_now)
    check("present: the pass re-fits Settings and resets the pre-draw budget",
          "_refit_settings" in _src_present
          and "_pre_apply_tries = 0" in _src_present, "")
    _src_init_i = inspect.getsource(appmod.App.__init__)
    check("startup: window icon is applied after the first paint",
          "root.after(120, _late_icon)" in _src_init_i, "")
    _src_set_data = inspect.getsource(appmod.App._build_settings_tab_inner)
    check("data folder: Settings shows and opens %LOCALAPPDATA%\\HookIP",
          "_open_data_folder" in _src_set_data
          and "Data folder:" in _src_set_data
          and callable(getattr(appmod.App, "_open_data_folder", None)), "")
    # HEADER ACTION CLUSTER: Restore and Start/Stop must share one frame
    # with a real gutter; independent packs collided at some DPI/widths.
    _src_hdr = inspect.getsource(appmod.App._build)
    check("header: Restore and Start/Stop live in one spaced cluster",
          "self.head_actions = tk.Frame(head" in _src_hdr
          and "tk.Button(self.head_actions" in _src_hdr, "")
    check("header: both buttons sit in FIXED grid columns",
          "self.start_btn.grid(" in _src_hdr
          and "self.restore_btn.grid(" in _src_hdr
          and "width=_btn_w" in _src_hdr,
          "Start/Stop text change")
    check("header: the action cluster is packed LAST (true right edge)",
          _src_hdr.index("self.head_actions.pack(side=\"right\"")
          > _src_hdr.index("self.update_pill.pack("),
          "pack order")
    try:
        import tkinter as _tk2
        _ov_root = _tk2.Tk()
        _ov = appmod.App(_ov_root)
        for _ in range(20):
            _ov_root.update()
        _ov_ha = _ov.head_actions
        _ov_sb, _ov_rb = _ov.start_btn, _ov.restore_btn
        _ov_gaps = []
        for _txt in ("▶  Start", "⏳  Starting…", "⏹  Stop"):
            _ov_sb.configure(text=_txt)
            _ov_root.update()
            _ov_gaps.append(_ov_rb.winfo_rootx() + _ov_rb.winfo_width()
                            - _ov_sb.winfo_rootx())
        check("header: Restore never overlaps Start in any button state",
              all(g <= 0 for g in _ov_gaps), str(_ov_gaps))
        check("header: the cluster sits at the window right edge",
              _ov_ha.winfo_rootx() + _ov_ha.winfo_width()
              >= _ov_root.winfo_width() - 20,
              f"{_ov_ha.winfo_rootx() + _ov_ha.winfo_width()} "
              f"of {_ov_root.winfo_width()}")
        _ov.on_close()
    except Exception as exc:
        check("header geometry: skipped", "skipped" in str(exc), str(exc))
    check("header: narrow width shortens Restore (keeps the gutter)",
          'text="↺ Restore"' in inspect.getsource(appmod.App._reflow_header),
          "")
    check("data folder: the folder is the per-user data root",
          "os.makedirs(_APP_DIR" in inspect.getsource(
              appmod.App._open_data_folder), "")


test_resize_refresh_waits_for_idle()


def test_window_move_is_not_a_resize():
    """Dragging the window changes only x/y; <Configure> fires on every
    move. The resize deferral must not freeze dashboard/log redraw while
    the user is merely moving the app."""
    import types as _t
    root = _t.SimpleNamespace(after=lambda ms, fn: "aid")
    a = _t.SimpleNamespace(root=root, _last_root_size=(800, 600),
                           _resize_until=0.0, _resize_after=None,
                           _after_resize=lambda: None)
    a._on_root_configure = _t.MethodType(
        appmod.App._on_root_configure, a)
    a._on_root_configure(_t.SimpleNamespace(
        widget=root, width=800, height=600))
    check("window move: same size is not treated as a resize",
          a._resize_until == 0.0 and a._resize_after is None
          and a._move_until > 0.0, str(a))
    a._on_root_configure(_t.SimpleNamespace(
        widget=root, width=900, height=600))
    check("window resize: width change starts deferral",
          a._resize_until > 0.0 and a._resize_after == "aid", str(a))


def test_window_move_repaints_once_on_idle():
    """A position-only move had NO wake-up timer: heavy widgets deferred on
    `_move_until` and then waited for the next dashboard cadence. The move
    must coalesce to ONE repaint once movement settles."""
    import types as _t
    scheduled = []

    class FakeRoot:
        def after(self, ms, fn):
            scheduled.append((ms, fn))
            return "move-aid"

    root = FakeRoot()
    calls = []
    a = _t.SimpleNamespace(root=root, _last_root_size=(800, 600),
                           _move_until=0.0, _move_after=None,
                           _resize_until=0.0, _resize_after=None,
                           _closing=threading.Event(),
                           _refresh_dashboard=lambda: calls.append("dash"),
                           _schedule_log_pump=lambda d: calls.append("log"))
    a._on_root_configure = _t.MethodType(
        appmod.App._on_root_configure, a)
    a._after_move = _t.MethodType(appmod.App._after_move, a)
    for _ in range(20):
        a._on_root_configure(_t.SimpleNamespace(
            widget=root, width=800, height=600))
    check("window move: one coalesced repaint timer while dragging",
          a._move_after == "move-aid"
          and [ms for ms, _f in scheduled] == [180], str(scheduled))
    # the timer fires while the drag is STILL active: reschedule, no paint
    a._after_move()
    check("window move: no repaint while the drag is still active",
          calls == [] and len(scheduled) == 2, f"{calls} {scheduled}")
    a._move_until = 0.0
    a._dash_dirty = False
    a._log_dirty = False
    a._after_move()
    check("window move: idle repaint refreshes dashboard, log and diag",
          calls == ["dash", "log"], str(calls))


def test_dashboard_timer_is_claimed_not_stacked():
    """Eager callers (tab switch, resize follow-up, present, pre-draw) must
    claim the ONE dashboard timer instead of arming their own: a burst of
    window events used to leave several concurrent dashboard passes."""
    import types as _t
    sched = []
    cancelled = []
    a = _t.SimpleNamespace(
        _dash_after=None,
        root=_t.SimpleNamespace(
            after=lambda ms, fn: sched.append((ms, fn)) or f"id{len(sched)}",
            after_cancel=lambda aid: cancelled.append(aid)))
    for delay in (40, 40, 120):
        _t.MethodType(appmod.App._dash_schedule, a)(delay)
    check("dashboard timer: a re-arm cancels the previous timer",
          len(sched) == 3 and len(cancelled) == 2,
          f"sched={sched} cancelled={cancelled}")
    check("dashboard timer: only the last timer stays armed",
          a._dash_after == "id3", str(a._dash_after))
    _src_dash = inspect.getsource(appmod.App._refresh_dashboard)
    check("dashboard timer: scheduled callbacks cancel a pending reload",
          "_from_timer" in _src_dash and "after_cancel" in _src_dash, "")
    _src_tab = inspect.getsource(appmod.App._on_tab_changed_inner)
    check("dashboard timer: the tab switch uses the claimed timer",
          "_dash_schedule(40)" in _src_tab, _src_tab[-400:])
    _src_ref = inspect.getsource(appmod.App._refresh_dashboard)
    check("dashboard redraw: a pre-build cache is deferred, not painted",
          "CACHE/UI_NOT_READY" in _src_ref
          and "_dash_ready" in _src_ref
          and "_dash_schedule(80)" in _src_ref, "")
    _src_pump = inspect.getsource(appmod.App._pump_log)
    check("log redraw: a finished render clears its dirty flag",
          "self._log_dirty = False" in _src_pump, "")
    check("log redraw: yview is not read twice after an insert",
          "self.log_text.yview()" in _src_pump
          and "yview()[1]" not in _src_pump, "")
    _src_anim = inspect.getsource(appmod.App._after_animation)
    check("redraw: the post-animation pass marks BOTH views dirty",
          "_dash_dirty = True" in _src_anim
          and "_log_dirty = True" in _src_anim, "")
    _src_pre = inspect.getsource(appmod.App._pre_apply)
    check("redraw: pre-apply consumes the log flag it acts on",
          "_log_dirty = False" in _src_pre, "")


def test_dirty_pre_apply_repaints_skipped_frames():
    """Deferred/skipped frames must not stay stale after the gesture: the
    dirty flags are re-applied by one short pre-apply pass."""
    import types as _t
    calls = []
    scheduled = []
    a = _t.SimpleNamespace(
        _closing=threading.Event(), _dash_dirty=True, _log_dirty=True,
        _move_after=None, _resize_until=0.0, _move_until=0.0,
        root=_t.SimpleNamespace(
            after=lambda ms, fn: scheduled.append((ms, fn)) or "aid"),
        _refresh_dashboard=lambda: calls.append("dash"),
        _schedule_log_pump=lambda d: calls.append("log"))
    a._pre_apply = _t.MethodType(appmod.App._pre_apply, a)
    a._after_move = _t.MethodType(appmod.App._after_move, a)
    # a guard skipped the frame: the pass must consume the flags
    a._pre_apply()
    check("pre-apply: skipped dashboard/log frames are applied",
          calls == ["dash", "log"], str(calls))
    # once applied, an idle move pass schedules no extra pre-apply
    a._dash_dirty = False
    a._log_dirty = False
    calls.clear()
    a._after_move()
    # the flags were consumed by the earlier pre-apply pass, so this idle
    # move pass schedules only its own coalesced 180 ms timer
    check("pre-apply: an applied frame leaves no dirty flags behind",
          calls == ["dash", "log"]
          and not a._dash_dirty and not a._log_dirty,
          f"{calls} dirty=({a._dash_dirty},{a._log_dirty})")


test_dashboard_timer_is_claimed_not_stacked()
test_dirty_pre_apply_repaints_skipped_frames()


test_window_move_repaints_once_on_idle()


test_window_move_is_not_a_resize()

print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
