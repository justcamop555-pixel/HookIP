"""Restore internet: false positives, silent failures and probe verdicts.

The user's report: "fix; restore internet for some false positon." These
checks pin the restore-path classes of bug fixed together:

  1. A DISARMED HookIP leftover (ProxyEnable=0 with HookIP's own
     ProxyServer still in the key) is recognised as ours, so Restore
     internet RESTORES the backup instead of discarding it. A working
     foreign proxy with a stale backup is still left untouched.
  2. A proven HookIP proxy whose backup/script cannot be decoded falls
     back to DIRECT and says so instead of leaving the dead port in place.
  3. The post-restore direct probe does not raise a captive-portal false
     alarm: a split header/body reply is clean, an empty TCP answer is
     unverified (not a portal), and a restored proxy / HookIP pointer
     skips the direct probe.
  4. The probe verdict wording: a blocked probe while Windows is on a
     RESTORED proxy is expected and never labelled "UNVERIFIED / captive
     portal"; with no proxy the honest warning still fires.

All winproxy/network access is monkeypatched - no real registry or
network writes from this suite. The socket module the app calls is the
one it imported, so only socket.create_connection is patched there.
"""
import os
import sys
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

from hookip import app as appmod   # noqa: E402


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


class _Queue(list):
    def put(self, item):
        self.append(item)


def make_app(**extra) -> Any:   # test fake, deliberately not a real App
    a = types.SimpleNamespace(
        running=False, proxy=None, cfg=None, log=FakeLog(),
        _ui_queue=_Queue(), pac_token="tok123",
        root=types.SimpleNamespace(after=lambda *a, **k: None))
    for k, v in extra.items():
        setattr(a, k, v)
    return a


# ---- 1. FALSE-POSITIVE GUARD on a DISARMED HookIP leftover ------------
# ProxyEnable=0 with HookIP's own ProxyServer still in the key:
# is_stale_hookip and is_dead_hookip_entry both answered False, so
# Restore internet DISCARDED the backup and lost the user's original
# settings (and left HookIP's dead address in the key).
app_dis = make_app()
app_dis.cfg = types.SimpleNamespace(port=9440, excluded=[])
app_dis.running = False
app_dis._post_restore_probe = lambda: None
_dis_calls = []
_dis_cur = {"ProxyEnable": 0, "ProxyServer": "127.0.0.1:9440",
            "ProxyOverride": "<local>", "AutoConfigURL": None}
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: dict(_dis_cur)), \
     mock.patch.object(appmod.winproxy, "backup_meta",
                       lambda: (None, "")), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
     mock.patch.object(appmod.winproxy, "restore_from_file",
                       lambda: _dis_calls.append("file") or True), \
     mock.patch.object(appmod.winproxy, "discard_backup",
                       lambda: _dis_calls.append("discard")), \
     mock.patch.object(appmod.winproxy, "clear_runonce",
                       lambda: _dis_calls.append("runonce")), \
     mock.patch.object(appmod.winproxy, "clear_user_env_proxy",
                       lambda *a, **k: (False, "nothing to clear")), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._manual_restore(app_dis)
check("restore: a disabled HookIP leftover RESTORES the backup, not discards",
      _dis_calls == ["file", "runonce"], str(_dis_calls))

# A WORKING FOREIGN proxy with a stale backup stays untouched (the guard's
# real job: never clobber a working configuration).
_app_for = make_app()
_app_for.cfg = types.SimpleNamespace(port=9440, excluded=[])
_app_for.running = False
_app_for._post_restore_probe = lambda: None
_for_calls = []
_for_cur = {"ProxyEnable": 1, "ProxyServer": "corp.local:8080",
            "ProxyOverride": None, "AutoConfigURL": "http://wpad/corp.pac"}
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: dict(_for_cur)), \
     mock.patch.object(appmod.winproxy, "backup_meta",
                       lambda: (None, "")), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
     mock.patch.object(appmod.winproxy, "restore_from_file",
                       lambda: _for_calls.append("file") or True), \
     mock.patch.object(appmod.winproxy, "discard_backup",
                       lambda: _for_calls.append("discard")), \
     mock.patch.object(appmod.winproxy, "clear_runonce",
                       lambda: _for_calls.append("runonce")), \
     mock.patch.object(appmod.winproxy, "clear_user_env_proxy",
                       lambda *a, **k: (False, "nothing to clear")), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._manual_restore(_app_for)
check("restore: a working foreign proxy is still left untouched",
      _for_calls == ["discard", "runonce"], str(_for_calls))

# ---- 2. Proven HookIP proxy + undecodable backup/script -> DIRECT -----
# (used to log 'Restore failed' and leave the dead proxy in place)
_app_df = make_app()
_app_df.cfg = types.SimpleNamespace(port=9440, excluded=[])
_app_df.running = False
_app_df._post_restore_probe = lambda: None
_df_calls = []
_df_cur = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:9440",
           "ProxyOverride": "<local>", "AutoConfigURL": None}
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: dict(_df_cur)), \
     mock.patch.object(appmod.winproxy, "backup_meta",
                       lambda: (None, "")), \
     mock.patch.object(appmod.winproxy, "has_backup", lambda: True), \
     mock.patch.object(appmod.winproxy, "restore_from_file",
                       lambda: _df_calls.append("file") or False), \
     mock.patch.object(appmod.winproxy, "restore_from_cmd",
                       lambda: _df_calls.append("cmd") or False), \
     mock.patch.object(appmod.winproxy, "remove_proxy",
                       lambda: _df_calls.append("direct")), \
     mock.patch.object(appmod.winproxy, "discard_backup",
                       lambda: _df_calls.append("discard")), \
     mock.patch.object(appmod.winproxy, "clear_runonce",
                       lambda: _df_calls.append("runonce")), \
     mock.patch.object(appmod.winproxy, "clear_user_env_proxy",
                       lambda *a, **k: (False, "nothing to clear")), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    appmod.App._manual_restore(_app_df)
check("restore: undecodable backup on a proven HookIP proxy goes DIRECT",
      "direct" in _df_calls and "discard" not in _df_calls, str(_df_calls))
check("restore: the direct fallback says the settings could not be decoded",
      any(lvl == "warn" and "DIRECT" in m and "could not be" in m
          for lvl, m in _app_df.log.lines), str(_app_df.log.lines))


# ---- 3. POST-RESTORE PROBE false positives ----------------------------
class _FakeSock:
    def __init__(self, chunks):
        self._chunks = list(chunks)

    def settimeout(self, t):
        pass

    def sendall(self, b):
        pass

    def recv(self, n):
        return self._chunks.pop(0) if self._chunks else b""

    def close(self):
        pass


def _probe_once(settings, sockets):
    pa = make_app()
    pa.cfg = types.SimpleNamespace(port=8890)
    pa.pac_token = "tok123"
    pa._ui_queue = _Queue()
    pa._post_restore_probe = types.MethodType(
        appmod.App._post_restore_probe, pa)

    def _conn(*a, **k):
        # one fresh stub per connection: the probe opens up to 3 sockets,
        # and each gets the SAME scripted answer
        return sockets[0] if sockets else _FakeSock([])
    with mock.patch.object(appmod.winproxy, "read_current",
                           lambda: dict(settings)), \
         mock.patch.object(appmod.winproxy, "backup_meta",
                           lambda: (None, "")), \
         mock.patch.object(appmod.socket, "create_connection", _conn):
        pa._post_restore_probe()
    return pa._ui_queue[-1][1] if pa._ui_queue else None


_direct_vals = {"ProxyEnable": 0, "ProxyServer": None,
                "ProxyOverride": None, "AutoConfigURL": None}
_hdr = (b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n"
        b"Connection: close\r\n\r\n")
_res = _probe_once(_direct_vals,
                   [_FakeSock([_hdr, b"Microsoft Connect Test"])])
check("restore probe: a split header/body reply is a CLEAN answer",
      _res is not None and _res[0] is True, str(_res))
_res = _probe_once(_direct_vals, [_FakeSock([])])
check("restore probe: an empty TCP answer is unverified, not a portal",
      _res is not None and _res[0] is None, str(_res))
_res = _probe_once({"ProxyEnable": 1, "ProxyServer": "corp.local:8080",
                    "ProxyOverride": None, "AutoConfigURL": None}, [])
check("restore probe: a restored corporate proxy skips the direct probe",
      _res is not None and _res[0] is None
      and "original proxy" in str(_res[1]), str(_res))
_res = _probe_once({"ProxyEnable": 0, "ProxyServer": None,
                    "AutoConfigURL":
                    "http://127.0.0.1:8890/tok123.pac"}, [])
check("restore probe: a HookIP pointer still in the key skips the probe",
      _res is not None and _res[0] is None
      and "HookIP" in str(_res[1]), str(_res))


# ---- 4. PROBE VERDICT wording -----------------------------------------
# _apply_restore_probe unpacks defensively: a bare bool (the old broken
# payload) must NOT raise, and verdicts route to the right log levels.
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
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                "AutoConfigURL": None}), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    _probe_verdict((False, "10051 unreachable"), log_fail)
check("probe FAIL -> honest UNVERIFIED WARN naming the network",
      any(lvl == "warn" and "UNVERIFIED" in m and "network" in m
          for (lvl, m) in log_fail.lines), str(log_fail.lines))
log_prox = FakeLog()
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {"ProxyEnable": 1, "ProxyServer": "corp:8080",
                                "AutoConfigURL": None}), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    _probe_verdict((False, "403 blocked"), log_prox)
check("probe FAIL with a restored proxy -> no captive-portal false alarm",
      not any(lvl == "warn" and "UNVERIFIED" in m
              for (lvl, m) in log_prox.lines)
      and any("restored proxy" in m for (lvl, m) in log_prox.lines),
      str(log_prox.lines))
# A restored PAC has the same meaning: the restored settings are the
# user's originals, never a captive portal.
log_pac = FakeLog()
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                "AutoConfigURL": "http://wpad/corp.pac"}), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    _probe_verdict((False, "403 blocked"), log_pac)
check("probe FAIL with a restored PAC -> no captive-portal false alarm",
      not any(lvl == "warn" and "UNVERIFIED" in m
              for (lvl, m) in log_pac.lines)
      and any("restored PAC" in m for (lvl, m) in log_pac.lines),
      str(log_pac.lines))
# A HookIP pointer left in the key is a failed restore, not a portal.
log_hip = FakeLog()
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {"ProxyEnable": 1,
                                "ProxyServer": "127.0.0.1:8890",
                                "AutoConfigURL": None}), \
     mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
    _probe_verdict((False, "403 blocked"), log_hip)
check("probe FAIL with a leftover HookIP pointer -> not a captive portal",
      not any(lvl == "warn" and "UNVERIFIED" in m
              for (lvl, m) in log_hip.lines), str(log_hip.lines))
_log_uns = FakeLog()
with mock.patch.object(appmod.winproxy, "read_current",
                       lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                "AutoConfigURL": None}):
    _probe_verdict((False, "x"), _log_uns)
check("probe FAIL with no proxy (test stub) -> still the honest WARN",
      any(lvl == "warn" and "UNVERIFIED" in m
          for (lvl, m) in _log_uns.lines), str(_log_uns.lines))

log_bad = FakeLog()
try:
    _probe_verdict(True, log_bad)      # the old broken payload shape
    check("malformed probe payload never raises (ignored)", True)
except Exception as exc:
    check("malformed probe payload never raises (ignored)", False, str(exc))
check("malformed payload produced no verdict (debug note only)",
      all(lvl == "debug" for (lvl, m) in log_bad.lines), str(log_bad.lines))


print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
print(f"Checks: {len(RESULTS)}")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
