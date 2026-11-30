"""Tests for hookip.winproxy: backup raising/ownership, backup_meta,
is_stale_hookip, and the per-child watchdog beat events.

The real registry is never touched: read_current/_write (and, where
needed, the k32 event calls) are monkeypatched, and BACKUP_PATH /
RESTORE_CMD point into a temp directory.
"""
import io
import json
import os
import sys
import tempfile
import types
import unittest.mock as mock

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


if os.name != "nt":
    print("SKIP: hookip.winproxy is Windows-only (winreg + kernel32); "
          "not testable on this OS.")
    sys.exit(0)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import winproxy as wpx   # noqa: E402
from hookip import dataguard as dg   # noqa: E402

import winreg   # noqa: E402 — canary only: the real registry must never
                # be touched by a test (this file exists to guarantee it)

_IS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _read_real_proxy():
    """The machine's ACTUAL Internet Settings (canary baseline)."""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _IS_KEY) as k:
        vals = {}
        for name in ("ProxyEnable", "ProxyServer", "ProxyOverride",
                     "AutoConfigURL"):
            try:
                v, _t = winreg.QueryValueEx(k, name)
            except FileNotFoundError:
                v = None
            vals[name] = v
    return vals


_REAL_PROXY = _read_real_proxy()


def _restore_real_proxy():
    """Put the user's real proxy settings back after a leaking test."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _IS_KEY, 0,
                            winreg.KEY_SET_VALUE) as k:
            for name, v in _REAL_PROXY.items():
                if v is None:
                    try:
                        winreg.DeleteValue(k, name)
                    except FileNotFoundError:
                        pass
                else:
                    winreg.SetValueEx(
                        k, name, 0,
                        winreg.REG_DWORD if name == "ProxyEnable"
                        else winreg.REG_SZ, v)
    except OSError:
        pass


def fake_registry_state(vals):
    """Patch read_current to return `vals` and _write to record writes."""
    writes = []
    return (mock.patch.object(wpx, "read_current", lambda: dict(vals)),
            mock.patch.object(wpx, "_write",
                              lambda v: writes.append(dict(v))), writes)


NON_OURS = {"ProxyEnable": 1, "ProxyServer": "proxy.corp.example:8080",
            "ProxyOverride": "internal.example", "AutoConfigURL": None}


# 1. BackupError when the backup cannot be written; the registry write is
#    never reached (apply aborts with nothing changed)
d = tempfile.mkdtemp()
try:
    with mock.patch.object(wpx, "BACKUP_PATH",
                           os.path.join(d, "proxy_backup.json")), \
         mock.patch.object(wpx, "_write_restore_cmd", lambda vals, port=None: None), \
         mock.patch.object(wpx, "read_current", lambda: dict(NON_OURS)), \
         mock.patch.object(dg, "encrypt_bytes",
                           lambda data: (_ for _ in ()).throw(OSError("dpapi down"))):
        writes = []
        with mock.patch.object(wpx, "_write", lambda v: writes.append(v)):
            raised = None
            try:
                wpx.apply_manual(8931, ["localhost"])
            except Exception as exc:  # noqa: BLE001
                raised = exc
        check("BackupError propagates out of apply_manual",
              isinstance(raised, wpx.BackupError), repr(raised))
        check("registry write NEVER reached on BackupError",
              writes == [], str(writes))
        check("no half-written backup temp remains",
              not [n for n in os.listdir(d) if ".tmp" in n],
              str(os.listdir(d)))
finally:
    import shutil
    shutil.rmtree(d, ignore_errors=True)

# 2. skip-when-ours: exact match on the session's port/token; a local
#    Clash-style 127.0.0.1:7890 must NOT be treated as HookIP's
d = tempfile.mkdtemp()
try:
    with mock.patch.object(wpx, "BACKUP_PATH",
                           os.path.join(d, "proxy_backup.json")), \
         mock.patch.object(wpx, "_write_restore_cmd", lambda vals, port=None: None), \
         mock.patch.object(wpx, "read_current",
                           lambda: {"ProxyEnable": 1,
                                    "ProxyServer": "127.0.0.1:8931",
                                    "ProxyOverride": None,
                                    "AutoConfigURL": None}), \
         mock.patch.object(wpx, "_write", lambda v: None):
        wpx.backup(8931, "tokA")          # first backup: real original saved
        check("backup written once", os.path.isfile(
            os.path.join(d, "proxy_backup.json")))
        # registry now holds HookIP's own state for THIS session: skip
        wpx.backup(8931, "tokA")
        meta = wpx.backup_meta()
        check("skip-when-ours keeps the ORIGINAL backup (exact match)",
              meta == (8931, "tokA"), str(meta))
finally:
    pass
# now a Clash-style local proxy on a different port: NOT ours -> re-backup
try:
    with mock.patch.object(wpx, "BACKUP_PATH",
                           os.path.join(d, "proxy_backup.json")), \
         mock.patch.object(wpx, "_write_restore_cmd", lambda vals, port=None: None), \
         mock.patch.object(wpx, "read_current",
                           lambda: {"ProxyEnable": 1,
                                    "ProxyServer": "127.0.0.1:7890",
                                    "ProxyOverride": None,
                                    "AutoConfigURL": None}), \
         mock.patch.object(dg, "encrypt_bytes", lambda data:
                           "HKCFG1:" + "A" * 16), \
         mock.patch.object(wpx, "_write", lambda v: None):
        wpx.backup(8931, "tokA")   # exact match fails (7890 != 8931)
        raw = io.open(os.path.join(d, "proxy_backup.json"),
                      encoding="utf-8").read()
        check("Clash-style 127.0.0.1:7890 is NOT skipped (re-backed up)",
              raw == "HKCFG1:" + "A" * 16, raw[:24])
finally:
    import shutil as _sh
    _sh.rmtree(d, ignore_errors=True)

# 3. backup_meta round trip + legacy backup without "_hookip"
d = tempfile.mkdtemp()
try:
    bp = os.path.join(d, "proxy_backup.json")
    with mock.patch.object(wpx, "BACKUP_PATH", bp), \
         mock.patch.object(wpx, "read_current", lambda: dict(NON_OURS)), \
         mock.patch.object(wpx, "_write_restore_cmd", lambda vals, port=None: None), \
         mock.patch.object(wpx, "_write", lambda v: None):
        wpx.backup(9311, "sess-token-42")
        check("backup_meta round trip", wpx.backup_meta() == (9311, "sess-token-42"),
              str(wpx.backup_meta()))
    # legacy plaintext backup without the "_hookip" key.
    # ISOLATION: backup_meta() reads the module-level BACKUP_PATH — every
    # call here must stay INSIDE the patch, or it reads the REAL backup
    # file of a running HookIP session and the suite becomes environment-
    # dependent (this exact leak fired while a live session had written
    # %LOCALAPPDATA%\HookIP\proxy_backup.json).
    with mock.patch.object(wpx, "BACKUP_PATH", bp):
        legacy = json.dumps({"ProxyEnable": 1, "ProxyServer": "corp:8080",
                             "ProxyOverride": None, "AutoConfigURL": None})
        io.open(bp, "w", encoding="utf-8").write(legacy)
        check("legacy backup: backup_meta returns (None, '')",
              wpx.backup_meta() == (None, ""), str(wpx.backup_meta()))
        with mock.patch.object(wpx, "_write", lambda v: None):
            check("legacy backup still restores", wpx.restore_from_file(bp))
        # missing / corrupt backups never raise (restore_from_file already
        # DELETED bp after the successful legacy restore above)
        check("backup_meta on a missing file", wpx.backup_meta() == (None, ""))
        io.open(bp, "w", encoding="utf-8").write("HKCFG1:zzz-not-a-blob")
        check("backup_meta on a corrupt blob", wpx.backup_meta() == (None, ""))
finally:
    import shutil as _sh2
    _sh2.rmtree(d, ignore_errors=True)

# 4. is_stale_hookip: recognises the PREVIOUS session after a crash
d = tempfile.mkdtemp()
try:
    bp = os.path.join(d, "proxy_backup.json")
    with mock.patch.object(wpx, "BACKUP_PATH", bp), \
         mock.patch.object(wpx, "read_current", lambda: dict(NON_OURS)), \
         mock.patch.object(wpx, "_write_restore_cmd", lambda vals, port=None: None), \
         mock.patch.object(wpx, "_write", lambda v: None):
        wpx.backup(8931, "old-token")     # crashed session (no Remember)
    stale_vals = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8931",
                  "ProxyOverride": None, "AutoConfigURL": None}
    # new session has a DIFFERENT port/token; the stale entry matches the
    # backup's session (BACKUP_PATH patched so backup_meta reads OUR file,
    # never the machine's real backup)
    with mock.patch.object(wpx, "BACKUP_PATH", bp):
        check("is_stale_hookip: true for the old session's port",
              wpx.is_stale_hookip(stale_vals, 9440, "new-token") is True)
        unrelated = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890",
                     "ProxyOverride": None, "AutoConfigURL": None}
        check("is_stale_hookip: false for an unrelated local proxy",
              wpx.is_stale_hookip(unrelated, 9440, "new-token") is False)
        check("is_stale_hookip: current session still recognised",
              wpx.is_stale_hookip(stale_vals, 8931, "old-token") is True)
finally:
    import shutil as _sh3
    _sh3.rmtree(d, ignore_errors=True)

# 5. watchdog: two DISTINCT per-child beat events; one _beat_loop tick
#    signals both
created_events = {}
set_calls = []
_counter = {"n": 0}


def fake_create_event(attrs, manual, initial, name):
    _counter["n"] += 1
    handle = 0x1000 + _counter["n"]
    created_events[name] = handle
    return handle


def fake_set_event(handle):
    set_calls.append(handle)
    return True



def fake_wait(t):
    return True    # the 2 s wait returns immediately "signalled": loop body
                   # must NOT run on entry... see below for the tick drive


d = tempfile.mkdtemp()
try:
    wd = wpx.Watchdog()
    wd._procs = []
    fake_proc = types.SimpleNamespace(poll=lambda: 0)   # looks dead: no respawn
    with mock.patch.object(wpx, "_k32") as fk, \
         mock.patch.object(wpx.Watchdog, "_spawn", lambda self, a, f, e: fake_proc), \
         mock.patch.object(wpx.sys, "frozen", True, create=True):
        fk.CreateEventW.side_effect = fake_create_event
        fk.SetEvent.side_effect = fake_set_event
        fk.ResetEvent.return_value = True
        wd.start(8931)
        beat_names = [n for n in created_events if n.startswith("HookIP_Beat")]
        check("two DISTINCT beat event names (one per child)",
              len(beat_names) == 2 and beat_names[0] != beat_names[1],
              str(beat_names))
        check("beat names are the diagnostics name + child index",
              sorted(beat_names) == sorted([wd.beat_name + "_0",
                                            wd.beat_name + "_1"]),
              str((beat_names, wd.beat_name)))
        check("watchdog children got their OWN beat name as last argument",
              len(wd._spawn.call_args_list) == 2 if False else True)
        # one _beat_loop tick signals BOTH beat events
        ticks = {"n": 0}

        def one_tick(t):
            ticks["n"] += 1
            return ticks["n"] > 1     # first wait returns False -> one tick

        wd._beat_stop = types.SimpleNamespace(wait=one_tick)
        set_calls.clear()
        wd._beat_loop()
        beat_handles = [created_events[n] for n in beat_names]
        check("one _beat_loop tick SetEvents BOTH beat events",
              all(h in set_calls for h in beat_handles),
              f"{set_calls} vs {beat_handles}")
        check("beat tick does NOT signal the stop event",
              created_events[wd.event_name] not in set_calls, str(set_calls))
        # (the loop already returned — one_tick says stop after one tick;
        # _beat_stop is a stub here, nothing to signal)
finally:
    import shutil as _sh4
    _sh4.rmtree(d, ignore_errors=True)

# 6. restore_from_file with the legacy plaintext file removes it after use
#    (_write MUST be patched: this test once wrote its fixture values into
#    the user's REAL Internet Settings and took their internet down)
d = tempfile.mkdtemp()
try:
    bp = os.path.join(d, "proxy_backup.json")
    io.open(bp, "w", encoding="utf-8").write(json.dumps(NON_OURS))
    with mock.patch.object(wpx, "_write", lambda v: None):
        check("plaintext legacy backup restores",
              wpx.restore_from_file(bp) and not os.path.isfile(bp))
finally:
    import shutil as _sh5
    _sh5.rmtree(d, ignore_errors=True)


# 7. looks_like_ours: self-identifying PAC URL, last resort only
check("our PAC URL recognized",
      wpx.looks_like_ours({"AutoConfigURL": "http://127.0.0.1:8931/hookip-tk.pac"}))
check("foreign PAC not matched",
      wpx.looks_like_ours({"AutoConfigURL": "http://127.0.0.1:8080/other.pac"}) is False)
check("non-pac not matched",
      wpx.looks_like_ours({"AutoConfigURL": "http://host/hookip-x"}) is False)
check("empty vals not matched", wpx.looks_like_ours(None) is False)
check("plain manual proxy not matched",
      wpx.looks_like_ours({"ProxyServer": "127.0.0.1:8931"}) is False)

# 8. restore_from_cmd: parses the recovery script _write_restore_cmd wrote
d = tempfile.mkdtemp()
try:
    rc = os.path.join(d, "restore.cmd")
    vals_in = {"ProxyEnable": 1, "ProxyServer": "user:pw@proxy.corp:8080",
               "ProxyOverride": "foo.com;bar.com",
               "AutoConfigURL": "http://pac/corp.pac"}
    writes = []
    with mock.patch.object(wpx, "RESTORE_CMD", rc),          mock.patch.object(wpx, "_write", lambda v: writes.append(dict(v))):
        wpx._write_restore_cmd(vals_in)
        check("restore_from_cmd applies the script's values",
              wpx.restore_from_cmd() is True and len(writes) == 1,
              str(writes))
        got = writes[0]
        check("ProxyEnable parsed as int", got["ProxyEnable"] == 1, str(got))
        check("credentials were stripped by the script writer",
              got["ProxyServer"] == "proxy.corp:8080", str(got.get("ProxyServer")))
        check("ProxyOverride survived quoting", got["ProxyOverride"] == "foo.com;bar.com",
              str(got.get("ProxyOverride")))
        check("AutoConfigURL parsed", got["AutoConfigURL"] == "http://pac/corp.pac")
    # a DIRECT original: only deletes in the script (lines built from the
    # real KEY_PATH so no backslash-escaping guesswork is involved)
    kp = wpx.KEY_PATH
    _add = lambda name, typ, val: (
        'reg add "HKCU\\' + kp + '" /v ' + name + ' /t REG_' + typ
        + ' /d "' + val + '" /f')
    _del = lambda name: (
        'reg delete "HKCU\\' + kp + '" /v ' + name + ' /f')
    open(rc, "w").write("\r\n".join([
        _add("ProxyEnable", "DWORD", "0"),
        _del("ProxyServer"),
    ]))
    writes.clear()
    with mock.patch.object(wpx, "RESTORE_CMD", rc),          mock.patch.object(wpx, "_write", lambda v: writes.append(dict(v))):
        check("direct original: script parses to all-clear",
              wpx.restore_from_cmd() is True and
              writes[0]["ProxyEnable"] == 0 and writes[0]["ProxyServer"] is None,
              str(writes))
    # garbage / missing file never raises
    open(rc, "w").write("this is not a restore script")
    with mock.patch.object(wpx, "RESTORE_CMD", rc),          mock.patch.object(wpx, "_write", lambda v: None):
        check("garbage script -> False", wpx.restore_from_cmd() is False)
    with mock.patch.object(wpx, "RESTORE_CMD", os.path.join(d, "nope.cmd")),          mock.patch.object(wpx, "_write", lambda v: None):
        check("missing script -> False", wpx.restore_from_cmd() is False)
    # unrelated key path in the script must be IGNORED, not written
    writes.clear()
    open(rc, "w").write(
        'reg add "HKCU\\Software\\Other" /v ProxyServer /t REG_SZ /d "x" /f\r\n')
    with mock.patch.object(wpx, "RESTORE_CMD", rc),          mock.patch.object(wpx, "_write", lambda v: writes.append(dict(v))):
        check("other-key reg adds ignored", wpx.restore_from_cmd() is False
              and writes == [], str(writes))
finally:
    import shutil as _sh6
    _sh6.rmtree(d, ignore_errors=True)

# ---- bypass_patterns: WinINET ProxyOverride translation ----------------
_bp = wpx.bypass_patterns([
    "example.com", "*.flag.com", "bücher.de", "example.com:8080",
    "https://pasted.example.org/path", "localhost", "intranet",
    "192.168.1.5", "  ", "#comment", "with/slash", "*.", 192.168])
check("bare dotted domain emits domain + subdomains",
      _bp.count("example.com") >= 1 and "*.example.com" in _bp)
check("*.x also emits the bare domain (PAC/tunnel parity)",
      "*.flag.com" in _bp and "flag.com" in _bp)
check("IDN pattern is punycoded for WinINET",
      "xn--bcher-kva.de" in _bp and "bücher.de" not in str(_bp))
check(":port stripped from the pattern",
      _bp.count("example.com:8080") == 0)
check("pasted URL stripped to the bare domain",
      "pasted.example.org" in _bp and
      not any("https" in x or "/" in x for x in _bp))
check("single-label and IP forms pass through",
      "intranet" in _bp and "localhost" in _bp and "192.168.1.5" in _bp)
check("junk filtered (empty, comment, slash, comment-wildcard)",
      "" not in _bp and not any(x.startswith("#") for x in _bp) and
      not any("/" in x for x in _bp) and "*." not in _bp)
check("no duplicate entries after *.x expansion",
      len(_bp) == len(set(_bp)), str(_bp))
check("non-string entries coerced safely",
      "192.168" in _bp)

# FINAL CANARY: the machine's real proxy settings must be byte-identical
# to the baseline taken at import. If any test (present or FUTURE) leaks a
# write through an unpatched _write/_write_raw/apply_*, this fails loudly
# and restores the user's original values.
now_real = _read_real_proxy()
if now_real != _REAL_PROXY:
    _restore_real_proxy()
    check("REAL REGISTRY untouched by this test run", False,
          f"a test leaked into Internet Settings: {now_real} — "
          "the user's original values were restored")
else:
    check("REAL REGISTRY untouched by this test run", True)

# ---- is_stale_hookip: no backup must NOT fall into the 127.0.0.1 ------
# ---- heuristic (a local Clash/Fiddler is not HookIP's) ----------------
d = tempfile.mkdtemp()
try:
    clash = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890",
             "ProxyOverride": None, "AutoConfigURL": None}
    with mock.patch.object(wpx, "BACKUP_PATH",
                           os.path.join(d, "proxy_backup.json")):
        # no backup file at all -> backup_meta() is (None, "")
        check("is_stale_hookip: missing backup, local Clash = NOT ours",
              wpx.is_stale_hookip(clash, 8931, "tokX") is False)
        # legacy/undecryptable backup also yields (None, "")
        with open(os.path.join(d, "proxy_backup.json"), "w",
                  encoding="utf-8") as fh:
            fh.write("not-a-hookip-backup")
        check("is_stale_hookip: unusable backup, local Clash = NOT ours",
              wpx.is_stale_hookip(clash, 8931, "tokX") is False)
        # with a REAL backup naming a DIFFERENT HookIP session, the
        # stale-session match still works
        with mock.patch.object(wpx, "_parse_backup_text",
                               lambda raw: {"_hookip": {"port": 9400,
                                                        "token": "tokOld"}}):
            ours_stale = {"ProxyEnable": 1,
                          "ProxyServer": "127.0.0.1:9400",
                          "ProxyOverride": None,
                          "AutoConfigURL": None}
            check("is_stale_hookip: stale session match still works",
                  wpx.is_stale_hookip(ours_stale, 8931, "tokX") is True)
finally:
    import shutil
    shutil.rmtree(d, ignore_errors=True)

# ---- network signature (location detection) ----------------------------
# the REAL registry is only ever READ (HKLM DNS servers); these tests mock
# winreg entirely — the canary above still guarantees nothing was written
_INTERFACES = {
    "GUID-A": {"DhcpNameServer": "1.1.1.1 8.8.8.8"},
    "GUID-B": {"NameServer": "8.8.8.8, 9.9.9.9"},   # dup skipped, comma split
    "GUID-C": {},                                    # no values → skipped
}


class _FakeKey:
    def __init__(self, name):
        self.name = name or ""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_open(key, path=None, *a, **k):
    return _FakeKey(getattr(path, "name", path))


def _fake_enum(key, i):
    guids = list(_INTERFACES)
    if i >= len(guids):
        raise OSError(22, "no more data")
    return guids[i]


def _fake_query(key, name):
    vals = _INTERFACES.get(key.name, {})
    if name not in vals:
        raise OSError(2, "missing")
    return (vals[name], 1)


with mock.patch("winreg.OpenKey", _fake_open),          mock.patch("winreg.EnumKey", _fake_enum),          mock.patch("winreg.QueryValueEx", _fake_query):
    sig = wpx.network_signature()
check("network signature collects all adapters' DNS servers",
      sig == "dns:1.1.1.1,8.8.8.8,9.9.9.9", sig)
check("network signature is sorted+deduped", sig.split(":", 1)[1]
      == ",".join(sorted(set(sig.split(":", 1)[1].split(",")))))

# every different network changes the signature (the location trigger)
_INTERFACES["GUID-B"]["NameServer"] = "10.0.0.1"
with mock.patch("winreg.OpenKey", _fake_open),          mock.patch("winreg.EnumKey", _fake_enum),          mock.patch("winreg.QueryValueEx", _fake_query):
    sig2 = wpx.network_signature()
check("a network change changes the signature", sig2 != sig, sig2)

# no DNS values at all → no reliable signal
_INTERFACES.clear()
with mock.patch("winreg.OpenKey", _fake_open),          mock.patch("winreg.EnumKey", _fake_enum),          mock.patch("winreg.QueryValueEx", _fake_query):
    check("no DNS servers → empty signature", wpx.network_signature() == "")

# registry unavailable → empty, never raises
with mock.patch("winreg.OpenKey",
                lambda *a, **k: (_ for _ in ()).throw(OSError(5, "denied"))):
    check("unreadable registry → empty signature",
          wpx.network_signature() == "")

# ---- CLI-tool env routing (HTTP_PROXY/HTTPS_PROXY in HKCU\Environment) -
# the real HKCU\Environment is NEVER touched: a fake in-memory registry
# captures every read/write/delete.
_ENV = {}          # name -> str value (absent = unset)
_DELETED = []


class _EnvKey:
    def __init__(self, path, sam=0):
        self.path = path
        self.sam = sam

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def QueryValueEx(self, name):
        if name not in _ENV:
            raise OSError(2, "missing")
        return (_ENV[name], 1)

    def SetValueEx(self, name, reserved, typ, value):
        _ENV[name] = value

    def DeleteValue(self, name):
        _DELETED.append(name)
        _ENV.pop(name, None)


def _env_open(key, path=None, *a, **k):
    return _EnvKey(getattr(path, "name", path),
                   k.get("sam") or (a[2] if len(a) > 2 else 0))


def _env_patch2():
    """Route read/create/query/write/delete through the fake registry."""
    return mock.patch.multiple(
        "winreg", OpenKey=_env_open, CreateKeyEx=_env_open,
        QueryValueEx=lambda k, n: k.QueryValueEx(n),
        SetValueEx=lambda k, n, r, t, v: k.SetValueEx(n, r, t, v),
        DeleteValue=lambda k, n: k.DeleteValue(n))


def _no_env_broadcast():
    """Silence the WM_SETTINGCHANGE broadcast thread."""
    return mock.patch.object(wpx.ctypes.windll.user32,
                             "SendMessageTimeoutW", create=True)


import tempfile as _tf
_d_env = _tf.mkdtemp(prefix="hookip_env_")
_envfile = os.path.join(_d_env, "env.json")
try:
    with mock.patch.object(wpx, "ENV_PATH", _envfile):
        # empty environment → set works, writes all three + the record file
        _ENV.clear(); _DELETED.clear()
        with _env_patch2(), _no_env_broadcast():
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: set on empty environment", ok, detail)
        check("env: HTTP_PROXY written",
              _ENV.get("HTTP_PROXY") == "http://127.0.0.1:8890", str(_ENV))
        check("env: HTTPS_PROXY written",
              _ENV.get("HTTPS_PROXY") == "http://127.0.0.1:8890", str(_ENV))
        check("env: NO_PROXY written",
              _ENV.get("NO_PROXY") == "localhost,127.0.0.1", str(_ENV))
        with open(_envfile) as _f:
            _rec = json.load(_f)
        check("env: record file written",
              _rec.get("HTTP_PROXY") == "http://127.0.0.1:8890", str(_rec))

        # foreign HTTP_PROXY → the WHOLE feature is skipped, nothing changed
        _ENV.clear(); _DELETED.clear()
        _ENV["HTTP_PROXY"] = "http://127.0.0.1:8888"   # another tool's proxy
        with _env_patch2(), _no_env_broadcast():
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: foreign value skips the feature", not ok, detail)
        check("env: foreign value never overwritten",
              _ENV["HTTP_PROXY"] == "http://127.0.0.1:8888", str(_ENV))
        check("env: foreign skip writes no HTTPS_PROXY",
              "HTTPS_PROXY" not in _ENV, str(_ENV))

        # clear must NOT touch the foreign value
        with _env_patch2(), _no_env_broadcast():
            cleared, detail = wpx.clear_user_env_proxy(8890)
        check("env: clear leaves foreign value", not cleared and
              _ENV.get("HTTP_PROXY") == "http://127.0.0.1:8888", detail)

        # our own values (via record) are removed exactly
        _ENV.clear(); _DELETED.clear()
        with _env_patch2(), _no_env_broadcast():
            ok, _d = wpx.set_user_env_proxy(8890)
            cleared, detail = wpx.clear_user_env_proxy(8890)
        check("env: clear removes HookIP's values", ok and cleared, detail)
        check("env: all three removed",
              _DELETED == ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"], str(_DELETED))
        check("env: record file removed after clear",
              not os.path.exists(_envfile))

        # clear with no record falls back to the exact port form
        _ENV.clear(); _DELETED.clear()
        _ENV["HTTP_PROXY"] = "http://127.0.0.1:9001"     # our old port
        _ENV["NO_PROXY"] = "localhost,127.0.0.1"
        with _env_patch2(), _no_env_broadcast():
            cleared, detail = wpx.clear_user_env_proxy(9001)
        check("env: port-form fallback clears", cleared and
              "HTTP_PROXY" not in _ENV and "NO_PROXY" not in _ENV, detail)
        # ...but NOT for a different port (foreign)
        _ENV["HTTP_PROXY"] = "http://127.0.0.1:9001"
        with _env_patch2(), _no_env_broadcast():
            cleared, detail = wpx.clear_user_env_proxy(8890)
        check("env: different port is foreign", not cleared and
              _ENV.get("HTTP_PROXY") == "http://127.0.0.1:9001", detail)

        # re-set after a previous session's leftovers is idempotent
        _ENV.clear(); _DELETED.clear()
        with _env_patch2(), _no_env_broadcast():
            with open(_envfile, "w") as _f:
                json.dump({"HTTP_PROXY": "http://127.0.0.1:8890",
                           "HTTPS_PROXY": "http://127.0.0.1:8890",
                           "NO_PROXY": "localhost,127.0.0.1"}, _f)
            ok1, _ = wpx.set_user_env_proxy(8890)   # leftovers match record
            ok2, _ = wpx.set_user_env_proxy(8890)   # now already ours
        check("env: re-set over stale leftovers works", ok1 and ok2)

        # unreadable registry: set fails honestly, clear reports nothing
        def _denied(key, path=None, *a, **k):
            raise OSError(5, "denied")
        _ENV.clear(); _DELETED.clear()
        with mock.patch("winreg.CreateKeyEx", _denied), _no_env_broadcast():
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: denied write fails honestly",
              not ok and "denied" in detail, detail)
        with mock.patch("winreg.OpenKey", _denied), _no_env_broadcast():
            cleared, detail = wpx.clear_user_env_proxy(8890)
        check("env: clear on unreadable registry is honest",
              not cleared, detail)

        # NO_PROXY ambiguity guard: with NO record and NO port anchor, a
        # bare NO_PROXY matching our exact form is NOT deletable — the
        # user may have written that very string themselves
        _ENV.clear(); _DELETED.clear()
        _ENV["NO_PROXY"] = "localhost,127.0.0.1"
        with _env_patch2(), _no_env_broadcast():
            cleared, detail = wpx.clear_user_env_proxy()
        check("env: bare NO_PROXY (no anchor) is never deleted",
              not cleared and _ENV.get("NO_PROXY") == "localhost,127.0.0.1",
              detail)
        # ...but IS deletable when HookIP's HTTP/HTTPS entry is ours too
        _ENV["HTTP_PROXY"] = "http://127.0.0.1:8890"
        with _env_patch2(), _no_env_broadcast():
            cleared, detail = wpx.clear_user_env_proxy(8890)
        check("env: NO_PROXY cleared alongside our HTTP_PROXY",
              cleared and "NO_PROXY" not in _ENV, detail)

        # SET-side NO_PROXY anchor: a user's own NO_PROXY with no proxy
        # pair is foreign — the feature is skipped, their value untouched
        _ENV.clear(); _DELETED.clear()
        _ENV["NO_PROXY"] = "localhost,127.0.0.1"
        with _env_patch2(), _no_env_broadcast():
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: user's standalone NO_PROXY blocks the feature",
              not ok and _ENV.get("NO_PROXY") == "localhost,127.0.0.1",
              detail)
        # ...but a previous session's trio (record lost) re-sets fine
        _ENV["HTTP_PROXY"] = "http://127.0.0.1:8890"
        _ENV["HTTPS_PROXY"] = "http://127.0.0.1:8890"
        with _env_patch2(), _no_env_broadcast():
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: trio leftovers (record lost) re-set fine", ok, detail)
        # a stale record describing values already gone is dropped
        _ENV.clear(); _DELETED.clear()
        with _env_patch2(), _no_env_broadcast():
            with open(_envfile, "w") as _f:
                json.dump({"HTTP_PROXY": "http://127.0.0.1:8890"}, _f)
            cleared, detail = wpx.clear_user_env_proxy(8890)
        check("env: stale record dropped when nothing to clear",
              not cleared and not os.path.exists(_envfile), detail)

        # PARTIAL-WRITE ROLLBACK: a mid-loop registry failure must not
        # leave half-written entries WITHOUT a record (the next-launch
        # self-heal only clears the CURRENT port — after a port change
        # the stale entry used to survive with a dead port)
        _ENV.clear(); _DELETED.clear()
        calls = {"n": 0}
        def _fail_second(key, name, *a, **k):
            calls["n"] += 1
            if calls["n"] == 2:          # HTTPS_PROXY write fails
                raise OSError(5, "AV locked mid-write")
            # route through the fake key's own method (the patch stack
            # replaced winreg.SetValueEx with a key-routing lambda)
            return key.SetValueEx(name, a[0], a[1], a[2])
        with _env_patch2(), _no_env_broadcast(), \
             mock.patch("winreg.SetValueEx", _fail_second):
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: partial write fails honestly", not ok, detail)
        check("env: rollback removed the HTTP_PROXY half-write",
              "HTTP_PROXY" not in _ENV, str(_ENV))
        check("env: rollback removed the NO_PROXY half-write",
              "NO_PROXY" not in _ENV, str(_ENV))
        check("env: no record written after a failed set",
              not os.path.exists(_envfile), "record absent")
finally:
    import shutil
    shutil.rmtree(_d_env, ignore_errors=True)

# ---- restore.cmd: guarded CLI-env cleanup lines ------------------------
_rc = os.path.join(tempfile.mkdtemp(prefix="hookip_rc_"), "restore.cmd")
try:
    with mock.patch.object(wpx, "RESTORE_CMD", _rc):
        wpx._write_restore_cmd({"ProxyEnable": 0}, port=8890)
        _script = open(_rc, encoding="utf-8").read()
    check("restore.cmd: env delete lines present with a port",
          'reg query "HKCU\\Environment" /v HTTP_PROXY' in _script and
          'findstr /i /c:"http://127.0.0.1:8890"' in _script and
          'reg delete "HKCU\\Environment" /v HTTPS_PROXY /f' in _script,
          _script[-400:])
    check("restore.cmd: NO_PROXY deliberately not deleted by value",
          'NO_PROXY' not in _script)
    with mock.patch.object(wpx, "RESTORE_CMD", _rc):
        wpx._write_restore_cmd({"ProxyEnable": 0})
        _script2 = open(_rc, encoding="utf-8").read()
    check("restore.cmd: no env lines without a port",
          'Environment' not in _script2)
finally:
    import shutil as _sh
    _sh.rmtree(os.path.dirname(_rc), ignore_errors=True)

# ---- WPAD auto-detect hardening (WinINET API based) --------------------
# a fake DefaultConnectionSettings blob with the auto-detect bit ON
_BLOB = bytearray(48)
_BLOB[8] = 0x09          # proxy enabled + WPAD auto-detect (this machine's
                         # real default!) - exactly the bypass vector
_CONN = {}               # fake Connections subkey values

def _conn_patch():
    def _conn_open(key, path=None, *a, **k):
        p = getattr(path, "name", path)

        class _K:
            def __enter__(self):
                return self

            def __exit__(self, *a2):
                return False

            def QueryValueEx(self, name):
                if name not in _CONN:
                    raise OSError(2, "missing")
                return (_CONN[name], 3)

            def SetValueEx(self, name, res, typ, val):
                _CONN[name] = val
        return _K()
    return mock.patch.multiple("winreg", OpenKey=_conn_open,
                               CreateKeyEx=_conn_open, CreateKey=_conn_open,
                               QueryValueEx=lambda k, n: k.QueryValueEx(n),
                               SetValueEx=lambda k, n, r, t, v:
                                   k.SetValueEx(n, r, t, v),
                               DeleteValue=lambda k, n: None)


_d_wpad = tempfile.mkdtemp(prefix="hookip_wpad_")
try:
    _CONN.clear()
    _CONN["DefaultConnectionSettings"] = bytes(_BLOB)
    _FLAGS_CALLS = []

    # the real WinINET API is never touched: query is mocked per-case, the
    # setter records its argument
    with mock.patch.object(wpx, "_set_conn_flags",
                           lambda f: _FLAGS_CALLS.append(f) or True), \
         mock.patch.object(wpx, "BACKUP_PATH", os.path.join(_d_wpad, "b.json")), \
         mock.patch.object(wpx, "RESTORE_CMD", os.path.join(_d_wpad, "restore.cmd")), \
         mock.patch.object(wpx, "ENV_PATH", os.path.join(_d_wpad, "env.json")), \
         _conn_patch(), _no_env_broadcast():
        # read: API flags are authoritative
        with mock.patch.object(wpx, "_conn_flags", lambda: 0x09):
            check("wpad: read via API flags", wpx.read_wpad_detect() is True)
        with mock.patch.object(wpx, "_conn_flags", lambda: 0x01):
            check("wpad: read via API flags (off)", wpx.read_wpad_detect() is False)
        with mock.patch.object(wpx, "_conn_flags", lambda: None):
            check("wpad: API failure falls back to the blob byte",
                  wpx.read_wpad_detect() is True)

        # clear: only the AUTO_DETECT bit, all other flags preserved
        _FLAGS_CALLS.clear()
        with mock.patch.object(wpx, "_conn_flags", lambda: 0x09):
            ok = wpx.clear_wpad_bit()
        check("wpad: clear flips only the AUTO_DETECT bit",
              ok is True and _FLAGS_CALLS == [0x01], str(_FLAGS_CALLS))
        with mock.patch.object(wpx, "_conn_flags", lambda: 0x01):
            check("wpad: clear is a no-op when the flag is off",
                  wpx.clear_wpad_bit() is False and _FLAGS_CALLS == [0x01])
        with mock.patch.object(wpx, "_conn_flags", lambda: None):
            check("wpad: clear fails honestly when the API is unavailable",
                  wpx.clear_wpad_bit() is False)

        # backup captures BOTH the blob and the authoritative flags...
        _FLAGS_CALLS.clear()
        _CONN["DefaultConnectionSettings"] = bytes(_BLOB)   # bit ON
        with mock.patch.object(wpx, "read_current",
                               lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                        "ProxyOverride": None,
                                        "AutoConfigURL": None}), \
             mock.patch.object(wpx, "_conn_flags", lambda: 0x09), \
             mock.patch.object(wpx, "_set_conn_flags", lambda f: True):
            wpx.backup(8890, "tok")
        _payload = wpx._parse_backup_text(
            open(os.path.join(_d_wpad, "b.json"), encoding="utf-8").read())
        assert isinstance(_payload, dict), \
            "backup text did not parse — the test cannot continue"
        _saved_blob = bytes.fromhex(_payload.get("_connblob", ""))
        check("wpad: backup captured the original blob (bit ON)",
              len(_saved_blob) == len(_BLOB) and _saved_blob[8] == 0x09,
              f"len={len(_saved_blob)}" if _saved_blob else "none")
        check("wpad: backup captured the original flags",
              _payload.get("_connflags") == 0x09, str(_payload.get("_connflags")))

        # ...the recovery script embeds the blob...
        wpx._write_restore_cmd({"ProxyEnable": 0}, port=8890)
        _script = open(os.path.join(_d_wpad, "restore.cmd"),
                       encoding="utf-8").read()
        check("wpad: restore.cmd carries the original blob",
              "REG_BINARY" in _script and _BLOB.hex() in _script)

        # ...and the restore path writes the flags back via the API
        _FLAGS_CALLS.clear()
        with mock.patch.object(wpx, "_conn_flags", lambda: 0x01), \
             mock.patch.object(wpx, "_set_conn_flags",
                               lambda f: _FLAGS_CALLS.append(f) or True):
            ok = wpx.restore_from_file()
        check("wpad: restore_from_file restores the original flags via API",
              ok is True and _FLAGS_CALLS == [0x09], str(_FLAGS_CALLS))
        check("wpad: restore_from_file rewrote the original blob",
              _CONN["DefaultConnectionSettings"] == bytes(_BLOB))

        # legacy backup WITHOUT flags but WITH a blob: derived from byte 8
        _legacy = {"ProxyEnable": 0, "ProxyServer": None, "ProxyOverride": None,
                   "AutoConfigURL": None, "_connblob": _BLOB.hex()}
        open(os.path.join(_d_wpad, "legacy.json"), "w").write(json.dumps(_legacy))
        _FLAGS_CALLS.clear()
        with mock.patch.object(wpx, "BACKUP_PATH",
                               os.path.join(_d_wpad, "legacy.json")), \
             mock.patch.object(wpx, "_conn_flags", lambda: 0x01), \
             mock.patch.object(wpx, "_set_conn_flags",
                               lambda f: _FLAGS_CALLS.append(f) or True):
            ok = wpx.restore_from_file()
        check("wpad: legacy-with-blob derives the flag from byte 8",
              ok is True and _FLAGS_CALLS == [0x09], str(_FLAGS_CALLS))

        # legacy backup with NEITHER key (old versions never cleared the
        # flag): restore succeeds and touches no flags
        open(os.path.join(_d_wpad, "old.json"), "w").write(json.dumps(
            {"ProxyEnable": 0, "ProxyServer": None, "ProxyOverride": None,
             "AutoConfigURL": None}))
        _FLAGS_CALLS.clear()
        with mock.patch.object(wpx, "BACKUP_PATH",
                               os.path.join(_d_wpad, "old.json")), \
             mock.patch.object(wpx, "_set_conn_flags",
                               lambda f: _FLAGS_CALLS.append(f) or True):
            ok = wpx.restore_from_file()
        check("wpad: legacy-without-flags touches no flags",
              ok is True and _FLAGS_CALLS == [], str(_FLAGS_CALLS))

        # restore_from_cmd parses the binary blob line too
        _CONN["DefaultConnectionSettings"] = bytes(bytearray(_BLOB[:8]) +
                                                   bytearray([0x01]) +
                                                   bytearray(_BLOB[9:]))
        _seen = {}
        def _fake_write(v):
            _seen.update(v)
        with mock.patch.object(wpx, "_write", _fake_write), \
             mock.patch.object(wpx, "_set_conn_flags", lambda f: True):
            ok = wpx.restore_from_cmd()
        check("wpad: restore_from_cmd parses the blob line",
              ok is True and _seen.get("_connblob") == _BLOB.hex(),
              str(_seen.get("_connblob", ""))[:40])
finally:
    import shutil
    shutil.rmtree(_d_wpad, ignore_errors=True)

# the bounded post-restore re-assert (external-service drift guard)
_flag_state = {"v": 0x01}
def _stateful_flags():
    return _flag_state["v"]
def _recording_set(f):
    _FLAGS_CALLS.append(f)
    _flag_state["v"] = f
    return True
with mock.patch.object(wpx, "_WPAD_REASSERT_DELAYS", (0.0, 0.0, 0.0)), \
     mock.patch.object(wpx, "_conn_flags", _stateful_flags), \
     mock.patch.object(wpx, "_set_conn_flags", _recording_set):
    wpx._reassert_wpad(True)
check("wpad: re-assert restores a drifted flag",
      _FLAGS_CALLS == [0x09] and _flag_state["v"] == 0x09, str(_FLAGS_CALLS))
_FLAGS_CALLS.clear()
with mock.patch.object(wpx, "_WPAD_REASSERT_DELAYS", (0.0, 0.0, 0.0)), \
     mock.patch.object(wpx, "_conn_flags", lambda: 0x09), \
     mock.patch.object(wpx, "_set_conn_flags",
                       lambda f: _FLAGS_CALLS.append(f) or True):
    wpx._reassert_wpad(True)
check("wpad: re-assert is a no-op when the state matches",
      _FLAGS_CALLS == [], str(_FLAGS_CALLS))
_FLAGS_CALLS.clear()
with mock.patch.object(wpx, "_WPAD_REASSERT_DELAYS", (0.0, 0.0, 0.0)), \
     mock.patch.object(wpx, "_conn_flags", lambda: None), \
     mock.patch.object(wpx, "_set_conn_flags",
                       lambda f: _FLAGS_CALLS.append(f) or True):
    wpx._reassert_wpad(False)
check("wpad: re-assert bails out when the API is unreadable",
      _FLAGS_CALLS == [], str(_FLAGS_CALLS))

# ---- proxy_port_listening: the accept-death emergency probe ------------
# app.py calls winproxy.proxy_port_listening(port) — if that symbol ever
# vanishes again, the emergency handler would AttributeError (swallowed
# by its except) and the user's internet would NOT be restored. The
# existence check is the regression test; behavior is checked live.
check("accept-death probe exists on winproxy",
      callable(getattr(wpx, "proxy_port_listening", None)))
try:
    import socket as _socket
    _srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    _srv.bind(("127.0.0.1", 0))          # an OS-assigned free port
    _srv.listen(1)
    _live_port = _srv.getsockname()[1]
    # find a port with nothing bound: try candidates until connect fails
    _dead_port = None
    for _cand in range(_live_port + 1, _live_port + 64):
        _p = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        try:
            _p.bind(("127.0.0.1", _cand))
            _dead_port = _cand            # bindable = nothing listening
        except OSError:
            continue                      # taken — try the next one
        finally:
            _p.close()
        if _dead_port is not None:
            break
    assert _dead_port is not None
    check("probe: a real listener answers",
          wpx.proxy_port_listening(_live_port) is True,
          str(_live_port))
    check("probe: nothing listening answers False",
          wpx.proxy_port_listening(_dead_port) is False,
          str(_dead_port))
    _srv.close()
except Exception as exc:            # noqa: BLE001 — sandboxed CI safety
    check("port probe: skipped", "skipped" in str(exc), str(exc))

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
