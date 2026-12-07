"""Tests for hookip.winproxy: backup raising/ownership, backup_meta,
is_stale_hookip, and the per-child watchdog beat events.

The real registry is never touched: read_current/_write (and, where
needed, the k32 event calls) are monkeypatched, and BACKUP_PATH /
RESTORE_CMD point into a temp directory.
"""
import base64
import ctypes
import io
import json
import os
import sys
import tempfile
import threading
import time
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

# mid-session re-applies (drift repair, restricted flip, one-click
# exclusion) must NEVER re-snapshot the backup: the registry may hold a
# mid-session EXTERNAL state (a policy tool wiped the proxy), and
# overwriting the stored original destroyed the only copy of it — Stop
# then 'restored' the wiped state instead of the user's real config
CORP = {"ProxyEnable": 1, "ProxyServer": "proxy.corp.local:8080",
        "ProxyOverride": "*.corp.local", "AutoConfigURL": None}
d = tempfile.mkdtemp()
try:
    bp = os.path.join(d, "proxy_backup.json")
    with mock.patch.object(wpx, "BACKUP_PATH", bp), \
         mock.patch.object(wpx, "_write_restore_cmd", lambda vals, port=None: None), \
         mock.patch.object(wpx, "read_current", lambda: dict(CORP)), \
         mock.patch.object(wpx, "_write", lambda v: None):
        wpx.backup(8931, "tokA")               # fresh Start: corporate saved
        meta = wpx.backup_meta()
        check("fresh Start snapshots the corporate original",
              meta == (8931, "tokA"), str(meta))
        stored = io.open(bp, encoding="utf-8").read()
        # a policy tool WIPES the proxy mid-session; the drift repair
        # re-applies HookIP (fresh=False)
        with mock.patch.object(wpx, "read_current",
                               lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                        "ProxyOverride": None,
                                        "AutoConfigURL": None}):
            wpx.backup(8931, "tokA", fresh=False)
        check("mid-session wipe does NOT clobber the stored original",
              io.open(bp, encoding="utf-8").read() == stored)
        # a FRESH Start after that wipe legitimately re-snapshots (the
        # wipe IS what the registry holds; nothing better is known)
        with mock.patch.object(wpx, "read_current",
                               lambda: {"ProxyEnable": 0, "ProxyServer": None,
                                        "ProxyOverride": None,
                                        "AutoConfigURL": None}):
            wpx.backup(8931, "tokA")
        check("fresh Start after the wipe re-snapshots (new truth)",
              io.open(bp, encoding="utf-8").read() != stored)
finally:
    import shutil as _sh2
    _sh2.rmtree(d, ignore_errors=True)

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
    # RECORD what _spawn is handed: the beat-name-per-child claim
    # below used to be pinned with a dead `if False else True` (the
    # lambda fake had no call_args_list, so the real assertion could
    # never run - a false positive).
    spawn_args = []
    def _recording_spawn(self, args, flags, env):
        spawn_args.append(list(args))
        return fake_proc
    wd = wpx.Watchdog()
    wd._procs = []
    fake_proc = types.SimpleNamespace(poll=lambda: 0)   # looks dead: no respawn
    with (mock.patch.object(wpx, "_k32") as fk,
          mock.patch.object(wpx.Watchdog, "_spawn", _recording_spawn),
          mock.patch.object(wpx.sys, "frozen", True, create=True)):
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
              len(spawn_args) >= 2
              and [a[-1] for a in spawn_args[:2]] == beat_names
              and beat_names[0] != beat_names[1],
              f"args_tail={[a[-1:] for a in spawn_args[:2]]} "
              f"beats={beat_names}")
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
    # LEGACY script (no v2 marker): a literal %% is REAL user data and must
    # NOT be unescaped, or an older install's bypass/PAC value changes on
    # restoration.
    open(rc, "w", encoding="utf-8").write("\r\n".join([
        '@echo off',
        'reg add "HKCU\\' + wpx.KEY_PATH + '" /v ProxyEnable /t REG_DWORD /d 1 /f',
        'reg add "HKCU\\' + wpx.KEY_PATH + '" /v AutoConfigURL /t REG_SZ /d "http://wpad/a%%b.pac" /f',
    ]))
    writes.clear()
    with mock.patch.object(wpx, "RESTORE_CMD", rc), \
         mock.patch.object(wpx, "_write", lambda v: writes.append(dict(v))):
        check("legacy restore.cmd keeps literal %% unescaped",
              wpx.restore_from_cmd() is True
              and writes[0]["AutoConfigURL"] == "http://wpad/a%%b.pac",
              str(writes))

    # v2 percent escaping must be undone when the Python FALLBACK parses the
    # script (it reads text directly; cmd.exe's %% -> % never ran): a PAC
    # URL with %20 restored as "%%20" before this round-trip fix.
    writes.clear()
    vals_pct = {"ProxyEnable": 1,
                "ProxyServer": "proxy.corp:8080",
                "ProxyOverride": "*.corp.local;10.0.%25.*",
                "AutoConfigURL": "http://wpad/x%20y%%z.pac"}
    with mock.patch.object(wpx, "RESTORE_CMD", rc),          mock.patch.object(wpx, "_write", lambda v: writes.append(dict(v))):
        wpx._write_restore_cmd(vals_pct)
        check("restore_from_cmd round-trips percent-escaped values",
              wpx.restore_from_cmd() is True and len(writes) == 1, str(writes))
        got_pct = writes[0]
        check("ProxyOverride percent-escapes round-trip",
              got_pct["ProxyOverride"] == "*.corp.local;10.0.%25.*",
              str(got_pct.get("ProxyOverride")))
        check("PAC percent-escapes round-trip",
              got_pct["AutoConfigURL"] == "http://wpad/x%20y%%z.pac",
              str(got_pct.get("AutoConfigURL")))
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

# ---- restore.cmd values: quote/CRLF injection is stripped --------------
# A quote or newline in the LIVE registry ProxyServer/ProxyOverride/
# AutoConfigURL used to close the reg.exe /d "..." argument, so the rest
# of the value ran as a NEW command in the crash-recovery script at next
# sign-in. Those characters are never legitimate in a proxy value.
_cv = wpx._cmd_value('a"b' + chr(13) + chr(10) + 'calc.exe')
check("restore.cmd: quote and CRLF stripped from values", _cv == "abcalc.exe",
      repr(_cv))
check("restore.cmd: normal bypass list survives sanitizing",
      wpx._cmd_value("*.corp.local;intranet") == "*.corp.local;intranet", "")
check("restore.cmd: normal PAC URL survives sanitizing",
      wpx._cmd_value("http://wpad.corp/proxy.pac") == "http://wpad.corp/proxy.pac",
      "")
# cmd.exe expands %VAR% even inside double quotes; percent-escapes in a
# PAC URL were eaten by the recovery script (restored config differed from
# the original). The batch layer must see every '%' doubled.
check("restore.cmd: percent signs are escaped for cmd.exe",
      wpx._cmd_value("http://wpad/x%20y%%z.pac")
      == "http://wpad/x%%20y%%%%z.pac",
      wpx._cmd_value("http://wpad/x%20y%%z.pac"))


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

# PAC-parity junk filter: patterns the served PAC refuses (control
# chars, quotes, backslash) must not reach ProxyOverride either — and
# ';' is WinINET's own separator, so a ';' inside a pattern would
# silently inject extra bypass entries
_bp_junk = wpx.bypass_patterns([
    "semicolon.com;evil.com",        # ';' would inject 'evil.com'
    "it's.bad.test",                  # quote — PAC refuses it
    'say"hi.com',                     # double quote
    "back\\slash.com",               # backslash
    "ctl\x1fchar.com",               # control char
    "clean.example.com"])
check("';' inside a pattern is refused (WinINET separator)",
      not any(";" in x or "evil" in x for x in _bp_junk), str(_bp_junk))
check("quotes, backslash and control chars refused (PAC parity)",
      not any("'" in x or '"' in x or "\\" in x for x in _bp_junk)
      and "ctl" not in str(_bp_junk), str(_bp_junk))
check("clean patterns still pass the filter",
      "clean.example.com" in _bp_junk and "*.clean.example.com" in _bp_junk,
      str(_bp_junk))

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
_ident = wpx.network_identity()
check("network identity names the default-route interface or a known state",
      _ident in ("if:-", "if:?") or _ident.startswith("if:"), _ident)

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
        _cli = wpx.running_cli_processes()
        check("env: running CLI process detection returns a sorted list",
              isinstance(_cli, list) and _cli == sorted(_cli), str(_cli))
        check("env: CLI process time bounds are honored",
              wpx.running_cli_processes(before=0) == [],
              str(wpx.running_cli_processes(before=0)))
        with _env_patch2(), _no_env_broadcast():
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: set on empty environment", ok, detail)
        check("env: HTTP_PROXY written",
              _ENV.get("HTTP_PROXY") == "http://127.0.0.1:8890", str(_ENV))
        check("env: HTTPS_PROXY written",
              _ENV.get("HTTPS_PROXY") == "http://127.0.0.1:8890", str(_ENV))
        check("env: NO_PROXY written",
              _ENV.get("NO_PROXY") == "localhost,127.0.0.1,deepai.org,deepai-code-downloads.kmbaragona.workers.dev", str(_ENV))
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
                           "NO_PROXY": "localhost,127.0.0.1,deepai.org,deepai-code-downloads.kmbaragona.workers.dev"}, _f)
            ok1, _ = wpx.set_user_env_proxy(8890)   # leftovers match record
            ok2, _ = wpx.set_user_env_proxy(8890)   # now already ours
        check("env: re-set over stale leftovers works", ok1 and ok2)

        # unreadable registry: set fails honestly, clear reports nothing
        def _denied(key, path=None, *a, **k):
            raise OSError(5, "denied")
        _ENV.clear(); _DELETED.clear()
        if os.path.exists(_envfile):        # prior tests' record: gone
            os.remove(_envfile)
        wpx._ENV_RECORD_CACHE["key"] = None # cache reset with the file
        # ISOLATION: reads must go to the FAKE registry too — an unpatched
        # OpenKey read the REAL HKCU\Environment (a live HookIP session's
        # entries made the set take the idempotent fast path before any
        # write was attempted, masking the denied-write path entirely).
        with _env_patch2(),              mock.patch("winreg.CreateKeyEx", _denied), _no_env_broadcast():
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: denied write fails honestly",
              not ok and "denied" in detail, detail)
        with _env_patch2(),              mock.patch("winreg.OpenKey", _denied), _no_env_broadcast():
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

        # SET-side NO_PROXY: a user's own standalone NO_PROXY is common
        # (VPN/Docker/curl profiles). It must NOT block HTTP/HTTPS routing
        # and must be left byte-for-byte untouched. NOTE: a genuinely
        # foreign list (not the bare legacy HookIP form — that one is
        # provably ours and MIGRATES to the built-in list instead).
        _ENV.clear(); _DELETED.clear()
        _ENV["NO_PROXY"] = "vpn.corp.internal,10.0.0.0/8"
        with _env_patch2(), _no_env_broadcast():
            ok, detail = wpx.set_user_env_proxy(8890)
        check("env: standalone NO_PROXY does not block HTTP/HTTPS routing",
              ok and _ENV.get("NO_PROXY") == "vpn.corp.internal,10.0.0.0/8"
              and _ENV.get("HTTP_PROXY") == "http://127.0.0.1:8890",
              detail)
        check("env: foreign NO_PROXY is called out in the detail",
              "NO_PROXY left untouched" in detail, detail)
        # CONFLICT FIX regression: the re-assert tick (a second identical
        # set) must NOT overwrite the preserved foreign NO_PROXY — the
        # record no longer proves it ours after the first set popped it.
        ok2, d2 = wpx.set_user_env_proxy(8890)
        check("env: re-assert preserves the foreign NO_PROXY",
              ok2 and _ENV.get("NO_PROXY") == "vpn.corp.internal,10.0.0.0/8"
              and _ENV.get("HTTP_PROXY") == "http://127.0.0.1:8890",
              f"{d2} {_ENV}")
        with _env_patch2(), _no_env_broadcast():
            cleared, cdet = wpx.clear_user_env_proxy(8890, excluded=[])
        check("env: cleanup removes only our HTTP/HTTPS, not foreign "
              "NO_PROXY",
              cleared and "HTTP_PROXY" not in _ENV
              and "HTTPS_PROXY" not in _ENV
              and _ENV.get("NO_PROXY") == "vpn.corp.internal,10.0.0.0/8",
              f"{cdet} {_ENV}")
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


# ---- CLI-routing round 2: idempotence, cross-port record, cache ---------
def test_env_idempotent_and_crossport():
    _ENV.clear(); _DELETED.clear()
    try:
        # the temp dir was removed by the previous block's finally
        os.makedirs(_d_env, exist_ok=True)
        with mock.patch.object(wpx, "ENV_PATH", _envfile),              _env_patch2(), _no_env_broadcast():
            # 1. setting the SAME values twice: the second call is an
            #    idempotent no-op (no registry writes, no broadcast).
            #    The values STAY in the fake registry — that is exactly
            #    the re-Start / re-assert case being simulated.
            _ENV.clear(); _DELETED.clear()
            wpx._ENV_RECORD_CACHE["key"] = None   # reset the record cache
            ok1, d1 = wpx.set_user_env_proxy(8890)
            _ENV_after_first = dict(_ENV)
            _DELETED.clear()
            ok2, d2 = wpx.set_user_env_proxy(8890)
            check("env idem: second identical set reports 'nothing to do'",
                  ok2 and "already set" in d2, f"{ok2} {d2}")
            check("env idem: the second set wrote NOTHING to the registry",
                  _ENV == _ENV_after_first and _DELETED == [],
                  f"{_ENV} {_DELETED}")

            # 2. the record-missing case refreshes the record silently
            #    (it is the cleanup anchor) without touching the registry
            os.remove(_envfile)
            wpx._ENV_RECORD_CACHE["key"] = None
            ok3, d3 = wpx.set_user_env_proxy(8890)
            check("env idem: record silently refreshed",
                  ok3 and "already set" in d3 and os.path.exists(_envfile),
                  f"{ok3} {d3} exists={os.path.exists(_envfile)}")

           
 # 3. CROSS-PORT cleanup via the record: the launch self-heal
            #    clears an OLD session's entries even after the port
            #    changed (the port form alone would call them foreign and
            #    a stale dead-port entry would survive forever)
            _ENV.clear(); _DELETED.clear()
            wpx._ENV_RECORD_CACHE["key"] = None
            ok, _ = wpx.set_user_env_proxy(8890)
            # simulate the next session on port 7000 with the record
            # still describing the 8890 form
            cleared, detail = wpx.clear_user_env_proxy(7000)
            check("env crossport: the record clears the OLD port's values",
                  cleared and _DELETED == ["HTTP_PROXY", "HTTPS_PROXY",
                                           "NO_PROXY"],
                  f"{cleared} {detail} {_DELETED}")

            # 4. the record cache: unchanged file → cached (no re-read);
            #    changed file → re-read (mtime/size key)
            wpx._ENV_RECORD_CACHE["key"] = None
            r1 = wpx._env_record()
            key1 = dict(wpx._ENV_RECORD_CACHE)
            r2 = wpx._env_record()
            check("env cache: a second read is served from the cache",
                  r1 == r2 and wpx._ENV_RECORD_CACHE["key"] == key1["key"],
                  "")
            import json as _json2
            with open(_envfile, "w") as _f:
                _json2.dump({"HTTP_PROXY": "http://127.0.0.1:7000"}, _f)
            r3 = wpx._env_record()
            check("env cache: a changed file is re-read",
                  r3 == {"HTTP_PROXY": "http://127.0.0.1:7000"}, str(r3))
            wpx._ENV_RECORD_CACHE["key"] = None
            # 5. a patched ENV_PATH never sees the previous path's cache
            check("env cache: key carries the path",
                  wpx._ENV_RECORD_CACHE["key"] is None
                  or wpx._ENV_RECORD_CACHE["key"][0] == _envfile, "")
    finally:
        wpx._ENV_RECORD_CACHE["key"] = None
        _ENV.clear(); _DELETED.clear()

test_env_idempotent_and_crossport()

# ---- exclusions-aware NO_PROXY: CLI tools match the system proxy --------
def test_env_no_proxy_exclusions():
    """CONFLICT: excluded domains went DIRECT for browsers (PAC/"
    "ProxyOverride) but git/curl/pip still routed them through HookIP "
    "and FRAGMENTED them — 'excluded site' meant two different things. "
    "NO_PROXY now carries the exclusions (capped), with NO_PROXY-"
    "incompatible forms dropped instead of truncated into WRONG names."""
    f = wpx._env_no_proxy_entries
    entries = f(["Example.com", "*.sub.example.com",
                 "staging?.x.com", "a,b.com", "https://real.site/path",
                 ".dotted.com", "localhost", "127.0.0.1"])
    check("no_proxy entries: domain normalized (case/trailing dot)",
          "example.com" in entries, str(entries))
    check("no_proxy entries: '*.x' collapsed to the bare base",
          "sub.example.com" in entries and "*.sub.example.com" not in entries,
          str(entries))
    check("no_proxy entries: pasted URL cut to the host",
          "real.site" in entries, str(entries))
    check("no_proxy entries: leading-dot idiom normalized",
          "dotted.com" in entries, str(entries))
    check("no_proxy entries: wildcard pattern REJECTED, not truncated",
          not any(e.startswith("staging") for e in entries), str(entries))
    check("no_proxy entries: comma-carrying junk rejected",
          not any("," in e for e in entries), str(entries))
    check("no_proxy entries: base entries not duplicated",
          "localhost" not in entries and "127.0.0.1" not in entries,
          str(entries))
    np = wpx._env_no_proxy([])
    check("no_proxy value: empty exclusions = the exact bare form",
          np == "localhost,127.0.0.1,deepai.org,deepai-code-downloads.kmbaragona.workers.dev", np)
    big = [f"sub{i}.example.com" for i in range(300)]
    check("no_proxy value: capped at ~1.6 KB (no multi-KB env var)",
          len(wpx._env_no_proxy(big)) <= 1700, str(len(wpx._env_no_proxy(big))))

    excl = ["Example.com", "*.sub.example.com", "real.site"]
    npf = wpx._env_no_proxy(excl)
    rec = {"NO_PROXY": npf, "HTTP_PROXY": "http://127.0.0.1:8890",
           "HTTPS_PROXY": "http://127.0.0.1:8890"}
    check("no_proxy match: record match works without excluded",
          wpx._is_our_env_value("NO_PROXY", npf, port=8890, recorded=rec),
          "record")
    check("no_proxy match: computed form matches with the SAME list",
          wpx._is_our_env_value("NO_PROXY", npf, port=8890,
                                recorded={}, excluded=excl), "computed")
    check("no_proxy match: a DIFFERENT list does not prove ownership",
          not wpx._is_our_env_value("NO_PROXY", npf, port=8890,
                                    recorded={}, excluded=["other.com"]),
          "wrong list")
    check("no_proxy match: no record + no list = not ours (unchanged)",
          not wpx._is_our_env_value("NO_PROXY", npf, port=8890,
                                    recorded={}, excluded=None),
          "refused")
    check("no_proxy match: bare form still matches on its own",
          wpx._is_our_env_value("NO_PROXY", "localhost,127.0.0.1",
                                port=8890, recorded={}), "bare")
    check("no_proxy match: foreign suffix list never matches",
          not wpx._is_our_env_value(
              "NO_PROXY", "localhost,127.0.0.1,evil.com", port=8890,
              recorded={}, excluded=["good.com"]), "foreign list")


test_env_no_proxy_exclusions()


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

# ---- Win32 thread descriptions (WinDbg's Threads pane) ------------
# a debugger shows '<unknown thread start>' for every thread without a
# description — HookIP's long-lived workers now name themselves so an
# attached session reads 'hookip-netwatch' etc. instead of a wall of
# identical unknowns
def test_thread_descriptions():
    import threading
    import time as _t
    import ctypes.wintypes as wintypes
    k = wpx._k32
    k.GetThreadDescription.restype = ctypes.c_long
    k.GetThreadDescription.argtypes = [wintypes.HANDLE,
                                       ctypes.POINTER(wintypes.LPCWSTR)]
    THREAD_QUERY_LIMITED_INFORMATION = 0x0800
    seen = {}

    def worker():
        wpx.set_thread_description("hookip-probe-worker")
        # give the description a moment to be readable from outside
        _t.sleep(0.15)
        h = k.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False,
                         threading.get_native_id())
        try:
            p = wintypes.LPCWSTR()
            k.GetThreadDescription(h, ctypes.byref(p))
            seen["name"] = p.value
        finally:
            k.CloseHandle(h)

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(5)
    check("thread description: the worker's own name round-trips",
          seen.get("name") == "hookip-probe-worker", str(seen))

    # never raises — a naming failure must not break a worker
    try:
        wpx.set_thread_description(None)
        wpx.set_thread_description("")
        check("thread description: None/empty tolerated (never raises)",
              True, "")
    except Exception as exc:
        check("thread description: None/empty tolerated (never raises)",
              False, str(exc))

test_thread_descriptions()

# source contract: the long-lived workers name themselves FIRST
import inspect as _ins
from hookip import app as appmod
for _m, _fn, _want in (
        (appmod.App, "_network_watch_loop", "hookip-netwatch"),
        (appmod.App, "_update_worker_impl", "hookip-update-check"),
        (appmod.App, "_download_worker", "hookip-update-download"),
        (appmod.App, "_captive_probe", "hookip-captive-probe"),
        (appmod.App, "_refresh_vpn_pill", "hookip-vpn-watch"),
        (appmod, "_sweep_stale_mei_dirs", "hookip-mei-sweep"),
        (appmod.App, "_winhttp_weakspot_probe", "hookip-winhttp-probe"),
        (wpx.Watchdog, "_beat_loop", "hookip-beat")):
    _src = _ins.getsource(getattr(_m, _fn))
    check(f"thread name: {_fn} self-describes as {_want}",
          f'set_thread_description("{_want}")' in _src, "")

# ---- restore.cmd rebuild (deleted mid-session) ---------------------
# backup() returns early mid-session (backup exists + registry is ours),
# so a restore.cmd deleted while HookIP ran stayed missing all session
# while RunOnce still pointed at it. rebuild_restore_cmd() re-creates it
# from the ENCRYPTED backup — and must use the backup's ORIGINAL
# Connections blob, not the live one (WPAD bit already cleared).
def test_rebuild_restore_cmd():
    d = tempfile.mkdtemp()
    bpath = os.path.join(d, "proxy_backup.json")
    cpath = os.path.join(d, "restore.cmd")
    orig_blob = bytes([0x46, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00])
    payload = {"ProxyEnable": 0, "ProxyServer": "corp.proxy:3128",
               "ProxyOverride": "*.corp;<local>", "AutoConfigURL": None,
               "_hookip": {"port": 8931, "token": "tok"},
               wpx._CONN_BLOB_KEY: orig_blob.hex()}
    try:
        with mock.patch.object(wpx, "BACKUP_PATH", bpath),              mock.patch.object(wpx, "RESTORE_CMD", cpath),              mock.patch.object(wpx, "_read_conn_blob",
                               lambda: b"CLEARED-LIVE-BLOB"):
            check("rebuild: no backup -> False, no script",
                  wpx.rebuild_restore_cmd() is False
                  and not os.path.exists(cpath), "")
            with open(bpath, "w", encoding="utf-8") as fh:
                fh.write("HKCFG1:this-is-not-decryptable")
            check("rebuild: an unreadable backup -> False (never raises)",
                  wpx.rebuild_restore_cmd() is False
                  and not os.path.exists(cpath), "")
            blob = dg.encrypt_bytes(json.dumps(payload).encode("utf-8"))
            with open(bpath, "w", encoding="utf-8") as fh:
                fh.write(blob)
            ok = wpx.rebuild_restore_cmd()
            text = open(cpath, encoding="utf-8").read()                 if os.path.exists(cpath) else ""
            check("rebuild: script re-created from the encrypted backup",
                  ok is True and "corp.proxy:3128" in text, text[:120])
            check("rebuild: the ORIGINAL Connections blob is restored "
                  "(not the live WPAD-cleared one)",
                  orig_blob.hex() in text
                  and b"CLEARED-LIVE-BLOB".hex() not in text, "")
            check("rebuild: the env-guard lines carry the session port",
                  "127.0.0.1:8931" in text, "")
            check("rebuild: the bypass list survives",
                  "*.corp;<local>" in text, "")
            # an out-of-range port in the payload must not crash
            payload["_hookip"] = {"port": 99999999, "token": "t"}
            blob2 = dg.encrypt_bytes(json.dumps(payload).encode("utf-8"))
            with open(bpath, "w", encoding="utf-8") as fh:
                fh.write(blob2)
            os.remove(cpath)
            check("rebuild: bad recorded port -> script without env guards",
                  wpx.rebuild_restore_cmd() is True
                  and "127.0.0.1:" not in open(cpath, encoding="utf-8").read(),
                  "")
    finally:
        import shutil as _sh_rb
        _sh_rb.rmtree(d, ignore_errors=True)

test_rebuild_restore_cmd()

# ---- WinHTTP (service-level) proxy detection ---------------------
def test_winhttp_proxy_detection():
    """The weak-spot check: apps that use the SERVICE-level WinHTTP proxy
    bypass HookIP (which sets the per-user WinINET proxy) and connect
    straight into the network's filter. The helper must positively detect
    a configured WinHTTP proxy, stay silent on 'Direct access', and never
    raise on netsh failure."""
    def mkproc(stdout, rc=0):
        return types.SimpleNamespace(stdout=stdout, stderr="", returncode=rc)

    with mock.patch.object(wpx.subprocess, "run",
                           lambda *a, **k: mkproc(
                               "Current WinHTTP proxy settings:\n\n"
                               "    Direct access (no proxy server).\n")):
        check("winhttp: direct access -> None (no false warn)",
              wpx.winhttp_proxy_string() is None)
    with mock.patch.object(wpx.subprocess, "run",
                           lambda *a, **k: mkproc(
                               "Current WinHTTP proxy settings:\n\n"
                               "    Proxy Server(s) :  filter.school.edu:8080\n"
                               "    Bypass List     :  <local>\n")):
        check("winhttp: configured proxy is detected with its value",
              wpx.winhttp_proxy_string() == "filter.school.edu:8080",
              str(wpx.winhttp_proxy_string()))
    with mock.patch.object(wpx.subprocess, "run",
                           lambda *a, **k: mkproc("garbage", rc=1)):
        check("winhttp: netsh failure -> None (never raises)",
              wpx.winhttp_proxy_string() is None)

    def boom(*a, **k):
        raise OSError("netsh not available")

    with mock.patch.object(wpx.subprocess, "run", boom):
        check("winhttp: missing netsh -> None (never raises)",
              wpx.winhttp_proxy_string() is None)


test_winhttp_proxy_detection()

import socket # noqa: E402 — used only by the loopback stale check below

def test_winhttp_stale_target_detection():
    """A STALE WinHTTP entry (an old HookIP session, a removed VPN, a
    closed Fiddler on 127.0.0.1:<port>) makes every WinHTTP client fail
    with connection refused while the system proxy is fine — the classic
    "an app refuses to connect while HookIP is on". The check must flag a
    dead LOCAL target, stay quiet for a live one and for remote hosts
    (not probed), and never raise."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    live_port = srv.getsockname()[1]
    srv.close()
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    dead_port = dead.getsockname()[1]
    dead.close()  # nothing listens there any more
    try:
        check("winhttp stale: a dead loopback target is flagged",
              wpx.winhttp_target_dead(f"127.0.0.1:{dead_port}") is True)
        srv2 = socket.socket()
        srv2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv2.bind(("127.0.0.1", 0))
        srv2.listen(1)
        lp = srv2.getsockname()[1]
        check("winhttp stale: a LIVE loopback target is not flagged",
              wpx.winhttp_target_dead(f"127.0.0.1:{lp}") is False)
        srv2.close()
    except OSError:
        pass
    check("winhttp stale: remote hosts are not probed",
          wpx.winhttp_target_dead("filter.school.edu:8080") is False)
    check("winhttp stale: the first entry of a list is used",
          wpx.winhttp_target_dead(f"127.0.0.1:{dead_port};x.test:1") is True)
    check("winhttp stale: direct/empty never flags",
          wpx.winhttp_target_dead("") is False
          and wpx.winhttp_target_dead("Direct") is False)


test_winhttp_stale_target_detection()


# ---- drift signal: are the system settings still pointing at HookIP? ---
def test_drift_signal_is_ours():
    """Sleep/resume self-repair needs a cheap yes/no: do the CURRENT
    settings still point at HookIP? The drift check uses the EXISTING
    strict _is_ours (exact port match + .pac-suffixed token URL) — an
    early draft used startswith, which counted a NEIGHBORING port
    (127.0.0.1:88901) as ours and would have let the drift repair
    overwrite another tool's proxy."""
    check("ours: manual proxy up (exact port)",
          wpx._is_ours({"ProxyServer": "127.0.0.1:8890",
                        "AutoConfigURL": None}, 8890, "tok123"))
    check("ours: NEIGHBORING port is NOT ours (startswith trap)",
          not wpx._is_ours({"ProxyServer": "127.0.0.1:88901",
                            "AutoConfigURL": None}, 8890, "tok123"))
    check("ours: wrong port is drift",
          not wpx._is_ours({"ProxyServer": "127.0.0.1:9000",
                            "AutoConfigURL": None}, 8890, "tok123"))
    check("ours: foreign ProxyServer is drift (GPO/tool)",
          not wpx._is_ours({"ProxyServer": "filter.school.edu:8080",
                            "AutoConfigURL": None}, 8890, "tok123"))
    check("ours: HookIP PAC URL (token + .pac suffix)",
          wpx._is_ours({"ProxyServer": None,
                        "AutoConfigURL": "http://127.0.0.1:8890/tok123.pac"},
                       8890, "tok123"))
    check("ours: token without .pac suffix is NOT ours",
          not wpx._is_ours({"ProxyServer": None,
                            "AutoConfigURL": "http://127.0.0.1:8890/tok123"},
                           8890, "tok123"))
    check("ours: foreign PAC URL is drift",
          not wpx._is_ours({"ProxyServer": None,
                            "AutoConfigURL": "http://wpad.school.edu/wpad.dat"},
                           8890, "tok123"))
    check("ours: same token on a DIFFERENT port is NOT ours",
          not wpx._is_ours({"ProxyServer": None,
                            "AutoConfigURL":
                            "http://127.0.0.1:9999/tok123.pac"},
                           8890, "tok123"))
    check("ours: token on a foreign host is NOT ours",
          not wpx._is_ours({"ProxyServer": None,
                            "AutoConfigURL":
                            "http://evil.example/tok123.pac"},
                           8890, "tok123"))
    # a PAC OUTRANKS the manual proxy: ours manual + foreign PAC is a
    # silent bypass, not "ours" (both/manual mode)
    check("ours: ours manual + foreign PAC is drift (PAC outranks)",
          not wpx._is_ours({"ProxyServer": "127.0.0.1:8890",
                            "AutoConfigURL": "http://wpad.school.edu/wpad.dat"},
                           8890, "tok123"))
    check("ours: ours PAC + foreign manual is drift",
          not wpx._is_ours({"ProxyServer": "filter.school.edu:8080",
                            "AutoConfigURL":
                            "http://127.0.0.1:8890/tok123.pac"},
                           8890, "tok123"))
    check("ours: both mechanisms ours is ours",
          wpx._is_ours({"ProxyServer": "127.0.0.1:8890",
                        "AutoConfigURL":
                        "http://127.0.0.1:8890/tok123.pac"},
                       8890, "tok123"))
    check("ours: manual ProxyEnable=0 is a bypass, not 'ours'",
          not wpx._is_ours({"ProxyEnable": 0,
                            "ProxyServer": "127.0.0.1:8890",
                            "AutoConfigURL": None}, 8890, "tok123"))
    check("ours: PAC mode with ProxyEnable=0 is still ours",
          wpx._is_ours({"ProxyEnable": 0, "ProxyServer": None,
                        "AutoConfigURL":
                        "http://127.0.0.1:8890/tok123.pac"},
                       8890, "tok123"))
    check("ours: both mode with ProxyEnable=0 stays protected by PAC",
          wpx._is_ours({"ProxyEnable": 0,
                        "ProxyServer": "127.0.0.1:8890",
                        "AutoConfigURL":
                        "http://127.0.0.1:8890/tok123.pac"},
                       8890, "tok123"))
    check("ours: empty settings dict is drift, not a crash",
          not wpx._is_ours({}, 8890, "tok123"))


# ---- ensure_pair: respawn only the dead twin, survivor untouched -------
def test_watchdog_ensure_pair():
    """The dashboard's re-arm used to call start(), whose stop() FIRST
    KILLS the healthy twin before respawning both — a 1-2 s window with
    NO crash protection on every re-arm. ensure_pair() respawns only the
    dead child(ren) with their OWN beat names and returns how many."""
    d = tempfile.mkdtemp()
    try:
        survivor = types.SimpleNamespace(poll=lambda: None)   # alive
        dead = types.SimpleNamespace(poll=lambda: 0)          # dead
        wd = wpx.Watchdog()
        wd.event_name = "HookIP_Stop_x"
        wd.beat_name = "HookIP_Beat_x"
        wd._beat = [0x2001, 0x2002]                           # both events live
        wd._beat_stop = types.SimpleNamespace(wait=lambda t: False,
                                              is_set=lambda: False)
        spawned_args = []
        with mock.patch.object(wpx.Watchdog, "_spawn",
                               lambda self, a, f, e:
                               spawned_args.append(list(a)) or
                               types.SimpleNamespace(poll=lambda: None)):
            wd._procs = [survivor, dead]
            n = wd.ensure_pair()
            check("one dead twin -> exactly one respawn", n == 1, str(n))
            check("the survivor object is untouched",
                  wd._procs[0] is survivor, str(wd._procs[:1]))
            check("respawned child got the DEAD twin's own beat name",
                  spawned_args and spawned_args[0][-1] == "HookIP_Beat_x_1",
                  str(spawned_args))
            check("respawned child carries the stop event name",
                  wd.event_name in spawned_args[0], str(spawned_args[0]))

            wd._procs = [survivor, types.SimpleNamespace(poll=lambda: None)]
            check("both alive -> nothing spawned",
                  wd.ensure_pair() == 0 and not spawned_args[1:], "")

            wd._procs = [dead, dead]
            check("both dead -> 0 (full start() is the caller's job)",
                  wd.ensure_pair() == 0, "")

            wd._procs = []
            check("pair absent -> 0", wd.ensure_pair() == 0, "")

            wd._procs = [survivor, dead]
            wd._beat_stop = types.SimpleNamespace(wait=lambda t: False,
                                                  is_set=lambda: True)
            check("beat loop stopped (stopping) -> 0", wd.ensure_pair() == 0, "")
    finally:
        import shutil as _sh
        _sh.rmtree(d, ignore_errors=True)


test_watchdog_ensure_pair()
# ---- apply_pac / apply_both: the two non-manual proxy modes -------------
def test_apply_pac_and_both():
    """apply_pac and apply_both were never directly pinned: PAC mode must
    DISABLE the manual proxy (ProxyEnable 0, ProxyServer removed) and set
    ONLY the self-identifying PAC URL; both-mode must set BOTH mechanisms
    pointing at the same listener, with the bypass list merged into the
    override and deduped."""
    d = tempfile.mkdtemp()
    try:
        calls = []
        p1, p2 = (mock.patch.object(wpx, "_write_restore_cmd",
                                    lambda vals, port=None: None),
                  mock.patch.object(wpx, "read_current",
                                    lambda: dict(NON_OURS)))
        # backup() itself is pinned by the apply_manual tests (failure
        # ordering); stub it here — these tests pin the REGISTRY WRITE
        # SHAPE of the two non-manual modes
        with p1, p2,              mock.patch.object(wpx, "backup",
                               lambda *a, **k: calls.append(("backup", a))):
            writes = []
            with mock.patch.object(wpx, "_write",
                                   lambda v: writes.append(dict(v))):
                wpx.apply_pac(8891, "tok1")
            check("pac mode: exactly one registry write", len(writes) == 1,
                  str(writes))
            v = writes[0]
            check("pac mode: manual proxy disabled and cleared",
                  v.get("ProxyEnable") == 0 and v.get("ProxyServer") is None
                  and v.get("ProxyOverride") is None, str(v))
            check("pac mode: self-identifying PAC URL with token",
                  v.get("AutoConfigURL") ==
                  "http://127.0.0.1:8891/tok1.pac", str(v))

            writes.clear()
            with mock.patch.object(wpx, "_write",
                                   lambda v: writes.append(dict(v))):
                wpx.apply_both(8892, "tok2", ["bank.example", "*.cdn.example"])
            check("both mode: ProxyEnable 1 AND the manual ProxyServer",
                  writes[0].get("ProxyEnable") == 1
                  and writes[0].get("ProxyServer") == "127.0.0.1:8892",
                  str(writes[0]))
            check("both mode: PAC URL set to the SAME port/token",
                  writes[0].get("AutoConfigURL") ==
                  "http://127.0.0.1:8892/tok2.pac", str(writes[0]))
            check("both mode: bypass patterns merged into the override",
                  "bank.example" in str(writes[0].get("ProxyOverride"))
                  and "*.cdn.example" in str(writes[0].get("ProxyOverride")),
                  str(writes[0]))
            check("both mode: local-host override kept",
                  "localhost" in str(writes[0].get("ProxyOverride")),
                  str(writes[0].get("ProxyOverride"))[:120])
    finally:
        import shutil as _sh
        _sh.rmtree(d, ignore_errors=True)


# ---- autostart: the Run-key read/write helpers -------------------------
def test_autostart_helpers():
    """get_autostart / get_autostart_command / autostart_command were
    never pinned. Registry reads are mocked; autostart_command's frozen
    branch is exercised via the sys.frozen patch used elsewhere."""
    import types as _t

    def fake_registry(values):
        """winreg fake: OpenKey -> context manager, QueryValueEx -> values."""

        class Key:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def open_key(key, path, *a, **k):
            if path not in values:
                raise OSError("key not found")
            return Key()

        def query(k, name):
            if name not in values[pathholder[0]]:
                raise OSError("value not found")
            return values[pathholder[0]][name], 1
        reg = _t.SimpleNamespace(OpenKey=open_key, QueryValueEx=query,
                                 HKEY_CURRENT_USER=0x80000001,
                                 KEY_READ=0x20019, KEY_SET_VALUE=0x0002)
        pathholder = [None]
        real_open = open_key
        def open_key_capture(key, path, *a, **k):
            pathholder[0] = path
            return real_open(key, path, *a, **k)
        reg.OpenKey = open_key_capture
        return reg

    values = {wpx.AUTOSTART_RUN_KEY: {"HookIP": '"C:\\x\\HookIP.exe"'}}
    with mock.patch.object(wpx, "winreg", fake_registry(values)):
        check("get_autostart: entry present -> True",
              wpx.get_autostart() is True, "")
        check("get_autostart_command: returns the stored value",
              wpx.get_autostart_command() == '"' + r'C:\x\HookIP.exe' + '"',
              wpx.get_autostart_command())
    with mock.patch.object(wpx, "winreg", fake_registry({})):
        check("get_autostart: missing key -> False (never raises)",
              wpx.get_autostart() is False, "")
        check("get_autostart_command: missing key -> empty string",
              wpx.get_autostart_command() == "", "")

    # autostart_command: source run -> pythonw (or the interpreter) + the
    # launcher script, both quoted; frozen -> the exe, quoted
    cmd = wpx.autostart_command()
    check("autostart_command (source): quotes every element",
          cmd.startswith('"') and "run_hookip.py" in cmd, cmd)
    check("autostart_command (source): points at THIS checkout",
          os.path.join("HookIP", "run_hookip.py") in cmd
          or os.path.join("SNIper", "HookIP", "run_hookip.py") in cmd, cmd)
    with mock.patch.object(wpx.sys, "frozen", True, create=True):
        cmd2 = wpx.autostart_command()
    check("autostart_command (frozen): the exe alone, quoted",
          cmd2.startswith('"') and cmd2.endswith('"')
          and cmd2.count('"') == 2, cmd2)


# ---- notify_shell: BOTH change-signaling mechanisms fire ---------------
def test_notify_shell():
    """notify_shell signals WinINET (SETTINGS_CHANGED + REFRESH) and a
    WM_SETTINGCHANGE broadcast. A regression once considered dropping the
    broadcast: apps that ignore WinINET would then keep a stale proxy."""
    import types as _t
    inet_calls = []
    send_calls = []

    class FakeWininet:
        def InternetSetOptionW(self, a, opt, b, c):
            inet_calls.append(opt)
            return 1

    class FakeUser32:
        def SendMessageTimeoutW(self, *a):
            send_calls.append(a[3] if len(a) > 3 else None)
            return 1

    fake_ctypes = _t.SimpleNamespace(
        windll=_t.SimpleNamespace(wininet=_t.SimpleNamespace(
            InternetSetOptionW=FakeWininet().InternetSetOptionW),
            user32=FakeUser32()))
    # EVERYTHING happens inside the mock: the broadcast runs on a daemon
    # thread that starts inside notify_shell — polling it OUTSIDE the with
    # would (a) flake when the thread loses the scheduling race and (b)
    # let a late thread fire the REAL SendMessageTimeoutW broadcast.
    with mock.patch.object(wpx, "ctypes", fake_ctypes):
        wpx.notify_shell()
        check("WinINET signaled with SETTINGS_CHANGED (39)",
              39 in inet_calls, str(inet_calls))
        check("WinINET signaled with REFRESH (37)",
              37 in inet_calls, str(inet_calls))
        deadline = time.time() + 2.0
        while not send_calls and time.time() < deadline:
            time.sleep(0.02)
        check("WM_SETTINGCHANGE broadcast fired ('Internet Settings')",
              send_calls and send_calls[0] == "Internet Settings",
              str(send_calls))


test_apply_pac_and_both()
test_autostart_helpers()
test_notify_shell()
test_drift_signal_is_ours()


# ---- SessionEndWatcher: logoff/shutdown detection ----------------------
def test_session_end_watcher():
    """The watcher is the reason a Windows shutdown can't strand an
    engaged proxy: WM_QUERYENDSESSION broadcasts are invisible to Tk
    (not WM_PROTOCOLS) and windowed processes get no console CTRL
    handlers. LIVE test: the hidden top-level window is real (SendMessage
    to our own window — no actual shutdown ever happens). Pinned: start
    succeeds fast, the callback fires, fires ONCE despite both
    QUERYENDSESSION and ENDSESSION arriving (Windows sends both), and
    stop() tears the message loop down cleanly."""
    fired = threading.Event()
    kinds = []
    watch = wpx.SessionEndWatcher(
        lambda: kinds.append("end") or fired.set())
    t0 = time.time()
    started = watch.start()
    check("watcher: hidden window up within 3 s", started
          and time.time() - t0 < 3.0, f"{time.time() - t0:.2f}s")
    if started:
        try:
            user32 = ctypes.windll.user32
            WM_QUERYENDSESSION, WM_ENDSESSION = 0x0011, 0x0016
            r1 = user32.SendMessageW(watch._hwnd, WM_QUERYENDSESSION, 0, 0)
            check("watcher: QUERYENDSESSION returned TRUE (shutdown allowed)",
                  r1 != 0, str(r1))
            time.sleep(0.2)
            check("watcher: a mere QUERY does not close HookIP",
                  not fired.is_set() and kinds == [], str(kinds))
            # wParam FALSE = the shutdown was CANCELLED: no close.
            user32.SendMessageW(watch._hwnd, WM_ENDSESSION, 0, 0)
            time.sleep(0.2)
            check("watcher: cancelled session-end is ignored",
                  not fired.is_set(), str(kinds))
            # wParam TRUE = final. big lParam: pointer-sized argtypes.
            user32.SendMessageW(watch._hwnd, WM_ENDSESSION, 1, 0x80000000)
            check("watcher: callback fired on the FINAL broadcast",
                  fired.wait(2.0), str(kinds))
            # a second final broadcast must not run the callback again
            user32.SendMessageW(watch._hwnd, WM_ENDSESSION, 1, 0x80000000)
            time.sleep(0.3)
            check("watcher: final broadcast fires exactly once",
                  kinds == ["end"], str(kinds))
            t0 = time.time()
            watch.stop()
            check("watcher: stop() ends the thread cleanly",
                  (watch._thread is None or not watch._thread.is_alive())
                  and time.time() - t0 < 2.5,
                  f"{time.time() - t0:.2f}s")
        finally:
            watch.stop()
    else:
        check("watcher: start failed cleanly (no hang, no crash)", True)
test_session_end_watcher()


def test_power_suspend_watcher():
    """PBT_APMSUSPEND is the lid-close/sleep path. WM_QUERYENDSESSION
    never fires for a normal sleep, so the old watcher could not restore
    the internet before the machine froze. Verify suspend fires exactly
    once per sleep, resume re-arms it, and a second sleep fires again."""
    fired = []
    resumed = []
    watch = wpx.SessionEndWatcher(
        lambda: None,
        lambda: fired.append("suspend"),
        lambda: resumed.append("resume"))
    started = watch.start()
    check("power watcher: hidden window up", started, "")
    if started:
        try:
            user32 = ctypes.windll.user32
            user32.SendMessageW(watch._hwnd, wpx.WM_POWERBROADCAST,
                                wpx.PBT_APMSUSPEND, 0)
            time.sleep(0.2)
            check("power watcher: PBT_APMSUSPEND fires the restore callback",
                  fired == ["suspend"], str(fired))
            user32.SendMessageW(watch._hwnd, wpx.WM_POWERBROADCAST,
                                wpx.PBT_APMRESUMEAUTOMATIC, 0)
            time.sleep(0.2)
            check("power watcher: resume is reported and re-arms suspend",
                  resumed == ["resume"], str(resumed))
            user32.SendMessageW(watch._hwnd, wpx.WM_POWERBROADCAST,
                                wpx.PBT_APMSUSPEND, 0)
            time.sleep(0.2)
            check("power watcher: a second sleep fires again",
                  fired == ["suspend", "suspend"], str(fired))
        finally:
            watch.stop()


test_power_suspend_watcher()


def test_session_end_watcher_armed():
    """armed() is the diagnostics answer for the 'Shutdown safety' row:
    it must be FALSE before start (a started-but-windowless watcher
    would be a lie) and stay false-positive-free when the watcher was
    never created. stop() on a never-started watcher is a clean no-op."""
    watch = wpx.SessionEndWatcher(lambda: None)
    check("armed: False before start (no window, no thread)",
          watch.armed() is False, str(watch.armed()))
    watch.stop()      # never started — must not raise
    check("armed: stop() on a never-started watcher is a no-op",
          watch.armed() is False, str(watch.armed()))


test_session_end_watcher_armed()


# ---- detect_network_proxy: PAC fetch parsing ---------------------------
def test_detect_pac_parsing():
    r"""The PAC fetch is best-effort but its parsing had two real bugs:
    the [^;\s]+ match swallowed the ',' that separates PAC entries
    (getaddrinfo then failed on 'proxy:8080,' and the chain silently
    broke), and a no-port 'PROXY host' entry (PAC-spec port 80) was
    missed entirely. Both are pinned here with a mocked urlopen."""
    import urllib.request as _ur
    import urllib.error as _ue

    def with_pac(pac_text, vals=None):
        vals = vals or {"AutoConfigURL": "http://wpad.corp/wpad.dat",
                        "ProxyEnable": 0, "ProxyServer": None}
        class Resp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self, n=-1):
                return pac_text.encode("latin1", "replace")
        captured = {}
        def fake_urlopen(req, timeout=None):
            captured["url"] = getattr(req, "full_url", req)
            return Resp()
        with mock.patch.object(_ur, "urlopen", fake_urlopen):
            return wpx.detect_network_proxy(vals), captured

    st, _c = with_pac("return \"PROXY proxy.corp.local:8080, DIRECT\";")
    check("PAC: comma after the entry is stripped",
          st == "proxy.corp.local:8080", str(st))
    st, _c = with_pac("return \"PROXY proxy.corp.local, DIRECT\";")
    check("PAC: no-port PROXY entry defaults to :80 (spec)",
          st == "proxy.corp.local:80", str(st))
    st, _c = with_pac("return \"PROXY 10.0.0.5:3128; PROXY backup.corp:8080\";")
    check("PAC: first usable entry wins",
          st == "10.0.0.5:3128", str(st))
    st, _c = with_pac("return \"DIRECT\";")
    check("PAC: DIRECT-only answer -> '' (no proxy required)",
          st == "", str(st))
    st, _c = with_pac("return \"PROXY 127.0.0.1:8890\";")
    check("PAC: HookIP itself is never the network's proxy",
          st == "", str(st))
    st, _c = with_pac("", {"ProxyEnable": 1, "ProxyServer": "10.1.2.3:8080",
                            "AutoConfigURL": None})
    check("manual ProxyServer (no PAC) detected",
          st == "10.1.2.3:8080", str(st))
    st, _c = with_pac("", {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8890",
                            "AutoConfigURL": None})
    check("manual loopback (HookIP's own) NOT detected as the network's",
          st == "", str(st))


test_detect_pac_parsing()

print()

def test_backup_does_not_overwrite_for_stale_session():
    """A fresh Start while Windows still points at a PREVIOUS HookIP
    session must keep the original backup — snapshotting that dead entry
    as the 'original' loses the corporate/direct config."""
    d = tempfile.mkdtemp()
    try:
        bp = os.path.join(d, "proxy_backup.json")
        corp = {"ProxyEnable": 1, "ProxyServer": "proxy.corp.local:8080",
                "ProxyOverride": "*.corp.local", "AutoConfigURL": None}
        with mock.patch.object(wpx, "BACKUP_PATH", bp), \
             mock.patch.object(wpx, "_write_restore_cmd",
                               lambda vals, port=None: None), \
             mock.patch.object(wpx, "_write", lambda v: None), \
             mock.patch.object(wpx, "read_current", lambda: dict(corp)):
            wpx.backup(8931, "old-token")
        before = io.open(bp, encoding="utf-8").read()
        old_hookip = {"ProxyEnable": 1,
                      "ProxyServer": "127.0.0.1:8931",
                      "ProxyOverride": None, "AutoConfigURL": None}
        with mock.patch.object(wpx, "BACKUP_PATH", bp), \
             mock.patch.object(wpx, "_write_restore_cmd",
                               lambda vals, port=None: None), \
             mock.patch.object(wpx, "_write", lambda v: None), \
             mock.patch.object(wpx, "read_current", lambda: dict(old_hookip)):
            wpx.backup(9440, "new-token")
        with mock.patch.object(wpx, "BACKUP_PATH", bp):
            meta = wpx.backup_meta()
        check("stale HookIP registry does not overwrite the original backup",
              io.open(bp, encoding="utf-8").read() == before
              and meta == (8931, "old-token"), str(meta))
    finally:
        import shutil as _sh3
        _sh3.rmtree(d, ignore_errors=True)


test_backup_does_not_overwrite_for_stale_session()

# ---- built-in DeepAI direct hosts (proxy interruption fix) -------------
def test_directlist_deepai():
    """DeepAI Code's long-lived API/auth/download HTTPS flows were
    interrupted when every request entered the fragmented tunnel. These
    hosts must go DIRECT on the tunnel side (is_excluded, tested in test_proxy), the served PAC and the Windows
    ProxyOverride — and a LOOKALIKE domain must not be swept in."""
    from hookip import directlist as _dl
    check("DeepAI exact and subdomains are built-in direct",
          _dl.matches("deepai.org")
          and _dl.matches("api.deepai.org")
          and _dl.matches("api2.deepai.org")
          and _dl.matches("downloads.deepai.org"),
          str(_dl.ALWAYS_DIRECT_SUFFIXES))
    check("DeepAI lookalike suffix is NOT direct",
          not _dl.matches("notdeepai.org")
          and not _dl.matches("evil-deepai.org")
          and not _dl.matches("deepai.org.evil.test"), "")
    _bp_dai = wpx.bypass_patterns([])
    check("Windows ProxyOverride carries the DeepAI hosts",
          "deepai.org" in _bp_dai and "*.deepai.org" in _bp_dai,
          str(_bp_dai))
    _pac_dai = " || ".join(_dl.pac_rules())
    check("PAC carries the same DeepAI hosts",
          "deepai.org" in _pac_dai and "*.deepai.org" in _pac_dai,
          _pac_dai)
    _np_dai = wpx._env_no_proxy([])
    check("NO_PROXY carries the DeepAI hosts for CLI/Node clients",
          "deepai.org" in _np_dai
          and "deepai-code-downloads.kmbaragona.workers.dev" in _np_dai,
          _np_dai)


test_directlist_deepai()


# ---- NO_PROXY migration when built-in DeepAI hosts were added --------
def test_env_no_proxy_migration():
    """A previous HookIP session wrote the bare loopback NO_PROXY list.
    That form is ours for cleanup, but the re-assert must still WRITE the
    built-in direct hosts — otherwise DeepAI stays tunneled for CLI/Node
    clients that honor HTTP_PROXY/HTTPS_PROXY."""
    import os as _os
    _ENV.clear(); _DELETED.clear()
    _os.makedirs(_d_env, exist_ok=True)
    _ENV["HTTP_PROXY"] = "http://127.0.0.1:8890"
    _ENV["HTTPS_PROXY"] = "http://127.0.0.1:8890"
    _ENV["NO_PROXY"] = "localhost,127.0.0.1"
    if _os.path.exists(_envfile):
        _os.remove(_envfile)
    wpx._ENV_RECORD_CACHE["key"] = None
    with mock.patch.object(wpx, "ENV_PATH", _envfile), _env_patch2(), \
            _no_env_broadcast():
        ok, detail = wpx.set_user_env_proxy(8890)
    check("env idem: old bare NO_PROXY is migrated to the built-in list",
          ok and "deepai.org" in _ENV.get("NO_PROXY", ""),
          f"{ok} {detail} {_ENV.get('NO_PROXY')}")


test_env_no_proxy_migration()

print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
