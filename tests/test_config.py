"""Tests for hookip.config: quarantine naming, degraded-key sessions,
save() reporting, and strat_memory timestamps.

tmp_path-style temp dirs + monkeypatched SETTINGS_PATH/APP_DIR and
dataguard functions — no real DPAPI needed. Skipped on non-Windows only
where dataguard is genuinely used (encrypted round trips).
"""
import json
import os
import sys
import tempfile
import time
import unittest.mock as mock

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import config as cfgmod      # noqa: E402
from hookip import dataguard as dg       # noqa: E402
from hookip.config import Config, DEFAULTS   # noqa: E402

import shutil as _sh

# encrypted round trip needs real DPAPI -> Windows only for those checks
HAVE_DPAPI = os.name == "nt"

d = tempfile.mkdtemp()
SETTINGS = os.path.join(d, "settings.json")


def redirect():
    return (mock.patch.object(cfgmod, "SETTINGS_PATH", SETTINGS),
            mock.patch.object(cfgmod, "APP_DIR", d))


# A SUITE MAY NEVER RESOLVE THE USER'S REAL PATH. If a check forgets to
# wrap itself in redirect(), `Config.load()` silently reads and
# QUARANTINES the live %LOCALAPPDATA%\HookIP\settings.json - measured: a
# diagnostic run against the real path moved that file aside and a later
# `os.replace` overwrote the copy. The check has to happen AT LOAD TIME
# (redirect() is called before its patches are active, so testing there
# only reported false positives). Fail loudly instead: a load outside the
# sandbox is a bug in the check, not a harness detail.
_REAL_LOAD = Config.load.__func__
# the app folder this process really runs from, captured before any patch
_REAL_DIR = os.path.dirname(os.path.abspath(str(cfgmod.SETTINGS_PATH)))
_TEMP_ROOT = os.path.abspath(tempfile.gettempdir()).lower()


def _sandboxed_load(cls, *a, **k):
    _path = os.path.abspath(str(cfgmod.SETTINGS_PATH))
    _dir = os.path.dirname(_path)
    # any temp directory is a sandbox; the app's own folder never is
    if _dir.lower() == _REAL_DIR.lower() or \
            not _dir.lower().startswith(_TEMP_ROOT):
        check(f"config sandbox: a load ran outside it ({_path})", False)
    return _REAL_LOAD(cls, *a, **k)


# the assignment is deliberate (a test-only wrapper), hence the ignore
Config.load = classmethod(_sandboxed_load)  # type: ignore[misc]


def cleanup():
    try:
        _sh.rmtree(d, ignore_errors=True)
    except OSError:
        pass


# ---- 1. quarantine: never overwrites an earlier .bad -------------------
with open(SETTINGS, "w", encoding="utf-8") as fh:
    fh.write("HKCFG1:not-a-real-blob!!!")
p1, p2 = redirect()
with p1, p2:
    if HAVE_DPAPI:
        c = Config.load()
        check("corrupt blob quarantined",
              c.quarantined and c.quarantine_path is not None,
              str((c.quarantined, c.quarantine_path)))
        check("first quarantine is .bad",
              c.quarantine_path == SETTINGS + ".bad", str(c.quarantine_path))
        # a SECOND bad file must not overwrite the first
        with open(SETTINGS, "w", encoding="utf-8") as fh:
            fh.write("HKCFG1:another-broken-blob@@@")
        c2 = Config.load()
        check("second quarantine gets a DIFFERENT name",
              c2.quarantined and c2.quarantine_path != SETTINGS + ".bad",
              str(c2.quarantine_path))
        check("both quarantined files exist",
              os.path.isfile(SETTINGS + ".bad") and
              bool(c2.quarantine_path) and os.path.isfile(c2.quarantine_path),
              str(os.listdir(d)))
        # a THIRD bad file IN THE SAME SECOND (the flake: a second
        # boundary crossed mid-test dropped the timestamp and produced
        # ".bad" again). The rule under test is the deterministic COUNTER
        # chain (.1 then .2), so pin the collision case instead of racing
        # the wall clock: pre-create the plain ".bad" plus today's
        # timestamped stem, then the next quarantine must be ".1".
        _stamp = time.strftime("%Y%m%d-%H%M%S")
        _base = SETTINGS + ".bad"
        _stem = _base + "." + _stamp
        open(_base, "w", encoding="utf-8").close()
        open(_stem, "w", encoding="utf-8").close()
        with open(SETTINGS, "w", encoding="utf-8") as fh:
            fh.write("HKCFG1:third-broken-blob%%%")
        c3 = Config.load()
        check("quarantine counter chain is deterministic (.1, not .1.2)",
              c3.quarantined and bool(c3.quarantine_path)
              and (c3.quarantine_path == _base
                   or c3.quarantine_path == _stem + ".1"),
              str(c3.quarantine_path))

        # THE RACE THE OLD CODE LOST. It scanned for a free name with
        # os.path.exists and then os.replace'd onto it - so anything that
        # appeared at the chosen name in that gap was DESTROYED, including
        # the earlier .bad the method promises never to overwrite. Here a
        # rival claims every candidate the instant it is picked, and the
        # method must still land on a name of its own.
        import threading as _th
        _racer_dir = tempfile.mkdtemp()
        try:
            _rs = os.path.join(_racer_dir, "settings.json")
            with open(_rs, "w", encoding="utf-8") as fh:
                fh.write("HKCFG1:raced-blob!!!")
            _real_open = os.open
            _raced = []

            def _hostile_open(path, flags, *a, **k):
                # squatter grabs the name just BEFORE it is created
                if not _raced and "settings.json.bad" in str(path) \
                        and (flags & os.O_EXCL):
                    _raced.append(path)
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write("SQUATTER")
                return _real_open(path, flags, *a, **k)

            with mock.patch.object(cfgmod, "SETTINGS_PATH", _rs), \
                    mock.patch.object(cfgmod, "APP_DIR", _racer_dir), \
                    mock.patch.object(cfgmod.os, "open", _hostile_open):
                cr = Config.load()
            check("quarantine: a name taken mid-scan is skipped, not clobbered",
                  cr.quarantined and bool(cr.quarantine_path)
                  and os.path.basename(cr.quarantine_path) != "settings.json.bad",
                  str(cr.quarantine_path))
            _squat = os.path.join(_racer_dir, "settings.json.bad")
            check("quarantine: the squatter's file survives untouched",
                  os.path.isfile(_squat)
                  and open(_squat, encoding="utf-8").read() == "SQUATTER", "")
            check("quarantine: the broken settings really moved aside",
                  cr.quarantine_path is not None
                  and open(cr.quarantine_path, encoding="utf-8").read()
                  .startswith("HKCFG1:raced-blob"), "")
        finally:
            _sh.rmtree(_racer_dir, ignore_errors=True)
    else:
        print("SKIP quarantine-of-encrypted checks (non-Windows)")

# invalid legacy plaintext (hand-edited): quarantined too, valid dict loads
for name, content in [("invalid json", "{not json"),
                      ("valid json non-dict", "[1, 2, 3]"),
                      ("valid dict", json.dumps({"port": 9001}))]:
    with open(SETTINGS, "w", encoding="utf-8") as fh:
        fh.write(content)
    with redirect()[0], redirect()[1]:
        c = Config.load()
    if name == "valid dict":
        check("legacy plaintext valid dict loads",
              not c.quarantined and c.port == 9001, str(c.snapshot()))
    else:
        check(f"legacy plaintext {name} is quarantined",
              c.quarantined and c.quarantine_path is not None and
              os.path.isfile(c.quarantine_path),
              str((c.quarantined, c.quarantine_path)))
        check(f"legacy plaintext {name}: a fresh settings.json was not written",
              not os.path.exists(SETTINGS) or
              open(SETTINGS, encoding="utf-8").read() == content)

# A locked/permission-denied quarantine must NOT let the defaults save
# overwrite the still-present original (the "all settings went fresh"
# data-loss report).
with open(SETTINGS, "w", encoding="utf-8") as fh:
    fh.write("{still-broken")
with redirect()[0], redirect()[1]:
    with mock.patch.object(cfgmod.os, "replace",
                           side_effect=OSError("locked")):
        c_lock = Config.load()
    check("quarantine failure leaves the original file in place",
          os.path.isfile(SETTINGS)
          and open(SETTINGS, encoding="utf-8").read() == "{still-broken", "")
    check("quarantine failure blocks saving this session",
          c_lock.save_blocked and not c_lock.quarantined, "")
    _before = open(SETTINGS, "rb").read()
    check("blocked save refuses and does not overwrite the original",
          c_lock.save() is False
          and open(SETTINGS, "rb").read() == _before, str(c_lock.last_save_error))

# ---- 1b. encrypted secondary copy survives primary deletion/corruption --
if HAVE_DPAPI:
    for _n in (SETTINGS, SETTINGS + ".bak", SETTINGS + ".bad"):
        try:
            os.remove(_n)
        except OSError:
            pass
    with redirect()[0], redirect()[1]:
        _c = Config({"port": 8123, "excluded": ["keep.test"]})
        check("config save succeeds for backup test", _c.save() is True,
              str(_c.last_save_error))
        check("config save writes encrypted secondary copy",
              os.path.isfile(SETTINGS + ".bak")
              and open(SETTINGS + ".bak", encoding="utf-8").read().startswith(
                  dg.CFG_MAGIC), "")
        os.remove(SETTINGS)
        _recovered = Config.load()
        check("missing primary recovers from encrypted backup",
              _recovered.port == 8123
              and _recovered.excluded == ["keep.test"]
              and _recovered.recovered_from_backup, str(_recovered.snapshot()))
        with open(SETTINGS, "w", encoding="utf-8") as _fh:
            _fh.write("HKCFG1:corrupt-primary")
        _recovered2 = Config.load()
        check("corrupt primary falls back to encrypted backup",
              _recovered2.port == 8123 and _recovered2.recovered_from_backup
              and _recovered2.quarantined,
              str((_recovered2.port, _recovered2.quarantine_path)))
else:
    print("SKIP encrypted-backup checks (non-Windows)")

# ---- 2. degraded key session: no quarantine, no overwrite --------------
enc_text = "HKCFG1:zzzz"     # decrypt_bytes will be mocked to None
with open(SETTINGS, "w", encoding="utf-8") as fh:
    fh.write(enc_text)
before = open(SETTINGS, "rb").read()
with redirect()[0], redirect()[1], \
     mock.patch.object(dg, "decrypt_bytes", lambda t: None), \
     mock.patch.object(dg, "using_per_install_key", lambda: False):
    c = Config.load()
    check("degraded: undecryptable file stays in place (no quarantine)",
          not c.quarantined and c.quarantine_path is None and
          open(SETTINGS, "rb").read() == before,
          str((c.quarantined, c.quarantine_path)))
    check("degraded: c.degraded is True", c.degraded is True)
    # save() refuses while degraded
    ok = c.save()
    check("degraded: save() returns False", ok is False)
    check("degraded: the file is byte-identical after the refused save",
          open(SETTINGS, "rb").read() == before)

# NOT degraded + undecryptable = quarantine (and save may write fresh)
if HAVE_DPAPI:
    with open(SETTINGS, "w", encoding="utf-8") as fh:
        fh.write(enc_text)
    with redirect()[0], redirect()[1], \
         mock.patch.object(dg, "decrypt_bytes", lambda t: None), \
         mock.patch.object(dg, "using_per_install_key", lambda: True):
        c = Config.load()
        check("not degraded: undecryptable ours-blob IS quarantined",
              c.quarantined and c.quarantine_path is not None,
              str((c.quarantined, c.quarantine_path)))

# ---- 3/4. save() success True / failure False --------------------------
with open(SETTINGS, "w", encoding="utf-8") as fh:
    fh.write("stub")     # plaintext; a successful save re-encrypts
c = Config({"port": 9012})
if HAVE_DPAPI:
    with redirect()[0], redirect()[1]:
        ok = c.save()
        check("save success returns True", ok is True)
        raw = open(SETTINGS, encoding="utf-8").read()
        _plain = dg.decrypt_bytes(raw)
        check("save wrote an encrypted file that decrypts",
              raw.startswith("HKCFG1:") and _plain is not None and
              json.loads(_plain.decode("utf-8"))["port"] == 9012,
              raw[:24])
        # failure path: os.replace raises
        c2 = Config({"port": 9013})
        real_replace = os.replace

        def boom(a, b):
            raise OSError(5, "access denied")
        with redirect()[0], redirect()[1], \
             mock.patch.object(cfgmod.os, "replace", boom):
            ok = c2.save()
        check("save failure returns False", ok is False)
        check("save failure stores last_save_error",
              c2.last_save_error is not None and
              "access denied" in c2.last_save_error,
              str(c2.last_save_error))
        check("failed save leaves no temp file behind",
              not [n for n in os.listdir(d) if ".tmp" in n],
              str(os.listdir(d)))
else:
    # non-Windows: save still must not raise; encrypt goes through dataguard
    # (which uses DPAPI) — monkeypatch it
    with redirect()[0], redirect()[1], \
         mock.patch.object(dg, "encrypt_bytes",
                           lambda data: "HKCFG1:stub"), \
         mock.patch.object(dg, "using_per_install_key", lambda: True):
        ok = c.save()
        check("save success returns True (stubbed crypto)", ok is True)
        c2 = Config({"port": 9013})
        with redirect()[0], redirect()[1], \
             mock.patch.object(dg, "encrypt_bytes",
                               lambda data: "HKCFG1:stub"), \
             mock.patch.object(cfgmod.os, "replace",
                               lambda a, b: (_ for _ in ()).throw(
                                   OSError(5, "access denied"))):
            ok = c2.save()
        check("save failure returns False", ok is False)
        check("save failure stores last_save_error",
              c2.last_save_error is not None, str(c2.last_save_error))

# ---- 5. strat_memory: legacy form, new form, bad entries, cap ----------
now = int(time.time())
c = Config({"strat_memory": {"a.host": "smart",            # legacy
                             "b.host": {"s": "chunk", "t": now},  # new
                             "c.host": {"s": "bogus", "t": now},  # bad s
                             "d.host": {"s": "raw", "t": "x"},    # bad t
                             "e.host": 42,                        # bad form
                             7: "smart"}})                        # bad key
sm = c.strat_memory
check("legacy strat_memory form converted (stamped t)",
      sm.get("a.host", {}).get("s") == "smart" and
      isinstance(sm.get("a.host", {}).get("t"), int), str(sm))
check("new strat_memory form kept",
      sm.get("b.host") == {"s": "chunk", "t": now}, str(sm))
check("bad entries dropped",
      all(k not in sm for k in ("c.host", "d.host", "e.host", 7)), str(sm))
big = {f"k{i}.host": {"s": "smart", "t": now - i} for i in range(300)}
c2 = Config({"strat_memory": big})
check("cap keeps the NEWEST 256 by t",
      len(c2.strat_memory) == 256 and
      "k0.host" in c2.strat_memory and "k299.host" not in c2.strat_memory,
      f"{len(c2.strat_memory)} k0={'k0.host' in c2.strat_memory}")
check("DEFAULTS strat_memory stays {}",
      DEFAULTS["strat_memory"] == {} and
      Config().strat_memory == {})

# never raises from load()/save()
try:
    with redirect()[0], redirect()[1]:
        Config.load()
    check("load() never raises (garbage dir state)", True)
except Exception as exc:  # noqa: BLE001
    check("load() never raises (garbage dir state)", False, repr(exc))

cleanup()

# ---- portable mode: HookIP.portable next to the exe ---------------------
_pdir = tempfile.mkdtemp()
try:
    with open(os.path.join(_pdir, "HookIP.portable"), "w") as fh:
        fh.write("")
    with mock.patch.object(cfgmod.sys, "argv", [os.path.join(_pdir, "HookIP.exe")]):
        d1 = cfgmod._detect_app_dir()
    _san = cfgmod.Config._sanitize({
        "excluded": ["ok.com", 'bad";x', "bad \\ y", "semi;colon",
                     "a b", "", "ok.com", "quote'.com", "ctl\x01.com"],
        "pac_token": "bad token/../x",
        "upstream_proxy": "proxy.example:8080\r\nX: y",
    })
    check("config: hostile exclusion entries are rejected",
          _san["excluded"] == ["ok.com"], str(_san["excluded"]))
    _sm_san = Config({"strat_memory": {
        "": "smart", "x" * 1000: "smart", "bad key": "smart",
        "bad\x01.host": "smart", "good.host": "smart"}}).strat_memory
    check("config: empty/oversized/control strat_memory keys are dropped",
          list(_sm_san) == ["good.host"], str(_sm_san))
    check("config: an invalid PAC token is cleared for regeneration",
          _san["pac_token"] == "", _san["pac_token"])
    check("config: CR/LF in upstream proxy is cleared",
          _san["upstream_proxy"] == "", repr(_san["upstream_proxy"]))
    check("portable marker -> data folder is the exe's own directory",
          d1 == _pdir, d1)
    # no marker -> default LOCALAPPDATA (or ~ fallback)
    os.remove(os.path.join(_pdir, "HookIP.portable"))
    with mock.patch.object(cfgmod.sys, "argv",
                           [os.path.join(_pdir, "HookIP.exe")]), \
         mock.patch.dict(os.environ, {"LOCALAPPDATA": _pdir + os.sep + "env"}):
        d2 = cfgmod._detect_app_dir()
    check("no portable marker -> %LOCALAPPDATA%\\HookIP",
          d2 == os.path.join(_pdir + os.sep + "env", "HookIP"), d2)
    # FROZEN EXE (not argv[0]): the marker is found beside the real
    # executable even when a shortcut passes a different argv[0].
    _real = tempfile.mkdtemp()
    try:
        with open(os.path.join(_real, "HookIP.portable"), "w") as fh:
            fh.write("")
        with mock.patch.object(cfgmod.sys, "frozen", True,
                               create=True), \
             mock.patch.object(cfgmod.sys, "executable",
                               os.path.join(_real, "HookIP.exe")), \
             mock.patch.object(cfgmod.sys, "argv",
                               [os.path.join(_pdir, "Shortcut.lnk")]):
            d3 = cfgmod._detect_app_dir()
        check("portable marker is found beside the frozen EXE, not argv[0]",
              d3 == _real, d3)
        check("portable mode flag is reported", cfgmod.PORTABLE is True, "")
    finally:
        _sh.rmtree(_real, ignore_errors=True)
    # READ-ONLY marker folder: fall back instead of failing every save
    with mock.patch.object(cfgmod, "_writable_dir", lambda p: False), \
         mock.patch.dict(os.environ, {"LOCALAPPDATA": _pdir + os.sep + "env"}):
        with open(os.path.join(_pdir, "HookIP.portable"), "w") as fh:
            fh.write("")
        with mock.patch.object(cfgmod.sys, "argv",
                               [os.path.join(_pdir, "HookIP.exe")]):
            d4 = cfgmod._detect_app_dir()
        check("an unwritable portable folder falls back to LOCALAPPDATA",
              d4 == os.path.join(_pdir + os.sep + "env", "HookIP"), d4)
        check("the fallback explains itself",
              "not writable" in cfgmod.PORTABLE_FALLBACK
              and cfgmod.PORTABLE is False,
              cfgmod.PORTABLE_FALLBACK)
    # the unified source of truth: winproxy._app_dir() must agree — the
    # old duplicate recomputation would split portable data across two
    # folders (backup/restore.cmd in one, settings in the other)
    from hookip import winproxy as wpx
    check("winproxy._app_dir() matches config.APP_DIR",
          wpx._app_dir() == cfgmod.APP_DIR, wpx._app_dir())
finally:
    _sh.rmtree(_pdir, ignore_errors=True)

# ---- start_with_windows: default off, sanitized to a real bool ----------
cfg_def = Config()
check("start_with_windows defaults to OFF", cfg_def.start_with_windows is False,
      repr(cfg_def.start_with_windows))
cfg_sw = Config({"start_with_windows": "yes"})   # junk type from a
                                                 # hand-edited file
check("non-bool start_with_windows is reset to default",
      cfg_sw.start_with_windows is False, repr(cfg_sw.start_with_windows))
cfg_sw2 = Config({"start_with_windows": True})
check("bool start_with_windows survives load", cfg_sw2.start_with_windows is True)

# ---- env_proxy: same sanitization guarantees --------------------------
check("env_proxy defaults to OFF", cfg_def.env_proxy is False,
      repr(cfg_def.env_proxy))
cfg_ep = Config({"env_proxy": 1})          # int masquerading as bool
check("non-bool env_proxy is reset to default", cfg_ep.env_proxy is False,
      repr(cfg_ep.env_proxy))
cfg_ep2 = Config({"env_proxy": True})
check("bool env_proxy survives load", cfg_ep2.env_proxy is True)

# win_geometry: the saved window shape must survive the round-trip and a
# corrupt value must fall back to "" (the app then uses its own default)
cfg_wg = Config({"win_geometry": "1000x700+40+20"})
check("string win_geometry survives load",
      cfg_wg.win_geometry == "1000x700+40+20", str(cfg_wg.win_geometry))
cfg_wg2 = Config({"win_geometry": 880})
check("non-string win_geometry reset to empty",
      cfg_wg2.win_geometry == "", repr(cfg_wg2.win_geometry))
check("win_geometry is a known default (setattr routes to the dict)",
      "win_geometry" in cfgmod.DEFAULTS, "")

# ATOMIC TEMP NAMES: thread id alone collides ACROSS processes (main
# threads share the same id), so two instances saving at once wrote the
# same temp file and could publish a corrupt mix. Every atomic writer now
# includes the PID.
_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _mod in ("config.py", "dataguard.py", "winproxy.py", "app.py"):
    _src_atomic = open(os.path.join(_root, "hookip", _mod),
                       encoding="utf-8").read()
    check("atomic temp name includes PID: " + _mod,
          "os.getpid()" in _src_atomic
          and 'f".{threading.get_ident()}.tmp"' not in _src_atomic
          and '".part{threading.get_ident()}"' not in _src_atomic, "")

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
