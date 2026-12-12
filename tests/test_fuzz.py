"""Deterministic fuzz coverage for the parsers that see untrusted bytes.

Not a network test: ClientHello parsing/fragmenting, upstream-proxy config
parsing and chunked DoH decoding all consume bytes from the network or the
Settings field — none may raise an unexpected exception on garbage input.
Run: python tests/test_fuzz.py"""
import os
import random
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import doh as dohmod
from hookip import proxy as proxymod
from hookip import tlsfrag


RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name +
          (" " + str(extra) if (extra and not cond) else ""), flush=True)


# ---- 1. ClientHello parser/fragmenter never crashes on random bytes ----
rnd = random.Random(0xC0FFEE)
bad = []
for i in range(2500):
    n = rnd.randrange(0, 260)
    blob = bytes(rnd.randrange(256) for _ in range(n))
    try:
        tlsfrag.parse_client_hello(blob)
        tlsfrag.parse_client_hello(blob, allow_partial=True)
        tlsfrag.hello_needed(blob)
        for strategy in ("smart", "chunk", "random"):
            parts = tlsfrag.fragment(
                blob, strategy,
                rnd.choice((0, 1, 2, 5, 255, -3, float("inf"),
                            float("nan"), 10 ** 100)))  # pyright: ignore[reportArgumentType]
            if b"".join(parts) != blob:
                bad.append((i, strategy, "bytes lost"))
                break
    except Exception as exc:  # noqa: BLE001 — the fuzz assertion
        bad.append((i, type(exc).__name__, str(exc)[:80]))
        break
check("fuzz: random bytes never crash the ClientHello parser", not bad,
      str(bad[:3]))
check("fuzz: every strategy preserves every byte (round-trip)", not bad,
      str(bad[:3]))


# ---- 2. upstream config parsing never raises on random Settings text ---
alphabet = "abcdefghijklmnopqrstuvwxyz0123456789.:@[]/?- _\t\r\n%"
bad2 = []
for i in range(2500):
    s = "".join(rnd.choice(alphabet) for _ in range(rnd.randrange(0, 60)))
    try:
        host, port = proxymod._upstream_target(s)
        if not (1 <= int(port) <= 65535):
            bad2.append((i, s, port))
            break
        proxymod.upstream_field_error(s)
        proxymod._upstream_creds(s)
        proxymod._upstream_auth_header(s)
        proxymod._masked_up(s)
    except Exception as exc:  # noqa: BLE001 — the fuzz assertion
        bad2.append((i, type(exc).__name__, str(exc)[:80]))
        break
check("fuzz: random Upstream-proxy strings never crash the parser", not bad2,
      str(bad2[:3]))


# ---- 3. chunked DoH decoder only returns bytes/None or ResolveError -----
bad3 = []
for i in range(2000):
    blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 180)))
    try:
        out = dohmod._dechunk(blob)
        if out is not None and not isinstance(out, (bytes, bytearray)):
            bad3.append((i, "non-bytes result", type(out).__name__))
            break
    except dohmod.ResolveError:
        pass                 # malformed chunk header: the documented refusal
    except Exception as exc:  # noqa: BLE001 — the fuzz assertion
        bad3.append((i, type(exc).__name__, str(exc)[:80]))
        break
check("fuzz: chunked DoH decoder never leaks an unexpected exception",
      not bad3, str(bad3[:3]))


# ---- 4. settings JSON never crashes the sanitizer ----------------------
from hookip import config as cfgmod

vals = [None, True, False, 0, 1, -1, 65536, 1.5, "x", "", [], [1],
        {"a": 1}, b"x", float("nan")]
bad4 = []
for i in range(1500):
    data = {}
    for k in rnd.sample(list(cfgmod.DEFAULTS), rnd.randrange(0,
                                                           len(cfgmod.DEFAULTS))):
        data[k] = rnd.choice(vals)
    try:
        cfg = cfgmod.Config(data)
        snap = cfg.snapshot()
        if not isinstance(snap, dict):
            bad4.append((i, "non-dict snapshot"))
            break
        if not isinstance(snap.get("excluded"), list) or not all(
                isinstance(x, str) for x in snap["excluded"]):
            bad4.append((i, "bad excluded type", snap.get("excluded")))
            break
    except Exception as exc:  # noqa: BLE001 — the fuzz assertion
        bad4.append((i, type(exc).__name__, str(exc)[:80]))
        break
check("fuzz: malformed settings JSON never crashes the sanitizer", not bad4,
      str(bad4[:3]))
check("fuzz: sanitized excluded list stays a list of strings",
      not bad4, str(bad4[:3]))


# ---- 5. window placement never escapes the virtual desktop ------------
from hookip import app as appmod
from hookip import winproxy as wpx

bad5 = []
for i in range(2000):
    plan = appmod._display_profile(
        rnd.choice((0, 320, 800, 1280, 1920, 3840)),
        rnd.choice((0, 360, 600, 720, 994, 2160)),
        rnd.choice((1.0, 1.25, 1.5, 1.75, 2.0, "x", float("nan"))),  # pyright: ignore[reportArgumentType]
        rnd.choice((True, False)),
        rnd.choice((0, -1920, -3840, 100)),
        rnd.choice((0, -200, 50)),
        rnd.choice((0, 1280, 1920, 3840)),
        rnd.choice((0, 720, 1080, 2160)))
    saved = "%dx%d%+d%+d" % (
        rnd.choice((0, 1, 200, 880, 5000)),
        rnd.choice((0, 1, 200, 780, 5000)),
        rnd.choice((-5000, -1900, 0, 100, 9999)),
        rnd.choice((-5000, -100, 0, 100, 9999)))
    try:
        got = appmod._fit_window(plan, saved)
        import re as _re
        m = _re.match(r"^(\d+)x(\d+)(?:([+-]\d+)([+-]\d+))?$", got)
        if not m:
            bad5.append((i, saved, got, "syntax"))
            break
        gw, gh = int(m.group(1)), int(m.group(2))
        if not (plan["min_w"] <= gw <= plan["max_w"]
                and plan["min_h"] <= gh <= plan["max_h"]):
            bad5.append((i, saved, got, "size", plan))
            break
        if m.group(3):
            x, y = int(m.group(3)), int(m.group(4))
            # the launch window is CENTRED, and the centre is clamped INTO
            # this monitor's work area (it can grow past the virtual
            # desktop when the monitor's work area sits at its edge), so
            # the honest bound is the work area itself
            vx = plan["work_x"]
            vy = plan["work_y"]
            vw = plan["work_w"]
            vh = plan["work_h"]
            if (x + 120 < vx or x > vx + vw - 120
                    or y + 60 < vy or y > vy + vh - 60):
                bad5.append((i, saved, got, "off-screen", plan))
                break
    except Exception as exc:  # noqa: BLE001 — the fuzz assertion
        bad5.append((i, type(exc).__name__, str(exc)[:80]))
        break
check("fuzz: window placement stays inside the virtual screen and size cap",
      not bad5, str(bad5[:2]))


# ---- 6. restore.cmd values round-trip through the Python parser -------
import tempfile as _tf
import unittest.mock as _mock

bad6 = []
_d = _tf.mkdtemp(prefix="hookip_cmdfuzz_")
_rc = os.path.join(_d, "restore.cmd")
_alpha = ("abcdefghijklmnopqrstuvwxyz0123456789"
          "%&|<>^()[];*:/. _+-")   # no '@': strip_creds treats it as
                                    # userinfo and drops the whole value
try:
    for i in range(500):
        vals = {
            "ProxyEnable": rnd.choice((0, 1)),
            "ProxyServer": "".join(rnd.choice(_alpha)
                                   for _ in range(rnd.randrange(0, 28)))
                            or None,
            "ProxyOverride": "".join(rnd.choice(_alpha)
                                     for _ in range(rnd.randrange(0, 28)))
                              or None,
            "AutoConfigURL": "".join(rnd.choice(_alpha)
                                     for _ in range(rnd.randrange(0, 28)))
                              or None,
        }
        writes = []
        with _mock.patch.object(wpx, "RESTORE_CMD", _rc), \
                _mock.patch.object(wpx, "_read_conn_blob", lambda: b""), \
                _mock.patch.object(wpx, "_conn_flags", lambda: None), \
                _mock.patch.object(wpx, "_write",
                                   lambda v: writes.append(dict(v))):
            wpx._write_restore_cmd(vals)
            if not wpx.restore_from_cmd() or len(writes) != 1:
                bad6.append((i, "parse fail"))
                break
        got = writes[0]
        for k in ("ProxyServer", "ProxyOverride", "AutoConfigURL"):
            source = (wpx.strip_creds(vals[k]) if k == "ProxyServer"
                      else vals[k]) if vals[k] else None
            # the parser undoes the batch escaping, so the round trip
            # must yield the SOURCE value, not the on-disk escaped form
            expect = source
            if got.get(k) != expect:
                bad6.append((i, k, vals[k], got.get(k), expect))
                break
        if bad6:
            break
finally:
    import shutil as _sh
    _sh.rmtree(_d, ignore_errors=True)
check("fuzz: restore.cmd values survive write -> parse -> sanitize",
      not bad6, str(bad6[:2]))


# ---- 7. log retention: age and count bounds never eat live/foreign files
from hookip import logutil as logmod

_bad7 = []
_ld = tempfile.mkdtemp(prefix="hookip_retention_fuzz_")
try:
    _now = time.time()
    _names = {
        "hookip_current.hlog": _now,
        "hookip_recent.hlog": _now - 3600.0,
        "hookip_old.hlog": _now - 90 * 86400.0,
        "hookip_legacy.log": _now - 90 * 86400.0,
        "hookip_migrating.log.migrating": _now - 90 * 86400.0,
        "foreign.txt": _now - 90 * 86400.0,
    }
    for _n, _t in _names.items():
        _p = os.path.join(_ld, _n)
        with open(_p, "wb") as _fh:
            _fh.write(b"x")
        os.utime(_p, (_t, _t))
    _gone = logmod.purge_old_logs(_ld, 30, keep="hookip_current.hlog")
    _left = set(os.listdir(_ld))
    if "hookip_old.hlog" in _left:
        _bad7.append(("old hlog survived", sorted(_left)))
    if "hookip_legacy.log" in _left or             "hookip_migrating.log.migrating" in _left:
        _bad7.append(("legacy leftovers survived", sorted(_left)))
    if "hookip_current.hlog" not in _left:
        _bad7.append(("CURRENT session deleted", sorted(_left)))
    if "foreign.txt" not in _left:
        _bad7.append(("foreign file deleted", sorted(_left)))
    if not isinstance(_gone, list):
        _bad7.append(("bad return type", type(_gone).__name__))
    # count cap: only hookip_*.log/.hlog are candidates
    for _i in range(8):
        _p = os.path.join(_ld, "hookip_marathon_%02d.hlog" % _i)
        with open(_p, "wb") as _fh:
            _fh.write(b"x")
        os.utime(_p, (_now - _i, _now - _i))
    logmod.Log.prune_session_files(_ld, keep=3)
    _left2 = sorted(n for n in os.listdir(_ld)
                    if n.startswith("hookip_") and
                    n.endswith((".hlog", ".log", ".log.migrating")))
    if len(_left2) > 3 + 1:      # keep=3 plus the protected current file
        _bad7.append(("count cap exceeded", _left2))
    if "hookip_recent.hlog" not in os.listdir(_ld) and             "hookip_current.hlog" not in os.listdir(_ld):
        _bad7.append(("newest files lost", sorted(os.listdir(_ld))))
finally:
    import shutil as _sh7
    _sh7.rmtree(_ld, ignore_errors=True)
check("fuzz: log retention removes only aged hookip files",
      not _bad7, str(_bad7[:2]))


print()
print("Summary: %d/%d passed" % (sum(1 for _, c in RESULTS if c),
                                 len(RESULTS)))
sys.exit(0 if all(c for _, c in RESULTS) else 1)
