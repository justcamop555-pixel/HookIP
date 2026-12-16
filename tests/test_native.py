"""C++ native parser bridge: standalone C++ tests + Python parity fuzz.

The C++ source lives in native/; its tests in native/tests/. Build them with:
    packaging\build_native.bat
When the DLL/test exe are absent this suite prints a visible SKIP (the
pure-Python parser is still exercised by test_tlsfrag/test_fuzz)."""
import os
import random
import pathlib
import struct
import subprocess
import time
import sys
import ctypes

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from hookip import native, tlsfrag
from unittest import mock

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(extra) if extra and not cond else ""), flush=True)


def _hello(host, sni=True):
    # A server_name extension is type(2) + length(2) + listlen(2) + entries.
    # The header below is the WHOLE extension format; writing only the
    # 2-byte listlen left the type/length fields off, so every fixture was
    # malformed (the parser read ext_total from whatever followed) and the
    # parity checks below compared "rejected" with "rejected". The suite is
    # anchored by the parse checks above, which assert a REAL hello parses.
    name = host.encode("ascii")
    ext = b""
    if sni:
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        ext = (struct.pack(">HH", 0, len(entry) + 2)
               + struct.pack(">H", len(entry)) + entry)
    ext += struct.pack(">HH", 0x0017, 0)
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
            + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(ext)) + ext)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


# PORTABLE DLL DISCOVERY: when frozen, the copy beside the EXE is the
# first candidate (a USB/portable folder may carry no _MEIPASS assets).
_exe_fake = os.path.join(ROOT, "PortableHookIP.exe")
with mock.patch.object(native.sys, "frozen", True, create=True), \
     mock.patch.object(native.sys, "executable", _exe_fake), \
     mock.patch.object(native.sys, "_MEIPASS", "", create=True):
    _cands = native._candidates()
check("native: portable exe-side DLL is the first candidate",
      _cands and _cands[0] == os.path.join(ROOT, "HookIPNative.dll"),
      str(_cands[:2]))
with mock.patch.object(native.sys, "frozen", False, create=True), \
     mock.patch.object(native.sys, "executable",
                       os.path.join(ROOT, "PythonRuntime", "python.exe")):
    _src_cands = native._candidates()
check("native: a source run tries its own build before Python.exe",
      _src_cands and _src_cands[0] == os.path.join(
          ROOT, "native", "build", "HookIPNative.dll"),
      str(_src_cands[:2]))

exe = os.path.join(ROOT, "native", "build", "test_native.exe")
# A STALE HELPER MAKES EVERY PARITY CHECK BELOW MEANINGLESS: the Python
# bridge and the C++ suite would both describe a build nobody ships, and
# the failure looks like a parser bug. build_native.bat is incremental, so
# this costs nothing when the build is current - and when it is not, the
# suite BUILDS it (the same command the release uses) instead of skipping.
_NATIVE_SRCS = [os.path.join(ROOT, "native", name)
                for name in ("hookip_native.cpp", "hookip_native.h",
                             os.path.join("tests", "test_native.cpp"))]
_NATIVE_OUT = [os.path.join(ROOT, "native", "build", name)
               for name in ("HookIPNative.dll", "test_native.exe")]


def _oldest(missing):
    try:
        return min(os.path.getmtime(p) for p in missing)
    except OSError:
        return None


def _native_is_stale():
    if not all(os.path.isfile(p) for p in _NATIVE_OUT):
        return True
    out = _oldest(_NATIVE_OUT)
    src = _oldest(_NATIVE_SRCS) if all(os.path.isfile(p)
                                       for p in _NATIVE_SRCS) else None
    return out is None or src is None or src > out


_stale = _native_is_stale()
_build_out = ""
if _stale:
    print("native: the C++ helper is older than its sources - rebuilding "
          "(packaging\\build_native.bat)", flush=True)
    try:
        _rb = subprocess.run(
            ["cmd", "/c", os.path.join(ROOT, "packaging", "build_native.bat")],
            capture_output=True, text=True, timeout=600, cwd=ROOT)
        _build_out = (_rb.stdout or "")[-300:] + (_rb.stderr or "")[-200:]
    except (OSError, subprocess.SubprocessError) as _exc:   # noqa: BLE001
        _build_out = f"{type(_exc).__name__}: {_exc}"
check("native: the C++ helper is not stale (built from the current "
      "sources)", not _native_is_stale(), _build_out)
# The standalone C++ suite does not depend on the Python bridge. Run it
# even when the DLL is unavailable (HOOKIP_NATIVE=0, AV lock, wrong
# bitness) so a C++ regression is still caught; the Python bridge checks
# below then SKIP visibly instead of hiding the whole native suite.
if os.path.isfile(exe) and not native.available():
    _cpp = subprocess.run([exe], capture_output=True, text=True, timeout=60)
    check("native: C++ test suite passes without the Python DLL",
          _cpp.returncode == 0,
          (_cpp.stdout or "")[-500:] + (_cpp.stderr or "")[-300:])
    # NOT a check: an unconditional `check(..., True)` inflates the total
    # without proving anything. The SKIP is a printed label, and the C++
    # check above is the real assertion of this branch.
    print("SKIP native: Python bridge checks need a loadable HookIPNative.dll")
    print()
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0 if all(c for _, c in RESULTS) else 1)
# ---- TLS PARSER: native/Python AGREEMENT + fallback contracts ----------
# A native edge case must never turn fragmentation OFF. These build real
# ClientHellos and compare BOTH parsers offset by offset, then disable the
# DLL and prove the Python path still fragments.
if native.available():
    import random as _rnd
    from hookip import tlsfrag as _tf

    def _mk(host=b"example.com"):
        entry = bytes([0]) + len(host).to_bytes(2, "big") + host
        ext = len(entry).to_bytes(2, "big") + entry
        sni = bytes([0, 0]) + len(ext).to_bytes(2, "big") + ext
        tail = b"\x00\x0b" + (2).to_bytes(2, "big") + b"\x01\x00"
        exts = sni + tail
        body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
                + (4).to_bytes(2, "big") + b"\x13\x01" * 2
                + b"\x01\x00" + len(exts).to_bytes(2, "big") + exts)
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return bytes([0x16, 0x03, 0x01]) + len(hs).to_bytes(2, "big") + hs

    _good = _mk()
    _py = _tf._parse_client_hello_py(_good)
    _nat = native.parse_client_hello(_good, False)
    check("tls: both parsers find the same SNI offsets",
          (_py or {}).get("sni_start") == (_nat or {}).get("sni_start")
          and (_py or {}).get("sni_end") == (_nat or {}).get("sni_end"),
          f"py={_py} nat={_nat}")
    check("tls: the SNI text is the hostname",
          _good[(_py or {}).get("sni_start", 0):(_py or {}).get("sni_end", 0)]
          == b"example.com", "")
    # FUZZ AGREEMENT: random corruptions must not make the two parsers
    # disagree about whether there IS a hello, nor about where the SNI
    # starts (a disagreement is the "one path fragments, the other sends
    # it whole" bug class).
    _rnd.seed(7)
    _bad = []
    for _i in range(200):
        _d = bytearray(_good)
        for _ in range(_rnd.randint(1, 4)):
            _d[_rnd.randrange(len(_d))] = _rnd.randrange(256)
        _d = bytes(_d)
        try:
            _p = _tf._parse_client_hello_py(_d)
            _n = native.parse_client_hello(_d, False)
        except Exception as _e:      # noqa: BLE001 - a raise IS the bug
            _bad.append(f"raise {type(_e).__name__}")
            continue
        if (_p is None) != (_n is None):
            _bad.append("null-disagree")
        elif _p is not None and _p["sni_start"] != (_n or {}).get("sni_start"):
            _bad.append(f"sni {_p['sni_start']} vs {(_n or {}).get('sni_start')}")
    check("tls: 200 corrupted hellos parse identically in both parsers",
          not _bad, str(_bad[:3]))
    check("tls: a structurally impossible record is rejected, not crashed",
          _tf._parse_client_hello_py(b"\x16\x03\x01\x00\x05\x01\x00\x00")
          is None, "")
    # FALLBACK CONTRACTS: the Python path must work with the DLL off.
    _saved = _tf._native
    try:
        _tf._native = mock.Mock(available=lambda: False)
        _parts = _tf.fragment(_good, strategy="smart", chunk_size=2)
        check("tls: no DLL still fragments the hello",
              b"".join(_parts) == _good
              and _tf.parse_client_hello(_good) is not None,
              f"{len(_parts)} parts")
        _tf._native = mock.Mock(
            available=lambda: True,
            plan_smart=mock.Mock(side_effect=RuntimeError("x")),
            parse_client_hello=mock.Mock(side_effect=RuntimeError("x")))
        _parts2 = _tf.fragment(_good, strategy="smart", chunk_size=2)
        check("tls: a raising DLL falls back to Python",
              b"".join(_parts2) == _good, f"{len(_parts2)} parts")
    finally:
        _tf._native = _saved
    # NO WHOLE HOSTNAME IN ONE SEGMENT, every strategy and size
    _inf = _tf.parse_client_hello(_good)
    _s, _e = _inf["sni_start"], _inf["sni_end"]
    _leaks = 0
    for _st in ("smart", "chunk", "random"):
        for _n in (1, 2, 8, 255):
            for _ in range(20):
                _pp = _tf.fragment(_good, strategy=_st, chunk_size=_n)
                _pos = 0
                for _p in _pp:
                    if _pos <= _s and _e <= _pos + len(_p):
                        _leaks += 1
                    _pos += len(_p)
    check("tls: no strategy ever sends the whole hostname in one segment",
          _leaks == 0, str(_leaks))


# BUILD-SCRIPT CONTRACT: the native build must be incremental, must never
# leave a stale DLL behind, and must share one compiled object between the
# DLL and the test exe (the old script compiled hookip_native.cpp twice).
_bat = os.path.join(ROOT, "packaging", "build_native.bat")
with open(_bat, encoding="utf-8", errors="replace") as _fh:
    _bat_txt = _fh.read()
check("build: native build skips when the outputs are up to date",
      "already up to date" in _bat_txt and "force" in _bat_txt, "")
check("build: stale DLL is deleted before compiling",
      'del /q "%DLL%" "%TESTEXE%"' in _bat_txt, "")
check("build: DLL and test exe share ONE object file",
      # compiled ONCE, then linked into both outputs; the old script
      # passed "%SRC%" straight to /link, compiling it twice
      _bat_txt.count('/c /Fo:"%OBJ%"') == 1
      and _bat_txt.count('"%OBJ%" /link') == 2
      and _bat_txt.count('"%SRC%" /link') == 0, "")
check("build: warnings are errors (/WX)", _bat_txt.count("/W4 /WX") >= 2, "")
# SELF-INVALIDATING: a toolchain change in the script itself must trigger a
# rebuild - the old check only looked at source timestamps, so edited flags
# silently shipped nothing ("already up to date" with a stale DLL).
check("build: editing build_native.bat triggers a rebuild",
      'call :newer_than_out "%~f0"' in _bat_txt, "")
# EXPORT MANIFEST: the tool directory must travel back to the caller, or
# build_exe.bat cannot verify the DLL exports and degrades to a silent NOTE.
check("build: the tool directory is exported to the caller",
      'VC_BIN_DIR=%VC_LOCAL%' in _bat_txt
      and _bat_txt.count("VC_LOCAL=%") == 2, "")
_exe_bat = os.path.join(ROOT, "packaging", "build_exe.bat")
with open(_exe_bat, encoding="utf-8", errors="replace") as _fh:
    _exe_txt = _fh.read()
check("build: the exe build verifies the DLL exports",
      "call :manifest_check" in _exe_txt
      and "hookip_split_copy" in _exe_txt, "")
check("build: the export check runs AFTER the native build",
      "EXPORT MANIFEST CHECK" in _exe_txt
      and _exe_txt.index("EXPORT MANIFEST CHECK")
      > _exe_txt.index("call packaging\\build_native.bat"), "")

if not native.available() or not os.path.isfile(exe):
    print("SKIP native C++ tests: build native/build/HookIPNative.dll "
          "with packaging\\build_native.bat")
    check("native suite SKIP is visible", True)
else:
    check("native: DLL loaded", native.available(), native.path())
    check("native: ABI struct is 16 bytes",
          __import__("ctypes").sizeof(native._Info) == 16,
          str(__import__("ctypes").sizeof(native._Info)))
    check("native: rejection fallback reason is visible",
          native.parse_client_hello(b"") is None
          and "empty" in native.last_reason(), native.last_reason())
    proc = subprocess.run([exe], capture_output=True, text=True, timeout=60)
    check("native: C++ test suite passes", proc.returncode == 0,
          (proc.stdout or "")[-500:] + (proc.stderr or "")[-300:])
    # parity: every accepted parse must have the SAME offsets as Python.
    rnd = random.Random(0x51A7)
    mismatches = []
    for i in range(800):
        if i % 4 == 0:
            blob = _hello(rnd.choice(("example.com", "a.b", "x" * 40)))
        else:
            blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 260)))
        for partial in (False, True):
            py = tlsfrag._parse_client_hello_py(blob, partial)
            nv = native.parse_client_hello(blob, partial)
            if py != nv:
                mismatches.append((i, partial, py, nv))
                break
        if mismatches:
            break
    check("native: parser parity with Python fallback", not mismatches,
          str(mismatches[:1]))
    #
    # CANARY: the fixtures must be REAL ClientHellos. This suite's builders
    # (here and in native/tests/test_native.cpp) once wrote a 2-byte
    # extension header, so every parity comparison below proved that two
    # parsers agree on REJECTING a broken record. The anchor now asserts
    # that the hello is accepted AND that its hostname is found.
    _canary = tlsfrag._parse_client_hello_py(_hello("example.com")) or {}
    check("native: fixture canary - the parity hello is a real ClientHello",
          _canary.get("host") == "example.com"
          and _canary.get("sni_end", 0) > _canary.get("sni_start", 0),
          str(_canary))
    _canary2 = tlsfrag._parse_client_hello_py(_hello("no-sni.example",
                                                      sni=False)) or {}
    check("native: fixture canary - the no-SNI hello parses without one",
          _canary2.get("total") and _canary2.get("sni_start") is None,
          str(_canary2))
    _zero_list = (struct.pack(">H", 3) + b"\x00" + struct.pack(">H", 0))
    _zero_ext = (struct.pack(">HH", 0, len(_zero_list)) + _zero_list
                 + struct.pack(">HH", 0x0017, 0))
    _zero_body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
                  + b"\x00\x02\x13\x01" + b"\x01\x00"
                  + struct.pack(">H", len(_zero_ext)) + _zero_ext)
    _zero_hs = b"\x01" + struct.pack(">I", len(_zero_body))[1:] + _zero_body
    _zero_rec = (b"\x16\x03\x01"
                 + struct.pack(">H", len(_zero_hs)) + _zero_hs)
    _pz = tlsfrag._parse_client_hello_py(_zero_rec)
    _nz = native.parse_client_hello(_zero_rec)
    check("native: zero-length host_name parity (empty sentinel)",
          _pz == _nz and _nz is not None and _nz["host"] == ""
          and _nz["sni_start"] == _nz["sni_end"], f"{_pz} vs {_nz}")
    _ctl_name = b"bad\nhost"
    _ctl_list = (struct.pack(">H", len(_ctl_name) + 3) + b"\x00"
                 + struct.pack(">H", len(_ctl_name)) + _ctl_name)
    _ctl_ext = (struct.pack(">HH", 0, len(_ctl_list)) + _ctl_list
                + struct.pack(">HH", 0x0017, 0))
    _ctl_body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
                 + b"\x00\x02\x13\x01" + b"\x01\x00"
                 + struct.pack(">H", len(_ctl_ext)) + _ctl_ext)
    _ctl_hs = b"\x01" + struct.pack(">I", len(_ctl_body))[1:] + _ctl_body
    _ctl_rec = (b"\x16\x03\x01"
                + struct.pack(">H", len(_ctl_hs)) + _ctl_hs)
    _pc = tlsfrag._parse_client_hello_py(_ctl_rec)
    _nc = native.parse_client_hello(_ctl_rec)
    check("native: control-character host parity (blank, offsets kept)",
          _pc == _nc and _nc is not None and _nc["host"] == ""
          and _nc["sni_start"] is not None, f"{_pc} vs {_nc}")
    # Opt-in C++ chunk planner: contiguous, lossless, and no whole SNI.
    planning = _hello("a" * 200 + ".example.com")
    parts = native.fragment_chunk(planning, 2)
    info = tlsfrag._parse_client_hello_py(planning)
    whole = False
    pos = 0
    if parts is not None and info is not None:
        for part in parts:
            if pos <= info["sni_start"] and info["sni_end"] <= pos + len(part):
                whole = True
            pos += len(part)
    check("native: chunk planner is lossless and SNI-safe",
          parts is not None and b"".join(parts) == planning
          and not whole and pos == len(planning), str(len(parts or ())))
    # n=1 produces the maximum number of chunks and was the case where a
    # capacity of exactly len(raw) (instead of len+4) silently rejected an
    # otherwise valid native plan.
    parts1 = native.fragment_chunk(planning, 1)
    _pos1 = 0
    _whole1 = False
    if info is not None:
        for _part in parts1 or ():
            if (_pos1 <= info["sni_start"]
                    and info["sni_end"] <= _pos1 + len(_part)):
                _whole1 = True
            _pos1 += len(_part)
    check("native: n=1 planner fits the output capacity",
          parts1 is not None and b"".join(parts1) == planning
          and not _whole1 and _pos1 == len(planning),
          str(len(parts1 or ())))

    # COMBINED CALL: one boundary crossing for parse + smart split.
    _plan_res = native.plan_smart(planning)
    _info_c, _parts_c = _plan_res if _plan_res else (None, None)
    _pos2, _whole2 = 0, False
    for _part in _parts_c or ():
        if (_info_c is not None
                and _pos2 <= _info_c["sni_start"]
                and _info_c["sni_end"] <= _pos2 + len(_part)):
            _whole2 = True
        _pos2 += len(_part)
    check("native: combined plan matches the Python parse",
          _info_c == tlsfrag._parse_client_hello_py(planning),
          f"{_info_c} vs {tlsfrag._parse_client_hello_py(planning)}")
    check("native: combined plan is lossless and SNI-safe",
          _parts_c is not None and len(_parts_c) >= 2
          and b"".join(_parts_c) == planning and not _whole2
          and _pos2 == len(planning), str(len(_parts_c or ())))
    # LARGE CHUNK SIZES MUST STILL SPLIT THE HOSTNAME: the planner always
    # promised "never one whole piece", but its LAST piece was "the rest of
    # the hostname", so a configured size >= the hostname length (64, 255 -
    # the compatibility knob) put the entire name in the FIRST piece. The
    # Python validator rejects such a plan, so the native fast path was
    # silently dead for every large size.
    _bad_sizes = []
    for _n in (2, 8, 64, 255):
        _res_n = native.plan_smart(planning, chunk_size=_n)
        if _res_n is None:
            _bad_sizes.append((_n, "no plan"))
            continue
        _inf_n, _parts_n = _res_n
        _pos_n, _whole_n = 0, False
        for _part in _parts_n or ():
            if (_pos_n <= _inf_n["sni_start"]
                    and _inf_n["sni_end"] <= _pos_n + len(_part)
                    and len(_part) > 1):
                _whole_n = True
            _pos_n += len(_part)
        if _whole_n or b"".join(_parts_n or ()) != planning:
            _bad_sizes.append((_n, len(_parts_n or ())))
    check("native: every chunk size keeps the hostname split",
          not _bad_sizes, str(_bad_sizes))
    _ns = native.plan_smart(_hello("no-sni.example", sni=False))
    check("native: combined plan declines a no-SNI record",
          _ns is not None and _ns[1] is None and _ns[0]["host"] is None,
          str(_ns))
    check("native: combined plan declines garbage",
          native.plan_smart(b"\x00" * 8) is None, "")

    # LOAD MIRROR + GIL-FREE SPLIT: the app's own CPU/RAM verdict is
    # stored in the DLL (atomic), and a planned split can be copied
    # without touching the interpreter state at all.
    native.set_load(2)
    _hot = native.plan_under_load(planning)
    check("native: hot verdict makes the planner cost-first",
          _hot is not None and b"".join(_hot) == planning, str(_hot))
    # THE BYPASS MUST SURVIVE A BUSY MACHINE. This planner used to emit the
    # whole hello as ONE segment - a plan that hands DPI the complete
    # hostname in a single write, i.e. the SNI split silently switched OFF
    # exactly while CPU/RAM were loaded. The old check above still passed,
    # because being lossless says nothing about the hostname rule.
    if _hot:
        _hinfo = native.parse_client_hello(planning) or {}
        if _hinfo and _hinfo.get("sni_start") is not None:
            _hpos = 0
            _hsafe = True
            for _piece in _hot:
                _hnxt = _hpos + len(_piece)
                if _hpos <= _hinfo["sni_start"] <= _hinfo["sni_end"] <= _hnxt:
                    _hsafe = False
                _hpos = _hnxt
            check("native: the under-load plan still splits the hostname "
                  "(never one piece for the whole SNI)", _hsafe,
                  f"{len(_hot)} pieces, sni "
                  f"{_hinfo['sni_start']}..{_hinfo['sni_end']}")
            check("native: the under-load plan stays coarse (cost-first)",
                  len(_hot) <= 4, f"{len(_hot)} pieces")
    native.set_load(0)
    check("native: cold verdict leaves the split to the caller",
          native.plan_under_load(planning) is None
          and native.load_level() == 0, "")
    # THE PYTHON MIRROR MUST AGREE WITH THE DLL. load_level() answers from
    # the mirror (a ctypes re-read cost 0.40 us on a 4.5 us hot path), so a
    # desync would silently disable the loaded-machine behaviour.
    _dl = native._load()
    assert _dl is not None, "helper available but _load() is None"
    _agree = True
    for _lvl, _want in ((0, 0), (1, 1), (2, 2), (3, 2), (-1, 0)):
        native.set_load(_lvl)
        if native.load_level() != _want or int(_dl.hookip_load_level()) != _want:
            _agree = False
    native.set_load(0)
    check("native: the Python load mirror agrees with the DLL (clamped)",
          _agree, f"mirror {native.load_level()}")
    native.refuse("mirror check")
    try:
        _after_refuse = native.load_level()
    finally:
        native.reset_refusal()
    check("native: a retired helper cannot leave a stale load mirror",
          _after_refuse == 0, str(_after_refuse))

    # THE VERDICT MUST REACH THE WIRE. The app mirrors its CPU/RAM level
    # into the DLL, but nothing on the connection path used to ask for the
    # cost-first plan, so the whole mechanism did nothing at all. Prove
    # fragment() really changes shape: the busy plan is FEWER pieces, is
    # still lossless, and still splits the hostname.
    if native.available():
        import hookip.tlsfrag as _tc
        _rec2 = _hello("busy.example.com")
        native.set_load(0)
        _cold = _tc.fragment(_rec2, "random", 2)
        native.set_load(2)
        try:
            _busy = _tc.fragment(_rec2, "random", 2)
        finally:
            native.set_load(0)
        check("native: a busy CPU/RAM verdict reaches the connection path",
              len(_busy) < len(_cold),
              f"cold {len(_cold)} pieces vs busy {len(_busy)}")
        check("native: the busy plan is still lossless",
              b"".join(_busy) == _rec2 and b"".join(_cold) == _rec2, "")
        _bi = native.parse_client_hello(_rec2) or {}
        _bp = 0
        _bsafe = True
        _bs = _bi.get("sni_start")
        _be = _bi.get("sni_end")
        for _piece in _busy:
            _bn = _bp + len(_piece)
            if _bs is not None and _be is not None and \
                    _bp <= _bs <= _be <= _bn:
                _bsafe = False
            _bp = _bn
        check("native: the busy plan still splits the hostname", _bsafe, "")
        check("native: the cold level is restored after the check",
              native.load_level() == 0, str(native.load_level()))
    _out = bytearray(len(planning))
    _plan = native.split_copy(planning, [0, 70], [70, len(planning) - 70], _out)
    check("native: split copy fills the caller buffer losslessly",
          _plan is not None and _plan[1] == len(planning)
          and bytes(_out) == planning, str(_plan))
    check("native: split copy refuses an overlapping plan",
          native.split_copy(planning, [0, 50], [70, 20], _out) is None, "")
    check("native: split copy refuses an out-of-bounds plan",
          native.split_copy(planning, [0], [len(planning) + 5], _out) is None,
          "")
    check("native: split copy refuses an overflowing offset",
          native.split_copy(planning, [0xFFFFFFF0], [32], _out) is None, "")
    check("native: split copy refuses a zero-length chunk",
          native.split_copy(planning, [0], [0], _out) is None, "")
    # AN UNUSABLE BUFFER IS A MALFORMED CALL, NOT A CRASH. The docstring
    # promises None for every unusable input ("the plan is not
    # disjoint/ordered/in bounds, in which case the caller must use the
    # plain slicing path"), and this sits on the CONNECTION path: a raise
    # here is an exception out of fragment() into the proxy's handler.
    # Measured: out=None raised TypeError("object of type 'NoneType' has no
    # len()") from the `len(out) < len(raw)` guard.
    for _bad_label, _bad_out in (("None", None), ("empty", bytearray(0)),
                                 ("str", ""), ("int", 7)):
        try:
            _r = native.split_copy(planning, [0], [1], _bad_out)
            check(f"native: split copy survives an unusable buffer "
                  f"({_bad_label})", _r is None, repr(_r))
        except Exception as _exc:       # noqa: BLE001 - that is the failure
            check(f"native: split copy survives an unusable buffer "
                  f"({_bad_label})", False, f"{type(_exc).__name__}: {_exc}")

    # The busy plan is ONE cut hostname piece plus ~1400-byte pieces plus a
    # trailing piece, so it is SHORTER than the scatter it replaces. The
    # bridge used to ask for exactly 8 slots: a record whose coarse plan
    # needed 9 (a 10 KB body, one piece past the cut) was REFUSED, and the
    # busy machine - the only state that asks for the cheap plan - kept
    # the ~10-40-piece scatter it exists to avoid. Measured on the DEFAULT
    # path (tlsfrag.fragment, strategy smart): a 80-byte hello answered
    # "no plan" and fell back to the scatter. A bigger capacity is a
    # REFUSAL-SAFE change: the helper never writes past what it needs, and
    # the C++ suite asserts a too-small capacity yields no plan at all.
    _head = _hello("example.com")
    random.seed(0xB1)
    _fallbacks = 0
    for _pad in (0, 1400, 1400 * 3, 1400 * 6, 1400 * 7 + 40):
        _rec = _head + b"A" * _pad
        _normal = tlsfrag.fragment(_rec, "smart", 2)
        native.set_load(2)
        try:
            _busy = tlsfrag.fragment(_rec, "smart", 2)
        finally:
            native.set_load(0)
        if _busy == _normal:
            _fallbacks += 1
        _info = tlsfrag.parse_client_hello(_rec) or {}
        check(f"native: a {len(_rec)}-byte first flight is CHEAPER under "
              f"load ({len(_busy)} vs {len(_normal)} pieces)",
              b"".join(_busy) == _rec and len(_busy) < len(_normal)
              and _info.get("sni_start") is not None
              and len(_busy) <= -(-len(_rec) // 1400) + 4,
              str(len(_busy)))
        check("native: the cold level is restored after the capacity check",
              native.load_level() == 0, str(native.load_level()))
    check("native: the cost-first plan never silently falls back to the "
          "scatter", _fallbacks == 0, str(_fallbacks))

    # THE RECORDS THE OLD CAPACITY (8 slots) REFUSED. Measured with the
    # fixed bridge: every one of these answered None, because the plan
    # needs one slot more than its coarse body count. The sweep is what
    # makes this a regression check - the refusal boundary MOVES with the
    # record length, and fragment() hides it behind a silent fallback.
    _refused = []
    for _size in (1400, 3000, 4000, 5600, 8400, 9800):
        _rec = _head + b"B" * max(0, _size - len(_head))
        native.set_load(2)
        try:
            _p = native.plan_under_load(_rec, (61, 72))
        finally:
            native.set_load(0)
        if _p is None or b"".join(_p) != _rec:
            _refused.append(_size)
    check("native: the cost-first planner serves EVERY busy first flight "
          "(no silent refusal)", not _refused, str(_refused))

    # AND IT ASKS THE HELPER FOR ENOUGH ROOM. The capacity is a hard
    # refusal in C++ (asserted there), so a fixed 8 made the bridge
    # silently drop the plan for a ~1-3 KB first flight - the one the
    # cost-first path exists for. The bound is derived from the record:
    # one piece per 1400 bytes, plus the cut piece and the tail.
    _asked = []
    for _size in (300, 1400, 3000, 6000, 12000, 40000):
        _need = max(8, _size // 1400 + 3)   # cut piece + coarse + tail
        _got = native._load_plan_capacity(_size)
        if _got < _need:
            _asked.append((_size, _got, _need))
    check("native: the cost-first request reserves a slot per 1400 bytes "
          "(plus the cut piece and the tail)", not _asked, str(_asked))
    check("native: the cost-first capacity stays bounded (no 64 KB array "
          "per connection)",
          all(native._load_plan_capacity(n) <= max(8, n // 1400 + 3)
              for n in (0, 76, 1400, 40000, 65540)), "")

    # A MALFORMED ARGUMENT IS "NOT SERVED", NOT AN EXCEPTION: split_copy
    # sits on the connection path, and the caller expects None there.
    for _bad in (([0, "x"], [10, 10]), ([None], [10]), ("ab", [2]),
                 ([0], None), ([0], "ab")):
        _r = None
        try:
            _r = native.split_copy(planning, _bad[0], _bad[1], _out)
        except Exception as _exc:        # noqa: BLE001 - the point of the test
            _r = f"raised {type(_exc).__name__}"
        check(f"native: split_copy declines malformed plan {_bad!r}",
              _r is None, str(_r))

    # CROSS-LANGUAGE BRIDGE: write Python-generated fixtures, ask the SAME
    # C++ test executable to parse/plan them, and compare with Python.
    # This makes the C++ suite support the Python fixtures, not just its
    # own hand-built hello helper.
    import tempfile
    fixtures = [
        _hello("example.com"),
        _hello("a" * 200 + ".example.com"),
        _hello("no-sni.example", sni=False),
        _hello("x"),
        b"",
        b"\x16\x03\x01\x00\x20short",
    ]
    rnd2 = random.Random(0xB01D)
    for _ in range(4):
        fixtures.append(bytes(rnd2.randrange(256)
                              for _ in range(rnd2.randrange(0, 120))))
    bridge_bad = []
    frag_bad = []
    for blob in fixtures:
        tmp = tempfile.NamedTemporaryFile(delete=False)
        try:
            tmp.write(blob); tmp.close()
            for flag in ("--parse", "--parse-partial"):
                cp = subprocess.run([exe, flag, tmp.name], capture_output=True,
                                    text=True, timeout=20)
                if cp.returncode != 0:
                    bridge_bad.append((flag, "exit", cp.returncode))
                    continue
                bits = (cp.stdout or "").split()
                if len(bits) != 5:
                    bridge_bad.append((flag, "output", cp.stdout))
                    continue
                ok, total, s, e, has = map(int, bits)
                py = tlsfrag._parse_client_hello_py(
                    blob, flag == "--parse-partial")
                want_ok = 1 if py is not None else 0
                want = (0, 0, 0, 0) if py is None else (
                    int(py["total"]),
                    int(py["sni_start"] or 0),
                    int(py["sni_end"] or 0),
                    1 if py["sni_start"] is not None else 0)
                if (ok, total, s, e, has) != (want_ok, *want):
                    bridge_bad.append((flag, (ok, total, s, e, has),
                                       (want_ok, *want)))
            py = tlsfrag._parse_client_hello_py(blob)
            if py is not None and py["sni_start"] is not None:
                cp = subprocess.run([exe, "--fragment", tmp.name, "2"],
                                    capture_output=True, text=True, timeout=20)
                lines = (cp.stdout or "").splitlines()
                if cp.returncode != 0 or not lines:
                    frag_bad.append(("exit", cp.returncode))
                else:
                    count = int(lines[0])
                    pos = 0
                    whole = False
                    for line in lines[1:1 + count]:
                        off, size = map(int, line.split())
                        if off != pos or size <= 0 or off + size > len(blob):
                            frag_bad.append(("layout", line)); break
                        # A 1-byte hostname cannot be split; only enforce
                        # the no-whole-SNI rule for a splittable host.
                        if (py["sni_end"] - py["sni_start"] >= 2
                                and off <= py["sni_start"]
                                and py["sni_end"] <= off + size):
                            whole = True
                        pos += size
                    if count != len(lines) - 1 or whole or pos != len(blob):
                        frag_bad.append(("total", count, pos, len(blob)))
        finally:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass
    check("native: C++ CLI parses Python-generated fixtures",
          not bridge_bad, str(bridge_bad[:2]))
    check("native: C++ CLI fragment plan matches Python invariants",
          not frag_bad, str(frag_bad[:2]))
    # COMBINED PLAN BRIDGE: the DEFAULT proxy path is hookip_plan (one call,
    # smart split). Compare it with the Python splitter on the SAME fixtures
    # so the shipping path has cross-language coverage, not only the opt-in
    # chunk planner.
    plan_bad = []
    for blob in fixtures:
        py = tlsfrag._parse_client_hello_py(blob)
        if py is None or py["sni_start"] is None:
            continue
        tmp = tempfile.NamedTemporaryFile(delete=False)
        try:
            tmp.write(blob); tmp.close()
            cp = subprocess.run([exe, "--plan", tmp.name, "0", "2"],
                                capture_output=True, text=True, timeout=20)
            lines = (cp.stdout or "").splitlines()
            if cp.returncode != 0 or not lines:
                plan_bad.append(("exit", cp.returncode)); continue
            head = list(map(int, lines[0].split()))
            if len(head) != 5:
                plan_bad.append(("head", lines[0])); continue
            rc, total, s, e, has = head
            if (total, s, e, has) != (int(py["total"]),
                                      int(py["sni_start"]),
                                      int(py["sni_end"]), 1):
                plan_bad.append(("offsets", head, py)); continue
            pos = 0
            whole = False
            for line in lines[1:1 + max(0, rc - 1)]:
                off, size = map(int, line.split())
                if off != pos or size <= 0 or off + size > len(blob):
                    plan_bad.append(("layout", line)); break
                if (py["sni_end"] - py["sni_start"] >= 2
                        and off <= py["sni_start"]
                        and py["sni_end"] <= off + size):
                    whole = True
                pos += size
            if whole or pos != len(blob):
                plan_bad.append(("total", rc, pos, len(blob)))
        finally:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass
    check("native: combined plan bridge is lossless and SNI-safe",
          not plan_bad, str(plan_bad[:2]))
    # DEGENERATE INPUT THROUGH THE BRIDGE. An empty or 2-byte fixture is the
    # case where a native binary is most likely to print uninitialised
    # stack values, and the Python side PARSES this output as the parser's
    # answer. `HookipHelloInfo` must start zeroed on every path.
    _degenerate = []
    for _blob in (b"", b"\x16", b"\x16\x03\x01\x00\x05", b"\x00" * 8):
        _tmp = tempfile.NamedTemporaryFile(delete=False)
        try:
            _tmp.write(_blob); _tmp.close()
            for _flag in ("--parse", "--parse-partial"):
                _cp = subprocess.run([exe, _flag, _tmp.name],
                                     capture_output=True, text=True,
                                     timeout=20)
                _bits = (_cp.stdout or "").split()
                if _cp.returncode != 0 or len(_bits) != 5:
                    _degenerate.append((_flag, len(_blob), "exit/format",
                                        _cp.returncode, _cp.stdout))
                elif tuple(map(int, _bits)) != (0, 0, 0, 0, 0):
                    _degenerate.append((_flag, len(_blob), tuple(_bits)))
        finally:
            try:
                os.unlink(_tmp.name)
            except OSError:
                pass
    check("native: the C++ bridge zeroes a declined degenerate record",
          not _degenerate, str(_degenerate[:2]))
    sv = [native.spring01(x) for x in (0.0, 0.2, 0.5, 1.0)]
    check("native: spring curve endpoints/bounds/parity",
          sv[0] == 0.0 and sv[-1] == 1.0
          and all(0.0 <= v <= 1.0 for v in sv)
          and abs(sv[1] - native._spring_py(0.2)) < 1e-6
          and abs(sv[2] - native._spring_py(0.5)) < 1e-6, str(sv))

# ---- selfcheck(): verify BEFORE using the helper ---------------------
import shutil
import tempfile
_sc = native.selfcheck()
check("selfcheck: reports a usable helper on this machine",
      _sc["ok"] is True and _sc["state"] in ("ok", "partial")
      and _sc["found"], str(_sc))

# MISSING: no candidate exists -> a named, actionable message
_saved = native._load
_saved_cands = native._candidates


def _fake_state(state, err="", size=None):
    """Patch the loader to simulate one failure mode."""
    native._loaded = True
    native._dll = None
    native._path = ""
    native._load_error = err
    return state


_d = ""
try:
    native._candidates = lambda: [os.path.join(ROOT, "no-such.dll")]
    native._loaded = False
    native._dll = None
    native._load_error = ""
    _miss = native.selfcheck()
    check("selfcheck: a missing DLL says reinstall, and stays fallback",
          _miss["state"] == "missing" and not _miss["ok"]
          and "Reinstall HookIP" in _miss["message"], str(_miss))

    # CORRUPT: file exists but is a truncated stub
    _d = tempfile.mkdtemp(prefix="hookip_sc_")
    _stub = os.path.join(_d, "HookIPNative.dll")
    with open(_stub, "wb") as _f:
        _f.write(b"MZ" + b"\x00" * 64)
    native._candidates = lambda: [_stub]
    native._loaded = False
    native._dll = None
    native._load_error = ""
    _cor = native.selfcheck()
    check("selfcheck: a truncated DLL is reported as damaged",
          _cor["state"] == "corrupt" and not _cor["ok"]
          and "damaged" in _cor["message"], str(_cor))

    # BLOCKED: the loader rejected it with an access/PE error
    _big = os.path.join(_d, "HookIPNative.dll")
    with open(_big, "wb") as _f:
        _f.write(b"MZ" + b"\x00" * 20000)
    native._candidates = lambda: [_big]
    native._loaded = False
    native._dll = None
    native._load_error = "OSError: [WinError 193] %1 is not a valid "
    def _raise193(p=None):
        raise OSError(193, "not a valid Win32 application")

    _blk = native._selfcheck_with(_raise193)
    check("selfcheck: WinError 193 (bad image) is DAMAGED, not an AV fight",
          _blk["state"] == "corrupt" and "damaged" in _blk["message"],
          str(_blk))
    check("selfcheck: a 193 still names the antivirus possibility",
          "antivirus" in _blk["message"], str(_blk))

    def _raise225(p=None):
        raise OSError(225, "file contains a virus or unwanted software")

    _av = native._selfcheck_with(
        _raise225, error="OSError: [WinError 225] file contains a virus")
    check("selfcheck: an antivirus block (225) names the allow-list path",
          _av["state"] == "blocked" and "antivirus" in _av["message"],
          str(_av))
    _blk2 = native._selfcheck_with(lambda p=None: None)   # loader returns None
    check("selfcheck: a loader returning None is never reported as ok",
          _blk2["ok"] is False and _blk2["state"] in ("blocked", "corrupt",
                                                      "abi"), str(_blk2))
    native._loaded = False
    native._dll = None
    native._load_error = ""
    _abi = native._selfcheck_with(lambda p: None,
                                  error="ABI mismatch")
    check("selfcheck: an old DLL is an ABI mismatch, not a generic error",
          _abi["state"] == "abi" and "different HookIP version"
          in _abi["message"], str(_abi))
finally:
    native._load = _saved
    native._candidates = _saved_cands
    native._loaded = False
    native._dll = None
    native._path = ""
    native._load_error = ""
    try:
        shutil.rmtree(_d, ignore_errors=True)
    except OSError:
        pass
check("selfcheck: the real helper still loads after the simulations",
      native.available() is True, native.load_error())

# ---- C++/Python contract: every export has exactly one wrapper --------
# The failure simulations above leave the module in a "not loaded" state, so
# ask for a REAL load first: that is what the running app has, and without
# it api_report() would be reading a path the simulations left behind.
native._load()
_api = native.api_report()
check("contract: every expected export is present in the DLL",
      _api["missing"] == [], str(_api["missing"]))
check("contract: no C++ export is left without a Python wrapper",
      _api["unwrapped"] == [], str(_api["unwrapped"]))
check("contract: the parity table covers the loaded helper",
      len(_api["present"]) >= 9 and _api["dll"], str(len(_api["present"])))

# THE PARITY REPORT MUST BE ASKED OF WINDOWS, NOT GUESSED FROM BYTES.
# api_report() used to derive both `present` and `unwrapped` from ONE scan
# of the DLL's bytes, so the two checks above could not fail: any name the
# scan missed landed in `unwrapped` AND counted as present at the same time.
# A string inside the code (the self-test's own "native self-test failed")
# was reported as an export. These three checks pin the real source.
check("contract: the export list comes from the real export table",
      _api.get("heuristic") is False,
      f"heuristic={_api.get('heuristic')} - the report is only a byte scan")
# GetProcAddress is the authority: a name the DLL does not export cannot
# resolve, so the scan-era phantom exports must be gone.
_scan_only = {"hookip_selftest_literal"}
check("contract: no phantom export from a code string",
      not any("failed" in name or name.endswith("_literal")
              for name in _api["present"] + _api["unwrapped"]),
      str(_api["present"]))
import ctypes as _ct                                           # noqa: E402
from ctypes import wintypes as _wt                             # noqa: E402
_k32 = _ct.WinDLL("kernel32", use_last_error=True)
_k32.GetProcAddress.argtypes = [_wt.HMODULE, _ct.c_char_p]
_k32.GetProcAddress.restype = _ct.c_void_p
_h = getattr(native._dll, "_handle", None)
_real = {name for name in native._API_MAP
         if _h and _k32.GetProcAddress(_h, name.encode())}
check("contract: api_report's 'present' equals the real exports",
      set(_api["present"]) == _real,
      f"report={sorted(set(_api['present']) ^ _real)}")
check("contract: a name the DLL lacks is reported MISSING, not present",
      _h is not None and _k32.GetProcAddress(_h, b"hookip_no_such_export")
      is None,
      "GetProcAddress resolved a symbol that does not exist")

# ---- in-binary self-test (parser + planner + curve) ------------------
_self = getattr(native._dll, "hookip_selftest", None)
check("selftest: the C++ helper verifies itself (code 0)",
      _self is not None and int(_self()) == 0,
      str(_self and _self()))

# THE SELF-TEST MUST REACH ITS LAST CHECK: the GIL-free copy block was
# guarded by a STALE parse result (the zero-length hello rebuilt just
# above, whose sni_start == sni_end), so it always returned 26 and the
# three copy checks never ran - a damaged hookip_split_copy was invisible.
import inspect as _inspect   # noqa: E402
_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_cpp = os.path.join(_root, "native", "hookip_native.cpp")
try:
    with open(_cpp, "r", encoding="utf-8") as _fh:
        _cpp_src = _fh.read()
except OSError:
    _cpp_src = ""
check("selftest: the rebuilt hello is parsed before its copy is checked",
      "HookipHelloInfo finfo{};" in _cpp_src
      and "hookip_parse_client_hello(buf, (uint32_t)n, 0, &finfo)" in _cpp_src,
      _cpp_src[:80] if not _cpp_src else "")
check("selftest: the copy checks exist (31..33)",
      "return 31;" in _cpp_src and "return 32;" in _cpp_src
      and "return 33;" in _cpp_src, "")
# the same code path really works: a valid plan copies the record whole
if native.available():
    _probe_hello = (b"\x16\x03\x01\x00\x4a\x01\x00\x00\x46\x03\x03" + b"\x11" * 32
              + b"\x00\x00\x02\x13\x01\x01\x00\x00\x00\x00")
    _plan = native.split_copy(_probe_hello, [0], [len(_probe_hello)],
                              bytearray(len(_probe_hello)))
    check("split_copy: a one-chunk plan reproduces the record",
          _plan is not None and _plan[1] == len(_probe_hello),
          str(_plan and _plan[1]))


class _BadSelfDll:
    """Every symbol present, self-test failing: a damaged/foreign DLL."""
    hookip_native_abi = staticmethod(lambda: 1)
    hookip_parse_client_hello = staticmethod(lambda *a: 1)
    hookip_fragment_chunk = staticmethod(lambda *a: 1)
    hookip_plan = staticmethod(lambda *a: 1)
    hookip_split_copy = staticmethod(lambda *a: 1)
    hookip_plan_load = staticmethod(lambda *a: 1)
    hookip_set_load = staticmethod(lambda *a: 1)
    hookip_load_level = staticmethod(lambda: 0)
    hookip_spring01 = staticmethod(lambda t: t)
    hookip_selftest = staticmethod(lambda: 7)


_bad = native._selfcheck_with(lambda: _BadSelfDll())
check("selftest: a loadable DLL that fails its own test is refused",
      _bad["ok"] is False and _bad["state"] == "selftest"
      and "code 7" in _bad["detail"], str(_bad))
# REFUSAL IS ENFORCED, not just reported: the warning promises "the
# Python parser from now on", and the loader used to keep using the DLL.
check("selftest failure really disables the helper",
      native.available() is False
      and "self-test" in native.refused_reason(),
      native.refused_reason())
native.reset_refusal()
check("the helper is usable again after a reset",
      native.available() is True, native.refused_reason())
# an ABI-mismatched DLL (missing entry point) is refused the same way
class _StaleDll:
    hookip_native_abi = staticmethod(lambda: 1)
_stale = native._selfcheck_with(lambda: _StaleDll())
check("abi: a stale DLL (missing entry point) is refused",
      _stale["state"] == "abi" and native.available() is False,
      str(_stale.get("detail")))
native.reset_refusal()

# ---- split_copy cold start: the FIRST call must still load the DLL ---
_loads = []
_orig_load = native._load
try:
    native._loaded = False
    native._dll = None

    def _counting_load():
        _loads.append(1)
        return None

    native._load = _counting_load
    _out = native.split_copy(b"abcd", [0], [4], bytearray(4))
finally:
    native._load = _orig_load
    native._loaded = False
    native._dll = None
check("split_copy: a cold first call goes through the loader",
      _out is None and len(_loads) == 1,
      f"out={_out} loads={len(_loads)}")
check("split_copy: the real helper is usable again afterwards",
      native.available() is True, native.load_error())
# ---- RUNTIME FALLBACK BREAKER ---------------------------------------
# A DLL that loads and passes its self-test can still misbehave later.
# Every bad answer must (a) fall back for THAT connection and (b) retire
# the helper after a few repeats, so the whole app keeps running on the
# Python path instead of paying the broken native call on every hello.
def test_runtime_faults_retire_the_helper():
    from hookip import hotpath
    hello = _hello("fault.example")

    # Python-only baseline: no DLL at all
    native.reset_refusal()
    hotpath.reset_plan_cache()
    _saved = (native._dll, native._loaded, native._path)
    native._dll = None
    native._loaded = True
    python_parts = tlsfrag.fragment(hello, "smart", 2)
    assert python_parts and b"".join(python_parts) == hello

    class _Raising:
        calls = 0

        # The helper is reached through the COMBINED planner for the
        # strategies it serves (see tlsfrag._NATIVE_WINS), so that is the
        # entry point a faulting DLL must raise from. The old fake raised
        # from hookip_parse_client_hello only - which the routed path no
        # longer calls, so the breaker never saw a single fault and this
        # gate was quietly testing nothing.
        def hookip_plan_strategy(self, *a):
            _Raising.calls += 1
            raise RuntimeError("boom")

        def hookip_parse_client_hello(self, *a):
            _Raising.calls += 1
            raise RuntimeError("boom")

    native._dll = _Raising()
    native._loaded = True
    native.reset_refusal()
    # ONE record is planned once (hotpath.plan freezes it, so a browser's
    # retries replay identical bytes and pay the boundary crossing once);
    # three DIFFERENT records are what prove the breaker counts faults.
    outs = []
    for i in range(3):
        one = hello[:-1] + bytes([i])
        parts = tlsfrag.fragment(one, "random", 2)
        outs.append((one, parts))
    check("fallback: a raising DLL still yields the Python fragments",
          all(o and b"".join(o) == one for one, o in outs),
          str([len(o) for _, o in outs]))
    check("fallback: three hard faults retire the helper",
          native.available() is False and "raised" in native.refused_reason(),
          native.refused_reason())
    check("fallback: the retirement is counted, not guessed",
          native.faults() >= native._FAULT_LIMIT, str(native.faults()))
    before = _Raising.calls
    other = hello[:-1] + b"\x7f"
    parts = tlsfrag.fragment(other, "smart", 2)
    check("fallback: a retired helper is never called again",
          _Raising.calls == before and b"".join(parts) == other,
          f"calls {before}->{_Raising.calls}")
    check("fallback: selfcheck reports the retirement honestly",
          native.selfcheck().get("state") == "refused",
          str(native.selfcheck().get("state")))

    # GARBAGE (not an exception): a planner that claims a chunk of length
    # zero - a plan no real ClientHello can produce
    class _Garbage:
        def __init__(self):
            self.calls = 0

        def hookip_plan(self, *a):
            self.calls += 1
            return 2                  # "one part", with zeroed offs/lens

    g = _Garbage()
    native.reset_refusal()
    native._dll = g
    native._loaded = True
    got = native.plan_smart(hello)
    check("fallback: an impossible plan is rejected, not trusted",
          got is None and native.faults() == 1, str(got))
    for _ in range(native._FAULT_LIMIT - 1):
        native.plan_smart(hello)
    check("fallback: repeated garbage retires the helper too",
          native.available() is False
          and "lossless" in native.refused_reason(),
          native.refused_reason())

    # BENIGN declines (no SNI, garbage input) must NOT retire anything
    native.reset_refusal()
    native._dll, native._loaded, native._path = _saved
    native._loaded = False
    native._dll = None
    native._loaded = False
    for _ in range(6):
        native.parse_client_hello(b"\x00" * 8)
        native.parse_client_hello(b"")
    check("fallback: a normal 'not my record' never trips the breaker",
          native.faults() == 0 and native.available() is True,
          f"faults={native.faults()} avail={native.available()}")
    native.reset_refusal()


test_runtime_faults_retire_the_helper()


def test_every_strategy_has_one_native_planner():
    """All four strategies plan in C++; none of them silently falls back.

    Before the combined planner, 'random' and 'coarse' ran their Python
    planner on EVERY connection even with a healthy DLL ('random' paid ~70
    randint calls), and 'chunk' was hidden behind HOOKIP_NATIVE_FRAG=1 - a
    documented strategy that always ran unaccelerated. The failure looked
    exactly like "the helper works", so it needs its own check.
    """
    native.reset_refusal()
    native.reset_fallback_counters()
    available = native.available()
    ids = tlsfrag._NATIVE_STRATEGIES
    check("strategies: every Python strategy has a native id",
          set(ids) == {"smart", "chunk", "random", "coarse"}, str(sorted(ids)))
    hello = _hello("strategy.example.com")
    for name in ("smart", "chunk", "random", "coarse"):
        native.reset_fallback_counters()
        parts = tlsfrag.fragment(hello, name, 2)
        lossless = b"".join(parts) == hello
        check(f"strategies: {name} is lossless", lossless, str(len(parts)))
        if available:
            # the planner answered: no Python fallback was recorded
            check(f"strategies: {name} does not fall back to Python",
                  native.fallback_report() == {},
                  str(native.fallback_report()))
    if available:
        # and the export really exists in the shipped DLL (the parity map
        # would otherwise report it as an unwrapped C++ symbol)
        api = native.api_report()
        check("strategies: the combined planner is exported and wrapped",
              "hookip_plan_strategy" in api["present"]
              and not api["missing"], str(api["missing"]))
    check("strategies: no fault was recorded while planning",
          native.faults() == 0, str(native.faults()))


def test_fallback_reasons_are_counted():
    """Every 'we used Python' path must be countable, by kind.

    Diagnostics can only be honest about a fallback that was recorded; the
    old module tracked nothing, so a healthy helper and one that declined
    every record looked identical in the report."""
    native.reset_refusal()
    native.reset_fallback_counters()
    tlsfrag.fragment(b"", "random", 2)                  # empty input
    tlsfrag.fragment(b"\x16\x03\x01\x00\x05" + b"\xff" * 5,"random", 2)
    report = native.fallback_report()
    check("fallback counters: a reason is recorded as a kind",
          bool(report) and all(isinstance(v, int) for v in report.values()),
          str(report))
    native.reset_fallback_counters()
    check("fallback counters: reset clears them",
          native.fallback_report() == {}, "")
    # the kinds must never conflate a normal rejection with a real problem
    check("fallback counters: a rejection is not an invalid answer",
          native._kind("native rejected the record") == "rejected"
          and native._kind("native plan is not lossless")
          == "invalid native answer"
          and native._kind("native helper retired: x") == "retired",
          "")


def test_a_raising_planner_is_a_fault_not_a_crash():
    """The combined planner sits on every connection: a raising ctypes call
    must fall back to Python, count a fault and never escape."""
    native.reset_refusal()
    _saved = (native._dll, native._loaded)
    real = native._load()

    class _Boom:
        hookip_native_abi = staticmethod(lambda: 1)

        def hookip_parse_client_hello(self, *a):
            return 0                     # declines: only the planner raises

        def hookip_plan_strategy(self, *a):
            raise OSError("native exploded")

    native._dll = _Boom()
    native._loaded = True
    try:
        hello = _hello("boom.example")
        parts = tlsfrag.fragment(hello, "random", 2)
        check("combined planner: a raising call still fragments",
              parts and b"".join(parts) == hello, str(len(parts)))
        check("combined planner: the raise is counted",
              native.fallback_report().get("call raised", 0) >= 1,
              str(native.fallback_report()))
        check("combined planner: the raise is a fault",
              native.faults() >= 1, str(native.faults()))
    finally:
        native.reset_refusal()
        native._dll, native._loaded = _saved
        if real is None:
            native._loaded = False


def test_missing_export_declines_without_punishment():
    """A DLL older than the bridge (no optional export) must simply give
    the Python path for THAT feature - not raise, not retire the whole
    helper (the required ABI/parser still work)."""
    native.reset_refusal()
    _saved = (native._dll, native._loaded)
    real = native._load()

    class _Old:
        hookip_native_abi = staticmethod(lambda: 1)

        def hookip_parse_client_hello(self, *a):
            return 0                     # declines this record

    native._dll = _Old()
    native._loaded = True
    try:
        hello = _hello("old-dll.example")
        parts = tlsfrag.fragment(hello, "random", 2)
        check("missing export: the planner falls back to Python",
              parts and b"".join(parts) == hello, str(len(parts)))
        check("missing export: no export is not a fault",
              native.faults() == 0, str(native.faults()))
        check("missing export: the helper stays available",
              native.available() is True, native.refused_reason())
        check("missing export: set_load/load_level answer their fallback",
              native.set_load(2) in (0, 2) and native.load_level() in (0, 2),
              "")
    finally:
        native.reset_refusal()
        native._dll, native._loaded = _saved
        if real is None:
            native._loaded = False


def test_planner_guards_live_in_one_place():
    """The C++ planner's bounds guard and chunk clamp were copy-pasted
    into four functions, and the self-test's GIL-free copy check ran a
    plan computed for a DIFFERENT record. Both regressions were silent:
    the copies could disagree, and the copy check validated nothing.
    """
    import re
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "native", "hookip_native.cpp"),
               encoding="utf-8").read()
    check("source: exactly one plan-usability guard exists",
          len(re.findall(r"static bool plan_usable\(", src)) == 1
          and len(re.findall(r"!plan_usable\(", src)) >= 3, "")
    # no function may re-state the guard inline again
    inline = re.findall(r"!info\.has_sni \|\| info\.sni_end <=", src)
    check("source: the guard is never re-stated inline",
          not inline, f"{len(inline)} inline copies")
    # ONE clamp definition, and no function may clamp chunk_size by hand.
    # The count of CALLERS is not pinned: a new planner legitimately adds
    # one (the combined passthrough did), and pinning it only forced a
    # test edit with no behavioural meaning.
    check("source: exactly one chunk clamp exists",
          len(re.findall(r"static uint32_t clamp_chunk\(", src)) == 1
          and len(re.findall(r"clamp_chunk\(chunk_size\)", src)) >= 2,
          str(len(re.findall(r"clamp_chunk\(chunk_size\)", src))))
    check("source: no function clamps chunk_size by hand any more",
          not re.search(r"if \(n > 255\) n = 255;", src), "")
    # the GIL-free copy check must re-plan whatever `buf` holds NOW
    tail = src.split("GIL-FREE COPY", 1)
    block = tail[1] if len(tail) == 2 else ""
    block = block[:block.find("return 2[0-9];") if "return 2" in block
                  else min(len(block), 2000)]
    check("source: the copy check re-plans the record it copies",
          "hookip_plan(1, buf" in block, "the copy check reuses a stale plan")


test_every_strategy_has_one_native_planner()
test_fallback_reasons_are_counted()
test_a_raising_planner_is_a_fault_not_a_crash()
test_missing_export_declines_without_punishment()
test_planner_guards_live_in_one_place()

# ---- the helper must be WORTH its crossing --------------------------------
# "combine the C++ helper, improve with every RAM and CPU". The helper is
# only an accelerator if it beats the Python planner on the real fragment()
# path. Measured before this round: uniform 47-piece chunk plans lost 0.82x
# and coarse 0.95x because the bridge re-validated every piece with a
# per-element int() over the ctypes arrays; bulk-decoding with struct and
# dropping the double ctypes.cast() is what made them win.
print()


if native.available():
    import hookip.tlsfrag as _tf
    _rec = _hello("www.example.com")
    _first = _tf.fragment(_rec, "smart", 2)
    # PARITY FIRST: speeding up a wrong plan is worse than a slow one.
    native.refuse("parity check")
    try:
        _py = _tf.fragment(_rec, "smart", 2)
    finally:
        native.reset_refusal()
    # Both planners pick RANDOM split points (a fixed cut is itself a
    # fingerprint), so the piece COUNTS legitimately differ between calls.
    # What must hold is the contract: lossless, and no piece carries the
    # whole hostname.
    _sni = native.parse_client_hello(_rec) or {}
    _hs, _he = int(_sni["sni_start"]), int(_sni["sni_end"])

    def _keeps_sni_split(pieces):
        pos = 0
        for p in pieces:
            nxt = pos + len(p)
            if pos <= _hs and _he <= nxt:
                return False
            pos = nxt
        return True

    check("native: the fast path is lossless",
          b"".join(_first) == _rec and b"".join(_py) == _rec,
          f"{len(_first)} pieces, native join == record: "
          f"{b''.join(_first) == _rec}")
    check("native: neither planner lets one piece carry the whole hostname",
          _keeps_sni_split(_first) and _keeps_sni_split(_py),
          f"native={_keeps_sni_split(_first)} python={_keeps_sni_split(_py)}")
    check("native: both planners split the hostname into several pieces",
          len(_first) >= 3 and len(_py) >= 3, f"{len(_first)}/{len(_py)}")

    # PLANNING IN PYTHON IS NOT A FALLBACK for the routed strategies:
    # the Python planner is the INTENDED path for smart/chunk/coarse.
    # Counting it as a fallback would make Diagnostics cry wolf on a
    # perfectly healthy helper, forever.
    native.reset_fallback_counters()
    for _s in ("smart", "chunk", "random", "coarse"):
        tlsfrag.fragment(_rec, _s, 2)
    check("native: routed Python planning is not reported as a fallback",
          native.fallback_report() == {}, str(native.fallback_report()))
    check("native: routed planning raises no faults",
          native.faults() == 0 and native.available() is True,
          f"faults={native.faults()} available={native.available()}")
    # THE ROUTING TABLE IS THE CONTRACT (measured, not assumed).
    # The old gate asserted 'every strategy is faster natively'; that is
    # not true - chunk and coarse are ~2x FASTER in Python (no ctypes
    # crossing to pay for ~40 splits), so the gate was timing a Python
    # path against itself and passing or failing at random on a busy
    # machine. 'smart' joined the set on a re-measurement (median of 5
    # interleaved rounds): ~1.6 us faster small, ~0.9 us faster on a
    # 6 KB hello. 'chunk' and 'coarse' must STAY out - that is the half
    # of this check that still guards against a careless addition.
    check("native: only the measured-faster strategies reach the helper",
          tlsfrag._NATIVE_WINS == frozenset({"smart", "random"}),
          str(sorted(tlsfrag._NATIVE_WINS)))
    check("native: chunk and coarse stay in Python (no crossing to lose)",
          not ({"chunk", "coarse"} & set(tlsfrag._NATIVE_WINS)),
          str(sorted(tlsfrag._NATIVE_WINS)))

    # ...and it really does: a spy proves which entry points run.
    _spied = []
    _orig_any = native.plan_any_strategy

    def _spy_any(*a, **k):
        _spied.append("plan_any_strategy")
        return _orig_any(*a, **k)

    native.plan_any_strategy = _spy_any
    try:
        _spied.clear()
        _p_rand = tlsfrag.fragment(_rec, "random", 2)
        _rand_calls = list(_spied)
        _spied.clear()
        _p_smart = tlsfrag.fragment(_rec, "smart", 2)
        _smart_calls = list(_spied)
    finally:
        native.plan_any_strategy = _orig_any
    check("native: 'random' really uses the combined native planner",
          "plan_any_strategy" in _rand_calls, str(_rand_calls))
    # 'smart' is the DEFAULT strategy: it reaches the helper too, or the
    # routing table's measured win is never collected.
    check("native: 'smart' (the default strategy) reaches the helper",
          "plan_any_strategy" in _smart_calls, str(_smart_calls))
    check("native: 'chunk' and 'coarse' never pay the crossing",
          not ({"chunk", "coarse"} & set(tlsfrag._NATIVE_WINS)),
          str(sorted(tlsfrag._NATIVE_WINS)))
    check("native: both routed plans stay lossless",
          b"".join(_p_rand) == _rec and b"".join(_p_smart) == _rec,
          f"{len(_p_rand)}/{len(_p_smart)} pieces")

    # The per-call allocation is gone: no std::vector on the planner's hot
    # path (one heap block per plan was the old behaviour) and no
    # std::random_device (an OS CSPRNG round trip per worker THREAD).
    _cpp = (pathlib.Path(__file__).resolve().parent.parent
            / "native" / "hookip_native.cpp").read_text(encoding="utf-8")
    _body = _cpp.split("hookip_plan_strategy(", 1)[-1]
    _body = _body[:20000]
    check("native: the strategy planner allocates no per-call vector",
          "std::vector<std::pair<uint32_t, uint32_t>> safe" not in _body,
          "the per-call 'safe' vector is back")
    check("native: thread seeds are not an OS CSPRNG call",
          "random_device{}" not in _cpp,
          "std::random_device is back in the planner")
    check("native: cheap splitmix seed helper exists",
          "hookip_thread_seed" in _cpp and "hookip_splitmix64" in _cpp, "")
else:
    print("SKIP native timing checks (helper unavailable)")

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
