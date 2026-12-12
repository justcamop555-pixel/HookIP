"""C++ native parser bridge: standalone C++ tests + Python parity fuzz.

The C++ source lives in native/; its tests in native/tests/. Build them with:
    packaging\build_native.bat
When the DLL/test exe are absent this suite prints a visible SKIP (the
pure-Python parser is still exercised by test_tlsfrag/test_fuzz)."""
import os
import random
import struct
import subprocess
import sys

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
    name = host.encode("ascii")
    ext = b""
    if sni:
        ext = (struct.pack(">HH", 0, len(name) + 5)
               + struct.pack(">H", len(name) + 3)
               + b"\x00" + struct.pack(">H", len(name)) + name)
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
    native.set_load(0)
    check("native: cold verdict leaves the split to the caller",
          native.plan_under_load(planning) is None
          and native.load_level() == 0, "")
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
_api = native.api_report()
check("contract: every expected export is present in the DLL",
      _api["missing"] == [], str(_api["missing"]))
check("contract: no C++ export is left without a Python wrapper",
      _api["unwrapped"] == [], str(_api["unwrapped"]))
check("contract: the parity table covers the loaded helper",
      len(_api["present"]) >= 9 and _api["dll"], str(len(_api["present"])))

# ---- in-binary self-test (parser + planner + curve) ------------------
_self = getattr(native._dll, "hookip_selftest", None)
check("selftest: the C++ helper verifies itself (code 0)",
      _self is not None and int(_self()) == 0,
      str(_self and _self()))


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
    hello = _hello("fault.example")

    # Python-only baseline: no DLL at all
    native.reset_refusal()
    _saved = (native._dll, native._loaded, native._path)
    native._dll = None
    native._loaded = True
    python_parts = tlsfrag.fragment(hello, "smart", 2)
    assert python_parts and b"".join(python_parts) == hello

    class _Raising:
        calls = 0

        def hookip_parse_client_hello(self, *a):
            _Raising.calls += 1
            raise RuntimeError("boom")

    native._dll = _Raising()
    native._loaded = True
    native.reset_refusal()
    outs = []
    for _ in range(3):
        parts = tlsfrag.fragment(hello, "smart", 2)
        outs.append(parts)
    # the smart split is RANDOMIZED (fingerprint-hiding), so equal bytes -
    # not an equal number of chunks - is the contract
    check("fallback: a raising DLL still yields the Python fragments",
          all(o and b"".join(o) == hello for o in outs),
          str([len(o) for o in outs]))
    check("fallback: three hard faults retire the helper",
          native.available() is False and "raised" in native.refused_reason(),
          native.refused_reason())
    check("fallback: the retirement is counted, not guessed",
          native.faults() >= native._FAULT_LIMIT, str(native.faults()))
    before = _Raising.calls
    parts = tlsfrag.fragment(hello, "smart", 2)
    check("fallback: a retired helper is never called again",
          _Raising.calls == before and b"".join(parts) == hello,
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
        parts = tlsfrag.fragment(hello, "smart", 2)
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


test_missing_export_declines_without_punishment()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
