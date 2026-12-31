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
# WHICH SOURCE THE DLL COMES FROM. The helper is a Rust cdylib now
# (native/hookip_native/src/lib.rs, built by cargo) while the C++ test
# exe and the shared header stay on MSVC. Listing only hookip_native.cpp
# made the staleness check compare the DLL against a file the build no
# longer compiles - so every edit to the retired C++ copy looked "stale"
# and triggered a rebuild that could not change the artifact, while an
# edit to the Rust source (the one that IS compiled) went unnoticed.
# EVERY SOURCE the native build compiles or reads. A hardcoded list omitted
# resize.rs once, so an edit to it left the suite testing a stale DLL (the
# batch file globbed src\*.rs, this check did not). Discover the modules
# instead of naming them: a new .rs module is covered automatically.
_RUST_SRC_DIR = os.path.join(ROOT, "native", "hookip_native", "src")
_RUST_SRCS = sorted(
    os.path.join(_RUST_SRC_DIR, n) for n in os.listdir(_RUST_SRC_DIR)
    if n.endswith(".rs")) if os.path.isdir(_RUST_SRC_DIR) else []
_NATIVE_SRCS = [os.path.join(ROOT, "native", name)
                for name in ("hookip_native.h",
                             "hookip_native.cpp",
                             os.path.join("tests", "test_native.cpp"),
                             os.path.join("hookip_native", "Cargo.toml"),
                             os.path.join("hookip_native", "Cargo.lock"))] \
    + _RUST_SRCS \
    + [os.path.join(ROOT, "packaging", "build_native.bat")]
# ALL FOUR artifacts the build produces: the shipped Rust DLL, its C++ test
# exe, the C++ reference DLL and the reference test exe. Checking only two
# meant a missing reference DLL looked "up to date" and the parity suite
# below silently lost its comparison.
_NATIVE_OUT = [os.path.join(ROOT, "native", "build", name)
               for name in ("HookIPNative.dll", "test_native.exe",
                            "HookIPNativeCpp.dll", "test_native_cpp.exe")]
# build_native.bat stamps ALL four outputs at the very end of a successful
# build, so every output's mtime equals the end of the build. Using the
# OLDEST output against the NEWEST source covers all four without the
# earlier min() problem. EQUAL counts as stale (same safe direction as the
# batch file: an edit in the same clock tick must trigger a rebuild, not
# leave a stale artifact in place).
def _oldest(paths):
    try:
        return min(os.path.getmtime(p) for p in paths)
    except OSError:
        return None


def _native_is_stale():
    if not all(os.path.isfile(p) for p in _NATIVE_OUT):
        return True
    if not _NATIVE_SRCS or not all(os.path.isfile(p) for p in _NATIVE_SRCS):
        return True
    out = _oldest(_NATIVE_OUT)
    if out is None:
        return True
    try:
        src = max(os.path.getmtime(p) for p in _NATIVE_SRCS)
    except OSError:
        return True
    return src >= out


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
check("build: the DLL is built once and copied under the shipping name",
      # the Rust cdylib is compiled by cargo, then copied to HookIPNative.dll;
      # the old script compiled hookip_native.cpp twice (once per output).
      _bat_txt.count("cargo build --release") == 1
      and 'copy /y "%RUSTDIR%\\target\\release\\hookip_native.dll" "%DLL%"'
      in _bat_txt
      and _bat_txt.count('/c /Fo:"%OBJ%"') == 0, "")
check("build: warnings are errors (/WX)", _bat_txt.count("/W4 /WX") >= 1, "")
# SELF-INVALIDATING: a toolchain change in the script itself must trigger a
# rebuild - the old check only looked at source timestamps, so edited flags
# silently shipped nothing ("already up to date" with a stale DLL).
check("build: editing build_native.bat triggers a rebuild",
      'call :newer_than_out "%~f0"' in _bat_txt, "")
# EXPORT MANIFEST: the tool directory must travel back to the caller, or
# build_exe.bat cannot verify the DLL exports and degrades to a silent NOTE.
check("build: the tool directory is exported to the caller",
      'VC_BIN_DIR=%VC_LOCAL%' in _bat_txt
      and "call :find_dumpbin_dir" in _bat_txt
      and "goto :export_tools" in _bat_txt, "")
# THE UP-TO-DATE PATH MUST EXPORT THE TOOL DIRECTORY TOO. The old incremental
# branch ran its own `where dumpbin` (which is empty in a plain terminal - VS
# is not on PATH), exported an empty VC_BIN_DIR, and build_exe.bat printed
# "NOTE: dumpbin unavailable - export names not verified": the export check
# silently did nothing on every build where the DLL did not need recompiling.
check("build: the up-to-date path uses the same tool discovery",
      "already up to date" in _bat_txt
      and ":export_tools" in _bat_txt
      and _bat_txt.index("already up to date")
      < _bat_txt.index("goto :export_tools"), "")
check("build: dumpbin discovery asks vswhere when PATH has none",
      "vswhere.exe" in _bat_txt
      and "VC\\Tools\\MSVC" in _bat_txt, "")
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
# TOOLCHAIN + BUILD-PROOF CONTRACT: the batch files are the only way a
# release native helper is produced, so their guarantees are pinned here.
#  - MSVC is found through vswhere/vcvars for any VS version/edition
#    instead of two hardcoded VS 18 paths;
#  - cargo writes to an explicit target dir (a caller CARGO_TARGET_DIR or
#    CARGO_BUILD_TARGET must not move the DLL away from the checked path);
#  - the up-to-date check compares ALL FOUR outputs (Rust DLL + Rust test
#    exe + C++ reference DLL + reference test exe);
#  - both compiled test suites RUN at the end of a build, so a broken Rust
#    or C++ helper fails the build itself, not just the battery;
#  - Cargo.lock participates in the staleness check.
check("build: MSVC is found through vswhere/vcvars for any VS edition",
      "call :find_vcvars" in _bat_txt
      and "vcvars64.bat" in _bat_txt
      and "VC\\Auxiliary\\Build" in _bat_txt
      and "Microsoft Visual Studio\\18\\Community" not in _bat_txt, "")
check("build: cargo uses an explicit target dir",
      '--target-dir "%RUSTDIR%\\target"' in _bat_txt
      and 'set "CARGO_TARGET_DIR="' in _bat_txt
      and 'set "CARGO_BUILD_TARGET="' in _bat_txt, "")
check("build: staleness compares all four native outputs",
      '"%DLL%" "%TESTEXE%" "%CPPDLL%" "%CPPTESTEXE%"' in _bat_txt, "")
# %~tf is MINUTE precision on this system; comparing those strings said
# "equal" for any source edited in the same minute as the build output and
# forced a full rebuild every time. xcopy /D knows the real timestamps.
check("build: staleness uses xcopy /D only (no minute-precision %~t text)",
      'set "SRC_TS=' not in _bat_txt and 'set "OUT_TS=' not in _bat_txt
      and 'xcopy "%~1" "%~2" /D /L /Y' in _bat_txt, "")
check("build: both compiled native test suites run during the build",
      '"%TESTEXE%" >' in _bat_txt and '"%CPPTESTEXE%" >' in _bat_txt
      and "FAILED: test_native.exe reported failures" in _bat_txt
      and "FAILED: test_native_cpp.exe reported failures" in _bat_txt, "")
check("build: build_native covers Cargo.lock in its staleness inputs",
      'set "CARGOLOCK=' in _bat_txt
      and 'call :newer_than_out "%CARGOLOCK%"' in _bat_txt, "")
# build_exe.bat hard safeguards: both DLLs verified, no silent NOTE path,
# retried + byte-verified published-name copy, honest hash failure, a
# console-safe kill wait, and no hookip_version_*.txt left in %TEMP%.
check("build: the export check covers BOTH native DLLs",
      'call :manifest_check "native\\build\\HookIPNative.dll"' in _exe_txt
      and 'call :manifest_check "native\\build\\HookIPNativeCpp.dll"'
      in _exe_txt, "")
check("build: the manifest check reads dumpbin once per DLL",
      'dumpbin /nologo /exports "%~1" > "%EXP_TMP%"' in _exe_txt
      and 'findstr /r /c:" %%e$" "%EXP_TMP%"' in _exe_txt, "")
check("build: a missing dumpbin FAILS instead of shipping unverified",
      "NOTE: dumpbin unavailable" not in _exe_txt
      and "dumpbin is unavailable" in _exe_txt, "")
check("build: the published-name copy is retried and verified",
      "dist\\HookIP.exe differs from dist" in _exe_txt
      and "could not refresh dist\\HookIP.exe" in _exe_txt
      and 'fc /b "dist\\HookIP.exe" "dist\\%EXE_NAME%.exe"' in _exe_txt, "")
check("build: a missing hash fails a published build",
      "could not compute a valid SHA-256" in _exe_txt, "")
check("build: the kill wait works with redirected stdin (no timeout /t)",
      "timeout /t" not in _exe_txt
      and "ping -n 2 127.0.0.1" in _exe_txt, "")
check("build: the version temp file is cleaned up",
      'set "VER_FILE=%TEMP%\\hookip_version_%EXE_NAME%_%RANDOM%.txt"'
      in _exe_txt and 'del /q "%VER_FILE%"' in _exe_txt, "")

if not native.available() or not os.path.isfile(exe):
    # NOT a check: the printed SKIP line is what run_all.py counts. An
    # unconditional check(..., True) here inflated the total without proving
    # anything (the same rule the earlier SKIP branch already follows).
    print("SKIP native C++ tests: build native/build/HookIPNative.dll "
          "with packaging\\build_native.bat")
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
    # IT MUST BE LOSSLESS ON ITS OWN, not only through the Python guard.
    # hookip_fragment_chunk used to append the trailing bytes and then
    # report the count from BEFORE that append, so the last byte of every
    # record was left out of the plan (measured: 117 bytes tiled to 116).
    # The Python caller re-validates the tiling and silently fell back, so
    # only the raw entry point shows it - and only with something AFTER
    # the record, which the fixture above does not have.
    if native.available():
        import ctypes as _ct
        _dll = native._load()
        # `_load()` is honestly typed `CDLL | None`: `available()` says the
        # helper LOADED, it does not narrow the object for a type checker
        # (a refused or half-loaded DLL still returns None). Guard the value
        # itself so the raw entry point is only called on a real handle.
        if _dll is not None:
            _with_tail = planning + b"GET / HTTP/1.1"
            _cap = 512
            _o = (_ct.c_uint32 * _cap)()
            _l = (_ct.c_uint32 * _cap)()
            _rc = _dll.hookip_fragment_chunk(_with_tail, len(_with_tail), 2,
                                             _o, _l, _cap)
            _n = max(0, _rc)
            _cov = sum(_l[i] for i in range(_n))
            _last_end = max((_o[i] + _l[i] for i in range(_n)), default=0)
            check("native: the raw chunk planner tiles the WHOLE record",
                  _n > 0 and _cov == len(_with_tail)
                  and _last_end == len(_with_tail),
                  f"rc={_rc} covered={_cov}/{len(_with_tail)} "
                  f"last_end={_last_end}")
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
        # THE DEFAULT STRATEGY, WHICH THE CHECK ABOVE NEVER USED. 'random'
        # scatters the whole record, so it hid the bug: the cost-first
        # planner cut ONCE inside the hostname and carried everything from
        # there to the end of the record as ONE piece - on the ordinary
        # first flight that piece held the whole name (measured: pieces
        # [109, 9] with sni=(95,111)). 'smart' is what the app ships.
        _rec3 = _hello("busy.example.com")
        _i3 = native.parse_client_hello(_rec3) or {}
        native.set_load(2)
        try:
            _busy_smart = _tc.fragment(_rec3, "smart", 2)
        finally:
            native.set_load(0)
        _p3 = 0
        _safe3 = True
        for _piece in _busy_smart:
            _n3 = _p3 + len(_piece)
            if (_i3.get("sni_start") is not None
                    and _p3 <= _i3["sni_start"]
                    and _i3["sni_end"] <= _n3):
                _safe3 = False
            _p3 = _n3
        check("native: the busy plan hides the hostname on the DEFAULT "
              "strategy too", _safe3 and b"".join(_busy_smart) == _rec3,
              f"{len(_busy_smart)} pieces {[len(p) for p in _busy_smart][:6]}")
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
    # THE FALLBACK IS PART OF THE CONTRACT, NOT ONLY THE DLL. The check above
    # compared the two paths at 0.2 and 0.5 only, so the fallback could (and
    # did) return 0.9969808363488774 at t=1.0 while both native builds return
    # exactly 1.0 - the formula at x=8 is 1 - 9*e^-8, not 1. The old fallback
    # clamped the INPUT to 1.0 and then still ran the formula. A source run
    # (DLL not loaded yet -> fallback) therefore disagreed with a packaged
    # run about the animation's last frame, and the documented endpoint
    # "1 at t=1" was false on the fallback path.
    _sp = native._spring_py
    check("native: the spring FALLBACK matches the native contract at t>=1",
          _sp(1.0) == 1.0 and _sp(1.5) == 1.0 and _sp(1e9) == 1.0,
          f"{_sp(1.0)!r} {_sp(1.5)!r}")
    check("native: the spring fallback clamps NaN/<=0 to 0",
          _sp(float("nan")) == 0.0 and _sp(-1.0) == 0.0
          and _sp(float("-inf")) == 0.0,
          f"{_sp(float('nan'))!r} {_sp(-1.0)!r}")
    _pair = [(i / 100.0, native.spring01(i / 100.0), _sp(i / 100.0))
             for i in range(101)]
    _diff = [p for p in _pair if p[1] != p[2]]
    check("native: spring fallback and native agree at every sampled t",
          not _diff, str(_diff[:2]))
    # NaN MUST NOT ESCAPE THE SPRING CURVE. Every comparison with NaN is
    # false, so the old `t <= 0.0` / `t >= 1.0` guard pair let a NaN run
    # through the formula and the export returned NaN - an out-of-range
    # alpha on the one path that feeds a colour byte. THE WRAPPER HID IT:
    # `min(1.0, max(0.0, nan))` happens to keep max()'s FIRST argument, so
    # native.spring01(nan) answered 0.0 on the broken DLL. That is why the
    # raw export is asked directly here - a wrapper-only check passes on
    # the bug.
    _nan = float("nan")
    _inf = float("inf")
    check("native: the spring curve clamps NaN to 0 (never NaN)",
          native.spring01(_nan) == 0.0, repr(native.spring01(_nan)))
    check("native: the spring curve clamps the infinities",
          native.spring01(_inf) == 1.0 and native.spring01(-_inf) == 0.0,
          f"{native.spring01(_inf)!r} {native.spring01(-_inf)!r}")
    _spring_dll = native._load()
    if _spring_dll is not None:
        try:
            _raw_nan = float(_spring_dll.hookip_spring01(_nan))
        except Exception as _sexc:      # noqa: BLE001
            _raw_nan = f"raised {type(_sexc).__name__}"
        check("native: the RAW DLL export clamps NaN (not only the wrapper)",
              _raw_nan == 0.0, repr(_raw_nan))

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

    # STALE ERROR: a failed earlier candidate must not keep its message as
    # load_error() after a later candidate loads successfully.
    _real_dll = os.path.join(ROOT, "native", "build", "HookIPNative.dll")
    if os.path.isfile(_real_dll):
        native._candidates = lambda: [_stub, _real_dll]
        native._loaded = False
        native._dll = None
        native._path = ""
        native._load_error = ""
        _rel = native._load()
        check("loader: a later valid DLL clears the earlier candidate's error",
              _rel is not None and native._load_error == "",
              f"loaded={_rel is not None} err={native._load_error!r}")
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
# TIER PARITY: the C++ self-test must assert the SAME monotonic rule the
# Rust build does (`t0 <= t1 && t1 <= t2`). The C++ check once used a strict
# `t0 < t1`, which fails for a base below 4 (the weak rung keeps the caller's
# own size, so t0 == t1) - a latent disagreement between the two builds.
try:
    with open(os.path.join(_root, "native", "hookip_native",
                           "src", "lib.rs"), "r", encoding="utf-8") as _rfh:
        _rs_src = _rfh.read()
except OSError:
    _rs_src = ""
check("selftest: the C++ tier assertion matches Rust (non-decreasing)",
      "if (!(t0 <= t1 && t1 <= t2)) return 75;" in _cpp_src
      and "!(t0 <= t1 && t1 <= t2)" in _rs_src,
      "" if _cpp_src and _rs_src else "source unreadable")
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
    # ADAPTIVE SWITCHING: the plan_any_strategy raise retires the helper on
    # its FIRST hard fault (a raising ctypes call is a broken helper, not a
    # bad record) - so the old "faults >= _FAULT_LIMIT" expectation is wrong.
    # What must hold is: the retirement is counted at least once, the cause
    # is recorded, and the raising helper is not called again after it.
    check("fallback: the retirement is counted, not guessed",
          native.faults() >= 1 and "raised" in native.refused_reason(),
          f"faults={native.faults()} reason={native.refused_reason()!r}")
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
    """Every strategy is lossless and records no Python FALLBACK.

    smart and random are routed to the combined native planner (see
    _NATIVE_WINS); chunk and coarse are routed to the Python planner BY
    MEASUREMENT, so for them 'no fallback recorded' means the deliberate
    Python route, not a native crossing. All four must stay lossless and
    fault-free.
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
    _empty_fb = dict(native.fallback_report())
    check("fallback counters: empty input is counted as its own kind",
          _empty_fb.get("empty input", 0) >= 1, str(_empty_fb))
    native.reset_fallback_counters()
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

    # PLANNING IN PYTHON IS NOT A FALLBACK for the Python-routed strategies:
    # the Python planner is the INTENDED path for chunk/coarse while
    # smart/random go to the helper. Counting routed planning as a fallback
    # would make Diagnostics cry wolf on a perfectly healthy helper, forever.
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
        _spied.clear()
        _p_chunk = tlsfrag.fragment(_rec, "chunk", 2)
        _chunk_calls = list(_spied)
        _spied.clear()
        _p_coarse = tlsfrag.fragment(_rec, "coarse", 2)
        _coarse_calls = list(_spied)
    finally:
        native.plan_any_strategy = _orig_any
    check("native: 'random' really uses the combined native planner",
          "plan_any_strategy" in _rand_calls, str(_rand_calls))
    # 'smart' is the DEFAULT strategy: it reaches the helper too, or the
    # routing table's measured win is never collected.
    check("native: 'smart' (the default strategy) reaches the helper",
          "plan_any_strategy" in _smart_calls, str(_smart_calls))
    check("native: 'chunk' and 'coarse' never pay the crossing",
          "plan_any_strategy" not in _chunk_calls
          and "plan_any_strategy" not in _coarse_calls,
          f"chunk={_chunk_calls} coarse={_coarse_calls}")
    check("native: all four routed plans stay lossless",
          all(b"".join(p) == _rec for p in (_p_rand, _p_smart,
                                            _p_chunk, _p_coarse)),
          f"{len(_p_rand)}/{len(_p_smart)}/{len(_p_chunk)}/{len(_p_coarse)}")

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

# ---------------------------------------------------------------------
# LOADER RACE. _load() set `_loaded = True` inside the lock but assigned
# `_dll` only at the end of it, and the unlocked fast path answered
# `return _dll` on the flag alone. Every thread that arrived mid-load
# therefore got None and its connection silently used the Python planner
# while the DLL was perfect (measured: 6 of 6 concurrent callers). The
# fast path may only answer from a VERDICT, never from a started load.
_race_dll, _race_loaded = native._dll, native._loaded
_orig_cands = native._candidates
try:
    native._dll, native._loaded = None, False
    native._load_error, native._REFUSED = "", ""

    def _mid_load_candidates():
        # simulate "another thread is inside the loader right now"
        native._loaded = True
        return _orig_cands()

    native._candidates = _mid_load_candidates
    mid = native._load()
finally:
    native._candidates = _orig_cands
    native._dll, native._loaded = _race_dll, _race_loaded
    native._REFUSED = ""
check("loader: a mid-load caller waits instead of getting None",
      mid is not None, "a thread arriving during the load got None")

# The negative side of the same rule: a settled "no helper" verdict must
# answer from the flag (taking the lock on every connection of a broken
# install is the cost the fast path exists to avoid).
_lr_dll, _lr_loaded, _lr_err = native._dll, native._loaded, native._load_error
try:
    native._dll, native._loaded = None, True
    native._load_error = "simulated: no DLL"
    native._REFUSED = ""
    with mock.patch.object(native, "_load_lock") as _lock:
        settled = native._load()
    locked = _lock.__enter__.called
finally:
    native._dll, native._loaded, native._load_error = _lr_dll, _lr_loaded, _lr_err
check("loader: a settled no-helper verdict does not retake the lock",
      settled is None and not locked, f"locked={locked}")

# THE CLEAN SUCCESS PATH MUST NOT PAY A LOCK. Every native plan calls _ok()
# to clear the consecutive-fault counter; acquiring the fault lock there was
# a global serialization point on every connection even when nothing had
# faulted. A clean counter skips it; a dirty counter still clears under it.
_faults_saved = native._FAULTS
native._FAULTS = 0
with mock.patch.object(native, "_FAULT_LOCK") as _flock_clean:
    native._ok()
_clean_locked = bool(_flock_clean.__enter__.called)
native._FAULTS = 1
with mock.patch.object(native, "_FAULT_LOCK") as _flock_dirty:
    native._ok()
_dirty_ok = native._FAULTS == 0 and bool(_flock_dirty.__enter__.called)
native._FAULTS = _faults_saved
check("native: a clean fault counter does not take the fault lock",
      not _clean_locked and _dirty_ok,
      f"clean_locked={_clean_locked} dirty_ok={_dirty_ok}")

# ---------------------------------------------------------------------
# ARRAY DECODE. The plan arrays are read as raw bytes. `bytes(arr)`
# copies the WHOLE capacity - which grows to the largest record ever
# planned and never shrinks - so after one 64 KB record every later
# connection paid a 64 KB copy to decode a 47-piece plan (32.5 us against
# 1.2 us). Both branches must agree, and at the large capacity the helper
# must read only what it needs.
_bad = []
for _cap in (16, 600, 4095, 4096, 4097, 8000, native._ANY_SAFE):
    for _count in (1, 4, 47, 400):
        if _count > _cap:
            continue
        _arr = (ctypes.c_uint32 * _cap)()
        for _i in range(_count):
            _arr[_i] = (_i * 7919 + _cap) & 0xFFFFFFFF
        _want = struct.unpack(f"<{_count}I", bytes(_arr)[:_count * 4])
        _got = struct.unpack(f"<{_count}I",
                             native._array_bytes(_arr, _count, _cap))
        if _want != _got:
            _bad.append(f"cap={_cap} count={_count}")
check("native: both array-decode branches return the same values",
      not _bad, ", ".join(_bad[:4]))

_Grown = (ctypes.c_uint32 * native._ANY_SAFE)()
for _i in range(47):
    _Grown[_i] = _i
_seen = []
_orig_string_at = ctypes.string_at


def _watch_string_at(*a, **k):
    _seen.append(len(a))
    return _orig_string_at(*a, **k)


with mock.patch.object(ctypes, "string_at", _watch_string_at):
    native._array_bytes(_Grown, 47, native._ANY_SAFE)
    _grown_used_it = bool(_seen)
    _seen.clear()
    native._array_bytes(_Grown, 47, 600)
    _small_used_it = bool(_seen)
check("native: a grown buffer decodes only the needed bytes",
      _grown_used_it, "cs tring_at was not used for a 64 KB buffer")
check("native: a small buffer keeps the cheaper full copy",
      not _small_used_it, "the slow branch was taken on a small buffer")

# ---- C++ REFERENCE vs RUST: the two builds of the SAME ABI ---------------
# packaging/build_native.bat builds BOTH implementations (the shipped Rust
# HookIPNative.dll and the C++ reference HookIPNativeCpp.dll) from one
# header, and the Python side has no way to tell them apart except
# hookip_native_impl(). This loads the reference DLL as a separate module
# (its own CDLL handle - the loaded Rust DLL is untouched) and compares
# what the two answer on the same inputs, so "they satisfy the same ABI"
# is proven instead of assumed.
def test_cpp_reference_parity():
    import ctypes as _ct
    cpp_path = os.path.join(ROOT, "native", "build", "HookIPNativeCpp.dll")
    # The reference DLL is named HookIPNativeCpp.dll by build_native.bat; a
    # scratch build from the other session's experiments may be the only
    # copy present, so look for the implementation id rather than the name.
    if not os.path.isfile(cpp_path):
        _alt = os.path.join(ROOT, "native", "build", "cppref.dll")
        if os.path.isfile(_alt):
            try:
                _probe = _ct.CDLL(_alt)
                if int(_probe.hookip_native_impl()) == 1:
                    cpp_path = _alt
            except (OSError, AttributeError):
                pass
    if not os.path.isfile(cpp_path):
        print("SKIP native C++ reference parity (HookIPNativeCpp.dll not "
              "built - run packaging\\build_native.bat)")
        return
    try:
        cpp = _ct.CDLL(cpp_path)
    except OSError as _exc:
        check("parity: the C++ reference DLL loads", False, str(_exc))
        return
    # A REAL condition, not an unconditional `check(..., True)`: the CDLL
    # handle must carry the reference binary we just opened, otherwise the
    # "loads" line inflated the total without proving anything (the failure
    # path above returns without counting a check, so this is the pass case).
    check("parity: the C++ reference DLL loads",
          isinstance(cpp, _ct.CDLL) and cpp._name == cpp_path,
          str(getattr(cpp, "_name", "")))
    _rust_dll = native._load()
    if _rust_dll is None:
        print("SKIP native C++ reference parity (Rust helper not loaded)")
        return
    check("parity: the reference reports the C++ implementation id",
          int(cpp.hookip_native_impl()) == 1, str(int(cpp.hookip_native_impl())))
    check("parity: the reference answers the same ABI version",
          int(cpp.hookip_native_abi()) == int(_rust_dll.hookip_native_abi()),
          "")
    check("parity: the reference passes its own self-test",
          int(cpp.hookip_selftest()) == 0, str(int(cpp.hookip_selftest())))
    if not all(hasattr(cpp, _n) for _n in (
            "hookip_shades_fill", "hookip_layout_cols",
            "hookip_resize_phase", "hookip_resize_available")):
        # a partial scratch build (another session's experiment): the parser
        # and planner halves below still prove what they can, the rest is
        # reported instead of failing the battery on a file nobody ships.
        print("SKIP native C++ reference parity: partial reference build "
              "(no shader/layout/resize exports)")
        _partial_ref = True
    else:
        _partial_ref = False
    # the parser answers the same offsets on every hello the Rust build is
    # compared against (random corruptions included: a disagreement is the
    # "one path fragments, the other sends it whole" bug class)
    class _Inf(_ct.Structure):
        _fields_ = [("total", _ct.c_uint32), ("sni_start", _ct.c_uint32),
                    ("sni_end", _ct.c_uint32), ("has_sni", _ct.c_int32)]
    parse_c = cpp.hookip_parse_client_hello
    parse_c.argtypes = [_ct.c_char_p, _ct.c_uint32, _ct.c_int,
                        _ct.POINTER(_Inf)]
    parse_c.restype = _ct.c_int
    plan_c = cpp.hookip_plan_strategy
    plan_c.argtypes = [_ct.c_uint32, _ct.c_char_p, _ct.c_uint32, _ct.c_int,
                       _ct.c_uint32, _ct.POINTER(_Inf),
                       _ct.POINTER(_ct.c_uint32), _ct.POINTER(_ct.c_uint32),
                       _ct.c_uint32]
    plan_c.restype = _ct.c_int
    rnd = random.Random(0xC0FFEE)
    bad, checked = [], 0
    for i in range(400):
        if i % 3 == 0:
            blob = _hello(rnd.choice(("example.com", "a.b", "x" * 40)))
        else:
            blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 260)))
        for partial in (False, True):
            a, b = native._Info(), _Inf()
            # native._load() binds hookip_parse_client_hello with
            # native._Info; the raw reference call uses the local struct,
            # which has the same 16-byte layout (asserted in the ABI tests)
            ra = int(_rust_dll.hookip_parse_client_hello(
                blob, len(blob), 1 if partial else 0, _ct.byref(a)))
            rb = int(parse_c(blob, len(blob), 1 if partial else 0,
                             _ct.byref(b)))
            checked += 1
            if (ra, a.total, a.sni_start, a.sni_end, a.has_sni) != (
                    rb, b.total, b.sni_start, b.sni_end, b.has_sni):
                bad.append((i, partial, ra, rb))
    check("parity: both builds parse every record identically",
          checked >= 800 and not bad, str(bad[:4]))
    # the combined planner: same rc, same chunk count, lossless, hostname
    # never whole - for all four strategies
    _rec = _hello("parity.example.com")
    _inf = tlsfrag.parse_client_hello(_rec)
    _s, _e = _inf["sni_start"], _inf["sni_end"]
    _pbad = []
    for sid in (0, 1, 2, 3):
        offs = (_ct.c_uint32 * 64)()
        lens = (_ct.c_uint32 * 64)()
        inf = _Inf()
        rc = int(plan_c(sid, _rec, len(_rec), 0, 2, _ct.byref(inf),
                        offs, lens, 64))
        if rc < 2:
            _pbad.append((sid, "rc", rc))
            continue
        pos = 0
        for k in range(rc - 1):
            if lens[k] == 0 or offs[k] != pos:
                _pbad.append((sid, "gap", k))
            if offs[k] <= _s and offs[k] + lens[k] >= _e:
                _pbad.append((sid, "whole hostname", k))
            pos = offs[k] + lens[k]
        if pos != len(_rec):
            _pbad.append((sid, "lossy", pos))
    check("parity: the C++ planner covers all four strategies losslessly",
          not _pbad, str(_pbad[:4]))
    # the planner's random strategies draw from an xoshiro/splitmix RNG on
    # both sides, so the PIECE COUNT is not comparable - the SHAPE is.
    # Every strategy and every piece size must stay lossless and never
    # carry the whole hostname in one piece on the reference too.
    _sbad = []
    for _st in (0, 1, 2, 3):
        for _n in (1, 2, 8, 40):
            offs = (_ct.c_uint32 * 512)()
            lens = (_ct.c_uint32 * 512)()
            inf = _Inf()
            rc = int(plan_c(_st, _rec, len(_rec), 0, _n, _ct.byref(inf),
                            offs, lens, 512))
            if rc < 2:
                _sbad.append((_st, _n, "rc", rc))
                continue
            pos = 0
            for k in range(rc - 1):
                if lens[k] == 0 or offs[k] != pos or offs[k] + lens[k] > len(_rec):
                    _sbad.append((_st, _n, "piece", k))
                    break
                if offs[k] <= _s and offs[k] + lens[k] >= _e and _e - _s >= 2:
                    _sbad.append((_st, _n, "whole hostname", k))
                    break
                pos = offs[k] + lens[k]
            else:
                if pos != len(_rec):
                    _sbad.append((_st, _n, "lossy", pos))
    check("parity: the C++ planner keeps the no-whole-hostname rule at "
          "every size", not _sbad, str(_sbad[:4]))
    # the frame shader and the layout fit must agree value for value
    if not _partial_ref:
        c_shades = cpp.hookip_shades_fill
        c_shades.argtypes = [_ct.c_uint32, _ct.c_uint32, _ct.c_uint32,
                             _ct.POINTER(_ct.c_uint32)]
        c_shades.restype = _ct.c_int
        n = 6
        tab_c = (_ct.c_uint32 * n)()
        tab_r = (_ct.c_uint32 * n)()
        c_shades(0x141a27, 0x1b2130, n, tab_c)
        _rust_dll.hookip_shades_fill(0x141a27, 0x1b2130, n, tab_r)
        check("parity: both builds produce the same shade table",
              list(tab_c) == list(tab_r), f"{list(tab_c)} vs {list(tab_r)}")
        c_lay = cpp.hookip_layout_cols
        c_lay.argtypes = [_ct.c_uint32] * 7 + [_ct.POINTER(_ct.c_uint32),
                                               _ct.POINTER(_ct.c_int32)]
        c_lay.restype = _ct.c_int
        lc, lr = (_ct.c_uint32 * 3)(), (_ct.c_uint32 * 3)()
        fc, fr = _ct.c_int32(), _ct.c_int32()
        rc1 = c_lay(792, 298, 152, 230, 0, 720, 4, lc, _ct.byref(fc))
        rc2 = _rust_dll.hookip_layout_cols(792, 298, 152, 230, 0, 720, 4,
                                           lr, _ct.byref(fr))
        check("parity: both builds fit the Diagnostics columns the same way",
              rc1 == rc2 == 1 and list(lc) == list(lr) and fc.value == fr.value,
              f"{list(lc)}/{fc.value} vs {list(lr)}/{fr.value}")
        # the resize availability/phase contract: both DLLs start idle and
        # agree on availability
        for _name in ("hookip_resize_phase", "hookip_resize_available"):
            _f = getattr(cpp, _name)
            _f.argtypes = []
            _f.restype = _ct.c_int
            _rf = getattr(_rust_dll, _name, None)
            if _rf is not None:
                _rf.argtypes = []
                _rf.restype = _ct.c_int
        _cpp_av = int(cpp.hookip_resize_available())
        _cpp_ph = int(cpp.hookip_resize_phase())
        _rs_av = (int(_rust_dll.hookip_resize_available())
                  if hasattr(_rust_dll, "hookip_resize_available") else -1)
        _rs_ph = (int(_rust_dll.hookip_resize_phase())
                  if hasattr(_rust_dll, "hookip_resize_phase") else -1)
        check("parity: both builds report the resize preview the same way",
              _cpp_av == 1 and _rs_av == 1
              and _cpp_ph == 0 and _rs_ph == 0
              and native.resize_phase() == 0,
              f"cpp={_cpp_av}/{_cpp_ph} rust={_rs_av}/{_rs_ph}")
    native.reset_refusal()


test_cpp_reference_parity()

# and the real call path must stay lossless once the buffer HAS grown:
# a big record first, then an ordinary one, which is the sequence that
# used to pay the 64 KB copy on the ordinary connection.
if native.available():
    _big_head = _hello("a" * 200)
    _big_rec = _big_head + b"B" * (native._ANY_SAFE - 8 - len(_big_head))
    import ctypes as _ct_grown
    _sa_calls = []
    _real_string_at = _ct_grown.string_at

    def _spy_string_at(*a, **k):
        _sa_calls.append(1)
        return _real_string_at(*a, **k)

    _ct_grown.string_at = _spy_string_at
    try:
        _big_parts = native.plan_any_strategy(_big_rec, 0, 2)
    finally:
        _ct_grown.string_at = _real_string_at
    _buf_now = getattr(native._ANY_LOCAL, "buf", None)
    check("native: a huge plan uses the exact read path and keeps its bytes",
          _big_parts is not None and b"".join(_big_parts[1]) == _big_rec
          and len(_sa_calls) == 2,
          f"parts={None if _big_parts is None else len(_big_parts[1])} "
          f"string_at={len(_sa_calls)}")
    check("native: a huge record does not pin a huge per-thread buffer",
          _buf_now is not None
          and int(_buf_now["cap"]) <= int(native._ANY_TL_MAX),
          f"cap={None if _buf_now is None else _buf_now['cap']} "
          f"limit={native._ANY_TL_MAX}")
    _small_rec = _hello("www.example.com")
    _small_calls = []
    _ct_grown.string_at = lambda *a, **k: (
        _small_calls.append(1) or _real_string_at(*a, **k))
    try:
        _small_parts = native.plan_any_strategy(_small_rec, 0, 2)
    finally:
        _ct_grown.string_at = _real_string_at
    _small_cap = int((getattr(native._ANY_LOCAL, "buf", None) or {}).get(
        "cap", 0))
    _small_expect = 2 if _small_cap > native._ARRAY_COPY_MAX else 0
    check("native: a small plan after a huge record is exact and cheap",
          _small_parts is not None
          and b"".join(_small_parts[1]) == _small_rec
          and len(_small_calls) == _small_expect,
          f"parts={None if _small_parts is None else len(_small_parts[1])} "
          f"string_at={len(_small_calls)} cap={_small_cap} "
          f"expect={_small_expect}")
else:
    print("SKIP native grown-buffer plans (helper unavailable)")


def test_concurrent_native_plans_do_not_serialize():
    """No global scratch lock sits around the planner call.

    A process-wide scratch lock serialised every native call. A barrier in
    a fake helper proves two workers can both be inside the Python-level
    callable at once; under the old lock the first thread times out at the
    barrier and both plans fail. (The real short-plan fast handle is a
    PyDLL entry point, which deliberately keeps the GIL instead of paying
    the CDLL release/reacquire convoy - see the PyDLL test below.)
    """
    import threading
    native.reset_refusal()
    _saved = (native._dll, native._loaded, native._load_error,
              native._REFUSED, native._FAULTS, native._last_reason)

    class _ConcurrentHelper:
        hookip_native_abi = staticmethod(lambda: 1)

        def __init__(self):
            self.barrier = threading.Barrier(2)
            self.entered = 0
            self.lock = threading.Lock()

        def hookip_plan_strategy(self, sid, buf, nraw, allow_partial, n,
                                 info_ptr, offs, lens, cap):
            with self.lock:
                self.entered += 1
            self.barrier.wait(timeout=2.0)
            info = getattr(info_ptr, "_obj", info_ptr)
            info.total = nraw
            info.has_sni = 0
            info.sni_start = 0
            info.sni_end = 0
            mid = nraw // 2
            offs[0], lens[0] = 0, mid
            offs[1], lens[1] = mid, nraw - mid
            return 3

    helper = _ConcurrentHelper()
    native._dll = helper
    native._loaded = True
    native._load_error = ""
    rec = _hello("parallel.example")
    answers = [None, None]
    errors = []

    def worker(i):
        try:
            answers[i] = native.plan_any_strategy(rec, 0, 2)
        except Exception as exc:      # noqa: BLE001 - record the failure
            errors.append(f"{type(exc).__name__}: {exc}")

    try:
        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(8)
        ok = (not errors
              and all(isinstance(a, tuple) and a[1] for a in answers)
              and all(b"".join(a[1]) == rec for a in answers
                      if isinstance(a, tuple) and a[1]))
        check("native: concurrent workers plan in parallel "
              "(no global scratch lock)", ok,
              f"entered={helper.entered} errors={errors} "
              f"answers={answers}")
    finally:
        native.reset_refusal()
        native._dll, native._loaded, native._load_error = _saved[:3]
        native._REFUSED = _saved[3]
        native._FAULTS = _saved[4]
        native._last_reason = _saved[5]
        native.reset_fallback_counters()


test_concurrent_native_plans_do_not_serialize()


def test_hostile_helper_answers_are_refused():
    """A damaged or shimmed helper that answers a piece count LARGER than
    the scratch buffer we handed it must be refused as a fault - never
    unpacked past the end of the ctypes array."""
    native.reset_refusal()
    _saved = (native._dll, native._loaded, native._load_error)
    native._loaded = True
    native._load_error = ""

    class _Liar:
        hookip_native_abi = staticmethod(lambda: 1)

        def hookip_parse_client_hello(self, *a):
            return 0

        def hookip_plan_strategy(self, *a):
            # write a plausible parse into info and claim way too many
            # pieces (cap is len(record)+4 at most)
            info = a[5]
            info.total = 8
            info.has_sni = 1
            info.sni_start = 1
            info.sni_end = 5
            return 999999

    native._dll = _Liar()
    try:
        hello = _hello("liar.example")
        _faults0 = native.faults()
        got = native.plan_any_strategy(hello, 0, 2)
        check("hostile helper: an oversized piece count falls back to None",
              got is None, str(got))
        check("hostile helper: an oversized count is counted as a fault",
              native.faults() > _faults0, str(native.faults()))
    finally:
        native.reset_refusal()
        native._dll, native._loaded, native._load_error = _saved


def test_damaged_answers_and_bad_calls_stay_separate():
    """A broken helper ANSWER is a fault; a refused ask or a bad caller
    value is NOT. The wrappers used to mix the two up, and the planner
    used to index past its scratch buffers on an oversized count."""
    native.reset_refusal()
    _saved = (native._dll, native._loaded, native._load_error)
    native._loaded = True
    native._load_error = ""

    class _BadPlan:
        hookip_native_abi = staticmethod(lambda: 1)

        def hookip_plan(self, strat, buf, n, partial, chunk, info, offs, lens,
                        cap):
            info.total = n
            info.has_sni = 0
            return cap + 5000

    native._dll = _BadPlan()
    try:
        _f0 = native.faults()
        hello = _hello("liar.example")
        try:
            got = native.plan_smart(hello)
            raised = ""
        except Exception as exc:          # noqa: BLE001 - must never raise
            got, raised = None, f"{type(exc).__name__}: {exc}"
        check("hostile helper: plan_smart refuses an oversized count "
              "without raising", got is None and not raised, raised)
        check("hostile helper: plan_smart counts the oversized count",
              native.faults() > _f0, str(native.faults()))
    finally:
        native.reset_refusal()
        native._dll, native._loaded, native._load_error = _saved

    class _RefusingSpark:
        hookip_native_abi = staticmethod(lambda: 1)

        def hookip_spark_frame(self, *a):
            return 0

        def hookip_set_load(self, *a):
            return 2

        def hookip_set_tier(self, *a):
            return 1

    native._dll = _RefusingSpark()
    native._loaded = True
    try:
        native.reset_refusal()
        _f0 = native.faults()
        ring = [(float(i % 5), float(i % 3)) for i in range(720)]
        _answers = [native.spark_frame(ring, 600, 100.0, 50.0, 12.0)
                    for _ in range(4)]
        check("spark: a refused frame answers None, not a fault",
              _answers == [None, None, None, None] and native.faults() == _f0
              and native.available() is True,
              f"{_answers} faults={native.faults()} "
              f"reason={native.refused_reason()!r}")
        for _ in range(4):
            native.set_load(object())
            native.set_tier(object())
        check("shades: a bad caller value is not a native fault",
              native.faults() == _f0 and native.available() is True
              and native.refused_reason() == "",
              f"faults={native.faults()} reason={native.refused_reason()!r}")
    finally:
        native.reset_refusal()
        native._dll, native._loaded, native._load_error = _saved

    class _DishonestSpark:
        hookip_native_abi = staticmethod(lambda: 1)

        def hookip_spark_frame(self, *a):
            return a[-1] + 5          # more points than the buffer holds

        def hookip_shade_steps_tier(self, *a):
            return 99

    native._dll = _DishonestSpark()
    native._loaded = True
    try:
        native.reset_refusal()
        _f0 = native.faults()
        ring = [(float(i % 5), float(i % 3)) for i in range(720)]
        got = native.spark_frame(ring, 180, 100.0, 50.0, 12.0)
        check("spark: an impossible point count is a fault",
              got is None and native.faults() == _f0 + 1,
              f"{got} faults={native.faults()}")
        steps = native.shade_steps_tier(1, 6)
        check("shades: an out-of-range tier answer uses the Python rule",
              steps == 6 and native.faults() == _f0 + 2,
              f"{steps} faults={native.faults()}")
    finally:
        native.reset_refusal()
        native._dll, native._loaded, native._load_error = _saved

    hello_raw = _hello("liar.example")
    _parsed = tlsfrag.parse_client_hello(hello_raw)

    class _BadFrag:
        hookip_native_abi = staticmethod(lambda: 1)

        def hookip_parse_client_hello(self, buf, n, partial, info):
            info.total = n
            info.has_sni = 1
            info.sni_start = _parsed["sni_start"]
            info.sni_end = _parsed["sni_end"]
            return 1

        def hookip_fragment_chunk(self, *a):
            return a[-1] + 10

    native._dll = _BadFrag()
    native._loaded = True
    try:
        native.reset_refusal()
        _f0 = native.faults()
        got = native.fragment_chunk(hello_raw, 2)
        check("hostile helper: fragment_chunk refuses an oversized count",
              got is None and native.faults() == _f0 + 1,
              f"{got} faults={native.faults()}")
    finally:
        native.reset_refusal()
        native._dll, native._loaded, native._load_error = _saved

    out = bytearray(10)
    got = native.split_copy(b"abcdefghij", [0, 5], [5, 5], out)
    check("split copy: a writable buffer is filled",
          got == ([(0, 5), (5, 5)], 10) and bytes(out) == b"abcdefghij",
          str(got))
    check("split copy: a read-only buffer is refused, not copied",
          native.split_copy(b"abcdefghij", [0, 5], [5, 5],
                            b"abcdefghij") is None, "")
    check("spark: a malformed ring row is refused before the native call",
          native._spark_flat([(1.0, 2.0, 3.0), (4.0, 5.0, 6.0)]) is None, "")
    # bytes(10**30) raises OverflowError, and int(float('inf')) inside the
    # spark_band fallback did too: both escaped wrappers whose contract is
    # "None means fall back", not an exception on the connection path.
    try:
        _huge_ok = (
            native.parse_client_hello(10**30) is None
            and native.plan_smart(10**30) is None
            and native.plan_under_load(10**30) is None
            and native.split_copy(10**30, [0], [1], bytearray(4)) is None
            and native.fragment_chunk(10**30) is None
            and native.spark_band(float("inf"), 0) is None
            and native.spark_peak([(1.0, 2.0)]) == 2.0)
        _huge_err = ""
    except Exception as _exc:      # noqa: BLE001 - raising IS the bug
        _huge_ok = False
        _huge_err = f"{type(_exc).__name__}: {_exc}"
    check("robustness: a huge int / non-finite colour never raises",
          _huge_ok, _huge_err)


def test_native_env_toggle_is_ordered_under_the_lock():
    """HOOKIP_NATIVE=0 must be checked under the loader lock before the
    `_loaded` verdict: an unlocked check raced the first worker to win,
    one thread latched 'disabled' while another loaded the DLL (or the
    env was ignored because _dll was already loaded)."""
    import inspect as _inspect
    _lsrc = _inspect.getsource(native._load)
    _with = _lsrc.find("with _load_lock:")
    _env = _lsrc.find('os.environ.get("HOOKIP_NATIVE"')
    check("native env toggle: HOOKIP_NATIVE is read inside the loader lock",
          _with != -1 and _env > _with, f"lock={_with} env={_env}")
    _saved = (native._dll, native._loaded, native._load_error, native._path)
    _env_saved = os.environ.get("HOOKIP_NATIVE")
    native._dll = None
    native._loaded = False
    native._load_error = ""
    try:
        os.environ["HOOKIP_NATIVE"] = "0"
        check("native env toggle: HOOKIP_NATIVE=0 really disables the helper",
              native._load() is None and "HOOKIP_NATIVE" in native._load_error,
              str(native._load_error))
    finally:
        if _env_saved is None:
            os.environ.pop("HOOKIP_NATIVE", None)
        else:
            os.environ["HOOKIP_NATIVE"] = _env_saved
        native._dll, native._loaded, native._load_error, native._path = _saved
        if native._dll is None and native._loaded:
            # restore the real verdict for any later check in this suite
            native._loaded = False
            native._load_error = ""


def test_short_plans_use_pydll_fast_handle():
    """Short records use the GIL-holding PyDLL entry; long records use CDLL.

    CDLL releases/reacquires the GIL on every call; under worker
    concurrency that handshake cut measured planner throughput from ~66k/s
    (one thread) to ~42-49k/s (2-8 threads), while PyDLL reached ~72-78k/s.
    Only short records take the PyDLL path so a huge plan cannot hold the
    GIL for long. A fake DLL must still use its own hookip_plan_strategy.
    """
    native.reset_refusal()
    if not native.available():
        print("SKIP native PyDLL fast handle (helper unavailable)")
        return
    _fast_real = native._PLAN_FAST
    _fast_h = getattr(native._PLAN_FAST_SOURCE, "_handle", None)
    _dll_h = getattr(native._dll, "_handle", None)
    check("native: planner exposes a PyDLL fast handle",
          _fast_real is not None
          and native._PLAN_PYDLL is not None
          and _fast_h is not None and _fast_h == _dll_h,
          f"fast={_fast_real!r} dll={native._dll!r} "
          f"dll_h={_dll_h} source_h={_fast_h}")
    if _fast_real is None:
        return
    calls = []

    def _spy_fast(*a):
        calls.append(1)
        return _fast_real(*a)

    small = _hello("fast.example")
    big = (_hello("big.example")
           + b"B" * (native._PYPLAN_MAX_BYTES + 32 - len(_hello(
               "big.example"))))
    native._PLAN_FAST = _spy_fast
    try:
        small_ans = native.plan_any_strategy(small, 0, 2)
        small_calls = len(calls)
        big_ans = native.plan_any_strategy(big, 0, 2)
        big_calls = len(calls) - small_calls
    finally:
        native._PLAN_FAST = _fast_real
        native.reset_fallback_counters()
    check("native: short plans use the PyDLL fast handle, long plans use CDLL",
          small_ans is not None and small_calls == 1
          and big_ans is not None and big_calls == 0,
          f"small_calls={small_calls} big_calls={big_calls} "
          f"small={small_ans is not None} big={big_ans is not None}")


def test_wrapper_integer_boundaries_and_plan_smart_hostname():
    """ctypes masks ints at the u32 boundary: huge/negative wrapper asks
    used to wrap silently (split_copy copied from offset 0, shade_lookup
    returned the first shade, spark max_points wrapped into a decimation
    target, fragment_chunk's chunk size wrapped to 0/0xFFFFFFFF, layout's
    2**32 want beat the cap). Also plan_smart never applied the
    no-whole-hostname rule. All confirmed by the native audit; each
    check below fails on the old behaviour."""
    native.reset_refusal()
    native._load()
    # plan_smart whole-hostname hostile DLL
    _saved = (native._dll, native._loaded, native._load_error)
    native._loaded = True
    native._load_error = ""

    hello_ps = _hello("liar.example")
    _psinfo = tlsfrag.parse_client_hello(hello_ps)
    _ps_s, _ps_e = int(_psinfo["sni_start"]), int(_psinfo["sni_end"])

    class _WholePlan:
        hookip_native_abi = staticmethod(lambda: 1)

        def hookip_plan(self, strat, buf, n, partial, chunk, info, offs,
                        lens, cap):
            inf = native.ctypes.cast(
                info, native.ctypes.POINTER(native._Info)).contents
            inf.total = n
            inf.has_sni = 1
            inf.sni_start = _ps_s
            inf.sni_end = _ps_e
            offs[0] = 0
            lens[0] = n
            return 2   # single piece covering the whole record + hostname

    native._dll = _WholePlan()
    try:
        _f0 = native.faults()
        got = native.plan_smart(hello_ps)
        check("plan_smart: a one-piece plan hiding the hostname is refused",
              got is None and native.faults() > _f0,
              f"{got!r} faults {native.faults() - _f0}")
    finally:
        native.reset_refusal()
        native._dll, native._loaded, native._load_error = _saved

    native.reset_refusal()
    if native.available():
        buf = bytearray(10)
        data = b"0123456789"
        check("split_copy: huge/negative offsets and lengths return None",
              native.split_copy(data, [2 ** 32], [10], buf) is None
              and native.split_copy(data, [-2 ** 32], [10], buf) is None
              and native.split_copy(data, [0], [2 ** 32 + 10], buf) is None,
              "")
        FROM, TO, STEPS = 0x141A27, 0x1B2130, 6
        if native.shade_warm(FROM, TO, STEPS) is not None:
            _last = native.shade_lookup(FROM, TO, STEPS, STEPS - 1)
            check("shade_lookup: a huge index clamps to the last shade",
                  native.shade_lookup(FROM, TO, STEPS, 2 ** 32) == _last
                  and native.shade_lookup(FROM, TO, STEPS, 2 ** 40) == _last,
                  f"{native.shade_lookup(FROM, TO, STEPS, 2 ** 32)!r} "
                  f"{_last!r}")
            check("shade_lookup: a bad argument returns None, not ValueError",
                  native.shade_lookup(-1, TO, STEPS, 0) is None
                  and native.shade_lookup(FROM, TO, 1, 0) is None, "")
        check("shade_steps_tier: huge levels clamp like the fallback",
              native.shade_steps_tier(2 ** 40, 6)
              == native.shade_steps_tier(2, 6)
              and native.shade_steps_tier(2 ** 63, 6)
              == native.shade_steps_tier(2, 6),
              f"{native.shade_steps_tier(2 ** 40, 6)}")
        check("spark: max_points past u32 is refused, not wrapped",
              native.spark_frame([(1.0, 2.0), (3.0, 4.0)], 2 ** 32 + 180,
                                 100.0, 50.0, 2.0) is None
              and native.spark_ring_frame(2 ** 32, 100.0, 50.0, 2.0)
              is None, "")
        _h = _hello("clamp.example")
        _big = native.fragment_chunk(_h, 2 ** 32)
        _neg = native.fragment_chunk(_h, -1)
        _zero = native.fragment_chunk(_h, 0)
        # chunk splits around the SNI are randomized, so compare structure:
        # the old wrap sent 2**32 to 0 -> 117 one-byte pieces; the clamp
        # keeps a sane plan; -1/0 clamp to 1 -> every piece is one byte.
        check("fragment_chunk: huge/negative chunk sizes clamp like the fallback",
              _big is not None and b"".join(_big) == _h
              and len(_big) < 10
              and _neg is not None and len(_neg) == len(_h)
              and all(len(p) == 1 for p in _neg)
              and _zero == _neg
              and getattr(native, "fragment_chunk")(_h, None) is None,
              f"big={None if _big is None else len(_big)} "
              f"neg={None if _neg is None else len(_neg)}")
    else:
        check("wrapper boundary tests require the native helper", False,
              "DLL unavailable")

    # fallback accounting: every empty-input wrapper records its kind, and
    # a malformed fragment_chunk record is counted ONCE
    native.reset_fallback_counters()
    native.parse_client_hello(b"")
    native.fragment_chunk(b"")
    native.plan_smart(b"")
    native.plan_under_load(b"")
    tlsfrag.fragment(b"", "smart", 2)
    check("fallback counters: every empty-input wrapper records it",
          native.fallback_report().get("empty input", 0) >= 5,
          str(native.fallback_report()))
    native.reset_fallback_counters()
    native.fragment_chunk(b"\x16\x03\x01\x00\x05" + b"\xff" * 5)
    check("fragment_chunk: a malformed record is counted once",
          sum(native.fallback_report().values()) == 1,
          str(native.fallback_report()))
    native.reset_fallback_counters()

    # api_report: a refused helper that IS loaded still names its exports
    # and says why it was refused (not 'DLL missing')
    if native._dll is not None:
        _prev = native._REFUSED
        native._REFUSED = "probe refused"
        try:
            rep = native.api_report()
        finally:
            native._REFUSED = _prev
        check("api_report: refused-but-loaded helper keeps its export report",
              rep.get("refused") == "probe refused"
              and len(rep.get("present", [])) >= 30,
              f"refused={rep.get('refused')!r} present={len(rep.get('present', []))}")


test_wrapper_integer_boundaries_and_plan_smart_hostname()


test_hostile_helper_answers_are_refused()
test_damaged_answers_and_bad_calls_stay_separate()
test_short_plans_use_pydll_fast_handle()
test_native_env_toggle_is_ordered_under_the_lock()


print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
