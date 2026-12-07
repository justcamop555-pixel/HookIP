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
    check("native: Python bridge SKIP is visible", True)
    print()
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0 if all(c for _, c in RESULTS) else 1)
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

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
