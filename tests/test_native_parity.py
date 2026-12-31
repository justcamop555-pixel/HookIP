"""Combined C++/Rust native check: Rust unit tests + cross-language parity.

The app ships a Rust cdylib (native/hookip_native/src/*.rs -> HookIPNative.dll)
and keeps a C++ reference implementation (native/hookip_native.cpp ->
HookIPNativeCpp.dll) that satisfies the same 39-export C ABI. The other native
suites test one side, or the Python bridge against one side. This suite is the
place where the two implementations are compared DIRECTLY, export by export:

  1. the Rust crate's own unit tests really run (`cargo test --offline`) and
     none is ignored: the count of executed tests must equal the number of
     #[test] functions in src/*.rs;
  2. both DLLs export exactly the names in hookip_native.h and the .def list
     in packaging/build_native.bat (read from the PE export tables themselves);
  3. every deterministic export agrees between Rust and C++ (frame shader,
     spark, layout, spring, split_copy, parser over all prefixes + fuzz);
  4. the random planners are compared on what must be true for BOTH: same
     parse struct, lossless contiguous cover, never the whole hostname in one
     piece, same capacity refusals, same tier floor, same plan_load contract;
  5. the resize contract answers the same on an idle process.

No third-party modules. Missing toolchain/DLLs are printed as SKIP lines, never
counted as passes.
"""
import ctypes as C
import json
import os
import random
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
BUILD = os.path.join(REPO, "native", "build")
RUSTDIR = os.path.join(REPO, "native", "hookip_native")
SRCDIR = os.path.join(RUSTDIR, "src")

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          ("  [" + str(detail) + "]" if detail and not cond else ""),
          flush=True)


def skip(msg):
    print("SKIP " + msg, flush=True)


# ---------------------------------------------------------------------
# 1. SOURCE CONTRACT (always runs, no compiler needed)
# ---------------------------------------------------------------------
def _def_names():
    """The export list build_native.bat puts in HookIPNative.def."""
    bat = open(os.path.join(REPO, "packaging", "build_native.bat"),
               encoding="utf-8").read()
    # Anchor at the EXPORTS block: an unanchored match can start at the
    # earlier `for %%s in (src\*.rs)` and swallow the path names.
    m = re.search(r"echo EXPORTS\s*\n\s*for %%s in \((.*?)\) do >> "
                  r"\"%DEFLIST%\"", bat, re.S)
    if not m:
        return []
    return re.findall(r"(hookip_[a-z0-9_]+)", m.group(1))


def _header_names():
    hdr = open(os.path.join(REPO, "native", "hookip_native.h"),
               encoding="utf-8").read()
    return re.findall(r"HOOKIP_API\s+[A-Za-z0-9_*\s]+?\b(hookip_[a-z0-9_]+)\s*\(",
                      hdr)


def _rust_test_count():
    n = 0
    for name in sorted(os.listdir(SRCDIR)):
        if name.endswith(".rs"):
            src = open(os.path.join(SRCDIR, name), encoding="utf-8").read()
            n += len(re.findall(r"#\[test\]", src))
    return n


_src_rs = sorted(n for n in os.listdir(SRCDIR) if n.endswith(".rs"))
_lib_rs = open(os.path.join(SRCDIR, "lib.rs"), encoding="utf-8").read()
_undeclared = [n for n in _src_rs if n != "lib.rs"
               and not re.search(r"\bmod\s+" + re.escape(n[:-3]) + r"\s*;",
                                 _lib_rs)]
check("source: every Rust module in src/ is declared in lib.rs",
      not _undeclared, str(_undeclared))
_cargo = open(os.path.join(RUSTDIR, "Cargo.toml"), encoding="utf-8").read()
_dep_entries = []
_section = ""
for _line in _cargo.splitlines():
    _st = _line.strip()
    if _st.startswith("[") and _st.endswith("]"):
        _section = _st.strip("[]").strip()
        continue
    if _section in ("dependencies", "build-dependencies", "dev-dependencies") \
            and _st and not _st.startswith("#"):
        _dep_entries.append(_st)
check("source: the crate is a dependency-free cdylib",
      'crate-type = ["cdylib"]' in _cargo and not _dep_entries,
      str(_dep_entries))
_defs = _def_names()
_hdr = _header_names()
check("source: the .def export list and the header declare the same names",
      len(_defs) == len(set(_defs)) and set(_defs) == set(_hdr)
      and len(_hdr) == len(set(_hdr)),
      f"def={len(_defs)} hdr={len(_hdr)} "
      f"diff={(set(_defs) ^ set(_hdr))}")
_n_rust_tests = _rust_test_count()
check("source: the Rust crate carries its unit tests",
      _n_rust_tests >= 15, str(_n_rust_tests))

# The staleness list in test_native.py must discover every src/*.rs (a
# hardcoded list omitted resize.rs once and left the suite on a stale DLL).
_tn_src = open(os.path.join(HERE, "test_native.py"), encoding="utf-8").read()
check("source: test_native.py discovers Rust modules instead of naming them",
      "os.listdir(_RUST_SRC_DIR)" in _tn_src
      and "HookIPNativeCpp.dll" in _tn_src
      and "test_native_cpp.exe" in _tn_src,
      "test_native.py staleness list is hardcoded again")

# ---------------------------------------------------------------------
# 2. RUST UNIT TESTS (cargo test --offline)
# ---------------------------------------------------------------------
_cargo_exe = None
for _cand in (os.path.join(os.path.expanduser("~"), ".cargo", "bin",
                           "cargo.exe"),):
    if os.path.isfile(_cand):
        _cargo_exe = _cand
        break
if _cargo_exe is None:
    import shutil
    _cargo_exe = shutil.which("cargo")
if _cargo_exe is None:
    skip("rust unit tests: cargo was not found on this machine")
else:
    try:
        _ct = subprocess.run(
            [_cargo_exe, "test", "--offline"], cwd=RUSTDIR,
            capture_output=True, text=True, timeout=420)
        _ct_out = (_ct.stdout or "") + "\n" + (_ct.stderr or "")
        _ct_rc = _ct.returncode
    except (OSError, subprocess.SubprocessError) as _exc:
        _ct_out = f"{type(_exc).__name__}: {_exc}"
        _ct_rc = -1
    _results = re.findall(
        r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored",
        _ct_out)
    _passed = sum(int(p) for _, p, _, _ in _results)
    _failed = sum(int(f) for _, _, f, _ in _results)
    _ignored = sum(int(i) for _, _, _, i in _results)
    check("cargo: the Rust unit tests pass", _ct_rc == 0 and not _failed,
          f"rc={_ct_rc} passed={_passed} failed={_failed} "
          f"out={_ct_out[-300:]}")
    check("cargo: every #[test] in src/ actually ran (none ignored)",
          _passed == _n_rust_tests and _ignored == 0,
          f"ran={_passed} source={_n_rust_tests} ignored={_ignored}")

# ---------------------------------------------------------------------
# 3. LOAD BOTH DLLs + PE EXPORT TABLES
# ---------------------------------------------------------------------
_rust_path = os.path.join(BUILD, "HookIPNative.dll")
_cpp_path = os.path.join(BUILD, "HookIPNativeCpp.dll")
if not (os.path.isfile(_rust_path) and os.path.isfile(_cpp_path)):
    skip("cross-language parity: both HookIPNative.dll and "
         "HookIPNativeCpp.dll are needed")
    print()
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0 if all(c for _, c in RESULTS) else 1)


def _pe_exports(path):
    """The exact export-name set from a PE32+ DLL's export directory."""
    data = open(path, "rb").read()
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[lfanew:lfanew + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    coff = lfanew + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        raise ValueError("not PE32+")
    exp_rva, _exp_size = struct.unpack_from("<II", data, opt + 112)
    secs = opt + opt_size

    def rva_off(rva):
        for i in range(nsec):
            s = secs + 40 * i
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII",
                                                            data, s + 8)
            if va <= rva < va + max(vsize, rawsize):
                return rawptr + (rva - va)
        raise ValueError(f"RVA {rva:#x} is not in a section")

    eo = rva_off(exp_rva)
    nnames = struct.unpack_from("<I", data, eo + 24)[0]
    names_rva = struct.unpack_from("<I", data, eo + 32)[0]
    no = rva_off(names_rva)
    names = set()
    for i in range(nnames):
        nrva = struct.unpack_from("<I", data, no + 4 * i)[0]
        p = rva_off(nrva)
        end = data.index(b"\x00", p)
        names.add(data[p:end].decode("ascii"))
    return names


_pe_ok = True
_pe_err = ""
try:
    _pe_rust = _pe_exports(_rust_path)
    _pe_cpp = _pe_exports(_cpp_path)
except Exception as _exc:                                    # noqa: BLE001
    _pe_ok = False
    _pe_rust = _pe_cpp = set()
    _pe_err = f"{type(_exc).__name__}: {_exc}"
check("exports: the Rust DLL's PE export table matches the header/.def list",
      _pe_ok and _pe_rust == set(_defs),
      _pe_err if not _pe_ok else f"diff={_pe_rust ^ set(_defs)}")
check("exports: the C++ DLL's PE export table matches the header/.def list",
      _pe_ok and _pe_cpp == set(_defs),
      _pe_err if not _pe_ok else f"diff={_pe_cpp ^ set(_defs)}")

rust = C.CDLL(_rust_path)
cpp = C.CDLL(_cpp_path)


class Info(C.Structure):
    _fields_ = [("total", C.c_uint32), ("sni_start", C.c_uint32),
                ("sni_end", C.c_uint32), ("has_sni", C.c_int32)]


_U32P = C.POINTER(C.c_uint32)


def _bind(lib):
    lib.hookip_native_abi.restype = C.c_uint32
    lib.hookip_native_impl.restype = C.c_int
    lib.hookip_selftest.restype = C.c_int
    lib.hookip_parse_client_hello.argtypes = [C.c_char_p, C.c_uint32, C.c_int,
                                              C.POINTER(Info)]
    lib.hookip_parse_client_hello.restype = C.c_int
    lib.hookip_fragment_chunk.argtypes = [C.c_char_p, C.c_uint32, C.c_uint32,
                                          _U32P, _U32P, C.c_uint32]
    lib.hookip_fragment_chunk.restype = C.c_int
    lib.hookip_spring01.argtypes = [C.c_double]
    lib.hookip_spring01.restype = C.c_double
    lib.hookip_set_load.argtypes = [C.c_int]
    lib.hookip_set_load.restype = C.c_int
    lib.hookip_load_level.restype = C.c_int
    lib.hookip_set_tier.argtypes = [C.c_int]
    lib.hookip_set_tier.restype = C.c_int
    lib.hookip_tier.restype = C.c_int
    lib.hookip_split_copy.argtypes = [C.c_char_p, C.c_uint32, _U32P, _U32P,
                                      C.c_uint32, C.POINTER(C.c_ubyte),
                                      C.c_uint32, _U32P, _U32P]
    lib.hookip_split_copy.restype = C.c_uint32
    lib.hookip_plan_load.argtypes = [C.c_char_p, C.c_uint32, C.c_uint32,
                                     _U32P, _U32P, C.c_uint32]
    lib.hookip_plan_load.restype = C.c_int
    lib.hookip_plan.argtypes = [C.c_uint32, C.c_char_p, C.c_uint32, C.c_int,
                                C.c_uint32, C.POINTER(Info), _U32P, _U32P,
                                C.c_uint32]
    lib.hookip_plan.restype = C.c_int
    lib.hookip_plan_strategy.argtypes = [C.c_uint32, C.c_char_p, C.c_uint32,
                                         C.c_int, C.c_uint32, C.POINTER(Info),
                                         _U32P, _U32P, C.c_uint32]
    lib.hookip_plan_strategy.restype = C.c_int
    lib.hookip_shades_fill.argtypes = [C.c_uint32, C.c_uint32, C.c_uint32,
                                       _U32P]
    lib.hookip_shades_fill.restype = C.c_int
    lib.hookip_shade_at.argtypes = [C.c_uint32, C.c_uint32, C.c_double]
    lib.hookip_shade_at.restype = C.c_uint32
    lib.hookip_shade_warm.argtypes = [C.c_uint32, C.c_uint32, C.c_uint32]
    lib.hookip_shade_warm.restype = C.c_int
    lib.hookip_shade_lookup.argtypes = [C.c_uint32, C.c_uint32, C.c_uint32,
                                        C.c_int, C.c_uint32]
    lib.hookip_shade_lookup.restype = C.c_uint32
    lib.hookip_shade_steps_tier.argtypes = [C.c_int, C.c_uint32]
    lib.hookip_shade_steps_tier.restype = C.c_int
    lib.hookip_shade_clear.argtypes = []
    lib.hookip_shade_clear.restype = None
    lib.hookip_shades_pack.argtypes = [C.c_uint32, C.c_uint32, C.c_uint32,
                                       C.POINTER(C.c_ubyte), C.c_uint32]
    lib.hookip_shades_pack.restype = C.c_int
    lib.hookip_spark_frame.argtypes = [C.POINTER(C.c_float), C.c_uint32,
                                       C.c_uint32, C.c_float, C.c_float,
                                       C.c_float, C.POINTER(C.c_double),
                                       C.POINTER(C.c_double), C.c_uint32]
    lib.hookip_spark_frame.restype = C.c_int
    lib.hookip_spark_peak.argtypes = [C.POINTER(C.c_float), C.c_uint32]
    lib.hookip_spark_peak.restype = C.c_float
    lib.hookip_spark_push.argtypes = [C.c_float, C.c_float]
    lib.hookip_spark_push.restype = C.c_int32
    lib.hookip_spark_clear.argtypes = []
    lib.hookip_spark_clear.restype = C.c_uint32
    lib.hookip_spark_ring_info.argtypes = [C.POINTER(C.c_uint32),
                                           C.POINTER(C.c_uint32)]
    lib.hookip_spark_ring_info.restype = C.c_int32
    lib.hookip_spark_ring_peak.argtypes = []
    lib.hookip_spark_ring_peak.restype = C.c_float
    lib.hookip_spark_ring_sig.argtypes = [C.c_uint32]
    lib.hookip_spark_ring_sig.restype = C.c_uint64
    lib.hookip_spark_ring_frame.argtypes = [
        C.c_uint32, C.c_float, C.c_float, C.c_float, C.POINTER(C.c_double),
        C.POINTER(C.c_double), C.c_uint32]
    lib.hookip_spark_ring_frame.restype = C.c_int32
    lib.hookip_layout_cols.argtypes = [C.c_uint32] * 7 + [
        _U32P, C.POINTER(C.c_int32)]
    lib.hookip_layout_cols.restype = C.c_int
    lib.hookip_resize_phase.restype = C.c_int
    lib.hookip_resize_available.restype = C.c_int
    lib.hookip_resize_arm.argtypes = [C.c_void_p, C.c_void_p]
    lib.hookip_resize_arm.restype = C.c_int
    lib.hookip_resize_step.argtypes = [C.c_int32, C.c_int32]
    lib.hookip_resize_step.restype = C.c_int
    lib.hookip_resize_end.restype = C.c_int
    lib.hookip_resize_release.argtypes = []
    lib.hookip_resize_release.restype = None
    lib.hookip_resize_install.argtypes = [C.c_void_p, C.c_void_p]
    lib.hookip_resize_install.restype = C.c_int
    lib.hookip_resize_uninstall.argtypes = []
    lib.hookip_resize_uninstall.restype = C.c_int


_bind(rust)
_bind(cpp)


def _diff(label, a, b, out, limit=4):
    if a != b:
        out.append(f"{label}: rust={a!r} cpp={b!r}")
        return len(out) >= limit
    return False


def hello(host, sni=True, pad=0):
    name = host.encode("ascii")
    ext = b""
    if sni:
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        ext = (struct.pack(">HH", 0, len(entry) + 2)
               + struct.pack(">H", len(entry)) + entry)
    ext += struct.pack(">HH", 0x0017, 0) + b"\x00" * pad
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
            + b"\x00\x02\x13\x01" + b"\x01\x00"
            + struct.pack(">H", len(ext)) + ext)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


# ---- identity --------------------------------------------------------
check("identity: both DLLs report ABI 1 and their own implementation id",
      rust.hookip_native_abi() == 1 and cpp.hookip_native_abi() == 1
      and rust.hookip_native_impl() == 2 and cpp.hookip_native_impl() == 1,
      f"abi {rust.hookip_native_abi()}/{cpp.hookip_native_abi()} "
      f"impl {rust.hookip_native_impl()}/{cpp.hookip_native_impl()}")
check("identity: both DLLs pass their own in-binary self-test",
      rust.hookip_selftest() == 0 and cpp.hookip_selftest() == 0,
      f"{rust.hookip_selftest()}/{cpp.hookip_selftest()}")


def _selftest_preserves_state(lib):
    """Run the self-test with a non-default tier and a warm shade table."""
    lib.hookip_set_tier(2)
    lib.hookip_shade_clear()
    warm = lib.hookip_shade_warm(0x123456, 0x654321, 6)
    before = lib.hookip_shade_lookup(0x123456, 0x654321, 6, 0, 3)
    rc = lib.hookip_selftest()
    after = lib.hookip_shade_lookup(0x123456, 0x654321, 6, 0, 3)
    tier = lib.hookip_tier()
    lib.hookip_set_tier(1)
    lib.hookip_shade_clear()
    return (warm == 6 and rc == 0 and tier == 2
            and before != 0xFFFFFFFF and after == before), \
        (warm, rc, tier, hex(before), hex(after))


_rs_state, _rs_state_detail = _selftest_preserves_state(rust)
_cp_state, _cp_state_detail = _selftest_preserves_state(cpp)
check("selftest: both DLLs keep the caller's tier and warm shade ring",
      _rs_state and _cp_state,
      f"rust={_rs_state_detail} cpp={_cp_state_detail}")

# A LIVE PROCESS: the app installs its real resize subclass after startup,
# then Diagnostics calls selfcheck() again. The self-test's destructive tail
# used to call hookip_resize_uninstall(), remove that live subclass, answer 1
# and return code 94 - retiring a healthy helper and losing the hook.
_u32 = C.windll.user32
_u32.CreateWindowExW.argtypes = [C.c_uint32, C.c_wchar_p, C.c_wchar_p,
                                 C.c_uint32, C.c_int, C.c_int, C.c_int,
                                 C.c_int, C.c_void_p, C.c_void_p,
                                 C.c_void_p, C.c_void_p]
_u32.CreateWindowExW.restype = C.c_void_p
_u32.DestroyWindow.argtypes = [C.c_void_p]
_u32.DestroyWindow.restype = C.c_int
_hwnd = _u32.CreateWindowExW(0, "STATIC", "hookip selftest probe", 0,
                             0, 0, 200, 120, None, None, None, None)


def _selftest_keeps_live_hook(lib):
    if not _hwnd:
        return False, "no window"
    installed = lib.hookip_resize_install(_hwnd, None)
    rc_live = lib.hookip_selftest()
    still = lib.hookip_resize_install(_hwnd, None)
    removed = lib.hookip_resize_uninstall()
    rc_clean = lib.hookip_selftest()
    if removed != 1:
        lib.hookip_resize_uninstall()
    return (installed == 1 and rc_live == 0 and still == 1
            and removed == 1 and rc_clean == 0), \
        (installed, rc_live, still, removed, rc_clean)


if _hwnd:
    _rs_live, _rs_live_detail = _selftest_keeps_live_hook(rust)
    _cp_live, _cp_live_detail = _selftest_keeps_live_hook(cpp)
    _u32.DestroyWindow(_hwnd)
    check("selftest: both DLLs pass with a live window subclass (no code 94)",
          _rs_live and _cp_live,
          f"rust={_rs_live_detail} cpp={_cp_live_detail}")
else:
    print("SKIP selftest: both DLLs with a live window subclass "
          "(CreateWindowExW returned no handle)")

# ---- parser: every prefix of a real hello, both partial modes ---------
_base = hello("example.com")
_bad = []
for _cut in range(len(_base) + 1):
    _blob = _base[:_cut]
    for _partial in (0, 1):
        _a, _b = Info(), Info()
        _ra = rust.hookip_parse_client_hello(_blob, len(_blob), _partial,
                                             C.byref(_a))
        _rb = cpp.hookip_parse_client_hello(_blob, len(_blob), _partial,
                                            C.byref(_b))
        if _diff(f"prefix cut={_cut} partial={_partial}",
                 (_ra, _a.total, _a.sni_start, _a.sni_end, _a.has_sni),
                 (_rb, _b.total, _b.sni_start, _b.sni_end, _b.has_sni),
                 _bad):
            break
check("parser: every prefix of a real ClientHello agrees (partial and not)",
      not _bad, "; ".join(_bad))

# deterministic fuzz over malformed hellos
_rnd = random.Random(20261223)
_fuzz = []
for _i in range(250):
    _d = bytearray(_base)
    for _ in range(_rnd.randint(1, 5)):
        _d[_rnd.randrange(len(_d))] = _rnd.randrange(256)
    _blob = bytes(_d)[:_rnd.choice((len(_d), len(_d), len(_d) - 1,
                                    _rnd.randrange(1, len(_d) + 1)))]
    for _partial in (0, 1):
        _a, _b = Info(), Info()
        _ra = rust.hookip_parse_client_hello(_blob, len(_blob), _partial,
                                             C.byref(_a))
        _rb = cpp.hookip_parse_client_hello(_blob, len(_blob), _partial,
                                            C.byref(_b))
        if _diff(f"fuzz #{_i} partial={_partial} len={len(_blob)}",
                 (_ra, _a.total, _a.sni_start, _a.sni_end, _a.has_sni),
                 (_rb, _b.total, _b.sni_start, _b.sni_end, _b.has_sni),
                 _fuzz):
            break
check("parser: 250 corrupted/truncated records agree between Rust and C++",
      not _fuzz, "; ".join(_fuzz))

# ---- shared records for planner checks -------------------------------
_recs = [("example.com", hello("example.com")),
         ("a.b", hello("a.b")),
         ("long-name", hello("x" * 40)),
         ("with-tail", hello("example.com", pad=20)),
         ("trailing", hello("example.com") + b"TAIL"),
         ("no-sni", hello("example.com", sni=False)),
         ("empty-host", hello(""))]


def _pieces_ok(rec, rc, offs, lens):
    """shape rule for plan_strategy / plan_load: rc = 1 + piece count."""
    count = rc - 1
    if count <= 0:
        return "no pieces"
    pos = 0
    for k in range(count):
        o, ln = int(offs[k]), int(lens[k])
        if ln <= 0 or o != pos or o + ln > len(rec):
            return f"piece {k} not contiguous/lossless ({o},{ln} at {pos})"
        pos = o + ln
    if pos != len(rec):
        return f"cover ends at {pos}, record is {len(rec)}"
    return None


def _host_split(rec, offs, lens, count, sni_start, sni_end):
    """True when no piece carries the whole hostname."""
    if sni_end <= sni_start + 1:
        return True
    for k in range(count):
        o, ln = int(offs[k]), int(lens[k])
        if ln and o <= sni_start and o + ln >= sni_end:
            return False
    return True


# ---- deterministic fragment_chunk parity (mid + weak tier floor) -----
def _chunk_parity(tier, chunk_sizes):
    bad = []
    n_rand = 0
    for lib in (rust, cpp):
        lib.hookip_set_tier(tier)
    for name, rec in _recs:
        pi = Info()
        rust.hookip_parse_client_hello(rec, len(rec), 0, C.byref(pi))
        for cs in chunk_sizes:
            # The tier floor raises tiny chunk sizes to 4 on the weak tier.
            eff = max(cs, 4) if tier == 0 else min(max(cs, 1), 255)
            # cut_hostname only draws a RANDOM cut point when one piece
            # still carries the whole hostname (sni_end-sni_start >= 2 and
            # both ends in the same chunk). When the chunk boundaries
            # already split the name, the plan is fully deterministic.
            deterministic = (pi.sni_end - pi.sni_start < 2
                             or pi.sni_start // eff
                             != (pi.sni_end - 1) // eff)
            cap = 1024
            o1 = (C.c_uint32 * cap)()
            l1 = (C.c_uint32 * cap)()
            o2 = (C.c_uint32 * cap)()
            l2 = (C.c_uint32 * cap)()
            r1 = rust.hookip_fragment_chunk(rec, len(rec), cs, o1, l1, cap)
            r2 = cpp.hookip_fragment_chunk(rec, len(rec), cs, o2, l2, cap)
            # No-SNI / empty-hostname records are declined (0) by the chunk
            # planner on both sides - a refusal is a valid shared answer.
            if r1 <= 0 or r2 <= 0:
                if r1 != r2:
                    bad.append(f"chunk {name} cs={cs}: refusal differs "
                               f"({r1}/{r2})")
                    return bad, n_rand
                continue
            if deterministic:
                if _diff(f"chunk {name} cs={cs} rc", r1, r2, bad):
                    return bad, n_rand
                if r1 > 0:
                    if _diff(f"chunk {name} cs={cs} offsets",
                             list(o1)[:r1], list(o2)[:r2], bad):
                        return bad, n_rand
                    if _diff(f"chunk {name} cs={cs} lengths",
                             list(l1)[:r1], list(l2)[:r2], bad):
                        return bad, n_rand
            else:
                n_rand += 1
            for tag, rc, o, l in (("rust", r1, o1, l1), ("cpp", r2, o2, l2)):
                if rc <= 0:
                    bad.append(f"{tag} chunk {name} cs={cs}: refused")
                    return bad, n_rand
                why = None
                pos = 0
                for k in range(rc):
                    off, ln = int(o[k]), int(l[k])
                    if ln <= 0 or off != pos or off + ln > len(rec):
                        why = f"piece {k} not contiguous/lossless"
                        break
                    pos = off + ln
                if why is None and pos != len(rec):
                    why = f"cover ends at {pos}, record is {len(rec)}"
                if why is None and not _host_split(rec, o, l, rc,
                                                   pi.sni_start, pi.sni_end):
                    why = "hostname in one piece"
                if why:
                    bad.append(f"{tag} chunk {name} cs={cs}: {why}")
                    return bad, n_rand
    for lib in (rust, cpp):
        lib.hookip_set_tier(1)
    return bad, n_rand


_chunk_mid, _n_mid = _chunk_parity(1, (1, 2, 3, 4, 8, 40, 255))
check("planner: fragment_chunk agrees byte-for-byte on the mid tier",
      not _chunk_mid, "; ".join(_chunk_mid))
_chunk_weak, _n_weak = _chunk_parity(0, (1, 2, 3, 4))
check("planner: fragment_chunk agrees on the weak tier's 4-byte floor",
      not _chunk_weak, "; ".join(_chunk_weak))
check("planner: both chunk tiers covered deterministic AND random-cut cases",
      _n_mid > 0 and _n_weak > 0,
      f"mid_random_cases={_n_mid} weak_random_cases={_n_weak}")

# ---- plan_strategy: shape parity for all strategies -------------------
_shape_bad = []
_info_bad = []
for name, rec in _recs:
    for sid in (0, 1, 2, 3):
        for partial in (0, 1):
            for cs in (1, 2, 8, 40):
                cap = 1024
                o1 = (C.c_uint32 * cap)()
                l1 = (C.c_uint32 * cap)()
                o2 = (C.c_uint32 * cap)()
                l2 = (C.c_uint32 * cap)()
                i1, i2 = Info(), Info()
                r1 = rust.hookip_plan_strategy(sid, rec, len(rec), partial,
                                               cs, C.byref(i1), o1, l1, cap)
                r2 = cpp.hookip_plan_strategy(sid, rec, len(rec), partial,
                                              cs, C.byref(i2), o2, l2, cap)
                if _diff(f"strategy s{sid} {name} p={partial} cs={cs} "
                         "info",
                         (i1.total, i1.sni_start, i1.sni_end, i1.has_sni),
                         (i2.total, i2.sni_start, i2.sni_end, i2.has_sni),
                         _info_bad):
                    break
                # A no-SNI record is declined (0) by both; a real SNI hello
                # is planned (rc >= 2) by both with capacity to spare.
                if (r1 >= 2) != (r2 >= 2):
                    if _diff(f"strategy s{sid} {name} p={partial} cs={cs} "
                             "plan/decline", r1 >= 2, r2 >= 2, _shape_bad):
                        break
                    continue
                for tag, rc, o, l, info in (("rust", r1, o1, l1, i1),
                                            ("cpp", r2, o2, l2, i2)):
                    if rc < 2:
                        continue
                    why = _pieces_ok(rec, rc, o, l)
                    if why:
                        _shape_bad.append(
                            f"{tag} s{sid} {name} p={partial} cs={cs}: {why}")
                        break
                    if not _host_split(rec, o, l, rc - 1,
                                       info.sni_start, info.sni_end):
                        _shape_bad.append(
                            f"{tag} s{sid} {name} p={partial} cs={cs}: "
                            "hostname in one piece")
                        break
check("planner: plan_strategy parses identically for every input",
      not _info_bad, "; ".join(_info_bad))
check("planner: every strategy's plan is lossless and never one whole name",
      not _shape_bad, "; ".join(_shape_bad))

# ---- capacity refusals must be identical (chunk strategy) ------------
_cap_bad = []
_rec = hello("example.com")
for cap in (1, 2, 3, 4, 5, 8):
    o1 = (C.c_uint32 * max(cap, 1))()
    l1 = (C.c_uint32 * max(cap, 1))()
    o2 = (C.c_uint32 * max(cap, 1))()
    l2 = (C.c_uint32 * max(cap, 1))()
    i1, i2 = Info(), Info()
    r1 = rust.hookip_plan_strategy(1, _rec, len(_rec), 0, 2, C.byref(i1),
                                   o1, l1, cap)
    r2 = cpp.hookip_plan_strategy(1, _rec, len(_rec), 0, 2, C.byref(i2),
                                  o2, l2, cap)
    _diff(f"capacity={cap} rc", r1, r2, _cap_bad)
check("planner: a too-small capacity is refused identically",
      not _cap_bad, "; ".join(_cap_bad))

# ---- plan_load: both parse+plan under load and decline when idle -----
_load_bad = []
for lib in (rust, cpp):
    lib.hookip_set_load(0)
for name, rec in _recs:
    o1 = (C.c_uint32 * 64)()
    l1 = (C.c_uint32 * 64)()
    o2 = (C.c_uint32 * 64)()
    l2 = (C.c_uint32 * 64)()
    r1 = rust.hookip_plan_load(rec, len(rec), 2, o1, l1, 64)
    r2 = cpp.hookip_plan_load(rec, len(rec), 2, o2, l2, 64)
    _diff(f"plan_load idle {name}", r1, r2, _load_bad)
for lib in (rust, cpp):
    lib.hookip_set_load(2)
for name, rec in _recs:
    pi = Info()
    rust.hookip_parse_client_hello(rec, len(rec), 0, C.byref(pi))
    o1 = (C.c_uint32 * 64)()
    l1 = (C.c_uint32 * 64)()
    o2 = (C.c_uint32 * 64)()
    l2 = (C.c_uint32 * 64)()
    r1 = rust.hookip_plan_load(rec, len(rec), 2, o1, l1, 64)
    r2 = cpp.hookip_plan_load(rec, len(rec), 2, o2, l2, 64)
    if r1 < 2 and r2 < 2:
        if r1 != r2:
            _diff(f"plan_load decline {name}", r1, r2, _load_bad)
        continue
    if (r1 >= 2) != (r2 >= 2):
        _diff(f"plan_load plan/decline {name}", r1 >= 2, r2 >= 2, _load_bad)
        continue
    for tag, rc, o, l in (("rust", r1, o1, l1), ("cpp", r2, o2, l2)):
        why = _pieces_ok(rec, rc, o, l)
        if why:
            _load_bad.append(f"{tag} load {name}: {why}")
            break
        if pi.total and not _host_split(rec, o, l, rc - 1, pi.sni_start,
                                        pi.sni_end):
            _load_bad.append(f"{tag} load {name}: hostname in one piece")
            break
        # cost-first: coarse pieces, so a 76-byte hello is 2-4 pieces
        if rc - 1 > 4:
            _load_bad.append(f"{tag} load {name}: {rc - 1} pieces (not "
                             "cost-first)")
            break
for lib in (rust, cpp):
    lib.hookip_set_load(0)
check("planner: plan_load agrees on decline, lossless cover and host split",
      not _load_bad, "; ".join(_load_bad))

# ---- legacy combined hookip_plan: same parse struct, consistent shape --
_plan_bad = []
for name, rec in _recs:
    for sid in (0, 1, 2, 9):
        o1 = (C.c_uint32 * 1024)()
        l1 = (C.c_uint32 * 1024)()
        o2 = (C.c_uint32 * 1024)()
        l2 = (C.c_uint32 * 1024)()
        i1, i2 = Info(), Info()
        r1 = rust.hookip_plan(sid, rec, len(rec), 0, 2, C.byref(i1), o1, l1,
                              1024)
        r2 = cpp.hookip_plan(sid, rec, len(rec), 0, 2, C.byref(i2), o2, l2,
                             1024)
        if _diff(f"plan s{sid} {name} info",
                 (i1.total, i1.sni_start, i1.sni_end, i1.has_sni),
                 (i2.total, i2.sni_start, i2.sni_end, i2.has_sni),
                 _plan_bad):
            break
        if (r1 >= 2) != (r2 >= 2):
            _diff(f"plan s{sid} {name} planned", r1 >= 2, r2 >= 2, _plan_bad)
            continue
        if sid > 1 and (r1 != 1 or r2 != 1):
            _plan_bad.append(f"plan s{sid} {name}: unsupported strategy must "
                             f"return 1 (got {r1}/{r2})")
            break
        for tag, rc, o, l in (("rust", r1, o1, l1), ("cpp", r2, o2, l2)):
            if rc >= 2:
                why = _pieces_ok(rec, rc, o, l)
                if why:
                    _plan_bad.append(f"{tag} plan s{sid} {name}: {why}")
                    break
check("planner: legacy hookip_plan agrees on parse, strategy gate and shape",
      not _plan_bad, "; ".join(_plan_bad))

# ---- load / tier clamping parity -------------------------------------
_clamp_bad = []
for v in (-5, -1, 0, 1, 2, 3, 99):
    _diff(f"set_load({v})", rust.hookip_set_load(v),
          cpp.hookip_set_load(v), _clamp_bad)
    _diff(f"load_level after {v}", rust.hookip_load_level(),
          cpp.hookip_load_level(), _clamp_bad)
    _diff(f"set_tier({v})", rust.hookip_set_tier(v),
          cpp.hookip_set_tier(v), _clamp_bad)
    _diff(f"tier after {v}", rust.hookip_tier(), cpp.hookip_tier(),
          _clamp_bad)
for lib in (rust, cpp):
    lib.hookip_set_load(0)
    lib.hookip_set_tier(1)
check("state: set_load / load_level / set_tier / tier clamp identically",
      not _clamp_bad, "; ".join(_clamp_bad))

# ---- spring01: bit-exact over the grid + NaN/inf ---------------------
_spring_bad = []


def _dbits(x):
    return struct.pack("<d", x)


for i in range(0, 1001):
    t = i / 1000.0
    _diff(f"spring01({t})", _dbits(rust.hookip_spring01(t)),
          _dbits(cpp.hookip_spring01(t)), _spring_bad)
for t in (0.0, -0.0, 1.0, -1.0, 2.0, 1e-9, 1.0 - 1e-9, float("nan"),
          float("inf"), float("-inf"), 1e300, -1e300):
    _diff(f"spring01({t!r})", _dbits(rust.hookip_spring01(t)),
          _dbits(cpp.hookip_spring01(t)), _spring_bad)
check("spring01: Rust and C++ return bit-identical doubles (incl. NaN/inf)",
      not _spring_bad, "; ".join(_spring_bad))

# ---- frame shader ----------------------------------------------------
_shade_bad = []
for from_rgb, to_rgb, steps in [
        (0x141a27, 0x1b2130, 6), (0x000000, 0xFFFFFF, 2),
        (0xFFFFFF, 0x000000, 64), (0x123456, 0xABCDEF, 0),
        (0x123456, 0xABCDEF, 1), (0x123456, 0xABCDEF, 100),
        (0xAA0000, 0x00BB00, 7), (0x010203, 0xFEFDFC, 13)]:
    t1 = (C.c_uint32 * 200)()
    t2 = (C.c_uint32 * 200)()
    r1 = rust.hookip_shades_fill(from_rgb, to_rgb, steps, t1)
    r2 = cpp.hookip_shades_fill(from_rgb, to_rgb, steps, t2)
    _diff(f"shades_fill rc {from_rgb:06x}->{to_rgb:06x} steps={steps}",
          r1, r2, _shade_bad)
    if r1 > 0:
        _diff(f"shades_fill table {from_rgb:06x}->{to_rgb:06x} steps={steps}",
              list(t1)[:r1], list(t2)[:r2], _shade_bad)
    p1 = (C.c_ubyte * 600)()
    p2 = (C.c_ubyte * 600)()
    for pcap in (0, 1, 6, 600):
        pr1 = rust.hookip_shades_pack(from_rgb, to_rgb, steps, p1, pcap)
        pr2 = cpp.hookip_shades_pack(from_rgb, to_rgb, steps, p2, pcap)
        _diff(f"shades_pack rc {steps}/{pcap}", pr1, pr2, _shade_bad)
        if pr1 > 0:
            _diff(f"shades_pack bytes {steps}/{pcap}", list(p1)[:pr1],
                  list(p2)[:pr2], _shade_bad)
    for t in (0.0, 0.1, 0.5, 0.999, 1.0, -1.0, 2.0, float("nan"),
              float("inf"), float("-inf")):
        _diff(f"shade_at {from_rgb:06x}->{to_rgb:06x} t={t!r}",
              rust.hookip_shade_at(from_rgb, to_rgb, t),
              cpp.hookip_shade_at(from_rgb, to_rgb, t), _shade_bad)
check("shader: shades_fill / shades_pack / shade_at agree byte for byte",
      not _shade_bad, "; ".join(_shade_bad))

_shade2 = []
for st in (-5, -1, 0, 1, 2, 3, 9):
    for base in (0, 1, 2, 3, 6, 8, 63, 64, 65, 1000, 0xFFFFFFFF):
        _diff(f"steps_tier({st},{base})",
              rust.hookip_shade_steps_tier(st, base),
              cpp.hookip_shade_steps_tier(st, base), _shade2)
for lib in (rust, cpp):
    lib.hookip_shade_clear()
for mode in (0, 1):
    for idx in (0, 1, 3, 5, 6, 100, 65535, 0xFFFFFFFF):
        _diff(f"lookup cold mode={mode} idx={idx}",
              rust.hookip_shade_lookup(0x141A27, 0x1B2130, 6, mode, idx),
              cpp.hookip_shade_lookup(0x141A27, 0x1B2130, 6, mode, idx),
              _shade2)
for lib in (rust, cpp):
    lib.hookip_shade_clear()
_diff("warm", rust.hookip_shade_warm(0x141A27, 0x1B2130, 6),
      cpp.hookip_shade_warm(0x141A27, 0x1B2130, 6), _shade2)
for mode in (0, 1):
    for idx in (0, 1, 2, 3, 4, 5, 6, 100, 32768, 65535, 0xFFFFFFFF):
        _diff(f"lookup warm mode={mode} idx={idx}",
              rust.hookip_shade_lookup(0x141A27, 0x1B2130, 6, mode, idx),
              cpp.hookip_shade_lookup(0x141A27, 0x1B2130, 6, mode, idx),
              _shade2)
for lib in (rust, cpp):
    lib.hookip_shade_clear()
check("shader: the warm-table ladder and lookups agree (cold + warm)",
      not _shade2, "; ".join(_shade2))

# ---- spark -----------------------------------------------------------
_spark_bad = []
_rnd = random.Random(7)
_cases = [[0.0, 0.0, 0.0, 0.0], [1.0, 2.0, 3.0, 4.0, 5.0],
          [float("nan"), 1.0, 2.0, 3.0], [float("inf"), 1.0],
          [-1.0, 2.0]]
for n in (2, 3, 8, 50, 180, 181, 720):
    _cases.append([_rnd.random() * 100 for _ in range(2 * n)])
for ci, vals in enumerate(_cases):
    arr = (C.c_float * len(vals))(*vals)
    count = len(vals) // 2
    for mp in (1, 2, 180, 512, 1000):
        for w, h, peak in ((200.0, 60.0, 100.0), (1.0, 1.0, 1.0),
                           (0.0, 60.0, 1.0), (200.0, 60.0, 0.0)):
            cap = 512
            u1 = (C.c_double * (2 * cap))()
            d1 = (C.c_double * (2 * cap))()
            u2 = (C.c_double * (2 * cap))()
            d2 = (C.c_double * (2 * cap))()
            r1 = rust.hookip_spark_frame(arr, count, mp, w, h, peak, u1, d1,
                                         cap)
            r2 = cpp.hookip_spark_frame(arr, count, mp, w, h, peak, u2, d2,
                                        cap)
            if _diff(f"spark frame case={ci} mp={mp} {w}x{h} peak={peak}",
                     r1, r2, _spark_bad):
                break
            if r1 > 0:
                _diff(f"spark values case={ci} mp={mp} {w}x{h} peak={peak}",
                      list(u1)[:2 * r1] + list(d1)[:2 * r1],
                      list(u2)[:2 * r1] + list(d2)[:2 * r1], _spark_bad)
    _diff(f"spark peak case={ci}",
          repr(rust.hookip_spark_peak(arr, count)),
          repr(cpp.hookip_spark_peak(arr, count)), _spark_bad)
check("spark: frame and peak agree for normal, NaN, inf and refused inputs",
      not _spark_bad, "; ".join(_spark_bad))

# ---- sparkline ring mirror (the 720-pair mirror inside each helper) -----
_ring_bad = []
_rr = random.Random(19)
_rcap = 512
_ru1 = (C.c_double * (2 * _rcap))()
_rd1 = (C.c_double * (2 * _rcap))()
_ru2 = (C.c_double * (2 * _rcap))()
_rd2 = (C.c_double * (2 * _rcap))()


def _ring_state(lib):
    cnt = C.c_uint32(0)
    rev = C.c_uint32(0)
    ok = lib.hookip_spark_ring_info(C.byref(cnt), C.byref(rev))
    return (int(ok), int(cnt.value), int(rev.value))


def _ring_info_null(lib):
    rev = C.c_uint32(0)
    cnt = C.c_uint32(0)
    return (int(lib.hookip_spark_ring_info(None, C.byref(rev))),
            int(lib.hookip_spark_ring_info(C.byref(cnt), None)))


if "hookip_spark_push" in _defs:
    _rev1 = int(rust.hookip_spark_clear())
    _rev2 = int(cpp.hookip_spark_clear())
    _diff("spark ring: clear moves the revision", _rev1 != 0, _rev2 != 0,
          _ring_bad)
    _diff("spark ring: empty state agrees", _ring_state(rust),
          _ring_state(cpp), _ring_bad)
    _diff("spark ring: null out pointers agree",
          _ring_info_null(rust), _ring_info_null(cpp), _ring_bad)
    _pairs = []
    for i in range(721):
        if i == 3:
            _pairs.append((float("nan"), -5.0))
        elif i == 4:
            _pairs.append((float("inf"), 0.0))
        elif i == 5:
            _pairs.append((0.0, 0.0))
        else:
            _pairs.append((_rr.random() * 3e6, _rr.random() * 9e6))
    for i, (u, d) in enumerate(_pairs):
        r1 = int(rust.hookip_spark_push(u, d))
        r2 = int(cpp.hookip_spark_push(u, d))
        if _diff(f"spark ring push {i} count", r1, r2, _ring_bad):
            break
    _diff("spark ring: full state agrees", _ring_state(rust),
          _ring_state(cpp), _ring_bad)
    _diff("spark ring: peak agrees",
          repr(rust.hookip_spark_ring_peak()),
          repr(cpp.hookip_spark_ring_peak()), _ring_bad)
    for _win in (0, 1, 2, 7, 60, 240, 720, 900):
        _diff(f"spark ring sig window={_win}",
              int(rust.hookip_spark_ring_sig(_win)),
              int(cpp.hookip_spark_ring_sig(_win)), _ring_bad)
    for _mp in (1, 2, 180, 512, 600, 1000):
        for _w, _h, _pk in ((692.0, 112.0, 9e6), (0.0, 112.0, 1.0),
                            (100.0, 50.0, float("nan"))):
            _n1 = int(rust.hookip_spark_ring_frame(_mp, _w, _h, _pk, _ru1,
                                                   _rd1, _rcap))
            _n2 = int(cpp.hookip_spark_ring_frame(_mp, _w, _h, _pk, _ru2,
                                                  _rd2, _rcap))
            if _diff(f"spark ring frame n mp={_mp} {_w}x{_h}",
                     _n1, _n2, _ring_bad):
                break
            if _n1 > 0:
                _diff(f"spark ring frame values mp={_mp} {_w}x{_h}",
                      list(_ru1)[:2 * _n1] + list(_rd1)[:2 * _n1],
                      list(_ru2)[:2 * _n2] + list(_rd2)[:2 * _n2], _ring_bad)
    _diff("spark ring: null out buffers agree",
          int(rust.hookip_spark_ring_frame(180, 692.0, 112.0, 1.0, None,
                                           _rd1, _rcap)),
          int(cpp.hookip_spark_ring_frame(180, 692.0, 112.0, 1.0, None,
                                          _rd2, _rcap)), _ring_bad)
    rust.hookip_spark_clear()
    cpp.hookip_spark_clear()
    check("spark ring: push/clear/info/peak/sig/frame agree between Rust "
          "and C++", not _ring_bad, "; ".join(_ring_bad))

# ---- layout_cols -----------------------------------------------------
_layout_bad = []
_grid = [
    (792, 298, 152, 230, 0, 720, 4), (0, 298, 152, 230, 0, 720, 4),
    (100, 298, 152, 230, 0, 720, 4), (400, 100, 100, 50, 0, 720, 4),
    (400, 100, 100, 50, 500, 720, 4), (400, 100, 100, 50, 500, 100, 4),
    (1000, 10, 10, 100, 5000, 100000, 4), (1000, 10, 10, 0, 0, 0, 2000),
    (0xFFFFFFFF, 10, 10, 10, 10, 10, 10), (1 << 20, 10, 10, 10, 10, 10, 10),
    ((1 << 20) + 1, 10, 10, 10, 10, 10, 10), (700, 300, 150, 230, 230, 720, 8),
]
for _ in range(300):
    _grid.append((_rnd.randrange(0, 2000), _rnd.randrange(0, 800),
                  _rnd.randrange(0, 500), _rnd.randrange(0, 500),
                  _rnd.randrange(0, 5000), _rnd.randrange(0, 5000),
                  _rnd.randrange(0, 30)))
for gi, args in enumerate(_grid):
    w1 = (C.c_uint32 * 3)()
    w2 = (C.c_uint32 * 3)()
    f1, f2 = C.c_int32(-9), C.c_int32(-9)
    r1 = rust.hookip_layout_cols(*args, w1, C.byref(f1))
    r2 = cpp.hookip_layout_cols(*args, w2, C.byref(f2))
    _diff(f"layout #{gi} {args}",
          (r1, list(w1) if r1 else None, f1.value if r1 else None),
          (r2, list(w2) if r2 else None, f2.value if r2 else None),
          _layout_bad)
check("layout: column fit agrees over the grid, edge and random inputs",
      not _layout_bad, "; ".join(_layout_bad))

# ---- split_copy ------------------------------------------------------
_split_bad = []
for case_name, data, offs, lens, cap in [
        ("whole", b"abcdefghij", [0, 4], [4, 6], 10),
        ("single", b"abcdef", [2], [3], 3),
        ("overlap", b"abcdef", [0, 2], [3, 3], 6),
        ("oob", b"abcdef", [4], [5], 6),
        ("zero_len", b"abcdef", [1], [0], 4),
        ("cap_short", b"abcdef", [0, 3], [3, 3], 5),
        ("trailing_uncovered", b"abcdef", [0], [3], 6)]:
    o = (C.c_uint32 * len(offs))(*offs)
    l = (C.c_uint32 * len(lens))(*lens)
    out1 = (C.c_ubyte * 16)()
    out2 = (C.c_ubyte * 16)()
    oo1 = (C.c_uint32 * len(offs))()
    ol1 = (C.c_uint32 * len(offs))()
    oo2 = (C.c_uint32 * len(offs))()
    ol2 = (C.c_uint32 * len(offs))()
    r1 = rust.hookip_split_copy(data, len(data), o, l, len(offs), out1, cap,
                                oo1, ol1)
    r2 = cpp.hookip_split_copy(data, len(data), o, l, len(offs), out2, cap,
                               oo2, ol2)
    _diff(f"split {case_name}",
          (r1, bytes(out1)[:max(0, min(r1, 16))], list(oo1), list(ol1)),
          (r2, bytes(out2)[:max(0, min(r2, 16))], list(oo2), list(ol2)),
          _split_bad)
check("copy: split_copy agrees on valid cover and every refusal reason",
      not _split_bad, "; ".join(_split_bad))

# ---- null / impossible arguments refused identically ------------------
_null_bad = []


def _null_pair(label, fa, fb):
    try:
        a, b = fa(), fb()
    except Exception as exc:                                   # noqa: BLE001
        _null_bad.append(f"{label}: raised {type(exc).__name__}: {exc}")
        return
    if isinstance(a, float) or isinstance(b, float):
        same = repr(a) == repr(b)
    else:
        same = a == b
    if not same:
        _null_bad.append(f"{label}: rust={a!r} cpp={b!r}")


_null_pair("parse null data",
           lambda: rust.hookip_parse_client_hello(None, 0, 0, None),
           lambda: cpp.hookip_parse_client_hello(None, 0, 0, None))
_null_pair("parse null out",
           lambda: rust.hookip_parse_client_hello(_base, len(_base), 0, None),
           lambda: cpp.hookip_parse_client_hello(_base, len(_base), 0, None))
_null_pair("plan_strategy null",
           lambda: rust.hookip_plan_strategy(0, None, 0, 0, 2, None, None,
                                             None, 0),
           lambda: cpp.hookip_plan_strategy(0, None, 0, 0, 2, None, None,
                                            None, 0))
_null_pair("plan null",
           lambda: rust.hookip_plan(0, None, 0, 0, 2, None, None, None, 0),
           lambda: cpp.hookip_plan(0, None, 0, 0, 2, None, None, None, 0))
_null_pair("plan_load null",
           lambda: rust.hookip_plan_load(None, 0, 2, None, None, 0),
           lambda: cpp.hookip_plan_load(None, 0, 2, None, None, 0))
_null_pair("fragment_chunk null",
           lambda: rust.hookip_fragment_chunk(None, 0, 2, None, None, 0),
           lambda: cpp.hookip_fragment_chunk(None, 0, 2, None, None, 0))
_null_pair("split_copy null",
           lambda: rust.hookip_split_copy(None, 0, None, None, 1, None, 0,
                                          None, None),
           lambda: cpp.hookip_split_copy(None, 0, None, None, 1, None, 0,
                                         None, None))
_null_pair("shades_fill null",
           lambda: rust.hookip_shades_fill(0, 0, 6, None),
           lambda: cpp.hookip_shades_fill(0, 0, 6, None))
_null_pair("shades_pack null",
           lambda: rust.hookip_shades_pack(0, 0, 6, None, 600),
           lambda: cpp.hookip_shades_pack(0, 0, 6, None, 600))
_null_pair("spark_frame null",
           lambda: rust.hookip_spark_frame(None, 2, 2, 10.0, 10.0, 1.0,
                                           None, None, 2),
           lambda: cpp.hookip_spark_frame(None, 2, 2, 10.0, 10.0, 1.0,
                                          None, None, 2))
_null_pair("spark_peak null",
           lambda: rust.hookip_spark_peak(None, 2),
           lambda: cpp.hookip_spark_peak(None, 2))
_null_pair("layout_cols null",
           lambda: rust.hookip_layout_cols(100, 10, 10, 10, 10, 10, 10,
                                           None, None),
           lambda: cpp.hookip_layout_cols(100, 10, 10, 10, 10, 10, 10,
                                          None, None))
check("null: both DLLs refuse null/empty arguments identically",
      not _null_bad, "; ".join(_null_bad))

# ---- resize contract (idle process) ----------------------------------
_resize_bad = []
_diff("resize_available", rust.hookip_resize_available(),
      cpp.hookip_resize_available(), _resize_bad)
_diff("resize_phase idle", rust.hookip_resize_phase(),
      cpp.hookip_resize_phase(), _resize_bad)
for args in ((0, 0), (0, 1), (1, 0), (0xDEAD, 0xBEEF)):
    _diff(f"resize_arm{args}", rust.hookip_resize_arm(*args),
          cpp.hookip_resize_arm(*args), _resize_bad)
for wh in ((0, 0), (1, 1), (-1, 1), (1, -1), (800, 600)):
    _diff(f"resize_step{wh}", rust.hookip_resize_step(*wh),
          cpp.hookip_resize_step(*wh), _resize_bad)
_diff("resize_end idle", rust.hookip_resize_end(), cpp.hookip_resize_end(),
      _resize_bad)
rust.hookip_resize_release()
cpp.hookip_resize_release()
_diff("resize_phase after release", rust.hookip_resize_phase(),
      cpp.hookip_resize_phase(), _resize_bad)
check("resize: both DLLs refuse bad handles and report the same idle phase",
      not _resize_bad, "; ".join(_resize_bad))

check("resize: both DLLs agree on machine availability",
      rust.hookip_resize_available() == cpp.hookip_resize_available()
      and rust.hookip_resize_available() in (0, 1),
      f"{rust.hookip_resize_available()}/{cpp.hookip_resize_available()}")

# ---- the PYTHON bridge, handlers and fallback with EACH helper ---------
# The raw parity above proves the two DLLs answer alike. This also proves the
# shared bridge loads each one through the real `_load()` path, names it
# correctly, routes the same strategies to the same handler, validates plans
# through plan_native/plan_python, and falls back to Python for every strategy
# when refused. Each helper runs in a fresh subprocess so the module globals
# (selftest, refusal, fallback counters, load mirror) cannot leak between them.
_BRIDGE_SCRIPT = r'''
import json, os, struct, sys
repo, path = sys.argv[1], sys.argv[2]
sys.path.insert(0, repo)
os.environ.pop("HOOKIP_NATIVE", None)
from hookip import native, nativehandlers, nativeinfo, tlsfrag, hotpath
native._candidates = lambda: [path]
out = {"path": os.path.basename(path)}
try:
    def hello(host="www.example.com"):
        name = host.encode("ascii")
        entry = b"\x00" + struct.pack(">H", len(name)) + name
        ext = (struct.pack(">HH", 0, len(entry) + 2)
               + struct.pack(">H", len(entry)) + entry)
        ext += struct.pack(">HH", 0x0017, 0)
        body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
                + b"\x00\x02\x13\x01" + b"\x01\x00"
                + struct.pack(">H", len(ext)) + ext)
        hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
        return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    rec = hello()
    sc = native.selfcheck()
    out["selfcheck_ok"] = bool(sc.get("ok"))
    out["impl"] = native.helper_kind()
    api = native.api_report()
    out["api_ok"] = (not api.get("missing") and not api.get("unwrapped")
                     and api.get("heuristic") is False
                     and api.get("impl_name") == out["impl"])
    out["unreached_ok"] = (
        api.get("unreached") == sorted(set(native._API_MAP.values())
                                       - set(native._LIVE_WRAPPERS))
        and all(callable(getattr(native, w, None))
                for w in set(native._API_MAP.values())))
    dll = native._load()
    table = nativeinfo.handlers(dll, usable=True, chunk_size=2)
    out["native_impl"] = str((table.get("native") or {}).get("impl") or "")
    out["route"] = dict(table.get("route") or {})
    out["handler_route_ok"] = (
        nativehandlers.handler_for("smart", 2) == "native"
        and nativehandlers.handler_for("random", 2) == "native"
        and nativehandlers.handler_for("chunk", 2) == "python"
        and nativehandlers.handler_for("coarse", 2) == "python"
        and nativehandlers.handler_for("smart", 64) == "python")
    info = tlsfrag.parse_client_hello(rec)
    s, e = int(info["sni_start"]), int(info["sni_end"])
    got = nativehandlers.plan_native(rec, "smart", 2)
    parts = got.get("parts") if isinstance(got, dict) else None
    out["plan_native_ok"] = (
        bool(parts) and b"".join(parts) == rec
        and not hotpath.pieces_carry_hostname([len(p) for p in parts], s, e))
    py = nativehandlers.plan_python(rec, "smart", info, 2)
    out["plan_python_ok"] = (
        bool(py) and b"".join(py) == rec
        and not hotpath.pieces_carry_hostname([len(p) for p in py], s, e))
    native.reset_fallback_counters()
    frag_ok = True
    for st in ("smart", "chunk", "random", "coarse"):
        p = tlsfrag.fragment(rec, st, 2)
        if (b"".join(p) != rec
                or hotpath.pieces_carry_hostname([len(x) for x in p], s, e)):
            frag_ok = False
    out["fragment_ok"] = frag_ok
    out["healthy_report_empty"] = (native.fallback_report() == {})
    native.set_load(2)
    try:
        ul = native.plan_under_load(rec, (s, e))
    finally:
        native.set_load(0)
    out["load_plan_ok"] = (
        bool(ul) and b"".join(ul) == rec
        and not hotpath.pieces_carry_hostname([len(x) for x in ul], s, e))
    out["layout"] = list(native.layout_cols(792, 298, 152, 230, 0, 720, 4)
                         or ())
    # SHADER: every colour path through the bridge equals the Python twin.
    ca, cb = 0x141A27, 0x1B2130
    ctab = native.shades(ca, cb, 6)
    cpack = native.shades_packed(ca, cb, 6)
    py_tab = [native._shade_py(ca, cb, k / 5.0) for k in range(6)]
    warm_ok = (native.shade_warm(ca, cb, 6) == 6
               and [native.shade_lookup(ca, cb, 6, k)
                    for k in range(6)] == py_tab
               and native.shade_lookup(ca, cb, 6, 32768, fraction=True)
               == native._shade_py(ca, cb, 32768 / 65535.0))
    native._shade_clear()
    out["shader_ok"] = (
        ctab == py_tab
        and native.shade_at(ca, cb, 0.5) == native._shade_py(ca, cb, 0.5)
        and cpack == bytes(x for c in py_tab
                           for x in ((c >> 16) & 0xFF, (c >> 8) & 0xFF,
                                     c & 0xFF))
        and warm_ok
        and native.shade_lookup(ca, cb, 6, 0) is None
        and [native.shade_steps_tier(lvl, 6) for lvl in (0, 1, 2)]
        == [3, 6, 6])
    # SPARK: a pass-through frame (count == max_points) is the exact line
    # mapping of the samples; the ring pushes the same pairs and answers the
    # same frame, peak and a stable activity signature.
    seq = [(i * 1375.5, i * 4321.25) for i in range(1, 121)]
    sw, sh, spk = 692.0, 112.0, 1.0e6
    fr = native.spark_frame(seq, len(seq), sw, sh, spk)
    exp_u, exp_d = [], []
    step = sw / max(1, len(seq) - 1)
    for i, (u, d) in enumerate(seq):
        x = 4.0 + i * step
        exp_u += [x, max(2.0, sh - 4.0 - (u / spk) * (sh - 10.0))]
        exp_d += [x, max(2.0, sh - 4.0 - (d / spk) * (sh - 10.0))]
    seq_peak = max(max(u, d) for u, d in seq)
    frame_ok = (fr is not None and len(fr[0]) == len(exp_u)
                and max(abs(x - y) for x, y in zip(fr[0], exp_u)) < 0.05
                and max(abs(x - y) for x, y in zip(fr[1], exp_d)) < 0.05)
    pk_got = native.spark_peak(seq)
    peak_ok = (pk_got is not None
               and abs(pk_got - seq_peak) <= max(1.0, seq_peak * 1e-6))
    srev = native.spark_clear()
    push_ok = srev is not None
    for i, (u, d) in enumerate(seq):
        if native.spark_push(u, d) != i + 1:
            push_ok = False
    rinfo = native.spark_ring_info()
    rpeak = native.spark_ring_peak()
    rsig = native.spark_ring_sig(60)
    rframe = native.spark_ring_frame(len(seq), sw, sh, spk)
    out["ring_sig"] = int(rsig) if isinstance(rsig, int) else 0
    out["spark_ok"] = (
        frame_ok and peak_ok and push_ok
        and rinfo == (len(seq), (srev + len(seq)) & 0xFFFFFFFF)
        and rpeak is not None
        and abs(rpeak - seq_peak) <= max(1.0, seq_peak * 1e-6)
        and isinstance(rsig, int) and rsig != 0
        and rframe is not None and fr is not None and rframe == fr
        and native.spark_frame(seq, 0, sw, sh, spk) is None)
    native.spark_clear()
    # LAYOUT: the bridge's fit equals the Python fallback over a grid.
    lay_cases = [
        (792, 298, 152, 230, 0, 720, 4), (520, 298, 152, 230, 0, 720, 4),
        (300, 100, 80, 40, 0, 100, 2), (400, 50, 50, 30, 500, 100, 5),
        (1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576)]
    out["layout_ok"] = (
        all(native.layout_cols(*c) == native._layout_cols_py(*c)
            and native._layout_cols_native(*c) == native._layout_cols_py(*c)
            for c in lay_cases)
        and native.layout_cols(0, 298, 152, 230, 0, 720, 4) is None
        and native.layout_cols(-5, 298, 152, 230, 0, 720, 4) is None)
    # SPRING + TIER: the bridge's curve equals the Python twin and the tier
    # mirror drives the "this machine" shade form identically.
    out["spring_ok"] = all(
        native.spring01(t) == native._spring_py(t)
        for t in (-1.0, 0.0, 1e-9, 0.25, 0.5, 0.75, 1.0, 2.0,
                  float("nan"), float("inf"), float("-inf")))
    native.set_tier(0)
    weak_steps = native.shade_steps_tier(-1, 6)
    native.set_tier(2)
    strong_steps = native.shade_steps_tier(-1, 6)
    native.set_tier(1)
    out["tier_ok"] = (weak_steps == 3 and strong_steps == 6
                      and native.hw_tier() == 1)
    # PARSER: a seeded corpus of corrupted hellos parses identically in the
    # Python fallback and in this native helper.
    import random as _rnd
    r = _rnd.Random(0xC0DE)
    parse_bad = 0
    for i in range(120):
        blob = rec if i == 0 else bytes(r.randrange(256)
                                       for _ in range(r.randrange(0, 260)))
        for partial in (False, True):
            p = tlsfrag._parse_client_hello_py(blob, partial)
            n = native.parse_client_hello(blob, partial)
            if (p is None) != (n is None):
                parse_bad += 1
            elif p is not None and (p["sni_start"] != n["sni_start"]
                                    or p["sni_end"] != n["sni_end"]):
                parse_bad += 1
    out["parse_ok"] = parse_bad == 0
    # SPLIT COPY: the bridge copies a planned one-piece split losslessly.
    sc_buf = bytearray(len(rec))
    sc_rc = native.split_copy(rec, [0], [len(rec)], sc_buf)
    out["split_ok"] = (sc_rc is not None and bytes(sc_buf) == rec
                       and sc_rc[1] == len(rec))
    native.reset_fallback_counters()
    native.refuse("bridge probe forced fallback")
    try:
        fb_ok = True
        for st in ("smart", "chunk", "random", "coarse"):
            p = tlsfrag.fragment(rec, st, 2)
            if (b"".join(p) != rec
                    or hotpath.pieces_carry_hostname([len(x) for x in p], s, e)):
                fb_ok = False
        out["fallback_route_python"] = (
            nativehandlers.handler_for("smart", 2) == "python"
            and all(v == "python" for v in
                    nativehandlers.handlers_now()["route"].values()))
        out["fallback_lossless"] = fb_ok
        out["fallback_retired"] = (
            native.fallback_report().get("retired", 0) >= 1)
        out["fallback_plan_native_none"] = (
            nativehandlers.plan_native(rec, "smart", 2) is None)
    finally:
        native.reset_refusal()
    out["ok"] = True
except Exception as exc:
    out["ok"] = False
    out["error"] = type(exc).__name__ + ": " + str(exc)
print("BRIDGE_JSON=" + json.dumps(out, sort_keys=True))
'''


def _run_bridge(path):
    try:
        cp = subprocess.run(
            [sys.executable, "-c", _BRIDGE_SCRIPT, REPO, path],
            cwd=REPO, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, None, f"{type(exc).__name__}: {exc}"
    data = None
    for line in (cp.stdout or "").splitlines():
        if line.startswith("BRIDGE_JSON="):
            try:
                data = json.loads(line[len("BRIDGE_JSON="):])
            except ValueError:
                data = None
    detail = ((cp.stdout or "")[-300:] + " | " + (cp.stderr or "")[-300:])
    return cp.returncode, data, detail


_rs_rc, _rs_bridge, _rs_detail = _run_bridge(_rust_path)
_cp_rc, _cp_bridge, _cp_detail = _run_bridge(_cpp_path)
_rs_b = _rs_bridge or {}
_cp_b = _cp_bridge or {}
_bridge_keys = ("selfcheck_ok", "api_ok", "unreached_ok", "handler_route_ok",
                "plan_native_ok", "plan_python_ok", "fragment_ok",
                "healthy_report_empty", "load_plan_ok",
                "shader_ok", "spark_ok", "layout_ok", "spring_ok",
                "tier_ok", "parse_ok", "split_ok")
_expected_route = {"chunk": "python", "coarse": "python",
                   "random": "native", "smart": "native"}
check("bridge: Rust and C++ helpers serve handlers identically",
      _rs_rc == 0 and _cp_rc == 0
      and _rs_b.get("ok") is True and _cp_b.get("ok") is True
      and _rs_b.get("impl") == "rust" and _cp_b.get("impl") == "cpp"
      and _rs_b.get("native_impl") == "rust"
      and _cp_b.get("native_impl") == "cpp"
      and _rs_b.get("route") == _expected_route
      and _cp_b.get("route") == _expected_route
      and all(_rs_b.get(k) is True for k in _bridge_keys)
      and all(_cp_b.get(k) is True for k in _bridge_keys)
      and _rs_b.get("ring_sig") == _cp_b.get("ring_sig")
      and bool(_rs_b.get("ring_sig"))
      and _rs_b.get("layout") == _cp_b.get("layout")
      and bool(_rs_b.get("layout")),
      f"rust={_rs_b} cpp={_cp_b} out={_rs_detail[-240:]} "
      f"{_cp_detail[-240:]}")
check("bridge: forced Python fallback works identically on both helpers",
      _rs_rc == 0 and _cp_rc == 0
      and all(_rs_b.get(k) is True for k in (
          "fallback_route_python", "fallback_lossless", "fallback_retired",
          "fallback_plan_native_none"))
      and all(_cp_b.get(k) is True for k in (
          "fallback_route_python", "fallback_lossless", "fallback_retired",
          "fallback_plan_native_none")),
      f"rust={_rs_b} cpp={_cp_b} out={_rs_detail[-200:]} "
      f"{_cp_detail[-200:]}")

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
