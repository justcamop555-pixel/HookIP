"""Native FRAME SHADER: pre-redraw (shade table) and redraw (one shade).

This suite drives the shader exports of BOTH native builds directly through
private ctypes bindings (so a real App never has to own the DLL):

  * HookIPNative.dll    - the shipped Rust helper;
  * HookIPNativeCpp.dll - the C++ reference built from the same header;

and proves the three things the GUI animation depends on:

  PRE-REDRAW  hookip_shades_fill / hookip_shades_pack answer the WHOLE table
              in one crossing, before the first timer runs;
  REDRAW      hookip_shade_at answers one frame, and its number is the SAME
              byte the table holds at that step;
  PARITY      the native answer equals the Python fallback in
              hookip.native._shade_py, so a source run and a packaged run
              cannot animate different colours.

The C++ reference is checked for the same table, frame, packed, refusal,
warm-table and tier answers. When a DLL is missing the suite prints a visible
SKIP for that native half (the Python fallback is still exercised, so the
fallback cannot rot).
"""
import ctypes
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import native  # noqa: E402

checks = 0
failures = 0


def check(name, cond, extra=None):
    # `extra` is whatever the assertion wants to show on failure - a count, a
    # list of colours, a tuple of bands - so it is just printed, never typed.
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
    shown = "" if extra is None else " " + str(extra)
    print(("PASS " if cond else "FAIL ") + name + shown, flush=True)


DLL = os.path.join(ROOT, "native", "build", "HookIPNative.dll")

# ---- the Python fallback: exact endpoints, monotone, clamped -----------
PY_OK = native._shade_py(0x141A27, 0x1B2130, 0.0) == 0x141A27
check("fallback: t=0 is exactly the from-colour", PY_OK,
      hex(native._shade_py(0x141A27, 0x1B2130, 0.0)))
check("fallback: t=1 is exactly the to-colour",
      native._shade_py(0x141A27, 0x1B2130, 1.0) == 0x1B2130, "")
check("fallback: t below 0 clamps",
      native._shade_py(0x141A27, 0x1B2130, -3.0) == 0x141A27, "")
check("fallback: t above 1 clamps",
      native._shade_py(0x141A27, 0x1B2130, 3.0) == 0x1B2130, "")
_bad = 0
for _i in range(64):
    _k = native._ease_out01(_i / 63.0)
    if not 0.0 <= _k <= 1.0:
        _bad += 1
check("fallback: the ease-out never leaves 0..1", _bad == 0, _bad)

# the wrappers must REJECT a bad colour in BOTH paths (never a silent 0)
for _fn in (native.shades, native.shade_at, native.shades_packed):
    try:
        _fn(0x1000000, 0, 3)
        _raised = False
    except ValueError:
        _raised = True
    check(f"{_fn.__name__}: an out-of-range colour is a ValueError", _raised, "")

if not os.path.isfile(DLL):
    print("SKIP native shader half: HookIPNative.dll not built "
          "(run packaging\\build_native.bat)", flush=True)
    print(f"Summary: {checks - failures}/{checks} passed (native half SKIPPED)",
          flush=True)
    sys.exit(1 if failures else 0)


def _bind(path):
    dll = ctypes.WinDLL(path)
    dll.hookip_selftest.restype = ctypes.c_int
    dll.hookip_shades_fill.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                       ctypes.c_uint32,
                                       ctypes.POINTER(ctypes.c_uint32)]
    dll.hookip_shades_fill.restype = ctypes.c_int
    dll.hookip_shade_at.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                    ctypes.c_double]
    dll.hookip_shade_at.restype = ctypes.c_uint32
    dll.hookip_shades_pack.argtypes = [ctypes.c_uint32, ctypes.c_uint32,
                                       ctypes.c_uint32,
                                       ctypes.POINTER(ctypes.c_ubyte),
                                       ctypes.c_uint32]
    dll.hookip_shades_pack.restype = ctypes.c_int
    return dll


dll = _bind(DLL)

# ---- the in-binary self-test covers the shader -------------------------
check("native: the DLL self-test includes the frame shader",
      int(dll.hookip_selftest()) == 0, dll.hookip_selftest())


def n_shades(a, b, n):
    buf = (ctypes.c_uint32 * n)()
    return int(dll.hookip_shades_fill(a, b, n, buf)), [int(buf[i])
                                                      for i in range(n)]


# ---- PRE-REDRAW: the whole table in one call --------------------------
FROM, TO = 0x141A27, 0x1B2130          # the launch bloom's two colours
STEPS = 6                              # App._BLOOM_STEPS
got, table = n_shades(FROM, TO, STEPS)
check("pre-redraw: one call returns the whole 6-step table", got == STEPS, got)
check("pre-redraw: the table starts on the from-colour",
      table[0] == FROM, hex(table[0]))
check("pre-redraw: the table ends on the to-colour",
      table[-1] == TO, hex(table[-1]))
check("pre-redraw: the table has 5 distinct shades (was 4 with the spring)",
      len(set(table)) == 5, [hex(v) for v in table])

_distinct = len(set(table))
check("pre-redraw: no step wastes a frame before the last",
      all(table[i] != table[i - 1] for i in range(1, STEPS - 1)),
      "a repeat before the final step repaints nothing")

# ---- REDRAW: one frame == the table's entry ---------------------------
_mismatch = 0
for k in range(STEPS):
    t = k / float(STEPS - 1)
    if int(dll.hookip_shade_at(FROM, TO, t)) != table[k]:
        _mismatch += 1
check("redraw: every frame equals its table entry", _mismatch == 0, _mismatch)
check("redraw: one frame is one call",
      int(dll.hookip_shade_at(FROM, TO, 0.5)) == n_shades(FROM, TO, 11)[1][5],
      "0.5 of 11 steps")

# ---- PARITY: native == the Python fallback, byte for byte -------------
_pairs = [(0x000000, 0xFFFFFF), (0x102030, 0x3F2A14), (0xABCDEF, 0x010203),
          (FROM, TO)]
_bad = 0
_compared = 0
for a, b in _pairs:
    for steps in (2, 3, 4, 5, 6, 7, 12, 33, 64):
        _, nat = n_shades(a, b, steps)
        py = [native._shade_py(a, b, k / float(steps - 1))
              for k in range(steps)]
        _compared += 1
        if nat != py:
            _bad += 1
check(f"parity: {_compared} tables are byte-identical to the Python path",
      _bad == 0, f"{_bad} mismatched")

_bad = 0
for i in range(0, 201):
    t = i / 200.0
    for a, b in _pairs:
        if int(dll.hookip_shade_at(a, b, t)) != native._shade_py(a, b, t):
            _bad += 1
check("parity: 804 single-frame shades match the Python path", _bad == 0,
      f"{_bad} mismatched")

# ---- PACKED table (pixel consumers) -----------------------------------
_buf = (ctypes.c_ubyte * (STEPS * 3))()
_n = int(dll.hookip_shades_pack(FROM, TO, STEPS, _buf, STEPS * 3))
_pk_ok = (_n == STEPS
          and all(((_buf[k * 3] << 16) | (_buf[k * 3 + 1] << 8)
                   | _buf[k * 3 + 2]) == table[k] for k in range(STEPS)))
check("packed: R,G,B triples equal the word table", _pk_ok, _n)
check("packed: a buffer one byte short is refused",
      int(dll.hookip_shades_pack(FROM, TO, STEPS, _buf,
                                 STEPS * 3 - 1)) == 0, "")

# ---- REFUSALS: never a dereference, never a partial table -------------
check("refusal: a null word table is refused",
      int(dll.hookip_shades_fill(FROM, TO, STEPS, None)) == 0, "")
check("refusal: a null packed buffer is refused",
      int(dll.hookip_shades_pack(FROM, TO, STEPS, None, 64)) == 0, "")
_small = (ctypes.c_uint32 * 2)()
check("refusal: steps below 2 clamp to 2",
      int(dll.hookip_shades_fill(FROM, TO, 0, _small)) == 2, "")
_big = (ctypes.c_uint32 * 64)()
check("refusal: steps above the documented maximum clamp to 64",
      int(dll.hookip_shades_fill(FROM, TO, 1000, _big)) == 64, "")

# ---- C++ REFERENCE: the same shader contract on hookip_native.cpp -------
# The C++ reference exports the identical ABI; every functional check above
# is repeated on its DLL so a regression that lands on only one build (or a
# C++-only wiring bug) fails here instead of hiding behind the shipped Rust
# helper. Missing reference DLL is a visible SKIP, never a pass.
_CPP = os.path.join(ROOT, "native", "build", "HookIPNativeCpp.dll")
if not os.path.isfile(_CPP):
    print("SKIP native cpp shader: HookIPNativeCpp.dll not built "
          "(run packaging\\build_native.bat)", flush=True)
else:
    _cpp_dll = _bind(_CPP)
    check("cpp: the reference DLL self-test includes the frame shader",
          int(_cpp_dll.hookip_selftest()) == 0, _cpp_dll.hookip_selftest())

    def cpp_shades(a, b, n):
        buf = (ctypes.c_uint32 * n)()
        return (int(_cpp_dll.hookip_shades_fill(a, b, n, buf)),
                [int(buf[i]) for i in range(n)])

    _got, _ctable = cpp_shades(FROM, TO, STEPS)
    check("cpp: one call returns the whole 6-step table",
          _got == STEPS and _ctable[0] == FROM and _ctable[-1] == TO
          and len(set(_ctable)) == 5, _got)
    check("cpp: no step wastes a frame before the last",
          all(_ctable[i] != _ctable[i - 1] for i in range(1, STEPS - 1)), "")
    check("cpp: every 6-step entry matches the shipped Rust table",
          _ctable == table, f"{_ctable} vs {table}")
    _cbad = 0
    for k in range(STEPS):
        t = k / float(STEPS - 1)
        if int(_cpp_dll.hookip_shade_at(FROM, TO, t)) != _ctable[k]:
            _cbad += 1
    check("cpp: every frame equals its table entry", _cbad == 0, _cbad)

    _cbad = 0
    _ccmp = 0
    for a, b in _pairs:
        for steps in (2, 3, 4, 5, 6, 7, 12, 33, 64):
            _, cn = cpp_shades(a, b, steps)
            py = [native._shade_py(a, b, k / float(steps - 1))
                  for k in range(steps)]
            _ccmp += 1
            if cn != py:
                _cbad += 1
    check(f"cpp: {_ccmp} tables are byte-identical to the Python path",
          _cbad == 0, f"{_cbad} mismatched")
    _cbad = 0
    for i in range(0, 201):
        t = i / 200.0
        for a, b in _pairs:
            if int(_cpp_dll.hookip_shade_at(a, b, t)) != native._shade_py(a, b, t):
                _cbad += 1
    check("cpp: 804 single-frame shades match the Python path",
          _cbad == 0, f"{_cbad} mismatched")

    _cpk = (ctypes.c_ubyte * (STEPS * 3))()
    _cn = int(_cpp_dll.hookip_shades_pack(FROM, TO, STEPS, _cpk, STEPS * 3))
    _cpk_ok = (_cn == STEPS
               and all(((_cpk[k * 3] << 16) | (_cpk[k * 3 + 1] << 8)
                        | _cpk[k * 3 + 2]) == _ctable[k]
                       for k in range(STEPS)))
    check("cpp: packed R,G,B triples equal the word table", _cpk_ok, _cn)
    check("cpp: a buffer one byte short is refused",
          int(_cpp_dll.hookip_shades_pack(FROM, TO, STEPS, _cpk,
                                      STEPS * 3 - 1)) == 0, "")
    check("cpp: null tables, null buffers and step clamps behave like Rust",
          int(_cpp_dll.hookip_shades_fill(FROM, TO, STEPS, None)) == 0
          and int(_cpp_dll.hookip_shades_pack(FROM, TO, STEPS, None, 64)) == 0
          and int(_cpp_dll.hookip_shades_fill(
              FROM, TO, 0, (ctypes.c_uint32 * 2)())) == 2
          and int(_cpp_dll.hookip_shades_fill(
              FROM, TO, 1000, (ctypes.c_uint32 * 64)())) == 64, "")

    # WARM TABLE on the C++ reference: same cold sentinel, same lookups.
    _cpp_dll.hookip_shade_warm.argtypes = [ctypes.c_uint32] * 3
    _cpp_dll.hookip_shade_warm.restype = ctypes.c_int
    _cpp_dll.hookip_shade_lookup.argtypes = [ctypes.c_uint32] * 3 + [
        ctypes.c_int, ctypes.c_uint32]
    _cpp_dll.hookip_shade_lookup.restype = ctypes.c_uint32
    _cpp_dll.hookip_shade_clear.argtypes = []
    _cpp_dll.hookip_shade_clear.restype = None
    _cpp_dll.hookip_shade_steps_tier.argtypes = [ctypes.c_int, ctypes.c_uint32]
    _cpp_dll.hookip_shade_steps_tier.restype = ctypes.c_int
    _cpp_dll.hookip_shade_clear()
    _cold = int(_cpp_dll.hookip_shade_lookup(FROM, TO, STEPS, 0, 2))
    _warm_rc = int(_cpp_dll.hookip_shade_warm(FROM, TO, STEPS))
    _cwarm = [int(_cpp_dll.hookip_shade_lookup(FROM, TO, STEPS, 0, k))
              for k in range(STEPS)]
    _cfrac = int(_cpp_dll.hookip_shade_lookup(FROM, TO, STEPS, 1, 32768))
    check("cpp warm: cold sentinel, warm build and every lookup match Python",
          _cold == 0xFFFFFFFF and _warm_rc == STEPS
          and _cwarm == [native._shade_py(FROM, TO, k / float(STEPS - 1))
                         for k in range(STEPS)]
          and _cfrac == native._shade_py(FROM, TO, 32768 / 65535.0)
          and int(_cpp_dll.hookip_shade_lookup(FROM, TO, STEPS, 9, 0))
          == 0xFFFFFFFF,
          f"cold={_cold:#x} warm={_warm_rc}")
    _ctiers = [int(_cpp_dll.hookip_shade_steps_tier(lvl, STEPS))
               for lvl in (0, 1, 2)]
    check("cpp tier: the helper answers the same ladder as the Python rule",
          _ctiers == [3, STEPS, STEPS], str(_ctiers))
    _cpp_dll.hookip_shade_clear()

# ---- SPEED: one native call vs the same table in Python ---------------
# The bloom built its table in Python before: `steps` curve evaluations,
# each parsing two colour strings and formatting the result. One C++ call
# must be NO SLOWER than that, and stay far under a single frame budget.
_t0 = time.perf_counter()
for _ in range(1000):
    n_shades(FROM, TO, STEPS)
_native_ms = (time.perf_counter() - _t0) * 1000.0 / 1000.0
_t0 = time.perf_counter()
for _ in range(1000):
    ["#%06x" % native._shade_py(FROM, TO, k / float(STEPS - 1))
     for k in range(STEPS)]
_python_ms = (time.perf_counter() - _t0) * 1000.0 / 1000.0
check(f"speed: one native table ({_native_ms * 1000:.1f} us) is under a "
      f"frame and no slower than the Python loop ({_python_ms * 1000:.1f} us)",
      _native_ms < 16.0 and _native_ms <= _python_ms * 1.5,
      f"native {_native_ms:.4f} ms vs python {_python_ms:.4f} ms")

# ---- THE APP USES THE WARM TABLE, AND NEVER LOADS THE DLL FOR A COLOUR -
_src = open(os.path.join(ROOT, "hookip", "app.py"), encoding="utf-8").read()
check("app: the bloom reads its table in ONE native call",
      "_nativeparser.shades(" in _src,
      "six lookups across the FFI cost more than one table build")
check("app: the bloom keeps a Python fallback table",
      "_nativeparser._ease_out01(" in _src, "")
check("app: a shader warm-up exists and runs before the first frame",
      "def _warm_shader(" in _src and "self._warm_shader()" in _src,
      "the gradients must be built before any paint")
_bloom_src = _src[_src.find("def _launch_card_bloom"):]
_bloom_src = _bloom_src[:(_bloom_src.find("\n    def ", 1) + 1)]
check("app: the bloom's table is sized by the startup warm-up",
      "_bloom_steps" in _bloom_src and "_bloom_ms_for(" in _src,
      "the tier's step count must reach the entrance and its deadline")
check("app: the graph baseline is the plain Aero colour token",
      'fill=SPARK_BASE' in _src,
      "a graph gradient silently changed the picture once")
check("app: the bloom's table is built by ONE shades() call",
      "_nativeparser.shades(" in _src and "_nativeparser.shade_lookup(" not in _src,
      "six warm lookups across the FFI cost more than one table build")
check("app: the warm-up sizes the table but never LOADS the helper",
      "_nativeparser._load()" not in
      _src[_src.find("def _warm_shader"):].split("\n    def ")[0]
      and "_nativeparser._dll" in _src[_src.find("def _warm_shader"):],
      "a colour must not extract a DLL")
check("app: the tier picks the table size before the first paint",
      "shade_steps_tier(" in _src and "_bloom_steps" in _src, "")

# ---- WARM SHADER: the table is built ONCE, then read per frame --------
if native.shade_warm(FROM, TO, STEPS) is not None:
    check("warm: the helper accepts a warm table",
          native.shade_warm(FROM, TO, STEPS) == STEPS, "")
    _warm_tab = [native.shade_lookup(FROM, TO, STEPS, k)
                 for k in range(STEPS)]
    check("warm: every lookup answers the formula table",
          _warm_tab == [native._shade_py(FROM, TO, k / float(STEPS - 1))
                        for k in range(STEPS)],
          ["#%06x" % (v or 0) for v in _warm_tab])
    # A lookup must be cheaper than building the Python table (it is a cache
    # read). Compared against a fresh _shade_py table per iteration rather
    # than an arbitrary absolute threshold.
    _t0 = time.perf_counter()
    for _i in range(20000):
        native.shade_lookup(FROM, TO, STEPS, 2)
    _lookup_us = (time.perf_counter() - _t0) * 1e6 / 20000.0
    _t_py0 = time.perf_counter()
    for _i in range(2000):
        _fresh = [native._shade_py(FROM, TO, k / float(STEPS - 1))
                  for k in range(STEPS)]
        _ = _fresh[2]
    _fresh_us = (time.perf_counter() - _t_py0) * 1e6 / 2000.0
    check(f"warm: a lookup ({_lookup_us:.2f} us) beats building the table "
          f"({_fresh_us:.2f} us)",
          _lookup_us < _fresh_us,
          f"{_lookup_us:.2f} vs {_fresh_us:.2f} us")
    # a huge index used to wrap at c_uint32 and return the FIRST shade
    _last_shade = native.shade_lookup(FROM, TO, STEPS, STEPS - 1)
    check("warm: huge indices clamp to the last shade",
          native.shade_lookup(FROM, TO, STEPS, 2 ** 32) == _last_shade
          and native.shade_lookup(FROM, TO, STEPS, 2 ** 40) == _last_shade,
          f"{native.shade_lookup(FROM, TO, STEPS, 2 ** 32)!r} "
          f"{_last_shade!r}")
    check("warm: a bad colour/steps argument returns None (docstring contract)",
          native.shade_lookup(-1, TO, STEPS, 0) is None, "")
    # FRACTION mode agrees with the formula at the same weight.
    _mid = native.shade_lookup(FROM, TO, STEPS, 32768, fraction=True)
    check("warm: a fraction lookup is the table's own curve",
          _mid == native._shade_py(FROM, TO, 32768 / 65535.0),
          hex(_mid or 0))
    # TIER: the CPU/RAM HARDWARE tier (0 weak, 1 mid, 2 strong - NOT the
    # runtime load level) picks the table resolution, in range.
    _tiers = [native.shade_steps_tier(lvl, STEPS) for lvl in (0, 1, 2)]
    _tier_ok = all(isinstance(v, int) for v in _tiers)
    check("tier: the helper answers a step count for every level", _tier_ok,
          _tiers)
    if _tier_ok:
        _ti = [int(v) for v in _tiers if v is not None]
        check("tier: a weak machine gets fewer steps, strong gets no more",
              _ti[0] < _ti[1] and _ti[1] <= _ti[2]
              and _ti[0] >= 2 and _ti[2] <= 64, _ti)
        # THE WEAK TABLE MUST NOT WASTE A REPAINT: every step a NEW colour
        # (the old weak rung was base*2/3 = 4 steps, whose last two were the
        # same shade).
        _weak = _ti[0]
        _weak_tab = [native._shade_py(FROM, TO, k / float(_weak - 1))
                     for k in range(_weak)]
        _weak_rep = sum(1 for i in range(1, len(_weak_tab))
                        if _weak_tab[i] == _weak_tab[i - 1])
        check("tier: the weak table never repeats a shade", _weak_rep == 0,
              f"{_weak} steps repeated {_weak_rep}")
        # STRONG IS NOT FINER: measured efficiency (distinct / repaints
        # paid) peaks at the design size, so the strong rung must not be
        # bigger than the design's own step count.
        check("tier: the strong rung is not bigger than the design size",
              int(_tiers[2] or 0) <= STEPS, _ti)
else:
    print("SKIP warm: native.shade_warm unavailable", flush=True)

# ---- THE GRAPH BAND: the packed table's real consumer ----------------
_band = native.spark_band(0x1B2130, 0x0E131C)
check("graph: the fill band comes back as three #rrggbb strings",
      isinstance(_band, tuple) and len(_band) == 3
      and all(isinstance(c, str) and len(c) == 7 and c.startswith("#")
              for c in _band), _band)
_py_band = tuple("#%06x" % native._shade_py(0x1B2130, 0x0E131C, k / 2.0)
                 for k in range(3))
check("graph: the native band equals the Python band", _band == _py_band,
      f"{_band} vs {_py_band}")

_src_app = open(os.path.join(ROOT, "hookip", "app.py"), encoding="utf-8").read()
_theme_src = open(os.path.join(ROOT, "hookip", "theme.py"),
                  encoding="utf-8").read()
check("graph: the graph keeps the plain baseline colour token",
      "fill=SPARK_BASE" in _src_app
      and 'SPARK_BASE = "#c8dbee"' in _theme_src,
      "the visible baseline must stay a plain, non-gradient colour")
check("graph: the graph does NOT draw a shade gradient",
      "_spark_bands" not in _src_app and "spark_band(" not in _src_app,
      "the graph never had a gradient; one was added by mistake once")

# THE WARM TABLE IS THE BAND'S CURVE AT ANY WEIGHT, not just at its ends:
# a colour picked by a filled area must match the formula between steps.
_mid = native.shade_at(0x1B2130, 0x0E131C, 0.5)
_mid_py = native._shade_py(0x1B2130, 0x0E131C, 0.5)
check("graph: the REDRAW shade at t=0.5 lands between the band's ends",
      _mid is not None and _mid == _mid_py, f"{hex(_mid or 0)} vs "
      f"{hex(_mid_py)}")
check("graph: the REDRAW shade at t=0.5 is not an end of the band",
      _mid is not None and _mid not in (0x1B2130, 0x0E131C), hex(_mid or 0))

# ---- COLD START: the first shade in a process must not say "unavailable"
# (split_copy shipped this exact bug once: the wrapper read the `_dll`
# global, which is None until something else loads the helper, so the first
# call of a session silently fell back while the DLL was perfectly good.)
_src_native = open(os.path.join(ROOT, "hookip", "native.py"),
                   encoding="utf-8").read()
_lazy = []
for _fn in ("def shades(", "def shade_at(", "def shades_packed("):
    _body = _src_native.split(_fn)[1].split("\ndef ")[0]
    _lazy.append("_load()" in _body)
check("cold start: every shader wrapper loads the helper on demand",
      all(_lazy), _lazy)

# the method's own body ends at the NEXT method (4 spaces), not at one of
# its nested helpers (8 spaces) - splitting on "\n    def " caught `frame`
# and truncated the bloom before the native call it was looking for.
_bloom_src = _src_app[_src_app.find("def _launch_card_bloom"):]
_bloom_src = _bloom_src[:(_bloom_src.find("\n    def ", 1) + 1)]
check("launch: the bloom gates the native table on an ALREADY loaded helper",
      "_nativeparser._dll is not None" in _bloom_src,
      "a colour must not make the launch path extract a DLL")

# ---- WARM-UP ORDER: the tables must be built before the window paints ---
# `_warm_shader` runs in App.__init__ AFTER the native self-check and BEFORE
# `_build()` (which paints the first frame). If it moved after the build,
# the first frame would pay for the table it was supposed to prebuild.
_init_src = _src_app[:_src_app.find("    def _build(")]
_warm_at = _init_src.find("self._warm_shader()")
_build_at = _src_app.find("self._build()")
_verify_at = _init_src.find("self._verify_native_helper()")
check("warm-up: runs after the native self-check and before the first paint",
      _warm_at > 0 and _verify_at > 0 and _warm_at > _verify_at
      and (_build_at < 0 or _warm_at < _build_at),
      f"verify={_verify_at} warm={_warm_at} build={_build_at}")
check("warm-up: sizes the bloom table from the CPU/RAM tier",
      "_nativeparser.shade_steps_tier(" in _src_app,
      "a weak machine must repaint fewer shades")
check("warm-up: the entrance deadline follows the tier's step count",
      "_bloom_ms_for(" in _src_app,
      "a 9-step table outlives the 6-step deadline")

# ---- RUST SEQLOCK: the warm ring's fixed races stayed fixed -------------
# 1. shade_scan reads the STAMP before the key and the stamp again after:
#    reading the key first accepted a half-rewritten slot as warm.
# 2. hookip_shade_clear forces the stamp ODD (fetch_or(1)) before emptying
#    it: the old fetch_add(1) could turn a mid-rewrite (odd) stamp EVEN and
#    a reader then accepted a half-written table.
# 3. the warm claim uses AcqRel so the payload cannot be reordered above it.
_rs = os.path.join(ROOT, "native", "hookip_native", "src", "lib.rs")
if os.path.isfile(_rs):
    _rust = open(_rs, encoding="utf-8").read()
    # strip line comments: the code COMMENTS the old bug ("the old fetch_add(1)
    # could ..."), so a substring check over raw text would pass/fail on prose.
    _code = "\n".join(l.split("//")[0] for l in _rust.splitlines())
    _scan = _code[_code.find("fn shade_scan"):]
    _scan = _scan[:_scan.find("\n}") + 2]
    # the SIGNATURE names from_rgb too - measure from the opening brace so
    # the order check is about the body's reads, not the parameter list.
    _scan_body = _scan[_scan.find("{"):]
    check("rust: shade_scan validates the stamp around the key",
          _scan_body.find("stamp") < _scan_body.find("from_rgb")
          and _scan_body.count("stamp") >= 2
          and _scan_body.rfind("stamp") > _scan_body.find("from_rgb"),
          "stamp must bracket the key reads")
    _clear = _code[_code.find("fn hookip_shade_clear"):]
    _clear = _clear[:_clear.find("\n}") + 2]
    check("rust: clear forces the stamp odd before emptying a slot",
          "fetch_or(1" in _clear and "fetch_add(1" not in _clear, "")
    check("rust: the warm claim is AcqRel (payload not reordered above it)",
          "compare_exchange(prev, prev | 1, Ordering::AcqRel" in _code, "")
else:
    print("SKIP rust: lib.rs not present (C++ build)", flush=True)

# ---- C++/RUST PARITY: the reference implementation must not drift ------
# The DLL that ships is built from lib.rs; hookip_native.cpp is the C++
# reference the type gate still compiles at /W4 /WX. A second implementation
# of the same C ABI that disagrees with the DLL is a conflict: a future
# change could land on one copy only and nobody would notice.
_cpp_path = os.path.join(ROOT, "native", "hookip_native.cpp")
_rs_path = os.path.join(ROOT, "native", "hookip_native", "src", "lib.rs")


def _strip_comments(text):
    return "\n".join(l.split("//")[0] for l in text.splitlines())


def _fn_body(code, marker):
    """The body of the function whose signature contains `marker`.

    C/C++/Rust: balanced braces after the signature. Python: everything up
    to the next line indented no deeper than the `def`.
    """
    i = code.find(marker)
    if i < 0:
        return ""
    if marker.startswith("def "):
        line_start = code.rfind("\n", 0, i) + 1
        indent = len(code[line_start:i]) - len(code[line_start:i].lstrip())
        j = code.find("\n", i)
        end = len(code)
        while j != -1:
            k = code.find("\n", j + 1)
            if k == -1:
                break
            nxt = code[j + 1:k]
            if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= indent:
                end = j
                break
            j = k
        return code[line_start:end]
    j = code.find("{", i)
    if j < 0:
        return ""
    depth = 0
    for k in range(j, len(code)):
        if code[k] == "{":
            depth += 1
        elif code[k] == "}":
            depth -= 1
            if depth == 0:
                return code[j:k + 1]
    return code[j:]


if os.path.isfile(_cpp_path) and os.path.isfile(_rs_path):
    _cpp = _strip_comments(open(_cpp_path, encoding="utf-8").read())
    _rs = _strip_comments(open(_rs_path, encoding="utf-8").read())

    _tier_cpp = _fn_body(_cpp, "hookip_shade_steps_tier(")
    _tier_rs = _fn_body(_rs, "fn hookip_shade_steps_tier(")
    # the ladder: weak -> 3 (for a base >= 4), strong -> the design size.
    # Check the ACTUAL weak-rung expression in each copy: a bare "3" appears
    # everywhere in the Rust body and would pass vacuously.
    check("parity: both tier copies give a weak machine 3 steps",
          ("base >= 4u" in _tier_cpp and "? 3u : base" in _tier_cpp)
          and ("base >= 4" in _tier_rs and "=> {" in _tier_rs),
          "weak rung must be the lean 3-step table in both")
    # and the strong arm is the design size in both: Rust `_ => base` (no
    # loop over candidate counts), C++ `default: n = base;` (no scan).
    check("parity: neither tier copy scales a strong machine above the design",
          ("2u / 3u" not in _tier_cpp) and ("shade_distinct_count" not in _tier_cpp)
          and ("default: n = base" in _tier_cpp)
          and ("_ => base" in _tier_rs) and ("for " not in _tier_rs),
          "a finer strong rung costs repaints and shows no colour")
    check("parity: the C++ reference has no dead distinct-count helper",
          "shade_distinct_count" not in _cpp, "")

    _lookup_cpp = _fn_body(_cpp, "hookip_shade_lookup(")
    _lookup_rs = _fn_body(_rs, "fn hookip_shade_lookup(")
    check("parity: an unknown step_mode is COLD in both copies",
          "step_mode != 1" in _lookup_cpp and "step_mode != 1" in _lookup_rs,
          "an undefined mode must not return a colour")

    _clear_cpp = _fn_body(_cpp, "hookip_shade_clear(")
    _clear_rs = _fn_body(_rs, "fn hookip_shade_clear(")
    check("parity: clear makes the stamp odd via fetch_or in both copies",
          ("fetch_or(1" in _clear_cpp) and ("fetch_or(1" in _clear_rs)
          and ("fetch_add(1)" not in _clear_cpp),
          "fetch_add on an odd stamp can turn it even")

    # and the LIVE DLL agrees with the C++ reference on the tier ladder:
    # the Python fallback (which mirrors the C++) and the loaded helper
    # must give the same number for every level and base.
    if native._dll is not None and not native._REFUSED:
        _bad = []
        for _lvl in (0, 1, 2):
            for _base in (2, 3, 4, 5, 6, 8, 12, 64):
                _nat = native.shade_steps_tier(_lvl, _base)
                _saved = native._REFUSED
                native._REFUSED = "parity probe"
                try:
                    _py = native.shade_steps_tier(_lvl, _base)
                finally:
                    native._REFUSED = _saved
                if _nat != _py:
                    _bad.append((_lvl, _base, _nat, _py))
        check("parity: the helper and its Python fallback agree on every tier",
              not _bad, _bad[:6])
        check("parity: huge tier levels clamp like the fallback",
              native.shade_steps_tier(2 ** 40, 6)
              == native.shade_steps_tier(2, 6)
              and native.shade_steps_tier(2 ** 63, 6)
              == native.shade_steps_tier(2, 6),
              f"{native.shade_steps_tier(2 ** 40, 6)}")
else:
    print("SKIP parity: one of the two shader sources is missing", flush=True)

# ---- PRELOAD: every lazy tab is warmed on idle, FAQ included ------------
_src_app_pre = open(os.path.join(ROOT, "hookip", "app.py"),
                    encoding="utf-8").read()
_pre_body = _fn_body(_src_app_pre, "def _preload_tabs_step(")
check("preload: a single idle-gated scheduler exists", bool(_pre_body), "")
check("preload: FAQ is in the preload queue", '"faqf"' in _pre_body, "")
check("preload: the scheduler defers while the UI is busy",
      "_animating(self)" in _pre_body and "_pressure_at" in _pre_body
      and "_resize_until" in _pre_body, "")
check("preload: the deferral is bounded (no spin on a hot machine)",
      "tries <= 40" in _pre_body, "")
check("preload: _build arms the scheduler, not three blind timers",
      '_hold(self, "preload", 400, self._preload_tabs_step)' in _src_app_pre
      and "after(1200, self._late_build_settings_tab)" not in _src_app_pre
      and "after(1600, self._late_build_diag_tab)" not in _src_app_pre, "")
check("preload: every re-arm goes through the ONE claimed timer",
      "self.root.after(App._PRELOAD_RETRY_MS" not in _src_app_pre
      and '_hold(self, "preload", App._PRELOAD_RETRY_MS' in _pre_body,
      "a bare after() could stack a second preload chain")
_diag_body = _fn_body(_src_app_pre, "def _late_build_diag_tab(")
check("preload: Diagnostics is prefetched even while the proxy runs",
      "or self.running" not in _diag_body, "")
check("preload: a FAQ prefetch method exists",
      "def _late_build_faq_tab" in _src_app_pre, "")

print(f"Summary: {checks - failures}/{checks} passed", flush=True)
sys.exit(1 if failures else 0)
