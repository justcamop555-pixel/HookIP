"""Native SPARKLINE helper: the throughput graph's pre-redraw + redraw.

The dashboard graph redraws up to ~14 times a second while bytes move. Each
frame used to run three Python passes over the 720-sample ring before Tk drew
a point: decimate 720 -> 180, the scale scan, and two coordinate lists. The
helper's ``hookip_spark_frame`` runs the decimation and the canvas mapping in
ONE call; ``hookip_spark_peak`` is the scale scan (kept for ABI parity, not
routed by the app - see native.spark_peak's docstring).

This suite proves the contract the GUI depends on:

  PARITY     the native frame equals the Python frame (app._spark_series +
             the line() mapping) for many ring sizes, targets and scales -
             a mismatch would be a visibly different curve;
  REFUSALS   null/empty/tiny/bad-geometry inputs answer 0 (the caller keeps
             its Python frame) instead of reading out of bounds;
  FALLBACK   the Python bridge returns None (never raises) when the helper
             is absent, retired, or handed a bad ring;
  WIRING     _draw_spark routes through the helper and keeps the identical
             Python fallback; _spark_peak_for stays on the Python scan
             (measured faster than the native one).

When the DLL is missing the suite prints a visible SKIP for the native half
and still exercises the Python fallback.
"""
import ctypes
import inspect
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import app as appmod  # noqa: E402
from hookip import native  # noqa: E402

checks = 0
failures = 0


def check(name, cond, extra=None):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
    shown = "" if extra is None else " " + str(extra)
    print(("PASS " if cond else "FAIL ") + name + shown, flush=True)


App = appmod.App


def py_frame(samples, max_points, w, h, peak):
    """The Python frame the helper replaces (the reference curve)."""
    drawn = App._spark_series(samples, max_points)
    step = w / max(1, len(drawn) - 1)
    out_u, out_d = [], []
    for i, (u, d) in enumerate(drawn):
        x = 4 + i * step
        out_u.append(x)
        out_u.append(max(2, h - 4 - (u / peak) * (h - 10)))
        out_d.append(x)
        out_d.append(max(2, h - 4 - (d / peak) * (h - 10)))
    return out_u, out_d


# ---- the Python side (always runs, even without the DLL) ------------------
_rng = __import__("random").Random(11)
_ring = [(_rng.uniform(0, 3e6), _rng.uniform(0, 9e6)) for _ in range(720)]

_wiring = inspect.getsource(App._draw_spark)
check("wiring: _draw_spark calls the native spark_frame",
      "_nativeparser.spark_frame(" in _wiring, "")
check("wiring: _draw_spark keeps the Python fallback",
      "App._spark_series(samples, 180)" in _wiring and "drawn = " in _wiring, "")
check("wiring: the native frame avoids the spline",
      "create_line(*_cu, fill=ACCENT, width=1.6)" in _wiring
      and "create_line(*_cd, fill=OK, width=1.6)" in _wiring, "")
_peak_src = inspect.getsource(App._spark_peak_for)
check("wiring: the scale stays on the Python max() scan",
      "max((max(u, d) for (u, d) in samples)" in _peak_src
      and "spark_peak(" not in _peak_src, "")
check("wiring: the helper's spark_frame is a live wrapper",
      "spark_frame" in native._LIVE_WRAPPERS, "")
check("wiring: the helper's spark_peak is NOT claimed live",
      "spark_peak" not in native._LIVE_WRAPPERS, "")
# THE NATIVE RING FAST PATH: _draw_spark reads the helper's mirrored ring
# (info + peak + sig + frame) when Stats proves the two rings agree, and
# falls back to the copied ring when they do not.
check("wiring: _draw_spark uses the helper's sparkline ring",
      "self.stats.spark_state()" in _wiring
      and "_nativeparser.spark_ring_info()" in _wiring
      and "_nativeparser.spark_ring_peak()" in _wiring
      and "_nativeparser.spark_ring_sig(240)" in _wiring
      and "_nativeparser.spark_ring_frame(180, w, h, peak)" in _wiring, "")
check("wiring: _draw_spark keeps the flat/Python fallback when the mirror is "
      "out of sync",
      "_nativeparser.spark_frame(samples, 180, w, h, peak)" in _wiring
      and "samples = list(self.stats.snapshot_samples())[-720:]" in _wiring, "")
check("wiring: the ring wrappers are live",
      {"spark_push", "spark_clear", "spark_ring_info", "spark_ring_peak",
       "spark_ring_sig", "spark_ring_frame"} <= set(native._LIVE_WRAPPERS),
      sorted(native._LIVE_WRAPPERS))
check("wiring: the helper's spark_peak is still not claimed live",
      "spark_peak" not in native._LIVE_WRAPPERS, "")

# ---- the bridge's refusals (no helper / bad input) -------------------------
check("bridge: spark_frame on None is None, not a raise",
      native.spark_frame(None, 180, 692.0, 112.0, 1.0) is None, "")
check("bridge: spark_frame on an empty ring is None",
      native.spark_frame([], 180, 692.0, 112.0, 1.0) is None, "")
check("bridge: spark_frame on one sample is None",
      native.spark_frame([(1.0, 2.0)], 192, 692.0, 112.0, 1.0) is None, "")
check("bridge: spark_frame with a zero target is None",
      native.spark_frame(_ring, 0, 692.0, 112.0, 1.0) is None, "")
check("bridge: spark_frame with a bad scale is None",
      native.spark_frame(_ring, 180, 692.0, 112.0, float("nan")) is None, "")
check("bridge: spark_peak on an empty ring is None",
      native.spark_peak([]) is None, "")
check("bridge: spark_peak on None is None",
      native.spark_peak(None) is None, "")
check("bridge: spark_push on a non-number is None, not a raise",
      native.spark_push("x", 1.0) is None
      and native.spark_push(None, None) is None, "")
check("bridge: spark_ring_sig refuses a negative or huge window",
      native.spark_ring_sig(-1) is None
      and native.spark_ring_sig(1 << 40) is None
      and native.spark_ring_sig("x") is None, "")
check("bridge: spark_ring_frame refuses a bad target argument",
      native.spark_ring_frame(0, 692.0, 112.0, 1.0) is None
      and native.spark_ring_frame(-5, 692.0, 112.0, 1.0) is None
      and native.spark_ring_frame("x", 692.0, 112.0, 1.0) is None, "")

# ---- the DLL half ----------------------------------------------------------
DLL = os.path.join(ROOT, "native", "build", "HookIPNative.dll")
dll = None
if os.path.isfile(DLL):
    try:
        dll = ctypes.CDLL(DLL)
    except OSError:
        dll = None

if dll is None:
    print("SKIP native: HookIPNative.dll is not available - the spark "
          "helper's native half is not exercised in this run", flush=True)
else:
    # A non-None local: pyright cannot narrow the Optional global into a
    # function body, so the binding is explicit here.
    _dll = dll
    F32, F64, U32 = ctypes.c_float, ctypes.c_double, ctypes.c_uint32
    _dll.hookip_spark_frame.argtypes = [
        ctypes.POINTER(F32), U32, U32, F32, F32, F32,
        ctypes.POINTER(F64), ctypes.POINTER(F64), U32]
    _dll.hookip_spark_frame.restype = ctypes.c_int
    _dll.hookip_spark_peak.argtypes = [ctypes.POINTER(F32), U32]
    _dll.hookip_spark_peak.restype = F32

    def nat_frame(samples, max_points, w, h, peak, cap=None):
        n = len(samples)
        flat = (F32 * (2 * n))()
        for i, (u, d) in enumerate(samples):
            flat[2 * i] = u
            flat[2 * i + 1] = d
        cap = max_points if cap is None else cap
        ou = (F64 * (2 * cap))()
        od = (F64 * (2 * cap))()
        got = _dll.hookip_spark_frame(flat, n, max_points, F32(w), F32(h),
                                      F32(peak), ou, od, cap)
        if got <= 0:
            return got, [], []
        return got, list(ou[:2 * got]), list(od[:2 * got])

    # PARITY: the native frame equals the Python frame, coordinate for
    # coordinate, across sizes / targets / scales.
    worst = 0.0
    mismatched = 0
    cases = 0
    for count in (2, 3, 10, 180, 181, 300, 720, 1440):
        for max_points in (180, 64, 512):
            for peak in (1.0, 9e6, 12345.5):
                s = [(_rng.uniform(0, 3e6), _rng.uniform(0, 9e6))
                     for _ in range(count)]
                pu, pd = py_frame(s, max_points, 692.0, 112.0, peak)
                got, nu, nd = nat_frame(s, max_points, 692.0, 112.0, peak,
                                        cap=min(max_points, 512))
                cases += 1
                if got <= 0 or len(pu) != len(nu) or len(pd) != len(nd):
                    mismatched += 1
                    continue
                for a, b in zip(pu, nu):
                    worst = max(worst, abs(a - b))
                for a, b in zip(pd, nd):
                    worst = max(worst, abs(a - b))
    check("frame: native and Python frames agree on every case",
          mismatched == 0 and worst < 0.05, f"worst={worst:.4f}px cases={cases}")

    # AN OVER-CAP TARGET ON A LONGER RING IS A DECIMATION THE HELPER CANNOT
    # REPRODUCE: Python returns max_points (520) points for a 600-sample ring
    # and the helper may write at most 512. It used to clamp the OUTPUT to
    # 512 while the buckets still divided by 520 - 511 of 512 points
    # disagreed with the Python frame. Now it REFUSES, so the caller keeps
    # the exact Python frame.
    _s600 = [(_rng.uniform(0, 3e6), _rng.uniform(0, 9e6)) for _ in range(600)]
    _got, _nu, _nd = nat_frame(_s600, 520, 692.0, 112.0, 9e6, cap=512)
    check("limit: an over-cap decimation target refuses", _got == 0, _got)

    # The decimated point count matches the Python side's, so the line has
    # the same number of vertices.
    s = [(_rng.uniform(0, 3e6), _rng.uniform(0, 9e6)) for _ in range(720)]
    got, cu, cd = nat_frame(s, 180, 692.0, 112.0, 9e6)
    check("frame: 720 samples decimate to 180 points",
          got == 180 and len(cu) == 360 and len(cd) == 360, got)
    check("frame: the first x is the 4 px left inset", cu[0] == 4.0, cu[0])
    check("frame: the last x is the plot box edge",
          abs(cu[-2] - 696.0) < 0.01, cu[-2])

    # REFUSALS: a null pointer, count < 2, a capacity short of the series,
    # a zero width/height or a NaN scale all answer 0 (the caller then keeps
    # its Python frame).
    flat = (F32 * (2 * len(s)))()
    for i, (u, d) in enumerate(s):
        flat[2 * i] = u
        flat[2 * i + 1] = d
    ok_buf = (F64 * 400)()
    check("refuse: null sample pointer",
          _dll.hookip_spark_frame(None, 10, 180, 692.0, 112.0, 1.0,
                                 ok_buf, ok_buf, 180) == 0)
    check("refuse: count below 2",
          _dll.hookip_spark_frame(flat, 1, 180, 692.0, 112.0, 1.0,
                                 ok_buf, ok_buf, 180) == 0)
    check("refuse: capacity short of the decimated series",
          _dll.hookip_spark_frame(flat, 720, 180, 692.0, 112.0, 1.0,
                                 (F64 * 20)(), (F64 * 20)(), 10) == 0)
    check("refuse: zero width",
          _dll.hookip_spark_frame(flat, 720, 180, 0.0, 112.0, 1.0,
                                 ok_buf, ok_buf, 180) == 0)
    check("refuse: NaN scale",
          _dll.hookip_spark_frame(flat, 720, 180, 692.0, 112.0, float("nan"),
                                 ok_buf, ok_buf, 180) == 0)
    check("refuse: infinite height",
          _dll.hookip_spark_frame(flat, 720, 180, 692.0, float("inf"), 1.0,
                                 ok_buf, ok_buf, 180) == 0)
    check("refuse: null out buffer",
          _dll.hookip_spark_frame(flat, 720, 180, 692.0, 112.0, 1.0,
                                 None, ok_buf, 180) == 0)
    # A TARGET ABOVE THE BUFFER LIMIT IS A PASSTHROUGH REQUEST, NOT A SIZE:
    # max_points=1000 on a 720-sample ring means "no decimation" (Python
    # returns all 720 points). The helper cannot write 720 points into 512,
    # so it REFUSES (0) and the caller keeps its Python frame - it must never
    # silently shorten the series to 512 points.
    got_big, _, _ = nat_frame(s, 1000, 692.0, 112.0, 9e6, cap=512)
    check("limit: an over-sized target refuses instead of truncating",
          got_big == 0, got_big)
    # ...and the output is HARD-BOUNDED by HOOKIP_SPARK_MAX_POINTS (512):
    # even a 720-entry buffer is clamped to 512 points, so a 720-point
    # passthrough is refused, never truncated (the caller keeps its Python
    # frame). A ring that fits the limit passes through unchanged.
    got_pass, _, _ = nat_frame(s, 1000, 692.0, 112.0, 9e6, cap=720)
    check("limit: the output cap is bounded by the header constant",
          got_pass == 0, got_pass)
    small = s[:400]
    got_small, cu_small, cd_small = nat_frame(small, 1000, 692.0, 112.0, 9e6,
                                              cap=400)
    check("limit: a ring under the cap passes through unchanged",
          got_small == 400 == len(App._spark_series(small, 1000)),
          (got_small, len(App._spark_series(small, 1000))))

    # A NaN sample cannot poison a coordinate (Tk refuses a NaN line).
    poisoned = [(float("nan"), 1.0)] * 20
    got_nan, cu_nan, cd_nan = nat_frame(poisoned, 180, 692.0, 112.0, 1.0)
    finite = all(v == v and abs(v) != float("inf")
                 for v in cu_nan + cd_nan)
    check("nan: a broken sample set cannot produce a NaN coordinate",
          got_nan > 0 and finite, "")

    # PEAK parity: the export answers the ring's max (within f32 rounding).
    npk = _dll.hookip_spark_peak(flat, len(s))
    ppk = max(max(u, d) for u, d in s)
    check("peak: the native scan matches the Python max",
          abs(float(npk) - ppk) <= max(1.0, ppk * 1e-6), (npk, ppk))
    check("peak: an empty ring answers 0",
          _dll.hookip_spark_peak(flat, 0) == 0.0, "")
    check("peak: a null pointer answers 0",
          _dll.hookip_spark_peak(None, 10) == 0.0, "")

    # THE BRIDGE END TO END: native.spark_frame on the ring returns two
    # coordinate lists the same length the Python frame has.
    fr = native.spark_frame(_ring, 180, 692.0, 112.0, 9e6)
    check("bridge: spark_frame returns two coordinate lists",
          fr is not None and len(fr) == 2
          and len(fr[0]) == len(fr[1]) == 360,
          None if fr is None else (len(fr[0]), len(fr[1])))
    pk = native.spark_peak(_ring)
    _pk_want = max(max(u, d) for u, d in _ring)
    check("bridge: spark_peak returns the ring's scale",
          pk is not None and _pk_want - 1.0 <= pk <= _pk_want + 1.0, pk)

    # A REFUSED ASK MUST NOT RETIRE THE HELPER: the helper answers 0 for a
    # decimation target above HOOKIP_SPARK_MAX_POINTS (a caller mistake),
    # and the old wrapper counted that 0 as "a bad point count" - three such
    # calls retired a healthy DLL for the whole session. The bridge now
    # answers None without a fault and the helper stays available.
    native.reset_refusal()
    _f0 = native.faults()
    _over = [native.spark_frame(_ring, 600, 100.0, 50.0, 12.0)
             for _ in range(4)]
    check("bridge: an over-cap target is refused without retiring the helper",
          _over == [None, None, None, None]
          and native.faults() == _f0 and native.available() is True
          and native.refused_reason() == "",
          f"{_over} faults={native.faults()} "
          f"reason={native.refused_reason()!r}")
    _refused_peak = native.spark_peak([(1.0, 2.0, 3.0), (4.0, 5.0, 6.0)])
    check("bridge: a malformed ring row keeps the Python frame",
          _refused_peak is None, str(_refused_peak))
    native.reset_refusal()

    # ---- THE SPARKLINE RING (native side) ----------------------------------
    # The helper keeps a 720-pair mirror of the stats ring so a frame needs
    # no Python flatten/peak scan. The ring frame must equal the flat frame
    # for the SAME pairs; peak/signature/count must follow the pushes.
    _dll.hookip_spark_push.argtypes = [F32, F32]
    _dll.hookip_spark_push.restype = ctypes.c_int32
    _dll.hookip_spark_clear.argtypes = []
    _dll.hookip_spark_clear.restype = ctypes.c_uint32
    _dll.hookip_spark_ring_info.argtypes = [ctypes.POINTER(U32),
                                            ctypes.POINTER(U32)]
    _dll.hookip_spark_ring_info.restype = ctypes.c_int32
    _dll.hookip_spark_ring_peak.argtypes = []
    _dll.hookip_spark_ring_peak.restype = F32
    _dll.hookip_spark_ring_sig.argtypes = [U32]
    _dll.hookip_spark_ring_sig.restype = ctypes.c_uint64
    _dll.hookip_spark_ring_frame.argtypes = [
        U32, F32, F32, F32, ctypes.POINTER(F64), ctypes.POINTER(F64), U32]
    _dll.hookip_spark_ring_frame.restype = ctypes.c_int32
    _rev0 = int(_dll.hookip_spark_clear())
    _rc = U32(9)
    _rrv = U32(0)
    _info_ok = int(_dll.hookip_spark_ring_info(ctypes.byref(_rc),
                                               ctypes.byref(_rrv)))
    check("ring: a cleared helper ring is empty",
          _info_ok == 1 and _rc.value == 0 and _rrv.value == _rev0
          and _dll.hookip_spark_ring_peak() == 0.0
          and int(_dll.hookip_spark_ring_sig(240)) == 0,
          (_info_ok, _rc.value, _rrv.value, _rev0))
    _empty_u = (F64 * 360)()
    _empty_d = (F64 * 360)()
    check("ring: an empty ring refuses the frame",
          int(_dll.hookip_spark_ring_frame(180, 692.0, 112.0, 1.0, _empty_u,
                                           _empty_d, 180)) == 0, "")
    _counts_ok = True
    _i = 0
    for _i, (_u, _d) in enumerate(_ring):
        if int(_dll.hookip_spark_push(_u, _d)) != _i + 1:
            _counts_ok = False
            break
    check("ring: every push returns the growing count (1..720)",
          _counts_ok, _i)
    _info_ok = int(_dll.hookip_spark_ring_info(ctypes.byref(_rc),
                                               ctypes.byref(_rrv)))
    check("ring: the ring reports 720 samples after 720 pushes",
          _info_ok == 1 and _rc.value == 720 and _rrv.value != _rev0,
          (_info_ok, _rc.value, _rrv.value))
    _rpk = float(_dll.hookip_spark_ring_peak())
    _flat_ring = (F32 * (2 * len(_ring)))()
    for _i, (_u, _d) in enumerate(_ring):
        _flat_ring[2 * _i] = _u
        _flat_ring[2 * _i + 1] = _d
    _fpk = float(_dll.hookip_spark_peak(_flat_ring, len(_ring)))
    check("ring: the ring peak equals the flat peak at 720",
          _rpk == _fpk, (_rpk, _fpk))
    _got_f, _nu, _nd = nat_frame(_ring, 180, 692.0, 112.0, 9e6)
    _ru = (F64 * 360)()
    _rd = (F64 * 360)()
    _got_r = int(_dll.hookip_spark_ring_frame(180, 692.0, 112.0, 9e6, _ru,
                                              _rd, 180))
    check("ring: the ring frame equals the flat frame bit-for-bit",
          _got_r == _got_f and _got_r > 0
          and list(_ru[:2 * _got_r]) == _nu and list(_rd[:2 * _got_r]) == _nd,
          (_got_r, _got_f))
    _sig_a = int(_dll.hookip_spark_ring_sig(240))
    _sig_b = int(_dll.hookip_spark_ring_sig(240))
    _sig_all = int(_dll.hookip_spark_ring_sig(0))
    check("ring: the activity signature is stable and non-zero",
          _sig_a != 0 and _sig_a == _sig_b and _sig_all != 0
          and int(_dll.hookip_spark_ring_sig(1)) != 0,
          (_sig_a, _sig_all))
    # EVICTION: the 721st pair drops the oldest; the frame must match the
    # flat frame over the shifted ring.
    _extra = (7.5e5, 1.25e6)
    _shifted = _ring[1:] + [_extra]
    check("ring: the 721st push keeps the count at 720",
          int(_dll.hookip_spark_push(*_extra)) == 720, "")
    _got_f2, _nu2, _nd2 = nat_frame(_shifted, 180, 692.0, 112.0, 9e6)
    _got_r2 = int(_dll.hookip_spark_ring_frame(180, 692.0, 112.0, 9e6, _ru,
                                               _rd, 180))
    check("ring: eviction draws the same frame as the flat ring",
          _got_r2 == _got_f2 and _got_r2 > 0
          and list(_ru[:2 * _got_r2]) == _nu2
          and list(_rd[:2 * _got_r2]) == _nd2,
          (_got_r2, _got_f2))
    _sig_new = int(_dll.hookip_spark_ring_sig(240))
    check("ring: a new non-zero pair changes the signature",
          _sig_new != 0 and _sig_new != _sig_a, (_sig_a, _sig_new))
    # SANITIZE + FLAT WINDOW: NaN/inf/negative rates become 0 and an
    # all-zero window signs as 0.
    _dll.hookip_spark_clear()
    _dll.hookip_spark_push(float("nan"), -5.0)
    _dll.hookip_spark_push(float("inf"), 0.0)
    check("ring: broken rates become 0 (finite peak and zero signature)",
          float(_dll.hookip_spark_ring_peak()) == 0.0
          and int(_dll.hookip_spark_ring_sig(240)) == 0, "")
    _dll.hookip_spark_clear()
    _dll.hookip_spark_push(0.0, 0.0)
    _dll.hookip_spark_push(0.0, 0.0)
    check("ring: an all-zero ring still yields a flat frame",
          int(_dll.hookip_spark_ring_frame(180, 692.0, 112.0, 1.0, _ru, _rd,
                                           180)) > 0, "")

    # ---- THE RING THROUGH THE BRIDGE ---------------------------------------
    _b_rev = native.spark_clear()
    _b_info = native.spark_ring_info()
    check("bridge: spark_clear and spark_ring_info agree on an empty ring",
          _b_rev is not None and _b_info == (0, _b_rev),
          (_b_rev, _b_info))
    _b_push_ok = True
    _b_ring = _ring[:600]
    for _i, (_u, _d) in enumerate(_b_ring):
        if native.spark_push(_u, _d) != _i + 1:
            _b_push_ok = False
            break
    _b_info = native.spark_ring_info()
    check("bridge: pushing 600 samples reports 600 in the ring",
          _b_push_ok and _b_info is not None and _b_info[0] == 600,
          (_b_push_ok, _b_info))
    _b_peak = native.spark_ring_peak()
    _b_py_peak = max(max(u, d) for u, d in _b_ring)
    check("bridge: spark_ring_peak returns the ring's scale",
          _b_peak is not None
          and abs(_b_peak - _b_py_peak) <= max(1.0, _b_py_peak * 1e-6),
          (_b_peak, _b_py_peak))
    _b_sig = native.spark_ring_sig(240)
    check("bridge: spark_ring_sig returns a non-zero integer key",
          isinstance(_b_sig, int) and _b_sig != 0, _b_sig)
    _b_ring_frame = native.spark_ring_frame(180, 692.0, 112.0, 9e6)
    _b_flat_frame = native.spark_frame(_b_ring, 180, 692.0, 112.0, 9e6)
    check("bridge: spark_ring_frame equals spark_frame for the same ring",
          _b_ring_frame is not None and _b_ring_frame == _b_flat_frame,
          "" if _b_ring_frame is None else
          (len(_b_ring_frame[0]), len(_b_flat_frame[0])
           if _b_flat_frame is not None else None))
    _b_f0 = native.faults()
    _b_over = native.spark_ring_frame(520, 100.0, 50.0, 12.0)
    check("bridge: an over-cap ring target is refused without retiring the "
          "helper",
          _b_over is None and native.faults() == _b_f0
          and native.available() is True and native.refused_reason() == "",
          f"{_b_over} faults={native.faults()} "
          f"reason={native.refused_reason()!r}")
    check("bridge: a ratio-free ring frame still refines the geometry",
          native.spark_ring_frame(180, 0.0, 112.0, 1.0) is None
          and native.spark_ring_frame(180, 692.0, 112.0, float("nan")) is None,
          "")
    native.spark_clear()

    # ---- THE STATS MIRROR SYNC PROOF ---------------------------------------
    # Stats mirrors its samples into the helper ring; spark_state() hands the
    # graph the (count, expected helper revision) pair that proves the two
    # rings hold the same samples.
    import time as _time
    from hookip.proxy import Stats as _RealStats
    _s1 = _RealStats()
    _c, _exp, _lu, _ld = _s1.spark_state()
    check("ring sync: a fresh Stats starts in sync with an empty helper ring",
          _c == 0 and _exp is not None and _lu == 0.0 and _ld == 0.0
          and native.spark_ring_info() == (_c, _exp),
          (_c, _exp, native.spark_ring_info()))
    _s1._t = _time.time() - 1.0
    _s1.up = 500000
    _s1.down = 250000
    _s1.tick()
    _c, _exp, _lu, _ld = _s1.spark_state()
    _ri = native.spark_ring_info()
    _s1_pk = native.spark_ring_peak()
    check("ring sync: a tick pushes the pair and keeps the revision proof",
          _c == 1 and _exp is not None and _lu > 0.0 and _ld > 0.0
          and _ri == (_c, _exp)
          and _s1_pk is not None
          and abs(_s1_pk - max(_lu, _ld))
          <= max(1.0, max(_lu, _ld) * 1e-6),
          (_c, _exp, _ri, _s1_pk))
    _s1.reset()
    _c, _exp, _lu, _ld = _s1.spark_state()
    check("ring sync: reset clears the helper ring and stays in sync",
          _c == 0 and _exp is not None and _lu == 0.0 and _ld == 0.0
          and native.spark_ring_info() == (_c, _exp),
          (_c, _exp, native.spark_ring_info()))
    _s1.samples.append((123.0, 456.0))     # direct mutation, no mirror push
    _c, _exp, _lu, _ld = _s1.spark_state()
    _ri = native.spark_ring_info()
    check("ring sync: a direct Python-ring change breaks the proof",
          _c == 1 and (_ri is None or _ri[0] != _c or _ri[1] != _exp),
          (_c, _exp, _ri))
    _s2 = _RealStats()
    _c, _exp, _lu, _ld = _s2.spark_state()
    check("ring sync: a new Stats clears the shared helper ring",
          _c == 0 and _exp is not None
          and native.spark_ring_info() == (_c, _exp),
          (_c, _exp, native.spark_ring_info()))
    _saved_ref = native._REFUSED
    try:
        native.refuse("ring sync probe")
        _s3 = _RealStats()
        _c3, _exp3, _lu3, _ld3 = _s3.spark_state()
        _s3._t = _time.time() - 1.0
        _s3.up = 1000
        _s3.tick()
        _c4, _exp4, _lu4, _ld4 = _s3.spark_state()
        check("ring sync: a refused helper gives no proof (Python fallback)",
              _exp3 is None and _exp4 is None and _c4 == 1,
              (_c3, _exp3, _c4, _exp4))
    finally:
        native._REFUSED = _saved_ref

# ---- C++ REFERENCE: the same spark contract on HookIPNativeCpp.dll --------
# The shipped helper is Rust; the C++ reference exports the same ABI. Drive
# its sparkline exports directly and prove the frame/peak/ring answers match
# the Python reference (py_frame) too. A missing DLL is a visible SKIP,
# never a silent pass.
_CPP_DLL = os.path.join(ROOT, "native", "build", "HookIPNativeCpp.dll")
_cpp = None
if os.path.isfile(_CPP_DLL):
    try:
        _cpp = ctypes.CDLL(_CPP_DLL)
    except OSError:
        _cpp = None
if _cpp is None:
    print("SKIP native cpp: HookIPNativeCpp.dll is not available - the spark "
          "contract is only checked on the shipped helper", flush=True)
else:
    _CF32 = ctypes.c_float
    _CF64 = ctypes.c_double
    _CU32 = ctypes.c_uint32
    _cpp.hookip_spark_frame.argtypes = [
        ctypes.POINTER(_CF32), _CU32, _CU32, _CF32, _CF32, _CF32,
        ctypes.POINTER(_CF64), ctypes.POINTER(_CF64), _CU32]
    _cpp.hookip_spark_frame.restype = ctypes.c_int
    _cpp.hookip_spark_peak.argtypes = [ctypes.POINTER(_CF32), _CU32]
    _cpp.hookip_spark_peak.restype = _CF32
    _cpp.hookip_spark_push.argtypes = [_CF32, _CF32]
    _cpp.hookip_spark_push.restype = ctypes.c_int32
    _cpp.hookip_spark_clear.argtypes = []
    _cpp.hookip_spark_clear.restype = ctypes.c_uint32
    _cpp.hookip_spark_ring_info.argtypes = [ctypes.POINTER(_CU32),
                                            ctypes.POINTER(_CU32)]
    _cpp.hookip_spark_ring_info.restype = ctypes.c_int32
    _cpp.hookip_spark_ring_peak.argtypes = []
    _cpp.hookip_spark_ring_peak.restype = _CF32
    _cpp.hookip_spark_ring_sig.argtypes = [_CU32]
    _cpp.hookip_spark_ring_sig.restype = ctypes.c_uint64
    _cpp.hookip_spark_ring_frame.argtypes = [
        _CU32, _CF32, _CF32, _CF32, ctypes.POINTER(_CF64), ctypes.POINTER(_CF64), _CU32]
    _cpp.hookip_spark_ring_frame.restype = ctypes.c_int32

    _cpp_frame_fn = _cpp.hookip_spark_frame

    def cpp_frame(samples, max_points, w, h, peak, cap=None):
        n = len(samples)
        flat = (_CF32 * (2 * n))()
        for i, (u, d) in enumerate(samples):
            flat[2 * i] = u
            flat[2 * i + 1] = d
        cap = max_points if cap is None else cap
        ou = (_CF64 * (2 * cap))()
        od = (_CF64 * (2 * cap))()
        got = _cpp_frame_fn(flat, n, max_points, _CF32(w), _CF32(h),
                            _CF32(peak), ou, od, cap)
        if got <= 0:
            return got, [], []
        return got, list(ou[:2 * got]), list(od[:2 * got])

    _crng = __import__("random").Random(2024)
    _cworst = 0.0
    _cbad = 0
    _ccases = 0
    for _count in (2, 10, 180, 720):
        for _mp in (64, 180):
            for _pk in (1.0, 9e6):
                _s = [(_crng.uniform(0, 3e6), _crng.uniform(0, 9e6))
                      for _ in range(_count)]
                _pu, _pd = py_frame(_s, _mp, 692.0, 112.0, _pk)
                _got, _nu, _nd = cpp_frame(_s, _mp, 692.0, 112.0, _pk,
                                           cap=min(_mp, 512))
                _ccases += 1
                if (_got <= 0 or len(_pu) != len(_nu)
                        or len(_pd) != len(_nd)):
                    _cbad += 1
                    continue
                for _a, _b in zip(_pu + _pd, _nu + _nd):
                    _cworst = max(_cworst, abs(_a - _b))
    check("cpp: native and Python frames agree on every case",
          _cbad == 0 and _cworst < 0.05,
          f"bad={_cbad} worst={_cworst:.4f}px cases={_ccases}")

    _cs = [(_crng.uniform(0, 3e6), _crng.uniform(0, 9e6))
           for _ in range(600)]
    _cflat = (_CF32 * (2 * 600))()
    for _i, (_u, _d) in enumerate(_cs):
        _cflat[2 * _i] = _u
        _cflat[2 * _i + 1] = _d
    _cok = (_CF64 * 400)()
    check("cpp: over-cap targets and malformed asks are refused",
          cpp_frame(_cs, 520, 692.0, 112.0, 9e6, cap=512)[0] == 0
          and _cpp.hookip_spark_frame(
              None, 10, 180, 692.0, 112.0, 1.0, _cok, _cok, 180) == 0
          and _cpp.hookip_spark_frame(
              _cflat, 1, 180, 692.0, 112.0, 1.0, _cok, _cok, 180) == 0
          and _cpp.hookip_spark_frame(
              _cflat, 600, 180, 0.0, 112.0, 1.0, _cok, _cok, 180) == 0
          and _cpp.hookip_spark_frame(
              _cflat, 600, 180, 692.0, 112.0, float("nan"),
              _cok, _cok, 180) == 0, "")
    _cpk = float(_cpp.hookip_spark_peak(_cflat, 600))
    _cppk = max(max(u, d) for u, d in _cs)
    check("cpp: the peak scan matches the Python max",
          abs(_cpk - _cppk) <= max(1.0, _cppk * 1e-6)
          and _cpp.hookip_spark_peak(_cflat, 0) == 0.0
          and _cpp.hookip_spark_peak(None, 10) == 0.0, (_cpk, _cppk))

    # THE RING: mirror a known sequence into the C++ ring and compare its
    # frame against the Python frame of the same pairs (and the flat call).
    _cpp.hookip_spark_clear()
    _crc, _crv = _CU32(), _CU32()
    _cr0 = int(_cpp.hookip_spark_ring_info(ctypes.byref(_crc),
                                           ctypes.byref(_crv)))
    _cring = [(_crng.uniform(0, 3e6), _crng.uniform(0, 9e6))
              for _ in range(720)]
    _cpushes_ok = (_cr0 == 1 and _crc.value == 0
                   and _cpp.hookip_spark_ring_peak() == 0.0
                   and int(_cpp.hookip_spark_ring_sig(240)) == 0)
    for _i, (_u, _d) in enumerate(_cring):
        if int(_cpp.hookip_spark_push(_CF32(_u), _CF32(_d))) != _i + 1:
            _cpushes_ok = False
            break
    _cpp.hookip_spark_ring_info(ctypes.byref(_crc), ctypes.byref(_crv))
    _cflat_ring = (_CF32 * (2 * 720))()
    for _i, (_u, _d) in enumerate(_cring):
        _cflat_ring[2 * _i] = _u
        _cflat_ring[2 * _i + 1] = _d
    check("cpp ring: cleared ring is empty and 720 pushes fill it",
          _cpushes_ok and _crc.value == 720 and _crv.value != 0
          and _cpp.hookip_spark_ring_peak()
          == _cpp.hookip_spark_peak(_cflat_ring, 720), "")
    _cu = (_CF64 * 360)()
    _cd = (_CF64 * 360)()
    _cgot = int(_cpp.hookip_spark_ring_frame(
        180, 692.0, 112.0, 9e6, _cu, _cd, 180))
    _cpu, _cpd = py_frame(_cring, 180, 692.0, 112.0, 9e6)
    if _cgot == len(_cpu) // 2 and _cgot > 0:
        _cwd = max([abs(_a - _b) for _a, _b in
                    zip(_cpu, list(_cu[:2 * _cgot]))]
                   + [abs(_a - _b) for _a, _b in
                      zip(_cpd, list(_cd[:2 * _cgot]))])
    else:
        _cwd = 999.0
    check("cpp ring: the ring frame matches the Python frame of the same pairs",
          _cgot == 180 and _cwd < 0.05, f"pts={_cgot} worst={_cwd:.4f}")
    _sig_a = int(_cpp.hookip_spark_ring_sig(240))
    _extra = (7.5e5, 1.25e6)
    _shifted = _cring[1:] + [_extra]
    _got_ev = int(_cpp.hookip_spark_push(*_extra))
    _cgot2 = int(_cpp.hookip_spark_ring_frame(
        180, 692.0, 112.0, 9e6, _cu, _cd, 180))
    _spu, _spd = py_frame(_shifted, 180, 692.0, 112.0, 9e6)
    if _cgot2 == len(_spu) // 2 and _cgot2 > 0:
        _cwd2 = max([abs(_a - _b) for _a, _b in
                     zip(_spu, list(_cu[:2 * _cgot2]))]
                    + [abs(_a - _b) for _a, _b in
                       zip(_spd, list(_cd[:2 * _cgot2]))])
    else:
        _cwd2 = 999.0
    check("cpp ring: eviction keeps 720 and the shifted frame still matches",
          _got_ev == 720 and _cgot2 == 180 and _cwd2 < 0.05
          and int(_cpp.hookip_spark_ring_sig(240)) != _sig_a,
          f"count={_got_ev} pts={_cgot2} worst={_cwd2:.4f}")
    _cpp.hookip_spark_clear()
    _cpp.hookip_spark_push(float("nan"), -5.0)
    _cpp.hookip_spark_push(float("inf"), 0.0)
    check("cpp ring: broken rates become 0 (finite peak, zero signature)",
          float(_cpp.hookip_spark_ring_peak()) == 0.0
          and int(_cpp.hookip_spark_ring_sig(240)) == 0, "")
    _cpp.hookip_spark_clear()

# ---- IN-PLACE REDRAW: one item set, moved per frame -----------------------
# The running graph used to DELETE the whole canvas and recreate its items on
# every frame (measured 2.64 ms vs 0.17 ms when the items are moved with
# coords()). It redraws once per short idle during a resize, so that churn was
# the visible cost of dragging the window edge. The item ids are now kept on
# the app (`_spark_ids`) and only their coordinates / text change; a SHAPE
# change (Start/Stop, waiting, the midline) still rebuilds cleanly.
def _spark_inplace_probe():
    try:
        import tkinter as tk
    except Exception:      # noqa: BLE001
        print("SKIP: tkinter unavailable for the in-place redraw probe",
              flush=True)
        return
    try:
        root = tk.Tk()
        root.deiconify()
        root.geometry("880x760+40+40")
    except Exception:      # noqa: BLE001
        print("SKIP: no display for the in-place redraw probe", flush=True)
        return
    app = App.__new__(App)
    app.root = root
    app.spark = tk.Canvas(root, width=768, height=86)
    app.spark.pack()
    root.update()

    class _Stats:
        def __init__(self):
            self.samples: list = [(1e6, 4e5)] * 600

        def snapshot_samples(self):
            return list(self.samples)

        def totals(self):
            return (0, 0, 0, 0, 0, 0)

    _st = _Stats()
    app.stats = _st                                  # type: ignore[assignment]
    app.running = True
    app._fmt_bytes = lambda n: f"{n:.0f} B"          # type: ignore[method-assign]
    app._flash_stat = lambda k: None                 # type: ignore[method-assign]

    def frame():
        app._last_spark_sig = None                   # type: ignore[attr-defined]
        app._last_spark_geom = None                  # type: ignore[attr-defined]
        app._last_spark_t = 0.0                      # type: ignore[attr-defined]
        App._draw_spark(app)
        return sorted(app.spark.find_all())

    try:
        ids1 = frame()
        check("in-place: the live graph paints the full item set",
              len(ids1) >= 6, len(ids1))
        _st.samples = [(5e5, 2e5)] * 600             # new data, same shape
        ids2 = frame()
        check("in-place: a new frame reuses the SAME canvas items",
              ids1 == ids2, (len(ids1), len(ids2)))
        app.spark.configure(width=900)               # resize, same shape
        root.update()
        ids3 = frame()
        check("in-place: a resize reuses the same items (no delete/recreate)",
              ids1 == ids3, (len(ids1), len(ids3)))
        app.running = False                          # shape change
        ids4 = frame()
        check("in-place: Stop rebuilds cleanly to the stopped note",
              len(ids4) == 1
              and "stopped" in str(app.spark.itemcget(ids4[0], "text")), ids4)
        app.running = True
        ids5 = frame()
        check("in-place: Start rebuilds the live item set",
              len(ids5) >= 6, len(ids5))
        # SOMETHING ELSE CLEARED THE CANVAS: a kept id that no longer exists
        # must heal (rebuild) instead of raising TclError forever.
        app.spark.delete("all")
        ids6 = frame()
        check("in-place: a cleared canvas heals on the next frame",
              len(ids6) >= 6 and ids6 != ids5, (len(ids6), len(ids5)))
        # A REPLACED CANVAS: new item ids restart at 1, so kept ids from the
        # old canvas must not move the new canvas's items.
        app.spark.destroy()
        app.spark = tk.Canvas(root, width=768, height=86)
        app.spark.pack()
        root.update()
        ids7 = frame()
        check("in-place: a replaced canvas rebuilds its own items",
              len(ids7) >= 6 and ids7 != ids6, (len(ids7), len(ids6)))
    finally:
        try:
            root.destroy()
        except Exception:      # noqa: BLE001
            pass


_spark_inplace_probe()


def _spark_ring_probe():
    """The running graph draws from the helper's ring WITHOUT copying the
    Python stats ring, and falls back cleanly when the mirror is out of sync."""
    if not (native._dll is not None and not native._REFUSED):
        print("SKIP: helper unavailable for the ring fast-path probe",
              flush=True)
        return
    try:
        import tkinter as tk
    except Exception:      # noqa: BLE001
        print("SKIP: tkinter unavailable for the ring probe", flush=True)
        return
    try:
        root = tk.Tk()
        root.deiconify()
        root.geometry("880x760+40+40")
    except Exception:      # noqa: BLE001
        print("SKIP: no display for the ring fast-path probe", flush=True)
        return
    import time as _time
    from hookip.proxy import Stats as _RealStats
    try:
        app = App.__new__(App)
        app.root = root
        app.spark = tk.Canvas(root, width=768, height=86)
        app.spark.pack()
        root.update()
        st = _RealStats()
        for i in range(600):
            st.up += 100000 + (i % 37) * 1000
            st.down += 250000 + (i % 53) * 2000
            st.tick()
        app.stats = st                                  # type: ignore[assignment]
        app.running = True
        app._fmt_bytes = lambda n: f"{n:.0f} B"         # type: ignore[method-assign]
        app._spark_peak = 0.0
        app._spark_prev_t = None                        # type: ignore[attr-defined]

        def frame():
            app._last_spark_sig = None                  # type: ignore[attr-defined]
            app._last_spark_geom = None                 # type: ignore[attr-defined]
            app._last_spark_t = 0.0                     # type: ignore[attr-defined]
            App._draw_spark(app)
            return sorted(app.spark.find_all())

        # PROVE THE RING PATH NEEDS NO PYTHON COPY: snapshot_samples raises
        # while the mirror is proven in sync.
        real_snap = st.snapshot_samples

        def _boom():
            raise AssertionError("ring fast path copied the Python ring")

        st.snapshot_samples = _boom                     # type: ignore[method-assign]
        try:
            ids = frame()
            check("ring probe: the graph paints from the helper ring alone",
                  len(ids) >= 6, len(ids))
            txts = [str(app.spark.itemcget(i, "text"))
                    for i in ids if app.spark.type(i) == "text"]
            check("ring probe: the readout still shows the newest sample",
                  any("3 min" in t for t in txts)
                  and any("now " in t for t in txts), txts)
            # AN OUT-OF-SYNC MIRROR (a push that Stats did not make) must
            # fall back to the Python ring, not paint the helper's stale copy.
            native.spark_push(9e9, 9e9)
            app._last_spark_sig = None                  # type: ignore[attr-defined]
            app._last_spark_geom = None                 # type: ignore[attr-defined]
            app._last_spark_t = 0.0                     # type: ignore[attr-defined]
            fell_back = False
            try:
                App._draw_spark(app)
            except AssertionError:
                fell_back = True
            check("ring probe: an out-of-sync mirror falls back to the Python "
                  "ring", fell_back, "")
            st.snapshot_samples = real_snap             # type: ignore[method-assign]
            ids2 = frame()
            check("ring probe: the fallback frame still paints the graph",
                  len(ids2) >= 6, len(ids2))
        finally:
            st.snapshot_samples = real_snap             # type: ignore[method-assign]
            native.spark_clear()
    finally:
        try:
            root.destroy()
        except Exception:      # noqa: BLE001
            pass


_spark_ring_probe()

print(f"\nSummary: {checks - failures}/{checks} passed")
sys.exit(1 if failures else 0)
