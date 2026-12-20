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
    check("bridge: spark_peak returns the ring's scale",
          pk is not None and pk >= max(max(u, d) for u, d in _ring) - 1.0, pk)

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

print(f"\nSummary: {checks - failures}/{checks} passed")
sys.exit(1 if failures else 0)
