//! Throughput-graph redraw helper: decimate, peak, and canvas coordinates.
//!
//! PRE-REDRAW / REDRAW for the sparkline. The dashboard graph redraws up to
//! ~14 times a second while bytes move, and every frame used to run FOUR
//! Python passes over the 720-sample ring before Tk saw a single point:
//!
//!   * `_spark_series` decimated 720 -> 180 (measured 115 us),
//!   * `_spark_peak_for` scanned the ring for the scale (44 us),
//!   * two point lists mapped values to canvas y (45 us),
//!
//! That is ~205 us of the frame on the Tk thread before any drawing - more
//! than the `create_line` calls themselves (measured ~100 us a line), and
//! paid on the thread that owns every other widget.
//!
//! THE SAME ARITHMETIC, IN ONE CALL. `hookip_spark_frame` runs those three
//! passes over the ring and writes the two Tk coordinate lists straight
//! into caller buffers, so a frame becomes one FFI call plus a
//! `list(array('d'))` decode (measured ~5 us for 360 doubles). The Python
//! fallback (the `drawn = App._spark_series(...)` branch inside
//! `App._draw_spark`) is the SAME loop and is what
//! `tests/test_native_spark.py` compares against, value for value - a
//! mismatch would be a visibly different curve.
//!
//! WHY `f64` FOR THE COORDINATES, `f32` FOR THE SAMPLES: Tk takes Python
//! floats, so the output is written as `f64` to avoid a cast per point on
//! the Python side; the ring itself is kept by `stats` as Python floats and
//! is handed over as `f32` (the values are byte rates up to a few GB/s, and
//! 24 bits of mantissa is far more than a 700-pixel axis can show). The
//! peak is computed in `f32` as well, from the same `f32` samples, so the
//! scale and the coordinates cannot disagree by a rounding step.
//!
//! REFUSALS ARE ALWAYS 0: a null pointer, an empty ring, a zero width/height
//! or a capacity too small for the decimated series - the caller then keeps
//! its Python frame. Nothing here allocates and nothing here panics.

/// The most points a frame can carry into the canvas. The Python ring is
/// 720 samples and the canvas is decimated to 180, so this is generous;
/// it exists so a caller cannot hand us a capacity that overflows an `i32`
/// return or a huge slice.
pub const SPARK_MAX_POINTS: u32 = 512;

/// The interaction period between the axis and the plot box, in pixels,
/// mirroring `_draw_spark`'s `h - 4 - (v / peak) * (h - 10)`.
const Y_BOTTOM_PAD: f64 = 4.0;
const Y_TOP_SPAN: f64 = 10.0;
const X_LEFT: f64 = 4.0;
/// The lowest y a point may be drawn at (`max(2, y)` in the Python path).
const Y_MIN: f64 = 2.0;

/// Compute the decimated series and both Tk coordinate lists in one call.
///
/// `samples` points to `count` interleaved `(up, down)` pairs of `f32`
/// (that is `2 * count` floats, the layout `stats.snapshot_samples()`
/// already has). `max_points` is the decimation target, and it is ALSO the
/// passthrough threshold: when `count <= max_points` the ring is returned
/// unchanged, exactly like the Python `_spark_series`. The OUTPUT is
/// bounded by `min(out_cap, SPARK_MAX_POINTS)`; a series that does not fit
/// (for example a 720-point passthrough into a 512-point cap) is REFUSED
/// (0) so the caller keeps its Python frame - never a silently shortened
/// curve. `w`/`h` are the plot box in pixels as the Python path computes
/// them (`winfo_width() - 8`, `winfo_height() - 8`). `peak` is the scale
/// (the caller's hysteresis value, `>= 1.0`).
///
/// Writes `2 * n` `f64` values to `out_u` and the same to `out_d` (the flat
/// `x, y, x, y, ...` list `create_line` takes), where `n` is the number of
/// decimated points. `out_cap` is the capacity of EACH output buffer in
/// POINTS (so each holds `2 * out_cap` doubles).
///
/// Returns `n` (>= 1) on success, or 0 when refused. A caller that gets 0
/// keeps its Python path.
///
/// # Safety
/// `samples` must point to at least `2 * count` readable `f32`s;
/// `out_u` and `out_d` must each point to at least `2 * out_cap` writable
/// `f64`s. All three are checked for null before any read or write.
#[no_mangle]
pub unsafe extern "C" fn hookip_spark_frame(
    samples: *const f32,
    count: u32,
    max_points: u32,
    w: f32,
    h: f32,
    peak: f32,
    out_u: *mut f64,
    out_d: *mut f64,
    out_cap: u32,
) -> i32 {
    if samples.is_null() || out_u.is_null() || out_d.is_null() {
        return 0;
    }
    if count < 2 || out_cap == 0 || max_points == 0 {
        return 0;
    }
    if !(w.is_finite() && h.is_finite() && peak.is_finite()) || w <= 0.0 || h <= 0.0 || peak <= 0.0
    {
        return 0;
    }
    // THE PASSTHROUGH DECISION USES THE RAW `max_points`, EXACTLY AS THE
    // PYTHON `_spark_series` DOES (`if n <= max_points: return data`).
    // Comparing against the CLAMPED target made (count 600, max_points
    // 1000) decimate to 512 here while Python returned all 600 points - a
    // different number of vertices, i.e. a different curve. SPARK_MAX_POINTS
    // bounds the OUTPUT CAPACITY only: when the unchanged ring is larger
    // than the buffers, the call is refused (0) and the caller keeps its
    // Python frame - never a silently short series.
    let cap = if out_cap > SPARK_MAX_POINTS {
        SPARK_MAX_POINTS
    } else {
        out_cap
    };
    let pass_through = (count as usize) <= max_points as usize;
    // A DECIMATION TARGET ABOVE THE CAP IS REFUSED, NOT CLAMPED: Python would
    // return `max_points` points (520 for a 600-sample ring), which the helper
    // cannot write (<= 512) and MUST NOT silently shorten. Clamping the
    // output length to 512 while the buckets still divided by the raw 520
    // produced 512 points of a 520-bucket ring - 511 of 512 disagreed with the
    // Python frame. Refusing keeps the caller on its Python frame, which is
    // exact and is the contract the header promises for every mis-sized ask.
    if !pass_through && max_points > SPARK_MAX_POINTS {
        return 0;
    }
    let n = if pass_through {
        count as usize
    } else {
        max_points as usize
    };
    if n > cap as usize {
        return 0; // the caller's buffers cannot hold the series
    }
    let src = std::slice::from_raw_parts(samples, (count as usize) * 2);
    let out_u_slice = std::slice::from_raw_parts_mut(out_u, (cap as usize) * 2);
    let out_d_slice = std::slice::from_raw_parts_mut(out_d, (cap as usize) * 2);

    // --- PRE-REDRAW: decimate (peak-preserving, same buckets as Python) ---
    // When the ring already fits the target the Python path returns the
    // ring unchanged; here the same series is produced in place below.
    // Python: bucket = n / max_points, lo = int(i * bucket),
    // hi = max(lo + 1, int((i + 1) * bucket)).
    //
    // `n == max_points` here in every accepted decimation (the over-cap case
    // was refused above), so the divisor is the same on both sides.
    let bucket = (count as f64) / (n as f64);
    // LOOP INVARIANTS, COMPUTED ONCE: the x step, the scale, the plot box
    // and the y span are the same for every point of the frame. The old
    // loop recomputed `w / (n - 1).max(1)` (a division) and both casts on
    // every iteration, inside the per-point branch.
    let step = (w as f64) / (((n as f64) - 1.0).max(1.0));
    let pk = peak as f64;
    let hh = h as f64;
    let y_span = hh - Y_TOP_SPAN;
    let base_y = hh - Y_BOTTOM_PAD;
    let mut n_out = 0usize;
    let mut i = 0usize;
    while i < n {
        let (lo, hi) = if pass_through {
            // PASSTHROUGH FAST PATH: one sample per output point, no bucket
            // arithmetic. `n == count`, so `i` is the sample index.
            (i, i + 1)
        } else {
            let lo = ((i as f64) * bucket) as usize;
            let hi_raw = (((i + 1) as f64) * bucket) as usize;
            let hi = if hi_raw <= lo { lo + 1 } else { hi_raw };
            (lo.min(count as usize), hi.min(count as usize))
        };
        // A one-sample bucket (passthrough, or a decimation step that lands
        // on one sample) needs no max loop at all - the bucket IS the point.
        // An EMPTY bucket (hi <= lo, impossible for the accepted clamps but
        // kept explicit) is skipped, exactly as the old `any` flag did.
        if hi <= lo {
            i += 1;
            continue;
        }
        let (u, d) = if hi == lo + 1 {
            let (su, sd) = (src[lo * 2], src[lo * 2 + 1]);
            (
                if su.is_finite() { su } else { 0.0 },
                if sd.is_finite() { sd } else { 0.0 },
            )
        } else {
            let mut mu = f32::NEG_INFINITY;
            let mut md = f32::NEG_INFINITY;
            for k in lo..hi {
                let su = src[k * 2];
                let sd = src[k * 2 + 1];
                if su.is_finite() && su > mu {
                    mu = su;
                }
                if sd.is_finite() && sd > md {
                    md = sd;
                }
            }
            (
                if mu.is_finite() { mu } else { 0.0 },
                if md.is_finite() { md } else { 0.0 },
            )
        };
        // --- REDRAW: map to canvas coordinates, exactly as the Python
        // `line()` closure does.
        let x = X_LEFT + (n_out as f64) * step;
        let yu = base_y - (u as f64 / pk) * y_span;
        let yd = base_y - (d as f64 / pk) * y_span;
        out_u_slice[n_out * 2] = x;
        out_u_slice[n_out * 2 + 1] = if yu > Y_MIN { yu } else { Y_MIN };
        out_d_slice[n_out * 2] = x;
        out_d_slice[n_out * 2 + 1] = if yd > Y_MIN { yd } else { Y_MIN };
        n_out += 1;
        i += 1;
    }
    if n_out == 0 {
        return 0;
    }
    // SAFETY: the slices above are in bounds and n_out <= cap <= SPARK_MAX_POINTS.
    n_out as i32
}

/// The scale the graph should use for this ring: `max(up, down)` over every
/// sample (`_spark_peak_for`'s `cur`). Returns 0 for an empty ring, and the
/// value is always finite (`>= 0`).
///
/// # Safety
/// `samples` must point to `2 * count` readable `f32`s, or be null with
/// `count == 0` (the empty case).
#[no_mangle]
pub unsafe extern "C" fn hookip_spark_peak(samples: *const f32, count: u32) -> f32 {
    if samples.is_null() || count == 0 {
        return 0.0;
    }
    let src = std::slice::from_raw_parts(samples, (count as usize) * 2);
    let mut m = 0.0f32;
    for k in 0..(count as usize) {
        let u = src[k * 2];
        let d = src[k * 2 + 1];
        if u.is_finite() && u > m {
            m = u;
        }
        if d.is_finite() && d > m {
            m = d;
        }
    }
    m
}

// --- THE SPARKLINE RING: the 720-sample mirror kept in the helper ----------
// See hookip_native.h for the contract. The flat entry point above still
// costs the UI thread a Python pass over the 720 (up, down) pairs before the
// call (flatten ~35 us + peak scan ~38 us + activity signature ~12 us). The
// ring keeps the SAME 720 pairs here - pushed by the 4 Hz stats ticker - so a
// frame needs no Python flatten and no Python scan at all.
//
// THREAD SAFETY: push runs on the proxy stats thread, the frame readings on
// the Tk thread. One std::sync::Mutex guards the ring; the frame copies the
// pairs out under the lock and computes outside it, so a push never waits for
// a decode. A poisoned lock is recovered (into_inner): spark math cannot
// leave partial state that matters.
use std::sync::{Mutex, MutexGuard};

/// Capacity of the native ring: the same 720 samples as Stats.samples
/// (3 minutes at the 4 Hz ticker rate).
pub const SPARK_RING: usize = 720;

/// 64-bit FNV-1a constants for the activity signature.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

struct SparkRingState {
    data: [f32; SPARK_RING * 2],
    len: usize,
    rev: u32,
}

static SPARK_STATE: Mutex<SparkRingState> = Mutex::new(SparkRingState {
    data: [0.0; SPARK_RING * 2],
    len: 0,
    rev: 0,
});

fn ring_lock() -> MutexGuard<'static, SparkRingState> {
    SPARK_STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Keep only finite, non-negative rates: the ring must never hold a NaN/inf
/// that would poison the scale or a Tk coordinate.
fn clean_rate(v: f32) -> f32 {
    if v.is_finite() && v > 0.0 {
        v
    } else {
        0.0
    }
}

/// Snapshot of the ring for the non-destructive self-test.
pub struct SparkSnapshot {
    data: [f32; SPARK_RING * 2],
    len: usize,
    rev: u32,
}

pub fn snapshot() -> SparkSnapshot {
    let g = ring_lock();
    SparkSnapshot {
        data: g.data,
        len: g.len,
        rev: g.rev,
    }
}

pub fn restore(s: SparkSnapshot) {
    let mut g = ring_lock();
    g.data = s.data;
    g.len = s.len;
    g.rev = s.rev;
}

/// Append one (up, down) sample. Non-finite or negative values are stored as
/// 0. Returns the new count (1..720). Evicts the oldest pair when full.
#[no_mangle]
pub extern "C" fn hookip_spark_push(up: f32, down: f32) -> i32 {
    let u = clean_rate(up);
    let d = clean_rate(down);
    let mut g = ring_lock();
    if g.len >= SPARK_RING {
        g.data.copy_within(2..SPARK_RING * 2, 0);
        g.len = SPARK_RING - 1;
    }
    let at = g.len;
    g.data[at * 2] = u;
    g.data[at * 2 + 1] = d;
    g.len = at + 1;
    g.rev = g.rev.wrapping_add(1);
    g.len as i32
}

/// Empty the ring and return the NEW revision (the sync token Python stores).
#[no_mangle]
pub extern "C" fn hookip_spark_clear() -> u32 {
    let mut g = ring_lock();
    g.len = 0;
    g.rev = g.rev.wrapping_add(1);
    g.rev
}

/// Current ring count and revision. Returns 1, or 0 for a null out pointer.
///
/// # Safety
/// `out_count` and `out_rev` must be writable `u32`s (checked for null).
#[no_mangle]
pub unsafe extern "C" fn hookip_spark_ring_info(out_count: *mut u32, out_rev: *mut u32) -> i32 {
    if out_count.is_null() || out_rev.is_null() {
        return 0;
    }
    let g = ring_lock();
    unsafe {
        *out_count = g.len as u32;
        *out_rev = g.rev;
    }
    1
}

/// max(up, down) over the ring, 0 when empty.
#[no_mangle]
pub extern "C" fn hookip_spark_ring_peak() -> f32 {
    let g = ring_lock();
    let mut m = 0.0f32;
    for k in 0..g.len {
        let u = g.data[k * 2];
        let d = g.data[k * 2 + 1];
        if u.is_finite() && u > m {
            m = u;
        }
        if d.is_finite() && d > m {
            m = d;
        }
    }
    m
}

/// FNV-1a 64 signature over the float bits of the NON-ZERO pairs among the
/// last `window` samples (0 = the whole ring), in order. 0 when that window
/// holds no activity (a flat tail keeps the same key every frame).
#[no_mangle]
pub extern "C" fn hookip_spark_ring_sig(window: u32) -> u64 {
    let g = ring_lock();
    let n = g.len;
    if n == 0 {
        return 0;
    }
    let win = if window == 0 || window as usize >= n {
        n
    } else {
        window as usize
    };
    let start = n - win;
    let mut h: u64 = FNV_OFFSET;
    let mut any = false;
    for k in start..n {
        let u = g.data[k * 2];
        let d = g.data[k * 2 + 1];
        if u == 0.0 && d == 0.0 {
            continue;
        }
        any = true;
        h ^= u.to_bits() as u64;
        h = h.wrapping_mul(FNV_PRIME);
        h ^= d.to_bits() as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    if !any {
        0
    } else if h == 0 {
        1
    } else {
        h
    }
}

/// The frame from the native ring: identical contract and arithmetic as
/// `hookip_spark_frame` (this calls it on a copy of the ring), reading the
/// count from the ring instead of from the caller. Returns the point count
/// (>= 1) or 0 when refused (count < 2, bad geometry, capacity too small).
///
/// # Safety
/// `out_u` and `out_d` must each point to `2 * out_points` writable `f64`s.
#[no_mangle]
pub unsafe extern "C" fn hookip_spark_ring_frame(
    max_points: u32,
    w: f32,
    h: f32,
    peak: f32,
    out_u: *mut f64,
    out_d: *mut f64,
    out_cap: u32,
) -> i32 {
    let mut local = [0.0f32; SPARK_RING * 2];
    let count = {
        let g = ring_lock();
        if out_u.is_null() || out_d.is_null() || g.len < 2 {
            return 0;
        }
        local[..g.len * 2].copy_from_slice(&g.data[..g.len * 2]);
        g.len
    };
    unsafe {
        hookip_spark_frame(
            local.as_ptr(),
            count as u32,
            max_points,
            w,
            h,
            peak,
            out_u,
            out_d,
            out_cap,
        )
    }
}
