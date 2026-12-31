#pragma once
#include <cstdint>
#include <cstddef>
#if defined(_WIN32)
#define HOOKIP_API extern "C" __declspec(dllexport)
#else
#define HOOKIP_API extern "C" __attribute__((visibility("default")))
#endif
struct HookipHelloInfo {
    uint32_t total;
    uint32_t sni_start;
    uint32_t sni_end;
    int32_t has_sni;
};
static_assert(sizeof(HookipHelloInfo) == 16,
              "HookipHelloInfo must match native.py _Info");
static_assert(offsetof(HookipHelloInfo, total) == 0, "ABI total offset");
static_assert(offsetof(HookipHelloInfo, sni_start) == 4, "ABI sni_start offset");
static_assert(offsetof(HookipHelloInfo, sni_end) == 8, "ABI sni_end offset");
static_assert(offsetof(HookipHelloInfo, has_sni) == 12, "ABI has_sni offset");
HOOKIP_API uint32_t hookip_native_abi(void);

// WHICH IMPLEMENTATION THIS DLL IS. Two builds satisfy the same ABI - the
// original C++ helper and the Rust port - and the Python bridge has no way
// to tell them apart: the export table, the import table and the ABI
// version are identical. This returns the implementation id:
//   0 = unknown / an older build that predates this export
//   1 = the C++ implementation (native/hookip_native.cpp)
//   2 = the Rust implementation (native/hookip_native/src/lib.rs)
// Callers treat an absent symbol (GetProcAddress == NULL) as 0, so an older
// helper keeps working unchanged. The value is a REPORTING fact only: every
// other entry point behaves the same on both sides.
#define HOOKIP_IMPL_UNKNOWN 0
#define HOOKIP_IMPL_CPP 1
#define HOOKIP_IMPL_RUST 2
HOOKIP_API int hookip_native_impl(void);

HOOKIP_API int hookip_parse_client_hello(
    const unsigned char* data, uint32_t len, int allow_partial,
    HookipHelloInfo* out);

// Deterministic "chunk" strategy planner. Writes absolute byte offsets and
// lengths; returns the number of chunks, or 0 when the native plan cannot be
// used (caller must fall back to Python). Never emits a segment that carries
// the whole SNI hostname.
HOOKIP_API int hookip_fragment_chunk(
    const unsigned char* data, uint32_t len, uint32_t chunk_size,
    uint32_t* offsets, uint32_t* lengths, uint32_t capacity);

// Normalized spring/ease curve, 0 at t=0 and 1 at t=1. Used by the GUI
// launch animation so its motion stays time-based instead of stretching
// under a slow paint. Python has an identical fallback formula.
//
// OUT-OF-RANGE AND NaN INPUTS CLAMP: t <= 0 gives 0, t >= 1 gives 1, and a
// NaN gives 0 (never NaN). The NaN clamp is not incidental - every
// comparison with NaN is false, so an `if (t <= 0.0)` guard on its own lets
// a NaN through the formula and returns NaN, which feeds a colour byte.
HOOKIP_API double hookip_spring01(double t);

// ADAPTIVE TUNING SEAM (no OS calls in C++): the app measures its own
// CPU/RAM share and mirrors the verdict here, so the native helper and the
// Python UI agree on what "loaded" means. level: 0 cold, 1 warm, 2 hot.
// Returns the level that was stored.
HOOKIP_API int hookip_set_load(int level);
HOOKIP_API int hookip_load_level(void);

// THE MACHINE'S HARDWARE TIER, mirrored once at startup from the perf
// profile (0 weak, 1 mid, 2 strong), and read back by nothing that needs to
// re-derive it. This is NOT the runtime LOAD level above: the two are
// opposite ideas (a hot load means the machine has no room; a strong tier
// means it has room to spare), which is why they are two separate atomics
// and two separate pairs of exports.
//
// WHAT IT CHANGES (all of it measured, none of it guesses):
//   * hookip_shade_steps_tier(-1, base) answers the step count this machine's
//     tier affords WITHOUT the caller passing the tier;
//   * hookip_plan_strategy() widens the piece bound on a WEAK tier: the
//     scatter strategies (smart / random) draw from 1..n normally, but a
//     machine that cannot afford hundreds of 1-2 byte writes gets a floor so
//     the same plan is produced with fewer sockets writes. A strong tier
//     never overrides the user's configured chunk size;
//   * hookip_plan_load() (cost-first) uses the tier to decide HOW coarse to
//     go: weak = 2048, mid = 1400, strong = 1400 (the measured default).
//
// tier: 0 weak, 1 mid, 2 strong. Out-of-range clamps. Returns the stored
// tier. An older helper that predates these exports has neither symbol; the
// bridge treats that as "unknown" (0) and leaves every caller on its own
// default, exactly as hookip_native_impl() does.
#define HOOKIP_TIER_LOW 0
#define HOOKIP_TIER_MID 1
#define HOOKIP_TIER_HIGH 2
HOOKIP_API int hookip_set_tier(int tier);
HOOKIP_API int hookip_tier(void);

// --- GIL-free hot path (Python bridge only) --------------------------------
// When Python has handed us a pre-rendered plan (see native.py), the
// per-connection work is pure memory copying: no parsing, no RNG. These
// stay in C++ so a script can drive them without the interpreter lock.
//
// Copy `count` DISJOINT chunks of one immutable buffer into `out` (cap
// bytes total) and report where each landed. Returns the bytes copied
// (0 on any overlap/overflow = caller must fall back to Python).
HOOKIP_API uint32_t hookip_split_copy(const unsigned char* data, uint32_t len,
                                      const uint32_t* offsets,
                                      const uint32_t* lengths, uint32_t count,
                                      unsigned char* out, uint32_t cap,
                                      uint32_t* out_offsets,
                                      uint32_t* out_lengths);

// Under load the planner OPTIMIZES FOR COST: the record rides in coarse
// ~1400-byte pieces, and the hostname itself is cut at a random point so
// it still never sits in one piece (the whole point of the proxy). It is
// NOT "the whole record in one send": that wording described an older
// implementation whose single piece carried the complete SNI, i.e. the
// bypass switched off exactly while the machine was busy. Zero when there
// is nothing to plan (caller keeps its own strategy), exactly like
// hookip_fragment_chunk.
HOOKIP_API int hookip_plan_load(const unsigned char* data, uint32_t len,
                                 uint32_t chunk_size, uint32_t* offsets,
                                 uint32_t* lengths, uint32_t capacity);
// One combined plan: parse the ClientHello AND plan the fragment offsets in
// a single boundary crossing. Same total/SNI contract as
// hookip_parse_client_hello (returns 1 and fills `out`), plus the chunk
// count and offsets/lengths when `capacity` allows. A count of 0 with a
// valid `out` means "parsed, but no plan" - the caller then parses only.
HOOKIP_API int hookip_plan(uint32_t strategy,     // 0 = smart (GCM + one
                                                  // hostname-free chunk),
                                                  // 1 = deterministic chunks
                            const unsigned char* data, uint32_t len,
                            int allow_partial, uint32_t chunk_size,
                            HookipHelloInfo* out, uint32_t* offsets,
                            uint32_t* lengths, uint32_t capacity);

// ONE planner for EVERY strategy the Python side offers, in ONE boundary
// crossing: parse + split for smart(0), chunk(1), random(2), coarse(3).
// The separate per-strategy entry points above only ever served smart and
// chunk, so 'random' (the slowest: ~70 randint calls per connection) and
// 'coarse' planned entirely in Python even with a healthy DLL. Chunk sizes
// are drawn from the same distribution as Python's (uniform 1..n inside the
// hostname, never the whole hostname, 1..n through it for 'random'), so a
// plan produced here is interchangeable with the Python one. Returns
// 1 + number of pieces, or 0 when the record cannot be planned (the caller
// then plans in Python). Same parsing/validation contract as hookip_plan.
HOOKIP_API int hookip_plan_strategy(uint32_t strategy,
                                    const unsigned char* data, uint32_t len,
                                    int allow_partial, uint32_t chunk_size,
                                    HookipHelloInfo* out, uint32_t* offsets,
                                    uint32_t* lengths, uint32_t capacity);

// In-binary verification: 0 = the helper really works. Called by
// native.selfcheck() at startup and again from Diagnostics while the app
// is live, so it must be NON-DESTRUCTIVE: it preserves the caller's tier,
// warm shade ring, and any live resize subclass or gesture in flight.
HOOKIP_API int hookip_selftest(void);

// --- FRAME SHADER: pre-redraw (shades) and redraw (shade per frame) -------
// A launch/pre-paint animation writes ONE colour per card per timer step in
// Python: 6 steps x up to 7 cards = 42 `configure()` calls, each one a
// boundary crossing from a Tk callback. Every shade can be computed HERE
// instead, in ONE call per card, before the first timer runs - so the
// animation's per-step work is a lookup, never arithmetic.
//
// The curve is a MATERIAL EASE-OUT (1 - (1-t)^3), applied PER CHANNEL with
// round-half-up on each 0..255 component, so the native table and the Python
// fallback table are byte-identical - a mismatch would show as a visible
// step in the fade. It is deliberately NOT hookip_spring01: the spring is
// time-based and sits at ~99% by the third of six evenly spaced steps, so
// half the table repeated one shade (see the measurement in the .cpp).
//
// `from`/`to` are 0xRRGGBB integers (no strings cross the boundary).
// `steps` is clamped to 2..HOOKIP_SHADE_MAX_STEPS. Returns the number of
// shades written (== steps) on success, 0 on any bad argument or when
// `out`/`out_rgb` is null - the caller then keeps its Python path.
#define HOOKIP_SHADE_MAX_STEPS 64
HOOKIP_API int hookip_shades_fill(uint32_t from_rgb, uint32_t to_rgb,
                                  uint32_t steps, uint32_t* out_rgb);

// REDRAW: the shade for ONE frame, computed without a table (one call per
// frame, for a curve that is not a fixed-step table).
HOOKIP_API uint32_t hookip_shade_at(uint32_t from_rgb, uint32_t to_rgb,
                                    double t);

// PACKING: write a table of N shades straight into a caller buffer as
// 3 bytes per entry (R, G, B) - the layout the Tk side hands to
// PhotoImage.put()/a canvas fill list, so no per-entry ctypes object is
// built on the UI thread.
HOOKIP_API int hookip_shades_pack(uint32_t from_rgb, uint32_t to_rgb,
                                  uint32_t steps, unsigned char* out_rgb3,
                                  uint32_t cap);

// --- THE LAUNCH GRADIENT: ONE table per window open -----------------------
// The launch bloom paints ONE gradient: the card background from #141a27
// to #1b2130. The app builds that table with a single hookip_shades_fill
// call (measured ~1.6-4.9 us through the wrapper) - one crossing per
// window open, not per frame. A gradient that used to be recomputed inside
// the fade's first timer is now built before the window paints anything
// (App._warm_shader, right after the native self-check).
//
// THE GRAPH DOES NOT DRAW A GRADIENT. Its baseline is the plain colour
// #1f2633 it always had; an earlier revision replaced it with a 3-shade
// band and silently changed the picture, so the band table and its cache
// were removed. The exports below stay as a per-frame API for any future
// gradient, exercised by tests/test_native_shader.py and the C++ suite, but
// the app has no per-frame gradient to read through them.
//
// hookip_shade_warm() builds and KEEPS one gradient table (bounded ring,
// 8 slots - a handful of gradients, never a growing cache). An entry is
// keyed by (from, to, steps) and holds the word table (0xRRGGBB per step),
// so a frame is an ARRAY READ, not a computation. A pixel consumer that
// wants bytes calls hookip_shades_pack; the warm ring does not keep a
// second copy (it was written on every warm and never read).
//
// hookip_shade_lookup() is the per-frame REDRAW on that warm table:
//   step_mode = 0 -> index the table at `index` (0..steps-1, clamped)
//   step_mode = 1 -> `index` is a 0..65535 fraction, interpolated AT the
//                    raw t (no rounding to a step: a filling curve wants
//                    any height), which is the same curve the table was
//                    built from.
// It returns HOOKIP_SHADE_LOOKUP_COLD (0xFFFFFFFF) when the slot is cold
// or the key is unknown; the caller then fills it with hookip_shades_fill
// or falls back to Python.
//
// hookip_shade_steps_tier(): the resolution a machine's CPU/RAM HARDWARE
// TIER can afford. `level` is 0 = weak, 1 = mid, 2 = strong (the perf
// profile's low/mid/high) - NOT the runtime LOAD level hookip_set_load
// mirrors (0 idle, 1 busy, 2 struggling). The two are OPPOSITE ideas that
// happen to share the numbers 0..2: a "hot" load means the machine has no
// room to spare, so the planner takes cheaper paths; a "strong" tier means
// the machine has room. They are separate functions and separate arguments
// for that reason - do not feed one into the other.
//
// THE LADDER IS MEASURED, NOT GUESSED. On the launch gradient the
// efficiency of a table (distinct colours per repaint paid) PEAKS at the
// design size and falls as steps are added:
//
//   steps  distinct  wasted repaints  efficiency
//     3        3            0            100%
//     6        5            1            83%   <- the design size
//     8        6            2            75%
//    11        8            3            73%
//
// So: WEAK -> 3 steps (3 distinct, no waste, the least Tk work); MID and
// STRONG -> the design size (6 steps). A strong machine is NOT handed a
// finer table - past 6 steps every extra step is a repaint per card that
// shows one colour level or none. Never exceeds HOOKIP_SHADE_MAX_STEPS and
// never returns < 2.
#define HOOKIP_SHADE_SLOTS 8
#define HOOKIP_SHADE_LOOKUP_COLD 0xFFFFFFFFu
HOOKIP_API int hookip_shade_warm(uint32_t from_rgb, uint32_t to_rgb,
                                 uint32_t steps);
HOOKIP_API uint32_t hookip_shade_lookup(uint32_t from_rgb, uint32_t to_rgb,
                                        uint32_t steps, int step_mode,
                                        uint32_t index);
HOOKIP_API int hookip_shade_steps_tier(int level, uint32_t base_steps);
HOOKIP_API void hookip_shade_clear(void);

// --- THE THROUGHPUT GRAPH: pre-redraw decimation + per-frame coordinates ---
// The dashboard sparkline redraws up to ~14 times a second while traffic
// flows. Each frame ran THREE Python passes over the 720-sample ring before
// Tk drew a point: decimate 720 -> 180 (measured 115 us), the scale scan
// (44 us), and two coordinate lists (45 us) - ~205 us on the Tk thread, more
// than the create_line calls themselves (~100 us a line).
//
// hookip_spark_frame() is the PRE-REDRAW (decimate + scale) and the REDRAW
// (canvas coordinates) in ONE call: the two flat x,y lists go straight into
// Tk's create_line, so a frame is one FFI call plus an array decode
// (~5 us). The arithmetic is EXACTLY the Python planner's
// (app._spark_series + the line() mapping), so the two paths draw the same
// curve; app._draw_spark keeps the Python path as its fallback.
//
// `samples` is `count` interleaved (up, down) pairs of float (2*count
// floats). `max_points` is the decimation target AND the passthrough
// threshold: `count <= max_points` returns the ring unchanged, exactly as
// the Python `_spark_series` does. The OUTPUT is bounded by
// `min(out_points, HOOKIP_SPARK_MAX_POINTS)`; a series that does not fit
// (a 720-point passthrough into a 512-point cap, or a decimation target
// above the cap on a longer ring) is refused (0) so the caller keeps its
// Python frame - never a silently shortened or differently-bucketed curve.
// `w`/`h` are the plot box in pixels; `peak` is the caller's hysteresis
// scale (>= 1). `out_u`/`out_d` each receive `2 * out_points` doubles
// (x,y,x,y,...) and `out_points` is their capacity IN POINTS, so each holds
// `2 * out_points` doubles.
//
// Returns the number of points written (>= 1), or 0 when refused (a null
// pointer, count < 2, a non-finite or non-positive w/h/peak, or a capacity
// too small for the series) - the caller then keeps its Python frame. Never
// allocates, never panics.
#define HOOKIP_SPARK_MAX_POINTS 512
HOOKIP_API int hookip_spark_frame(const float* samples, uint32_t count,
                                  uint32_t max_points, float w, float h,
                                  float peak, double* out_u, double* out_d,
                                  uint32_t out_points);

// The scale the graph should use: max(up, down) over the ring
// (app._spark_peak_for's `cur`). Returns 0 for an empty ring; finite always.
HOOKIP_API float hookip_spark_peak(const float* samples, uint32_t count);

// --- THE SPARKLINE RING: the 720-sample mirror kept inside the helper ------
// The flat entry point above still costs the UI thread a Python pass over the
// 720 (up, down) pairs BEFORE the call: with a 720-pair ring measured on
// 2026-12-24 across repeated runs, the list copy cost 5-8 us, the peak scan
// 33-38 us, the activity key 20-21 us and the flat frame call 55-78 us (the
// Python flatten alone ~52 us) - 133-138 us of Python work per dashboard
// frame. The ring path below (state + info + peak + sig + frame) measured
// 19-23 us for the same frame, ~110-119 us less on the thread that owns every
// other widget (the graph repaints ~14x/s while traffic flows and during a
// resize).
//
// The helper now keeps the SAME 720-pair ring (a mirror of Stats.samples,
// pushed by the 4 Hz stats ticker and cleared on reset) so a frame needs NO
// Python flatten and NO Python scan:
//
//   hookip_spark_push(up, down)   append one sample (non-finite or negative
//                                 values are stored as 0, keeping the graph
//                                 finite); returns the new count (1..720)
//   hookip_spark_clear()          empty the ring; returns the NEW revision
//   hookip_spark_ring_info(c,r)   current count and revision (sync check:
//                                 Python compares both against its own stats
//                                 ring and falls back when they disagree)
//   hookip_spark_ring_peak()      max(up, down) over the ring (0 when empty)
//   hookip_spark_ring_sig(window) 64-bit FNV-1a signature over the float bits
//                                 of the NON-ZERO pairs among the last `window`
//                                 samples (0 = whole ring), in order; 0 when
//                                 that window holds no activity (the
//                                 identical-frame skip key; a flat tail keeps
//                                 the same value every frame)
//   hookip_spark_ring_frame(...)  the same contract as hookip_spark_frame
//                                 (same refusals, same coordinate arithmetic)
//                                 but reading the native ring
//
// THREAD SAFETY: push runs on the proxy stats thread (4 Hz) and the frame on
// the Tk thread, so both implementations guard the ring with a lock (Rust:
// std::sync::Mutex, C++: SRWLOCK); the frame copies the ring out under the
// lock and computes outside it. Both builds must give identical counts,
// peaks, signatures and coordinates - the parity suite drives the DLL, the
// C++ reference and the Rust self-test against the same pushes.
#define HOOKIP_SPARK_RING 720u
HOOKIP_API int32_t hookip_spark_push(float up, float down);
HOOKIP_API uint32_t hookip_spark_clear(void);
HOOKIP_API int32_t hookip_spark_ring_info(uint32_t* out_count,
                                          uint32_t* out_rev);
HOOKIP_API float hookip_spark_ring_peak(void);
HOOKIP_API uint64_t hookip_spark_ring_sig(uint32_t window);
HOOKIP_API int32_t hookip_spark_ring_frame(uint32_t max_points, float w,
                                           float h, float peak, double* out_u,
                                           double* out_d, uint32_t out_points);

// --- TAB LAYOUT: the Diagnostics column widths + sideways-bar verdict ------
// The Diagnostics table re-fits its three columns on every <Configure> of
// the tree and on every batch of rows a check streams in, on the Tk thread.
// The fit is a few integer ops, but the rule it encodes used to drift:
//
//   * the treeview reserves ~2 px beyond its columns (measured: a column sum
//     equal to the tree width reports xview() 0.9976), so the Details share
//     must hold slack back or a table that FITS reads as scrollable and
//     the sideways bar pops in a moment after the tab opens;
//   * Details is as wide as its longest value, clamped to details_cap
//     (3690 px of text would give a bar nobody wants to drag);
//   * Details never shrinks below details_min, whatever the pane;
//   * fits is decided from the SAME widths that are returned, so the bar
//     and the columns can never disagree.
//
//   want  = max(details_min, min(details_want, details_cap))
//   share = max(details_min, avail - check - result - slack)
//   width = max(want, share)
//   fits  = (check + result + width) <= avail
//
// out_widths receives THREE elements - [check, result, width] - and
// out_fits 1 when the columns fit the pane (0 when a sideways bar is
// needed). Returns 1, or 0 when refused (a null pointer, avail == 0, or
// any argument EXCEPT details_want above HOOKIP_LAYOUT_MAX_DIM - a
// negative Python int arrives as a huge u32 through ctypes):
// details_want is a measured text width with no upper bound and is
// clipped by details_cap inside the formula. On refusal the caller keeps
// its Python widths (native._layout_args applies this same domain to both
// the helper and the fallback). The Rust implementation
// (hookip_native/src/layout.rs) and the C++ copy (hookip_native.cpp) must
// agree with the Python fallback value for value. Never allocates, never
// panics.
#define HOOKIP_LAYOUT_MAX_DIM (1u << 20)
HOOKIP_API int hookip_layout_cols(uint32_t avail, uint32_t check,
                                  uint32_t result, uint32_t details_min,
                                  uint32_t details_want, uint32_t details_cap,
                                  uint32_t slack, uint32_t* out_widths,
                                  int32_t* out_fits);

// --- SMOOTH RESIZE: the pre-redraw during a live window drag ---------------
// Dragging or resizing the window costs Tk 30-90 ms PER FRAME: measured on
// the real app, the Dashboard took 50-69 ms a resize step, Settings 85-93 ms
// and Activity 32-35 ms, while the same size change done in ONE snap cost
// 38.8 ms total. The cost is Tk's C-side layout and paint of every widget
// (the Python handlers measured ~0.15 ms), paid again for each of the 30-60
// WM_WINDOWPOSCHANGED messages the OS sends while the mouse button is held.
//
// This helper takes the OS modal size/move loop (WM_ENTERSIZEMOVE ..
// WM_EXITSIZEMOVE) away from Tk for the duration of the gesture:
//
//   * `hookip_resize_arm` captures the client area into a DIB (PrintWindow)
//     and builds the Direct2D/WIC-free DIB render target + the DirectWrite
//     size badge ONCE, while the mouse button goes down (measured: 170 ms
//     the first time in a process, 0.35 ms per frame afterwards - the RT is
//     warmed at app start, so the gesture pays only the capture);
//   * `hookip_resize_step` is called from the subclassed window proc for
//     EVERY suppressed WM_WINDOWPOSCHANGED: the preview bitmap is stretched
//     over the new client with Direct2D and the new "W x H" size is drawn
//     with DirectWrite (measured 0.35 ms/frame in total, vs 50-90 ms);
//   * `hookip_resize_end` restores the Tk child window and replays the final
//     geometry ONCE (WM_WINDOWPOSCHANGED + SWP_FRAMECHANGED), so Tk lays the
//     content out for the new size exactly once instead of once per step.
//
// THE HELPER IS OPTIONAL AND STRICTLY ADDITIVE: every entry point returns 0
// (refused) on a missing D2D1/DirectWrite, a failed capture, a null/odd
// handle or an unknown phase - the caller then leaves Tk's normal resize in
// place, which is what shipped. No dependency, no new import in the DLL:
// d2d1.dll / dwrite.dll are LoadLibrary'd on demand and their COM vtables
// are called through hand-written function pointers, so an OS without them
// simply reports the feature unavailable.
//
// `hookip_resize_phase` returns where the helper is:
//   0 = idle (Tk owns the window, normal behavior)
//   1 = armed   (entering the gesture; capture taken, preview ready)
//   2 = preview (WM_WINDOWPOSCHANGED suppressed, D2D preview on screen)
//   3 = settling (final geometry being replayed to Tk)
#define HOOKIP_RESIZE_IDLE 0
#define HOOKIP_RESIZE_ARMED 1
#define HOOKIP_RESIZE_PREVIEW 2
#define HOOKIP_RESIZE_SETTLING 3
// Subclass the toplevel `top_hwnd` (whose Tk child is `child_hwnd`) with the
// helper's OWN window proc: on WM_ENTERSIZEMOVE it arms, on every
// WM_WINDOWPOSCHANGED/WM_SIZE while armed it draws a preview frame and
// SWALLOWS the message (Tk never relayouts for that size), on
// WM_EXITSIZEMOVE it ends (the final geometry is replayed to Tk once) and on
// WM_NCDESTROY it detaches. The whole gesture runs in native code - a Python
// (ctypes) WNDPROC cannot be used here: Tk's own event handling can run
// Python callbacks from inside the proc, and on CPython 3.15 a Python
// callback nested inside a ctypes callback aborts the process. Returns 1
// when installed (1 also when this window is already subclassed), 0 on
// refusal (bad handle, or another window is already subclassed).
HOOKIP_API int hookip_resize_install(void* top_hwnd, void* child_hwnd);
// Undo hookip_resize_install: settle a gesture in flight and restore the proc
// Tk installed. Returns 1 when a subclass was removed, 0 when none was.
HOOKIP_API int hookip_resize_uninstall(void);
// Warm the factories - and the Direct2D render target when `top_hwnd` is a
// real toplevel window - at app start. The render target costs 170 ms to
// bring up in a fresh process and 0.3 ms to reuse; warming it here (while the
// window is still opening) keeps that out of the user's first drag. `top_hwnd`
// may be NULL to warm the factories only.
HOOKIP_API int hookip_resize_warm(void* top_hwnd);
// Arm the preview for the toplevel HWND `top_hwnd` whose Tk child is
// `child_hwnd`. Returns 1 when the preview is ready, 0 when this machine or
// this window cannot be previewed (the caller keeps Tk's normal resize).
HOOKIP_API int hookip_resize_arm(void* top_hwnd, void* child_hwnd);
// Draw one preview frame for the OS-reported client size `w` x `h` (the
// new client area). Returns 1 when the frame was drawn, 0 on refusal (the
// caller then lets the message reach Tk).
HOOKIP_API int hookip_resize_step(int32_t w, int32_t h);
// Restore the Tk child and replay the final geometry to Tk once. Returns 1
// when the helper had a gesture to finish, 0 when it was idle.
HOOKIP_API int hookip_resize_end(void);
// 0 idle / 1 armed / 2 preview / 3 settling (see HOOKIP_RESIZE_*).
HOOKIP_API int hookip_resize_phase(void);
// 1 when the helper can preview on this machine (D2D1 + DirectWrite
// available), 0 otherwise. Constant for the life of the process.
HOOKIP_API int hookip_resize_available(void);
// Drop every cached resource (the app is closing; also what the self-test
// uses between runs). Safe to call at any time, from any phase.
HOOKIP_API void hookip_resize_release(void);
