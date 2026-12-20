# Native helper (Rust)

HookIP ships an optional x64 DLL for the hottest ClientHello work, built from
Rust:

- `hookip_native/src/lib.rs` — the implementation: parser, planners,
  split-copy, load mirror, frame shader, warm shade ring and self-test, all
  exported under the C ABI in `hookip_native.h`;
- `hookip_native/Cargo.toml` — the crate (cdylib, **zero dependencies**, so
  `cargo build --release --offline` always works);
- `hookip_native.h` — the ABI contract (struct layout, every export);
- `hookip_native.cpp` — the original C++ implementation, kept as the
  reference the Rust port was verified against. It is no longer the thing
  that ships; the C++ test exe links the Rust DLL's import library;
- `tests/test_native.cpp` — the standalone C++ suite, now a CROSS-LANGUAGE
  bridge that drives the shipped DLL exactly as a C host would;
- `build/` — generated DLL/import lib/test exe (ignored by git).

The Rust port keeps the ABI bit-for-bit: the parser offsets, all four
planning strategies, the ease-out shader (round-half-up per channel), the
load mirror, the splitmix64 thread seed and the self-test error codes
0..78 all match the C++ build, verified by running both DLLs over the same
inputs. The planner's RNG is xoshiro256\*\* seeded through splitmix64
(clock + thread id + counter); the C++ side used `std::mt19937` seeded the
same way, and the Python side re-validates every plan's shape, so only the
distribution matters — not the generator.

The Python side of this bridge lives in `hookip/native.py`; the public
documentation is in [`../README.md`](../README.md),
[`../docs/SETUP.md`](../docs/SETUP.md#project-layout) and
[`../docs/CONTRIBUTING.md`](../docs/CONTRIBUTING.md).

One planner serves every strategy: `hookip_plan_strategy(0 smart, 1 chunk,
2 random, 3 coarse)` parses *and* plans in a single boundary crossing, with
the same piece sizes and the same no-whole-hostname rule as the Python
planner (`hookip/hotpath.smart_plan` + `tlsfrag._ensure_sni_split`), so a
plan from either side is interchangeable. The two older entry points
(`hookip_plan`, `hookip_fragment_chunk`) are kept for compatibility and
now DELEGATE to that one planner, so the three entry points cannot
disagree about the shape of the first flight (the C++ suite asserts it).
Every strategy is verified by the in-binary self-test (`hookip_selftest`),
which runs before the app trusts the DLL.

Build both the DLL and the C++ tests from the repository root:

```bat
packaging\build_native.bat
```

The script needs **Rust** (`cargo`) for the DLL and **MSVC** (`cl`, `lib`)
for the test exe and the import library. It runs
`cargo build --release --offline`, copies the cdylib to
`native\build\HookIPNative.dll`, then generates the import library from a
`.def` that names `HookIPNative` (Cargo's own `.dll.lib` records
`hookip_native.dll`, which would make the test exe fail to start with
`0xC0000135`), and links `test_native.exe` against it.

Run the C++ suite (also run by `tests/test_native.py`, in the repo-root
`tests/` folder):

```bat
native\build\test_native.exe
```

Cross-language bridge (the SAME test exe reads Python-generated fixtures):

```bat
native\build\test_native.exe --parse <file>          :: parse offsets
native\build\test_native.exe --parse-partial <file>  :: truncated hello
native\build\test_native.exe --fragment <file> <n>   :: chunk planner
native\build\test_native.exe --plan <file> <strat> [n] :: combined plan
```

`--plan` covers the DEFAULT proxy path (`hookip_plan`, smart split) so the
shipping code — not only the opt-in chunk planner — has cross-language
coverage against the Python splitter.

## Frame shader: pre-redraw and redraw

The launch bloom used to blend its colours in Python, per card, inside the
fade's first timer. Three exports move that arithmetic into the helper
(`tests/test_native_shader.py` is the suite):

| export | role | Python wrapper |
| --- | --- | --- |
| `hookip_shades_fill(from, to, steps, out)` | **PRE-REDRAW**: the whole shade table in one call, before the first timer | `native.shades()` |
| `hookip_shade_at(from, to, t)` | **REDRAW**: one frame's shade, no table | `native.shade_at()` |
| `hookip_shades_pack(from, to, steps, out, cap)` | **PRE-REDRAW for pixels**: the same table as packed `R,G,B` triples | `native.spark_band()` |

The app builds the launch table with **one** `native.shades()` call (measured
~4.9 µs through the wrapper versus ~14 µs for six warm lookups across the
FFI) and paints it on the Tk thread. **The graph does not draw a gradient**:
its baseline is the plain `#1f2633` it always had, so the 3-shade band and
its cache were removed.

The **warm** ring (four more exports) keeps up to eight gradient tables in a
fixed, allocation-free cache guarded by a seqlock: `hookip_shade_warm`
builds one, `hookip_shade_lookup` reads it (`step_mode 0` = step index,
`1` = a 0..65535 fraction at the raw `t`), `hookip_shade_steps_tier` picks a
step count from the CPU/RAM hardware tier, and `hookip_shade_clear` drops
them. A COLD or unknown key returns `0xFFFFFFFF` — the sentinel
`native.shade_lookup()` tests for to decide between the helper and its
Python fallback — never a guessed colour.

`hookip_shade_steps_tier(level, base)` is the **hardware tier** (0 weak,
1 mid, 2 strong), not the runtime load level `hookip_set_load` mirrors.
Its ladder is measured: the efficiency of a table (distinct colours per
repaint paid) peaks at the design size (6 steps → 5 distinct, 1 repeat)
and falls as steps are added (8 → 6 distinct, 2 repeats), so weak gets the
lean 3-step table (3 distinct, no waste) and mid/strong keep the design
size. A strong machine is never handed a finer table that would cost more
repaints than it shows colour.

**The machine's tier is a persistent value.** `hookip_set_tier(tier)` stores
the CPU/RAM hardware tier once at startup (`native.set_tier`), and
`hookip_tier()` reads it back. With a tier stored, the helper itself scales:

- `hookip_shade_steps_tier(-1, base)` answers the tier's step count without
  the caller passing the tier (a negative level means "this machine");
- the scatter planners (`smart`/`random`) draw from `1..n` as configured,
  except on a **weak** tier where the floor is 4 so one handshake does not
  cost hundreds of 1–2 byte socket writes; mid and strong use the user's
  configured size exactly;
- the cost-first plan (`hookip_plan_load`) uses 2048-byte pieces on a weak
  tier and the measured 1400 default on mid/strong, with the hostname still
  cut so it never rides one segment.

The two tier atoms are separate: a *hot load* means the machine has no room
to spare and takes cheaper paths; a *strong tier* means it has room. Both
default to the same behaviour as before the tier existed, so an older helper
(or a caller that never sets a tier) is unaffected.

**Two implementations of the same C ABI must not disagree.** The DLL that
ships is built from `native/hookip_native/src/lib.rs` (Rust); the C++
reference in `native/hookip_native.cpp` is compiled by the type gate at
`/W4 /WX` and `/analyze /WX`, and `tests/test_native_shader.py` pins the
parity: the tier ladder, `step_mode != 1` → COLD, `fetch_or(1)` in clear,
and the helper/Python tier agreement for every level and base.

Rules the suite pins:

- the curve is a material **ease-out** `1-(1-t)^3`, *not* the spring: the
  spring is time-based and reaches ~99% by the third of six evenly spaced
  steps, so half of the bloom's frames repainted an identical colour
  (measured: 4 distinct shades with the spring, 5 with the ease-out);
- every channel is mixed with round-half-up, so the native table and the
  Python fallback (`native._shade_py`) are **byte-identical** — 36 tables
  and 804 single-frame shades are compared in the suite;
- `steps` clamps to 2..64 (`HOOKIP_SHADE_MAX_STEPS`); a null output or a
  buffer one byte short is **refused**, never partially written;
- `t` outside 0..1 and `NaN` clamp to the ends instead of wrapping a channel;
- cost: one table is ~2.8 µs through ctypes vs ~8.5 µs for the Python loop,
  and 4096 whole tables run in ~0.3 ms inside the DLL.

The GUI never *loads* the DLL for a colour: a packaged one-file build would
have to extract it on the launch path, so the bloom uses the helper only when
the proxy has already loaded it and otherwise builds the identical table in
Python.

## Throughput graph: pre-redraw decimation and redraw coordinates

`hookip_spark_frame(samples, count, max_points, w, h, peak, out_u, out_d,
out_points)` runs the three passes the dashboard graph used to do in Python
(decimate 720 -> 180 peak-preserving, the scale scan, and the canvas
coordinates) in ONE call, writing the two flat `x,y` lists straight into
`create_line`. `hookip_spark_peak(samples, count)` is the scale scan alone.
Both implementations carry it (the Rust crate in `src/spark.rs`, the C++
reference), and `tests/test_native_spark.py` compares the native frame with
the Python `App._spark_series` + `line()` mapping value for value across
sizes, targets and scales.

A `max_points` above `HOOKIP_SPARK_MAX_POINTS` (512) that would decimate a
longer ring is **refused** (0), never clamped or truncated: Python would
return `max_points` points and the helper cannot write them, so the caller
keeps its exact Python frame. The same refusal covers an unchanged
(passthrough) ring larger than the output cap.

### The hot loop is hoisted and one-sample buckets skip the max scan

Both implementations compute the four loop invariants ONCE before the loop
(`step = w / max(1, n - 1)`, the scale `peak`, the plot height `h` and
`h - 4 - (h - 10)`), and a bucket that holds exactly one sample (every
passthrough point, and any decimation step that lands on one) is used
directly instead of running the max loop over it. The frame is bit-identical
(the parity suite re-checks 200 random rings); the raw helper call is ~5.6 µs
for a 720 → 180 frame either way, so the win is in the app's **redraw**, see
below.

## Tab layout: the Diagnostics column fit

`hookip_layout_cols(avail, check, result, details_min, details_want,
details_cap, slack, out_widths, out_fits)` is the whole Diagnostics column
fit in one call: the widths of the three columns and whether the pane can
hold them (`fits`), so the sideways bar is shown exactly when the columns
(or a long Details value) do not fit.

The rule it encodes is what keeps the tab from jumping as it opens. A ttk
treeview reserves ~2 px beyond its columns (measured: a column sum equal to
the tree width reports `xview()` 0.9976), so the Details share comes from
`avail - check - result - slack` - `App._DIAG_TREE_SLACK` is 4 px. Without
that slack a table that FITS read as 2 px scrollable and the sideways bar
popped in 50-260 ms after the tab opened, taking 15 px of height from the
tree.

    want  = max(details_min, min(details_want, details_cap))
    share = max(details_min, avail - check - result - slack)
    width = max(want, share)
    fits  = (check + result + width) <= avail

`out_widths` receives [check, result, width] and `out_fits` 1 when the
columns fit. The call is refused (0) for a null pointer, a zero `avail` or
any dimension above `HOOKIP_LAYOUT_MAX_DIM` (a negative Python int arrives
as a huge u32 through ctypes); the caller then keeps its Python widths.

The Rust crate implements it in `src/layout.rs`, the C++ reference in
`hookip_native.cpp`, and the Python fallback is `native._layout_cols_py` -
the same formula, so the layout never changes with the helper's presence.
`tests/test_layout_fit.py` drives the DLL, the Python fallback and the
source parity, and checks the real Tk geometry: a fitting table hides the
sideways bar and `xview()` reaches 1.0.

## In-place redraw: the canvas items are moved, not recreated

The graph used to `delete("all")` its canvas and recreate all six items every
frame. Measured on a real Tk canvas: **2.64 ms per frame** for
delete + `create_line` ×2 + `create_oval` ×2 + `create_text` ×2, versus
**0.17 ms** when the SAME item ids are updated with `coords()` /
`itemconfigure()` — a 16× difference. During a window resize the graph
redraws once per short idle (~22 fps while the edge is dragged), so that
churn was the visible cost of the drag.

`App._draw_spark` now keeps its item ids on the app (`_spark_ids`, keyed by a
picture **shape**: stopped / waiting / running, the midline when `h > 44`, the
texts when there is a newest sample) and updates them in place. A shape
change (Start/Stop, the first traffic, the midline appearing) still clears
and rebuilds cleanly. `tests/test_native_spark.py` asserts both: same ids
across frames and across a resize, and a clean rebuild on Stop/Start.

## Shade ring concurrency

The warm-gradient ring (`hookip_shade_warm`/`lookup`/`clear`) is shared
between the Tk thread and the proxy thread. Each slot is a seqlock whose key
fields AND word table are **atomics** in both implementations — plain fields
under a seqlock would still be a C++ data race (undefined behaviour), so the
C++ reference uses `std::atomic<uint32_t>` exactly as the Rust crate does.
`shade_scan` additionally requires `stamp != 0` (a cleared slot keeps its old
key) and re-reads the stamp after the key compare.

## Scanning with Visual Studio (one command)

The gate `tests/test_types.py` compiles both native sources at the release
warning level `/W4 /WX` and then runs Visual Studio's STATIC ANALYZER
(`/analyze`, the C2xxx rules the IDE shows, made errors by the same
`/WX`). `tests/vs_scan.py` is the same scan on demand, for a direct read
of every finding with its file, line and code:

```bat
python tests\vs_scan.py               :: /W4 /WX + /analyze on native/
python tests\vs_scan.py --no-analyze  :: compiler warnings only (fast)
```

The toolchain is located through `vswhere` (every edition, Preview
install, custom install location) and entered with `vcvarsall.bat x64`,
so no hard-coded install path can make the scan silently disappear.
Without Visual Studio the gate prints a visible SKIP and falls back to
`clang++`/`g++`; it never passes silently.

Python remains the fallback for every native path: parser rejection,
malformed plans, a missing/AV-locked DLL, and non-x64 builds all fall
through to the pure-Python implementation. `HOOKIP_NATIVE=0` forces that
fallback for troubleshooting.

## Cost discipline (measured, not assumed)

The helper is an accelerator only where it actually beats Python, so the
bridge and the planner are held to measured numbers.

**Re-measured 2026-12-15 on this machine (16 cores, 31.8 GB): the helper is
currently at PARITY with the Python planner, not ahead of it.** Through the
shipping entry point (`tlsfrag.fragment()`) the same ClientHello plan costs
the same with the DLL and with `HOOKIP_NATIVE=0`:

| strategy | native | Python | ratio |
|----------|--------|--------|-------|
| smart    | 6.4-6.6 us | 6.5-7.2 us | ~1.0x |
| chunk    | 4.6-5.0 us | 4.9 us     | ~1.0x |
| random   | 7.5-8.5 us | 7.1-7.8 us | ~0.9-1.0x |
| coarse   | 4.3-4.7 us | 4.3 us     | ~1.0x |

The single raw `hookip_plan_strategy` crossing is 5.4-6.8 us here, not the
1.7-2.2 us an earlier revision recorded, and `random` did NOT reach
"2.21x faster than Python". Both numbers were true on the machine they
were taken on; nothing in the repo pins them, so **treat them as historic,
not as a promise**. The DLL's real value is the parsed result and a plan in
ONE crossing (one parse instead of two), not raw per-call speed.

- **The bridge, not the C++, was the cost.** Plans are bulk-decoded with
  `struct.unpack`, sliced inside the lock, and validated in one pass (the
  older per-element `int()` over the ctypes arrays, an offsets list, a
  second validation pass and a `ctypes.cast` each added cost).
- **No per-call allocation.** Measured: 200 000 `plan_any_strategy` calls
  and 100 000 `fragment()` calls grow the process working set by **0.0 MB**
  (the Python-side bridge leaves ~4-6 B/call of traced transient churn,
  which the GC reclaims). One `std::mt19937` per thread is seeded from
  clock+thread id (splitmix64) instead of `std::random_device`, which is an
  OS CSPRNG round trip per worker thread.
- **The CPU/RAM verdict reaches the wire.** The app mirrors its own
  level (0 cold, 1 warm, 2 hot) into the DLL; at level 2 the planner
  returns a coarse cost-first plan, and `tlsfrag` now really asks for it.
  It used to be asked for by nothing - the level was set and never read.
  The cost-first plan is checked with the SAME no-whole-hostname rule as
  every other plan: it used to be validated for losslessness only, so the
  one moment nobody watches the shape of the first flight (the machine is
  busy) was also the one moment a wrong plan could reach the wire.
- **"Cost-first" still splits the hostname.** `hookip_plan_load` used to
  emit the whole hello as ONE segment under load, which hands DPI the
  complete SNI exactly while the machine is busy. Both the C++ suite and
  the Python suite assert the SNI rule for this planner now. Verified for
  every strategy and every fragment size (1, 2, 16, 40, 255): no segment
  ever carries the whole hostname, and every plan is lossless.

