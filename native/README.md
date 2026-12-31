# Native helper (Rust)

HookIP ships an optional x64 DLL for the hottest ClientHello work, built from
Rust:

- `hookip_native/src/lib.rs` — the implementation: parser, planners,
  split-copy, load mirror, frame shader, warm shade ring and self-test, all
  exported under the C ABI in `hookip_native.h`;
- `hookip_native/Cargo.toml` — the crate (cdylib, **zero dependencies**, so
  `cargo build --release --offline` always works);
- `hookip_native.h` — the ABI contract (struct layout, every export);
- `hookip_native.cpp` — the original C++ implementation, kept as a FULL
  second build the Rust port is verified against (parser, planners, shader,
  shade, spark, layout AND the Direct2D/DirectWrite resize preview). It is
  no longer the thing that ships, but it is built and tested every time (see
  "The combined native build" below);
- `tests/test_native.cpp` — the standalone C++ suite, a CROSS-LANGUAGE
  bridge that drives whichever implementation it was linked against
  (`/DHOOKIP_EXPECT_IMPL=2` for the Rust DLL, `=1` for the C++ reference);
- `build/` — generated DLL/import lib/test exes (ignored by git):
  `HookIPNative.dll` + `test_native.exe` (Rust, ships) and
  `HookIPNativeCpp.dll` + `test_native_cpp.exe` (C++ reference).

The Rust port keeps the ABI bit-for-bit: the parser offsets, all four
planning strategies, the ease-out shader (round-half-up per channel), the
load mirror, the sparkline ring, the splitmix64 thread seed and the self-test
error codes 0..114 all match the C++ build, verified by running both DLLs over the same
inputs. The planner's RNG is xoshiro256\*\* seeded through splitmix64
(clock + thread id + counter); the C++ side used `std::mt19937` seeded the
same way, and the Python side re-validates every plan's shape, so only the
distribution matters — not the generator. Deterministic strategies
(smart/chunk/coarse) return identical piece boundaries in both builds;
`random` boundaries are intentionally RNG-dependent (same lossless shape
and no-whole-hostname rule, different cut points).

## Pure-logic core and update engine (HookIPCore.dll)

A second zero-dependency Rust crate, `native/hookip_core/`, ships as
`HookIPCore.dll` for the pure-logic modules (directlist, asciiart, hotpath,
netif, dnsmsg, faq, tzinfo, netblock, uwp, reach, notify and the perf tier
planner), the **update checker**, and the stage-3 **proxy/firewall/diagnostic
policy helpers** (`proxyrules.rs`, `fwblock.rs`, `diagpolicy.rs`):

- `hookip_core/src/update.rs` parses GitHub release JSON, applies the single
  version/update rule, pairs arch-correct `.exe` + `.sha256` assets, validates
  URL trust on every redirect hop and performs the HTTPS GET through Windows
  WinInet (`InternetOpenW`/`InternetOpenUrlW`, no crates). That uses the
  current user proxy/PAC/WPAD settings and the Windows certificate store, and
  no longer depends on urllib's cached opener or the frozen stdlib `email`
  package.
- `hookip_core` keeps ABI 1 with **62 exports**. The four
  `hookip_core_update_*` exports, the seven reach/notify/perf extension
  exports and the 27 stage-3 proxy/firewall/diag-policy exports are additive
  and bound as optional groups in `hookip/rustcore.py`; an older DLL still
  serves every export it has, the update engine falls back to pure Python when
  its four exports are absent, the reach/notify/perf group falls back together
  when any of its seven is missing, and the stage-3 group falls back together
  when any of its 27 is missing (`hookip/updatecheck.py` is the thin bridge;
  `app.py::_update_worker_impl` keeps the complete Python fallback, and
  `HOOKIP_UPDATE_NATIVE=0` forces it).
- `hookip_core/src/reach.rs` owns the reachability verdict table, the
  whole-token loopback matcher and the HTML-body detector; `reach.py` keeps
  the OS link probe and exception introspection. `hookip_core/src/notify.rs`
  owns XML escaping, suppression-reason text and the recorded PowerShell
  toast script; `notify.py` keeps registry/USER32 probes and spawning.
  `hookip_core/src/perf.rs` owns hardware-tier derivation, per-tier budgets
  and the RAM footprint cap; `perf.py` keeps the Win32 probes and adaptive
  state machine.
- `hookip_core/src/proxyrules.rs` owns the pure proxy request/exclusion/
  upstream helpers (`_norm_domain`, shExpMatch, upstream validation/masking,
  host:port, absolute-URI split, authority/loopback checks and host suffix
  flags); `proxy.py` keeps sockets/threads/tlsfrag/stateful engine and the
  complete `_*_py` fallback. `hookip_core/src/fwblock.rs` owns firewall port
  scopes, rule predicates/formatters and PowerShell quoting; `fwblock.py`
  keeps PowerShell probing and verdict assembly. `hookip_core/src/diagpolicy.rs`
  owns upload self-report/blocking policy, safe context clipping, repeat keys
  and the fixed English failure prose; `diagupload.py`/`diagui.py` keep
  queueing, network I/O, scrubbing, UI and the complete `_*_py` fallback.
- The battery disables the native update fetch by default
  (`tests/_netblock/sitecustomize.py`), runs parity/dispatch tests in
  `tests/test_update_native.py` and `tests/test_rust_stage3.py`, and
  `tests/test_rust_core.py` pins the full 62-export contract in
  `hookip/rustcore.py` and `packaging/build_exe.bat`.
- Build with `packaging\build_core.bat` (incremental; `force` rebuilds);
  it runs `cargo test --offline` before copying the release DLL. Both builds
  are wired into `packaging\build_exe.bat`, which verifies 39 native-parser
  symbols and 62 core symbols with `dumpbin`.

The Python side of this bridge lives in `hookip/native.py` and
`hookip/rustcore.py`; the public
documentation is in [`../README.md`](../README.md),
[`../docs/SETUP.md`](../docs/SETUP.md#project-layout) and
[`../docs/CONTRIBUTING.md`](../docs/CONTRIBUTING.md).

### Migration boundaries (Rust core + Python shell)

The split is deliberate: Rust owns pure, byte-for-byte testable logic; Python
keeps the Tk UI and every OS/subprocess/registry/socket boundary, plus a
complete fallback for each ported module.

| Layer | Owner | Examples |
| --- | --- | --- |
| Pure parsers, planners, verdict tables, string/budget rules, proxy/firewall/diag policy helpers | Rust core (`hookip_core`) | directlist, asciiart, hotpath, netif kind, dnsmsg, faq, tzinfo, netblock WLAN, uwp, update engine, reach, notify, perf plan, proxy rules (`proxyrules.rs`), firewall predicates (`fwblock.rs`), diag policy/failure prose (`diagpolicy.rs`) |
| Parsers, planners, frame shader, layout, resize preview | Rust native (`hookip_native`) | ClientHello parsing/planning, split-copy, load mirror, shader/shade ring, spark, layout, Direct2D resize preview |
| UI, Win32/ctypes, registry, COM, subprocess, sockets, stateful networking | Python | `app.py`, `tray.py`, `splash.py`, `diagui.py`, `tooltips.py`, `winproxy.py`, `doh.py`, `proxy.py`, `vpn.py`, `netblock.py`, `dataguard.py`, `config.py`, `diagscrub.py`, `diagbundle.py` |

Rules for a new port: use one `hookip_core/src/<domain>.rs` file with Rust
unit tests; keep the C ABI buffer protocol (`i32` required size or `-1`);
register the export in `hookip/rustcore.py`, `packaging/build_exe.bat` and
`tests/test_rust_core.py`; keep an optional export group when adding to ABI 1
so an older DLL still works; and keep the Python fallback plus a byte-for-byte
parity/dispatch test. Privacy redaction (`diagscrub`/`diagbundle.redact`),
DPAPI/config persistence and the stateful proxy/DoH/network engines (sockets,
threads, tlsfrag, OS probes, upload queue and UI) remain Python until their
regex/crypto/OS-state contracts can be ported with the same level of proof;
the pure proxy/firewall/diagnostic helpers are now Rust-served with complete
Python fallbacks.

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

### The combined native build (Rust + C++ together)

The same script then builds the C++ reference **and its own test exe** from
`hookip_native.cpp`:

- `native\build\HookIPNativeCpp.dll` (the C++ implementation, /MT /LD,
  linking only `user32.lib` + `gdi32.lib`; Direct2D and DirectWrite are
  reached through `LoadLibrary`/`GetProcAddress`, so the DLL has no
  d2d1.lib/dwrite.lib import dependency);
- `native\build\test_native_cpp.exe` linked against `HookIPNativeCpp.lib`
  with `/DHOOKIP_EXPECT_IMPL=1`.

The pair exposes `hookip_native_impl()` (1 = C++, 2 = Rust) and each test
exe checks it matches the implementation it was built against; the suite
also runs both exes and a live Tk gesture probe against BOTH DLLs
(`tests/test_native_resize.py`, section "live cpp"). A change that only
fixes the Rust copy (or breaks the C++ copy) fails the suite, visibly.
`packaging\build_native.bat force` ignores the staleness check (needed after
restoring a file with an older timestamp, since cargo compares mtimes).

Run the C++ suite (also run by `tests/test_native.py`, in the repo-root
`tests/` folder):

```bat
native\build\test_native.exe
native\build\test_native_cpp.exe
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
- the scatter planners (`smart`/`random`) and the chunk planner draw from
  `1..n` as configured, except on a **weak** tier where the floor is 4 so one
  handshake does not cost hundreds of 1–2 byte socket writes; mid and strong
  use the user's configured size exactly (`hookip_fragment_chunk` applies the
  same floor as `hookip_plan(1)` and `hookip_plan_strategy(1)`, so the chunk
  plan is identical through every entry point on every tier);
- the cost-first plan (`hookip_plan_load`) uses 2048-byte pieces on a weak
  tier and the measured 1400 default on mid/strong, with the hostname still
  cut so it never rides one segment.

The two tier atoms are separate: a *hot load* means the machine has no room
to spare and takes cheaper paths; a *strong tier* means it has room. Both
default to the same behavior as before the tier existed, so an older helper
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

### The sparkline ring: the graph reads a native mirror

Even with the flat frame call, the Tk thread still paid four Python passes
over the 720 pairs BEFORE the helper ran. Measured on 2026-12-24 across
repeated runs with a 720-pair ring (ranges, because single samples move):

| per dashboard frame | before (flat ring) | after (native ring) |
| --- | --- | --- |
| copy the stats ring | 5–8 µs | `spark_state()` 0.2 µs |
| scale (`max` scan) | 33–38 µs | `spark_ring_peak()` 1.7–1.9 µs |
| activity key (240-sample tuple + hash) | 20–21 µs | `spark_ring_sig(240)` 1.0–1.2 µs |
| frame (`spark_frame`, Python flatten ~52 µs alone) | 55–78 µs | `spark_ring_frame()` 13.5–18.8 µs |
| sync proof | — | `spark_ring_info()` 1.0–1.1 µs |
| **total** | **133–138 µs** | **19–23 µs** |

The graph repaints up to ~14 times a second while bytes move, so that
**~110–119 µs per frame (83–86%)** was paid on the thread that owns every
widget. The helper now carries a 720-pair **mirror** of `Stats.samples`:

| export | role |
| --- | --- |
| `hookip_spark_push(up, down)` | append one sample (called by `Stats.tick()` under the stats lock, 4 Hz); returns the new count 1..720, evicting the oldest pair at 720 |
| `hookip_spark_clear()` | empty the ring on `Stats.reset()`/construction; returns the new revision |
| `hookip_spark_ring_info(out_count, out_rev)` | count + revision the UI compares against `Stats.spark_state()` |
| `hookip_spark_ring_peak()` | `max(up, down)` over the ring (0 when empty) |
| `hookip_spark_ring_sig(window)` | 64-bit FNV-1a over the non-zero pairs' float bits in the last `window` samples (0 = flat window): the identical-frame skip key |
| `hookip_spark_ring_frame(max_points, w, h, peak, out_u, out_d, out_points)` | the same contract and arithmetic as `hookip_spark_frame`, reading the mirrored ring (no Python flatten) |

**The mirror is a cache, never the truth.** `Stats.samples` stays the source
of truth in Python (tests and probes read it directly). `Stats` clears the
helper ring when it is created and remembers the revision returned; every
`tick()` pushes its pair and bumps `_ring_rev`, every `reset()` clears and
bumps `_ring_rev` too. `Stats.spark_state()` returns
`(count, expected_rev, last_up, last_down)` where
`expected_rev = (_ring_base + _ring_rev) & 0xFFFFFFFF`, and `_draw_spark`
draws from the helper **only** when `hookip_spark_ring_info()` reports that
exact count and revision. A missing helper, a failed push (which drops
`_ring_base` for good), a direct mutation of `samples`, or a foreign push
breaks the proof and the frame falls back to the old copied-ring path
(`snapshot_samples()` + flat `spark_frame` + Python `_spark_series`). Ring
reads or the ring frame can also refuse (0 / None): the wrapper answers None
without counting a fault, and the frame falls back exactly like an absent
helper.

Both implementations must agree: the Rust crate keeps the ring in `spark.rs`
(one `std::sync::Mutex`, poisoned lock recovered), the C++ reference in
`hookip_native.cpp` (an `SRWLOCK`, static initialisation only). `push` runs
on the proxy stats thread and the frame reads on the Tk thread, so the lock
guards the ring and the frame copies the pairs out under it before decoding.
`hookip_spark_push` stores non-finite or negative rates as 0 (the graph stays
finite). The self-test checks codes 99..114 (push/clear/info/peak/sig/frame
parity with the flat call, the 720 cap, null pointers, sanitising) and
restores the live app's ring from a snapshot, exactly as it does for the
tier and the shade ring. `tests/test_native_parity.py` pushes the same 721
pairs into both DLLs and compares counts, revisions, peaks, signatures and
frames; `tests/test_native_spark.py` checks the bridge refusals, the frame
equality, the `Stats.spark_state()` proof/desync cases and a real Tk probe
that proves the fast path paints without calling `snapshot_samples()` and
that an out-of-sync mirror falls back.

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
any argument EXCEPT `details_want` above `HOOKIP_LAYOUT_MAX_DIM` (a
negative Python int arrives as a huge u32 through ctypes); the caller then
keeps its Python widths. `details_want` is a measured text width with NO
upper bound - `details_cap` clips it inside the formula, so a huge or
negative value is capped, not refused.

The Rust crate implements it in `src/layout.rs`, the C++ reference in
`hookip_native.cpp`, and the Python fallback is `native._layout_cols_py` -
the same formula, so the layout never changes with the helper's presence.
BOTH paths validate the ask through `native._layout_args` first (the six
bounded dimensions must sit in 0..`_LAYOUT_MAX_DIM`, `avail` > 0;
`details_want` is wrapped to u32 exactly as the ctypes boundary does), so
an out-of-domain value gives the same `None` / clamped answer on both
sides instead of reaching the DLL as a wrapped check/result/cap. The same
helper also normalizes `resize_step`/`resize_arm`/`resize_install` handles
and sizes before the ctypes call, so a caller value outside the C range is
refused rather than masked into a different valid integer.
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
under a seqlock would still be a C++ data race (undefined behavior), so the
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

**Re-measured 2026-12 (this machine; numbers are machine-specific): the
helper wins clearly for `random` (~2.1-2.2x faster through
`tlsfrag.fragment()`) and is a small win/parity for `smart` (~0.92-0.95x
the Python time).** `chunk` and `coarse` are routed to the Python planner
by measurement (`tlsfrag._NATIVE_WINS == {"smart", "random"}`): the
native crossing costs more than the small Python plan saves.

| strategy | native | Python | ratio |
|----------|--------|--------|-------|
| smart    | 7.2-7.7 us | 7.6-8.3 us | ~0.92-0.95x |
| chunk    | 8.7 us (routed Python) | 8.8 us | ~1.0x |
| random   | 13.8-14.9 us | 30.4-31.8 us | ~0.46-0.47x |
| coarse   | 3.3-4.7 us (routed Python) | 3.3-4.6 us | ~1.0x |

The raw `hookip_plan_strategy` crossing is ~6-9 us here (chunk ~9.3 us,
coarse ~4.7-5.6 us, smart ~6.0-6.2 us, random ~11.8-12.5 us); on another
machine an earlier revision recorded parity for `random`. Treat all of
these numbers as measured snapshots, not promises. The DLL's lasting value
is the parsed result and a plan in ONE crossing (plus `spark_ring_frame`
~13 us vs ~160 us Python and the batch `shades` table), not raw per-call
speed on every helper.

Notes on the remaining live wrappers:
- `layout_cols` is live but measured ~2-3 us natively vs ~0.4 us in
  Python (5-8x slower) because of the ctypes crossing; the absolute cost
  is tiny (one call per layout pass), and both paths return the same
  normalized answer. Do not present it as an accelerator.
- `shade_at`, `spring01` and `shade_steps_tier` are also slower natively
  and are either unreached or called once; they stay for ABI/tests.
- `parse_client_hello`, `plan_smart`, `split_copy`, `fragment_chunk`,
  `shade_warm`, `shade_lookup`, `_shade_clear`, `shades_packed`/
  `spark_band`, `spark_peak`, `resize_arm/step/end` and the standalone
  `spark_frame` are kept for ABI compatibility, tests, or explicit
  fallback paths; `api_report()` names the ones the shipping app does not
  call.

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

## Smooth resize preview: Direct2D + DirectWrite over Tk's modal size loop

The report "always heavy lag with resize and drag app" measured like this:
a real HookIP resize step cost **50-69 ms (Dashboard), 85-93 ms (Settings),
32-35 ms (Activity)**, while the SAME size change done in one snap cost
38.8 ms total. The Python handlers measured ~0.15 ms — the cost is Tk's C-side
layout and paint of every widget, paid 30-60 times during one drag.

`hookip_native/src/resize.rs` takes the OS modal size/move loop away from Tk
for the duration of the gesture (all raw FFI, no crates — the crate stays
dependency-free):

1. **arm** on `WM_ENTERSIZEMOVE`: capture the client into a DIB with
   `PrintWindow`, build a Direct2D hwnd render target + a DIB bitmap from
   those bits. The Tk child is NOT hidden yet: a click on the title bar or a
   move drag never changes the client size.
2. **step** on every `WM_WINDOWPOSCHANGED`/`WM_SIZE` while armed: a
   same-size step (a move drag, or the second half of a size message pair)
   is swallowed and NOTHING is drawn or hidden — Tk keeps showing its own
   live content with zero relayout. The first frame at a NEW size hides the
   Tk child (`ShowWindow(child, SW_HIDE)`) and only then draws: resize the
   render target to the new client size (`ID2D1HwndRenderTarget::Resize`,
   verified with `GetPixelSize`), stretch the captured bitmap with
   `DrawBitmap` (linear), draw a rounded dark badge with the new size in
   DirectWrite, and RETURN 0 — the message never reaches Tk, so Tk never
   relayouts for an intermediate size. Tk keeps reporting
   `winfo_viewable()`/`winfo_ismapped()` = 1 (measured), so no visibility
   check flips.
3. **end** on `WM_EXITSIZEMOVE`: ONLY when a preview frame was drawn, show
   the Tk child again and replay the final geometry ONCE —
   `SetWindowPos(..., SWP_FRAMECHANGED)` is what makes Tk adopt the final
   size (`SWP_FRAMECHANGED` is required: a plain `SetWindowPos` with the
   same rect is a no-op and Tk stayed at the old size). A bare click or a
   move drag never hid the child and never told Tk to skip a size, so it
   gets no replay and no relayout at all (measured: 0 root `<Configure>`
   events for a bare gesture).

Measured on a real Tk window (820x680 client, 40 rows): **frame 0.65 ms**
(new size) and **0.001 ms** (same size skip), arm 11 ms warm, 170 ms the
FIRST time in a process (the D2D device comes up). That 170 ms is why
`hookip_resize_warm(top_hwnd)` exists and is called at app start (180 ms
after the window exists): the render target and factories are built once and
reused by every gesture. The RT is NOT released between gestures for the
same reason. Measured on the real HookIP window, a real mouse resize of
1.44 s: **with the hook 43 Configure events and 156 ms CPU; without the hook
336 Configure events and 469 ms CPU** (Tk's per-step relayout), same final
size.

The renderer's choices (each SDK-verified or measured):

- **dpi 96 on the render target** so one DIP = one client pixel on every
  display scale; the badge is scaled by `GetDpiForWindow(top)/96` (resolved
  at run time so an older user32 still loads the DLL). The old `dpi 0` meant
  "desktop dpi" and stretched the preview to 2/3 of the client on a 150%
  laptop.
- **`D2D1_PRESENT_OPTIONS_IMMEDIATELY`** — present without a v-sync wait.
- **the badge is a rounded dark card** (`FillRoundedRectangle`, vtable slot
  19 verified against the SDK header/asm) with the size as `W × H`
  (U+00D7), semi-bold Segoe UI.
- **no allocation per frame**: the label is formatted into a stack
  `[u16; 32]`.
- **same-size step skips the draw** (a move drag and the second half of a
  size message pair repeat the same client size once per mouse move).
- **no background erase over the frame**: while the preview frame covers the
  client, `WM_ERASEBKGND` is answered "erased" without painting — a GDI
  background erase would paint over the swapchain frame (measured in a
  standalone harness: the parent's erase after the child was hidden wiped
  the preview).
- **a cached render target is bound to ONE window**: the helper records the
  HWND the RT was created for and drops/rebuilds it when that window is gone
  or is a different window (`hookip_resize_warm(second_top)` would otherwise
  present every frame to a dead surface).
- **the DIB is deselected from its DC before `DeleteObject`** (GDI refuses to
  delete a bitmap that is still selected into a DC).
- **lost-exit guard**: a real modal loop holds the mouse capture on the
  toplevel for the whole drag (measured: held from the first size message
  through the release). The window proc records that in an atomic and, if
  capture is gone WITHOUT a `WM_EXITSIZEMOVE` (session lock, desktop switch,
  a modal dialog taking the loop), settles the gesture on the next message —
  otherwise the phase would stay armed for the rest of the session (Tk child
  hidden, `_gesture_live` true forever). A synthetic `PostMessage` gesture
  never holds capture, so it is not affected.

### The window proc MUST be native (CPython 3.15 abort, measured)

The first revision subclassed the toplevel with a Python
`ctypes.WINFUNCTYPE` callback (`hookip/nativewin.py`) and called the helper
from it. That **aborts the process** the moment Tk has any pending `after()`
timer: `resize_end`'s `SetWindowPos(SWP_FRAMECHANGED)` makes Tk run its own
event handling from inside the callback, Tcl invokes the Python `after`
callback, and CPython 3.15.2 dies with

    Fatal Python error: PyEval_RestoreThread: the function must be called
    with the GIL held ... the GIL is released (the current Python thread
    state is NULL)

Reproduced WITHOUT the hook at all: a plain Tk window + one
`root.after(1, cb)` + `ctypes` `SendMessageW(top, WM_ENTERSIZEMOVE)` is
enough. A real Tk app always has a timer pending, so a Python window proc is
never safe here. The subclass is therefore the helper's own
`resize_wndproc` (Rust): `hookip_resize_install(top, child)` /
`hookip_resize_uninstall()` set/restore Tk's proc with
`SetWindowLongPtrW(GWLP_WNDPROC)` and chain to it with `CallWindowProcW`.
With no Python on the stack, Tk's re-entry goes through Tcl's normal
GILState path like every other Tk event; a real mouse resize on the real app
with live timers completes cleanly (`tests/test_native_resize.py` pins it,
plus the live probe drives a gesture with a ticking `after()`).

**The chain must go through `CallWindowProcW`, never a direct function-pointer
cast** (bug found and fixed in the C++ reference this round). `SetWindowLongPtrW`
returns an opaque proc value (on x64 a thunk-style handle, not a plain code
pointer); calling it as `LRESULT (*)(LONG_PTR, HWND, UINT, WPARAM, LPARAM)`
skipped Tk's window bookkeeping. Measured in the C++ build before the fix:
right after `WM_ENTERSIZEMOVE` the toplevel resized itself to its outer
frame size (720x560 client -> 736x599), the phase jumped to 2 before any
size change, and `WM_PAINT` never validated the client while the Tk child was
hidden — a tight paint loop (>100 paints inside one `root.update()`, later a
stall of the Tk thread after `WM_EXITSIZEMOVE`). The Rust helper always used
`CallWindowProcW` and never showed it; the C++ copy now does the same, and
the live probe runs a 200-update loop with the preview up for BOTH DLLs
(`tests/test_native_resize.py`: "a preview-up update loop stays fast").

### C++ reference parity (this round)

`hookip_native.cpp` now implements all nine `hookip_resize_*` exports with
the same behavior as `resize.rs`:

- D2D1/DirectWrite factories and the HwndRenderTarget created through
  `LoadLibrary`/`GetProcAddress` (`D2D1CreateFactory`'s fourth parameter is
  `ID2D1Factory**`, not `void*` — the wrong type was an access violation);
- `D2D1_BITMAP_INTERPOLATION_MODE_LINEAR` (the d2d1.h enum; the d2d1_1.h
  `D2D1_INTERPOLATION_MODE_LINEAR` does not exist in d2d1.h), dpi 96,
  `D2D1_PRESENT_OPTIONS_IMMEDIATELY`, `DWRITE_WORD_WRAPPING_NO_WRAP`,
  `GetDpiForWindow` resolved at run time, stack-buffer size label;
- `D2DERR_RECREATE_TARGET` handled as its own outcome: drop the RT + bitmap,
  rebuild both from the captured DIB and retry the frame ONCE;
- the `previewed` flag (not `child_hidden`) decides whether `end` replays
  geometry (null child still gets the Tk replay); `onscreen_matches` before
  the first frame compares against the capture size so a move drag is a
  no-op and the phase stays 1;
- ownership guards in the wndproc: only the gesture's window (`st.top == hwnd`)
  runs `end`/step/lost-exit, only the subclassed window (`hook_top == hwnd`)
  arms/forgets the subclass;
- a `CRITICAL_SECTION` + thread-local re-entry counters instead of a spin
  lock: nested messages sent synchronously by `PrintWindow`/`ShowWindow`/
  `SetWindowPos` re-enter the proc on the same thread; when a lock is already
  held by this thread (either the blocking API lock or the proc's own
  try-lock) the proc touches no state and chains the message to Tk through
  the atomic old-proc mirror (the old code answered `DefWindowProcW`, which
  made a direct `hookip_resize_end()` lose Tk's geometry replay in this
  reference build while Rust chained through);
- the D2D factory is `D2D1_FACTORY_TYPE_MULTI_THREADED` in both builds: the
  app warms the render target on a worker thread and draws it on the UI
  thread (serialised by the state lock), and a single-threaded factory is
  only valid on the thread that uses it;
- a failed preview frame (device lost twice / D2D refusal) restores the Tk
  child and forgets the preview state on ANY frame, not only the first, so
  Tk's relayout is never hidden until the gesture ends;
- `hookip_native_impl()` returns `HOOKIP_IMPL_CPP` (1) for this build, 2 for
  Rust, and the self-test checks it against `HOOKIP_EXPECT_IMPL`;
- `#undef small` after the SDK headers (rpcndr.h defines `small` as `char`,
  which mangled the self-test's `uint32_t small[2]`).

Verified ABI notes: `ID2D1RenderTarget::GetPixelSize` is slot 54 and takes a
hidden out-pointer in RDX on Windows x64 (MSVC compiles `STDMETHOD_(D2D1_SIZE_U,
GetPixelSize)()` as sret; confirmed in the compiler's own asm listing), so both
implementations pass a `SizeU*` and read it back — do not "fix" it to a
by-value return (that is an access violation, measured).

A refused helper (no d2d1.dll/dwrite.dll, a failed capture, a bad handle)
answers 0 and the app keeps Tk's own resize; `hookip_resize_available()`
reports the machine's capability. `hookip/nativewin.py` is only the Python
switch (resolve the toplevel with `GetParent(root.winfo_id())`, call
`resize_install`, report `resize_phase()`); it installs no window proc.

