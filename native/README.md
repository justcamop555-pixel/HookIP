# Native C++ helper

HookIP ships an optional x64 MSVC DLL for the hottest ClientHello work:

- `hookip_native.cpp` / `.h` — parser, plan, split-copy and load mirror;
- `tests/test_native.cpp` — standalone C++ suite;
- `build/` — generated objects/DLL/test exe (ignored by git).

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

