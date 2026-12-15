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

Python remains the fallback for every native path: parser rejection,
malformed plans, a missing/AV-locked DLL, and non-x64 builds all fall
through to the pure-Python implementation. `HOOKIP_NATIVE=0` forces that
fallback for troubleshooting.

## Cost discipline (measured, not assumed)

The helper is an accelerator only where it actually beats Python, so the
bridge and the planner are held to measured numbers:

- **The bridge, not the C++, was the cost.** One `hookip_plan_strategy`
  call takes 1.7-2.2 us; the old Python wrapper added 8-17 us on top
  (per-element `int()` over the ctypes arrays, an offsets list, a second
  validation pass, a needless `ctypes.cast`). Plans are now bulk-decoded
  with `struct.unpack`, sliced inside the lock, and validated in one pass:
  `random` went 1.50x -> 2.21x faster than Python, `chunk` 0.82x -> 1.01x.
- **No per-call allocation.** The planner used to build a second
  `std::vector` on every plan (heap block + copy in, copy out); the
  hostname cut now happens in place. The OLD chunk planner kept its own
  copy of the chunk plan - and its own second vector - so it still
  allocated; it now calls the one shared chunk planner, and no planner
  allocates. One `std::mt19937` per thread is seeded from clock+thread
  id (splitmix64) instead of `std::random_device`, which is an OS CSPRNG
  round trip per worker thread.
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
  the Python suite assert the SNI rule for this planner now.
