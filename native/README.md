# Native C++ helper

HookIP ships an optional x64 MSVC DLL for the hottest ClientHello work:

- `hookip_native.cpp` / `.h` — parser, plan, split-copy and load mirror;
- `tests/test_native.cpp` — standalone C++ suite;
- `build/` — generated objects/DLL/test exe (ignored by git).

Build both the DLL and the C++ tests from the repository root:

```bat
packaging\build_native.bat
```

Run the C++ suite (also run by `tests/test_native.py`):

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