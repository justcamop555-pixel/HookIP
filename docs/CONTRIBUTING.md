# Contributing

HookIP is a small team's project with an unusual rule: **the product is what
the tests prove, not what the source looks like.** This page explains the
conventions, how to run the battery, and how a release is made.

- [Ground rules](#ground-rules)
- [Development setup](#development-setup)
- [The test battery](#the-test-battery)
- [Writing a test](#writing-a-test)
- [Code conventions](#code-conventions)
- [Commits and pull requests](#commits-and-pull-requests)
- [Release procedure](#release-procedure)
- [Documentation map](#documentation-map)

---

## Ground rules

1. **Zero admin.** Nothing in the normal operation of HookIP may require
   elevation: no machine-wide WinHTTP proxy, no loopback exemption, no firewall
   rules, no `HKLM` writes, no services or drivers. A privileged command may be
   *documented as an optional diagnostic* with the exact command; it may never
   be required, run silently, or become a dependency.
2. **Standard library only.** `hookip/` must run on a clean Python 3.9+ install
   with `tkinter`. No pip dependencies (PyInstaller is a build tool, not a
   runtime one).
3. **Honest messages.** Every user-visible sentence must be true. If something
   is not known, say "unknown" instead of guessing; if something is not
   protected, say so.
4. **No credentials in the repository.** Keys belong in environment variables
   or in untracked local files. `tests/test_secrets.py` blocks the obvious
   accidents; it is not a substitute for care.
5. **Failures are first-class.** Every network call, file read and child
   process has a defined failure path that keeps the user's data and tells the
   user what happened.

## Development setup

```bat
git clone https://github.com/justcamop555-pixel/HookIP.git
cd HookIP
python -m pip install pyinstaller        :: only needed to build the exe
python run_hookip.py
```

Optional tools used by the battery and the editor:

| Tool | Used by | Needed for |
|---|---|---|
| Node.js (`npx`) | `tests/test_types.py` | the pinned Pyright type check (skipped without it) |
| Rust (`cargo`) | `packaging/build_native.bat`, `packaging/build_core.bat` | the shipping parser DLL and pure-logic/update core DLL (x64 only; Python fallback otherwise) |
| MSVC (`cl`, `lib`) | `packaging/build_native.bat`, `tests/test_types.py` | the import library, the C++ test exe and the C++ reference build check |
| `dumpbin` | `packaging/build_exe.bat` | verifying the DLL exports all 39 symbols and the core DLL exports all 62 before packaging |

## The test battery

```bat
python tests\run_all.py          :: everything, verbose
python tests\run_all.py -q       :: compact, one line per suite
python tests\run_all.py proxy    :: only suites whose name contains "proxy"
```

The run must end with:

```text
TOTAL: N/N checks in M suites — ALL GREEN
```

and it must do so **twice in a row** (a check that passes only on a retry, or
only in a certain suite order, is a bug to fix). The suite list lives at the
top of [`tests/run_all.py`](../tests/run_all.py): a new suite is added there or
it does not run.

**What the runner enforces for you:**

- A suite's `Summary: a/b` must match its own PASS/FAIL lines and its exit code.
- A suite that runs zero checks fails unless it prints `SKIP`.
- Skipped checks are counted and reported in the total.
- `tests/_netblock/sitecustomize.py` refuses every non-loopback connection in
  every suite — the battery can never touch the real report server or the
  network.
- Your real Internet Settings are snapshotted before the run and restored (and
  the run **fails**) if any suite leaks into them. The WPAD flag is watched the
  same way.
- `test_types.py` (Pyright) and `test_secrets.py` (credential gate) run inside
  the battery, so neither can be forgotten before a release.

## Writing a test

Suites are plain scripts, not `unittest`: each defines a `check(name, cond,
detail)` helper that prints `PASS`/`FAIL`, and ends with a summary that
`run_all.py` parses.

```python
import os
import sys

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

# ... checks ...

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
```

House rules for tests:

- **Make it fail.** A new test should fail against the old behaviour. If you
  cannot show that, it is documentation, not a test.
- **Test behaviour, not source text.** Importing and calling is better than
  grepping. When the only sensible assertion is about a real widget, build the
  real widget and measure it.
- **Isolate.** Use `tempfile` for config and log directories, never write to
  the registry outside a patched accessor, restore everything you touch.
- **No real network, ever.** Use stubs; the netblock is the backstop, not the
  plan.
- **Deterministic.** No sleeps longer than necessary, no dependence on the
  current time zone, version number or screen size.

## Code conventions

- **Python 3.9 compatible**: no `match`, no `X | Y` type unions at runtime,
  no `tomllib`.
- **Threads:** UI work only on the Tk thread. Worker threads report through
  queues; they never touch widgets.
- **One owner per rule.** A decision (for example "should this update be
  offered?") lives in exactly one function that the UI, the tests and the live
  check all call.
- **No secrets, no URLs to third parties** in code. Update bytes come from
  GitHub only.
- **Comments explain *why*.** A comment that repeats the code is noise; the
  useful ones record the bug that made the code necessary.
- **Native helper** (`native/`): the shipped DLL is built from the Rust crate
  `native/hookip_native` (zero dependencies, `cargo build --release --offline`);
  the C++ file is the reference implementation, compiled at `/W4 /WX` with no
  exceptions across the DLL boundary. Both export the same 39-symbol C ABI, and
  every export must stay listed in `native._API_MAP` in `hookip/native.py` and
  verified by the build scripts (drift guards live in `tests/test_native_helpers.py`).

## Commits and pull requests

- Keep a commit to one idea. Write the subject as what changed for the user or
  the developer, and explain the *why* in the body.
- Reference the issue, or describe the reproduction when there is none.
- Run the battery before opening a pull request (`python tests\run_all.py -q`).
- Pull requests that change the UI should include before/after measurements,
  not opinions: Tk geometry is measurable.
- Do not include build output (`dist/`, `build/`, `*.spec`) or private files.

## Release procedure

A release is a sequence of gates. Each one is here because skipping it shipped
a real bug.

1. **Freeze the code and the tests.** Every behaviour change has a regression
   test in the same change.
2. **Battery, twice:** `python tests\run_all.py -q` → `ALL GREEN` both times.
3. **Types:** `python tests\test_types.py` → 0 errors (also part of the battery).
4. **UI gates:** the empty-input/search audit, full tooltip coverage (every
   tab, including lazy-built ones) and the rapid tab-switch / failed-build
   stress suite must be green.
5. **Secrets:** `tests/test_secrets.py` green against `git ls-files`, the
   index and `git log -p`.
6. **Version:** set `hookip/__init__.py::__version__` to the version being
   published and `__build_id__ = ""`, then update the versioned docs.
7. **Clean caches and rebuild:** remove `__pycache__`, `build/` and the stale
   `dist/` artifact, then run `packaging\build_exe.bat`.
8. **Verify the artifact:** `HookIP.exe --native-check` exits 0; the window
   opens; the proxy stays stopped; no process is left behind. Record size,
   SHA-256 and FileVersion.
9. **Commit, tag `v<version>`, publish the release** with `HookIP.exe`,
   `HookIP.exe.sha256`, `install.ps1` and `FAQ.txt`. All four are release
   assets: the README's one-line installer points at `releases/latest/download/
   install.ps1` and the FAQ tab ships beside the exe, so a release without
   either leaves a documented path answering 404.
10. **Prove the update path:** `python tests\check_update_live.py
    --expect-tag v<version> --from-version v<previous>` must report
    `verdict: update`, then install the new build from the previous build end
    to end (offered → downloaded → checksum verified → FileVersion matches →
    auto-install → relaunch).
11. **Docs:** update the README (latest version, download table), if needed the
    FAQ, and add the release to [CHANGELOG.md](CHANGELOG.md).

Never test the updater only from a source run: the frozen rename/relaunch path
is exactly what the source run does not exercise.

## Documentation map

| File | Owner | When to update |
|---|---|---|
| [`../README.md`](../README.md) | front page | every release (version table, feature list) |
| [`README.miuix.md`](README.miuix.md) | alternate edition | when the tour or the promises change |
| [`SETUP.md`](SETUP.md) | install and environment | when paths, switches or the layout change |
| [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) | support | when a user-visible failure mode changes |
| [`CHANGELOG.md`](CHANGELOG.md) | release history | every release |
| [`FAQ.txt`](FAQ.txt) | the single FAQ source | when an answer changes — it ships beside the exe |
| [`../native/README.md`](../native/README.md) | native helpers (Rust crates + C++ reference, including HookIPCore updater) | when an export, planner, update rule or measurement changes |
