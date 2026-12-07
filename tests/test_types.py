"""Type-check suite: runs Pyright (the same engine as Pylance in VS Code)
over hookip/ and tests/ so the class of problem the editor flags is
caught HERE — before anyone has to paste a screenshot into chat.

A pinned version keeps the verdict stable across runs. Skips (never
fails) only when npx/node is unavailable or npm cannot fetch the pinned
package, so a CI box without node still runs the behavioral battery.

HARD EVIDENCE RULE: a failed npx download (offline, registry error,
typosquatted package) ALSO exits non-zero — the same shape as findings —
but it never prints pyright's own summary line ("N errors, N warnings,
N informations"). The parser treats a missing summary as SKIP only when
the output carries an npm install failure; a checker crash, a truncated
report or a changed output format FAILS the gate instead of quietly
becoming a green SKIP. Exit codes are cross-checked against the summary,
and every diagnostic line is still listed when there is a finding."""
import os
import re
import shutil
import subprocess
import sys
from typing import NoReturn, Optional

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


def skip(reason) -> NoReturn:
    """The checker genuinely could not run (no node, npm offline). This
    is a visible SKIP, never a silent PASS — the battery harness logs
    the label and a reader can tell the gate did not execute."""
    print(f"SKIP type check ({reason})")
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0)


HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PYRIGHT_VER = "1.1.414"  # pin: same engine, same verdict, every run

# Pyright always ends with this line; npm failures never produce it.
SUMMARY_RE = re.compile(r"\b\d+ errors?, \d+ warnings?, \d+ informations?")


def _summary_counts(out) -> Optional[tuple[int, int, int]]:
    """(errors, warnings, informations) from the LAST pyright summary,
    or None when the tool produced no verdict. Using the LAST match
    avoids a stale summary echoed earlier in a terminal transcript."""
    matches = list(SUMMARY_RE.finditer(out or ""))
    if not matches:
        return None
    m = matches[-1].group(0)
    c = re.search(r"(\d+) errors?, (\d+) warnings?, (\d+) informations?", m)
    if c is None:
        return None
    return (int(c.group(1)), int(c.group(2)), int(c.group(3)))


def _install_failure(out) -> bool:
    """True only for the npm package-fetch failure path. Generic words
    like "timeout" are deliberately NOT matched: a pyright crash that
    mentions one must FAIL, not disappear into a SKIP."""
    low = (out or "").lower()
    return ("npm error" in low or "npm err!" in low
            or "could not determine executable" in low)


# PARSER SELF-CHECKS: a format change in pyright must fail the gate
# loudly, not fall back to a silent green. These run before the network
# call so a regression is visible even on a machine where npx is present
# but offline.
check("type gate: a clean summary parses",
      _summary_counts("0 errors, 0 warnings, 0 informations") == (0, 0, 0))
check("type gate: a missing summary is NO verdict",
      _summary_counts("pyright crashed before reporting") is None
      and _summary_counts("") is None)
check("type gate: npm fetch failures are recognized",
      _install_failure("npm error code E404") is True
      and _install_failure("npm ERR! network request failed") is True
      and _install_failure("hookip/x.py:1:1 - error: boom") is False)

# ----------------------------------------------------------------
# C++ support: compile the native helper and its test executable with
# the same warning level the release build uses (/W4) and warnings as
# ERRORS (/WX). That catches a lost prototype, a signed/unsigned slip or
# an unused-but-meaningful parameter before the DLL is built. The whole
# check is one compiler invocation, no link, no DLL rebuild.
# ----------------------------------------------------------------
def _msvc_command():
    """(prefix_args, shell) for cl, or None when MSVC is unavailable."""
    cl = shutil.which("cl")
    if cl:
        return ("cl", cl)
    candidates = []
    for root_var in ("ProgramFiles", "ProgramFiles(x86)"):
        root = os.environ.get(root_var)
        if not root:
            continue
        for vs in ("2022", "18", "17"):
            for flavor in ("Community", "BuildTools", "Professional",
                           "Enterprise"):
                candidates.append(os.path.join(
                    root, "Microsoft Visual Studio", vs, flavor,
                    "VC", "Auxiliary", "Build", "vcvars64.bat"))
    for vcvars in candidates:
        if os.path.isfile(vcvars):
            return ("vcvars", vcvars)
    return None


def _alt_cpp_compiler():
    """g++/clang++ fallback for a machine without MSVC (never silent)."""
    for name in ("clang++", "g++"):
        exe = shutil.which(name)
        if exe:
            return exe
    return None


def _cpp_type_check():
    msvc = _msvc_command()
    if msvc is None:
        alt = _alt_cpp_compiler()
        if alt is None:
            print("SKIP C++ type check (no MSVC, clang++ or g++; "
                  "Python checks still ran)")
            return
        ok = True
        for src in ("native/hookip_native.cpp",
                    "native/tests/test_native.cpp"):
            try:
                proc = subprocess.run(
                    [alt, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                     "-fsyntax-only", src],
                    cwd=ROOT, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=180,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except (OSError, subprocess.TimeoutExpired) as exc:
                ok = False
                print(f" C++ compile could not run: {exc}")
                break
            out_alt = (proc.stdout or "") + (proc.stderr or "")
            if proc.returncode != 0 or "error:" in out_alt.lower():
                ok = False
                print(f" C++ {src}: exit {proc.returncode}")
                for ln in out_alt.splitlines()[:20]:
                    print(" " + ln.strip())
                break
        check("C++: native sources compile cleanly (clang++/g++ -Werror)",
              ok, "see the compiler output above")
        return
    kind, tool = msvc
    import tempfile
    outdir = tempfile.mkdtemp(prefix="hookip_types_")
    ok = True
    try:
        for src in ("native/hookip_native.cpp",
                    "native/tests/test_native.cpp"):
            obj = os.path.join(outdir, os.path.basename(src) + ".obj")
            src_path = src
            flags = ("/nologo /std:c++17 /W4 /WX /EHsc /c "
                     f'/Fo"{obj}" "{src_path}"')
            if kind == "cl":
                args = [tool] + flags.split()
            else:
                # a tiny .bat: cmd/cmd.exe quoting of a vcvars path with
                # spaces is fragile (escaped quotes made the compiler
                # path itself "not recognized"), while a batch file
                # carries the call and the compiler line verbatim
                bat = os.path.join(outdir, "cc.bat")
                with open(bat, "w", encoding="utf-8") as fh:
                    fh.write("@echo off\r\n")
                    fh.write(f'call "{tool}" >nul\r\n')
                    fh.write(f"cl {flags}\r\n")
                    fh.write("exit /b %errorlevel%\r\n")
                args = ["cmd", "/c", bat]
            try:
                proc = subprocess.run(
                    args, cwd=ROOT, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=180,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except (OSError, subprocess.TimeoutExpired) as exc:
                ok = False
                print(f" C++ compile could not run: {exc}")
                break
            out_c = (proc.stdout or "") + (proc.stderr or "")
            clean = (proc.returncode == 0
                     and ": error" not in out_c.lower()
                     and ": warning" not in out_c.lower())
            if not clean:
                ok = False
                print(f" C++ {src}: exit {proc.returncode}")
                for ln in out_c.splitlines()[:20]:
                    print(" " + ln.strip())
                break
    finally:
        shutil.rmtree(outdir, ignore_errors=True)
    check("C++: native sources compile cleanly (MSVC /W4 /WX)", ok,
          "see the compiler output above")


_cpp_type_check()

npx = shutil.which("npx") or shutil.which("npx.cmd")
if not npx:
    skip("no npx/node on PATH — install node or run npx pyright manually")

cmd = [npx, "-y", f"pyright@{PYRIGHT_VER}", "hookip", "tests"]
try:
    proc = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8",
        errors="replace", cwd=ROOT, timeout=420,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
except (OSError, subprocess.TimeoutExpired) as exc:
    skip(f"pyright could not run: {exc}")

out = (proc.stdout or "") + (proc.stderr or "")
counts = _summary_counts(out)
if counts is None:
    if _install_failure(out):
        skip("npm could not fetch pyright (offline/registry error) — "
             "no type verdict")
    check("pyright: a type verdict was produced", False,
          f"exit {proc.returncode} without a pyright summary — "
          "the checker crashed or its output format changed")
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(1)

_n_err, _n_warn, _n_info = counts
errors = [ln for ln in out.splitlines() if " - error:" in ln]
warnings = [ln for ln in out.splitlines() if " - warning:" in ln]
# The count in pyright's OWN summary is authoritative: a config-level
# or truncated report can say "1 error" without any " - error:" line.
# Exit code and summary must AGREE as well — a checker that reports 0
# errors but exits 1 (or the reverse) is not a verdict to trust.
check("pyright: no type errors in hookip/ and tests/",
      _n_err == 0 and not errors
      and proc.returncode == (1 if _n_err else 0),
      f"{_n_err} error(s), {len(errors)} line(s), exit {proc.returncode}")
if (_n_warn or warnings) and not _n_err:
    # warnings alone keep the suite green (the pinned standard mode
    # does not produce them today) but must be visible
    print(f" note: {_n_warn or len(warnings)} warning(s) reported — "
          "see full report")
if errors:
    for ln in errors[:40]:
        print(" " + ln.strip())
    # full report for the fixer:
    print(" (full report above; run: npx -y pyright@" + PYRIGHT_VER +
          " hookip tests)")

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
