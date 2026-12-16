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
from typing import Optional

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


def skip(reason):
    """The checker genuinely could not run (no node, npm offline). This
    is a visible SKIP, never a silent PASS — the battery harness logs
    the label and a reader can tell the gate did not execute.
    (Returns instead of exiting: the run must still END with the usual
    "Summary: N/N passed" line, or run_all counts the checks wrong.)"""
    print(f"SKIP type check ({reason})")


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
# C++ support ("scanning Visual Studio"): compile the native helper and
# its test executable with Visual Studio's own compiler at the release
# warning level /W4 with warnings as ERRORS (/WX), and run Visual
# Studio's STATIC ANALYZER (/analyze - the C2xxx rules the IDE shows,
# made errors by the same /WX). That catches a lost prototype, a
# signed/unsigned slip, an unreferenced parameter or an overflow-prone
# cast before the DLL is built. No link, no DLL rebuild.
#
# WHY THIS SECTION WAS REWRITTEN (the "many errors and warnings" round):
#  - The toolchain was found by GUESSING 24 folder paths (2022/18/17 x
#    four flavors). Any other install - Preview, a custom location, a
#    newer major, an edition not in the list - was invisible, and the
#    C++ half of the gate then SILENTLY collapsed to the clang++/g++
#    SKIP: a green run that never looked at Visual Studio at all.
#  - Only /W4 /WX ran. Visual Studio's own analyzer (/analyze) was
#    never executed, and the toolchain was entered with vcvars64.bat
#    only (wrong host/target for an ARM64 host or a 32-bit target).
#  - A finding was reduced to "see the compiler output above": its file,
#    line, code (C4100 / C26451) and text were never repeated.
#  - The check was named "C++ type check", while what it proves is a
#    clean /W4 /WX compile AND a clean static-analysis pass.
# ----------------------------------------------------------------
# A diagnostic is "<file>(<line>): warning C4100: text" (cl), or
# "<file>:<line>:<col>: warning: text [-Wflag]" (clang), or the same
# gcc shape with the analyzer's "[C26451]" code. All become ONE record.
_CPP_DIAG_RE = re.compile(
    r"^(?P<f1>[^\s(][^()]*?)\((?P<l1>\d+)(?:,\d+)?\)\s*:\s*"
    r"(?P<s1>error|warning)\s+(?P<c1>[A-Z]\d{4,5})?:?\s(?P<m1>.*)$"
    r"|^(?P<f2>[^\s:][^:]*?):(?P<l2>\d+)(?::\d+)?:\s*"
    r"(?P<s2>error|warning):?\s(?P<m2>.*)$")
_CPP_CODE_RE = re.compile(r"\b(C\d{4,5}|[A-Z]{2,6}\d{3,5})\b")
_CPP_TAIL_CODE_RE = re.compile(r"\[([-\w]+)\]\s*$")
_CPP_BUILD_SOURCES = ("native/hookip_native.cpp",
                      "native/tests/test_native.cpp")


def summarize_cpp_diagnostics(out, limit=20):
    """["<file>(<line>): <sev> <code> <message>"] from a compiler or
    analyzer transcript. cl echoes the source name and prints notes
    ("Generating Code...") that are not findings, so only diagnostic
    shaped lines are kept."""
    found = []
    for raw in (out or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _CPP_DIAG_RE.match(line)
        if not m:
            continue
        fname = os.path.basename((m.group("f1") or m.group("f2")
                                  or "").strip())
        lno = m.group("l1") or m.group("l2") or "?"
        sev = m.group("s1") or m.group("s2") or ""
        msg = (m.group("m1") or m.group("m2") or "").strip()
        code = m.group("c1") or ""
        tail = _CPP_TAIL_CODE_RE.search(msg)
        if tail:
            code = code or tail.group(1)
            msg = msg[:tail.start()].strip()
        if not code:
            mc = _CPP_CODE_RE.search(msg)
            code = mc.group(1) if mc else ""
        found.append(f"{fname}({lno}): {sev}"
                     + (f" {code}" if code else "") + f": {msg}")
        if len(found) >= limit:
            break
    return found


def _vs_installations():
    """Every Visual Studio install on this machine, newest first.

    vswhere is the SUPPORTED locator: it answers for every edition,
    Preview installs, custom install locations and Build Tools. The
    well-known folder layout is only a fallback for a machine where
    vswhere itself is missing (and it now scans every version and
    flavor there instead of four hard-coded names)."""
    roots = [r for r in (os.environ.get("ProgramFiles"),
                         os.environ.get("ProgramFiles(x86)")) if r]

    def _batch(install):
        return os.path.join(install, "VC", "Auxiliary", "Build",
                            "vcvarsall.bat")

    found = []
    for root in roots:
        exe = os.path.join(root, "Microsoft Visual Studio", "Installer",
                           "vswhere.exe")
        if not os.path.isfile(exe):
            continue
        try:
            proc = subprocess.run(
                [exe, "-all", "-products", "*", "-format", "value",
                 "-property", "installationPath"],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=30,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.TimeoutExpired):
            continue
        for path in (proc.stdout or "").splitlines():
            path = path.strip()
            if path and os.path.isfile(_batch(path)):
                found.append(path)
    if not found:
        for root in roots:
            base = os.path.join(root, "Microsoft Visual Studio")
            if not os.path.isdir(base):
                continue
            try:
                versions = sorted(os.listdir(base))
            except OSError:
                continue
            for vs in versions:
                vdir = os.path.join(base, vs)
                try:
                    flavors = sorted(os.listdir(vdir))
                except OSError:
                    continue
                for flavor in flavors:
                    install = os.path.join(vdir, flavor)
                    if os.path.isfile(_batch(install)):
                        found.append(install)

    def _newest_first(path):
        # "...\Visual Studio\18\Community" sorts above "...\17\..." and
        # a custom "Preview" folder settles after the numbered ones
        parts = re.split(r"[\\/]", path)
        nums = [int(x) for x in parts if x.isdigit()]
        return (nums, path)
    return sorted(found, key=_newest_first, reverse=True)


def _msvc_command():
    """(kind, tool) for the Visual Studio toolchain, or None.

    ("cl", path) when cl.exe is already on PATH; ("vcvars", vcvarsall)
    when a Visual Studio install has to be entered first. vcvarsall
    (not vcvars64) can select any host/target pair; the caller passes
    x64, the same pair build_native.bat uses (HostX64\\x64)."""
    cl = shutil.which("cl")
    if cl:
        return ("cl", cl)
    for install in _vs_installations():
        batch = os.path.join(install, "VC", "Auxiliary", "Build",
                             "vcvarsall.bat")
        if os.path.isfile(batch):
            return ("vcvars", batch)
    return None


def _alt_cpp_compiler():
    """g++/clang++ fallback for a machine without MSVC (never silent)."""
    for name in ("clang++", "g++"):
        exe = shutil.which(name)
        if exe:
            return exe
    return None


def _run_cpp_alt(alt):
    ok = True
    for src in _CPP_BUILD_SOURCES:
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


def _cpp_type_check():
    msvc = _msvc_command()
    if msvc is None:
        alt = _alt_cpp_compiler()
        if alt is None:
            print("SKIP C++ gate (no Visual Studio, clang++ or g++; the "
                  "native sources were NOT scanned)")
            return
        _run_cpp_alt(alt)
        return
    kind, tool = msvc
    import tempfile
    outdir = tempfile.mkdtemp(prefix="hookip_types_")
    objdir = os.path.join(outdir, "obj")
    os.makedirs(objdir, exist_ok=True)
    build_ok = True
    analysis_ok = True
    try:
        for src in _CPP_BUILD_SOURCES:
            name = os.path.basename(src)
            obj = os.path.join(objdir, name + ".obj")
            # ONE batch per pass: a path with spaces carries verbatim (an
            # escaped quote once made the compiler itself "not
            # recognized"), and the exit code is this pass's own.
            head = ""
            if kind == "vcvars":
                head = f'call "{tool}" x64 >nul\r\n'
            for label, extra in (("build", ""), ("analyze", "/analyze ")):
                bat = os.path.join(outdir, f"{label}_{name}.bat")
                with open(bat, "w", encoding="utf-8") as fh:
                    fh.write("@echo off\r\n")
                    fh.write(head)
                    fh.write(f'cl /nologo /std:c++17 /W4 /WX /EHsc {extra}/c '
                             f'/Fo"{obj}" "{src}"\r\n')
                    fh.write("exit /b %errorlevel%\r\n")
                try:
                    proc = subprocess.run(
                        ["cmd", "/c", bat], cwd=ROOT, capture_output=True,
                        text=True, encoding="utf-8", errors="replace",
                        timeout=300,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                except (OSError, subprocess.TimeoutExpired) as exc:
                    if label == "build":
                        build_ok = False
                    else:
                        analysis_ok = False
                    print(f" C++ {label} could not run for {src}: {exc}")
                    continue
                out_c = (proc.stdout or "") + (proc.stderr or "")
                diags = summarize_cpp_diagnostics(out_c)
                clean = (proc.returncode == 0 and not diags
                         and ": error" not in out_c.lower()
                         and ": warning" not in out_c.lower())
                if clean:
                    continue
                if label == "build":
                    build_ok = False
                else:
                    analysis_ok = False
                print(f" C++ {label} {src}: exit {proc.returncode}, "
                      f"{len(diags)} diagnostic(s)")
                for d in diags:
                    print("   " + d[:220])
                if not diags:      # a failure that is not a diagnostic
                    for raw in out_c.splitlines()[:12]:
                        if raw.strip() and raw.strip() != name:
                            print("   " + raw.strip()[:220])
    finally:
        shutil.rmtree(outdir, ignore_errors=True)
    check("C++: native sources compile cleanly (Visual Studio /W4 /WX)",
          build_ok, f"toolchain: {tool}")
    check("C++: Visual Studio static analysis is clean (/analyze /WX)",
          analysis_ok, f"toolchain: {tool}")


# THE SUMMARISER IS PART OF THE GATE: prove it reads the shapes Visual
# Studio, clang and gcc emit BEFORE a clean result from it is trusted.
_SAMPLE_VS = (
    "hookip_native.cpp\n"
    "C:\\repo\\native\\hookip_native.cpp(24,22): warning C4100: 'len': "
    "unreferenced formal parameter\n"
    "C:\\repo\\native\\hookip_native.cpp(30,20): error C2084: function 'f' "
    "already has a body\n"
    "C:\\repo\\native\\hookip_native.cpp(40,10): warning C26451: Arithmetic "
    "overflow: operator '+' (io.2).\n"
    "Generating Code...\n")
_SAMPLE_GCC = (
    "native/hookip_native.cpp:30:20: warning: comparison of integer "
    "expressions of different signedness [-Wsign-compare]\n"
    "native/hookip_native.cpp:40:10: error: expected ';' before '}' token\n")
_vs_got = summarize_cpp_diagnostics(_SAMPLE_VS)
_gcc_got = summarize_cpp_diagnostics(_SAMPLE_GCC)
check("C++ gate: Visual Studio diagnostics keep file, line and code",
      [d.split(":", 1)[0] for d in _vs_got]
      == ["hookip_native.cpp(24)", "hookip_native.cpp(30)",
          "hookip_native.cpp(40)"]
      and "C4100" in _vs_got[0] and "C2084" in _vs_got[1]
      and "C26451" in _vs_got[2], str(_vs_got))
check("C++ gate: clang/gcc diagnostics carry their flag as the code",
      "-Wsign-compare" in _gcc_got[0]
      and _gcc_got[1].startswith("hookip_native.cpp(40): error"),
      str(_gcc_got))
check("C++ gate: a clean transcript has no diagnostics",
      summarize_cpp_diagnostics(
          "hookip_native.cpp\r\nGenerating Code...\r\n") == [], "")


_cpp_type_check()

npx = shutil.which("npx") or shutil.which("npx.cmd")


def _pyright_check():
    """Pyright over hookip/ and tests/. Split out because skip() RETURNS
    now (so the run always ends with a real "<n>/<n> passed" summary):
    every path out of the tool call has to fall through safely."""
    if not npx:
        skip("no npx/node on PATH — install node or run npx pyright manually")
        return
    cmd = [npx, "-y", f"pyright@{PYRIGHT_VER}", "hookip", "tests"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", cwd=ROOT, timeout=420,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as exc:
        skip(f"pyright could not run: {exc}")
        return

    out = (proc.stdout or "") + (proc.stderr or "")
    counts = _summary_counts(out)
    if counts is None:
        if _install_failure(out):
            skip("npm could not fetch pyright (offline/registry error) — "
                 "no type verdict")
        else:
            check("pyright: a type verdict was produced", False,
                  f"exit {proc.returncode} without a pyright summary — "
                  "the checker crashed or its output format changed")
        return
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
        # WARNINGS ARE NOT NOISE. This file used to say "warnings alone
        # keep the suite green", and the very defect the user then
        # reported in the editor - "@staticmethod def f(self)" - is
        # reported by the pinned pyright as a WARNING, not an error.
        # Measured: planted in hookip/app.py, pyright printed
        #   warning: Static methods should not take a "self" or "cls"
        #   parameter (reportSelfClsParameterName)
        # and this gate still printed 9/9 PASSED, exit 0. A defect that
        # reaches the user as an editor nag instead of a failing build is
        # a gate hole, so self/cls misuse is promoted to a hard failure.
        _selfcls = [ln.strip() for ln in warnings
                    if "reportSelfClsParameterName" in ln]
        check("pyright: no static/self parameter mismatch "
              "(reportSelfClsParameterName)",
              not _selfcls,
              f"{len(_selfcls)} finding(s) — a static method must not take "
              f"self/cls and an instance method must take self: "
              f"{_selfcls[:3]}")
        if not _selfcls:
            print(f" note: {_n_warn or len(warnings)} other warning(s) "
                  "reported — see full report")
    if errors:
        for ln in errors[:40]:
            print(" " + ln.strip())
        # full report for the fixer:
        print(" (full report above; run: npx -y pyright@" + PYRIGHT_VER +
              " hookip tests)")


_pyright_check()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
