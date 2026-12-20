"""Visual Studio static scan of the native helper - on demand.

`tests/test_types.py` runs the SAME passes as part of the release gate
(rule 3/6) and fails on any finding. This script exists for the other
direction: see every finding with its file, line, code and message in a
direct read, without running the battery:

    python tests\\vs_scan.py               # /W4 /WX compile + /analyze
    python tests\\vs_scan.py --no-analyze  # compiler warnings only (fast)
    python tests\\vs_scan.py <src> ...     # a specific file (default: both)

Exit code 0 only when every file compiles with no diagnostic; 1 when a
finding is printed; 2 when no C++ toolchain is available (nothing was
scanned - never reported as clean).

ONE summariser, ONE toolchain locator: both are defined in
tests/test_types.py, so this scan and the release gate can never
disagree about what a finding looks like or where Visual Studio lives.
That module runs the whole gate when executed, so its source is read
and only the helpers are compiled here - importing it would launch
pyright and every C++ pass first.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def gate_helpers():
    """The gate's C++ helpers as a module (source copied, nothing runs).

    The preamble keeps only the DEFINITIONS of the gate's own parsers
    (RESULTS/check/HERE/ROOT); their self-test `check(...)` calls belong
    to the gate and would print here as noise. Every other top-level
    statement in the C++ section is a self-test of the diagnostic reader
    and IS wanted - a scan whose parser is broken must say so.
    """
    src_path = os.path.join(HERE, "test_types.py")
    with open(src_path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    section_at = next(i for i, ln in enumerate(lines)
                      if ln.startswith("# C++ support"))
    # DROP WHOLE STATEMENTS, NOT THEIR FIRST LINE. The gate's self-tests are
    # `check(` calls, and most of them span several lines. Filtering on
    # `ln.startswith("check(")` kept every CONTINUATION line while dropping
    # the call that opened it, leaving orphaned fragments like
    # `      _summary_counts(...) == (0, 0, 0))` - an IndentationError that
    # made this scanner refuse to run at all ("cannot load the gate helpers
    # ... unexpected indent, line 77"). A statement continues while its
    # brackets are unbalanced, tracked with a bracket depth counter.
    preamble: list[str] = []
    head = lines[:section_at - 1]
    i = 0
    while i < len(head):
        ln = head[i]
        if ln.startswith("check(") or ln.strip() == "_install_failure(":
            # drop this statement INCLUDING its continuation lines: keep
            # consuming while the brackets opened here are still unbalanced
            depth = 0
            while i < len(head):
                cur = head[i]
                depth += (cur.count("(") + cur.count("[") + cur.count("{")
                          - cur.count(")") - cur.count("]") - cur.count("}"))
                i += 1
                if depth <= 0:
                    break
            continue
        preamble.append(ln)
        i += 1
    tail = lines[section_at - 1:]
    end = next(i for i, ln in enumerate(tail) if ln.startswith("_cpp_type_check()"))
    shim = "\n".join(preamble + tail[:end]) + "\n"
    try:
        code = compile(shim, src_path, "exec")
    except SyntaxError as exc:
        # THE SHIM MUST FAIL LOUDLY: a silently empty helper module would
        # make the scan report CLEAN without compiling anything.
        raise SystemExit(f"vs_scan: cannot load the gate helpers from "
                         f"{src_path} ({exc.msg}, line {exc.lineno}) - the "
                         "gate's C++ section changed shape; update "
                         "vs_scan.gate_helpers()")
    module = types.ModuleType("hookip_vs_scan_helpers")
    module.__dict__["__file__"] = src_path
    exec(code, module.__dict__)  # noqa: S102
    return module


def scan_with_msvc(gate, kind, tool, sources, analyze):
    outdir = tempfile.mkdtemp(prefix="hookip_vs_scan_")
    findings = 0
    try:
        for src in sources:
            name = os.path.basename(src)
            obj = os.path.join(outdir, name + ".obj")
            passes = [("compile /W4 /WX", "")]
            if analyze:
                passes.append(("static analysis /analyze", "/analyze "))
            for label, extra in passes:
                bat = os.path.join(outdir, "scan.bat")
                with open(bat, "w", encoding="utf-8") as fh:
                    fh.write("@echo off\r\n")
                    if kind == "vcvars":
                        fh.write(f'call "{tool}" x64 >nul\r\n')
                    fh.write(f'cl /nologo /std:c++17 /W4 /WX /EHsc {extra}/c '
                             f'/Fo"{obj}" "{src}"\r\n')
                    fh.write("exit /b %errorlevel%\r\n")
                proc = subprocess.run(
                    ["cmd", "/c", bat], cwd=ROOT, capture_output=True,
                    text=True, encoding="utf-8", errors="replace",
                    timeout=300,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                out = (proc.stdout or "") + (proc.stderr or "")
                diags = gate.summarize_cpp_diagnostics(out, limit=200)
                findings += len(diags)
                if proc.returncode == 0 and not diags:
                    print(f"PASS {name}: {label} - no diagnostic")
                    continue
                print(f"FINDINGS {name}: {label} (exit {proc.returncode})")
                for d in diags:
                    print("  " + d)
                if not diags:
                    for raw in out.splitlines()[:20]:
                        if raw.strip() and raw.strip() != name:
                            print("  " + raw.strip())
    finally:
        shutil.rmtree(outdir, ignore_errors=True)
    return findings


def scan_with_alt(gate, alt, sources):
    findings = 0
    for src in sources:
        proc = subprocess.run(
            [alt, "-std=c++17", "-Wall", "-Wextra", "-fsyntax-only", src],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=180,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = (proc.stdout or "") + (proc.stderr or "")
        diags = gate.summarize_cpp_diagnostics(out, limit=200)
        findings += len(diags)
        if proc.returncode == 0 and not diags:
            print(f"PASS {os.path.basename(src)}: -Wall -Wextra")
            continue
        print(f"FINDINGS {os.path.basename(src)} (exit {proc.returncode})")
        for d in diags:
            print("  " + d)
    return findings


def main(argv):
    analyze = "--no-analyze" not in argv
    sources = [a for a in argv if not a.startswith("--")]
    gate = gate_helpers()
    if not sources:
        sources = list(gate._CPP_BUILD_SOURCES)
    msvc = gate._msvc_command()
    if msvc is None:
        alt = gate._alt_cpp_compiler()
        if alt is None:
            print("SKIP Visual Studio scan: no MSVC, clang++ or g++ on this "
                  "machine - NOTHING was scanned.")
            return 2
        print(f"No Visual Studio found; scanning with {alt} instead.")
        findings = scan_with_alt(gate, alt, sources)
    else:
        kind, tool = msvc
        print(f"Toolchain: {tool}")
        findings = scan_with_msvc(gate, kind, tool, sources, analyze)
    print(f"\n{'CLEAN' if findings == 0 else 'FINDINGS'}: {findings} "
          f"diagnostic(s) in {len(sources)} file(s)")
    return 0 if findings == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
