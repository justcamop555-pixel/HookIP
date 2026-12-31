"""Tests for the test RUNNER itself (tests/run_all.py) — the harness that
finds problems must itself be tested, or a hung suite can silently kill
the whole battery (the uncaught TimeoutExpired bug this suite pins).

Pure logic — subprocess calls are mocked; no real suite is executed."""
import io
import os
import sys
import contextlib
import unittest.mock as mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)          # import run_all as a module

import importlib.util
_spec = importlib.util.spec_from_file_location("run_all", os.path.join(HERE, "run_all.py"))
if _spec is None or _spec.loader is None:
    raise ImportError("run_all.py could not be located — the harness "
                      "suite cannot run")
run_all = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_all)

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


def test_summary_parsing():
    f = run_all._nums
    check("normal summary parses", f("Summary: 1077/1077 passed") == (1077, 1077))
    check("failed summary parses", f("Summary: 3/40 passed") == (3, 40))
    check("crash placeholder parses to 0/0",
          f("Summary: 0/0 (no summary — crashed?)") == (0, 0))
    check("timeout placeholder parses to 0/0",
          f("Summary: 0/0 (TIMEOUT after 600 s — hung suite)") == (0, 0))
    check("garbage summary parses to 0/0", f("Summary: ??") == (0, 0))


def test_summary_integrity():
    """The runner must not trust a summary that contradicts the output.

    A suite that prints FAIL lines and then summarizes "5/5 passed" used
    to pass the whole battery (exit 0 + a == b was all the guard checked
    before the PASS/FAIL line count was compared)."""
    f = run_all._summary_integrity
    ok, note = f("PASS a\nPASS b\nSummary: 2/2 passed",
                 "Summary: 2/2 passed")
    check("integrity: matching PASS lines agree", ok and note == "",
          note)
    ok, note = f("PASS a\nFAIL b\nSummary: 2/2 passed",
                 "Summary: 2/2 passed")
    check("integrity: a printed FAIL cannot hide behind 2/2",
          ok is False and "suite bug" in note, note)
    ok, note = f("PASS a\nFAIL b\nPASS c\nSummary: 2/2 passed",
                 "Summary: 2/2 passed")
    check("integrity: a count mismatch is named with both numbers",
          ok is False and "2 PASS" in note and "1 FAIL" in note, note)
    ok, note = f("", "Summary: 0/0 (SKIP)")
    check("integrity: an empty suite output is not a mismatch",
          ok is True, note)
    ok, note = f("SKIP: no node\nSummary: 0/0 passed",
                 "Summary: 0/0 passed")
    check("integrity: a SKIP line is not counted as a check",
          ok is True, note)
    # PowerShell wraps a program's native stderr in four lines of its own
    # ("python : Traceback", "At line:...", "+ CategoryInfo", "+ Fully
    # QualifiedErrorId"). A suite that redirects its output into a file
    # gets Tk's "invalid command name" noise merged in, and those four
    # lines made a GREEN suite fail the battery.
    noisy = ("PASS a\nPASS b\n"
             "python : invalid command name \"123_timer\"\n"
             "At line:1 char:181\n"
             "+ ... python tests\\test_faq.py *> \"$env:TEMP\\out.txt\";\n"
             "+ CategoryInfo : NotSpecified: (...) [], RemoteException\n"
             "+ FullyQualifiedErrorId : NativeCommandError\n"
             "Summary: 2/2 passed")
    ok, note = f(noisy, "Summary: 2/2 passed")
    check("integrity: PowerShell's wrapper lines are not checks",
          ok is True, note)
    ok, note = f("PASS a\npython : boom\nSummary: 1/2 passed",
                 "Summary: 1/2 passed")
    check("integrity: the wrapper no longer hides a short count",
          ok is False and "summary says 1/2" in note, note)
    ok, note = f("PASS a\nFAIL b\npython : noise\nAt line:1 char:1\n"
                 "+ CategoryInfo : x\n+ FullyQualifiedErrorId : y\n"
                 "Summary: 2/2 passed", "Summary: 2/2 passed")
    check("integrity: a failing suite is still caught through the noise",
          ok is False and "1 FAIL" in note, note)
    # a suite that STATES its count is believed even when the merged
    # stream carries extra PASS-looking lines (native noise, PS suffixes)
    ok, note = f("PASS a\nPASS b\nPASS c\nChecks: 3\nSummary: 3/3 passed",
                 "Summary: 3/3 passed")
    check("integrity: a suite's own 'Checks: N' is believed",
          ok is True, note)
    ok, note = f("PASS a\nPASS b\nPASS c\nChecks: 9\nSummary: 3/3 passed",
                 "Summary: 3/3 passed")
    check("integrity: a stated count that disagrees is a suite bug",
          ok is False and "9 checks" in note, note)
    # A SUMMARY WITH NO PASS LINES IS NOT PROOF: a suite that only prints
    # "Summary: 5/5 passed" (no PASS/FAIL lines at all) used to pass because
    # there was "nothing to compare".
    ok, note = f("Summary: 5/5 passed", "Summary: 5/5 passed")
    check("integrity: a summary with no PASS lines is a suite bug",
          ok is False and "no PASS line" in note, note)
    ok, note = f("Checks: 5\nSummary: 5/5 passed", "Summary: 5/5 passed")
    check("integrity: a stated count with no PASS lines is a suite bug",
          ok is False and "no PASS line" in note, note)
    ok, note = f("PASS a\nSummary: 5/5 passed", "Summary: 5/5 passed")
    check("integrity: fewer PASS lines than claimed is still caught",
          ok is False and "1 PASS" in note, note)
    ok, note = f("Checks: 1\nPASS a\nSummary: 1/1 passed", "Summary: 1/1 passed")
    check("integrity: a stated count with its PASS line agrees",
          ok is True and note == "", note)
    # Two real suites (test_english.py, test_sleep_truth.py) indent their
    # result lines by two spaces. The guard only matched "PASS " at column 0,
    # so it saw no result lines at all for them and would have missed an
    # indented FAIL line too.
    ok, note = f("  PASS a\n  PASS b\nSummary: 2/2 passed",
                 "Summary: 2/2 passed")
    check("integrity: indented PASS lines are counted",
          ok is True and note == "", note)
    ok, note = f("  PASS a\n  FAIL b\nSummary: 2/2 passed",
                 "Summary: 2/2 passed")
    check("integrity: an indented FAIL cannot hide behind 2/2",
          ok is False and "1 FAIL" in note, note)


def test_timeout_path():
    """A hung suite must be recorded as a FAIL, not crash the runner —
    and every later suite plus the canary restore must still run."""
    buf = io.StringIO()
    with mock.patch.object(run_all.subprocess, "run",
                           lambda *a, **k: (_ for _ in ()).throw(
                               __import__("subprocess").TimeoutExpired(
                                   "python", 600))),                  mock.patch.object(
            run_all, "_real_proxy_snapshot", lambda: None),          contextlib.redirect_stdout(buf):
        rc = run_all.main(["test_perf.py"])   # a LIST: main(list(argv)) —
        # a bare string would iterate CHARACTERS ('t' matches every suite)
    out = buf.getvalue()
    check("timeout returns failure exit code", rc == 1, str(rc))
    check("timeout names the suite and its timeout",
          "test_perf.py" in out and "TIMEOUT after 600 s" in out, out[:400])
    check("timeout keeps the TOTAL line",
          "TOTAL:" in out and "FAILURES PRESENT" in out, out[:400])
    # the interpreter-failure path (OSError) is equally non-fatal
    buf2 = io.StringIO()
    with mock.patch.object(run_all.subprocess, "run",
                           lambda *a, **k: (_ for _ in ()).throw(
                               OSError("no python"))),                  mock.patch.object(
            run_all, "_real_proxy_snapshot", lambda: None),          contextlib.redirect_stdout(buf2):
        rc2 = run_all.main(["test_perf.py"])
    check("OSError returns failure exit code", rc2 == 1, str(rc2))
    check("OSError names the reason",
          "could not run" in buf2.getvalue(), buf2.getvalue()[:400])


def test_no_match():
    check("unknown suite argument returns 2",
          run_all.main(["no_such_suite"]) == 2)
    # a bare string argv must be ONE token (char iteration of 'h' used
    # to match test_harness.py and recurse into itself)
    check("string argv is treated as one token",
          run_all.main("no_such_suite") == 2)


def test_suites_exist():
    for s in run_all.SUITES:
        check(f"suite file exists: {s}",
              os.path.isfile(os.path.join(HERE, s)), s)
    # THE OTHER DIRECTION: a test_*.py written but never listed in SUITES
    # runs NOWHERE — its checks never execute and the battery still says
    # green. Only real suites count (helpers/tools are not test_*).
    listed = set(run_all.SUITES)
    orphans = sorted(
        n for n in os.listdir(HERE)
        if n.startswith("test_") and n.endswith(".py") and n not in listed)
    check("every test_*.py in tests/ is in the battery", not orphans,
          str(orphans))
    check("the battery list has no duplicate suite",
          len(run_all.SUITES) == len(listed),
          str(len(run_all.SUITES) - len(listed)))


def _mkproc(stdout, rc):
    import types as _t
    return _t.SimpleNamespace(stdout=stdout, stderr="", returncode=rc)


def test_false_positive_guards():
    """The runner must not trust the exit code alone: a suite that exits 0
    while its own output says 0/3 (a lost sys.exit), or that prints NO
    summary at all, is a SUITE BUG and must be reported FAIL."""
    import tempfile as _tf
    d = _tf.mkdtemp()
    try:
        with open(os.path.join(d, "test_fake_liar.py"), "w",
                  encoding="utf-8") as fh:
            fh.write("print('Summary: 0/3 passed')\n")   # exits 0 implicitly
        with open(os.path.join(d, "test_fake_silent.py"), "w",
                  encoding="utf-8") as fh:
            fh.write("print('no summary here')\n")
        with open(os.path.join(d, "test_fake_empty.py"), "w",
                  encoding="utf-8") as fh:
            fh.write("print('Summary: 0/0 passed')\n")   # no checks, no SKIP
        with open(os.path.join(d, "test_fake_skip.py"), "w",
                  encoding="utf-8") as fh:
            fh.write("print('SKIP reason')\n"
                     "print('Summary: 0/0 passed')\n")  # legitimate skip
        outs = {"liar": "Summary: 0/3 passed\n",
                "silent": "no summary here\n",
                "empty": "Summary: 0/0 passed\n",
                "skip": "SKIP reason\nSummary: 0/0 passed\n"}
        buf = io.StringIO()
        names = ["test_fake_liar.py", "test_fake_silent.py",
                 "test_fake_empty.py", "test_fake_skip.py"]
        with mock.patch.object(run_all, "SUITES", names), \
             mock.patch.object(run_all, "HERE", d), \
             mock.patch.object(run_all.subprocess, "run",
                               lambda *a, **k: _mkproc(
                                   next(v for n, v in outs.items()
                                        if n in str(a)), 0)), \
             mock.patch.object(run_all, "_real_proxy_snapshot", lambda: None), \
             contextlib.redirect_stdout(buf):
            rc = run_all.main(names)
        out = buf.getvalue()
        check("exit-0 liar summary is a FAIL, not a PASS",
              rc == 1 and "test_fake_liar.py" in out and "suite bug" in out,
              out[:500])
        check("missing-summary suite is also a FAIL",
              "test_fake_silent.py" in out and out.count("FAIL") >= 2,
              out[:500])
        check("0/0 WITHOUT a SKIP label is a FAIL (suite ran nothing)",
              "test_fake_empty.py" in out
              and "suite ran nothing" in out, out[:600])
        check("a labeled SKIP stays a PASS",
              "test_fake_skip.py" in out
              and not any("test_fake_skip.py" in ln and "FAIL" in ln
                          for ln in out.splitlines()), out[:600])
    finally:
        import shutil as _sh
        _sh.rmtree(d, ignore_errors=True)

test_false_positive_guards()


def test_wpad_restore_uses_wininet():
    """_restore_wpad_flag must go through the WinINET flags (the registry
    blob alone gets reverted by WinINET's next flush)."""
    recorded = []
    fake_wpx = types.SimpleNamespace(
        _conn_flags=lambda: 0x9,
        _set_conn_flags=lambda f: recorded.append(f))
    with mock.patch.dict(sys.modules, {"hookip.winproxy": fake_wpx}),          mock.patch.object(run_all.sys, "path",
                             [""]):
        run_all._restore_wpad_flag(r"Software\Microsoft\X", True)
    check("WPAD restore writes flags through winproxy",
          len(recorded) == 1 and recorded[0] & 0x08, str(recorded))


import shutil  # noqa: E402
import types  # noqa: E402  (used by test_wpad_restore_uses_wininet)


def test_types_evidence_guard():
    """test_types.py once treated ANY exit-1 output with no '- error:'
    lines as a CLEAN PASS — but a failed npx download (offline machine,
    E404, registry blocked by the school network) also exits 1, so the
    type check could turn into a lying green. A verdict now REQUIRES
    pyright's own summary line; a download failure SKIPs. Drive the
    real module logic with a mocked subprocess — no node needed."""
    import subprocess as _sp
    import contextlib as _cl
    import importlib.util as _ilu

    def _run_module(stdout, rc):
        spec = _ilu.spec_from_file_location(
            "test_types_under_test", os.path.join(HERE, "test_types.py"))
        if spec is None or spec.loader is None:
            raise ImportError("test_types.py could not be located")
        mod = _ilu.module_from_spec(spec)
        buf = io.StringIO()
        code = None
        with mock.patch.object(_sp, "run",
                               lambda *a, **k: _mkproc(stdout, rc)), \
             _cl.redirect_stdout(buf):
            try:
                spec.loader.exec_module(mod)
            except SystemExit as e:
                code = e.code
        return code, buf.getvalue()

    # the npm-failure shape: exit 1, 'npm error' lines, NO pyright summary
    code, out = _run_module(
        "npm error code E404\nnpm error 404 Not Found\n", 1)
    # THE ASSERTION IS THE SKIP, NOT THE EXIT CODE. This used to demand
    # `code == 0`, which was never the property under test and only held
    # while the mock happened to satisfy the C++ gate too: the mock returns
    # "npm error" for EVERY subprocess.run call, so test_types.py's C++
    # build (vswhere, cmd, cl) legitimately FAILS, the module exits 1, and
    # this check failed on a machine where it had nothing to do with npm.
    # Measured: FAIL on every run, while the buffer it inspected already
    # contained both required phrases.
    # What must hold is that the npm failure becomes a VISIBLE SKIP and
    # never a silent green or a bogus type verdict.
    check("npm download failure SKIPS (never a silent pass)",
          "SKIP type check" in out
          and "npm could not fetch pyright" in out
          and "PASS pyright: no type errors" not in out,
          f"code={code} out={out[:300]}")

    # A checker crash WITHOUT a summary is a tool failure, not an npm
    # download problem: it must FAIL the gate, never become a SKIP.
    code, out = _run_module("some garbage output\n", 1)
    check("exit 1 WITHOUT a pyright summary FAILS the gate",
          code == 1 and "type verdict was produced" in out,
          f"code={code} out={out[:300]}")

    # a clean pyright run: summary present, exit 0 -> PASS
    code, out = _run_module(
        "0 errors, 0 warnings, 0 informations\n", 0)
    check("clean pyright summary PASSES",
          code == 0 and "PASS pyright: no type errors" in out,
          f"code={code} out={out[:300]}")

    # real findings: summary present, exit 1 -> FAIL with the lines shown
    code, out = _run_module(
        "hookip\\x.py:1:1 - error: Cannot assign\n"
        "1 error, 0 warnings, 0 informations\n", 1)
    check("pyright findings FAIL the suite",
          code == 1 and "FAIL pyright" in out and "Cannot assign" in out,
          f"code={code} out={out[:300]}")

    # A summary ERROR COUNT with no " - error:" line (config-level or
    # truncated report) is still a failure - the old parser only looked
    # at error lines and would have called this clean.
    code, out = _run_module(
        "1 error, 0 warnings, 0 informations\n", 0)
    check("summary error count fails even without error lines",
          code == 1 and "FAIL pyright" in out,
          f"code={code} out={out[:300]}")


if shutil.which("npx") or shutil.which("npx.cmd"):
    # the evidence-guard test imports test_types.py, whose npx-existence
    # branch differs without node; on a no-node box the real suite skips
    # anyway, so these checks only run where they can be meaningful
    test_types_evidence_guard()
else:
    print("SKIP test_types evidence guard: no npx/node on PATH")

def test_no_absolute_checkout_paths():
    """A suite must find the repo from its OWN __file__, not a machine path.

    Measured: 17 suites hard-coded `C:\\Users\\<maintainer>\\...\\HookIP`
    in `sys.path.insert` / `REPO` / `ROOT`. `run_all.py` starts each suite
    with cwd=ROOT but sys.path[0] is the SCRIPT's folder (tests/), and its
    PYTHONPATH carries only _netblock/_keyiso - so on any clone at another
    path (CONTRIBUTING: "git clone ... anywhere") those imports failed and
    the battery's own suites could not run. The gate: no `tests/*.py` may
    name a checkout path under a user-profile folder."""
    import re
    pat = re.compile(
        r"[A-Za-z]:\\?Users\\?[^\"'\s]+.*?HookIP"            # C:\Users\x\...\HookIP
        r"|(?:/Users/|/home/)[^\"'\s]+/[^\"'\s]*HookIP")     # POSIX clones
    bad = []
    for name in sorted(os.listdir(HERE)):
        if not name.endswith(".py") or name == os.path.basename(__file__):
            continue
        p = os.path.join(HERE, name)
        try:
            txt = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for i, line in enumerate(txt.splitlines(), 1):
            s = line.strip()
            if s.startswith("#") or "sys.path" in s or "REPO" in s \
                    or "ROOT" in s or "Popen" in s or "run(" in s:
                if pat.search(line):
                    bad.append(f"{name}:{i}")
    check("no tests/*.py hard-codes a checkout path under a user profile",
          not bad, ", ".join(bad[:5]))
    # the check itself sees a planted path: the pattern is not vacuous
    check("the checkout-path pattern matches a planted path",
          bool(pat.search('sys.path.insert(0, r"C:\\Users\\x\\Desktop\\HookIP")'))
          and bool(pat.search('REPO = "/home/ci/HookIP"')), "")


def test_repo_hygiene():
    """Two whole-repo invariants that no single feature suite owns:

    * every test file imports ONLY the standard library or a local
      project/helper module (no third-party test dependency can creep in
      and break a clean machine);
    * shipped Python code contains no `assert` statements - `python -O`
      (and frozen builds with optimization) strips them, turning an
      internal guard into a silent no-op.
    """
    import ast
    std = set(sys.stdlib_module_names)
    local = {n[:-3] for n in os.listdir(HERE) if n.endswith(".py")}
    local.update({"hookip", "run_hookip"})
    bad_imports = []
    for name in sorted(os.listdir(HERE)):
        if not (name.startswith("test_") and name.endswith(".py")):
            continue
        p = os.path.join(HERE, name)
        try:
            tree = ast.parse(open(p, encoding="utf-8").read(), filename=name)
        except (OSError, SyntaxError) as exc:
            bad_imports.append(f"{name}: {type(exc).__name__}")
            continue
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                    and node.module:
                mods = [node.module.split(".")[0]]
            for m in mods:
                if m not in std and m not in local:
                    bad_imports.append(
                        f"{name}:{getattr(node, 'lineno', 0)} {m}")
    check("hygiene: every test imports only stdlib or local modules",
          not bad_imports, "; ".join(bad_imports[:8]))
    pkg = os.path.join(ROOT, "hookip")
    asserts = []
    for name in sorted(os.listdir(pkg)):
        if not name.endswith(".py"):
            continue
        p = os.path.join(pkg, name)
        tree = ast.parse(open(p, encoding="utf-8").read(), filename=name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                asserts.append(f"{name}:{node.lineno}")
    check("hygiene: shipped code has no assert statements (stripped by -O)",
          not asserts, "; ".join(asserts[:8]))


for fn in (test_summary_parsing, test_summary_integrity, test_timeout_path,
           test_no_match, test_suites_exist, test_wpad_restore_uses_wininet,
           test_no_absolute_checkout_paths, test_repo_hygiene):
    fn()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
