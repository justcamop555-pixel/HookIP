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
    check("npm download failure SKIPS (never a silent pass)",
          code == 0 and "SKIP type check" in out
          and "npm could not fetch pyright" in out,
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

for fn in (test_summary_parsing, test_timeout_path, test_no_match,
           test_suites_exist, test_wpad_restore_uses_wininet):
    fn()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
