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


import types  # noqa: E402  (used by test_wpad_restore_uses_wininet)

for fn in (test_summary_parsing, test_timeout_path, test_no_match,
           test_suites_exist, test_wpad_restore_uses_wininet):
    fn()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
