"""The battery's run record and the app-data isolation backstop.

The runner writes one JSON record per run (per suite: PASS/FAIL, checks,
seconds, skips) under tests/_runs (gitignored; HOOKIP_TEST_RUN_DIR
overrides it), and the injected sitecustomize redirects
%LOCALAPPDATA%\\HookIP to a private Temp folder so a suite that never
sandboxes itself cannot read, write, quarantine or harden the user's
real settings folder.

These checks drive run_all's helpers with mocks - no real suite is
executed and the user's folder is never written."""
import importlib.util
import contextlib
import io
import json
import os
import sys
import tempfile
import types
import unittest.mock as mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

_spec = importlib.util.spec_from_file_location(
    "run_all_delivered", os.path.join(HERE, "run_all.py"))
if _spec is None or _spec.loader is None:
    raise ImportError("run_all.py could not be located")
run_all = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_all)

FAILED = []
TOTAL = 0


def check(name, cond, detail=""):
    global TOTAL
    TOTAL += 1
    print(("PASS " if cond else "FAIL ") + name
          + (("  " + str(detail)) if (detail and not cond) else ""))
    if not cond:
        FAILED.append(name)


def _mkproc(stdout, rc=0):
    return types.SimpleNamespace(stdout=stdout, stderr="", returncode=rc)


def test_record_is_written():
    """A green run writes ONE readable JSON record with the suite's own
    numbers - and prints the path it went to."""
    d = tempfile.mkdtemp(prefix="hk_record_test_")
    try:
        out = "PASS a\nPASS b\nSummary: 2/2 passed\n"
        with mock.patch.object(run_all, "SUITES", ["test_a.py", "test_b.py"]), \
             mock.patch.object(run_all, "HERE", d), \
             mock.patch.dict(os.environ, {run_all._RUN_DIR_OVERRIDE: d}), \
             mock.patch.object(run_all.subprocess, "run",
                               lambda *a, **k: _mkproc(out)), \
             mock.patch.object(run_all, "_real_proxy_snapshot",
                               lambda: None):
            os.makedirs(d, exist_ok=True)
            for name in ("test_a.py", "test_b.py"):
                open(os.path.join(d, name), "w").close()
            _quiet = io.StringIO()
            with contextlib.redirect_stdout(_quiet):
                rc = run_all.main(["test_a.py", "test_b.py"])
        files = [n for n in os.listdir(d) if n.startswith("run-")]
        check("record: one record file is written", len(files) == 1,
              f"{len(files)} files in {os.listdir(d)}")
        rec = json.load(open(os.path.join(d, files[0]), encoding="utf-8"))
        check("record: schema + verdict", rec.get("schema") == 1
              and rec.get("ok") is True, str(rec)[:200])
        check("record: suite verdicts and counts",
              rec["suite_count"] == 2 and rec["checks_passed"] == 4
              and rec["checks_total"] == 4 and rec["failed"] == [],
              str(rec)[:200])
        check("record: per-suite detail present",
              all({"suite", "ok", "passed", "total", "seconds", "skipped",
                   "summary"} <= set(s) for s in rec["suites"]),
              str(rec["suites"][:1])[:200])
        check("record: the run's own exit code is 0", rc == 0, str(rc))
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)


def test_record_names_the_failed_suite():
    d = tempfile.mkdtemp(prefix="hk_record_fail_")
    try:
        outs = {"test_a.py": "PASS a\nSummary: 1/1 passed\n",
                "test_b.py": "PASS a\nFAIL b\nSummary: 1/2 passed\n"}
        with mock.patch.object(run_all, "SUITES", ["test_a.py", "test_b.py"]), \
             mock.patch.object(run_all.subprocess, "run",
                               lambda *a, **k: _mkproc(
                                   outs[next(n for n in outs if n in str(a))],
                                   0 if "test_a.py" in str(a) else 1)), \
             mock.patch.object(run_all, "HERE", d), \
             mock.patch.dict(os.environ, {run_all._RUN_DIR_OVERRIDE: d}), \
             mock.patch.object(run_all, "_real_proxy_snapshot",
                               lambda: None):
            for name in ("test_a.py", "test_b.py"):
                open(os.path.join(d, name), "w").close()
            _quiet = io.StringIO()
            with contextlib.redirect_stdout(_quiet):
                rc = run_all.main(["test_a.py", "test_b.py"])
        files = [n for n in os.listdir(d) if n.startswith("run-")]
        rec = json.load(open(os.path.join(d, files[0]), encoding="utf-8"))
        check("record: a failed run is ok=False", rec["ok"] is False, str(rec)[:120])
        check("record: the failed suite is named",
              rec["failed"] == ["test_b.py"], rec["failed"])
        check("record: the failing suite keeps its 1/2 count",
              rec["suites"][1]["passed"] == 1
              and rec["suites"][1]["total"] == 2, str(rec["suites"][1]))
        check("record: the failing check lines are kept",
              rec.get("failures", {}).get("test_b.py") == ["FAIL b"],
              str(rec.get("failures")))
        check("record: exit code is 1", rc == 1, str(rc))
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)


def test_record_override_disables_or_redirects():
    """HOOKIP_TEST_RUN_DIR="" disables the record; a path redirects it."""
    with mock.patch.dict(os.environ, {run_all._RUN_DIR_OVERRIDE: ""}):
        check("record: empty override -> no dir (no record)", run_all._run_dir() is None,
              str(run_all._run_dir()))
    with mock.patch.dict(os.environ, {run_all._RUN_DIR_OVERRIDE: r"X:\hk"}):
        check("record: explicit override is used",
              run_all._run_dir() == r"X:\hk", run_all._run_dir())
    with mock.patch.dict(os.environ, {"LOCALAPPDATA": r"L:\base"}), \
         mock.patch.object(run_all, "__name__", "__main__"):
        os.environ.pop(run_all._RUN_DIR_OVERRIDE, None)
        got = run_all._run_dir()
    check("record: default lives under tests/_runs (never the user's folder)",
          got == os.path.join(run_all.HERE, "_runs")
          and "LOCALAPPDATA" not in (got or ""), got)
    with mock.patch.dict(os.environ, {"LOCALAPPDATA": r"L:\base"}), \
         mock.patch.object(run_all, "__name__", "run_all_delivered"):
        os.environ.pop(run_all._RUN_DIR_OVERRIDE, None)
        check("record: a mocked main() call writes no record by default",
              run_all._run_dir() is None, str(run_all._run_dir()))
    rec = run_all._build_record(
        [("test_x.py", "Summary: 3/4 passed", 1.25, False, 2)], 100.0, 101.5,
        False, 2, False)
    check("record: totals mirror the suite rows",
          rec["checks_passed"] == 3 and rec["checks_total"] == 4
          and rec["skipped"] == 2 and rec["seconds"] == 1.5
          and rec["failed"] == ["test_x.py"], str(rec)[:200])


def test_data_isolation_helper():
    """The backstop's pure helper: ONLY the real app folder is redirected."""
    iso = os.path.join(HERE, "_keyiso", "sitecustomize.py")
    src = open(iso, encoding="utf-8").read()
    check("isolation: the generated backstop has the data folder redirect",
          "hookip_data_isolation" in src and "hookip.config" in src, "")
    ns: dict[str, object] = {"__name__": "_hk_iso_under_test"}
    exec(compile(src, iso, "exec"), ns)
    from typing import Any, Callable
    f: Callable[..., Any] = ns["hookip_data_isolation"]  # type: ignore[assignment]
    assert callable(f)
    la = r"C:\Users\someone\AppData\Local"
    real = os.path.join(la, "HookIP")
    app, path = f(real, os.path.join(real, "settings.json"), la,
                  r"C:\Temp\hookip_suite_data_1")
    check("isolation: the real data folder is redirected",
          app == r"C:\Temp\hookip_suite_data_1"
          and path == os.path.join(r"C:\Temp\hookip_suite_data_1",
                                   "settings.json"), f"{app} {path}")
    # a suite's own sandbox is NOT touched
    sand = tempfile.mkdtemp(prefix="hk_iso_sandbox_")
    try:
        app2, path2 = f(sand, os.path.join(sand, "settings.json"), la,
                        r"C:\Temp\hookip_suite_data_1")
        check("isolation: a suite's own sandbox is kept",
              app2 == sand and path2 == os.path.join(sand, "settings.json"),
              f"{app2} {path2}")
    finally:
        import shutil
        shutil.rmtree(sand, ignore_errors=True)
    keyf: Callable[..., Any] = ns["hookip_key_isolation"]  # type: ignore[assignment]
    assert callable(keyf)
    check("isolation: the key backstop still redirects the real registry key",
          keyf("Software\\HookIP", None,
               r"C:\Temp\k")[0]
          == "Software\\HookIPTest\\SuiteBackstop"
          and "hookip_key_isolation" in src, "")
    # run_all's literal and the generated file must be the same text
    check("isolation: run_all._KEY_ISOLATION matches the file on disk",
          run_all._KEY_ISOLATION == src,
          "run_all literal and tests/_keyiso/sitecustomize.py differ")


def test_real_import_is_isolated():
    """A fresh interpreter with the backstop on PYTHONPATH must see the
    redirected APP_DIR/SETTINGS_PATH - not %LOCALAPPDATA%\\HookIP."""
    import subprocess
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        (os.path.join(HERE, "_netblock"), os.path.join(HERE, "_keyiso")))
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    code = ("import sys; sys.path.insert(0, %r); import hookip.config as c; "
            "print(c.APP_DIR); print(c.SETTINGS_PATH)" % ROOT)
    try:
        p = subprocess.run([sys.executable, "-c", code], env=env,
                           capture_output=True, text=True, timeout=60,
                           cwd=ROOT)
        lines = (p.stdout or "").strip().splitlines()
        real = os.path.join(os.environ.get("LOCALAPPDATA", ""), "HookIP")
        check("isolation: a fresh battery process does not read the real "
              "settings folder",
              len(lines) >= 2
              and os.path.normcase(lines[0]) != os.path.normcase(real)
              and "hookip_suite_data_" in lines[0],
              f"{lines[:2]} rc={p.returncode} err={(p.stderr or '')[-200:]}")
    except Exception as exc:                 # noqa: BLE001
        check("isolation: a fresh battery process does not read the real "
              "settings folder", False, repr(exc))


for _fn in (test_record_is_written, test_record_names_the_failed_suite,
            test_record_override_disables_or_redirects,
            test_data_isolation_helper, test_real_import_is_isolated):
    _fn()

print()
print(f"Summary: {TOTAL - len(FAILED)}/{TOTAL} passed")
sys.exit(0 if not FAILED else 1)
