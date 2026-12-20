"""The launcher's --native-check contract must survive a console it does not have.

The packaged exe is a GUI-subsystem binary: launched without a console, or
with stdout on a pipe whose reader is gone, ``print(..., flush=True)``
raises ``OSError [Errno 22] "Invalid argument"``. That exception used to
escape the verdict write - and then the except branch's own print - and
surface as PyInstaller's "Unhandled exception in script" dialog instead of
the exit code the release check reads. Writing the line is a convenience;
the exit code is the contract.

Pure logic: ``run_hookip.main`` is called in-process with a broken stdout,
and one child process proves the real broken-pipe case end to end.
"""
import io
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import run_hookip  # noqa: E402

PASSED = 0
FAILED = 0


def check(name, ok, detail=""):
    global PASSED, FAILED
    if ok:
        PASSED += 1
        print(f"PASS {name}")
    else:
        FAILED += 1
        print(f"FAIL {name}" + (f"  [{detail}]" if detail else ""))


class _BrokenStdout(io.TextIOBase):
    """What a console-less frozen exe sees on its first write."""

    def write(self, s):
        raise OSError(22, "Invalid argument")

    def flush(self):
        raise OSError(22, "Invalid argument")


def _run_main(argv):
    old_argv = sys.argv
    sys.argv = ["run_hookip.py"] + list(argv)
    try:
        return run_hookip.main()
    finally:
        sys.argv = old_argv


def test_native_check_survives_a_broken_stdout():
    old = sys.stdout
    sys.stdout = _BrokenStdout()
    try:
        try:
            rc = _run_main(["--native-check"])
            err = None
        except Exception as exc:      # noqa: BLE001 - the raise IS the failure
            rc, err = None, exc
    finally:
        sys.stdout = old
    check("launcher: --native-check survives a broken stdout (no dialog)",
          err is None and rc in (0, 1),
          f"rc={rc!r} err={err!r}")


def test_native_check_still_prints_on_a_working_stdout():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        rc = _run_main(["--native-check"])
    finally:
        sys.stdout = old
    text = buf.getvalue()
    check("launcher: --native-check prints its verdict line",
          text.startswith("native-check: ")
          and (("ok" in text) or ("unavailable" in text)),
          repr(text[:80]))
    check("launcher: the exit code matches the printed verdict",
          (rc == 0) == ("native-check: ok" in text), f"rc={rc} text={text!r}")


def test_native_check_on_a_real_broken_pipe():
    """End to end: stdout is a pipe whose read end is already closed."""
    child = os.path.join(os.environ.get("TEMP", "."), "_hk_launcher_child.py")
    src = (
        "import os, sys\n"
        f"sys.path.insert(0, {ROOT!r})\n"
        "import run_hookip\n"
        "sys.argv = ['run_hookip.py', '--native-check']\n"
        "sys.exit(run_hookip.main())\n"
    )
    try:
        with open(child, "w", encoding="utf-8") as fh:
            fh.write(src)
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        try:
            proc = subprocess.Popen([sys.executable, child], stdout=w_fd,
                                    stderr=subprocess.PIPE, text=True)
            os.close(w_fd)
            w_fd = None
            _, err = proc.communicate(timeout=30)
        finally:
            if w_fd is not None:
                os.close(w_fd)
        check("launcher: a closed stdout pipe never turns into exit 120",
              proc.returncode in (0, 1),
              f"returncode={proc.returncode} err={(err or '')[-200:]!r}")
    finally:
        try:
            os.remove(child)
        except OSError:
            pass


def main():
    test_native_check_survives_a_broken_stdout()
    test_native_check_still_prints_on_a_working_stdout()
    test_native_check_on_a_real_broken_pipe()
    print()
    print(f"Summary: {PASSED}/{PASSED + FAILED} passed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
