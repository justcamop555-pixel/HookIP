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
    check("launcher: --native-check reports the Rust core DLL state",
          "core rust" in text or "core unavailable" in text,
          repr(text[:140]))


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


def test_mei_lock_marks_a_live_extraction_dir():
    """A frozen process holds an exclusive lock byte in its _MEI dir so a
    stale-dir sweeper can skip a live extraction; once the process dies or
    closes the handle the same file is no longer locked and is safe to
    delete."""
    import shutil
    import tempfile
    if os.name != "nt":
        check("mei lock: Windows-only lock is a no-op elsewhere",
              run_hookip._hold_mei_lock("/nonexistent-dir") is None, "")
        return
    d = tempfile.mkdtemp(prefix="_hktest_mei_")
    old_lock = run_hookip._MEI_LOCK
    run_hookip._MEI_LOCK = None
    fh = None
    try:
        fh = run_hookip._hold_mei_lock(d)
        lock_path = os.path.join(d, ".hookip_mei_lock")
        check("mei lock: frozen process creates and holds the lock file",
              fh is not None and os.path.isfile(lock_path), repr(fh))
        import msvcrt
        blocked = False
        try:
            with open(lock_path, "r+b") as probe:
                probe.seek(0)
                try:
                    msvcrt.locking(probe.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError:
                    blocked = True
                else:
                    msvcrt.locking(probe.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            blocked = True
        check("mei lock: a second attempt sees the directory as live",
              blocked, "the lock byte was free")
        run_hookip._hold_mei_lock(d)   # idempotent, same handle
        check("mei lock: holding twice keeps the same handle",
              run_hookip._MEI_LOCK is fh, repr(run_hookip._MEI_LOCK))
        if fh is not None:
            fh.close()
        run_hookip._MEI_LOCK = None
        fh = None
        free = False
        with open(lock_path, "r+b") as probe:
            probe.seek(0)
            try:
                msvcrt.locking(probe.fileno(), msvcrt.LK_NBLCK, 1)
                free = True
                msvcrt.locking(probe.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                free = False
        check("mei lock: after close the lock is released for cleanup",
              free, "lock still held")
        check("mei lock: a non-frozen launch is a no-op",
              run_hookip._hold_mei_lock(os.path.join(d, "missing"))
              is None, "")
    finally:
        try:
            if fh is not None:
                fh.close()
        except Exception:
            pass
        run_hookip._MEI_LOCK = old_lock
        shutil.rmtree(d, ignore_errors=True)


def test_packaging_extracts_outside_temp():
    """The onefile runtime must unpack under %LOCALAPPDATA% (per-user,
    writable, not the temp directory cleaners/AV policies target), and the
    batch file must pass the percent signs ESCAPED so the LITERAL variable
    is baked into the bootloader and expands on the user's machine."""
    bat_path = os.path.join(ROOT, "packaging", "build_exe.bat")
    try:
        with open(bat_path, encoding="utf-8", errors="replace") as fh:
            bat = fh.read()
    except OSError:
        bat = ""
    check("packaging: build passes --runtime-tmpdir with escaped percent",
          '--runtime-tmpdir "%%LOCALAPPDATA%%\\HookIP\\rt"' in bat
          and "--runtime-tmpdir \"%LOCALAPPDATA%\\" not in bat.replace(
              "%%LOCALAPPDATA%%", ""), "")
    spec_path = os.path.join(ROOT, "HookIP_x64.spec")
    try:
        with open(spec_path, encoding="utf-8", errors="replace") as fh:
            spec = fh.read()
    except OSError:
        spec = ""
    # PyInstaller writes the spec back with forward slashes even when the
    # CLI received backslashes; accept either separator after normalising.
    spec_norm = spec.replace("\\\\", "/")
    check("packaging: checked-in spec uses the per-user runtime dir",
          "runtime_tmpdir='%LOCALAPPDATA%/HookIP/rt'" in spec_norm
          and "runtime_tmpdir=None" not in spec, "")
    check("packaging: --noupx keeps UPX (an AV false-positive trigger) off",
          "--noupx" in bat and "upx=False" in spec and "upx=True" not in spec,
          "")


def main():
    test_native_check_survives_a_broken_stdout()
    test_native_check_still_prints_on_a_working_stdout()
    test_native_check_on_a_real_broken_pipe()
    test_mei_lock_marks_a_live_extraction_dir()
    test_packaging_extracts_outside_temp()
    print()
    print(f"Summary: {PASSED}/{PASSED + FAILED} passed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
