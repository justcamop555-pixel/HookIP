"""HookIP launcher.

  python run_hookip.py                 → desktop app
  python run_hookip.py --native-check  → 0 if the C++ parser DLL loads
  python run_hookip.py --hookip-watchdog <backup> <ppid> <event>  → crash-safety watchdog
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Kept open for the whole process life: an exclusive lock inside this
# process's PyInstaller onefile extraction directory. The stale-extraction
# sweeper in another launch uses it to tell a live _MEI dir (main app or a
# watchdog child) from a killed one, without deleting files under a
# running app. The OS releases the lock on exit/crash; only the tiny file
# stays and is then safe to remove.
_MEI_LOCK = None


def _hold_mei_lock(meipass=None):
    """Lock this frozen process's extraction dir; return the open file or
    None (source runs and failures are a no-op, never fatal)."""
    global _MEI_LOCK
    if _MEI_LOCK is not None:
        return _MEI_LOCK
    if os.name != "nt":
        return None
    root = meipass if meipass is not None else getattr(sys, "_MEIPASS", None)
    if not root or not os.path.isdir(root):
        return None
    fh = None
    try:
        path = os.path.join(root, ".hookip_mei_lock")
        fh = open(path, "wb")
        fh.write(b"x")
        fh.flush()
        fh.seek(0)
        import msvcrt
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
    except Exception:      # noqa: BLE001 - a cleanup aid must never block start
        try:
            if fh is not None:
                fh.close()
        except Exception:
            pass
        return None
    _MEI_LOCK = fh
    return fh


def _say(text):
    """Best-effort console line for --native-check's verdict.

    The packaged exe is a GUI-subsystem binary: launched without a console
    (Explorer), or with stdout on a pipe whose reader is gone, `print()`
    raises OSError [Errno 22] "Invalid argument". That exception used to
    escape the verdict write itself - and then the except branch's own
    print - surfacing as PyInstaller's "Unhandled exception in script"
    dialog instead of the exit code the caller reads. Writing the line is
    a convenience; the exit code is the contract.

    A failed write ALSO detaches the broken stream: CPython flushes
    sys.stdout once more when the interpreter exits, and that flush turns
    the exit code into 120 even though the write error was caught."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        try:
            sys.stdout = None        # nothing left for shutdown to flush
        except Exception:            # noqa: BLE001 - a stub stream can refuse
            pass


def main():
    _hold_mei_lock()
    if "--native-check" in sys.argv:
        # Also exercised by the packaged build: proves the x64 release
        # actually extracted and loaded HookIPNative.dll AND the Rust core
        # HookIPCore.dll, not just bundled them. A bare exit code cannot be
        # told apart from "did nothing" (a build that silently ignores the
        # switch also exits 0), so the verdict is printed: the release check
        # reads this line. The exit code still follows the parser helper;
        # the core is reported beside it because a missing core DLL silently
        # falls back to Python.
        try:
            from hookip import native, rustcore
            ok = native.available()
            if rustcore.available():
                core_txt = "core rust"
            else:
                _cerr = str(rustcore.load_error() or "unknown")
                core_txt = "core unavailable: " + _cerr.replace(
                    "\r", " ").replace("\n", " ")[:80]
            _say("native-check: " + ("ok" if ok else "unavailable")
                 + f" ({native.selfcheck().get('state', '?')}; "
                 + core_txt
                 + (f"; {native.refused_reason()}" if not ok else "") + ")")
            return 0 if ok else 1
        except Exception as exc:      # noqa: BLE001 - the exit code reports it
            _say(f"native-check: error ({type(exc).__name__}: {exc})")
            return 2
    if "--hookip-watchdog" in sys.argv:
        i = sys.argv.index("--hookip-watchdog")
        args = sys.argv[i + 1:i + 5]      # backup ppid stop_event [beat_event]
        if len(args) < 3:
            # create-no-window child normally; a human running it by hand
            # gets the expected shape instead of a bare exit code
            print("usage: run_hookip.py --hookip-watchdog "
                  "<backup.json> <parent_pid> <stop_event> [beat_event]",
                  file=sys.stderr)
            return 2
        from hookip import watchdog
        try:
            watchdog.main(*args)
        except Exception:
            # last-resort restore if anything above fails
            try:
                from hookip import winproxy
                winproxy.restore_from_file(args[0])
            except Exception:
                pass
            # the parent's verify-recheck respawns a watchdog that dies
            # early — but the exit code must never LIE that all went well
            return 1
        return 0
    from hookip.app import run
    run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
