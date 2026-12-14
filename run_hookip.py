"""HookIP launcher.

  python run_hookip.py                 → desktop app
  python run_hookip.py --native-check  → 0 if the C++ parser DLL loads
  python run_hookip.py --hookip-watchdog <backup> <ppid> <event>  → crash-safety watchdog
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    if "--native-check" in sys.argv:
        # Also exercised by the packaged build: proves the x64 release
        # actually extracted and loaded HookIPNative.dll, not just bundled it.
        # A bare exit code cannot be told apart from "did nothing" (a
        # build that silently ignores the switch also exits 0), so the
        # verdict is printed: the release check reads this line.
        try:
            from hookip import native
            ok = native.available()
            print("native-check: " + ("ok" if ok else "unavailable")
                  + f" ({native.selfcheck().get('state', '?')}"
                  + (f"; {native.refused_reason()}" if not ok else "") + ")",
                  flush=True)
            return 0 if ok else 1
        except Exception as exc:      # noqa: BLE001 - the exit code reports it
            print(f"native-check: error ({type(exc).__name__}: {exc})",
                  flush=True)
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
