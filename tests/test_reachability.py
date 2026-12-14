"""The bugs found by auditing, each pinned by a check that fails on the old code.

Five defects, all of the same shape: a value read from a place nothing
writes, or written to a place nothing reads. That shape is how a feature
silently stops working while every test stays green.

 1. THE STAGE LINE NEVER REACHED THE START OVERLAY. `_note_loading(self, ...)`
    looks up `App._loading_note` - which did not exist - so all three stage
    notes ("validate", "listener", "system - belt armed") were silent no-ops
    and `_load_detail`, the line the overlay paints, was written nowhere.

 2. THE PINNED-NAME QUEUE WAS DISCARDED. `_check_pinned_names` drained
    `resolver._pinned_ips` into `self._pinned_pending` and then iterated the
    stale local (still None), so a hosts-file/MDM pin could be recorded and
    never reported - one site answered by the OS with no explanation. It also
    stopped draining entirely whenever the proxy was stopped.

 3. api_report() REPORTED EXPORTS IT NEVER VERIFIED. It scanned the DLL's
    bytes for "hookip_...", so a string in the code counted as an export, and
    `present` and `unwrapped` came from that one set, which made "nothing is
    missing" and "no C++ export lacks a wrapper" unfalsifiable.

 4. THE PORT-53 REFUSAL GUARDED THE WRONG LOCK. `_note_dns_port_blocked`
    wrapped a one-line flag update in
    `getattr(self, "_port_block_lock", None) or _LEARNED_LOCK`; that
    attribute is written nowhere, so every refusal update waited on the
    module-wide learned-DNS mutex that other threads hold across network I/O.

 5. A SECOND SCROLL HELPER NOTHING CALLED. `_scroll_inside` duplicated the
    arithmetic of `_scroll_step`/`_scroll_step_axis` and its docstring
    claimed the wheel bindings and the arrow buttons both use it.

Run: python tests/test_reachability.py
"""
import inspect
import os
import sys
import tempfile
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

TMP = tempfile.mkdtemp(prefix="hookip_reach_")
os.environ["HOOKIP_CONFIG_DIR"] = TMP
os.environ["HOOKIP_LOG_DIR"] = TMP

import tkinter as tk                                          # noqa: E402
from hookip import doh, native                                # noqa: E402
from hookip.app import App                                    # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def main():
    root = tk.Tk()
    root.geometry("1000x700+60+60")
    app = App(root)
    root.update()

    # ---- 1. the Start overlay's stage line is a real method -----------
    check("reach: the overlay has a _loading_note the wrapper can find",
          callable(getattr(app, "_loading_note", None)),
          "the module-level _note_loading is a silent no-op without it")
    # drive it: the recorded detail is what the overlay paints
    if callable(getattr(app, "_loading_note", None)):
        setattr(app, "_load_detail", None)
        app._loading_note("listener - test stage")
        check("reach: a stage note is RECORDED for the overlay",
              str(app._load_detail or "").startswith("listener"),
              repr(app._load_detail))
    # and the three call sites really reach it during a Start
    notes = []
    real_note = app._loading_note

    def spy(detail):
        notes.append(detail)
        return real_note(detail)
    setattr(app, "_loading_note", spy)
    try:
        app.start_proxy()
        for _ in range(600):
            root.update()
            time.sleep(0.02)
            if app.running and not getattr(app, "_starting", False):
                break
        for _ in range(10):
            root.update()
            time.sleep(0.02)
    finally:
        setattr(app, "_loading_note", real_note)
    check("reach: a real Start reports at least one honest stage",
          len(notes) >= 1, str(notes[:3]))
    try:
        app.stop_proxy()
        for _ in range(20):
            root.update()
            time.sleep(0.02)
    except Exception:      # noqa: BLE001 - teardown only
        pass

    # ---- 2. the pinned-name hand-off is consumed ----------------------
    class _FakeResolver:
        def __init__(self):
            self._pinned_ips = {"pinned.example": (time.time(), ["1.2.3.4"])}

    seen = []
    real_verify = app._pinned_verify
    # setattr: App methods are typed, and a test that rebinds one through
    # attribute assignment is a pyright error (the type gate is a release
    # gate, rule 3/6).
    setattr(app, "_pinned_verify",
            lambda host, ips: seen.append((host, list(ips))))
    _fake = types.SimpleNamespace(resolver=_FakeResolver())
    try:
        setattr(app, "proxy", _fake)
        setattr(app, "running", False)     # must drain while STOPPED too
        setattr(app, "_pinned_check_at", 0.0)
        setattr(app, "_pinned_pending", None)
        app._check_pinned_names()
        check("reach: the resolver's pinned names reach the verifier",
              [host for host, _ips in seen] == ["pinned.example"],
              str(seen))
        check("reach: the resolver's map is emptied (a hand-off)",
              _fake.resolver._pinned_ips == {},
              str(_fake.resolver._pinned_ips))
        check("reach: nothing is left staged after it was looked at",
              not getattr(app, "_pinned_pending", None),
              str(getattr(app, "_pinned_pending", None)))
        # a name left over from a tick that could not look at it is served
        # on a later pass; the check itself is rate-limited to 20 s, so the
        # clock has to move for this to be about the name, not the limit.
        seen.clear()
        setattr(app, "_pinned_check_at", 0.0)
        setattr(app, "_pinned_pending",
                {"late.example": (time.time(), ["5.6.7.8"])})
        setattr(app, "proxy", types.SimpleNamespace(resolver=_FakeResolver()))
        app._check_pinned_names()
        check("reach: a stranded name is served on the NEXT tick",
              "late.example" in [host for host, _ips in seen], str(seen))
    finally:
        setattr(app, "_pinned_verify", real_verify)
        setattr(app, "proxy", None)

    # ---- 3. api_report asks Windows, it does not grep the file --------
    rep = native.api_report()
    check("reach: the export list is not a byte-scan heuristic",
          rep.get("heuristic") is False, str(rep.get("heuristic")))
    check("reach: a loaded helper reports no wrapper missing",
          rep.get("missing") == [], str(rep.get("missing")))
    check("reach: 'present' matches what GetProcAddress resolves",
          _getproc_present() == set(rep.get("present") or []),
          str(sorted(_getproc_present() ^ set(rep.get("present") or []))))
    # the export table is the PRIMARY source: a byte scan may exist only as
    # the documented fallback for a DLL that loads but will not name its
    # exports, and it must never be what answers first.
    src_api = inspect.getsource(native.api_report)
    _body = src_api.split('"""')[-1]           # the code, not the docstring
    _first = min((_body.find("_exported_symbols"),
                  _body.find("re.finditer")),
                 key=lambda i: i if i >= 0 else 10 ** 6)
    check("reach: the export table answers BEFORE any byte scan",
          _body.find("_exported_symbols") != -1
          and (_body.find("re.finditer") == -1
               or _first == _body.find("_exported_symbols")),
          "a byte scan must be the fallback, never the first source")

    # ---- 4. the port-53 refusal guards the instance lock --------------
    # Read the LOADED CODE, not the file: the defect was a wrong object
    # reached through a getattr default, so a source grep would pass while
    # the running function still locked the module mutex.
    fn = doh.Resolver._note_dns_port_blocked
    _consts = set(fn.__code__.co_consts)
    check("reach: the DNS refusal no longer reads a lock attribute "
          "that nothing writes",
          "_port_block_lock" not in _consts,
          str([c for c in _consts if isinstance(c, str)
               and "lock" in c][:2]))
    check("reach: the DNS refusal locks the resolver itself",
          self_lock_reached(fn), "self._lock must be the mutex used")

    # ---- 5. no second, uncalled copy of a helper ----------------------
    check("reach: the uncalled duplicate scroll helper is gone",
          not hasattr(App, "_scroll_inside"), "")
    check("reach: the live scroll helpers remain",
          hasattr(App, "_scroll_step") and hasattr(App, "_scroll_step_axis"),
          "")

    root.destroy()
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


def self_lock_reached(fn):
    """True when the LOADED function uses `self._lock`.

    The bytecode is the honest witness: it proves the running code locks
    the resolver's own mutex, whatever the source file says."""
    names = fn.__code__.co_names
    if hasattr(fn, "__wrapped__"):
        fn = fn.__wrapped__
    # LOAD_ATTR/METHOD "_lock" must appear in the code object's names
    if "_lock" not in names:
        return False
    # and the old module-wide fallback must NOT be the value it wraps
    return "_port_block_lock" not in set(fn.__code__.co_consts)


def _getproc_present():
    import ctypes
    from ctypes import wintypes as wt
    dll = native._load()
    handle = getattr(dll, "_handle", None)
    if not handle:
        return set()
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetProcAddress.argtypes = [wt.HMODULE, ctypes.c_char_p]
    k32.GetProcAddress.restype = ctypes.c_void_p
    return {n for n in native._API_MAP
            if k32.GetProcAddress(handle, n.encode())}


if __name__ == "__main__":
    sys.exit(main())
