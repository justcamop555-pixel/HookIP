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
# THESE ENV VARS ARE NOT A DATA-FOLDER OVERRIDE (rule 6): hookip/config.py
# never reads HOOKIP_CONFIG_DIR / HOOKIP_LOG_DIR, so App(root) below still
# loaded the user's settings and wrote session logs into the real data
# folder. main() patches the module attributes App actually reads.
os.environ["HOOKIP_CONFIG_DIR"] = TMP
os.environ["HOOKIP_LOG_DIR"] = TMP

import tkinter as tk                                          # noqa: E402
from hookip import doh, native                                # noqa: E402
from hookip.app import App                                    # noqa: E402

from _sandbox import stub_update_check as _stub_update_check  # noqa: E402
_stub_update_check()   # no real GitHub call from the 6 s quiet check

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def main():
    root = tk.Tk()
    root.geometry("1000x700+60+60")
    # REAL ISOLATION: App() reads its data folder through hookip.config's
    # APP_DIR/SETTINGS_PATH, which the HOOKIP_* env vars above do not touch.
    import contextlib
    from unittest import mock
    from hookip import config as _cfgmod
    from hookip import app as _appmod
    _stack = contextlib.ExitStack()
    _cfg = _cfgmod.Config()
    _cfg.remember = False
    _stack.enter_context(mock.patch.object(_appmod.Config, "load",
                                           return_value=_cfg))
    _stack.enter_context(mock.patch.object(_appmod, "_APP_DIR", TMP))
    _stack.enter_context(mock.patch.object(
        _appmod, "SETTINGS_PATH", os.path.join(TMP, "settings.json")))
    _stack.enter_context(mock.patch.object(_cfgmod, "APP_DIR", TMP))
    _stack.enter_context(mock.patch.object(
        _cfgmod, "SETTINGS_PATH", os.path.join(TMP, "settings.json")))
    app = App(root)
    # THIS SUITE DRIVES A REAL Start/Stop BELOW. A manually constructed
    # App() (unlike an app the runner exported HOOKIP_TEST_SUITE to) would
    # otherwise write the user's live Internet Settings; rule 6 forbids
    # that, so the dry run is forced here too. The Start/Stop machinery
    # this suite checks (stages, pinned names, the resolver) is untouched
    # by it.
    app._test_suite = True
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
    try:
        _stack.close()
    except Exception:      # noqa: BLE001 - teardown only
        pass
    test_dns_filtered_reach_uses_secure_resolution()
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"\nSummary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


def test_dns_filtered_reach_uses_secure_resolution():
    """A DNS-filtered network must not disable "Check for updates"/reports.

    THE BUG: `reach.classify()` correctly named DNS filtering as the reason
    GitHub/Supabase were unreachable and told the user to turn Secure DNS
    on - while the update check and the report uploader never consulted
    HookIP's own resolver at all. They handed the name to Windows, so on a
    network that blocks or hijacks plain DNS both features were dead even
    though the secure route existed. These checks fail against that code.
    """
    import socket as _sock
    from unittest import mock

    from hookip import diagupload, reach
    from hookip.app import App

    # ---- the classifier tells a reset apart from a timeout -------------
    # It used to need the WinError number or the message wording; a bare
    # Errno carried neither, so a cut stream read as "no answer in time".
    _kind = reach.classify(exc=ConnectionResetError(10054, "x"),
                            stage="read")[0]
    check("reach: a bare Errno reset is not explained as a timeout",
          _kind == reach.RESET, _kind)
    check("reach: a broken pipe is a cut stream, not a timeout",
          reach.classify(exc=BrokenPipeError(), stage="send")[0] == reach.RESET)

    cfg = types.SimpleNamespace(doh_enabled=True, excluded=[],
                                fragment_size=2, upstream_proxy="")
    log = _NullLog()

    # ---- a WORKING OS lookup is trusted: no second-guessing ------------
    with mock.patch.object(reach, "resolve_over_https",
                           lambda *a, **k: {"ip": "203.0.113.9"}):
        check("reach: a resolvable host is left to Windows",
              App._secure_ip_if_os_dns_fails("localhost", cfg, log) == "",
              "")
        check("reach: an IP literal needs no lookup",
              App._secure_ip_if_os_dns_fails("140.82.113.4", cfg, log) == "")

    # ---- a BLOCKED OS lookup falls back to HookIP's own resolver -------
    def _poisoned(*_a, **_k):
        raise _sock.gaierror(11001, "getaddrinfo failed")

    with mock.patch.object(_sock, "getaddrinfo", _poisoned), \
            mock.patch.object(reach, "resolve_over_https",
                              lambda *a, **k: {"ip": "203.0.113.9"}):
        got = App._secure_ip_if_os_dns_fails("github.com", cfg, log)
    check("reach: a DNS-blocked name is resolved over HTTPS instead",
          got == "203.0.113.9", got)
    with mock.patch.object(_sock, "getaddrinfo", _poisoned), \
            mock.patch.object(reach, "resolve_over_https",
                              lambda *a, **k: {}):
        check("reach: no secure answer means no invented address",
              App._secure_ip_if_os_dns_fails("github.com", cfg, log) == "")

    # ---- the UPLOADER really connects to that address ------------------
    seen = {}

    class _Conn:
        host = None

        def __init__(self, host, port, timeout=None, context=None):
            seen["connected_to"] = host
            self.host = host
            self.port = port
            self.timeout = timeout
            self.source_address = None

        def _create_connection(self, address, timeout=None,
                               source_address=None):
            seen["dialed"] = address

        def request(self, method, path, body=None, headers=None):
            # Mirror real HTTPConnection.connect(): dial through
            # _create_connection with (self.host, self.port), while SNI
            # would be derived from self.host.
            self._create_connection((self.host, self.port), self.timeout,
                                    self.source_address)
            seen["sni_host"] = self.host
            seen["headers"] = headers or {}

        def getresponse(self):
            class _R:
                status = 201

                def read(self):
                    return b""
            return _R()

        def close(self):
            pass

    class _Req:
        full_url = "https://example.invalid/rest/v1/t"
        data = b"[]"

        def header_items(self):
            return [("Content-Type", "application/json")]

    snd = diagupload.DiagSender(_NullLog(), url="https://example.invalid",
                                key="k", table="t")
    # DiagSender has no cfg of its own (the app owns one); the fallback
    # reads it defensively, so the test supplies it the same way a caller
    # with a configuration would - through the instance dict, not a
    # declared attribute the type checker would reject.
    vars(snd)["cfg"] = cfg
    import http.client as _hc
    with mock.patch.object(_sock, "getaddrinfo", _poisoned), \
            mock.patch.object(_hc, "HTTPSConnection", _Conn), \
            mock.patch.object(reach, "resolve_over_https",
                              lambda *a, **k: {"ip": "203.0.113.9"}):
        ok, _why = snd._send_direct(_Req(), [], 0.0)
    check("reach: the uploader connects to the securely resolved address",
          seen.get("connected_to") == "203.0.113.9" and ok is True,
          f"{seen.get('connected_to')} ok={ok}")
    check("reach: ...while the server still sees its real Host name",
          seen.get("headers", {}).get("Host") == "example.invalid",
          str(seen.get("headers", {}).get("Host")))
    check("reach: the socket dials the secure IP, not the blocked OS name",
          seen.get("dialed") == ("203.0.113.9", 443)
          and seen.get("sni_host") == "example.invalid",
          f"dialed={seen.get('dialed')} sni={seen.get('sni_host')}")

    # ---- the SECURE RESOLVER really runs with what the callers pass -----
    # Every check above stubs reach.resolve_over_https, so NONE of them
    # noticed that the real function raised AttributeError the moment it
    # was given the arguments the app actually passes: cfg=None (the
    # direct-fetch retry is a @staticmethod with no config in hand, and the
    # uploader had no cfg attribute at all) and log=None. resolve() reads
    # cfg.doh_enabled and logs with self.log.debug, so the function
    # returned {} - the whole "Secure DNS can still find the host" rescue
    # was dead code on exactly the filtered networks it exists for.
    try:
        _real = reach.resolve_over_https("api.github.com", None, None,
                                         timeout_s=1.0)
        _raised = None
    except Exception as exc:      # noqa: BLE001 - the raise IS the finding
        _real = None
        _raised = exc
    check("reach: the secure fallback does not raise on a missing config",
          _raised is None, repr(_raised))
    check("reach: it returns a dict, not a crash",
          isinstance(_real, dict), str(_real)[:80])

    # The helper swallows the resolver's own exception into a box, so a
    # return value of {} looks the same whether DNS was filtered (honest)
    # or the function crashed on a None config (the bug). Drive the
    # resolver directly with what the helper hands it and read the error.
    _cfg_for_probe = None
    try:
        from hookip.config import Config as _CfgProbe
        _cfg_for_probe = _CfgProbe()
    except Exception:      # noqa: BLE001
        _cfg_for_probe = None
    if _cfg_for_probe is not None:
        _probe_log = _NullLog()
        _box = {}

        def _probe_resolve():
            try:
                _r = doh.Resolver(_cfg_for_probe, _probe_log, chunk=2)
                _box["ips"] = _r.resolve("localhost")
            except Exception as exc:      # noqa: BLE001
                _box["err"] = f"{type(exc).__name__}: {exc}"

        _probe_resolve()
        check("reach: a Resolver built from the neutral config works",
              "err" not in _box, str(_box.get("err", ""))[:100])

    # BOTH halves of the bug, pinned at the boundary the helper owns.
    # Resolver(cfg, log) legitimately requires both arguments, and the
    # helper used to pass the caller's None straight through - so
    # resolve() raised AttributeError (cfg.doh_enabled, then log.debug)
    # and the helper returned {} as if DNS had no answer. What must hold
    # is the helper's contract: whatever the caller passes, it hand the
    # resolver a usable pair. Verified by inspecting what it actually
    # built, not by re-testing the Resolver's own requirements.
    _seen = {}
    _real_resolver = doh.Resolver

    class _SpyResolver:
        def __init__(self, cfg, log, chunk=2):
            _seen["cfg"] = cfg
            _seen["log"] = log

        def resolve(self, host):
            return []

    try:
        doh.Resolver = _SpyResolver
        reach.resolve_over_https("api.github.com", None, None, timeout_s=1.0)
    finally:
        doh.Resolver = _real_resolver
    check("reach: the fallback hands the resolver a real config",
          _seen.get("cfg") is not None
          and hasattr(_seen.get("cfg"), "doh_enabled"),
          str(type(_seen.get("cfg")).__name__))
    check("reach: the fallback hands the resolver a real logger",
          _seen.get("log") is not None
          and hasattr(_seen.get("log"), "debug"),
          str(type(_seen.get("log")).__name__))

    # And the crash was not hypothetical: prove the resolver path itself is
    # reachable with the neutral config the helper substitutes.
    from hookip import doh as _doh
    from hookip.config import Config as _Config
    _cfg = _Config()
    _res = _doh.Resolver(_cfg, log, chunk=2)
    check("reach: the neutral config has the fields the resolver reads",
          hasattr(_cfg, "doh_enabled") and hasattr(_cfg, "excluded"),
          str(getattr(_cfg, "doh_enabled", None)))
    _source = inspect.getsource(reach.resolve_over_https)
    check("reach: the fallback substitutes a config when none is given",
          "cfg is None" in _source and "Config()" in _source, "")
    check("reach: the fallback substitutes a logger when none is given",
          "log is None" in _source and "_Silent" in _source, "")


class _NullLog:
    """The smallest log the reach paths touch (they must never raise)."""

    def _noop(self, *_a, **_k):
        return None

    info = debug = warn = error = ok = _noop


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
