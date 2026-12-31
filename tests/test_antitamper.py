"""Anti-tamper DURING a running proxy: the two blind spots found this round.

1. The value guards are correct but only RUN on a timer (dashboard tick,
   two bad ticks) - a flip reverted inside ~1 s was never observed. The
   fix is an OS change-notification watch (hookip/regwire.py), whose own
   logic is gated here.
2. ``_is_ours`` proves the VALUES are HookIP's, not WHO is listening. A
   tool that kills the listener and takes the port leaves every value
   intact, so the identity probe (winproxy.proxy_identity) is gated here
   against a REAL HookIP listener, an impostor and an empty port.

These checks use throwaway keys/ports; the live proxy settings are never
touched.
"""
import inspect
import os
import socket
import sys
import threading
import time
import types
import unittest.mock as mock
import winreg
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import app as appmod  # noqa: E402
from hookip import regwire, winproxy  # noqa: E402

WARN = appmod.WARN          # the amber a bypassed pill must carry
WARN_OK = appmod.OK         # the green a healthy pill carries

RESULTS = []
_KEY = r"Software\HookIPTest\RegWatch"


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (" " + str(detail)
                                                   if detail else ""))


def _make_key():
    k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, _KEY)
    k.Close()


def _drop_key():
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _KEY)
    except OSError:
        pass


def test_watch_sees_a_change_immediately():
    _drop_key()
    _make_key()
    hit = threading.Event()
    seen = []
    w = regwire.ProxyKeyWatch(lambda: (seen.append(time.time()), hit.set()),
                              key_path=_KEY)
    try:
        check("watch: starts and reports healthy", w.start() and w.running()
              and not w.error(), w.error())
        # THE ARMING GAP: a write before the kernel registers the
        # notification is never signalled. Callers wait for this signal,
        # then re-check once - otherwise a tamper in the first moments of
        # a session is invisible (measured: missed at t=0, caught at 0.3 s).
        check("watch: arming is observable (no silent lost change)",
              w.wait_armed(2.0), "wait_armed timed out")
        hit.clear()
        t0 = time.time()
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY, 0,
                           winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "Probe", 0, winreg.REG_SZ, "a")
        k.Close()
        got = hit.wait(5.0)
        lat = (time.time() - t0) * 1000
        check("watch: a key change is signalled by the OS", got, "")
        # the dashboard guard needs ~1 s of persistence; the watch must beat
        # that by an order of magnitude or it adds nothing
        check("watch: detection is far faster than one dashboard tick",
              got and lat < 250, f"{lat:.0f} ms")
        # THE BLIND WINDOW: write and revert in the same breath
        hit.clear()
        n = len(seen)
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY, 0,
                           winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "Probe", 0, winreg.REG_SZ, "off")
        winreg.SetValueEx(k, "Probe", 0, winreg.REG_SZ, "back")
        k.Close()
        got2 = hit.wait(5.0)
        check("watch: a flip REVERTED at once is still seen", got2, "")
        check("watch: it is counted as one event", len(seen) - n >= 1,
              f"{len(seen) - n}")
        check("watch: last_change carries a timestamp and a count",
              w.last_change()[0] is not None and w.last_change()[1] >= 1,
              str(w.last_change()))
    finally:
        w.stop()
        check("watch: stops cleanly", not w.running(), "")
        _drop_key()


def test_watch_never_raises_and_degrades_honestly():
    w = regwire.ProxyKeyWatch(None)          # no callback at all
    check("watch: no callback means no thread, not a crash",
          w.start() is False and not w.running(), "")
    _drop_key()
    bad = regwire.ProxyKeyWatch(lambda: None,
                                key_path=r"Software\HookIPTest\NoSuchKey")
    bad.start()
    time.sleep(0.4)
    check("watch: a missing key reports why instead of spinning",
          not bad.running() and "key" in bad.error(), bad.error())
    bad.stop()
    # RESTART HYGIENE: a failed start must not leave _armed stale-True or
    # keep the old error forever once the key exists and the watch arms.
    import winreg as _wr_rs
    _nk = None
    try:
        _nk = _wr_rs.CreateKey(_wr_rs.HKEY_CURRENT_USER,
                               r"Software\HookIPTest\NoSuchKey")
        _nk.Close()
        _ok_start = bad.start()
        _ok_arrive = bad.wait_armed(2.0)
        check("watch: restart after key appears clears error and arms",
              _ok_start and _ok_arrive and bad.running()
              and bad.error() == "", f"{bad.error()!r}")
    finally:
        bad.stop()
        try:
            _wr_rs.DeleteKey(_wr_rs.HKEY_CURRENT_USER,
                             r"Software\HookIPTest\NoSuchKey")
        except OSError:
            pass
    # a callback that raises must not kill the watcher thread
    _make_key()
    boom_hits = []

    def boom():
        boom_hits.append(1)
        raise RuntimeError("callback")

    w2 = regwire.ProxyKeyWatch(boom, key_path=_KEY)
    try:
        w2.start()
        # WAIT UNTIL ARMED: a write made before the kernel notification is
        # registered is never signalled (the old fixed 0.2 s sleep was a
        # race - under load the write landed in the arming gap and the
        # check saw running=False with no hit).
        w2.wait_armed(2.0)
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY, 0,
                           winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "P2", 0, winreg.REG_SZ, "x")
        k.Close()
        _t_end = time.time() + 2.0
        while time.time() < _t_end and not boom_hits:
            time.sleep(0.02)
        check("watch: a failing callback does not kill the thread",
              w2.running() and boom_hits, f"running={w2.running()}")
    finally:
        w2.stop()
        _drop_key()


def test_own_writes_are_not_tamper():
    b = regwire.ChangeBurst()
    b.note_own_write()
    now = time.time()
    check("burst: a write just made by HookIP is ours",
          b.is_ours(now) and not b.foreign_since(now), "")
    check("burst: an old change is not ours",
          not b.is_ours(now - 5.0), "")
    time.sleep(0.85)                       # past the settle window
    check("burst: the window closes after the settle",
          b.foreign_since(time.time()), "")


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_identity_catches_an_impostor():
    # 1. nothing listening
    check("identity: an empty port is 'none'",
          winproxy.proxy_identity(_free_port(), "tok", timeout=0.2) == "none",
          "")
    # 2. a program that is NOT HookIP on that port
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                c.recv(512)
                c.sendall(b"HTTP/1.1 200 OK\r\n\r\nhello\r\n")
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        who = winproxy.proxy_identity(port, "tok", timeout=0.3)
        check("identity: an impostor on our port is 'foreign'",
              who == "foreign", who)
        # the registry alone cannot see it - the reason this exists
        vals = {"ProxyEnable": 1, "ProxyServer": f"127.0.0.1:{port}",
                "ProxyOverride": "localhost", "AutoConfigURL": ""}
        check("identity: value checks alone call the impostor 'ours'",
              winproxy._is_ours(vals, port, "tok") is True, "")
    finally:
        srv.close()
    # 3. the REAL listener answers 'ours' (wrong token stays 'foreign')
    from hookip.proxy import ProxyServer

    class _Cfg:
        port = 0
        fragment_size = 2
        proxy_mode = "manual"
        upstream_proxy = ""
        excluded = []

    class _Log:
        def _w(self, *a, **k):
            pass

        debug = info = ok = warn = error = property(lambda self: self._w)

    class _Stats:
        # the proxy's ticker/handlers call four methods; a missing one
        # raises in a WORKER THREAD and only shows up as a stray traceback
        # (the suite still exited non-zero, which is how this was caught)
        def tick(self):
            pass

        def add(self, *a, **k):
            pass

        def conn_open(self, *a, **k):
            pass

        def conn_close(self, *a, **k):
            pass

    cfg = _Cfg()
    srv2 = ProxyServer(cfg, _Log(), _Stats(), "realtoken123",
                       alive_token="ALIVE-MEMORY-ONLY-987")
    srv2.start(allow_fallback=True)
    try:
        live = cfg.port
        check("identity: our own listener answers 'ours'",
              winproxy.proxy_identity(live, "ALIVE-MEMORY-ONLY-987",
                                      timeout=0.6) == "ours", str(live))
        check("identity: the same listener with the wrong token is 'foreign'",
              winproxy.proxy_identity(live, "nope", timeout=0.4) == "foreign",
              "")
        check("identity: the PAC token is not accepted as the alive token",
              winproxy.proxy_identity(live, "realtoken123", timeout=0.4)
              == "foreign", "")
        # the probe is answered AND closed - it never becomes a request
        import hashlib as _hl
        import hmac as _hm
        _nonce = "0123456789abcdef0123456789abcdef"
        s = socket.socket()
        s.settimeout(2)
        s.connect(("127.0.0.1", live))
        s.sendall(b"GET /.hookip-alive?n=" + _nonce.encode() +
                  b" HTTP/1.1\r\nHost: 127.0.0.1"
                  b"\r\nConnection: close\r\n\r\n")
        resp = b""
        while True:
            _part = s.recv(512)
            if not _part:
                break
            resp += _part
        s.close()
        _want = b"hookip " + _hm.new(b"ALIVE-MEMORY-ONLY-987",
                                     _nonce.encode(), _hl.sha256).hexdigest().encode() + b"\n"
        check("identity: the probe is answered locally, not forwarded",
              b"200" in resp and resp.endswith(_want)
              and b"ALIVE-MEMORY-ONLY-987" not in resp
              and _nonce.encode() not in resp, str(resp[:80]))
        # a constant-body impostor that always returns the old reply fails
        c_srv = socket.socket()
        c_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        c_srv.bind(("127.0.0.1", 0))
        c_srv.listen(4)
        _cport = c_srv.getsockname()[1]
        _seen_req = []

        def _constant_serve():
            while True:
                try:
                    cc, _ = c_srv.accept()
                except OSError:
                    return
                try:
                    _seen_req.append(cc.recv(512))
                    cc.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n"
                               b"Connection: close\r\n\r\nhookip\n")
                except OSError:
                    pass
                finally:
                    try:
                        cc.close()
                    except OSError:
                        pass

        threading.Thread(target=_constant_serve, daemon=True).start()
        try:
            _spoof = winproxy.proxy_identity(
                _cport, "SECRET-TOKEN-12345", timeout=0.3)
            check("identity: a constant 'hookip' body cannot spoof identity",
                  _spoof == "foreign", _spoof)
            check("identity: the token is never sent on the wire",
                  bool(_seen_req) and
                  all(b"SECRET-TOKEN-12345" not in _r for _r in _seen_req),
                  str(_seen_req[:1])[:120])
        finally:
            c_srv.close()
    finally:
        srv2.stop()
    check("identity: a stopped listener is 'none' again",
          winproxy.proxy_identity(cfg.port, "ALIVE-MEMORY-ONLY-987",
                                  timeout=0.3) == "none", "")
    check("identity: no token means nothing to prove",
          winproxy.proxy_identity(1, "") == "none", "")


def test_wiring_is_complete():
    import inspect
    from hookip import app as appmod
    src = inspect.getsource(appmod)
    check("wiring: the watch is armed when the proxy starts",
          '"_start_reg_watch", None' in src, "")
    _stop_at = src.index("def stop_proxy")
    check("wiring: it is disarmed before the stop restore writes",
          src.index('"_stop_reg_watch", None', _stop_at)
          < src.index("self.running = False", _stop_at), "")
    check("wiring: HookIP's own apply is marked, not reported",
          '"_note_own_proxy_write", None' in src, "")
    check("wiring: the identity probe runs from the live guard",
          "winproxy.proxy_identity(" in src, "")
    check("wiring: a foreign listener is reported as an ERROR",
          "is NOT HookIP" in src, "")
    psrc = inspect.getsource(
        __import__("hookip.proxy", fromlist=["x"]))
    check("wiring: the probe path is token-gated in the proxy",
          '"/.hookip-alive"' in psrc and "_hmac.new(" in psrc
          and "alive_token" in psrc, "")
    check("wiring: the identity guard uses the memory-only alive token",
          'getattr(self, "_alive_token", None)' in src
          and 'cfg.proxy_mode in ("manual", "both", "pac")' in src, "")


def test_pill_cannot_stay_false_green():
    """A bypass verdict that does not CHANGE must still be painted.

    _set_bypass_state used to return early whenever `on` equalled the
    stored flag, so the pill kept whatever colour the last writer left.
    An impostor that holds the port never flips the flag again, which made
    that a PERMANENT green "● Running" - the one state the anti-tamper
    work exists to make visible. The colour is now the second source of
    truth.
    """
    import inspect

    App = appmod.App

    class Pill:
        def __init__(self, fg):
            self.colour, self.text = fg, ""

        def cget(self, key):
            return self.colour if key == "fg" else self.text

        def configure(self, **kw):
            self.colour = kw.get("fg", self.colour)
            self.text = kw.get("text", self.text)

    def mk(fg, state):
        a: Any = object.__new__(App)
        for _k, _v in (("status_pill", Pill(fg)), ("running", True),
                       ("_bypass_state", state), ("_starting", False),
                       ("_pill_phase", 0), ("_stop_pill_pulse", lambda: None),
                       ("_pill_pulse_after", None), ("_bypass_eligible", True),
                       ("log", types.SimpleNamespace(
                           debug=lambda *a, **k: None,
                           info=lambda *a, **k: None))):
            setattr(a, _k, _v)
        setattr(a, "root", types.SimpleNamespace(
            after=lambda _ms, fn: "id", after_cancel=lambda _i: None))
        return a

    stale = mk(WARN_OK, True)          # stored verdict says bypassed ...
    App._set_bypass_state(stale, True)  # ... but the pill is still green
    check("anti-tamper: a stale green pill is repainted on an unchanged verdict",
          stale.status_pill.colour == WARN,
          f"fg={stale.status_pill.colour!r}")

    settled = mk(WARN, True)
    before = settled.status_pill.colour
    App._set_bypass_state(settled, True)
    check("anti-tamper: an already-correct pill is not repainted",
          settled.status_pill.colour == before and before == WARN, "")

    clear = mk(WARN, True)
    App._set_bypass_state(clear, False)
    check("anti-tamper: clearing the bypass returns the pill to green",
          clear.status_pill.colour == WARN_OK,
          f"fg={clear.status_pill.colour!r}")


def test_alternating_squatter_cannot_hide():
    """Foreign/none alternation must still reach the two-tick threshold.

    The identity probe resets its counter on a "none" answer. An impostor
    that answers the token probe and then drops the next one therefore
    returned the counter to zero every other tick: `_ident_seen` never
    reached 2, the ANTI-TAMPER error never fired, and the header stayed
    green while that program carried the traffic. Only an answer that
    PROVES identity may clear the counter.
    """
    src = inspect.getsource(appmod.App._system_proxy_guards)
    _none = src.index('elif who == "none":')
    _ours = src.index('elif who == "ours":', _none)
    check("anti-tamper: a 'none' answer no longer resets the impostor counter",
          "self._ident_seen = 0" not in src[_none:_ours],
          f"none-branch {_none}..{_ours}")
    check("anti-tamper: an 'ours' answer still clears the counter",
          src[_ours:_ours + 120].find("self._ident_seen = 0") >= 0, "")
    check("anti-tamper: an 'unknown' answer is not treated as ours or foreign",
          'who = "unknown"' in src and 'elif who == "ours":' in src, "")


def test_pill_tooltip_explains_the_warning():
    """The pill and ITS OWN tooltip must not contradict each other.

    The tooltip said "'● Running' means Windows traffic goes through HookIP
    right now" and never mentioned the bypassed state, so the amber
    "● Running — bypassed" was explained by a sentence claiming the
    opposite - the exact false position the word is there to prevent.
    """
    src = inspect.getsource(appmod)
    _i = src.index("Tooltip(self.status_pill")
    tip = src[_i:_i + 900]
    check("anti-tamper: the pill tooltip explains 'bypassed'",
          "bypassed" in tip.lower(), "")
    check("anti-tamper: it says the traffic is NOT protected in that state",
          "not" in tip.lower() and ("protect" in tip.lower()
                                    or "past it" in tip.lower()), "")


test_watch_sees_a_change_immediately()
test_watch_never_raises_and_degrades_honestly()
test_own_writes_are_not_tamper()
test_identity_catches_an_impostor()
test_wiring_is_complete()
test_pill_cannot_stay_false_green()
test_alternating_squatter_cannot_hide()
test_pill_tooltip_explains_the_warning()


def test_registry_watch_classification():
    """Engaged mid-Start catch-up, no own-write window masking, pending
    coalescing, and the own-value no-op path - functionally, not by source."""
    import types as _types
    _q = []

    def _mk(**kw):
        a = _types.SimpleNamespace(
            running=False, _proxy_engaged=True,
            _reg_watch=_types.SimpleNamespace(
                last_change=lambda: (time.time(), 1)),
            _reg_burst=_types.SimpleNamespace(is_ours=lambda _w: True),
            cfg=_types.SimpleNamespace(port=8890), _live_port=8890,
            pac_token="tok",
            _ui_queue=_types.SimpleNamespace(put=lambda item: _q.append(item)),
            _proxy_tamper_reason=lambda cur: "ProxyEnable was turned OFF")
        for _k, _v in kw.items():
            setattr(a, _k, _v)
        return a

    _q.clear()
    _a = _mk()
    with mock.patch.object(winproxy, "read_current",
                           return_value={"ProxyEnable": 0}):
        types.MethodType(appmod.App._on_proxy_key_changed, _a)()
    check("watch-classify: engaged mid-Start foreign change is queued",
          bool(_q) and _q[0][0] == "reapply_drift"
          and _q[0][1][0] == "ProxyEnable was turned OFF"
          and _a._reg_seen == 1, f"{_q} seen={getattr(_a, '_reg_seen', None)}")
    with mock.patch.object(winproxy, "read_current",
                           return_value={"ProxyEnable": 0}):
        types.MethodType(appmod.App._on_proxy_key_changed, _a)()
    check("watch-classify: a suppressed repeat sets a consumed pending flag",
          getattr(_a, "_reg_pending_evt", False) is True and len(_q) == 1,
          f"pending={getattr(_a, '_reg_pending_evt', None)} q={len(_q)}")
    # own write window saying "ours" must NOT skip classification: readback
    # is the source of truth, and the values are ours -> silent no-op
    _q.clear()
    _b = _mk(_proxy_tamper_reason=lambda cur: None)
    with mock.patch.object(winproxy, "read_current",
                           return_value={"ProxyEnable": 1,
                                         "ProxyServer": "127.0.0.1:8890",
                                         "AutoConfigURL": ""}):
        types.MethodType(appmod.App._on_proxy_key_changed, _b)()
    check("watch-classify: readback matching ours is a silent no-op",
          _q == [] and getattr(_b, "_reg_seen", 0) == 0, str(_q))
    # not engaged (stopped and latch clear) -> ignore
    _q.clear()
    _c = _mk(running=False, _proxy_engaged=False)
    with mock.patch.object(winproxy, "read_current",
                           return_value={"ProxyEnable": 0}):
        types.MethodType(appmod.App._on_proxy_key_changed, _c)()
    check("watch-classify: not engaged -> no event queued", _q == [], str(_q))


def test_diagnostics_and_hard_block_are_honest():
    """Diagnostics must distinguish own vs child vs latch vs failed sweep,
    and own-process debugger must hard-stop without mislabelling a child."""
    import types as _types
    _msgs = []

    def _mk_log():
        return _types.SimpleNamespace(
            warn=lambda m: _msgs.append(("warn", m)),
            error=lambda m: _msgs.append(("error", m)),
            debug=lambda m: None, info=lambda m: None, ok=lambda m: None)

    class _Diag:
        watchdog: Any
        _debug_blocked: bool

        def __init__(self, **kw):
            self.rows = []
            self._debug_blocked = False
            self.watchdog = None
            for _k, _v in kw.items():
                setattr(self, _k, _v)

        def _diag_result(self, check, result, details="", tag="info"):
            self.rows.append((check, result, details, tag))
            return "row"

    def _live(pid=4242):
        return _types.SimpleNamespace(pid=pid, poll=lambda: None)

    def _diag(own=False, remote=False, qerr="", tools=(), failed=False,
              pending=False, blocked=False, child=False):
        d = _Diag()
        d._debug_blocked = blocked
        if child:
            d.watchdog = _types.SimpleNamespace(_procs=[_live()])
        with mock.patch.object(appmod.antidebug, "definitive_debugger",
                               lambda: own), \
             mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                               lambda *a, **k: remote), \
             mock.patch.object(appmod.antidebug, "attach_query_error",
                               lambda: qerr), \
             mock.patch.object(appmod.antidebug, "debug_tool_processes",
                               lambda *a, **k: list(tools)), \
             mock.patch.object(appmod.antidebug, "sweep_failed",
                               lambda: failed), \
             mock.patch.object(appmod.antidebug, "scan_pending",
                               lambda: pending), \
             mock.patch.object(appmod.antidebug, "last_scan_error",
                               lambda: "CreateToolhelp32Snapshot failed (5)"):
            types.MethodType(appmod.App._diag_antitamper, d)()
        return d.rows[-1]

    _r = _diag()
    check("diag anti-tamper: clean machine is OK with the exact wording",
          _r[0] == "Anti-tamper" and _r[1] == "OK"
          and _r[2] == "no debugger attached · no RE tools running", str(_r))
    _r = _diag(own=True)
    check("diag anti-tamper: own debugger is WARN and names Start refusal",
          _r[1] == "WARN" and "ATTACHED to HookIP" in _r[2]
          and "Start is refused" in _r[2], str(_r))
    _r = _diag(own=True, child=True, remote=True)
    check("diag anti-tamper: own debugger takes priority over child label",
          "ATTACHED to HookIP" in _r[2] and "watchdog child" not in _r[2],
          str(_r))
    _r = _diag(child=True, remote=True)
    check("diag anti-tamper: watchdog child is named as the child",
          _r[1] == "WARN" and "watchdog child" in _r[2], str(_r))
    _r = _diag(child=True, remote=False, qerr="cannot open PID 4242 (5)")
    check("diag anti-tamper: failed child query is WARN, not green",
          _r[1] == "WARN" and "could not check a watchdog child" in _r[2],
          str(_r))
    _r = _diag(blocked=True)
    check("diag anti-tamper: latched hard block stays WARN after detach",
          _r[1] == "WARN" and "earlier this session" in _r[2], str(_r))
    _r = _diag(failed=True, tools=["x64dbg"])
    check("diag anti-tamper: failed sweep is stale WARN, never green",
          _r[1] == "WARN" and "process scan FAILED" in _r[2]
          and "stale" in _r[2] and "x64dbg" in _r[2], str(_r))
    _r = _diag(pending=True)
    check("diag anti-tamper: pending sweep is not reported as known clean",
          _r[1] == "WARN" and "INCOMPLETE" in _r[2] and "stale" in _r[2],
          str(_r))
    _r = _diag(tools=["x64dbg", "frida"])
    check("diag anti-tamper: RE tools warn with sorted names",
          _r[1] == "WARN" and "frida, x64dbg" in _r[2], str(_r))

    # hard-block tick vs child advisory, functional with mocks
    _sched = []
    _stopped = []

    def _tick_app(**kw):
        a = _types.SimpleNamespace(
            log=_mk_log(), _antitamper_at=0.0, _antitamper_after=None,
            _ANTITAMPER_ATTACH_TOAST=appmod.App._ANTITAMPER_ATTACH_TOAST,
            _ANTITAMPER_TOOL_TOAST=appmod.App._ANTITAMPER_TOOL_TOAST,
            _dbg_attach_at=0.0, _dbg_tools_at=0.0,
            root=_types.SimpleNamespace(
                after=lambda ms, fn: _sched.append(fn)))
        a.watchdog = _types.SimpleNamespace(_procs=[_live()])
        a._hard_stop_for_debugger = lambda: _stopped.append(1)
        for _k, _v in kw.items():
            setattr(a, _k, _v)
        return a

    _msgs.clear()
    _t = _tick_app()
    with mock.patch.object(appmod.antidebug, "definitive_debugger",
                           lambda: True), \
         mock.patch.object(appmod.antidebug, "debug_env_allowed",
                           lambda: False), \
         mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: True), \
         mock.patch.object(appmod.antidebug, "attach_query_error",
                           lambda: ""), \
         mock.patch.object(appmod.antidebug, "debug_tool_processes",
                           lambda *a, **k: []), \
         mock.patch.object(appmod.antidebug, "sweep_failed", lambda: False), \
         mock.patch.object(appmod.antidebug, "scan_pending", lambda: False), \
         mock.patch.object(appmod.antidebug, "scan_generation",
                           lambda: 1.0), \
         mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
        types.MethodType(appmod.App._antitamper_tick, _t)()
    check("tick hard-block: own debugger latches and schedules stop",
          getattr(_t, "_debug_blocked", False) is True and len(_sched) == 1
          and any("attached to HookIP" in m for _lvl, m in _msgs),
          f"blocked={getattr(_t, '_debug_blocked', None)} sched={len(_sched)} {_msgs}")
    check("tick hard-block: no false 'watchdog child' warning when own attached",
          not any("watchdog child" in m for _lvl, m in _msgs), str(_msgs))

    _msgs.clear()
    _sched.clear()
    _t2 = _tick_app()
    with mock.patch.object(appmod.antidebug, "definitive_debugger",
                           lambda: True), \
         mock.patch.object(appmod.antidebug, "debug_env_allowed",
                           lambda: True), \
         mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: False), \
         mock.patch.object(appmod.antidebug, "attach_query_error",
                           lambda: ""), \
         mock.patch.object(appmod.antidebug, "debug_tool_processes",
                           lambda *a, **k: []), \
         mock.patch.object(appmod.antidebug, "sweep_failed", lambda: False), \
         mock.patch.object(appmod.antidebug, "scan_pending", lambda: False), \
         mock.patch.object(appmod.antidebug, "scan_generation",
                           lambda: 1.0), \
         mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
        types.MethodType(appmod.App._antitamper_tick, _t2)()
    check("tick hard-block: HOOKIP_ALLOW_DEBUG opt-out does not stop",
          not getattr(_t2, "_debug_blocked", False) and not _sched
          and not _msgs and _t2._antitamper_own is True, str(_msgs))

    _msgs.clear()
    _sched.clear()
    _t3 = _tick_app()
    with mock.patch.object(appmod.antidebug, "definitive_debugger",
                           lambda: False), \
         mock.patch.object(appmod.antidebug, "debug_env_allowed",
                           lambda: False), \
         mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: True), \
         mock.patch.object(appmod.antidebug, "attach_query_error",
                           lambda: ""), \
         mock.patch.object(appmod.antidebug, "debug_tool_processes",
                           lambda *a, **k: []), \
         mock.patch.object(appmod.antidebug, "sweep_failed", lambda: False), \
         mock.patch.object(appmod.antidebug, "scan_pending", lambda: False), \
         mock.patch.object(appmod.antidebug, "scan_generation",
                           lambda: 1.0), \
         mock.patch.object(appmod.notify, "notify", lambda *a, **k: None):
        types.MethodType(appmod.App._antitamper_tick, _t3)()
    check("tick hard-block: child debugger is advisory (warn, no stop)",
          not getattr(_t3, "_debug_blocked", False) and not _sched
          and _t3._antitamper_child is True
          and any("watchdog child" in m for _lvl, m in _msgs),
          f"{_msgs} sched={_sched}")


def test_debug_start_refusal_is_live_and_env_aware():
    import types as _types
    _logs = []
    _a = _types.SimpleNamespace(
        _debug_blocked=False,
        log=_types.SimpleNamespace(error=lambda m: _logs.append(m)))
    with mock.patch.object(appmod.antidebug, "debug_env_allowed",
                           lambda: False), \
         mock.patch.object(appmod.antidebug, "definitive_debugger",
                           lambda: True):
        r_live = types.MethodType(
            appmod.App._debug_start_refusal, _a)()
    check("start refusal: live debugger blocks Start immediately + latches",
          r_live is True and _a._debug_blocked is True
          and any("HOOKIP_ALLOW_DEBUG=1" in m for m in _logs), str(_logs))
    _logs.clear()
    _a2 = _types.SimpleNamespace(
        _debug_blocked=False,
        log=_types.SimpleNamespace(error=lambda m: _logs.append(m)))
    with mock.patch.object(appmod.antidebug, "debug_env_allowed",
                           lambda: True), \
         mock.patch.object(appmod.antidebug, "definitive_debugger",
                           lambda: True):
        r_env = types.MethodType(
            appmod.App._debug_start_refusal, _a2)()
    check("start refusal: HOOKIP_ALLOW_DEBUG=1 lets a deliberate debug start",
          r_env is False and _a2._debug_blocked is False and _logs == [],
          str(_logs))
    _logs.clear()
    _a3 = _types.SimpleNamespace(
        _debug_blocked=True,
        log=_types.SimpleNamespace(error=lambda m: _logs.append(m)))
    with mock.patch.object(appmod.antidebug, "debug_env_allowed",
                           lambda: False), \
         mock.patch.object(appmod.antidebug, "definitive_debugger",
                           lambda: False):
        r_latch = types.MethodType(
            appmod.App._debug_start_refusal, _a3)()
    check("start refusal: detach after attach keeps Start refused",
          r_latch is True and len(_logs) == 1, str(_logs))


def test_splash_native_honesty():
    import types as _types

    def _splash_case(report):
        _v = _types.SimpleNamespace(_native_report=report)
        return types.MethodType(appmod.App._native_splash_status, _v)(
            "Rust splitter")

    check("splash native: ok report says self-check ok",
          _splash_case({"ok": True, "state": "ok"}).endswith(
              "self-check ok"), "")
    check("splash native: failed self-check is named, not 'ok'",
          "FAILED" in _splash_case({"ok": False, "state": "blocked"})
          and "self-check ok" not in
          _splash_case({"ok": False, "state": "blocked"}), "")
    check("splash native: missing/disabled/refused/absent stay honest",
          all("self-check ok" not in _splash_case(_r) for _r in (
              {"ok": False, "state": "missing"},
              {"ok": False, "state": "disabled"},
              {"ok": False, "state": "refused"}, None, {}))
          and "Python parser active" in
          _splash_case({"ok": False, "state": "blocked"}), "")


def test_identity_guard_cases():
    import types as _types
    _pac_cur = {"ProxyEnable": 0, "ProxyServer": None,
                "AutoConfigURL": "http://127.0.0.1:8890/tok123.pac",
                "ProxyOverride": None}

    class _Log:
        def __init__(self):
            self.lines = []

        def _w(self, lvl):
            return lambda m: self.lines.append((lvl, str(m)))

        debug = property(lambda self: self._w("debug"))
        info = property(lambda self: self._w("info"))
        ok = property(lambda self: self._w("ok"))
        warn = property(lambda self: self._w("warn"))
        error = property(lambda self: self._w("error"))

    class _Q:
        def __init__(self):
            self.items = []

        def put(self, item):
            self.items.append(item)

    def _identity_app():
        return _types.SimpleNamespace(
            running=True, proxy=object(), log=_Log(), _ui_queue=_Q(),
            cfg=_types.SimpleNamespace(port=8890, proxy_mode="pac",
                                       env_proxy=False),
            pac_token="tok123", _live_port=8890,
            _alive_token="alive-token-XYZ", _identity_mono=0.0,
            _bypass_seen=0, _ident_seen=0, _ident_warn_at=0.0,
            _desync_warn_at=0.0, _wpad_warn_at=0.0, _drift_queued=False,
            _last_vpn_state=None,
            root=_types.SimpleNamespace(after=lambda *a, **k: None))

    def _run_guards(a):
        with mock.patch.object(winproxy, "read_current",
                               return_value=_pac_cur), \
             mock.patch.object(winproxy, "read_wpad_detect",
                               return_value=False), \
             mock.patch.object(winproxy, "clear_wpad_bit",
                               return_value=True), \
             mock.patch.object(winproxy, "machine_proxy_policy",
                               return_value={"blocks_hookip": False}), \
             mock.patch.object(winproxy, "_read_env_values",
                               return_value={}), \
             mock.patch.object(winproxy, "_env_record", return_value={}), \
             mock.patch.object(winproxy, "set_user_env_proxy",
                               return_value=(True, "set")), \
             mock.patch.object(winproxy, "mask_proxy", lambda p: p):
            types.MethodType(
                appmod.App._system_proxy_guards, a)()

    _seen_tokens = []

    def _ident_foreign(port, token, timeout=0.0):
        _seen_tokens.append((port, token))
        return "foreign"

    _ia = _identity_app()
    with mock.patch.object(winproxy, "proxy_identity", _ident_foreign):
        _run_guards(_ia)
        check("guard identity: runs in PAC mode with the memory-only token",
              _seen_tokens == [(8890, "alive-token-XYZ")]
              and _ia._ident_seen == 1,
              f"{_seen_tokens} seen={_ia._ident_seen}")
        _ia._identity_mono = 0.0
        _run_guards(_ia)
    check("guard identity: second foreign answer logs the NOT HookIP error",
          _ia._ident_seen == 2 and any(
              "is NOT HookIP" in m for _l, m in _ia.log.lines),
          f"seen={_ia._ident_seen} {_ia.log.lines}")

    _ia2 = _identity_app()
    _ia2._ident_seen = 1
    with mock.patch.object(winproxy, "proxy_identity",
                           lambda *a, **k: (_ for _ in ()).throw(
                               OSError("probe failed"))):
        _run_guards(_ia2)
    check("guard identity: a failed probe is unknown, not 'ours' or 'foreign'",
          _ia2._ident_seen == 1
          and not any("is NOT HookIP" in m for _l, m in _ia2.log.lines),
          f"seen={_ia2._ident_seen} {_ia2.log.lines}")

    _ia3 = _identity_app()
    _ia3._ident_seen = 1
    with mock.patch.object(winproxy, "proxy_identity",
                           lambda *a, **k: "none"):
        _run_guards(_ia3)
    check("guard identity: a 'none' answer does not reset the foreign counter",
          _ia3._ident_seen == 1, f"seen={_ia3._ident_seen}")

    _ia4 = _identity_app()
    _ia4._ident_seen = 3
    with mock.patch.object(winproxy, "proxy_identity",
                           lambda *a, **k: "ours"):
        _run_guards(_ia4)
    check("guard identity: a proven 'ours' answer resets the counter",
          _ia4._ident_seen == 0, f"seen={_ia4._ident_seen}")


# ---- anti-tamper tick: throttled, own hard block vs child advisory ----
# the watch fires every dashboard tick; without the throttle an attached
# debugger would re-log (and re-toast) 30 times a minute for as long as
# it stayed. The throttle is the only thing keeping that readable.
try:
    _at_fakes = []

    def _make_at(attached, tools):
        class _Log:
            def __init__(self):
                self.lines = []
            def warn(self, m):
                self.lines.append(m)
            def error(self, m):
                self.lines.append(m)
        f = types.SimpleNamespace(
            log=_Log(), _dbg_attach_at=0.0, _dbg_tools_at=0.0,
            _antitamper_at=0.0,
            _ANTITAMPER_ATTACH_TOAST=appmod.App._ANTITAMPER_ATTACH_TOAST,
            _ANTITAMPER_TOOL_TOAST=appmod.App._ANTITAMPER_TOOL_TOAST)
        _at_fakes.append(f)
        return f

    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: False),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes", lambda: []),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: None):
        f = _make_at(False, [])
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: clean machine logs nothing", f.log.lines == [],
              str(f.log.lines))
        check("antitamper: state tuple is set",
              f._antitamper_state == (False, []), str(f._antitamper_state))

    # A dead watchdog Popen can linger in _procs briefly. Its PID may be
    # recycled by Windows; checking it could report a debugger on an
    # unrelated process. Only live children may be inspected.
    _seen_children = []

    class _LiveProc:
        pid = 4242
        @staticmethod
        def poll():
            return None

    class _DeadProc:
        pid = 9999
        @staticmethod
        def poll():
            return 1

    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda pids=(): _seen_children.append(tuple(pids))
                           or False),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes", lambda: []),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: None):
        f2 = _make_at(False, [])
        f2.watchdog = types.SimpleNamespace(_procs=[_LiveProc(), _DeadProc()])
        types.MethodType(appmod.App._antitamper_tick, f2)()
    check("antitamper: only LIVE watchdog children are checked",
          bool(_seen_children) and _seen_children[0] == (4242,),
          str(_seen_children))

    _t0 = time.time()
    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: True),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes", lambda: []),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: None):
        f = _make_at(True, [])
        f.watchdog = types.SimpleNamespace(_procs=[_LiveProc()])
        types.MethodType(appmod.App._antitamper_tick, f)()
        n1 = len(f.log.lines)
        check("antitamper: debugger attached to watchdog logs once",
              n1 == 1 and "watchdog child" in f.log.lines[0],
              str(f.log.lines))
        types.MethodType(appmod.App._antitamper_tick, f)()
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: throttle holds within the window",
              len(f.log.lines) == 1, str(f.log.lines))
        f._dbg_attach_at = _t0 - appmod.App._ANTITAMPER_ATTACH_TOAST - 1
        f._antitamper_at = _t0 - 6.0   # past the 5 s tick throttle
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: re-logs after the throttle window",
              len(f.log.lines) == 2, str(f.log.lines))
        check("antitamper: own vs child state is kept separate",
              f._antitamper_own is False and f._antitamper_child is True,
              f"{f._antitamper_own}/{f._antitamper_child}")

    _gen = [1.0]
    with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                           lambda *a, **k: False),          mock.patch.object(
            appmod.antidebug, "debug_tool_processes",
            lambda: ["x64dbg.exe", "cheatengine-x86_64.exe"]),          mock.patch.object(
            appmod.antidebug, "scan_generation", lambda: _gen[0]),          mock.patch.object(
            appmod.antidebug, "scan_pending", lambda: False),          mock.patch.object(
            appmod.antidebug, "sweep_failed", lambda: False),          mock.patch.object(
            appmod.notify, "notify", lambda *a, **k: (_ for _ in ()).throw(
                RuntimeError("toast down"))):
        f = _make_at(False, ["x64dbg.exe", "cheatengine-x86_64.exe"])
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: one cached scan is only ONE sighting",
              not f.log.lines and f._dbg_tool_hits == 1,
              f"hits={getattr(f, '_dbg_tool_hits', None)} {f.log.lines}")
        _gen[0] = 2.0
        f._antitamper_at = 0.0      # next DISTINCT scan is second sighting
        types.MethodType(appmod.App._antitamper_tick, f)()
        check("antitamper: RE tools logged, names sorted",
              len(f.log.lines) == 1 and
              "cheatengine-x86_64.exe, x64dbg.exe" in f.log.lines[0],
              str(f.log.lines))
        check("antitamper: a broken toast never breaks the tick",
              f._antitamper_state == (False,
                                      ["x64dbg.exe", "cheatengine-x86_64.exe"]),
              str(getattr(f, "_antitamper_state", None)))
        # a failed or still-pending sweep is never a green "no tools" verdict
        with mock.patch.object(appmod.antidebug, "sweep_failed",
                               lambda: True):
            f_fail = _make_at(False, [])
            types.MethodType(appmod.App._antitamper_tick, f_fail)()
            check("antitamper: a failed sweep is marked unknown (not clean)",
                  f_fail._antitamper_tools_known is False
                  and f_fail._antitamper_scan_failed is True
                  and f_fail.log.lines == [], str(f_fail.log.lines))
except Exception as exc:            # noqa: BLE001 — headless CI safety
    check("antitamper tick: skipped", "skipped" in str(exc), str(exc))

# ---- anti-tamper lease: one wake-up at the due time, not a 1 s poll ----
# The fallback clock exists so the probe still runs when dashboard passes
# stop coming. It used to re-arm every 1000 ms for the whole session and
# was never cancelled when the dashboard ran the probe itself: measured 10
# Tk wake-ups per 12 s on an idle, stopped app for a probe that never ran.
def test_antitamper_lease_is_one_wake_up_and_cancelled_by_the_probe():
    try:
        class _AtRoot:
            def __init__(self):
                self.after_calls = []
                self.cancelled = []
            def after(self, ms, fn=None, *a):
                self.after_calls.append(
                    (ms, getattr(fn, "__name__", str(fn))))
                return f"t{len(self.after_calls)}"
            def after_cancel(self, aid):
                self.cancelled.append(aid)

        with mock.patch.object(appmod.antidebug, "remote_debugger_attached",
                               lambda *a, **k: False),          mock.patch.object(
                appmod.antidebug, "debug_tool_processes", lambda: []),          mock.patch.object(
                appmod.notify, "notify", lambda *a, **k: None):
            f = _make_at(False, [])
            f.root = _AtRoot()
            f._antitamper_clock = types.MethodType(
                appmod.App._antitamper_clock, f)
            f._antitamper_after = None
            f._antitamper_at = time.time() - 1.0    # 1 s into the throttle
            types.MethodType(appmod.App._antitamper_tick, f)()
            _calls = f.root.after_calls
            check("antitamper: the fallback clock is armed for the REST of "
                  "the lease, not a 1 s poll",
                  len(_calls) == 1 and _calls[0][1] == "_antitamper_clock"
                  and 3500 <= _calls[0][0] <= 4200, str(_calls))
            # the dashboard pass that runs the probe hands the lease back
            f._antitamper_at = time.time() - 6.0
            f._antitamper_after = "leased"
            types.MethodType(appmod.App._antitamper_tick, f)()
            check("antitamper: a real probe cancels the fallback timer",
                  f.root.cancelled == ["leased"]
                  and f._antitamper_after is None,
                  f"{f.root.cancelled} "
                  f"{getattr(f, '_antitamper_after', None)}")
    except Exception as exc:            # noqa: BLE001 — headless CI safety
        check("antitamper lease: skipped", "skipped" in str(exc), str(exc))


test_antitamper_lease_is_one_wake_up_and_cancelled_by_the_probe()

test_registry_watch_classification()
test_diagnostics_and_hard_block_are_honest()
test_debug_start_refusal_is_live_and_env_aware()
test_splash_native_honesty()
test_identity_guard_cases()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)

