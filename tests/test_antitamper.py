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
    # a callback that raises must not kill the watcher thread
    _make_key()
    boom_hits = []

    def boom():
        boom_hits.append(1)
        raise RuntimeError("callback")

    w2 = regwire.ProxyKeyWatch(boom, key_path=_KEY)
    try:
        w2.start()
        time.sleep(0.2)
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _KEY, 0,
                           winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "P2", 0, winreg.REG_SZ, "x")
        k.Close()
        time.sleep(0.4)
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
    srv2 = ProxyServer(cfg, _Log(), _Stats(), "realtoken123")
    srv2.start(allow_fallback=True)
    try:
        live = cfg.port
        check("identity: our own listener answers 'ours'",
              winproxy.proxy_identity(live, "realtoken123", timeout=0.6)
              == "ours", str(live))
        check("identity: the same listener with the wrong token is 'foreign'",
              winproxy.proxy_identity(live, "nope", timeout=0.4) == "foreign",
              "")
        # the probe is answered AND closed - it never becomes a request
        s = socket.socket()
        s.settimeout(2)
        s.connect(("127.0.0.1", live))
        s.sendall(b"GET /realtoken123.alive?x=1 HTTP/1.1\r\nHost: 127.0.0.1"
                  b"\r\nConnection: close\r\n\r\n")
        resp = s.recv(512)
        s.close()
        check("identity: the probe is answered locally, not forwarded",
              b"hookip" in resp and b"200" in resp, str(resp[:24]))
    finally:
        srv2.stop()
    check("identity: a stopped listener is 'none' again",
          winproxy.proxy_identity(cfg.port, "realtoken123",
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
          '".alive"' in psrc, "")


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
    _fwd = src.index("self._ident_seen = 0", _none)
    _ours = src.index("else:", _none)
    check("anti-tamper: a 'none' answer no longer resets the impostor counter",
          not (_none < _fwd < _ours),
          f"reset at offset {_fwd}, none-branch {_none}..{_ours}")
    check("anti-tamper: an 'ours' answer still clears the counter",
          src[_ours:_ours + 120].find("self._ident_seen = 0") >= 0, "")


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

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)

