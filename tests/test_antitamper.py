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
import os
import socket
import sys
import threading
import time
import winreg

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import regwire, winproxy  # noqa: E402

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


test_watch_sees_a_change_immediately()
test_watch_never_raises_and_degrades_honestly()
test_own_writes_are_not_tamper()
test_identity_catches_an_impostor()
test_wiring_is_complete()

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
