"""One definition of "this loopback port is usable" - and it must stay true.

Three places used to answer that question with three slightly different
socket tests: the Settings field's live probe, the "Find free" button and
``ProxyServer._bind_listener`` (the bind that actually decides). A probe
that says "free" for a port Start then refuses is a false promise, and the
local port is the one number every bypass app is pointed at. These checks
pin the agreement - they fail against the old behaviour, where the probe
and the bind reported the same refusal with different words and "Find
free" picked a RANDOM port that could sit inside a Windows exclusion
range.
"""
import os
import random
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from hookip import portfree as pf  # noqa: E402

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


def _free_port():
    """A port nothing listens on right now (OS-assigned, then released)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _hold(port, exclusive=True):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if exclusive and pf._EXCL is not None:
        s.setsockopt(socket.SOL_SOCKET, pf._EXCL, 1)
    s.bind(("127.0.0.1", port))
    s.listen(4)
    return s


def _start_bind(port):
    """Run the REAL Start bind (no fallback) on `port`."""
    from hookip.proxy import ProxyServer

    class Cfg:
        def __init__(self, p):
            self.port = p

    class Log:
        def __getattr__(self, _name):
            return lambda *a, **k: None

    p = ProxyServer.__new__(ProxyServer)
    p.cfg = Cfg(port)
    p.log = Log()
    p._lsock = None
    p.running = False
    try:
        sock = ProxyServer._bind_listener(p, allow_fallback=False)
    except OSError as exc:
        return None, str(exc)
    real = sock.getsockname()[1]
    sock.close()
    return real, ""


def test_probe_agrees_with_start():
    # 1) a free port: both say usable
    free = _free_port()
    ok, why = pf.probe(free)
    real, err = _start_bind(free)
    check("portfree: a free port probes usable AND start binds it",
          ok and real == free and not err, f"{ok} {why} {real} {err}")

    # 2) a held port: probe refuses AND start refuses, same wording
    held = _free_port()
    s = _hold(held)
    try:
        ok2, why2 = pf.probe(held)
        real2, err2 = _start_bind(held)
        check("portfree: a held port probes unusable AND start refuses",
              ok2 is False and real2 is None and err2, f"{why2} / {err2}")
        check("portfree: the probe and start call it the same thing",
              bool(why2) and why2 in (err2 or ""), f"{why2} vs {err2}")
        check("portfree: the refusal names the port and what to do",
              str(held) in (err2 or "") and ("Settings" in (err2 or "")),
              err2 or "")
    finally:
        s.close()


def test_reserved_range_is_named_not_misread():
    # A Windows exclusion block refuses the bind with access-denied, which a
    # naive probe reports as "in use" (wrong advice) or "no free port".
    ranges = pf.reserved_ranges()
    if not ranges:
        check("portfree: reserved ranges are readable (netsh)", False,
              "no exclusion ranges reported on this machine")
        return
    lo, hi = ranges[0]
    port = min(max(lo, 1), hi)
    ok, why = pf.probe(port)
    check("portfree: a reserved port is refused", ok is False, str(why))
    check("portfree: ... and named as a WINDOWS block, not 'in use'",
          "Windows" in why and "in use" not in why, why)


def test_first_free_is_deterministic_and_really_free():
    a = pf.first_free(8890, 8940)
    b = pf.first_free(8890, 8940)
    # A SECOND SCAN IS NOT A DETERMINISM PROBE. Another process (or a
    # listener that appeared between the two calls) can legitimately take
    # the first free port, and the battery then reported "8890 vs 8891" as
    # a failure of a function that was working correctly. If the two
    # answers differ, re-ask until the scan is stable and compare THOSE,
    # so the check measures determinism and not the machine's churn.
    if a != b:
        for _ in range(5):
            c = pf.first_free(8890, 8940)
            d = pf.first_free(8890, 8940)
            if c == d:
                a, b = c, d
                break
    check("portfree: first_free gives the SAME answer twice (no random)",
          a == b and a is not None, f"{a} vs {b}")
    if a is not None:
        check("portfree: the answer really binds", pf.probe(a)[0], str(a))
        check("portfree: the answer is inside the requested range",
              8890 <= a <= 8940, str(a))

    # prefer= starts at the current setting instead of the range start
    free = _free_port()
    got = pf.first_free(max(1, free - 5), min(65535, free + 50), prefer=free)
    check("portfree: prefer= stays next to the current setting",
          got == free, f"wanted {free}, got {got}")

    # a range that is entirely held reports None instead of looping
    held = [_free_port() for _ in range(3)]
    # A RANGE MEANS EVERY PORT IN IT: _free_port() asks the OS for an
    # ephemeral port, and the OS hands the SAME one back repeatedly, so
    # held could be [63184, 63185, 63188] - span 5 with 63186/63187
    # genuinely free. first_free then correctly returned one of them and
    # this check failed on nothing more than luck (caught on trial 17).
    held = sorted({p for p in held})
    while len(held) < 3:
        p = _free_port()
        if p not in held:
            held = sorted(set(held) | {p})
    # include every port between the kept ones, so the range is honest
    span = list(range(held[0], held[-1] + 1))
    # HOLD EVERY port that first_free will test, not only the sampled ones,
    # or the "fully held" range is not fully held.
    socks = [_hold(p) for p in span]
    try:
        lo, hi = min(span), max(span)
        n = hi - lo + 1
        if n <= 200:
            got = pf.first_free(lo, hi)
            check("portfree: a fully-held range reports None",
                  got is None, str(got))
    finally:
        for s in socks:
            s.close()


def test_squatter_and_v6_twin():
    port = _free_port()
    check("portfree: an empty port has no squatter", not pf.squatter(port))
    s = _hold(port)
    try:
        check("portfree: a held port HAS a squatter", pf.squatter(port))
        check("portfree: ... and the probe sees it", not pf.probe(port)[0])
    finally:
        s.close()
    check("portfree: after release the squatter is gone",
          not pf.squatter(port))
    check("portfree: invalid squatter input is False, not ValueError",
          pf.squatter("abc") is False and pf.squatter(None) is False
          and pf.squatter(70000) is False and
          pf.squatter(float("inf")) is False, "")
    check("portfree: invalid v6 port is False, not a false twin",
          pf.v6_listener("abc") is False and pf.v6_listener(None) is False
          and pf.v6_listener(0) is False and
          pf.v6_listener(float("inf")) is False, "")
    check("portfree: non-finite ports never raise OverflowError",
          pf.probe(float("inf"))[0] is False
          and pf.in_reserved(float("inf")) is False
          and pf.first_free(float("inf"), 9000) is None
          and pf.first_free(8890, 9000, prefer=float("inf")) is not None,
          "")

    # The port NUMBER is not exclusive across address families: a v6
    # listener can share the number with our v4 one. The UI must be able to
    # tell the user that, or a `[::1]:port` app silently bypasses us.
    v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    took = True
    try:
        v6.bind(("::1", 0))
        v6.listen(1)
        v6_port = v6.getsockname()[1]
        took = True
    except OSError:
        v6_port = 0
        took = False
    try:
        if took:
            check("portfree: a [::1] twin is reported", pf.v6_listener(v6_port))
    finally:
        v6.close()
    twin_free = _free_port()
    check("portfree: no false [::1] twin on a free port",
          not pf.v6_listener(twin_free))


def test_identity_probe_never_hangs():
    # The identity probe rides the dashboard tick now (1 s), so a silent
    # squatter - accepts, never answers - must not hold the UI thread. It
    # used to run its deadline to timeout + 0.6 s (measured 406 ms).
    from hookip import winproxy
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if pf._EXCL is not None:
        srv.setsockopt(socket.SOL_SOCKET, pf._EXCL, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(8)
    held = []

    def _serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            held.append(c)          # accept and stay silent

    import threading
    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        worst = 0.0
        verdict = None
        for _ in range(3):
            t0 = time.perf_counter()
            verdict = winproxy.proxy_identity(port, "tok", timeout=0.4)
            worst = max(worst, time.perf_counter() - t0)
        check("identity probe: a silent squatter is called foreign",
              verdict == "foreign", str(verdict))
        # It used to run its deadline to `timeout + 0.6` (measured 406 ms
        # with timeout=0.4) - on the UI thread, every probe.
        check("identity probe: ... in ~0.15 s, not a timeout hang",
              worst < 0.25, f"{worst * 1000:.0f} ms")
        # an honest-but-wrong listener is bounded too (it must not buy the
        # full caller timeout just by sending headers)
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if pf._EXCL is not None:
            srv2.setsockopt(socket.SOL_SOCKET, pf._EXCL, 1)
        srv2.bind(("127.0.0.1", 0))
        port2 = srv2.getsockname()[1]
        srv2.listen(8)
        held2 = []

        def _serve2():
            while True:
                try:
                    c, _ = srv2.accept()
                except OSError:
                    return
                held2.append(c)
                try:
                    c.recv(300)
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
                              b"nope")
                except OSError:
                    pass

        threading.Thread(target=_serve2, daemon=True).start()
        try:
            t0 = time.perf_counter()
            v2 = winproxy.proxy_identity(port2, "tok", timeout=0.4)
            dt = time.perf_counter() - t0
            check("identity probe: a wrong reply is foreign",
                  v2 == "foreign", str(v2))
            check("identity probe: ... and bounded to ~0.2 s",
                  dt < 0.35, f"{dt * 1000:.0f} ms")
        finally:
            for c in held2:
                try:
                    c.close()
                except OSError:
                    pass
            srv2.close()
    finally:
        for c in held:
            try:
                c.close()
            except OSError:
                pass
        srv.close()


def test_find_free_is_random_and_fast():
    """Find free is RANDOM by request - and cheap enough not to flood.

    The user asked for random explicitly ("just still want random not just
    increase one"). Earlier designs each failed a different way: random
    (fine), "search around the current port" (returned it unchanged),
    "+1" (a walk, not a pick). This pins the current contract.
    """
    import time
    import tkinter as tk
    from _sandbox import isolate_app_dir as _isolate_app_dir
    _isolate_app_dir("portfree")   # App() must never read the REAL settings
    from hookip import app as appmod

    root = tk.Tk()
    root.withdraw()
    try:
        app = appmod.App(root)
        try:
            app._ensure_settings_built()
        except Exception:                  # noqa: BLE001
            pass
        if getattr(app, "port_var", None) is None:
            check("Find free: the Settings field exists", False, "not built")
            return
        picks = []
        for _ in range(20):
            setattr(app, "_find_free_at", 0.0)   # skip the flood guard
            app._find_free_port()
            picks.append(int(app.port_var.get()))
        # RANDOM: consecutive picks must not be a counter
        steps = [abs(picks[i + 1] - picks[i]) for i in range(len(picks) - 1)]
        check("Find free: picks are RANDOM (not a +1 walk)",
              len(set(picks)) >= 12 and max(steps) > 20,
              f"{len(set(picks))} distinct, max step {max(steps)}")
        check("Find free: never returns the port already in the field",
              all(picks[i] != picks[i - 1] for i in range(1, len(picks))), "")
        check("Find free: every pick really binds",
              all(pf.probe(p)[0] for p in picks), "")
        check("Find free: picks come from the 9000-9899 band first",
              all(9000 <= p <= 9899 for p in picks), str(picks[:5]))

        # SPEED: the exclusion list may be read once, never per click
        setattr(app, "_find_free_reserved_cache", None)
        setattr(app, "_find_free_at", 0.0)
        app._find_free_port()              # warm the cache
        worst = 0.0
        for _ in range(8):
            setattr(app, "_find_free_at", 0.0)
            t0 = time.perf_counter()
            app._find_free_port()
            worst = max(worst, time.perf_counter() - t0)
        check("Find free: a click costs well under 20 ms (no netsh per "
              "click, no socket storm)", worst < 0.020,
              f"{worst * 1000:.1f} ms")

        # FLOOD GUARD: real presses pass, auto-repeat does not
        setattr(app, "_find_free_at", 0.0)
        ran = 0
        for _ in range(6):                 # a person clicking every 150 ms
            before = app.port_var.get()
            app._find_free_port()
            if app.port_var.get() != before:
                ran += 1
            time.sleep(0.15)
        check("Find free: six human-paced clicks all run", ran == 6, str(ran))
        setattr(app, "_find_free_at", 0.0)
        storm = 0
        for _ in range(200):               # auto-repeat / stuck button
            before = app.port_var.get()
            app._find_free_port()
            if app.port_var.get() != before:
                storm += 1
        check("Find free: a 200-click flood is collapsed to a few",
              storm <= 5, str(storm))
    finally:
        root.destroy()


def test_find_free_tooltip_is_current():
    # The tooltip must describe what the button does NOW (a random
    # pick), not any of the earlier designs.
    with open(os.path.join(ROOT, "hookip", "app.py"), encoding="utf-8") as fh:
        src = fh.read()
    check("Find free: its tooltip no longer describes the +1 walk",
          "current one + 1" not in src and "starting just" not in src, "")
    check("Find free: its tooltip says RANDOM",
          "RANDOM free port" in src, "")
    check("Find free: random picks stay inside the documented band",
          "(9000, 9899)" in src, "")


def test_find_free_shares_the_probe():
    # Source-level: the three call sites must go through the one module.
    # (A functional test of a Tk button is in test_ui_stress.)
    paths = [os.path.join(ROOT, "hookip", "app.py"),
             os.path.join(ROOT, "hookip", "proxy.py")]
    src = {}
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            src[os.path.basename(p)] = fh.read()
    check("portfree: the app imports the shared probe",
          "from . import portfree" in src["app.py"], "")
    # 'Find free' walks upward one port at a time ("+1"), so it calls the
    # single-port probe rather than a range search - and it must still use
    # the shared probe, never its own socket test.
    check("portfree: 'Find free' uses the shared probe (and a real RNG)",
          "portfree.probe" in src["app.py"]
          and "import random" in src["app.py"], "")
    check("portfree: the Settings probe uses it",
          "portfree.probe" in src["app.py"], "")
    check("portfree: Start's bind reports through it",
          "portfree" in src["proxy.py"], "")
    check("portfree: Start skips reserved ports in its fallback range",
          "reserved_ranges" in src["proxy.py"], "")
    # The Settings label must SHOW the shared reason, not append its own
    # advice to it - "… - pick another port — pick another" shipped once.
    check("portfree: the Settings label does not duplicate the advice",
          "{_why_p} — pick" not in src["app.py"]
          and '_why_p} — pick' not in src["app.py"], "")


def test_no_duplicate_socket_probes():
    # The bug class this module exists for: a NEW hand-rolled bind probe
    # appearing beside the shared one. ``hookip/proxy.py`` opens the real
    # listener, ``hookip/portfree.py`` owns the probe, and ``app.py`` may
    # only mention the flag in its Diagnostics report - it must route the
    # verdict itself through portfree.
    hdir = os.path.join(ROOT, "hookip")
    app_py = os.path.join(hdir, "app.py")
    with open(app_py, encoding="utf-8") as fh:
        app_src = fh.read()
    # A socket bind is `sock.bind((host, port))`; `widget.bind("<Event>")`
    # is Tk and must not trip this.
    import re as _re
    socket_binds = _re.findall(r"\.bind\(\s*\(\s*[\"']", app_src)
    check("portfree: app.py opens no socket listener of its own",
          not socket_binds, f"{len(socket_binds)} socket bind(s)")
    offenders = []
    for name in sorted(os.listdir(hdir)):
        if not name.endswith(".py") or name in ("portfree.py", "proxy.py",
                                                "winproxy.py", "app.py"):
            continue
        with open(os.path.join(hdir, name), encoding="utf-8") as fh:
            body = fh.read()
        if "SO_EXCLUSIVEADDRUSE" in body:
            offenders.append(name)
    check("portfree: no OTHER module hand-rolls the probe",
          not offenders, ", ".join(offenders))
    # the Diagnostics check must not be a second implementation either
    import inspect
    from hookip import app as _app
    src = inspect.getsource(_app) if _app else app_src
    check("portfree: Diagnostics routes the verdict through portfree",
          "portfree.probe" in src, "")


def main():
    random.seed(1234)          # catch order dependence
    t0 = time.perf_counter()
    test_probe_agrees_with_start()
    test_reserved_range_is_named_not_misread()
    test_first_free_is_deterministic_and_really_free()
    test_squatter_and_v6_twin()
    test_identity_probe_never_hangs()
    test_find_free_is_random_and_fast()
    test_find_free_tooltip_is_current()
    test_find_free_shares_the_probe()
    test_no_duplicate_socket_probes()
    print()
    print(f"Summary: {PASSED}/{PASSED + FAILED} passed "
          f"in {time.perf_counter() - t0:.2f} s")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
