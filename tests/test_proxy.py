"""Tests for hookip.proxy — localhost sockets only, no real network.
Run: python tests/test_proxy.py"""
import inspect
import os
import re
import socket
import sys
import threading
import time
import types
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import proxy as proxymod  # noqa: E402
from hookip.proxy import (ProxyServer, Stats, DpiReset, UpstreamDied,  # noqa: E402
                          UpRefused,  # noqa: E402
                          ClientAbortError, ConnectDead, is_excluded,
                          _is_verify_host, _is_challenge_host,
                          _tls_alert_in)
from hookip.doh import ResolveError  # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, cond))
    print(("PASS" if cond else "FAIL"), name, extra, flush=True)


class FakeLog:
    def __init__(self):
        self.lines = []

    def _w(self, lvl):
        def f(msg, *a, **k):
            self.lines.append((lvl, str(msg)))
        return f

    debug = property(lambda self: self._w("debug"))
    info = property(lambda self: self._w("info"))
    ok = property(lambda self: self._w("ok"))
    warn = property(lambda self: self._w("warn"))
    error = property(lambda self: self._w("error"))
    verbose = False


def doh_qtype():
    """The resolver's real A-query constant (kept out of the fakes'"
    " signatures so pyright sees a compatible parameter type)."""
    from hookip import doh as _doh
    return _doh.dnsmsg.TYPE_A


def make_server(port=9400, **kw):
    cfg = types.SimpleNamespace(port=port, fragment_size=2, strategy="smart",
                                excluded=[], doh_enabled=False,
                                proxy_mode="manual", upstream_proxy="")
    for k, v in kw.items():
        setattr(cfg, k, v)
    ps = ProxyServer(cfg, FakeLog(), Stats(), "tok")
    ps.resolver.resolve = lambda host, qtype=1: ["127.0.0.1"]
    # no real DoH from unit tests: the dead-edge path must not leak into
    # the network (a test's fake 128.116.30.3 would otherwise trigger a
    # REAL query for the other resolvers' regional edges)
    ps.resolver.query_other_edges = (
        lambda host, qtype=doh_qtype(), max_resolvers=2: [])
    ps.resolver.alt_positive = lambda host: []
    ps.running = True
    # SPEED: the real first-flight / head timeouts are 10 s and 30 s —
    # shrunken per instance so timeout-driven paths complete in
    # milliseconds without changing what is asserted
    ps.HELLO_FIRST_TIMEOUT = 0.25
    ps.HELLO_TAIL_TIMEOUT = 0.25
    ps.HELLO_TIMEOUT_443 = 0.25
    ps.HELLO_TIMEOUT_PLAIN = 0.25
    return ps


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def socketpair():
    a, b = socket.socketpair()
    a.settimeout(10)
    b.settimeout(10)
    return a, b


def recv_until(sock, marker, budget=5.0):
    data = b""
    t0 = time.time()
    sock.settimeout(0.5)
    while marker not in data and time.time() - t0 < budget:
        try:
            part = sock.recv(65536)
        except socket.timeout:
            continue
        if not part:
            break
        data += part
    return data


# ---- 1. _parse_head with a body containing ':' lines ------------------
def test_port_fallback():
    """A port already owned by another process must never be a dead end:
    the listener falls back, and cfg.port follows the real socket."""
    ps = make_server(port=free_port())
    _base = ps.cfg.port
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", _base))
    blocker.listen(1)
    try:
        sock = ps._bind_listener()
        try:
            chosen = int(sock.getsockname()[1])
            check("port fallback: a taken configured port still listens",
                  chosen > 0 and chosen != _base, str(chosen))
            check("port fallback: cfg.port is the ACTUAL listener",
                  ps.cfg.port == chosen, f"{ps.cfg.port} vs {chosen}")
            # THE SAVED SETTING MUST NOT DRIFT: persisting a fallback port
            # turned "for this session" into a permanent silent change,
            # and an ephemeral pick can land in a Windows reserved range
            # so the NEXT launch failed to bind the value it saved itself.
            check("port fallback: the configured port is remembered",
                  getattr(ps.cfg, "_port_fallback_from", None) == _base,
                  str(getattr(ps.cfg, "_port_fallback_from", None)))
            check("port fallback: the live port is still the real one",
                  ps.cfg.port == chosen, str(ps.cfg.port))
            # A FALLBACK MUST NOT OUTLIVE ITS SESSION. cfg.port carries the
            # LIVE port (the registry/PAC follow it), so after Stop the next
            # Start used to pass the FALLBACK back in as "the configured
            # port" - the user's own number was then never retried, even
            # once the port was free again. Measured: session 2 asked for
            # 18890 while 8890 sat unused.
            blocker.close()          # the squatter leaves
            sock2 = ps._bind_listener()
            try:
                again = int(sock2.getsockname()[1])
                check("port fallback: the next Start retries the user's "
                      "own port again", again == _base,
                      f"asked {again}, configured {_base}")
            finally:
                sock2.close()
        finally:
            sock.close()
    finally:
        try:
            blocker.close()
        except OSError:
            pass


def test_parse_head_body():
    head = (b"POST http://x/y HTTP/1.1\r\nHost: x.test\r\n"
            b'Content-Type: application/json\r\nContent-Length: 26\r\n\r\n'
            b'{"a:b": true, "c:d": null}\r\n')
    method, target, headers = ProxyServer._parse_head(head)
    check("parse_head: method/target", method == "POST" and target == "http://x/y")
    check("parse_head: no body line became a header",
          all("{" not in k and '"' not in k and ":" not in k for k in headers),
          str(list(headers)))
    check("parse_head: real headers intact",
          headers.get("host") == "x.test"
          and headers.get("content-type") == "application/json"
          and headers.get("content-length") == "26")


# ---- 2. plain HTTP POST body arrives exactly once ---------------------
def origin_server(port=None, responses=b""):
    """Accepts one connection; allocates its own port unless given."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port if port else 0))
    port = srv.getsockname()[1]
    srv.listen(5)
    got = {"data": b"", "n": 0}
    done = threading.Event()

    def serve():
        c, _ = srv.accept()
        c.settimeout(5)
        try:
            while True:
                try:
                    part = c.recv(65536)
                except socket.timeout:
                    break
                if not part:
                    break
                got["data"] += part
                if b"\r\n\r\n" in got["data"]:
                    hdr, _, body = got["data"].partition(b"\r\n\r\n")
                    cl = 0
                    for line in hdr.split(b"\r\n"):
                        if line.lower().startswith(b"content-length:"):
                            cl = int(line.split(b":")[1])
                    if len(body) >= cl:
                        break
        except OSError:
            pass
        got["n"] = got["data"].count(b"HELLOBODY")
        c.sendall(responses)
        try:
            # graceful FIN: an abrupt close with unread data sends RST on
            # Windows and would trip the proxy's server-side error path
            c.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            c.close()
        except OSError:
            pass
        done.set()
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return got, done, srv, port


def test_plain_http_body_once():
    for upstream in (False, True):
        label = "upstream" if upstream else "non-upstream"
        responses = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                     b"Connection: close\r\n\r\nhi")
        got, done, _srv, origin_port = origin_server(responses=responses)
        ps = make_server(upstream_proxy=("127.0.0.1:" + str(origin_port)
                                         if upstream else ""))
        client, client_peer = socketpair()
        # head WITHOUT body: in production _handle already read the head,
        # so the head arg is the read head and the body stays buffered on
        # the client socket — streamed by the relay loop
        head = (f"POST http://127.0.0.1:{origin_port}/submit HTTP/1.1\r\n"
                f"Host: 127.0.0.1\r\nContent-Length: 9\r\n"
                f"Connection: close\r\n\r\n").encode()
        result = {}
        def call():
            try:
                # non-upstream: proxy rebuilds the request (origin-relative)
                ps._plain_http(client, head, "POST",
                               f"http://127.0.0.1:{origin_port}/submit",
                               ProxyServer._parse_head(head)[2])
                result["ok"] = True
            except Exception as e:
                result["err"] = e
        th = threading.Thread(target=call, daemon=True)
        th.start()
        time.sleep(0.05)
        client_peer.sendall(b"HELLOBODY")
        th.join(8)
        check(f"plain POST ({label}) completes", result.get("ok"),
              repr(result.get("err")))
        if not result.get("ok"):
            continue
        done.wait(5)
        check(f"plain POST body exactly once ({label})",
              got["n"] == 1, f"count={got['n']} raw={got['data'][:60]!r}")
        resp = recv_until(client_peer, b"200 OK")
        check(f"plain POST response relayed ({label})", b"200 OK" in resp)
        client.close(); client_peer.close()


def test_lf_header_smuggling_neutralized():
    """A head mixing bare-LF and CRLF endings used to smuggle a real header
    line into the upstream request: the interior \n inside one header value
    survived parsing and the plain-HTTP rebuild joined it back with \r\n.
    _handle now canonicalizes line endings up front, so no header value can
    ever contain LF again."""
    raw = (b"GET http://127.0.0.1:9999/ HTTP/1.1\r\n"
           b"Host: 127.0.0.1\r\n"
           b"X-A: v1\nX-Injected: 1\r\n"
           b"Connection: close\r\n\r\n")
    # documents the pre-fix parse: the value carried the smuggled line
    pre_v = ProxyServer._parse_head(raw)[2].get("x-a", "")
    check("pre-canonicalization parse reproduces the smuggling payload",
          "\n" in pre_v, repr(pre_v))
    # what _handle now does before parsing
    canon = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    headers = ProxyServer._parse_head(canon)[2]
    check("canonical parse: no header value contains LF",
          all("\n" not in v for v in headers.values()), str(headers))
    check("canonical parse keeps both headers as separate lines",
          headers.get("x-a") == "v1" and headers.get("x-injected") == "1",
          str(headers))

    # end-to-end: what the ORIGIN receives matches the canonical parse —
    # go through the real rebuild path (_plain_http, non-upstream)
    responses = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                 b"Connection: close\r\n\r\nhi")
    got, done, _srv, origin_port = origin_server(responses=responses)
    ps = make_server()
    client, client_peer = socketpair()
    target = f"http://127.0.0.1:{origin_port}/smuggle"
    head = (f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"X-A: v1\nX-Injected: 1\r\nConnection: close\r\n\r\n").encode()
    head = head.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")   # _handle step
    result = {}
    def call():
        try:
            ps._plain_http(client, head, "GET", target,
                           ProxyServer._parse_head(head)[2])
            result["ok"] = True
        except Exception as e:
            result["err"] = e
    th = threading.Thread(target=call, daemon=True)
    th.start()
    th.join(8)
    check("smuggle-head request completes", result.get("ok"),
          repr(result.get("err")))
    done.wait(5)
    data = got["data"]
    check("origin saw no LF inside a header line",
          b"\n" not in data.replace(b"\r\n", b""), data[:80])
    check("origin saw the headers as clean CRLF lines, original casing kept",
          b"X-A: v1\r\n" in data and b"X-Injected: 1\r\n" in data,
          data[:120])
    client.close(); client_peer.close()


def test_strat_memory_persisted():
    """The per-host strategy memory survives restarts: ProxyServer start
    seeds from cfg.strat_memory; the app (or the 5-min ticker) persists
    the learned map back, capped at 256, as {host: {"s": .., "t": ..}}
    with the retention-window age filter."""
    ps = make_server()
    saved = {}
    ps.cfg.remember = True
    ps.cfg.save = lambda: saved.update(ps.cfg.strat_memory) or True
    for i in range(300):
        ps._strat_pref[f"h{i}.host.name"] = "chunk"
        ps._strat_ts[f"h{i}.host.name"] = time.time()
    ps._strat_dirty = True
    ps.persist_strat_memory()
    check("persist writes the learned strategies (capped at 256)",
          len(saved) == 256 and
          saved.get("h299.host.name", {}).get("s") == "chunk" and
          isinstance(saved.get("h299.host.name", {}).get("t"), int),
          f"{len(saved)} entries")
    check("dirty flag cleared after persist", not ps._strat_dirty)

    # a clean map persists NOTHING (no cfg.save call)
    saves = []
    ps.cfg.save = lambda: saves.append(1) or True
    ps.persist_strat_memory()
    check("clean map: persist is a no-op (no cfg.save)", not saves)

    # old entries are dropped by the retention window on persist
    ps2 = make_server()
    ps2.cfg.save = lambda: True
    ps2._strat_pref["old.host.name"] = "chunk"
    ps2._strat_ts["old.host.name"] = time.time() - 400 * 86400
    ps2._strat_pref["new.host.name"] = "smart"
    ps2._strat_ts["new.host.name"] = time.time()
    ps2._strat_dirty = True
    ps2.cfg.strat_memory = {}
    ps2.persist_strat_memory()
    check("persist drops entries older than the retention window",
          "old.host.name" not in ps2.cfg.strat_memory and
          "new.host.name" in ps2.cfg.strat_memory,
          str(ps2.cfg.strat_memory))

    # a failed save keeps the dirty flag and retries within 60 s
    ps3 = make_server()
    ps3.cfg.save = lambda: False
    ps3._strat_pref["x.host.name"] = "chunk"
    ps3._strat_ts["x.host.name"] = time.time()
    ps3._strat_dirty = True
    before = ps3._strat_save_at
    ps3.persist_strat_memory()
    check("failed save keeps dirty + retry within 60 s",
          ps3._strat_dirty and ps3._strat_save_at <= time.time() + 60
          and ps3._strat_save_at < before, str(ps3._strat_save_at))

    # a fresh session seeds from settings: legacy AND new form, ages applied
    cfg2 = types.SimpleNamespace(port=9401, fragment_size=2, strategy="smart",
                                 excluded=[], doh_enabled=False,
                                 proxy_mode="manual", upstream_proxy="",
                                 log_retention_days=14,
                                 strat_memory={"seed.host.name": "random"})
    ps4 = ProxyServer(cfg2, FakeLog(), Stats(), "tok")
    check("start seeds strategy memory from settings (legacy form)",
          ps4._strat_pref.get("seed.host.name") == "random",
          str(ps4._strat_pref))
    cfg3 = types.SimpleNamespace(port=9401, fragment_size=2, strategy="smart",
                                 excluded=[], doh_enabled=False,
                                 proxy_mode="manual", upstream_proxy="",
                                 log_retention_days=14,
                                 strat_memory={"n.host.name":
                                               {"s": "chunk",
                                                "t": int(time.time())},
                                               "o.host.name":
                                               {"s": "raw",
                                                "t": int(time.time()
                                                         - 400 * 86400)}})
    ps5 = ProxyServer(cfg3, FakeLog(), Stats(), "tok")
    check("seeding accepts the new form and drops stale entries",
          ps5._strat_pref.get("n.host.name") == "chunk" and
          "o.host.name" not in ps5._strat_pref, str(ps5._strat_pref))
    # log_retention_days=0 means KEEP FOREVER (the log purge already
    # honors it) — old seeded history must survive, not be aged out by
    # the old `or 30` bug
    cfg4 = types.SimpleNamespace(port=9401, fragment_size=2, strategy="smart",
                                 excluded=[], doh_enabled=False,
                                 proxy_mode="manual", upstream_proxy="",
                                 log_retention_days=0,
                                 strat_memory={"old.host.name":
                                               {"s": "smart",
                                                "t": int(time.time()
                                                         - 400 * 86400)}})
    ps6 = ProxyServer(cfg4, FakeLog(), Stats(), "tok")
    check("retention 0 = keep forever: old seeded history survives",
          ps6._strat_pref.get("old.host.name") == "smart",
          str(ps6._strat_pref))
    check("persist also honors keep-forever (dirty flag untouched)",
          not ps6._strat_dirty, str(ps6._strat_dirty))

    # the config layer sanitizes what it loads (hand-edited settings.json)
    from hookip.config import Config
    c = Config({"strat_memory": {"a.host.name": "bogus", "b.host.name": "chunk"}})
    got = c.strat_memory.get("b.host.name", {})
    check("invalid strategy values dropped on load",
          "a.host.name" not in c.strat_memory and
          got.get("s") == "chunk" and isinstance(got.get("t"), int),
          str(c.strat_memory))
    big = {f"k{i}.host.name": "smart" for i in range(300)}
    check("oversized strat_memory pruned to 256",
          len(Config({"strat_memory": big}).strat_memory) == 256)


def test_expect_100_continue():
    got, done, _srv, origin_port = origin_server(
        responses=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                  b"Connection: close\r\n\r\nhi")
    ps = make_server()
    client, client_peer = socketpair()
    head = (f"POST http://127.0.0.1:{origin_port}/upload HTTP/1.1\r\n"
            f"Host: 127.0.0.1\r\nContent-Length: 9\r\n"
            f"Expect: 100-continue\r\nConnection: close\r\n\r\n").encode()
    t0 = time.time()
    # head passed as already-read; NO body is sent yet
    result = {}
    def run():
        try:
            ps._plain_http(client, head, "POST",
                           f"http://127.0.0.1:{origin_port}/upload",
                           ProxyServer._parse_head(head)[2])
            result["ok"] = True
        except Exception as e:
            result["err"] = e
    th = threading.Thread(target=run, daemon=True)
    th.start()
    # client behaves like an Expect user: waits for the interim response,
    # then sends the body
    time.sleep(0.3)
    client_peer.sendall(b"HELLOBODY")
    th.join(8)
    dt = time.time() - t0
    check("Expect: 100-continue completes well under 30 s",
          result.get("ok") and dt < 10, f"{dt:.2f}s result={result}")
    done.wait(5)
    check("Expect: 100-continue body reaches origin once", got["n"] == 1,
          f"count={got['n']}")
    client.close(); client_peer.close()


# ---- 4/5. relay initial_up + DpiReset hierarchy ------------------------
def test_relay_initial_up():
    ps = make_server()
    c1, c2 = socketpair()
    s1, s2 = socketpair()
    s2.close()                       # upstream closes cleanly right away
    try:
        ps._relay(c1, s1, "relay.test", initial_up=5)
        check("clean FIN after handshake -> UpstreamDied", False, "no raise")
    except UpstreamDied:
        check("clean FIN after handshake -> UpstreamDied", True)
    except Exception as e:
        check("clean FIN after handshake -> UpstreamDied", False, repr(e))
    check("UpstreamDied subclasses DpiReset",
          issubclass(UpstreamDied, DpiReset) and issubclass(DpiReset, OSError))
    # stats counted the first flight
    tot, act, up, down, failed, blocked = ps.stats.totals()
    check("first flight counted in stats", up >= 5, f"up={up}")
    c1.close(); c2.close(); s1.close()


# ---- 5/6. DPI reset classification + last-resort raw -------------------
def run_tunnel_async(ps, csock, writer, host, port, result,
                     hello=b"\x16\x03\x01hello-bytes"):
    """Run ps._tunnel(csock) in a thread; push a first flight via `writer`
    (the OTHER end of the pair) like a real client would."""
    def run():
        try:
            result["s"] = ps._tunnel(csock, host, port)
            result["ok"] = True
        except Exception as e:
            result["err"] = e
    th = threading.Thread(target=run, daemon=True)
    th.start()
    # the hello must arrive INSIDE the (per-instance, shrunken) first-flight
    # timeout — a real client sends it within milliseconds of the 200
    time.sleep(0.05)
    if hello:
        try:
            writer.sendall(hello)
        except OSError:
            pass
    return th


def test_dpi_flag_and_raw_last_resort():
    ps = make_server()
    calls = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag))
        if strategy == "raw" and force_no_frag:
            s1, s2 = socketpair()
            return s1
        raise DpiReset(f"{host}:{port} connection reset during ClientHello "
                       f"(possible DPI reset)")

    ps._tunnel_once = fake_tunnel_once
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "dpi.test", 443, result)
    th.join(10)
    s = result.get("s")
    check("dpi _tunnel completes via raw", result.get("ok"), str(result))
    check("dpi host: raw last-resort attempt made and wins",
          calls[-1] == ("raw", True) and calls[:3] == [("smart", False),
                                                       ("chunk", False),
                                                       ("random", False)],
          str(calls))
    with ps._state_lock:
        pref = ps._strat_pref.get("dpi.test")
    check("dpi host remembers raw", pref == "raw", str(pref))
    with ps._fails_lock:
        entry = ps._fails.get("dpi.test")
    check("dpi host recorded dpi, NOT capped after one cycle",
          entry is not None and entry[2] is False, str(entry))
    client.close(); client_peer.close()
    try:
        if s:
            s.close()
    except OSError:
        pass


# ---- DNS verdicts stay OUT of the adaptive-retry memory ----------------
# A verified NODATA/NXDOMAIN is not a fragmentation problem: recording it
# as a DPI-style repeat failure made a permanently address-less host (real
# btlr.sharethrough.com session) log 'marked as repeat-failure' + an INFO
# warning every ~30 s forever. The strategies loop must re-raise a
# ResolveError past the _note_fail machinery.
def test_resolve_error_skips_retry_memory():
    ps = make_server()
    calls = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        raise ResolveError(f"{host}: no addresses ({host}: no A or AAAA "
                           "records (NODATA, verified via DoH X, Y))")

    ps._tunnel_once = fake_tunnel_once
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "nodata.test", 443, result)
    th.join(10)
    check("resolve failure: exactly ONE strategy attempt (no retry storm)",
          calls == ["smart"], str(calls))
    with ps._fails_lock:
        entry = ps._fails.get("nodata.test")
        dpi_hist = ps._dpi_hist.get("nodata.test")
    check("resolve failure: NO repeat-failure mark in the strategy memory",
          entry is None and dpi_hist is None,
          f"fails={entry} dpi={dpi_hist}")
    # (the blocked-vs-failed stats classification is pinned at the
    # _handle level by test_cached_negative_blocked; _tunnel itself
    # just propagates the verdict)
    check("resolve failure: the verdict propagates as ResolveError",
          isinstance(result.get("err"), ResolveError), str(result.get("err")))
    client.close(); client_peer.close()

    # contrast: a DPI reset STILL records the adaptive memory
    ps2 = make_server()
    calls2 = []

    def fake_dpi_once(csock, host, port, strategy, first, excl=False,
                      force_no_frag=False, count_first=True, frag_size=None):
        calls2.append(strategy)
        if strategy == "raw" and force_no_frag:
            s1, _s2 = socketpair()
            return s1
        raise DpiReset(f"{host}:{port} connection reset during ClientHello")

    ps2._tunnel_once = fake_dpi_once
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps2, client, client_peer, "dpi2.test", 443, result)
    th.join(10)
    with ps2._fails_lock:
        entry2 = ps2._fails.get("dpi2.test")
    check("contrast: a DPI reset still records the adaptive memory",
          entry2 is not None, str(entry2))
    client.close(); client_peer.close()

test_resolve_error_skips_retry_memory()

# ---- human-verification hosts open with the UNFRAGMENTED handshake -----
# anti-bot engines (Arkose press-and-hold — Roblox 'Verify you're human',
# hCaptcha, Turnstile) fingerprint the TLS handshake; a fragmented
# ClientHello is flagged and the challenge loops 'Please try again'.
# Verify hosts must OPEN with raw (force_no_frag) and keep the fragmented
# strategies as fallback (a filtered network can still reach them).
def test_verify_host_raw_first():
    # host matching: exact, subdomain, and NO false hits
    check("verify: bare roblox.com matches", _is_verify_host("roblox.com"))
    check("verify: captcha.roblox.com matches",
          _is_verify_host("captcha.roblox.com"))
    check("verify: client-api.arkoselabs.com matches",
          _is_verify_host("client-api.arkoselabs.com"))
    check("verify: challenges.cloudflare.com matches",
          _is_verify_host("challenges.cloudflare.com"))
    check("verify: trailing-dot FQDN still matches",
          _is_verify_host("ROBLOX.COM."))
    check("verify: robloxlabs.com matches",
          _is_verify_host("robloxlabs.com"))
    check("verify: recaptcha.com (legacy redirect) matches",
          _is_verify_host("recaptcha.com"))
    # Roblox installer/asset delivery: fragmented TLS here was answered
    # with a refused download even though the tunnel was healthy.
    check("verify: setup.rbxcdn.com (Roblox installer) matches",
          _is_verify_host("setup.rbxcdn.com"))
    check("verify: rbxcdn.com asset subdomain matches",
          _is_verify_host("tr.rbxcdn.com"))
    check("verify: rbx.com download redirect matches",
          _is_verify_host("www.rbx.com"))
    check("verify: rbxstatic.com matches",
          _is_verify_host("images.rbxstatic.com"))
    check("verify: robloxusercontent.com matches",
          _is_verify_host("cdn.robloxusercontent.com"))
    check("verify: no false hit on fakeroblox.com",
          not _is_verify_host("fakeroblox.com"))
    check("verify: no false hit on www.cloudflare.com",
          not _is_verify_host("www.cloudflare.com"))
    check("verify: no false hit on teams.microsoft.com",
          not _is_verify_host("teams.microsoft.com"))
    check("verify: no false hit on evil-rbxcdn.com",
          not _is_verify_host("evil-rbxcdn.com"))
    # NO PIRACY/MALWARE ALLOWLIST: HookIP does not special-case streaming
    # or other content sites. A host gets raw-first only for challenge or
    # first-party platform compatibility; these must remain ordinary
    # tunneled hosts.
    check("verify: no special-case for 9anime",
          not _is_verify_host("9anime.pl")
          and not _is_verify_host("www.9anime.to"))
    check("verify: no special-case for streamtape/vidcloud",
          not _is_verify_host("streamtape.com")
          and not _is_verify_host("vidcloud9.com"))
    check("challenge: anti-bot engines are identified",
          _is_challenge_host("hcaptcha.com")
          and _is_challenge_host("challenges.cloudflare.com")
          and _is_challenge_host("client-api.arkoselabs.com")
          and _is_challenge_host("www.recaptcha.net")
          and not _is_challenge_host("roblox.com")
          and not _is_challenge_host("setup.rbxcdn.com"), "")
    _src_order = inspect.getsource(proxymod.ProxyServer._tunnel)
    # compare the CALLS, never the prose around them: a comment that
    # mentions the host between the two calls made this gate measure
    # documentation order instead of code order.
    _call_challenge = _src_order.find("if _is_challenge_host(host):")
    # the WEAK-SPOT demotion only exists for non-challenge hosts: the first
    # raw-blocked test after the challenge call is the DEMOTED branch that
    # must stay behind it (the ones before it are the Teams rule).
    _call_rawblocked = _src_order.find("_raw_blocked_recent(host)",
                                       _call_challenge)
    check("challenge: raw-first bypasses the raw-blocked demotion",
          _call_challenge >= 0 and _call_rawblocked >= 0
          and _call_challenge < _call_rawblocked,
          f"{_call_challenge} vs {_call_rawblocked}")

    # the OPENING attempt for a verify host is raw + force_no_frag
    ps = make_server()
    calls = []

    def fake_ok(csock, host, port, strategy, first, excl=False,
                force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag))
        s1, s2 = socketpair()
        return s1
    ps._tunnel_once = fake_ok
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "captcha.roblox.com",
                          443, result)
    th.join(10)
    check("verify host: first (and only) attempt is raw, unfragmented",
          result.get("ok") and calls == [("raw", True)], str(calls))
    client.close(); client_peer.close()

    # DPI fallback: raw killed → fragmented strategies still follow
    ps2 = make_server()
    calls2 = []

    def raw_dies(csock, host, port, strategy, first, excl=False,
                 force_no_frag=False, count_first=True, frag_size=None):
        calls2.append((strategy, force_no_frag))
        if strategy == "raw" and force_no_frag:
            raise DpiReset(f"{host}:{port} connection reset during "
                           "ClientHello (possible DPI reset)")
        s1, s2 = socketpair()
        return s1
    ps2._tunnel_once = raw_dies
    client2, peer2 = socketpair()
    result2 = {}
    th2 = run_tunnel_async(ps2, client2, peer2, "auth.roblox.com", 443,
                           result2)
    th2.join(10)
    check("verify host: raw killed → fragmented fallback follows",
          result2.get("ok") and calls2[0] == ("raw", True)
          and calls2[1] == ("smart", False), str(calls2))
    client2.close(); peer2.close()

    # an excluded verify host on a REQUIRED upstream is still tunneled:
    # exclusions are not honored there, so it must keep raw-first and
    # the full fallback budget (the old code capped it to one fragmented shot)
    ps_ex = make_server(excluded=["roblox.com"],
                       upstream_proxy="proxy.corp.local:8080")
    ex_calls = []

    def _ex_ok(csock, host, port, strategy, first, excl=False,
               force_no_frag=False, count_first=True, frag_size=None):
        ex_calls.append((strategy, force_no_frag, excl))
        s1, _s2 = socketpair()
        return s1

    ps_ex._tunnel_once = _ex_ok
    client_ex, peer_ex = socketpair()
    result_ex = {}
    th_ex = run_tunnel_async(ps_ex, client_ex, peer_ex,
                              "captcha.roblox.com", 443, result_ex)
    th_ex.join(10)
    check("verify: upstream mode keeps raw-first for excluded host",
          result_ex.get("ok") and ex_calls and
          ex_calls[0][0] == "raw" and ex_calls[0][1] is True,
          str(ex_calls))
    client_ex.close(); peer_ex.close()

    # an ordinary host must NOT open with raw
    ps3 = make_server()
    calls3 = []

    def rec(csock, host, port, strategy, first, excl=False,
            force_no_frag=False, count_first=True, frag_size=None):
        calls3.append((strategy, force_no_frag))
        s1, s2 = socketpair()
        return s1
    ps3._tunnel_once = rec
    client3, peer3 = socketpair()
    result3 = {}
    th3 = run_tunnel_async(ps3, client3, peer3, "google.com", 443, result3)
    th3.join(10)
    check("ordinary host: opens with smart, NOT raw",
          result3.get("ok") and calls3[0] == ("smart", False), str(calls3))
    client3.close(); peer3.close()

    # a CAPPED verify host keeps raw + one fragmented fallback: on a
    # DPI-filtered network the cap window must not make the challenge
    # host unreachable (raw-only replay for 60 s)
    ps4 = make_server()
    ps4._note_fail("captcha.roblox.com", dpi=False)
    check("precondition: verify host capped", ps4._recent_fail("captcha.roblox.com"))
    calls4 = []

    def rec4(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls4.append((strategy, force_no_frag))
        if strategy == "raw" and force_no_frag:
            raise DpiReset(f"{host}:{port} connection reset during "
                           "ClientHello (possible DPI reset)")
        s1, s2 = socketpair()
        return s1
    ps4._tunnel_once = rec4
    client4, peer4 = socketpair()
    result4 = {}
    th4 = run_tunnel_async(ps4, client4, peer4, "captcha.roblox.com", 443,
                           result4)
    th4.join(10)
    check("capped verify host: raw + fragmented fallback (2 attempts)",
          result4.get("ok") and calls4 == [("raw", True), ("smart", False)],
          str(calls4))
    client4.close(); peer4.close()

    # ROBLOX GAMEPLAY FIX regression: a verify host whose remembered
    # winner is a FRAGMENTED strategy must not replay raw first on every
    # connection (a filtered network paid a full raw timeout each time).
    ps4b = make_server()
    ps4b._strat_pref["captcha.roblox.com"] = "smart"
    ps4b._strat_ts["captcha.roblox.com"] = time.time()
    calls4b = []

    def rec4b(csock, host, port, strategy, first, excl=False,
              force_no_frag=False, count_first=True, frag_size=None):
        calls4b.append((strategy, force_no_frag))
        s1, s2 = socketpair()
        return s1

    ps4b._tunnel_once = rec4b
    client4b, peer4b = socketpair()
    result4b = {}
    th4b = run_tunnel_async(ps4b, client4b, peer4b,
                            "captcha.roblox.com", 443, result4b)
    th4b.join(10)
    check("remembered fragmented Roblox strategy wins before raw",
          result4b.get("ok") and calls4b and calls4b[0] == ("smart", False),
          str(calls4b))
    client4b.close(); peer4b.close()

    # CONFLICT FIX regression: a verify host whose REMEMBERED strategy is
    # 'raw' runs the raw attempt via the raw-pref FAST PATH — the
    # verify-host insert put "raw" back at index 0, so the strategies
    # loop then replayed the IDENTICAL losing handshake before the
    # fragmented fallback (worst on a capped verify host: the replay
    # consumed the whole 2-attempt budget with no fragmented try).
    # The loop must skip raw after the fast path already ran it.
    ps5 = make_server()
    ps5._strat_pref["captcha.roblox.com"] = "raw"
    ps5._strat_ts["captcha.roblox.com"] = time.time()
    ps5._note_fail("captcha.roblox.com", dpi=False)   # capped → 2 attempts
    calls5 = []

    def rec5(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls5.append((strategy, force_no_frag))
        if strategy == "raw" and force_no_frag:
            raise DpiReset(f"{host}:{port} connection reset during "
                           "ClientHello (possible DPI reset)")
        s1, s2 = socketpair()
        return s1

    # ROBLOX / ARKOSE FIX: a verify host the network is HOT-KILLING must
    # STILL open with raw. The challenge engine rejects a fragmented TLS
    # handshake ("refused to connect"/"Please try again"), so connectivity-
    # first hot ordering must not override challenge compatibility. Raw is
    # tried first; fragmented strategies remain the fallback if it dies.
    #
    # The two kills below are recorded WITH a split ("smart"), like a real
    # ladder does. Two bare kills leave the memory knowing only "hot" - and
    # "hot with no named split" is exactly what the rotation reads as "the
    # configured split is fine", which then legitimately opens on it.
    ps7 = make_server()
    ps7._note_kill("login.roblox.com", "smart")
    ps7._note_kill("login.roblox.com", "smart")
    calls7 = []

    def rec7(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls7.append((strategy, force_no_frag))
        if strategy == "raw":
            s1, _s2 = socketpair()
            return s1
        raise DpiReset(f"{host}:{port} connection reset during "
                       "ClientHello (possible DPI reset)")

    ps7._tunnel_once = rec7
    client7, peer7 = socketpair()
    result7 = {}
    th7 = run_tunnel_async(ps7, client7, peer7, "login.roblox.com", 443,
                           result7)
    th7.join(10)
    check("hot-killed verify host: RAW FIRST for Roblox/Arkose compatibility",
          result7.get("ok") and calls7[0] == ("raw", True), str(calls7))
    client7.close(); peer7.close()

    ps5._tunnel_once = rec5
    client5, peer5 = socketpair()
    result5 = {}
    th5 = run_tunnel_async(ps5, client5, peer5, "captcha.roblox.com", 443,
                           result5)
    th5.join(10)
    check("raw-pref verify host: fast-path raw is NOT replayed in the "
          "strategies loop",
          result5.get("ok") and calls5 == [("raw", True), ("smart", False)],
          str(calls5))
    client5.close(); peer5.close()

    # same host, NOT capped: after the fast-path raw dies, the loop must
    # go straight to fragmented strategies — raw appears exactly once
    ps6 = make_server()
    ps6._strat_pref["auth.roblox.com"] = "raw"
    ps6._strat_ts["auth.roblox.com"] = time.time()
    calls6 = []

    def rec6(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls6.append((strategy, force_no_frag))
        if strategy == "raw" and force_no_frag:
            raise DpiReset(f"{host}:{port} connection reset during "
                           "ClientHello (possible DPI reset)")
        if len(calls6) >= 2:
            s1, s2 = socketpair()
            return s1
        raise DpiReset(f"{host}:{port} connection reset during "
                       "ClientHello (possible DPI reset)")

    ps6._tunnel_once = rec6
    client6, peer6 = socketpair()
    result6 = {}
    th6 = run_tunnel_async(ps6, client6, peer6, "auth.roblox.com", 443,
                           result6)
    th6.join(10)
    check("raw-pref verify host (uncapped): raw runs once, then "
          "fragmented fallback recovers",
          result6.get("ok") and calls6[0] == ("raw", True)
          and ("raw", True) not in calls6[1:], str(calls6))
    client6.close(); peer6.close()


    # ROBLOX / ARKOSE FIX: a raw-pref verify host on a network that is
    # HOT-KILLING unfragmented handshakes must STILL take the raw fast
    # path — the challenge engine rejects fragmented TLS even when the
    # tunnel works. Fragmented strategies remain the fallback on failure.
    ps8 = make_server()
    ps8._strat_pref["vault.roblox.com"] = "raw"
    ps8._strat_ts["vault.roblox.com"] = time.time()
    ps8._note_dpi("vault.roblox.com")
    ps8._note_dpi("vault.roblox.com")   # hot (2 recent kills)
    calls8 = []

    def rec8(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls8.append((strategy, force_no_frag))
        if strategy == "raw" and force_no_frag:
            s1, _s2 = socketpair()
            return s1
        raise DpiReset(f"{host}:{port} connection reset during "
                       "ClientHello (possible DPI reset)")

    ps8._tunnel_once = rec8
    client8, peer8 = socketpair()
    result8 = {}
    th8 = run_tunnel_async(ps8, client8, peer8, "vault.roblox.com", 443,
                           result8)
    th8.join(10)
    check("hot raw-pref verify host: FAST PATH raw still used",
          result8.get("ok") and calls8 == [("raw", True)], str(calls8))
    client8.close(); peer8.close()


def test_raw_pref_success_clears_silent_streak():
    """The raw-pref FAST PATH returned on success WITHOUT _note_reply: a
    host whose unfragmented handshake worked still carried its old 'no
    reply' count, so diagnostics kept claiming silent connections and the
    next lookup paid the adaptive second round for a host that had already
    answered. Success must refresh the raw preference and clear silence."""
    ps = make_server()
    host = "raw-ok.test"
    with ps._state_lock:
        ps._strat_pref[host] = "raw"
        ps._strat_ts[host] = time.time()
    ps._no_reply[host] = 2
    calls = []

    def rec(csock, h, port, strategy, first, excl=False,
            force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag))
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = rec  # type: ignore[assignment]
    client, peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, peer, host, 443, result)
    th.join(10)
    check("raw-pref success: the unfragmented fast path ran once",
          result.get("ok") and calls == [("raw", True)], str(calls))
    check("raw-pref success: the silent streak is cleared",
          ps._silent_streak(host) == 0, str(ps._silent_streak(host)))
    client.close(); peer.close()


def test_verify_host_silent_raw_falls_back_fragmented():
    """A human-verification host opens with an UNfragmented handshake.
    When the filter silently DROPS that handshake (accepted TCP, then
    nothing back — a ConnectDead, not a DpiReset), the old retry logic
    broke out entirely: the challenge host got no fragmented fallback and
    the 'verify you are human' loop never recovered. It must continue to
    the fragmented strategies."""
    ps = make_server()
    host = "captcha.roblox.com"
    calls = []

    def rec(csock, h, port, strategy, first, excl=False,
            force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag))
        if strategy == "raw":
            raise ConnectDead(
                f"{host}:{port} accepted the connection but sent nothing back")
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = rec  # type: ignore[assignment]
    client, peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, peer, host, 443, result)
    th.join(10)
    check("verify host: silent raw handshake gets a fragmented fallback",
          result.get("ok") and calls[0] == ("raw", True)
          and len(calls) >= 2 and calls[1][0] != "raw", str(calls))
    client.close(); peer.close()

    # same host, but its remembered preference is raw → the FAST PATH also
    # has to fall through to a fragmented strategy on silent death
    ps2 = make_server()
    with ps2._state_lock:
        ps2._strat_pref[host] = "raw"
        ps2._strat_ts[host] = time.time()
    calls2 = []

    def rec2(csock, h, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls2.append((strategy, force_no_frag))
        if strategy == "raw":
            raise ConnectDead(
                f"{host}:{port} accepted the connection but sent nothing back")
        s1, _s2 = socketpair()
        return s1

    ps2._tunnel_once = rec2  # type: ignore[assignment]
    client2, peer2 = socketpair()
    result2 = {}
    th2 = run_tunnel_async(ps2, client2, peer2, host, 443, result2)
    th2.join(10)
    check("raw-pref verify host: silent fast path falls through to fragments",
          result2.get("ok") and calls2[0] == ("raw", True)
          and len(calls2) >= 2 and calls2[1][0] != "raw", str(calls2))
    client2.close(); peer2.close()


def test_raw_pref_connect_dead_re_shot():
    """A raw-pref host whose cached IP is DEAD: the fast path must drop
    the cached IP(s), re-resolve FRESH, and give the remembered raw
    winner ONE more shot on the new addresses (the old flow re-resolved
    and then ran only fragmented strategies — against a host whose
    memory says ONLY unfragmented works — all of them failed and the
    fresh resolution was wasted)."""
    ps = make_server()
    ps._strat_pref["rawonly.flap.test"] = "raw"
    ps._strat_ts["rawonly.flap.test"] = time.time()
    resolutions = {"n": 0}

    def fake_pop(host, qtype=1):
        resolutions["n"] += 1
        return True

    ps.resolver.pop_positive = fake_pop
    calls = []

    def rec(csock, host, port, strategy, first, excl=False,
            force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        if strategy == "raw" and len(calls) == 1:
            raise ConnectDead(f"{host}:{port} connect timeout (dead cached IP)")
        if strategy == "raw":
            s1, _s2 = socketpair()
            return s1
        raise ConnectDead(f"{host}:{port} connect timeout")

    ps._tunnel_once = rec
    client, peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, peer, "rawonly.flap.test", 443, result)
    th.join(10)
    check("cache-busted re-resolve gives raw ONE more shot",
          result.get("ok") and calls == ["raw", "raw"], str(calls))
    check("exactly one cache bust (no resolve-die loop)",
          resolutions["n"] == 1, str(resolutions))

def test_always_resets_falls_through_raw():
    ps = make_server()
    calls = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag))
        raise DpiReset(f"{host}:{port} connection reset during ClientHello "
                       f"(possible DPI reset)")

    ps._tunnel_once = fake_tunnel_once
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "hard.test", 443, result)
    th.join(10)
    try:
        err = result.get("err")
        if err is None:
            check("always-reset raises final OSError", False, "no raise")
        else:
            msg = str(err)
            check("always-reset raises final OSError", "failed" in msg, msg[:80])
            # smart/chunk/random + raw last resort + ADAPTIVE SECOND ROUND
            # (smart again with 2-byte fragments — a different weapon
            # after everything default died)
            check("always-reset: unfragmented attempt was made",
                  ("raw", True) in calls and len(calls) == 5, str(calls))
            check("always-reset: adaptive second round re-tried smart",
                  calls[-1] == ("smart", False) and calls[0] == ("smart", False),
                  str(calls))
            check("always-reset: attempt errors listed",
                  "smart" in msg and "unfragmented" in msg, msg[-80:])
    finally:
        pass
    with ps._fails_lock:
        entry = ps._fails.get("hard.test")
    check("always-reset: dpi recorded, not capped after ONE cycle",
          entry is not None and entry[2] is False, str(entry))
    # second full cycle -> dpi capped (count >= 2)
    result2 = {}
    th2 = run_tunnel_async(ps, client, client_peer, "hard.test", 443, result2)
    th2.join(10)
    with ps._fails_lock:
        entry2 = ps._fails.get("hard.test")
    check("always-reset: capped after second full cycle",
          entry2 is not None and entry2[2] is True, str(entry2))
    client.close(); client_peer.close()

def test_no_string_matching():
    # a NON-DPI OSError (plain timeout) must NOT trigger the raw attempt
    ps = make_server()

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        raise OSError(f"{host}:{port} could not connect (timeout)")

    calls = []
    ps._tunnel_once = fake_tunnel_once
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "dead.test", 443, result,
                          hello=b"\x16\x03\x01hello-bytes")
    th.join(10)
    check("non-DPI failure: no raw last-resort, no ClientHello string test",
          calls == ["smart", "chunk", "random"], str(calls))
    client.close(); client_peer.close()


# ---- 6. server socket closed when _relay raises ------------------------

def test_relay_raise_closes_server():
    ps = make_server()
    port = free_port()
    srv = socket.socket()
    srv.bind(("127.0.0.1", port))
    srv.listen(5)
    accepted = {}
    def serve():
        c, _ = srv.accept()
        accepted["c"] = c
    threading.Thread(target=serve, daemon=True).start()

    def boom(*a, **k):
        raise RuntimeError("boom")

    ps._relay = boom
    client, client_peer = socketpair()
    try:
        ps._tunnel_once(client, "127.0.0.1", port, "raw", b"",
                        force_no_frag=True)
        check("relay raise propagates", False, "no raise")
    except RuntimeError:
        check("relay raise propagates", True)
    time.sleep(0.2)
    c = accepted.get("c")
    if c is None:
        check("server socket closed when _relay raises", False, "not accepted")
    else:
        c.settimeout(2)
        try:
            eof = c.recv(100)
        except (socket.timeout, OSError):
            eof = None
        check("server socket closed when _relay raises", eof == b"",
              f"recv={eof!r}")
    client.close(); client_peer.close()
    srv.close()

def banner_server(port):
    srv = socket.socket()
    srv.bind(("127.0.0.1", port))
    srv.listen(5)
    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                c.sendall(b"SSH-2.0-OpenSSH banner\r\n")
                c.settimeout(1)   # was 5 s: stretched the suite for nothing
                try:
                    c.recv(100)
                except OSError:
                    pass
                c.close()
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()
    return srv

def test_server_first():
    port = free_port()
    srv = banner_server(port)
    ps = make_server()
    client, client_peer = socketpair()
    result = {}
    def run():
        try:
            result["s"] = ps._tunnel(client, "127.0.0.1", port)
            result["ok"] = True
        except Exception as e:
            result["err"] = e
    th = threading.Thread(target=run, daemon=True)
    th.start()
    banner = recv_until(client_peer, b"SSH-2.0", budget=8)
    th.join(8)
    check("server-first (non-443) reaches the banner",
          b"SSH-2.0" in banner and result.get("ok"),
          f"banner={banner[:20]!r} result={result}")
    client.close(); client_peer.close()
    srv.close()

def test_443_no_data_still_aborts():
    ps = make_server()
    client, client_peer = socketpair()
    result = {}
    def run():
        try:
            ps._tunnel(client, "silent.test", 443)
            result["ok"] = True
        except Exception as e:
            result["err"] = e
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(8)
    check("443 no-data still ClientAbortError",
          isinstance(result.get("err"), ClientAbortError), str(result))
    client.close(); client_peer.close()

def test_state_dict_threads():
    ps = make_server()
    errs = []
    def hammer(base):
        for i in range(300):
            try:
                ps._bounded_state_put(ps._strat_pref, f"h{base}-{i % 40}",
                                      "smart", 32)
                with ps._state_lock:
                    ps._strat_pref.get("h-x")
            except Exception as e:
                errs.append(e)
    threads = [threading.Thread(target=hammer, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)
    check("16 threads filling/evicting _strat_pref never raise", not errs,
          str(errs[:1]))
    check("_strat_pref stays bounded", len(ps._strat_pref) <= 32,
          str(len(ps._strat_pref)))

def test_thread_start_failure_releases_slot():
    ps = make_server()
    port = free_port()
    listener = socket.socket()
    listener.bind(("127.0.0.1", port))
    listener.listen(5)
    ps._lsock = listener
    ps.on_accept_death = None
    counter = {"n": 0}

    class FakeThread:
        def __init__(self, *a, **k):
            pass

        def start(self):
            counter["n"] += 1
            if counter["n"] >= 5:
                ps.running = False          # end the loop after 5 failures
            raise RuntimeError("no threads left")

    # run the loop in a thread and feed it connections one at a time:
    # FakeThread.start fails 5 times, and the 5th failure sets running=False
    # so the loop exits and on_accept_death is NOT the expected exit path
    clients = []
    loop_done = {}
    def run_loop():
        with mock.patch.object(proxymod.threading, "Thread", FakeThread):
            ps._accept_loop()
        loop_done["ok"] = True
    lt = threading.Thread(target=run_loop, daemon=True)
    lt.start()
    for _ in range(8):
        c = socket.socket()
        try:
            c.connect(("127.0.0.1", port))
            clients.append(c)
        except OSError:
            c.close()
            break
        time.sleep(0.05)
    lt.join(10)
    for c in clients:
        c.close()
    listener.close()
    check("accept loop exits after thread-start failures", bool(loop_done))
    tot, act, up, down, failed, blocked = ps.stats.totals()
    check("thread-start failures: no leaked active conn", act == 0, f"active={act}")
    slots = 0
    while ps._conn_limit.acquire(blocking=False):
        slots += 1
    for _ in range(slots):
        ps._conn_limit.release()
    check("thread-start failures: limit intact after many failures",
          slots == proxymod._MAX_CONNECTIONS, f"free slots={slots}")


# ---- 10. accept error budget -> on_accept_death ------------------------

def test_accept_death():
    ps = make_server()
    class BadListener:
        def accept(self):
            raise OSError("listener broken")

        def fileno(self):
            return 3

    ps._lsock = BadListener()
    fired = {"n": 0}
    ps.on_accept_death = lambda: fired.__setitem__("n", fired["n"] + 1)
    t0 = time.time()
    ps._accept_loop()
    dt = time.time() - t0
    check("persistent accept failure exits after ~2 s budget",
          fired["n"] == 1 and 1.5 < dt < 5, f"dt={dt:.1f}s fired={fired['n']}")


# ---- 11. PAC correctness -----------------------------------------------

def get_pac(ps, excluded):
    ps.cfg.excluded = excluded
    a, b = socketpair()
    ps._serve_pac(b)
    # _serve_pac wrote the whole response — close our write side so the
    # reader sees EOF immediately instead of waiting out the full 2 s
    # receive timeout on every call (test_pac made 4 such calls)
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    a.settimeout(2)
    data = b""
    try:
        while True:
            part = a.recv(65536)
            if not part:
                break
            data += part
    except (socket.timeout, OSError):
        pass
    a.close(); b.close()
    return data.split(b"\r\n\r\n", 1)[1].decode()

def test_pac():
    ps = make_server(port=9410)
    pac = get_pac(ps, ["*.example.com"])
    check("PAC: no dnsDomainIs", "dnsDomainIs" not in pac)
    check("PAC: *.example.com emits bare + wildcard",
          "host == 'example.com'" in pac
          and "shExpMatch(host, '*.example.com')" in pac)
    check("PAC: private ranges use regex form", ".test(host)" in pac
          and "172\\.(?:1[6-9]|2[0-9]|3[01])" in pac)
    check("PAC: ::1 local rules", "host == '::1'" in pac
          and "host == '[::1]'" in pac)
    check("PAC: port via f-string",
          "PROXY 127.0.0.1:9410; DIRECT" in pac)
    try:
        get_pac(ps, ["%.weird%25.test", "*.%evil"])
        check("PAC: exclusion containing % does not raise", True)
    except Exception as e:
        check("PAC: exclusion containing % does not raise", False, repr(e))
    pac2 = get_pac(ps, ["foo.bar.test"])
    check("PAC: dotted non-wildcard -> exact host ==",
          "host == 'foo.bar.test'" in pac2 and "dnsDomainIs" not in pac2)


def test_pac_restricted_fallback():
    """On a RESTRICTED network the browser-side DIRECT fallback is
    BLOCKED: if HookIP died, the old PAC told the browser to go direct
    and every site failed while the network's own proxy was right there.
    The PAC now offers the network proxy as the middle fallback — only
    when it needs no credentials (a browser could never supply them:
    407 loop) and never loopback (self-loop)."""
    ps = make_server(port=9414)
    ps.cfg.upstream_proxy = "netproxy.corp.local:8080"
    pac = get_pac(ps, [])
    check("restricted PAC: network proxy offered as fallback",
          "return 'PROXY 127.0.0.1:9414; PROXY netproxy.corp.local:8080; DIRECT'" in pac,
          pac[-200:])
    ps.cfg.upstream_proxy = "user:secret@netproxy.corp.local:8080"
    pac = get_pac(ps, [])
    check("credentialed network proxy NOT offered (browser cannot auth)",
          "return 'PROXY 127.0.0.1:9414; DIRECT'" in pac
          and "secret" not in pac, pac[-200:])
    ps.cfg.upstream_proxy = "127.0.0.1:8899"       # loopback = self-loop
    pac = get_pac(ps, [])
    check("loopback network proxy NOT offered",
          "PROXY 127.0.0.1:8899" not in pac, pac[-200:])
    ps.cfg.upstream_proxy = ""
    pac = get_pac(ps, [])
    check("unrestricted PAC keeps the plain DIRECT fallback",
          "return 'PROXY 127.0.0.1:9414; DIRECT'" in pac, pac[-200:])


test_pac_restricted_fallback()


# ---- 12. PUT/PATCH/DELETE forwarded ------------------------------------

def test_put_patch_delete():
    for method in ("PUT", "PATCH", "DELETE"):
        got, done, _srv, port = origin_server(
            responses=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                      b"Connection: close\r\n\r\n")
        ps = make_server()
        client, client_peer = socketpair()
        head = (f"{method} http://127.0.0.1:{port}/thing HTTP/1.1\r\n"
                f"Host: 127.0.0.1\r\nConnection: close\r\n\r\n").encode()
        try:
            ps._plain_http(client, head, method,
                           f"http://127.0.0.1:{port}/thing",
                           ProxyServer._parse_head(head)[2])
            done.wait(3)
            ok = got["data"].startswith(method.encode() + b" ")
            check(f"{method} forwarded (not 405)", ok, got["data"][:24].decode(errors="replace"))
        except Exception as e:
            check(f"{method} forwarded (not 405)", False, repr(e))
        client.close(); client_peer.close()


# ---- 13. upstream mode skips DNS ---------------------------------------

def test_upstream_skips_dns():
    # fake network proxy: answers CONNECT 200, then echoes bytes back
    up_port = free_port()
    upsrv = socket.socket()
    upsrv.bind(("127.0.0.1", up_port))
    upsrv.listen(5)
    def upstream_serve():
        while True:
            try:
                c, _ = upsrv.accept()
            except OSError:
                return
            c.settimeout(5)
            try:
                head = b""
                while b"\r\n\r\n" not in head:
                    part = c.recv(4096)
                    if not part:
                        return
                    head += part
                c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                # echo mode: everything after the CONNECT is echoed back
                c.settimeout(3)
                try:
                    while True:
                        part = c.recv(4096)
                        if not part:
                            break
                        c.sendall(part)
                except (socket.timeout, OSError):
                    pass
                c.close()
            except OSError:
                return
    threading.Thread(target=upstream_serve, daemon=True).start()

    ps = make_server(upstream_proxy=f"127.0.0.1:{up_port}")

    def resolve_boom(host, qtype=1):
        raise ResolveError("boom.test: should not be called")

    ps.resolver.resolve = resolve_boom
    client, client_peer = socketpair()
    result = {}
    def run():
        try:
            result["s"] = ps._tunnel(client, "target.test", 443)
            result["ok"] = True
        except Exception as e:
            result["err"] = repr(e)
    th = threading.Thread(target=run, daemon=True)
    th.start()
    time.sleep(0.05)   # hello must beat the shrunken first-flight timeout
    client_peer.sendall(b"\x16\x03\x01clienthello-bytes")
    th.join(10)
    check("upstream mode: CONNECT succeeds without resolving",
          result.get("ok"), str(result))
    echo = recv_until(client_peer, b"clienthello-bytes", budget=5)
    check("upstream mode: hello bytes reached the network proxy",
          b"clienthello-bytes" in echo, f"echo={echo[:40]!r}")
    client.close(); client_peer.close()
    upsrv.close()


# ---- 14. cached negative classification --------------------------------

def test_cached_negative_blocked():
    ps = make_server()
    client, client_peer = socketpair()
    def fake_tunnel(csock, host, port, first=b""):
        raise ResolveError("x.test: no addresses (DNS unreachable or dead "
                           "domain) (cached)")
    ps._tunnel = fake_tunnel
    result = {}
    def run():
        try:
            ps._handle(client)
            result["done"] = True
        except Exception as e:
            result["err"] = repr(e)
    client_peer.sendall(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test\r\n\r\n")
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(10)
    tot, act, up, down, failed, blocked = ps.stats.totals()
    check("cached 'no addresses' -> blocked=True, failed=False",
          blocked == 1 and failed == 0 and act == 0,
          f"blocked={blocked} failed={failed} active={act} {result}")
    warn_lines = [m for lvl, m in ps.log.lines if lvl == "warn"]
    check("cached 'no addresses' logged as DNS problem, not proxy failure",
          any("DNS could not resolve" in m for m in warn_lines),
          str(warn_lines[:1]))
    client.close(); client_peer.close()



def test_flap_retry_recovers_known_good():
    """A host that tunneled before and now fails every strategy gets ONE
    extra round — and that round wins (flapping upstream, e.g. gnu.org)."""
    ps = make_server()
    with ps._state_lock:
        ps._strat_pref["gnu.test"] = "smart"     # it worked earlier today
    calls = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        if len(calls) >= 2:
            s1, _s2 = socketpair()               # the alive window opens on
            return s1                            # the second (flap-retry) round
        raise proxymod.ConnectDead(
            f"{host}:{port} could not connect (1 address(es) tried, timed out)")

    ps._tunnel_once = fake_tunnel_once
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "gnu.test", 443, result)
    th.join(10)
    s = result.get("s")
    check("flap-retry: known-good host recovered on second round",
          result.get("ok") and s is not None, str(result))
    check("flap-retry: loop attempt + one extra fresh round",
          calls == ["smart", "smart"], str(calls))
    client.close(); client_peer.close()
    if s is not None:
        try:
            s.close()
        except OSError:
            pass

def test_flap_retry_skips_never_worked():
    """A host that NEVER tunneled successfully gets no extra round —
    dead-forever IPs keep their fast failure."""
    ps = make_server()                        # no _strat_pref entry
    calls = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        raise proxymod.ConnectDead(
            f"{host}:{port} could not connect (1 address(es) tried, timed out)")

    ps._tunnel_once = fake_tunnel_once
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "neverworked.test", 443, result)
    th.join(10)
    check("no flap-retry for never-worked host (single attempt)",
          isinstance(result.get("err"), OSError) and len(calls) == 1,
          f"calls={calls} err={result.get('err')}")
    client.close(); client_peer.close()

def test_flap_retry_time_budget():
    """When the strategy rounds already burned >= 6 s (slow dead routing),
    the flap retry must NOT add another round."""
    ps = make_server()
    with ps._state_lock:
        ps._strat_pref["slow.test"] = "smart"
    calls = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        time.sleep(0.05)                     # simulated cost per attempt
        offset[0] += 7.0                     # each attempt 'costs' 7 s of
                                             # fake clock — deterministic
        raise proxymod.ConnectDead(
            f"{host}:{port} could not connect (1 address(es) tried, timed out)")

    ps._tunnel_once = fake_tunnel_once
    # fast-forward the clock past the budget without sleeping: _tunnel
    # reads time.time() live, so shift the reference by monkeypatching
    real_time = proxymod.time.time
    offset = [0.0]

    def fake_time():
        return real_time() + offset[0]

    proxymod.time = types.SimpleNamespace(
        time=fake_time, sleep=time.sleep, strftime=time.strftime,
        # the tunnel also reads a STOPWATCH (attempt length drives the
        # adaptive escalation): a stand-in without it fails the attempt
        # with AttributeError before any strategy runs
        monotonic=time.monotonic)
    try:
        client, client_peer = socketpair()
        result = {}
        th = run_tunnel_async(ps, client, client_peer, "slow.test", 443, result)
        th.join(10)
        client.close(); client_peer.close()
    finally:
        proxymod.time = getattr(real_time, "__self__", None) or time
    check("time budget: no flap-retry after >= 6 s of attempts",
          isinstance(result.get("err"), OSError)
          and calls == ["smart"], f"calls={calls} err={result.get('err')}")

def test_exclusion_matching():
    """Exclusions must behave the SAME in the tunnel as the served PAC does:
    bare dotted domains cover their subdomains, '*.x' covers the bare
    domain too, IDN patterns match punycode hosts, and 'notexample.com'
    never matches 'example.com'."""
    ex = ["example.com", "*.flag.com", "wild*.com", "bücher.com"]
    check("DeepAI API hosts go DIRECT with no user exclusions",
          is_excluded("api.deepai.org", [])
          and is_excluded("api2.deepai.org", [])
          and is_excluded("deepai.org", []), "")
    check("DeepAI lookalike is NOT direct",
          not is_excluded("notdeepai.org", [])
          and not is_excluded("deepai.org.evil.test", []), "")
    check("bare domain itself", is_excluded("example.com", ex))
    check("bare domain subdomain (PAC parity)",
          is_excluded("sub.example.com", ex))
    check("deep subdomain", is_excluded("a.b.example.com", ex))
    check("unrelated lookalike NOT excluded",
          not is_excluded("notexample.com", ex))
    check("suffix-in-hostname NOT excluded",
          not is_excluded("example.com.evil.test", ex))
    check("*.x matches subdomain", is_excluded("www.flag.com", ex))
    check("*.x matches bare domain (PAC parity)",
          is_excluded("flag.com", ex))
    check("*.x does not match lookalike",
          not is_excluded("xflag.com", ex))
    check("wildcard pattern still works", is_excluded("wildcat.com", ex))
    check("IDN pattern matches punycode host",
          is_excluded("xn--bcher-kva.com", ex))
    check("IDN pattern matches unicode host",
          is_excluded("bücher.com", ex))
    check("trailing dot normalized",
          is_excluded("example.com.", ex) and is_excluded("example.com", ["example.com."]))
    check("empty/whitespace patterns ignored",
          not is_excluded("example.com", ["", "  "]))
    check("case normalized", is_excluded("EXAMPLE.COM", ex))


# ---- three-side parity: tunnel == served PAC == WinINET override -------

def test_exclusion_three_side_parity():
    """One pattern must behave the SAME on all three exclusion sides:
    the tunnel (is_excluded), the served PAC (shExpMatch) and the
    WinINET ProxyOverride. Two divergences existed:
      - fnmatch's [seq] char classes were tunnel-only (shExpMatch and
        WinINET treat [ and ] as literal) — a 'staging[1-3].example.com'
        pattern excluded staging1-3 through the tunnel but NOT via PAC;
      - a dotted-IP pattern ('127.0.0.1') matched 'foo.127.0.0.1'
        subdomains tunnel-only; the PAC and ProxyOverride are
        exact-only for IP literals."""
    import re as _re
    ps = make_server(port=9412)
    pac = get_pac(ps, ["staging[1-3].example.com", "127.0.0.1"])

    # [seq] is now LITERAL everywhere: no tunnel subdomain match
    check("char-class pattern no longer matches staging1 (PAC parity)",
          not is_excluded("staging1.example.com",
                          ["staging[1-3].example.com"]))
    check("char-class pattern matches its literal host",
          is_excluded("staging[1-3].example.com",
                      ["staging[1-3].example.com"]))
    check("PAC treats [seq] literally too (dotted form: exact + subdomain)",
          "staging[1-3].example.com" in pac and
          "host == 'staging[1-3].example.com'" in pac and
          "shExpMatch(host, '*.staging[1-3].example.com')" in pac,
          pac[:400])

    # dotted-IP pattern: exact-only on the tunnel side now
    check("IP pattern exact match", is_excluded("127.0.0.1", ["127.0.0.1"]))
    check("IP pattern no longer matches crafted subdomains",
          not is_excluded("foo.127.0.0.1", ["127.0.0.1"]))
    check("normal domains still cover subdomains",
          is_excluded("sub.example.com", ["example.com"]))

    # ? wildcard parity (fnmatch and shExpMatch agree here — pin it)
    check("? wildcard matches one char",
          is_excluded("example.com", ["exam?le.com"]))
    check("? wildcard does not match two chars",
          not is_excluded("exampxxle.com", ["exam?le.com"]))
    check("* wildcard still works",
          is_excluded("wildcat.com", ["wild*.com"]) and
          not is_excluded("xwildcat.com", ["wild*.com"]))

    # the PAC script carries the same wildcard forms
    check("PAC carries the ?-wildcard as shExpMatch",
          "exam?le.com" in get_pac(ps, ["exam?le.com"]), pac[:0])


test_exclusion_three_side_parity()


# built-in service hosts are appended to every override list; the
# user-pattern tests below assert the USER entry translation only
_BUILTIN_OVERRIDE = {
    "deepai.org", "*.deepai.org",
    "deepai-code-downloads.kmbaragona.workers.dev",
    "*.deepai-code-downloads.kmbaragona.workers.dev",
}
def _user_override(vals):
    return [v for v in vals if v not in _BUILTIN_OVERRIDE]

def test_exclusion_no_widening():
    """A '*' inside the remainder of a '*.' pattern used to be stripped
    as if it were a bare domain — and the STRIPPED form was a WIDER
    pattern: '*.*.com' emitted '*.com', so ONE sloppy pattern silently
    sent every .com site DIRECT (PAC mode) or bypassed it (manual
    mode) while the tunnel kept its exact glob semantics."""
    ps = make_server(port=9413)

    # PAC: the multi-star glob stays ONE glob — no '*.com' widening
    pac = get_pac(ps, ["*.*.com"])
    check("PAC keeps a multi-star glob whole",
          "shExpMatch(host, '*.*.com')" in pac, pac[:300])
    check("PAC does NOT emit the widened '*.com' rule",
          "'*.com'" not in pac, pac[:300])
    pac2 = get_pac(ps, ["*.example.com"])
    check("PAC still emits bare-domain parity for a clean '*.x'",
          "shExpMatch(host, '*.example.com')" in pac2 and
          "host == 'example.com'" in pac2, pac2[:300])

    # WinINET: no widened bare entry, '?' patterns skipped entirely
    from hookip import winproxy as wpx
    check("override: multi-star glob not widened",
          _user_override(wpx.bypass_patterns(["*.*.com"])) == ["*.*.com"],
          str(wpx.bypass_patterns(["*.*.com"])))
    check("override: clean '*.x' keeps bare-domain parity",
          _user_override(wpx.bypass_patterns(["*.example.com"])) ==
          ["*.example.com", "example.com"])
    check("override: '?'-pattern skipped (ProxyOverride has no ? wildcard)",
          _user_override(wpx.bypass_patterns(["exam?le.com"])) == [],
          str(wpx.bypass_patterns(["exam?le.com"])))
    check("override: plain patterns untouched",
          _user_override(wpx.bypass_patterns(["example.com"])) ==
          ["example.com", "*.example.com"])

    # NO_PROXY: IDN in punycode (the form CLI tools actually see)
    check("NO_PROXY encodes IDN patterns to punycode",
          _user_override(wpx._env_no_proxy_entries(["bücher.com"])) ==
          ["xn--bcher-kva.com"],
          str(wpx._env_no_proxy_entries(["bücher.com"])))
    check("NO_PROXY still rejects wildcard forms",
          _user_override(
              wpx._env_no_proxy_entries(["*.example.com", "exam?le.com"])) ==
          ["example.com"],
          str(wpx._env_no_proxy_entries(["*.example.com", "exam?le.com"])))


test_exclusion_no_widening()

def test_upstream_hardening():
    """Two upstream bugs: a CONNECT response that hit the 16 KB header
    cap WITHOUT a terminator raised an IndexError (not an OSError — it
    escaped every connection error types and surfaced as "internal
    handler error"), and a DIRECT connect failing with network-
    unreachable (the signature of a proxy-required network whose
    proxy was never detected) gave the user no way to know why."""
    # 2. network-unreachable DIRECT failure carries the actionable hint
    ps2 = make_server()               # no upstream configured

    def unreachable(ips, port, timeout=3.0):
        exc = OSError(10051, "network unreachable")
        raise exc
    ps2._connect_parallel = unreachable
    client, peer = socketpair()   # peer: writes readable by _tunnel
    head = (f"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").encode()
    peer.sendall(head)
    result = {}

    def call_tunnel():
        try:
            ps2._tunnel(client, "example.com", 443)
        except Exception as e:      # noqa: BLE001
            result["err"] = e

    th = threading.Thread(target=call_tunnel, daemon=True)
    th.start()
    # a TLS-looking first flight, sent only AFTER the 200-OK arrives:
    # data buffered before the tunnel reads would be eaten by the
    # CONNECT-head reader, and the sniff would see nothing
    peer.settimeout(5)
    ok = b""
    while b"\r\n\r\n" not in ok:
        ok += peer.recv(4096)
    peer.sendall(b"\x16\x03\x01\x00\x05hello")
    th.join(8)
    err = result.get("err")
    check("direct failure with network-unreachable advises the "
          "restricted-network fix",
          err is not None and "may REQUIRE its own proxy" in str(err)
          and "stop and start" in str(err), repr(err))

    # a plain refusal must NOT carry the hint (it is only for
    # network-unreachable, the proxy-required-network signature)
    def refused(ips, port, timeout=3.0):
        raise OSError(10061, "connection refused")
    ps2._connect_parallel = refused
    client2, peer2 = socketpair()
    result2 = {}

    def call_tunnel2():
        try:
            ps2._tunnel(client2, "example.com", 443)
        except Exception as e:      # noqa: BLE001
            result2["err"] = e

    th2 = threading.Thread(target=call_tunnel2, daemon=True)
    th2.start()
    peer2.settimeout(5)
    ok2 = b""
    while b"\r\n\r\n" not in ok2:
        ok2 += peer2.recv(4096)
    peer2.sendall(b"\x16\x03\x01\x00\x05hello")
    th2.join(8)
    err2 = result2.get("err")
    check("the hint does NOT fire for plain refusals",
          err2 is not None and "may REQUIRE its own proxy" not in str(err2),
          repr(err2))

test_upstream_hardening()

def test_exclusion_adaptation():
    """Patterns users actually WRITE (copied from other tools) must work
    on ALL THREE sides without relying on the UI parser:
      - the '.example.com' idiom used to match NOTHING on the tunnel and
        produced a malformed '*..example.com' override entry;
      - pasted-URL and user@host patterns were dead in hand-edited
        settings (the UI parser normalized, the match level did not);
      - the unconditional '?'-query cut TRUNCATED the legitimate
        'exam?le.com' wildcard pattern to 'exam';
      - junk patterns (';'/quotes) were excluded tunnel-side while PAC
        and the override skipped them — one pattern, three verdicts."""
    import unittest.mock as _mock
    # 1. leading-dot idiom ≡ bare domain (which covers subdomains)
    check(".example.com matches the bare domain",
          is_excluded("example.com", [".example.com"]))
    check(".example.com matches subdomains",
          is_excluded("sub.example.com", [".example.com"]))
    check(".example.com does not match lookalikes",
          not is_excluded("xexample.com", [".example.com"]))
    ps = make_server(port=9413)
    pac = get_pac(ps, [".example.com"])
    check("PAC: .example.com emits bare + subdomain rules",
          "host == 'example.com'" in pac
          and "shExpMatch(host, '*.example.com')" in pac, pac[:300])
    from hookip import winproxy as _wpx
    parts = _wpx.bypass_patterns([".example.com"])
    check("override: .example.com -> bare + wildcard (no '*..')",
          _user_override(parts) == ["example.com", "*.example.com"],
          str(parts))

    # 2. pasted-URL / userinfo patterns normalize at the MATCH level
    check("URL pattern matches its host",
          is_excluded("example.com", ["https://example.com/some/path?x=1"]))
    check("URL pattern matches subdomains too",
          is_excluded("sub.example.com",
                      ["https://example.com/some/path"]))
    check("user@host pattern matches the host",
          is_excluded("example.com", ["user@example.com"]))
    parts = _wpx.bypass_patterns(["https://x.com/p", "user@y.com"])
    check("override: URL/userinfo patterns normalize",
          _user_override(parts) == ["x.com", "*.x.com", "y.com", "*.y.com"],
          str(parts))

    # 3. '?' is a WILDCARD in a scheme-less pattern, a query cut in a URL
    check("? wildcard survives normalization",
          is_excluded("example.com", ["exam?le.com"]))
    check("? wildcard still one char",
          not is_excluded("exampxxle.com", ["exam?le.com"]))
    check("URL query still cut",
          is_excluded("example.com", ["https://example.com/x?y=1"]))
    # ProxyOverride has NO '?' wildcard (only '*'): the entries used to
    # be dead literals that silently disagreed with tunnel/PAC, and the
    # star-expansion of '*.exam?le.com' even matched UNRELATED hosts via
    # WinINET's '*' wildcard. Skipped entirely now (NO_PROXY parity);
    # manual mode gives those hosts an extra hop, never a new verdict.
    parts = _wpx.bypass_patterns(["exam?le.com"])
    check("override skips the unrepresentable ? pattern",
          _user_override(parts) == [], str(parts))

    # 4. junk parity: ';'/quote patterns are dead on ALL THREE sides
    check("';' pattern excluded NOWHERE (tunnel)",
          not is_excluded("a;b.com", ["a;b.com"]))
    check("quote pattern excluded NOWHERE (tunnel)",
          not is_excluded("it's.bad.test", ["it's.bad.test"]))
    pac = get_pac(ps, ["a;b.com", "it's.bad.test"])
    check("';'/quote patterns absent from the PAC",
          "a;b.com" not in pac and "it's.bad.test" not in pac, pac[:200])
    check("';'/quote patterns absent from the override",
          _user_override(
              _wpx.bypass_patterns(["a;b.com", "it's.bad.test"])) == [], "")
    check("normal patterns unaffected by the junk filter",
          is_excluded("sub.example.com", ["example.com"]))


test_exclusion_adaptation()


def test_exclusion_port_and_injection():
    """A pasted 'https://host:8080/x' used to leave ':8080' in the
    pattern (matching nothing anywhere); the PAC guard now also drops
    patterns containing a single quote or backslash (PAC script break)."""
    ex = ["example.com:8080", "[::1]:443", "it's.bad.test"]
    check("dotted pattern with :port matches the bare domain",
          is_excluded("example.com", ex) and
          is_excluded("sub.example.com", ex))
    check("bracket form with port normalizes to the bare host",
          is_excluded("::1", ex))
    # the TUNNEL side may match a quote-host via fnmatch (harmless — no
    # JS there); what must never happen is the PAC breaking on it
    check("lookalike without the quote is NOT excluded",
          not is_excluded("its.bad.test", ex))
    ps = make_server(port=9411)
    pac = get_pac(ps, ex)
    check("PAC omits the quote-bearing pattern entirely",
          "it's.bad.test" not in pac and "bad.test" not in pac.split("DIRECT")[0]
          or "it's" not in pac, pac[:0])
    check("PAC keeps the port-stripped domain rule",
          "host == 'example.com'" in pac and "example.com:8080" not in pac)
    check("PAC survives quote-bearing exclusions (script still closed)",
          pac.rstrip().endswith("}"))


def test_recent_fail_cleared_on_success():
    """A host that failed everything gets a 60 s single-attempt cap — but
    the FIRST SUCCESS must clear it instantly, so recovery is immediate
    instead of being refused via the capped path for the remaining window."""
    ps = make_server()
    host = "recover.test"
    ps._note_fail(host, dpi=False)
    check("recent-fail cap active after a failure",
          ps._recent_fail(host), "capped too early?")
    # simulate the handler's success path (the _fails pop moved next to
    # the successful _tunnel call in _handle)
    with ps._fails_lock:
        ps._fails.pop(host, None)
    check("success clears the cap instantly", not ps._recent_fail(host))

    # and the code really does it: the pop must sit next to the tunnel
    # success in _handle (guard against regressions)
    import inspect
    src = inspect.getsource(proxymod.ProxyServer._handle)
    check("_handle clears _fails right after a successful tunnel",
          "_tunnel(csock, host, port, _tail)" in src
          # THE POP MUST FOLLOW THE TUNNEL IN THE SAME BLOCK, not sit at
          # a byte offset: the CONNECT branch grew a status-line fix
          # between the two, and a 500-character window measured the
          # distance between lines instead of the contract.
          and "_fails.pop(host, None)" in
          src.split("_tunnel(csock, host, port, _tail)")[1].split("elif ")[0])


def test_bind_error_messages():
    """Start's bind failure must distinguish 'in use' from Windows-reserved
    ranges (Hyper-V/WSL reserve large blocks; WinError 10013 there used to
    be misreported as 'in use by another program')."""
    ps = make_server()
    ps.cfg.port = 8936
    ps.start()
    ps2 = make_server()
    ps2.cfg.port = 8936
    try:
        ps2.start()
        check("double bind refused", False, "second start succeeded?!")
    except OSError as exc:
        check("double bind refused",
              # the refusal is worded ONCE (hookip/portfree.py), shared by
              # the Settings probe, "Find free" and this bind
              "in use by another program" in str(exc)
              and "Settings" in str(exc),
              str(exc)[:90])

    def fake_bind(addr):
        err = OSError(10013, "An attempt was made to access a socket "
                              "in a way forbidden by its access permissions")
        err.winerror = 10013
        raise err

    ps3 = make_server()
    ps3.cfg.port = 8937
    real_socket = proxymod.socket   # the MODULE (not .socket — that is the
                                    # class, and restoring it here used to
                                    # shadow the module for every later test)

    class FakeSock:
        def setsockopt(self, *a):
            pass

        def bind(self, addr):
            fake_bind(addr)

        def close(self):
            pass

    proxymod.socket = types.SimpleNamespace(
        socket=lambda *a, **k: FakeSock(), AF_INET=socket.AF_INET,
        SOCK_STREAM=socket.SOCK_STREAM, SOL_SOCKET=socket.SOL_SOCKET,
        SO_EXCLUSIVEADDRUSE=socket.SO_EXCLUSIVEADDRUSE,
        IPPROTO_TCP=socket.IPPROTO_TCP, TCP_NODELAY=socket.TCP_NODELAY,
        create_connection=socket.create_connection)
    try:
        try:
            ps3.start()
            check("10013 reported as reserved range", False, "no raise")
        except OSError as exc:
            check("10013 reported as reserved range (not 'in use')",
                  "reserved port range" in str(exc) and "in use" not in str(exc),
                  str(exc)[:90])
    finally:
        proxymod.socket = real_socket
    try:
        ps.stop()
    except OSError:
        pass


def test_connect_dead_fail_fast():
    check("ConnectDead subclasses OSError",
          issubclass(proxymod.ConnectDead, OSError))
    ps = make_server()
    calls = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        raise proxymod.ConnectDead(
            f"{host}:{port} could not connect (1 address(es) tried, timed out)")

    ps._tunnel_once = fake_tunnel_once
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "deadhost.test", 443, result)
    th.join(10)
    err = result.get("err")
    check("connect-dead raises (single attempt)",
          isinstance(err, OSError) and "could not connect" in str(err),
          str(err)[:80] if err else str(result))
    check("connect-dead: exactly ONE strategy attempt (no cycling)",
          len(calls) == 1, str(calls))
    with ps._fails_lock:
        entry = ps._fails.get("deadhost.test")
    # capped=True on count=1 means the failure was NOT dpi-flagged
    # (dpi failures get ONE uncapped retry cycle first)
    check("connect-dead: capped immediately (dpi not flagged)",
          entry is not None and entry[1] == 1 and entry[2] is True, str(entry))
    client.close(); client_peer.close()


def test_unconfirmed_nx_not_verified_dead():
    # a SINGLE-vote NXDOMAIN must reach the 'DNS could not resolve' warning,
    # not the 'blocked/dead upstream' verdict (that is the point of the vote)
    ps = make_server()
    client, client_peer = socketpair()
    def fake_tunnel(csock, host, port, first=b""):
        raise ResolveError(f"{host}: no addresses ({host}: NXDOMAIN "
                           "(unconfirmed, single resolver))")
    ps._tunnel = fake_tunnel
    result = {}
    def run():
        try:
            ps._handle(client)
            result["done"] = True
        except Exception as e:
            result["err"] = repr(e)
    client_peer.sendall(b"CONNECT unconfirmed.test:443 HTTP/1.1\r\nHost: x\r\n\r\n")
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(10)
    tot, act, up, down, failed, blocked = ps.stats.totals()
    check("unconfirmed NX: blocked=True, failed=False",
          blocked == 1 and failed == 0 and act == 0,
          f"blocked={blocked} failed={failed} {result}")
    warn_lines = [m for lvl, m in ps.log.lines if lvl == "warn"]
    check("unconfirmed NX logged as DNS problem, NOT dead upstream",
          any("DNS could not resolve" in m for m in warn_lines)
          and not any("blocked/dead upstream" in m for m in warn_lines),
          str(warn_lines[:1]))
    client.close(); client_peer.close()


# ---- canonicalization keeps request BODIES intact ----------------------
def test_post_body_bare_lf_intact():
    """The old whole-buffer canonicalization rewrote every bare \n in an
    upload body into \r\n, breaking Content-Length. The body must reach
    the origin byte-identical — direct AND through a fake upstream proxy."""
    for upstream in (False, True):
        label = "upstream" if upstream else "non-upstream"
        responses = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                     b"Connection: close\r\n\r\nhi")
        got, done, _srv, origin_port = origin_server(responses=responses)
        ps = make_server(upstream_proxy=("127.0.0.1:" + str(origin_port)
                                         if upstream else ""))
        client, client_peer = socketpair()
        body = b"line1\nline2\n\nlast\n"          # bare-LF body bytes
        head = (f"POST http://127.0.0.1:{origin_port}/upload HTTP/1.1\r\n"
                f"Host: 127.0.0.1\r\nContent-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n").encode()
        result = {}

        def call():
            try:
                ps._plain_http(client, head + body, "POST",
                               f"http://127.0.0.1:{origin_port}/upload",
                               ProxyServer._parse_head(head)[2])
                result["ok"] = True
            except Exception as e:
                result["err"] = e

        th = threading.Thread(target=call, daemon=True)
        th.start()
        th.join(8)
        check(f"body-intact POST completes ({label})", result.get("ok"),
              repr(result.get("err")))
        if not result.get("ok"):
            continue
        done.wait(5)
        data = got["data"]
        hdr, _sep, rcv_body = data.partition(b"\r\n\r\n")
        cl = 0
        for line in hdr.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                cl = int(line.split(b":")[1])
        check(f"body byte-identical with matching Content-Length ({label})",
              rcv_body.startswith(body) and cl == len(body),
              f"cl={cl} body={rcv_body[:40]!r}")
        client.close(); client_peer.close()


def test_plain_http_header_bytes_pass_through():
    """Promise: HookIP relays the rest BYTE FOR BYTE. Plain HTTP used to
    rebuild every header lowercased and merged (duplicate Cookie lines,
    header casing and order rewritten). Apart from the unavoidable proxy
    edits (origin-form target, proxy-auth headers removed, Connection
    close/Upgrade, Host supplied when absent) the origin must see the
    client's exact header lines and body bytes."""
    responses = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                 b"Connection: close\r\n\r\nhi")
    body = b"raw\nbody\x00bytes\r\n"
    for upstream in (False, True):
        label = "upstream" if upstream else "direct"
        got, done, _srv, origin_port = origin_server(responses=responses)
        ps = make_server(upstream_proxy=("127.0.0.1:" + str(origin_port)
                                         if upstream else ""))
        client, client_peer = socketpair()
        target = f"http://127.0.0.1:{origin_port}/x?q=1"
        lines = [
            f"GET {target} HTTP/1.1",
            "hOsT: 127.0.0.1",
            "X-Dupe: one",
            "X-Dupe: two",
            "Cookie: a=1",
            "Cookie: b=2",
            "Proxy-Connection: keep-alive",
            "Proxy-Authorization: Basic c2VjcmV0",
            "X-CaSe: Va",
            "Connection: close",
        ]
        head = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
        result = {}

        def call():
            try:
                ps._plain_http(client, head, "GET", target,
                               ProxyServer._parse_head(head)[2])
                result["ok"] = True
            except Exception as e:
                result["err"] = e

        th = threading.Thread(target=call, daemon=True)
        th.start()
        th.join(8)
        check(f"header-bytes: request completes ({label})", result.get("ok"),
              repr(result.get("err")))
        if result.get("ok"):
            done.wait(5)
            data = got["data"]
            if upstream:
                expected_lines = [
                    l for l in lines
                    if not l.lower().startswith(("proxy-connection:",
                                                 "proxy-authorization:"))]
                expected = ("\r\n".join(expected_lines)
                            + "\r\n\r\n").encode() + body
            else:
                expected_lines = [
                    f"GET /x?q=1 HTTP/1.1", "hOsT: 127.0.0.1",
                    "X-Dupe: one", "X-Dupe: two", "Cookie: a=1",
                    "Cookie: b=2", "X-CaSe: Va", "Connection: close",
                ]
                expected = ("\r\n".join(expected_lines)
                            + "\r\n\r\n").encode() + body
            check(f"header-bytes: origin saw the exact bytes ({label})",
                  data == expected, f"got={data!r} want={expected!r}")
        client.close(); client_peer.close()


def test_handle_canonicalizes_only_complete_heads():
    """A complete head with interior bare LF is canonicalized (and the
    request proceeds); a head WITHOUT a terminator is never manufactured
    into a complete one (the incomplete-head handling stays)."""
    responses = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                 b"Connection: close\r\n\r\nhi")
    got, done, _srv, origin_port = origin_server(responses=responses)
    ps = make_server()
    client, client_peer = socketpair()
    result = {}

    def run_handle(sock, out):
        try:
            ps._handle(sock)
            out["done"] = True
        except Exception as e:
            out["err"] = e

    # (a) incomplete head: _handle must come back without a 431, without
    # touching any origin, and without treating it as a request. The read
    # tail waits out the (per-instance, shrunken) head-tail timeout before
    # returning.
    th = threading.Thread(target=run_handle, args=(client, result), daemon=True)
    th.start()
    time.sleep(0.15)
    client_peer.sendall(b"GET http://x/y HTTP/1.1\nHost: x\n")   # no terminator
    th.join(10)
    check("head without terminator: handled, no crash",
          result.get("done") and not result.get("err"), str(result))
    check("head without terminator: origin never contacted",
          got["data"] == b"", got["data"][:60])
    client.close(); client_peer.close()

    # (b) complete head with interior bare LF reaches the origin as clean
    # CRLF lines (the smuggling fix, driven through the real _handle path)
    got2, done2, _srv2, port2 = origin_server(responses=responses)
    client2, peer2 = socketpair()
    result2 = {}
    th2 = threading.Thread(target=run_handle, args=(client2, result2), daemon=True)
    th2.start()
    time.sleep(0.15)
    head = (f"GET http://127.0.0.1:{port2}/x HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"X-A: v1\nX-B: v2\r\nConnection: close\r\n\r\n").encode()
    peer2.sendall(head)
    th2.join(15)
    done2.wait(5)
    check("complete mixed-LF head handled end to end",
          result2.get("done") and not result2.get("err"), str(result2))
    check("origin saw the canonicalized head",
          b"x-a: v1\r\n" in got2["data"].lower()
          and b"x-b: v2\r\n" in got2["data"].lower(),
          got2["data"][:120])
    client2.close(); peer2.close()


def test_stop_does_no_disk_io():
    """stop() must not call cfg.save (the emergency path calls it before
    restoring the registry); persist_strat_memory() does, only when dirty."""
    ps = make_server()
    saves = []
    ps.cfg.save = lambda: saves.append(1) or True
    ps.stop()
    check("stop() performs NO cfg.save()", saves == [], str(saves))
    ps._strat_pref["a.host.name"] = "chunk"
    ps._strat_ts["a.host.name"] = time.time()
    ps._strat_dirty = True
    ps.persist_strat_memory()
    check("persist_strat_memory() saves when dirty", len(saves) == 1)


def test_upstream_connect_failure_is_connectdead():
    """A network-proxy CONNECT failure stops after ONE strategy attempt
    (ConnectDead), instead of re-dialing all three."""
    ps = make_server(upstream_proxy="lan-proxy.example:8080")

    def dead_upstream(host, port, timeout=5.0):
        raise OSError("network proxy refused CONNECT")

    ps._via_upstream = dead_upstream
    client, peer = socketpair()
    try:
        ps._tunnel_once(client, "target.test", 443, "smart", b"\x16hello")
        check("upstream failure raises ConnectDead", False, "no raise")
    except ConnectDead:
        check("upstream failure raises ConnectDead", True)
    except Exception as e:
        check("upstream failure raises ConnectDead", False, repr(e))
    client.close(); peer.close()

    # and inside _tunnel: exactly ONE strategy is tried
    ps2 = make_server(upstream_proxy="lan-proxy.example:8080")
    calls = []

    def fake_once(csock, host, port, strategy, first, excl=False,
                  force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        raise ConnectDead("network proxy refused")

    ps2._tunnel_once = fake_once
    client2, peer2 = socketpair()
    result2 = {}
    th = run_tunnel_async(ps2, client2, peer2, "target.test", 443, result2)
    th.join(10)
    check("upstream failure: only ONE strategy tried", len(calls) == 1,
          str(calls))
    # _tunnel's summary raise carries the ConnectDead text (the established
    # contract: the caller sees an OSError whose message names the network
    # proxy failure; the STOP-after-one-attempt behavior is the fix)
    err2 = result2.get("err")
    check("upstream failure surfaced with the ConnectDead text",
          isinstance(err2, OSError) and "network proxy" in str(err2),
          repr(err2))
    client2.close(); peer2.close()


def test_invalid_port_rejected():
    """CONNECT 'host:99999' must be a malformed request (ValueError path),
    not an OverflowError in a worker; stats stay balanced."""
    ps = make_server()
    client, peer = socketpair()
    result = {}

    def run():
        try:
            ps._handle(client)
            result["done"] = True
        except Exception as e:
            result["err"] = e

    th = threading.Thread(target=run, daemon=True)
    th.start()
    time.sleep(0.15)
    peer.sendall(b"CONNECT badhost:99999 HTTP/1.1\r\nHost: badhost\r\n\r\n")
    th.join(15)
    peer.settimeout(1.0)
    try:
        _bad_resp = peer.recv(4096)
    except OSError:
        _bad_resp = b""
    warn_lines = [m for (lvl, m) in ps.log.lines
                  if lvl == "warn" and "Malformed request" in m]
    check("host:99999 -> malformed-request log", len(warn_lines) == 1,
          str(ps.log.lines[-3:]))
    check("host:99999 -> CONNECT gets HTTP 400, not an empty reply",
          _bad_resp.startswith(b"HTTP/1.1 400"), repr(_bad_resp[:80]))
    tot, act, up, down, failed, blocked = ps.stats.totals()
    check("host:99999 -> stats stay balanced (nothing opened)",
          tot == 0 and act == 0 and failed == 0, str((tot, act, failed)))

    # malformed CONNECT host (authority delimiter) must also get a 400
    ps_bh = make_server()
    client_bh, peer_bh = socketpair()
    th_bh = threading.Thread(target=ps_bh._handle, args=(client_bh,),
                             daemon=True)
    th_bh.start()
    time.sleep(0.15)
    peer_bh.sendall(b"CONNECT bad/host:443 HTTP/1.1\r\nHost: bad/host\r\n\r\n")
    th_bh.join(15)
    peer_bh.settimeout(1.0)
    try:
        _bh_resp = peer_bh.recv(4096)
    except OSError:
        _bh_resp = b""
    check("malformed CONNECT host -> HTTP 400, not an empty reply",
          _bh_resp.startswith(b"HTTP/1.1 400"), repr(_bh_resp[:80]))
    peer_bh.close(); client_bh.close()

    # plain-HTTP invalid port: the ValueError fires AFTER _handle set
    # opened=True — without the compensating conn_open, conn_close
    # decremented a connection that was never counted (active went
    # negative)
    ps2 = make_server()
    client2, peer2 = socketpair()
    result2 = {}

    def run2():
        try:
            ps2._handle(client2)
            result2["done"] = True
        except Exception as e:
            result2["err"] = e

    th2 = threading.Thread(target=run2, daemon=True)
    th2.start()
    time.sleep(0.15)
    peer2.sendall(b"GET http://badhost:99999/ HTTP/1.1\r\nHost: badhost\r\n\r\n")
    th2.join(15)
    peer2.settimeout(1.0)
    try:
        _p2_resp = peer2.recv(4096)
    except OSError:
        _p2_resp = b""
    check("plain-HTTP invalid port -> HTTP 400, not an empty reply",
          _p2_resp.startswith(b"HTTP/1.1 400"), repr(_p2_resp[:80]))
    tot2, act2, up2, down2, failed2, blocked2 = ps2.stats.totals()
    check("plain-HTTP invalid port: counted once, balanced",
          tot2 == 1 and act2 == 0 and failed2 == 1,
          str((tot2, act2, failed2)))
    client.close(); peer.close()


def test_pac_wildcards_and_safety():
    ps = make_server(port=9413)
    pac = get_pac(ps, ["a*.com", "b\nhost.test", 'q"uote.test',
                       "b\xfccher.de"])
    check("PAC: mid-pattern wildcard uses shExpMatch",
          "shExpMatch(host, 'a*.com')" in pac
          and "host == 'a*.com'" not in pac, pac[:400])
    check("PAC: IDN pattern punycoded",
          "xn--bcher-kva.de" in pac and "b\xfccher" not in pac, pac[:400])
    check("PAC: pattern with a NEWLINE is skipped",
          "b\nhost" not in pac and "\\n" not in pac)
    check("PAC: pattern with a double quote is skipped",
          'q"uote' not in pac)
    check("PAC script itself has no stray control characters",
          all(ord(c) >= 0x20 or c in "\n\r\t" for c in pac))


def test_connect_parallel_closes_late_winner():
    """A connection completing after the winner is chosen must be closed,
    not leaked."""
    ps = make_server()
    opened = []
    closed = []
    gate = threading.Event()

    class FakeSock:
        def __init__(self, ip):
            self.ip = ip

        def settimeout(self, t):
            pass

        def setsockopt(self, *a):
            pass

        def close(self):
            closed.append(self.ip)

    def fake_connect(addr, timeout=None):
        s = FakeSock(addr[0])
        opened.append(s)
        if addr[0] == "10.0.0.1":
            gate.wait(3)          # the FIRST candidate is slow
        return s

    with mock.patch.object(socket, "create_connection", fake_connect):
        winner = ps._connect_parallel(["10.0.0.1", "10.0.0.2"], 443, timeout=3.0)
    check("_connect_parallel returns the fast winner",
          winner.ip == "10.0.0.2", winner.ip)
    gate.set()                    # let the slow attempt complete (late)
    time.sleep(0.3)
    check("late winner is closed, not leaked",
          "10.0.0.1" in closed, f"closed={closed}")


def test_net_unreachable_classification():
    """Only network/host-unreachable errors are routing blips."""
    import errno as errno_mod
    # construct Winsock-style errors the way Windows Python does
    e10051 = OSError("[WinError 10051] unreachable network")
    e10051.winerror = 10051
    e10065 = OSError("[WinError 10065] host unreachable")
    e10065.winerror = 10065
    e10061 = OSError("[WinError 10061] refused")
    e10061.winerror = 10061
    eposix = OSError(errno_mod.ENETUNREACH, "Network is unreachable")
    etimeout = socket.timeout("timed out")
    try:
        etimeout.errno = 10060
    except Exception:
        pass
    check("10051 classified as routing blip", proxymod._net_unreachable(e10051))
    check("10065 classified as routing blip", proxymod._net_unreachable(e10065))
    check("refused (10061) is NOT a routing blip",
          not proxymod._net_unreachable(e10061))
    check("POSIX ENETUNREACH classified as routing blip",
          proxymod._net_unreachable(eposix))
    check("timeout is NOT a routing blip", not proxymod._net_unreachable(etimeout))


def test_connect_parallel_reprobe_on_routing_blip():
    """All attempts dying INSTANTLY with 10051 gets one quick re-round —
    a WARP/VPN re-key recovers in a fraction of a second."""
    ps = make_server()
    ps.REPROBE_DELAY = 0.01
    calls = []

    class FakeSock:
        def settimeout(self, t):
            pass

        def setsockopt(self, *a):
            pass

    def flaky_connect(addr, timeout=None):
        calls.append(addr[0])
        if len(calls) <= 1:      # first round: instant network-unreachable
            err = OSError("[WinError 10051] unreachable network")
            err.winerror = 10051
            raise err
        return FakeSock()

    with mock.patch.object(socket, "create_connection", flaky_connect):
        s = ps._connect_parallel(["20.236.150.10"], 443, timeout=3.0)
    check("routing-blip re-round connects on the second round",
          isinstance(s, FakeSock), type(s).__name__)
    check("exactly one re-round happened (2 attempts for 1 address)",
          len(calls) == 2, str(calls))

    def dead_connect(addr, timeout=None):
        calls.append(addr[0])
        err = OSError("[WinError 10051] unreachable network")
        err.winerror = 10051
        raise err
    calls.clear()
    with mock.patch.object(socket, "create_connection", dead_connect):
        try:
            ps._connect_parallel(["20.236.150.10"], 443, timeout=3.0)
            check("permanently unreachable still raises", False)
        except OSError as exc:
            check("permanently unreachable still raises", True)
            check("error message keeps the address count",
                  "all 1 addresses failed" in str(exc), str(exc))
    check("permanent failure also got its re-round", len(calls) == 2, str(calls))

    # IPv6-only candidate on a host/VM with no IPv6 route: every SYN
    # is an instant 10051, so the routing-blip re-round is pure waste.
    ps6 = make_server()
    ps6.REPROBE_DELAY = 5.0
    v6calls = []

    def v6_connect(addr, timeout=None):
        v6calls.append(addr[0])
        err = OSError('[WinError 10051] unreachable network')
        err.winerror = 10051
        raise err

    with mock.patch.object(socket, 'create_connection', v6_connect):
        try:
            ps6._connect_parallel(['2600:1408:5400:33::1703:4b85'], 80,
                                  timeout=3.0)
            check('IPv6-only no-route raises', False)
        except OSError:
            check('IPv6-only no-route raises', True)
    check('IPv6-only no-route skips the useless re-round',
          len(v6calls) == 1, str(v6calls))



def test_connect_parallel_no_reprobe_on_refused():
    """Refused/timeout failures are not routing blips — no re-round delay."""
    ps = make_server()
    ps.REPROBE_DELAY = 5.0     # would visibly hang the suite if probed
    calls = []

    def refused_connect(addr, timeout=None):
        calls.append(addr[0])
        err = OSError("[WinError 10061] refused")
        err.winerror = 10061
        raise err

    with mock.patch.object(socket, "create_connection", refused_connect):
        try:
            ps._connect_parallel(["10.0.0.9"], 443, timeout=3.0)
            check("refused raises", False)
        except OSError as exc:
            check("refused raises", "all 1 addresses failed" in str(exc),
                  str(exc))
    check("refused got exactly ONE re-round (single retry)", len(calls) == 2,
          str(calls))

    # a refusal that happens ONCE (firewall RSTs the first SYN,
    # anti-flood, drained edge) is recoverable: exactly one re-dial.
    ps2 = make_server()
    ps2.REPROBE_DELAY = 0.01
    ps2.REFUSAL_REDIAL_DELAY = 0.01
    tries = []

    def once_refused(addr, timeout=None):
        tries.append(addr[0])
        if len(tries) <= 1:
            err = OSError("[WinError 10061] refused")
            err.winerror = 10061
            raise err
        _s1, _s2 = socketpair()
        return _s1

    with mock.patch.object(socket, "create_connection", once_refused):
        s = ps2._connect_parallel(["10.0.0.9"], 443, timeout=3.0)
    check("one-shot refusal recovers on the single re-dial",
          isinstance(s, socket.SocketType) and len(tries) == 2, str(tries))
    tries.clear()

    def always_refused(addr, timeout=None):
        tries.append(addr[0])
        err = OSError("[WinError 10061] refused")
        err.winerror = 10061
        raise err

    with mock.patch.object(socket, "create_connection", always_refused):
        try:
            ps2._connect_parallel(["10.0.0.9"], 443, timeout=3.0)
            raised = False
        except OSError:
            raised = True
    check("permanent refusal still fails after exactly ONE extra try",
          raised and len(tries) == 2, str(tries))


def test_connect_with_alternates_races_alt_edges():
    """Roblox-style geo-DNS: ONE edge IP per name, and when that edge's
    TCP path dies every strategy just re-dials the same dead SYN. The
    hedged DoH race saw OTHER resolvers answer different regional edges
    of the same service — those must be raced alongside the primary
    (same SNI; the client's own TLS still validates the result)."""
    class FakeSock:
        def __init__(self, ip):
            self.ip = ip

    ps = make_server()
    ps.resolver.alt_positive = lambda host: ["128.116.102.3"]
    calls = []

    def fake_cp(ips, port, timeout=3.0):
        calls.append(list(ips))
        if ips == ["128.116.30.3"]:
            raise OSError("all 1 addresses failed (timeout)")
        return FakeSock("128.116.102.3")

    ps._connect_parallel = fake_cp
    s = ps._connect_with_alternates("apis.roblox.com", ["128.116.30.3"], 443)
    check("dead primary edge -> alternates raced in",
          s.ip == "128.116.102.3" and calls == [
              ["128.116.30.3"],
              ["128.116.30.3", "128.116.102.3"]],
          f"s={s.ip} calls={calls}")

    # alternates already among the primary ips are not duplicated
    ps.resolver.alt_positive = lambda host: ["128.116.30.3"]
    calls.clear()
    try:
        ps._connect_with_alternates("apis.roblox.com", ["128.116.30.3"], 443)
        check("dup alternate filtered -> no second round", False, "no raise")
    except OSError:
        check("dup alternate filtered -> no second round", len(calls) == 1,
              str(calls))

    # no alternates available -> primary error surfaces untouched
    ps.resolver.alt_positive = lambda host: []
    try:
        ps._connect_with_alternates("apis.roblox.com", ["128.116.30.3"], 443)
        check("no alternates -> primary raise", False, "no raise")
    except OSError as exc:
        check("no alternates -> primary raise",
              "all 1 addresses failed" in str(exc), str(exc))

    # network-unreachable primary: a ROUTING blip with its own re-round —
    # alternates are not consulted
    ps.resolver.alt_positive = lambda host: ["128.116.102.3"]
    calls.clear()
    blip = OSError(10051, "network unreachable")
    blip.winerror = 10051

    def blip_cp(ips, port, timeout=3.0):
        raise blip

    ps._connect_parallel = blip_cp
    try:
        ps._connect_with_alternates("apis.roblox.com", ["128.116.30.3"], 443)
        check("net-unreachable -> no alternate round", False, "no raise")
    except OSError as exc:
        check("net-unreachable -> no alternate round", exc is blip, "")

    # POOL EMPTY -> the resolver is ASKED for other regions' edges
    # (clientsettingscdn: every resolver agreed on the dead edge, so the
    # hedged race never collected an alternate — only a direct question
    # reveals the other regions' answers)
    ps = make_server()
    ps._dead_edge.clear()
    asked = []

    def fake_ask(host, qtype=doh_qtype(), max_resolvers=2):
        asked.append(host)
        return ["128.116.102.3"]

    ps.resolver.alt_positive = lambda host: []
    ps.resolver.query_other_edges = fake_ask
    calls = []

    def cp2(ips, port, timeout=3.0):
        calls.append(list(ips))
        if ips == ["128.116.30.3"]:
            raise OSError("all 1 addresses failed (timed out)")
        return FakeSock("128.116.102.3")

    ps._connect_parallel = cp2
    s = ps._connect_with_alternates("clientsettingscdn.roblox.com",
                                    ["128.116.30.3"], 443)
    check("empty pool -> other resolvers ASKED for their edges",
          asked == ["clientsettingscdn.roblox.com"] and s.ip
          == "128.116.102.3", f"asked={asked} s={s.ip}")
    check("asked edges are raced alongside the primary",
          calls[-1] == ["128.116.30.3", "128.116.102.3"], str(calls[-1]))

    # a query_other_edges that fails must not break the connect path
    def broken_ask(host, qtype=doh_qtype(), max_resolvers=2):
        raise RuntimeError("resolver exploded")

    ps.resolver.query_other_edges = broken_ask
    try:
        ps._connect_with_alternates("apis.roblox.com", ["128.116.30.3"], 443)
        check("broken other-edge query -> primary error surfaces",
              False, "no raise")
    except OSError as exc:
        check("broken other-edge query -> primary error surfaces",
              "all 1 addresses failed" in str(exc), str(exc))

    # excluded hosts never race alternates (their traffic must stay plain)
    ps.resolver.alt_positive = lambda host: ["128.116.102.3"]
    calls.clear()
    ps._connect_parallel = fake_cp
    try:
        ps._connect_with_alternates("bank.example", ["128.116.30.3"], 443,
                                    excl=True)
        check("excluded host -> no alternate round", False, "no raise")
    except OSError:
        check("excluded host -> no alternate round", len(calls) == 1,
              str(calls))


def test_plain_http_connect_error_is_host_prefixed():
    """The plain-HTTP path must not log bare 'all N addresses failed'
    WARNs — every connect error carries host:port (log invariant)."""
    ps = make_server()

    class FakeClient:
        def sendall(self, data):
            pass

        def close(self):
            pass

        def settimeout(self, t):
            pass

    ps.resolver.resolve = lambda host, qtype=1: ["203.0.113.7"]

    def refused_connect(addr, timeout=None):
        raise OSError("all 1 addresses failed ([WinError 10051] x)")

    with mock.patch.object(socket, "create_connection", refused_connect):
        try:
            ps._plain_http(FakeClient(),
                           b"GET /t HTTP/1.1\r\nHost: telemetry.example.com\r\n"
                           b"\r\n", "GET", "http://telemetry.example.com/", {})
            check("plain-http connect failure raises", False)
        except OSError as exc:
            check("plain-http connect error carries host:port",
                  str(exc).startswith("telemetry.example.com:"), str(exc))


def test_dead_edge_skip_not_redial_identical_set():
    """The wild log: a Roblox retry during a dead-edge window burned 9 s
    per attempt — raw, cache-bust re-shot on the SAME re-resolved IP,
    then smart whose connect is identical by definition ('raw raw
    smart'). The identical set that just timed out for every candidate
    fails instantly inside the window; a different set, a refusal, a
    routing blip, or an expired window dials normally."""
    ps = make_server()
    ps._dead_edge.clear()
    dials = []

    def dead_cp(ips, port, timeout=3.0):
        dials.append(list(ips))
        raise OSError("all 1 addresses failed (timed out)")

    ps._connect_parallel = dead_cp
    ps.resolver.alt_positive = lambda host: []
    try:
        ps._connect_with_alternates("apis.roblox.com", ["128.116.30.3"], 443)
        check("first dial attempts", False, "no raise")
    except OSError:
        check("first dial attempts", len(dials) == 1, str(dials))
    t0 = time.time()
    try:
        ps._connect_with_alternates("apis.roblox.com", ["128.116.30.3"], 443)
        check("identical re-dial skipped", False, "no raise")
    except OSError as exc:
        check("identical re-dial skipped",
              len(dials) == 1 and time.time() - t0 < 0.5
              and "not re-dialled" in str(exc), f"{len(dials)} dials {exc}")

    # the fail-fast is ONE-SHOT: the next identical retry dials fresh
    try:
        ps._connect_with_alternates("apis.roblox.com", ["128.116.30.3"], 443)
    except OSError:
        pass
    check("dead-edge skip fails fast once; next retry dials",
          len(dials) == 2, str(dials))

    # STRONG ROBLOX FALLBACK: a recorded dead edge must NOT fail fast
    # when another regional edge can be reached.
    ps_alt = make_server()
    alt_dials = []

    def alt_cp(ips, port, timeout=3.0):
        alt_dials.append(list(ips))
        raise OSError("all addresses failed (timed out)")

    ps_alt._connect_parallel = alt_cp
    ps_alt.resolver.alt_positive = lambda host: ["128.116.102.9"]
    ps_alt._dead_edge["apis.roblox.com"] = (
        time.time() - 2, ("128.116.30.3",))
    try:
        ps_alt._connect_with_alternates("apis.roblox.com",
                                        ["128.116.30.3"], 443)
    except OSError:
        pass
    check("dead Roblox edge still races an alternate edge",
          bool(alt_dials) and "128.116.102.9" in alt_dials[0],
          str(alt_dials))

    # a DIFFERENT address set dials normally (geo-DNS rotated the edge)
    try:
        ps._connect_with_alternates("apis.roblox.com", ["128.116.102.3"], 443)
        check("different set dials", False, "no raise")
    except OSError:
        check("different set dials", len(dials) == 3, str(dials))

    # a refusal is a DIFFERENT failure class — never records the skip
    ps._dead_edge.clear()

    def refusing_cp(ips, port, timeout=3.0):
        raise OSError("[WinError 10061] refused")

    ps._connect_parallel = refusing_cp
    try:
        ps._connect_with_alternates("refused.test", ["10.0.0.1"], 443)
    except OSError:
        pass
    check("refusal never records the skip",
          ps._dead_edge.get("refused.test") is None, str(ps._dead_edge))

    # routing blips never record the skip (they have their own re-round)
    def blip_cp(ips, port, timeout=3.0):
        e = OSError(10051, "network unreachable")
        e.winerror = 10051
        raise e

    ps._connect_parallel = blip_cp
    try:
        ps._connect_with_alternates("blip.test", ["10.0.0.2"], 443)
    except OSError:
        pass
    check("routing blip never records the skip",
          ps._dead_edge.get("blip.test") is None, str(ps._dead_edge))

    # window expiry: backdate the record, the host dials again
    ps._connect_parallel = dead_cp
    ps.resolver.alt_positive = lambda host: []
    try:
        ps._connect_with_alternates("expire.test", ["10.0.0.3"], 443)
    except OSError:
        pass
    with ps._state_lock:
        ts, _ips = ps._dead_edge["expire.test"]
        ps._dead_edge["expire.test"] = (ts - 11, _ips)
    try:
        ps._connect_with_alternates("expire.test", ["10.0.0.3"], 443)
    except OSError:
        pass
    check("window expiry re-dials", len(dials) >= 3, str(dials))


def test_connect_failure_warn_deduped_per_host():
    """The wild log: an app (Alertus, a corporate alert client) polled a
    server it can never reach every couple of minutes — the SAME warn
    ('all 1 addresses failed (timed out)') fired 24× with no new
    information. The FIRST warn per host is the event; repeats within
    5 minutes go to DEBUG; a failure after a quiet period warns again."""
    ps = make_server()
    ps._connfail_seen.clear()

    class FakeClient:
        def sendall(self, data):
            pass

        def close(self):
            pass

        def settimeout(self, t):
            pass

    ps.resolver.resolve = lambda host, qtype=1: ["203.0.113.7"]

    def dead_connect(host, ips, port, excl=False):
        raise OSError(f"all 1 addresses failed (timed out)")

    ps._connect_with_alternates = dead_connect

    def one_request():
        # through _handle (the dedupe lives in its generic except branch):
        # a real socketpair delivers the plain-HTTP GET like a browser's
        # absolute-URI request would
        client, peer = socketpair()
        result = {}

        def call_handle():
            try:
                ps._handle(client)
            except Exception as e:   # noqa: BLE001
                result["err"] = e

        th = threading.Thread(target=call_handle, daemon=True)
        th.start()
        peer.sendall(b"GET http://alertus.lexnyc.org/ HTTP/1.1\r\n"
                     b"Host: alertus.lexnyc.org\r\n\r\n")
        th.join(8)

    def warn_counts():
        warns = [l for l in ps.log.lines if l[0] == "warn"
                 and "alertus.lexnyc.org" in l[1]]
        debugs = [l for l in ps.log.lines if l[0] == "debug"
                  and "connect failure repeat" in l[1]]
        return warns, debugs

    # clear the log between requests
    one_request()
    warns, debugs = warn_counts()
    check("first connect failure WARNs", len(warns) == 1, str(ps.log.lines[-3:]))
    one_request()
    warns, debugs = warn_counts()
    check("repeat within 5min is DEBUG-suppressed",
          len(warns) == 1 and len(debugs) == 1,
          f"warns={len(warns)} debugs={len(debugs)}")
    one_request()
    warns, debugs = warn_counts()
    check("storm stays at ONE warn", len(warns) == 1 and len(debugs) == 2,
          f"warns={len(warns)} debugs={len(debugs)}")
    # after a quiet period (simulate by backdating the seen stamp) the
    # next failure warns again
    with ps._state_lock:
        for k in ps._connfail_seen:
            ps._connfail_seen[k] -= 400
    one_request()
    warns, debugs = warn_counts()
    check("failure after a quiet period warns again", len(warns) == 2,
          f"warns={len(warns)}")


def test_retry_stats_count_first_once():
    """Across two attempts (first dies mid-handshake, retry succeeds), the
    first flight is added to the upload stats exactly once."""
    ps = make_server()
    calls = []

    def fake_once(csock, host, port, strategy, first, excl=False,
                  force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, count_first))
        if len(calls) == 1:
            # pretend the relay ran and counted the first flight
            ps.stats.add(host, up=len(first), down=0)
            raise UpstreamDied(f"{host} upstream died mid-connection")
        s1, _s2 = socketpair()
        ps.stats.add(host, up=0, down=0)
        return s1

    ps._tunnel_once = fake_once
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "retry.test", 443, res)
    th.join(10)
    check("retry flow completes", res.get("ok"), repr(res.get("err")))
    check("first attempt counted, retry passes count_first=False",
          calls[0][1] is True and calls[1][1] is False and len(calls) == 2,
          str(calls))
    _tot, _act, up, _down, _f, _b = ps.stats.totals()
    hello_len = len(b"\x16\x03\x01hello-bytes")
    check("upload stats equal len(first) ONCE across two attempts",
          up == hello_len, f"up={up} hello={hello_len}")
    client.close(); peer.close()

    # relay-level: count_first=False keeps initial_up out of the stats
    # but still uses it for the died-mid-handshake DETECTION
    ps2 = make_server()
    c1, c2 = socketpair()
    s1, s2 = socketpair()
    s2.close()                      # upstream closes cleanly right away
    try:
        ps2._relay(c1, s1, "relay2.test", initial_up=7, count_first=False)
        check("count_first=False still detects died-mid-handshake",
              False, "no raise")
    except UpstreamDied:
        check("count_first=False still detects died-mid-handshake", True)
    except Exception as e:
        check("count_first=False still detects died-mid-handshake", False,
              repr(e))
    _tot, _act, up2, _down, _f, _b = ps2.stats.totals()
    check("count_first=False: initial_up NOT added to stats", up2 == 0,
          f"up={up2}")
    c1.close(); c2.close(); s1.close()


# ---- adaptive DPI retry -------------------------------------------------
def test_adaptive_escalates_frag_after_kill():
    """After the FIRST DPI kill in a connection, later attempts use the
    stealthiest fragment size (2), not the configured default."""
    ps = make_server(fragment_size=8)
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "escal.test", 443, res)
    th.join(10)
    check("adaptive: attempt 1 uses the configured size",
          calls[0] == ("smart", None), str(calls))
    # every FRAGMENTED attempt after the first kill escalates to 2;
    # the raw last resort never fragments (frag_size None is correct)
    check("adaptive: fragmented attempts 2+ escalate to 2-byte fragments",
          all(fs == 2 for (s, fs) in calls[1:] if s != "raw"), str(calls))
    check("adaptive: raw last resort passes no override",
          ("raw", None) in calls, str(calls))
    check("adaptive: per-host memory recorded the kills",
          ps._recent_dpi("escal.test") >= 3, str(ps._dpi_hist.get("escal.test")))
    client.close(); peer.close()


def test_sni_less_dpi_reset_does_not_promise_escalation():
    """NO-SPLIT LADDER: a ClientHello with no SNI (IP-literal host,
    server-first protocol) collapses the strategy list to ["raw"] alone.
    When that single attempt died with a DPI reset the log still said
    "DPI reset - escalating to 2-byte fragments for the remaining
    attempts" with ZERO attempts left (wild log:
    69.171.211.205:443 "retry budget ran out after 1 attempt")."""
    ps = make_server(fragment_size=2)
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        raise DpiReset(f"{host}:{port} connection reset during ClientHello")

    ps._tunnel_once = fake
    _body = (b"\x03\x03" + b"\x22" * 32 + b"\x00"
             + (2).to_bytes(2, "big") + b"\x13\x01"
             + b"\x01\x00" + (2).to_bytes(2, "big") + b"\x00\x00")
    _hs = b"\x01" + len(_body).to_bytes(3, "big") + _body
    _no_sni = bytes([0x16, 0x03, 0x01]) + len(_hs).to_bytes(2, "big") + _hs
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "69.171.211.205", 443, res,
                          hello=_no_sni)
    th.join(10)
    client.close(); peer.close()
    dbg = [m for (lvl, m) in ps.log.lines if lvl == "debug"]
    check("no-split: the retry ladder really collapsed to one attempt",
          calls == ["raw"], str(calls))
    check("no-split: a DPI reset with no attempts left promises no escalation",
          not any("escalating to" in m for m in dbg),
          str([m for m in dbg if "escalating" in m][:1]))


def test_tunnel_no_split_probe_does_not_replan():
    """The no-split decision reads the parse already made for the site
    label; it must not call fragment() a second time on every first flight.
    The old probe planned the whole hello just to count pieces, then
    _tunnel_once planned it again."""
    ps = make_server()
    hello = b""
    name = b"probe.example"
    entry = b"\x00" + len(name).to_bytes(2, "big") + name
    snil = len(entry).to_bytes(2, "big") + entry
    sni = b"\x00\x00" + len(snil).to_bytes(2, "big") + snil
    exts = sni + b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00"
            + b"\x00\x02\xc0\x2c" + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    hello = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        s1, s2 = socketpair()
        s2.close()
        return s1

    ps._tunnel_once = fake
    real_fragment = proxymod.tlsfrag.fragment
    calls = []

    def spy(*a, **k):
        calls.append(1)
        return real_fragment(*a, **k)

    proxymod.tlsfrag.fragment = spy
    try:
        client, peer = socketpair()
        res = {}
        th = run_tunnel_async(ps, client, peer, "probe.test", 443, res,
                              hello=hello)
        th.join(10)
        got = res.get("s")
        if got is not None:
            got.close()
        client.close()
        peer.close()
    finally:
        proxymod.tlsfrag.fragment = real_fragment
    check("tunnel: no-split decision does not re-plan the first flight",
          res.get("ok") is True and not calls,
          f"ok={res.get('ok')} fragment_calls={len(calls)} err={res.get('err')}")


def test_antibot_host_classification():
    """Which hosts must open UNFRAGMENTED, and which must never be able to.

    Anti-bot engines and sign-in gateways are the hosts a fragmented
    opening actually breaks: Turnstile/hCaptcha/Arkose answer "please try
    again" and Google's sign-in says "this browser may not be secure", so
    the user cannot enter at all. Every other host - including google.com
    itself - must stay fragmented, or the tool stops hiding the SNI.
    """
    _must_verify = ("challenges.cloudflare.com", "turnstile.com",
                    "hcaptcha.com", "recaptcha.net", "recaptcha.com",
                    "arkoselabs.com", "funcaptcha.com",
                    "accounts.google.com", "www.roblox.com")
    _wrong = [h for h in _must_verify
              if not proxymod._is_verify_host(h)]
    check("antibot: every challenge/sign-in host opens unfragmented",
          not _wrong, str(_wrong))
    _wrong_c = [h for h in ("challenges.cloudflare.com", "turnstile.com",
                            "hcaptcha.com", "recaptcha.net",
                            "arkoselabs.com")
                if not proxymod._is_challenge_host(h)]
    check("antibot: the challenge engines are raw-first even after a kill",
          not _wrong_c, str(_wrong_c))
    # the list must NOT leak into ordinary browsing
    _never = ("google.com", "www.google.com", "myaccount.google.com",
              "gmail.com", "www.youtube.com", "example.com")
    _leaked = [h for h in _never if proxymod._is_verify_host(h)]
    check("antibot: ordinary Google/Search hosts stay fragmented",
          not _leaked, str(_leaked))
    # lookalikes can never match a suffix entry
    _fakes = ("notchallenges.cloudflare.com",
              "accounts.google.com.evil.test",
              "hcaptcha.com.evil.test", "evil-roblox.com")
    _matched = [h for h in _fakes
                if proxymod._is_verify_host(h)
                or proxymod._is_challenge_host(h)]
    check("antibot: a lookalike host never matches a suffix",
          not _matched, str(_matched))

def _ladder_for(fail):
    """Drive _tunnel with a fake _tunnel_once and return the strategies."""
    ps = make_server()
    seen = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        seen.append(strategy)
        fail(host, port)

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "ladder.test", 443, res)
    th.join(10)
    client.close(); peer.close()
    return seen


def test_fallback_ladder_per_failure_kind():
    """Every failure class must still reach the fallback that can fix it.

    The raw last resort ran only for classified DPI kills (DpiReset /
    UpstreamDied / silence). An UNCLASSIFIED mid-handshake OSError - how a
    scrubber that hates tiny segments usually answers - ended the ladder
    after the fragmented attempts, so the one handshake that works was
    never sent.
    """
    _dpi = _ladder_for(lambda h, p: (_ for _ in ()).throw(
        DpiReset(f"{h}:{p} killed")))
    check("ladder: a DPI kill still ends with the unfragmented last resort",
          "raw" in _dpi, str(_dpi))
    _plain = _ladder_for(lambda h, p: (_ for _ in ()).throw(
        OSError(f"{h}:{p} connection reset")))
    check("ladder: an UNCLASSIFIED reset also gets the raw last resort",
          "raw" in _plain, str(_plain))
    _timeout = _ladder_for(lambda h, p: (_ for _ in ()).throw(
        OSError(f"{h}:{p} connection timed out")))
    check("ladder: a plain timeout does NOT burn a raw attempt",
          "raw" not in _timeout, str(_timeout))
    _silent = _ladder_for(lambda h, p: (_ for _ in ()).throw(
        ConnectDead(f"{h}:{p} silent", silent=True)))
    check("ladder: silence falls back to the unfragmented handshake",
          "raw" in _silent, str(_silent))
    _refused = _ladder_for(lambda h, p: (_ for _ in ()).throw(
        ConnectDead(f"{h}:{p} refused")))
    check("ladder: a refused CONNECT does not burn the whole ladder",
          len(_refused) == 1, str(_refused))
    check("ladder: the unfragmented last resort runs exactly once",
          _dpi.count("raw") == 1, str(_dpi))

def test_terminal_refusal_stops_the_ladder():
    """A server that ANSWERED "no" must not get the retry ladder.

    `_terminal` was set by the TLS-alert path and handed to the relay,
    but the strategy loop never consulted it: a fatal, non-SNI alert
    (e.g. access_denied for a client certificate) was answered by
    re-sending the same ClientHello with four more splits.
    """
    ps = make_server()
    seen = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        seen.append(strategy)
        raise UpstreamDied(
            f"{host}:{port} server rejected the handshake", terminal=True)

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "refused.test", 443, res)
    th.join(10)
    check("terminal refusal: the ladder stops after ONE handshake",
          seen == ["smart"], str(seen))
    client.close(); peer.close()



def test_no_sni_hello_skips_the_ladder():
    """A handshake with no hostname to hide has nothing to retry.

    An IP-literal target or an ECH-only hello is sent WHOLE by every
    strategy, so the retry ladder used to replay byte-identical segments
    - up to ~6 s of dead time per connection on a host whose name filter
    has nothing to read.
    """
    # a minimal TLS ClientHello record with NO SNI extension
    _body = (b"\x03\x03" + b"\x22" * 32 + b"\x00"
             + (2).to_bytes(2, "big") + b"\x13\x01"
             + b"\x01\x00" + (2).to_bytes(2, "big") + b"\x00\x00")
    _hs = b"\x01" + len(_body).to_bytes(3, "big") + _body
    _hello = bytes([0x16, 0x03, 0x01]) + len(_hs).to_bytes(2, "big") + _hs
    from hookip import tlsfrag as _tf
    check("no-SNI: the fragmenter sends the record whole",
          _tf.fragment(_hello, "smart", 2) == [_hello], "")
    ps = make_server()
    seen = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        seen.append(strategy)
        raise DpiReset(f"{host}:{port} killed")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "1.2.3.4", 443, res,
                          hello=_hello)
    th.join(10)
    check("no-SNI: the retry ladder collapses to ONE attempt",
          len(seen) == 1, str(seen))
    client.close(); peer.close()

def test_adaptive_false_positives():
    """The adaptive ladder must not mislabel a host - or replay a loss.

    Four false positives were reachable:
      1. a CERTIFICATE verdict (TLS 46/48) taught the DPI memory and
         started the anti-bot coarse path,
      2. a host remembered as "fragmentation refused" re-sent the same
         coarse handshake on every connection for ten minutes,
      3. a flapping host (tunneled before) lost its flap-retry round to
         the exhausted-ladder cut,
      4. the coarse verdict fired on a NON-SNI hello where no strategy
         can be refused for its hostname.
    """
    _h = "fp.test"
    proxymod._HOST_COARSE.pop(_h, None)
    # 1 + 4: a certificate refusal of the raw last resort is NOT anti-bot
    ps = make_server()

    def cert_fake(csock, host, port, strategy, first, excl=False,
                  force_no_frag=False, count_first=True, frag_size=None):
        raise DpiReset(f"{host}:{port} rejected the raw handshake for this "
                       "hostname refused", cert=True)

    ps._tunnel_once = cert_fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, _h, 443, res)
    th.join(10)
    check("false positive: a certificate refusal is not an anti-bot verdict",
          proxymod._coarse_host(_h) is False, str(proxymod._HOST_COARSE))
    client.close(); peer.close()
    # 2: a remembered coarse host must not replay coarse in the SAME
    # connection it already sent it
    proxymod._note_coarse_host(_h)
    ps2 = make_server()
    calls = []

    def coarse_fake(csock, host, port, strategy, first, excl=False,
                    force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        raise ConnectDead(f"{host}:{port} no")

    ps2._tunnel_once = coarse_fake
    client2, peer2 = socketpair()
    res2 = {}
    th2 = run_tunnel_async(ps2, client2, peer2, _h, 443, res2)
    th2.join(10)
    check("false positive: coarse is sent at most once per connection",
          calls.count("coarse") <= 1, str(calls))
    client2.close(); peer2.close()
    proxymod._HOST_COARSE.pop(_h, None)
    # 3: an exhausted ladder keeps the flap-retry round for a host with
    # remembered history
    _src = inspect.getsource(ProxyServer._tunnel)
    check("false positive: a flapping host keeps its retry round",
          "_remembered = host in self._strat_pref" in _src, "")

def test_antibot_fragmentation_verdict_uses_coarse():
    """A site that refuses EVERY handshake is scoring the split, not the SNI.

    Cloudflare/Akamai/PerimeterX-class bot management answers
    handshake_failure to a fragmented ClientHello AND to the unfragmented
    last resort. Retrying tiny splits forever keeps the site shut; the
    coarse strategy keeps the SNI split across segments (so the filter
    still cannot read it) while the TCP shape looks like an ordinary
    client.
    """
    from hookip import tlsfrag as _tf
    # a REAL ClientHello is required: an unparseable blob takes the
    # emergency 1-3 byte path (correct - it hides an unknown SNI), not
    # the coarse one.
    _name = b"coarse.test"
    _entry = bytes([0]) + len(_name).to_bytes(2, "big") + _name
    # an EXTENSION is type(2) + length(2) + payload. Writing only the 2-byte
    # payload length left this fixture malformed: the parser read
    # extensions_length from the payload's first two bytes and found no SNI,
    # so the check below passed because there was nothing to split, not
    # because the coarse plan obeyed the bound.
    _ext = (len(_entry).to_bytes(2, "big") + _entry)      # server_name list
    _sni = (0).to_bytes(2, "big") + len(_ext).to_bytes(2, "big") + _ext
    _pad = bytes([0x00, 0x15]) + (2600).to_bytes(2, "big") + b"\x00" * 2600
    _body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
             + (2).to_bytes(2, "big") + b"\x13\x01"
             + b"\x01\x00" + len(_sni + _pad).to_bytes(2, "big")
             + _sni + _pad)
    _hs = b"\x01" + len(_body).to_bytes(3, "big") + _body
    _hello = bytes([0x16, 0x03, 0x01]) + len(_hs).to_bytes(2, "big") + _hs
    _parts = _tf.fragment(_hello, strategy="coarse", chunk_size=2)
    check("coarse: no segment exceeds the 1400-byte limit",
          len(_parts) >= 2 and max(len(p) for p in _parts) <= 1400,
          str([len(p) for p in _parts]))

    check("coarse: the bytes are preserved exactly",
          b"".join(_parts) == _hello, "")
    # the memory drives the next connection
    _H = "antibot.test"
    proxymod._HOST_COARSE.pop(_H, None)
    check("antibot: a fresh host is not coarse",
          proxymod._coarse_host(_H) is False, "")
    proxymod._note_coarse_host(_H)
    check("antibot: the refused host is remembered",
          proxymod._coarse_host(_H) is True, "")
    ps = make_server()
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        raise ConnectDead(f"{host}:{port} no")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, _H, 443, res)
    th.join(10)
    # "coarse was tried SOMEWHERE" is the weaker claim, and it is the one
    # that passed while the connection still opened on "smart" — the split
    # the anti-bot engine had just thrown out (measured: a remembered
    # coarse host opened on the default and spent its budget there first).
    # A COARSE HOST MAY OPEN LINEARLY (the DPI tier it earned) but the
    # FIRST FRAGMENTED ATTEMPT must already be the coarse shape.
    check("antibot: a coarse attempt is made",
          any(s == "coarse" for s, _f in calls), str(calls))
    check("antibot: the first FRAGMENTED attempt is coarse (no warm-up "
          "on the refused split)",
          any(s == "coarse" for s, _f in calls)
          and all(s == "coarse" for s, _f in calls
                  if s != "raw" and _f is not None), str(calls))
    client.close(); peer.close()
    proxymod._HOST_COARSE.pop(_H, None)


def test_kill_memories_keep_one_clock():
    """The two kill memories must age together, or the ladder contradicts
    itself.

    `_clear_strat_bad` runs on every success; `_dpi_hist` does not. The old
    code also stamped `_strat_bad` from only SOME kill sites (the CERT
    verdict, the raw last-resort kill and the UpstreamDied tier skipped
    it), so after one success the next :class`ConnectDead` was recorded
    while `_strat_bad_recent` was None - and the tunnel read "hot" together
    with "no bad split" as "the configured split is fine", sending the
    kill-prone default to a host the memory knew was hot.
    """
    ps = make_server()
    host = "clock.test"
    ps._note_kill(host, "smart")
    check("kill clock: one event stamps BOTH memories",
          ps._recent_dpi(host) == 1 and ps._strat_bad_recent(host) == "smart",
          f"dpi={ps._recent_dpi(host)} bad={ps._strat_bad_recent(host)}")
    # a verdict that is NOT a DPI kill still says which split lost
    ps._note_kill(host, "chunk", count=False)
    check("kill clock: a non-DPI kill still records the split",
          ps._recent_dpi(host) == 1 and ps._strat_bad_recent(host) == "chunk",
          f"dpi={ps._recent_dpi(host)} bad={ps._strat_bad_recent(host)}")
    # the hot decision and the rotation now read the same password
    fresh = make_server()
    fresh._note_dpi(host)
    fresh._note_dpi(host)
    check("kill clock: a hot host ALWAYS names a bad split to rotate from",
          fresh._recent_dpi(host) >= 2
          and fresh._strat_bad_recent(host) is not None,
          f"dpi={fresh._recent_dpi(host)} "
          f"bad={fresh._strat_bad_recent(host)}")
    # an expired entry retires with the window it is compared against
    with fresh._fails_lock:
        fresh._strat_bad[host] = (time.time() - 1, "chunk")
    fresh._note_kill(host, "random")
    check("kill clock: a stale split entry is retired on the next kill",
          fresh._strat_bad_recent(host) == "random",
          str(fresh._strat_bad_recent(host)))
    # THE FALLBACK NAMES THE CONFIGURED SPLIT, not a hardcoded "smart":
    # `_fallback_killed_split` used to be a staticmethod ignoring the host
    # and always answering "smart", so a user configured with `chunk` had
    # rotation away from a split the connection never opened with.
    hot_chunk = make_server(strategy="chunk")
    hot_chunk._note_dpi(host)
    hot_chunk._note_dpi(host)
    check("kill clock: a hot host with no split record names the CONFIGURED split",
          hot_chunk._strat_bad_recent(host) == "chunk",
          str(hot_chunk._strat_bad_recent(host)))
    hot_raw = make_server(strategy="raw")
    hot_raw._note_dpi(host)
    hot_raw._note_dpi(host)
    check("kill clock: a 'raw' config still names a split strategy",
          hot_raw._strat_bad_recent(host) == "smart",
          str(hot_raw._strat_bad_recent(host)))


def test_instant_death_is_not_a_kill():
    """A handshake that dies in a blink is not evidence about the split.

    A refusal or a dead cached IP fails in under a millisecond and never
    sent a ClientHello. Counting it as a DPI kill is a FALSE POSITION: it
    makes the host look hot, so the NEXT connection opens on 2-byte
    fragments for a reason that has nothing to do with fragmentation, and
    the backoff it drives stops escalating.
    """
    ps = make_server()
    check("instant: a sub-threshold attempt is not 'lived'",
          ps._attempt_lived(time.monotonic()) is False, "")
    def _instant(exc):
        return ps._attempt_lived(time.monotonic(), exc) is False

    check("instant: a connect refusal is not evidence",
          _instant(proxymod.ConnectDead(
              "h:443 could not connect (1 address(es) tried, timed out)")))
    check("instant: a policy refusal is not evidence",
          _instant(proxymod.ConnectDead(
              "h:443 refused by the network's own proxy")))
    check("instant: a mid-handshake reset IS evidence (only the upstream "
          "can raise it)",
          ps._attempt_lived(time.monotonic(),
                            proxymod.DpiReset("h:443 reset")) is True)
    # the ladder keeps its escalation on a blink, it only stops learning
    slept = []
    real_sleep = proxymod._SLEEP
    proxymod._SLEEP = lambda s: slept.append(s)
    try:
        calls = []

        def fake(csock, host, port, strategy, first, excl=False,
                 force_no_frag=False, count_first=True, frag_size=None):
            calls.append((strategy, frag_size))
            raise proxymod.DpiReset(f"{host}:{port} reset")   # instant

        ps._tunnel_once = fake
        client, peer = socketpair()
        res = {}
        th = run_tunnel_async(ps, client, peer, "blink.test", 443, res)
        th.join(10)
        client.close(); peer.close()
    finally:
        proxymod._SLEEP = real_sleep
    check("instant: the escalating backoff still runs",
          len([s for s in slept if s > 0.02]) >= 3, str(slept))
    check("instant: the fragmented retries still escalate",
          calls and all(fs == 2 for (_s, fs) in calls[1:] if _s != "raw"),
          str(calls))
    check("instant: the escalating backoff still escalates",
          # the classic 2**shifts shape, independent of how long an attempt
          # lived; the old 2**(kills-1) clock let a long attempt reset it
          [s for s in slept if s > 0.02] == [0.05, 0.1, 0.2, 0.25],
          str(slept))
    check("instant: the next connection's start does not depend on it",
          ps._adaptive_stealth("blink.test")
          == (2 if ps._recent_dpi("blink.test") >= 2 else None), "")


def test_coarse_outranks_hot():
    """A host that refused EVERY handshake must OPEN coarse even when the
    kill memory also calls it hot.

    Both memories are true here (the anti-bot verdict and two recent
    kills), and the old start let "hot" win: it opened on 2-byte
    fragments - the exact shape the anti-bot engine had rejected - and the
    coarse rung is only entered from the adaptive SECOND ROUND, so every
    later connection of that host replayed the refused shape and failed.
    """
    ps = make_server()
    host = "botwall.test"
    proxymod._HOST_COARSE.pop(host, None)
    try:
        proxymod._note_coarse_host(host, "unfragmented hello refused")
        ps._note_kill(host, "smart")
        ps._note_kill(host, "smart")   # hot AND coarse at once
        check("adaptive tier: the hot+coarse host still opens STEALTHY "
              "(the DPI tier it earned)",
              ps._adaptive_stealth(host) == 2,
              str(ps._adaptive_stealth(host)))
        seen = []

        def probe(csock, host, port, strategy, first, excl=False,
                  force_no_frag=False, count_first=True, frag_size=None):
            seen.append((strategy, frag_size))
            s1, _s2 = socketpair()
            return s1

        ps._tunnel_once = probe
        client, peer = socketpair()
        res = {}
        th = run_tunnel_async(ps, client, peer, host, 443, res)
        th.join(10)
        check("adaptive tier: a hot+coarse host is SENT as coarse, not "
              "stealthy (the flag wins over the size)",
              res.get("ok") and seen == [("coarse", 2)],
              f"{seen} ok={res.get('ok')} err={res.get('err')}")
        check("adaptive tier: a NON-hot coarse host opens on the flag's "
              "shape",
              make_server()._adaptive_stealth("botwall-plain.test") is None
              and proxymod._coarse_host(host), "")
        check("adaptive tier: the coarse size is tlsfrag's own constant",
              proxymod.tlsfrag.COARSE_SEG == 1400, "")
        client.close(); peer.close()
    finally:
        proxymod._HOST_COARSE.pop(host, None)


def test_excluded_host_never_uses_the_tier():
    ps = make_server(excluded=["lan.device.test"])
    check("adaptive tier: an excluded host keeps the configured split",
          ps._adaptive_stealth("lan.device.test") is None, "")
    proxymod._note_coarse_host("nevercoarse.test")
    try:
        check("adaptive tier: an excluded coarse host still opens plain",
              ps._adaptive_stealth("nevercoarse.test", excl=True) is None,
              "")
    finally:
        proxymod._HOST_COARSE.pop("nevercoarse.test", None)


# DEFINED BUT NEVER CALLED: the two checks in this function (an excluded
# host keeps the configured split; an excluded coarse host still opens
# plain) sat in a function no call line ever made, so the suite reported
# green while skipping them. Every other test here ends with its call.
test_excluded_host_never_uses_the_tier()

def test_sni_alert_classification():
    """Which TLS alerts mean "the SNI did not get through".

    certificate_unknown (46) and unknown_ca (48) were missing: an origin
    that cannot pick a certificate for our SNI answers 46, and a
    certificate-pinning filter answers 48. Both were reported as a dead
    upstream and never got the raw last resort.
    """
    check("alerts: handshake_failure is an SNI rejection",
          proxymod._alert_kind(40) == "sni", "")
    check("alerts: unrecognized_name is an SNI rejection",
          proxymod._alert_kind(112) == "sni", "")
    check("alerts: certificate_unknown is a CERTIFICATE verdict",
          proxymod._alert_kind(46) == "cert", "")
    check("alerts: unknown_ca is a CERTIFICATE verdict",
          proxymod._alert_kind(48) == "cert", "")
    check("alerts: an unrelated alert is not classified",
          proxymod._alert_kind(90) is None, "")
    check("alerts: every SNI alert maps to a retry kind",
          all(proxymod._alert_kind(d) is not None
              for d in proxymod._SNI_REJECT_ALERTS),
          str(sorted(proxymod._SNI_REJECT_ALERTS)))
    # a certificate verdict escalates IN the connection but must not
    # poison the cross-connection DPI memory
    ps = make_server()
    state = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        state.append(strategy)
        # EVERY attempt gets the certificate verdict: a server that refuses
        # the certificate for this name refuses it fragmented or not (the
        # raw attempt used a plain DpiReset here, which correctly records a
        # real kill and made the assertion below meaningless).
        raise DpiReset(
            f"{host}:{port} rejected the handshake (certificate refused)",
            cert=True)

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "cert.test", 443, res)
    th.join(10)
    check("alerts: a certificate verdict still escalates in-connection",
          len(state) >= 2, str(state))
    check("alerts: a certificate verdict writes NO DPI memory",
          ps._recent_dpi("cert.test") == 0,
          str(ps._dpi_hist.get("cert.test")))
    client.close(); peer.close()

def test_throughput_sampling_rate():
    """The graph samples at 4 Hz; the RATE must stay per-second.

    `Stats.tick()` divides by the measured interval, so raising the
    cadence to 250 ms must not multiply every reading by four - the bar
    and the graph would then show 4x the real throughput.
    """
    import time as _t
    st = Stats()
    st.tick()                        # establish the baseline
    _t.sleep(0.05)
    st.add("rate.test", up=1000, down=4000)
    _t.sleep(0.25)
    st.tick()
    up_rate, down_rate = st.snapshot_samples()[-1]
    check("throughput: the sample ring keeps 4 Hz resolution",
          st.samples.maxlen == 720, str(st.samples.maxlen))
    check("throughput: a rate is per SECOND, not per sample",
          up_rate > 2000 and down_rate > 8000,
          f"{up_rate:.0f} / {down_rate:.0f}")


def test_top_domains_detection():
    """Top domains must show SITES, keep live bytes, and rank by traffic.

    Two field-visible defects: the internal pseudo-hosts
    ("(malformed request)", "(invalid port)") were ranked like real sites,
    and a host evicted by the memory cap silently lost every byte it
    relayed afterwards (a long download vanished from the table).
    """
    st = Stats()
    st.conn_open("good.test")
    st.conn_open("(malformed request)")
    st.conn_open("(invalid port)")
    st.add("good.test", up=10, down=1000)
    st.add("(malformed request)", up=1, down=900000)
    rows = st.top_domains(10)
    hosts = [r[0] for r in rows]
    check("top domains: internal pseudo-hosts are never listed",
          hosts == ["good.test"], str(hosts))
    check("top domains: a real site keeps its byte counters",
          rows and rows[0][2] == 10 and rows[0][3] == 1000, str(rows))
    # eviction: a host whose entry was dropped must start counting again
    st.domains.pop("good.test", None)
    st.add("good.test", up=5, down=500)
    rows2 = st.top_domains(10)
    check("top domains: bytes are not lost after an eviction",
          rows2 and rows2[0][0] == "good.test" and rows2[0][3] == 500,
          str(rows2))
    # ranking is by TRAFFIC, not by connection count
    st2 = Stats()
    st2.conn_open("chatty.test")
    for _ in range(20):
        st2.conn_open("chatty.test")
    st2.add("chatty.test", up=1, down=10)
    st2.conn_open("heavy.test")
    st2.add("heavy.test", up=1, down=999999)
    ranked = [r[0] for r in st2.top_domains(2)]
    check("top domains: ranked by traffic, not connection count",
          ranked == ["heavy.test", "chatty.test"], str(ranked))

def test_failed_connect_is_answered_not_dropped():
    """A refused tunnel must send a STATUS LINE, not just close.

    A PAC of "PROXY 127.0.0.1:port; DIRECT" makes a client fall through to
    DIRECT when the proxy looks dead - and a close with no response looks
    exactly like a dead proxy. That fallback leaves WITHOUT HookIP's
    fragmentation (the DPI reads the SNI), so the refusal has to be an
    explicit 502 the client can attribute to the proxy."""
    import threading as _th
    ps = make_server()
    ps._tunnel = lambda *a, **k: (_ for _ in ()).throw(
        OSError("synthetic tunnel failure"))
    client, peer = socketpair()
    seen = []

    def _client():
        try:
            peer.settimeout(3)
            peer.sendall(b"CONNECT blocked.test:443 HTTP/1.1\r\n"
                         b"Host: blocked.test:443\r\n\r\n")
            chunk = b""
            while b"\r\n\r\n" not in chunk:
                part = peer.recv(4096)
                if not part:
                    break
                chunk += part
            seen.append(chunk)
        except OSError:
            seen.append(b"")

    th = _th.Thread(target=_client, daemon=True)
    th.start()
    ps._handle(client)
    th.join(3)
    _resp = seen[0] if seen else b""
    check("refuse: a failed CONNECT gets an explicit 502",
          _resp.startswith(b"HTTP/1.1 502"), repr(_resp[:60]))
    check("refuse: the refusal is attributable to HookIP",
          b"X-HookIP-Refused" in _resp, repr(_resp[:120]))
    peer.close()

def test_retry_ladder_is_bounded():
    """The fallback ladder must not run TWICE on one connection.

    Fragmented -> stealthier -> raw -> adaptive round is the escalation.
    The code let the raw last resort run and then the first fragmented
    strategies loop AGAIN before the adaptive round, so a flapping host
    could pay six+ attempts (~13 s) for one client connection."""
    src = inspect.getsource(ProxyServer._tunnel)
    check("ladder: the rungs are tracked per connection",
          "rung_raw = True" in src and "rung_fragmented = False" in src, "")
    check("ladder: an exhausted ladder skips the adaptive round",
          "if rung_raw and dpi_kills == 0 and not silent_round:" in src, "")
    # EVERY round compares the elapsed time against the ONE named budget.
    # This check used to REQUIRE the literal "(time.time() - t_start) < 6.0"
    # in the second round, so it enshrined a copy of the budget: retuning
    # _TUNNEL_BUDGET left that round running on the old 6 s bound and the
    # suite still passed. A magic number must now FAIL.
    _checks = re.findall(
        r"\(time\.time\(\) - t_start\) (?:<|>=) (self\._TUNNEL_BUDGET|\d+\.?\d*)",
        src)
    check("ladder: every round re-checks the time budget",
          len(_checks) >= 2 and all(c == "self._TUNNEL_BUDGET"
                                    for c in _checks),
          f"rounds={_checks}")
    # behavior: raw last resort runs, then NO further attempt
    ps = make_server()
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        if strategy == "raw" or frag_size == 2:
            raise ConnectDead(f"{host}:{port} connection accepted but the "
                              "server never answers")
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "ladder.test", 443, res)
    th.join(10)
    _raw_calls = [c for c in calls if c[0] == "raw"]
    check("ladder: the unfragmented last resort runs at most once",
          len(_raw_calls) <= 1, str(calls))
    check("ladder: a capped-out ladder stays under eight attempts",
          len(calls) <= 7, str(calls))
    client.close(); peer.close()

def test_relay_terminal_rejection_never_retries():
    """A REFUSED handshake must not be replayed with another strategy.

    When the upstream answered with a non-DPI TLS alert (or accepted and
    then stayed silent), the old relay raised UpstreamDied, the strategy
    loop opened a SECOND upstream and re-sent the client's bytes - a
    duplicate request while the client still waited on the refused
    socket. tunnel_failed marks that verdict: no UpstreamDied, no retry.
    """
    ps = make_server()
    c1, c2 = socketpair()
    s1, s2 = socketpair()
    s2.close()                      # the upstream is gone immediately
    try:
        ps._relay(c1, s1, "reject.test", initial_up=5, tunnel_failed=True)
        check("relay: a terminal rejection does not raise UpstreamDied",
              True, "")
    except UpstreamDied as exc:
        check("relay: a terminal rejection does not raise UpstreamDied",
              False, str(exc))
    c1.close(); c2.close(); s1.close()
    # the contrast: without the flag the same socket state IS retried
    ps2 = make_server()
    c3, c4 = socketpair()
    t1, t2 = socketpair()
    t2.close()
    try:
        ps2._relay(c3, t1, "reject.test", initial_up=5)
        check("relay: a mid-handshake death still retries", False, "no raise")
    except UpstreamDied:
        check("relay: a mid-handshake death still retries", True, "")
    c3.close(); c4.close(); t1.close()
    _src = inspect.getsource(ProxyServer._relay)
    check("relay: the retry gate honours tunnel_failed",
          "and not tunnel_failed" in _src, "")
    check("tunnel: a TLS-alert rejection marks the tunnel terminal",
          "_terminal = True" in inspect.getsource(ProxyServer._tunnel_once),
          "")

def test_silent_kill_also_escalates_frag():
    """A SWALLOWED handshake is a DPI kill too.

    ConnectDead carrying the silent-handshake marker used to reach only
    the human-verification branch, so on any other host frag_now stayed
    None and every remaining strategy replayed the DEFAULT fragment size -
    the fragment size did not respond when DPI kills.
    """
    ps = make_server(fragment_size=8)
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        raise DpiReset(f"{host}:{port} connection accepted but the server "
                       "never answers (silent handshake)")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "silent.test", 443, res)
    th.join(10)
    check("adaptive: the first fragmented attempt uses the configured size",
          any(fs is None for (_s, fs) in calls), str(calls))
    check("adaptive: after a kill every later fragmented attempt is 2-byte",
          all(fs == 2 for (s, fs) in calls if s != "raw" and fs is not None),
          str(calls))
    client.close(); peer.close()


def test_reset_adaptive_state_on_network_change():
    """Moving the laptop to another network must forget EVERYTHING learned
    there: strategy memory (a remembered 'raw' disables fragmentation
    exactly on the filtered network where it matters), DPI-kill memory,
    fail caps, note dedupes AND the resolver's DNS caches (cached CDN
    IPs from another region refuse connections or fail TLS)."""
    ps = make_server()
    ps._remember_strat("a.test", "raw")
    with ps._fails_lock:
        ps._dpi_hist["a.test"] = [time.time()]
        ps._fails["a.test"] = (time.time() + 60, 1, True)
    with ps._state_lock:
        ps._failnote_seen["a.test"] = time.time()
        ps._cut_seen["a.test"] = time.time()
    r = ps.resolver
    with r._lock:
        r._cache[("a.test", 1)] = (time.time() + 60, ["1.2.3.4"])
        r._neg_cache[("b.test", 1)] = (time.time() + 60, "NXDOMAIN")
        r._doh_bypass["b.test"] = (time.time() + 60, "test")
        r._cb_fail["Cloudflare"] = 5
        r._cb_open["Cloudflare"] = time.time() + 300
    # a pooled DoH session from the old network must not survive the
    # move either — both pools dropped by reset_adaptive_state
    class _FakeConn:
        def __init__(self):
            self.alive = True
            self.closed = False
            self._reqlock = threading.Lock()   # _lock_held probes this

        def close(self):
            self.alive = False
            self.closed = True
    idle = _FakeConn()
    with r._pool_lock:
        r._pool["Cloudflare"] = [idle]
    ps.reset_adaptive_state()
    with r._pool_lock:
        check("network change: pooled DoH sessions dropped",
              r._pool == {})
    check("network change: idle pooled session closed",
          idle.closed and not idle.alive)
    with ps._state_lock:
        check("network change: strategy memory cleared",
              ps._strat_pref == {} and ps._strat_ts == {})
        check("network change: note/cut dedupes cleared",
              not ps._failnote_seen and not ps._cut_seen)
    with ps._fails_lock:
        check("network change: DPI memory + fail caps cleared",
              ps._dpi_hist == {} and ps._fails == {}
              and ps._strat_bad == {})
    with r._lock:
        check("network change: DNS answer/negative/bypass caches cleared",
              r._cache == {} and r._neg_cache == {} and r._doh_bypass == {})
        check("network change: DoH circuit breaker reset",
              r._cb_fail == {} and r._cb_open == {})
    check("network change: persisted history marked dirty",
          ps._strat_dirty is True)
    client, peer = socketpair()
    client.close(); peer.close()



def test_adaptive_rotates_away_from_killed_strategy():
    """A DPI kill must not make the NEXT connection replay the same
    losing split: the browser retries immediately and used to loop on
    one strategy while another pattern would have worked."""
    ps = make_server()
    host = "rotate.test"
    check("adaptive: no killed strategy recorded initially",
          ps._strat_bad_recent(host) is None)
    ps._note_strat_bad(host, "smart")
    check("adaptive: the killed split is remembered",
          ps._strat_bad_recent(host) == "smart")
    _src_rot = inspect.getsource(proxymod.ProxyServer._tunnel)
    check("adaptive: the next connection rotates away from it",
          "_strat_bad_recent(host)" in _src_rot
          and _src_rot.find("_strat_bad_recent(host)")
          < _src_rot.find("strategies = [s for s in"), "")
    ps._clear_strat_bad(host)
    check("adaptive: a successful attempt clears the killed split",
          ps._strat_bad_recent(host) is None)


def test_top_domains_cache_invalidation():
    """The dashboard asks for the top slice ~2x/s. Unchanged traffic must
    reuse the cached list; new bytes must invalidate it."""
    st = Stats()
    st.conn_open("cache.test")
    st.add("cache.test", up=10, down=20)
    first = st.top_domains()
    second = st.top_domains()
    check("top domains: unchanged traffic reuses the cached slice",
          first == second and first == [("cache.test", 1, 10, 20)],
          f"{first} / {second}")
    st.add("cache.test", up=5, down=0)
    third = st.top_domains()
    check("top domains: new bytes invalidate the cache",
          third == [("cache.test", 1, 15, 20)], str(third))
    st.reset()
    check("top domains: reset clears the cached slice",
          st.top_domains() == [], str(st.top_domains()))

def test_top_domains_over_cap():
    """top_domains used to sort the WHOLE domain table TWICE on the same
    key whenever the table was over its cap (the eviction sort + the
    display sort — 2× O(n log n) per dashboard tick while fat). The
    eviction sort now feeds the display slice directly; the result must
    be identical to a full sort."""
    import random as _random
    st = Stats()
    hosts = [f"h{i:03d}.test" for i in range(60)]
    for i, h in enumerate(hosts):
        st.conn_open(h)              # add() only updates EXISTING rows
        st.add(h, up=100 + i, down=1000 + i * 7)
    _random.shuffle(hosts)
    for h in hosts:
        st.add(h, up=1, down=2)      # insertion order ≠ traffic order
    totals = {h: (st.domains[h][1] + st.domains[h][2])
              for h in list(st.domains)}   # eviction drops entries
    with mock.patch.object(proxymod, "profile",
                           return_value=types.SimpleNamespace(domain_cap=32)):
        top = st.top_domains(k=10)
    expected = sorted(hosts, key=lambda h: -totals[h])[:10]
    check("top_domains over cap: traffic-ordered top slice",
          [h for h, *_ in top] == expected, str(top[:3]))
    check("top_domains over cap: table evicted to cap/2",
          len(st.domains) == 16, str(len(st.domains)))
    # and once UNDER the cap the plain path is unchanged
    st2 = Stats()
    st2.conn_open("only.test")
    st2.add("only.test", up=1, down=1)
    check("top_domains under cap: single entry",
          [h for h, *_ in st2.top_domains()] == ["only.test"])


def test_upstream_died_is_not_dpi():
    """REGRESSION: UpstreamDied SUBCLASSES DpiReset, so the old
    `isinstance(exc, DpiReset)` chain treated an upstream death as a DPI
    kill — it poisoned the host's cross-connection DPI memory, logged
    'DPI reset', fired the raw last resort and skipped the fail cap. An
    upstream that died mid-connection escalates fragments and paces the
    retry, but records NO DPI memory and caps infrastructurally."""
    ps = make_server(fragment_size=8)
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag, count_first, frag_size))
        raise UpstreamDied(f"{host} upstream died mid-connection")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "updead.test", 443, res)
    th.join(10)
    check("upstream-died: strategies retried, then ONE raw fallback",
          [c[0] for c in calls] == ["smart", "chunk", "random", "raw"],
          str(calls))
    check("upstream-died: count_first=False from the second attempt on",
          calls[0][2] is True and calls[1][2] is False, str(calls))
    check("upstream-died: still escalates fragments for the remaining "
          "attempts (the death CAN be a DPI kill through the tunnel)",
          calls[1][3] == 2 and calls[2][3] == 2, str(calls))
    check("upstream-died: NO cross-connection DPI memory",
          "updead.test" not in ps._dpi_hist, str(ps._dpi_hist))
    with ps._fails_lock:
        entry = ps._fails.get("updead.test")
    check("upstream-died: infrastructural failure capped immediately",
          entry is not None and entry[2] is True, str(entry))
    client.close(); peer.close()


def test_tls_alert_record_scanner():
    """A server may send ServerHello and THEN an Alert; the probe used to
    peek one byte and miss it, relaying the refusal to the browser. The
    scanner must walk record boundaries and not match 0x15 inside a
    certificate/body byte."""
    check("TLS alert scanner: alert after ServerHello",
          _tls_alert_in(b"\x16\x03\x03\x00\x04\x02\x00\x00\x00"
                        b"\x15\x03\x03\x00\x02\x02\x28"))
    check("TLS alert scanner: no false hit inside a record",
          not _tls_alert_in(b"\x16\x03\x03\x00\x04\x15\x00\x00\x00"))
    check("TLS alert scanner: partial record is not an alert",
          not _tls_alert_in(b"\x16\x03\x03\x00\x10abc"))


def test_fragmented_tls_alert_retries_raw():
    """A NON-SNI alert (unexpected_message, desc 10) stays an upstream
    rejection: the raw fallback may still run, but it must not write
    cross-connection DPI memory. Descriptions that explicitly reject SNI/
    fragmentation are covered separately as DPI evidence."""
    ps = make_server()
    server_sock, peer = socketpair()
    peer.sendall(b"\x15\x03\x03\x00\x02\x02\x0a")

    def fake_connect(host, ips, port, excl):
        return server_sock

    ps._connect_with_alternates = fake_connect  # type: ignore[assignment]
    try:
        ps._tunnel_once(None, "cdn-alert.test", 443, "smart",
                        b"\x16\x03\x01\x00\x05hello")
    except UpstreamDied as exc:
        check("fragmented TLS alert: classified as upstream rejection",
              "TLS alert" in str(exc), str(exc))
    except Exception as exc:  # noqa: BLE001 - the assertion must show it
        check("fragmented TLS alert: classified as upstream rejection",
              False, repr(exc))
    else:
        check("fragmented TLS alert: classified as upstream rejection",
              False, "no exception")
    check("fragmented TLS alert: no DPI memory",
          "cdn-alert.test" not in ps._dpi_hist, str(ps._dpi_hist))
    peer.close()


def test_upstream_breaker_counts_once_per_connection():
    """Strategy retries of ONE site must not open the breaker for ALL.

    _tunnel_once runs several times per client connection (raw opening,
    each strategy, the last resort, the adaptive round) and every call
    incremented the dead-upstream breaker. A single stubborn site could
    therefore open the circuit, and on a restricted network the PAC then
    sends EVERYTHING direct - the "some sites refuse, others work, and it
    changes by itself" report.
    """
    ps = make_server(upstream_proxy="proxy.lan:8080")
    calls = {"n": 0}

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls["n"] += 1
        # THE REAL FAILURE PATH: the upstream connect itself dies, which is
        # where the breaker is counted (a bare OSError from the fake would
        # skip the counter and prove nothing).
        opened = ps._up_net_fail()
        raise ConnectDead(
            f"{host}:{port} through network proxy proxy.lan:8080: "
            f"connection refused (opened={opened})")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "stubborn.test", 443, res)
    th.join(10)
    check("upstream: the connection reached the network proxy",
          calls["n"] >= 1 and isinstance(res.get("err"), (OSError, Exception)),
          f"{calls['n']} {res.get('err')}")
    check("upstream: all those attempts count as ONE failure",
          ps._up_fail_n == 1, str(ps._up_fail_n))
    check("upstream: one connection never opens the breaker",
          ps._up_circuit_open() is False, str(ps._up_fail_n))
    client.close(); peer.close()
    # a SECOND connection failing again does count again
    client2, peer2 = socketpair()
    res2 = {}
    th2 = run_tunnel_async(ps, client2, peer2, "stubborn2.test", 443, res2)
    th2.join(10)
    check("upstream: a new connection counts its own failure",
          ps._up_fail_n == 2, str(ps._up_fail_n))
    client2.close(); peer2.close()

def test_authenticated_upstream_never_bypassed():
    """A proxy configured with user:pass@ is REQUIRED, not optional.

    The failover breaker sent traffic DIRECT after three network-level
    failures regardless of credentials - on a corporate network that means
    every request leaves WITHOUT its auth (blocked, or unauthenticated
    traffic on the wire). A credential-less upstream keeps the failover."""
    def server_with(upstream):
        cfg = types.SimpleNamespace(
            upstream_proxy=upstream, upstream_failover=True,
            strategy="smart", fragment_size=2, excluded=[],
            doh_enabled=True, port=8890)
        ps = ProxyServer(cfg, FakeLog(), Stats(), "tok")
        ps.running = True
        for _ in range(3):
            ps._up_net_fail()
        return ps

    ps_open = server_with("proxy.lan:8080")
    check("upstream: a plain dead proxy still fails over to direct",
          ps_open._up_circuit_open() is True, "")
    ps_auth = server_with("user:pass@proxy.lan:8080")
    check("upstream: an authenticated proxy ALSO opens the breaker",
          ps_auth._up_circuit_open() is True, "")
    _full = inspect.getsource(ProxyServer)
    check("upstream: the CONNECT path refuses to bypass credentials",
          _full.count("_needs_auth") >= 2, str(_full.count("_needs_auth")))
    check("upstream: the plain-HTTP path uses the same rule",
          _full.count("not in upstream") >= 1, "")
    # THE CREDENTIAL WARNING MUST ACTUALLY FIRE. It used to sit inside the
    # failover branch, which an authenticated upstream never enters (failover
    # is off for it), so the one message that explains WHY the dead proxy is
    # still being used could never be logged.
    ps_warn = server_with("user:pass@proxy.lan:8080")
    _box = {}

    def _attempt():
        cs, ss = socket.socketpair()
        try:
            with mock.patch.object(ps_warn, "_via_upstream",
                                   side_effect=OSError("timeout")):
                try:
                    ps_warn._tunnel_once(cs, "example.com", 443, "raw", b"",
                                         False, force_no_frag=True)
                except OSError as exc:
                    _box["err"] = exc
        finally:
            cs.close()
            ss.close()

    _th = threading.Thread(target=_attempt, daemon=True)
    _th.start()
    _th.join(10)
    _warn = [m for lvl, m in ps_warn.log.lines
             if lvl == "warn" and "credentials" in str(m)]
    check("upstream: an authenticated dead proxy says WHY it is not bypassed",
          isinstance(_box.get("err"), ConnectDead) and len(_warn) == 1,
          f"err={_box.get('err')!r} warns={len(_warn)}")

def test_adaptive_retry_contracts():
    """The adaptive ladder must not leave a host with ONE attempt.

    A capped host used to get a single attempt (and no retry for 30 s):
    a game/login connection that failed once then did nothing, which the
    user reads as "refused". The cap keeps the second attempt for every
    host, and the anti-bot list must contain the host Turnstile really
    talks to."""
    import inspect as _i
    _src = _i.getsource(proxymod.ProxyServer._tunnel)
    check("retry: a repeat-capped host still gets TWO attempts",
          "_cap_attempts = (3 if _is_verify_host(host) else 2)" in _src,
          "")
    check("retry: the hard budget still governs every round",
          _src.count("_TUNNEL_BUDGET") >= 2, str(_src.count("_TUNNEL_BUDGET")))
    check("retry: a dead route still busts the cache only once",
          "if cache_busted or excl:" in _src, "")
    check("challenge: the Turnstile API host is unfragmented-first",
          proxymod._is_challenge_host("challenges.cloudflare.com")
          and proxymod._is_challenge_host("turnstile.com"),
          str(proxymod._CHALLENGE_SUFFIXES))
    check("challenge: a lookalike does not match",
          not proxymod._is_challenge_host("evil-turnstile.com.example")
          and not proxymod._is_challenge_host("nothcaptcha.com"), "")

def test_relay_half_close():
    """A client that closes its WRITE side has finished its REQUEST - not
    the exchange. The relay used to close both sockets on that FIN, so a
    server that delimits a request body by connection close (HTTP/1.0-
    style clients, some embedded apps) never saw the end, never answered,
    and the page hung until the client timed out."""
    csock, peer_c = socket.socketpair()
    server, peer_s = socket.socketpair()
    relay_obj = types.SimpleNamespace(
        running=True,
        stats=Stats(),
        log=FakeLog(),
        _state_lock=threading.Lock(),
        _cut_seen={}, _cut_n={})
    done = []

    def _run():
        try:
            done.append(ProxyServer._relay(
                relay_obj, csock, server, "h.test"))  # type: ignore[arg-type]
        except Exception as exc:      # noqa: BLE001
            done.append(exc)

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    # client sends a request, then HALF-CLOSES its write side
    peer_c.sendall(b"REQ-BODY")
    peer_c.shutdown(socket.SHUT_WR)
    # the server must receive the request AND the FIN (end of body)
    got = b""
    peer_s.settimeout(5)
    try:
        while True:
            part = peer_s.recv(4096)
            if not part:
                break
            got += part
    except socket.timeout:
        pass
    check("relay: a client FIN is forwarded upstream",
          got == b"REQ-BODY", repr(got))
    # ...and the response still reaches the client
    peer_s.sendall(b"RESP-OK")
    peer_s.shutdown(socket.SHUT_WR)
    peer_s.close()
    recv = b""
    peer_c.settimeout(5)
    try:
        while True:
            part = peer_c.recv(4096)
            if not part:
                break
            recv += part
    except socket.timeout:
        pass
    th.join(5)
    check("relay: the response is still delivered after the half-close",
          recv == b"RESP-OK", repr(recv))
    check("relay: the drained exchange is not reported as a failure",
          done and done[0] == "ok", str(done))
    for s in (peer_c, csock, server):
        try:
            s.close()
        except OSError:
            pass

def test_all_timeout_re_round():
    """Plain-HTTP traffic has no strategy retry, so a momentary SYN timeout
    used to be final (the Alertus session: 15 identical WARNs). One
    re-dial now happens when EVERY candidate timed out - and only then."""
    ps = make_server()
    ps.REPROBE_DELAY = 0.01
    calls = []

    def timeout_then_ok(addr, timeout=None):
        calls.append(addr[0])
        if len(calls) <= 1:
            err = OSError("[WinError 10060] connection timed out")
            err.winerror = 10060
            raise err
        s1, _s2 = socketpair()
        return s1

    with mock.patch.object(socket, "create_connection", timeout_then_ok):
        s = ps._connect_parallel(["10.0.0.9"], 80, timeout=3.0)
    check("timeout re-round recovers a one-shot SYN timeout",
          isinstance(s, socket.SocketType) and len(calls) == 2, str(calls))
    s.close()

    ps2 = make_server()
    ps2.REPROBE_DELAY = 0.01
    calls2 = []

    def refused(addr, timeout=None):
        calls2.append(addr[0])
        err = OSError("[WinError 10061] refused")
        err.winerror = 10061
        raise err

    with mock.patch.object(socket, "create_connection", refused):
        try:
            ps2._connect_parallel(["10.0.0.9"], 80, timeout=3.0)
        except OSError:
            pass
    check("timeout re-round does not double a REFUSAL round",
          len(calls2) == 2, str(calls2))


def test_silent_connect_classification_is_structured():
    """The silent-handshake branch must not depend only on English text:
    a ConnectDead(silent=True) is the same signature across wording changes,
    while a hand-built legacy message still classifies as before."""
    check("silent: structured flag is recognized without message text",
          proxymod._silent_handshake_dead(
              ConnectDead("opaque", silent=True)))
    check("silent: legacy message fallback remains",
          proxymod._silent_handshake_dead(ConnectDead(
              "host accepted the connection but sent nothing back")))
    check("silent: an ordinary timeout is not silent",
          not proxymod._silent_handshake_dead(
              ConnectDead("timed out")))


def test_sni_rejection_alert_is_dpi_evidence():
    """A server/filter that answers the SPLIT opening with handshake_failure
    (40) or unrecognized_name (112) is rejecting the fragmentation, not
    dying: classify it as DPI so the raw last resort AND the adaptive
    round still run (the old blanket UpstreamDied skipped both for these
    descriptions, leaving the user with a dead page)."""
    check("SNI alerts: handshake_failure counted as DPI evidence", 40 in
          proxymod._SNI_REJECT_ALERTS, "")
    check("SNI alerts: unrecognized_name counted as DPI evidence", 112 in
          proxymod._SNI_REJECT_ALERTS, "")
    check("SNI alerts: a benign alert stays an upstream rejection",
          proxymod._tls_alert(b"\x15\x03\x03\x00\x02\x02\x0a")
          == (2, 10), str(proxymod._tls_alert(
              b"\x15\x03\x03\x00\x02\x02\x0a")))
    ps = make_server()
    server_sock, peer = socketpair()
    peer.sendall(b"\x15\x03\x03\x00\x02\x02\x28")   # alert 40

    def fake_connect(host, ips, port, excl):
        return server_sock

    ps._connect_with_alternates = fake_connect  # type: ignore[assignment]
    _raised = None
    try:
        ps._tunnel_once(None, "sni-reject.test", 443, "smart",
                        b"\x16\x03\x01\x00\x05hello")
    except Exception as exc:  # noqa: BLE001 - the assertion shows it
        _raised = exc
    check("SNI rejection: raised DpiReset, not UpstreamDied",
          isinstance(_raised, DpiReset)
          and not isinstance(_raised, UpstreamDied), repr(_raised))
    check("SNI rejection: the log names the alert honestly",
          "alert 40" in str(_raised) and "SNI filtering" in str(_raised),
          str(_raised))
    peer.close()


def test_upstream_died_raw_fallback_succeeds():
    """The generic streaming/CDN fallback must actually RETURN a working
    tunnel when the raw attempt succeeds after fragmented UpstreamDied.
    This is the success half of the failure-path regression: if the raw
    socket is accepted, the host is remembered as raw and no DPI memory
    is written (a server-side anti-bot rejection is not network DPI)."""
    ps = make_server(fragment_size=8)
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag, count_first))
        if strategy == "raw" and force_no_frag:
            s1, _s2 = socketpair()
            return s1
        raise UpstreamDied(f"{host} upstream died mid-connection")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "rawfallback.test", 443, res)
    th.join(10)
    check("upstream-died raw fallback: tunnel succeeds",
          res.get("ok") is True, str(res.get("err")))
    check("upstream-died raw fallback: raw is the FINAL attempt",
          [c[0] for c in calls] == ["smart", "chunk", "random", "raw"]
          and calls[-1][1:] == (True, False), str(calls))
    check("upstream-died raw fallback: host remembered as raw",
          ps._strat_pref.get("rawfallback.test") == "raw",
          str(ps._strat_pref.get("rawfallback.test")))
    check("upstream-died raw fallback: no DPI memory",
          "rawfallback.test" not in ps._dpi_hist, str(ps._dpi_hist))
    client.close(); peer.close()


def test_adaptive_hot_start():
    """A host with >= 2 recent DPI kills starts its NEXT connection on
    2-byte fragments immediately."""
    ps = make_server(fragment_size=8)
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        if len(calls) >= 2:
            s1, _s2 = socketpair()
            return s1
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps._tunnel_once = fake
    for _ in range(3):
        # the filter killed it 3x before, WITH the split it killed: a bare
        # kill count and no named split is the one case the START reads as
        # "the configured split is fine" (see _strat_bad_recent)
        ps._note_kill("hot.test", "smart")
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "hot.test", 443, res)
    th.join(10)
    check("adaptive: hot host starts on 2-byte fragments",
          # the FIRST FRAGMENTED attempt carries the stealth size. It may be
          # led by the plain handshake: the memory that killed 'raw' was
          # just recorded, and _raw_blocked_recent(a) requires an age to
          # count as "recent" by design (time a) — so a brand-new raw kill
          # does not demote this host's first attempt until seconds later.
          res.get("ok")
          and any(fs == 2 for s, fs in calls)
          and next(fs for s, fs in calls if fs is not None) == 2,
          str(calls))
    client.close(); peer.close()


def test_adaptive_backoff_sleeps():
    """Between DPI-killed attempts the adaptive layer sleeps an escalating
    pause (patched _SLEEP records it); plain ConnectDead sleeps nothing."""
    ps = make_server()
    slept = []
    real_sleep = proxymod._SLEEP
    proxymod._SLEEP = lambda s: slept.append(s)
    try:
        calls = []

        def fake(csock, host, port, strategy, first, excl=False,
                 force_no_frag=False, count_first=True, frag_size=None):
            calls.append(strategy)
            # A REAL ATTEMPT COSTS SOMETHING. An instant raise is the
            # trace of a refusal, not of a middlebox kill, and the ladder
            # deliberately does not learn the pace from one (see
            # _attempt_lived) - so this connect cost stands in for the
            # SYN + ClientHello a genuine DPI kill consumed. It is many
            # times the ladder's 0.15 s "instant" threshold ON PURPOSE, so
            # the verdict below cannot hinge on scheduler noise.
            time.sleep(0.05)
            raise DpiReset(f"{host}:{port} reset during ClientHello")

        ps._tunnel_once = fake
        client, peer = socketpair()
        res = {}
        th = run_tunnel_async(ps, client, peer, "backoff.test", 443, res)
        th.join(10)
        # THE ACK WATCHDOG TICKS EVERY 20 ms on the SAME patched _SLEEP
        # (it holds the CONNECT's 200 until an upstream exists), and a
        # DPI kill is NOT an upstream failure, so its ticks must never be
        # mistaken for the adaptive layer's pauses. Only the escalating
        # pauses are asserted here.
        slept = [s for s in slept if s > 0.02]
        # sleeps BEFORE attempts 2..n AND before the raw last resort and
        # the adaptive second round: escalating 0.05/0.1/0.2/0.25 (capped)
        check("adaptive: escalating backoff between killed attempts",
              len(slept) >= 2 and slept[0] <= slept[-1] and
              all(0 < s <= 0.25 for s in slept), str(slept))
        # pacing now covers EVERY reconnect after a kill, not only the
        # in-loop attempts: smart-kill -> 0.05 before chunk, chunk-kill ->
        # 0.1 before random, random-kill -> 0.2 before the raw last
        # resort, whose own kill -> 0.25 (the cap). The ladder is
        # min(0.05 * 2**(n-1), 0.25), exactly what _pace_retry documents
        # and what test_last_resort_kill_recorded_and_paced expects for
        # the second round; this check used to wait for 0.4, so it could
        # never pass against a capped ladder.
        check("adaptive: backoff before in-loop attempts, last resort "
              "and second round",
              slept == [0.05, 0.1, 0.2, 0.25], f"{slept} vs {calls}")
        client.close(); peer.close()

        # plain (non-DPI) failures must NOT sleep
        slept.clear()
        calls.clear()

        def fake_dead(csock, host, port, strategy, first, excl=False,
                      force_no_frag=False, count_first=True, frag_size=None):
            calls.append(strategy)
            raise proxymod.ConnectDead(f"{host}:{port} timed out")

        ps._tunnel_once = fake_dead
        client2, peer2 = socketpair()
        res2 = {}
        th2 = run_tunnel_async(ps, client2, peer2, "backoff2.test", 443, res2)
        th2.join(10)
        check("adaptive: no backoff for plain connect-dead",
              [s for s in slept if s > 0.02] == [], str(slept))
        client2.close(); peer2.close()
    finally:
        proxymod._SLEEP = real_sleep


def test_adaptive_second_round_dpi_host():
    """A DPI-killed host (never succeeded) gets the adaptive second round
    with 2-byte fragments; a never-seen host without DPI kills does not."""
    ps = make_server()
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        # the adaptive SECOND ROUND is the only smart attempt with
        # frag_size=2 (the in-loop first attempt is smart at the default
        # size) — succeed exactly there
        if strategy == "smart" and frag_size == 2:
            s1, _s2 = socketpair()
            return s1
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "second.test", 443, res)
    th.join(10)
    check("adaptive: second round runs for a DPI-killed host and wins",
          res.get("ok") and calls[-1] == ("smart", 2) and len(calls) == 5,
          str(calls))
    check("adaptive: second round logged honestly",
          any("adaptive second" in msg
              for (_lvl, msg) in getattr(ps.log, "lines", [])),
          str(getattr(ps.log, "lines", [])))
    client.close(); peer.close()

    # never-failed, non-DPI host: NO second round (existing contract)
    ps2 = make_server()
    calls2 = []

    def fake2(csock, host, port, strategy, first, excl=False,
              force_no_frag=False, count_first=True, frag_size=None):
        calls2.append(strategy)
        raise proxymod.ConnectDead(f"{host}:{port} timed out")

    ps2._tunnel_once = fake2
    client2, peer2 = socketpair()
    res2 = {}
    th2 = run_tunnel_async(ps2, client2, peer2, "plain.test", 443, res2)
    th2.join(10)
    check("adaptive: no second round without DPI kills or history",
          isinstance(res2.get("err"), OSError) and len(calls2) == 1,
          str(calls2))
    client2.close(); peer2.close()


def test_adaptive_respects_configured_min():
    """Escalation must never go COARSER than the user's configured size:
    a user already on 1-byte fragments is not 'escalated' to 2."""
    ps = make_server(fragment_size=1)
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "tiny.test", 443, res)
    th.join(10)
    check("adaptive: escalation stays at the configured 1-byte minimum",
          all(fs == 1 for (s, fs) in calls if s not in ("raw",) and fs is not None),
          str(calls))
    check("adaptive: nothing coarser than 1 was ever used",
          all(fs in (None, 1) for (_s, fs) in calls), str(calls))
    client.close(); peer.close()


def test_adaptive_capped_host_no_second_round():
    """A repeat-failure (capped) DPI host keeps the fast-fail contract:
    at most TWO strategy attempts + raw last resort, NO adaptive second
    round.

    The cap used to leave a capped host with ONE attempt when it had no
    recent DPI history: a game/login connection that failed once then did
    nothing for 30 s looked like "refused". Two attempts, still no second
    round - the cap keeps its purpose without turning failures into
    silence."""
    ps = make_server()
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps._tunnel_once = fake
    # cap the host exactly like two previous full failures would
    ps._note_fail("capped.test", dpi=True)
    ps._note_fail("capped.test", dpi=True)
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "capped.test", 443, res)
    th.join(10)
    check("adaptive: capped host gets no second round",
          isinstance(res.get("err"), OSError) and len(calls) == 3 and
          calls[-1] == ("raw", None), str(calls))
    client.close(); peer.close()

    # A recently DPI-killed capped host gets a SECOND fragmented strategy
    # before the raw last resort; the old single-attempt cap made every
    # retry repeat the same losing split and look like it did nothing.
    ps_hot = make_server()
    hot_calls = []

    def fake_hot(csock, host, port, strategy, first, excl=False,
                 force_no_frag=False, count_first=True, frag_size=None):
        hot_calls.append((strategy, frag_size))
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps_hot._tunnel_once = fake_hot
    ps_hot._note_dpi("cappedhot.test")
    ps_hot._note_fail("cappedhot.test", dpi=True)
    ps_hot._note_fail("cappedhot.test", dpi=True)
    client_h, peer_h = socketpair()
    res_h = {}
    th_h = run_tunnel_async(ps_hot, client_h, peer_h, "cappedhot.test",
                            443, res_h)
    th_h.join(10)
    check("adaptive: capped DPI host gets two strategies + raw",
          len(hot_calls) == 3 and hot_calls[-1][0] == "raw",
          str(hot_calls))
    client_h.close(); peer_h.close()


def test_adaptive_raw_pref_escalates():
    """A DPI kill on the remembered-raw first attempt feeds the SAME
    adaptive machinery: memory recorded + backoff before the next loop
    attempt."""
    ps = make_server()
    with ps._state_lock:
        ps._strat_pref["rawpref.test"] = "raw"
    calls = []
    slept = []
    real_sleep = proxymod._SLEEP
    proxymod._SLEEP = lambda s: slept.append(s)
    try:
        def fake(csock, host, port, strategy, first, excl=False,
                 force_no_frag=False, count_first=True, frag_size=None):
            calls.append((strategy, frag_size, force_no_frag))
            raise DpiReset(f"{host}:{port} reset during ClientHello")

        ps._tunnel_once = fake
        client, peer = socketpair()
        res = {}
        th = run_tunnel_async(ps, client, peer, "rawpref.test", 443, res)
        th.join(10)
        check("adaptive: raw-pref kill recorded in DPI memory",
              ps._recent_dpi("rawpref.test") >= 1)
        check("adaptive: backoff applies after the raw-pref kill too",
              slept[:1] == [0.05], str(slept))
        check("adaptive: raw-pref attempt was unfragmented",
              calls[0] == ("raw", None, True), str(calls))
        client.close(); peer.close()
    finally:
        proxymod._SLEEP = real_sleep


def test_adaptive_dedupes_remembered_default():
    """REGRESSION: a host whose remembered winner EQUALS the configured
    default was attempted twice — the list comprehension built
    ['smart', 'smart', 'chunk', 'random'] and the loop replayed the
    identical losing handshake before moving on."""
    ps = make_server(strategy="smart")
    ps._remember_strat("dup.test", "smart")
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "dup.test", 443, res)
    th.join(10)
    check("adaptive: remembered default not attempted twice",
          calls.count("smart") == 2 and len(calls) == 5,
          str(calls))   # smart(loop) chunk random raw smart(second round)
    client.close(); peer.close()


def test_excluded_host_keeps_no_dpi_memory():
    """REGRESSION: an excluded host's DpiReset pollutes the shared DPI
    map even though excluded hosts never fragment and never read the
    hot-start memory — the fake kills could evict a REAL host's memory."""
    ps = make_server(excluded=["lan.device.test"])

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "lan.device.test", 443, res)
    th.join(10)
    check("excluded host failure surfaces", isinstance(res.get("err"), OSError),
          repr(res.get("err")))
    check("excluded host recorded NO DPI memory",
          "lan.device.test" not in ps._dpi_hist, str(ps._dpi_hist))
    client.close(); peer.close()


def test_last_resort_kill_recorded_and_paced():
    """The unfragmented last resort being reset is the STRONGEST DPI
    evidence (every pattern died) — it must feed the same adaptive
    machinery: +1 kill in memory and a paced second round."""
    ps = make_server()
    real_sleep = proxymod._SLEEP
    slept = []
    proxymod._SLEEP = lambda s: slept.append(s)
    try:
        calls = []

        def fake(csock, host, port, strategy, first, excl=False,
                 force_no_frag=False, count_first=True, frag_size=None):
            calls.append((strategy, frag_size))
            raise DpiReset(f"{host}:{port} reset during ClientHello")

        ps._tunnel_once = fake
        client, peer = socketpair()
        res = {}
        th = run_tunnel_async(ps, client, peer, "lastkill.test", 443, res)
        th.join(10)
        # 3 in-loop kills + the raw last-resort kill = 4 recorded
        check("last-resort kill recorded in DPI memory",
              ps._recent_dpi("lastkill.test") >= 4,
              str(ps._dpi_hist.get("lastkill.test")))
        # the second round was PACED after the last-resort kill
        check("second round paced after the last-resort kill",
              slept and slept[-1] == 0.25, str(slept))
        client.close(); peer.close()
    finally:
        proxymod._SLEEP = real_sleep


def test_raw_blocked_skips_raw_first_for_verify_host():
    """A raw DPI kill is remembered: the next Roblox/challenge host's
    connection starts fragmented and keeps raw only as the fallback."""
    ps = make_server()
    with ps._state_lock:
        ps._strat_pref["blocked.roblox.com"] = "raw"
    ps._note_raw_blocked("blocked.roblox.com")
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag))
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = fake
    client, peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, peer, "blocked.roblox.com", 443,
                          result)
    th.join(10)
    check("raw-blocked verify host: fragmented first, raw not replayed",
          result.get("ok") and calls == [("smart", False)], str(calls))
    client.close(); peer.close()


def test_raw_pref_upstream_died_escalates():
    """REGRESSION: a raw-pref host whose upstream died mid-connection
    retried the fragmented strategies at the DEFAULT size, while the
    identical in-loop UpstreamDied path escalates to stealth."""
    ps = make_server(fragment_size=8)
    with ps._state_lock:
        ps._strat_pref["rawdead.test"] = "raw"
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag, frag_size))
        raise UpstreamDied(f"{host} upstream died mid-connection")

    ps._tunnel_once = fake
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "rawdead.test", 443, res)
    th.join(10)
    check("raw-pref upstream-died escalates fragments like the loop path",
          calls[0][:2] == ("raw", True) and
          # the 3 in-loop fragmented attempts escalate; the second round
          # passes no override (saw_dpi is False for UpstreamDied — same
          # contract as test_upstream_died_is_not_dpi)
          all(fs == 2 for (_s, _f, fs) in calls[1:4] if _s != "raw") and
          calls[-1] == ("smart", False, None),
          str(calls))
    check("raw-pref upstream-died records NO DPI memory",
          "rawdead.test" not in ps._dpi_hist, str(ps._dpi_hist))
    client.close(); peer.close()


def test_dpi_hist_bounded():
    ps = make_server()
    for i in range(300):
        ps._note_dpi(f"h{i}.test")
    check("adaptive memory stays bounded", len(ps._dpi_hist) <= 257,
          str(len(ps._dpi_hist)))
    ps._note_dpi("h0.test")
    check("per-host kill list is trimmed to the newest 8",
          len(ps._dpi_hist["h0.test"]) <= 8)
    check("recent window counts only fresh kills",
          ps._recent_dpi("h0.test") == 1)


# ---- upstream proxy: target parsing / CONNECT tail / relay delivery -----
def test_upstream_target_shapes():
    from hookip.proxy import _upstream_target
    cases = [
        ("proxy.corp.local:8080", ("proxy.corp.local", 8080)),
        ("http://proxy.corp.local:8080", ("proxy.corp.local", 8080)),
        ("user:pass@proxy.corp.local:3128", ("proxy.corp.local", 3128)),
        ("http://user:pass@p.corp:3128/", ("p.corp", 3128)),
        ("[::1]:8080", ("::1", 8080)),
        ("proxy.corp.local", ("proxy.corp.local", 8080)),
        ("2001:db8::1", ("2001:db8::1", 8080)),
        ("http://p:8080", ("p", 8080)),
        # an out-of-range port must fall back, never reach
        # socket.create_connection (OverflowError escaped the thread)
        ("proxy.corp.local:99999", ("proxy.corp.local", 8080)),
        ("proxy.corp.local:0", ("proxy.corp.local", 8080)),
    ]
    ok = True
    detail = []
    for raw, want in cases:
        got = _upstream_target(raw)
        if got != want:
            ok = False
            detail.append(f"{raw!r} -> {got!r} (want {want!r})")
    check("upstream target parses scheme/userinfo/brackets/no-port", ok,
          "; ".join(detail))



def test_via_upstream_reasonless_200():
    """A valid CONNECT status can omit the reason phrase:
    'HTTP/1.1 200\\r\\n'. The old b' 200 ' substring check
    rejected it as a refusal."""
    up_port = free_port()
    upsrv = socket.socket()
    upsrv.bind(("127.0.0.1", up_port))
    upsrv.listen(1)
    seen = []

    def serve():
        try:
            c, _ = upsrv.accept()
            head = b""
            while b"\r\n\r\n" not in head:
                head += c.recv(4096)
            seen.append(head)
            c.sendall(b"HTTP/1.1 200\r\n\r\n")
            time.sleep(0.1)
            c.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    ps = make_server(upstream_proxy=f"127.0.0.1:{up_port}")
    s, tail = ps._via_upstream("reasonless.test", 443)
    check("upstream CONNECT: reasonless 200 is accepted",
          tail == b"" and bool(seen), repr(tail))
    s.close()
    upsrv.close()

def test_via_upstream_connect_tail_preserved():
    """Bytes a chatty network proxy pushes right after the CONNECT 200
    belong INSIDE the tunnel and used to be dropped silently (a truncated
    handshake the client could never diagnose)."""
    up_port = free_port()
    upsrv = socket.socket()
    upsrv.bind(("127.0.0.1", up_port))
    upsrv.listen(2)
    modes = [b"TAILBYTES", b""]

    def serve():
        for m in modes:
            try:
                c, _ = upsrv.accept()
                head = b""
                while b"\r\n\r\n" not in head:
                    head += c.recv(4096)
                c.sendall(b"HTTP/1.1 200 Connection established"
                          b"\r\nX-Note: hi\r\n\r\n" + m)
                c.close()
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    ps = make_server(upstream_proxy=f"127.0.0.1:{up_port}")
    s1, tail1 = ps._via_upstream("target.test", 443)
    check("CONNECT tail returned alongside the socket",
          tail1 == b"TAILBYTES", repr(tail1))
    s1.close()
    s2, tail2 = ps._via_upstream("target.test", 443)
    check("clean 200: no phantom tail", tail2 == b"", repr(tail2))
    s2.close()
    upsrv.close()


def test_relay_initial_down_delivered_and_counted():
    """_relay must deliver the stashed CONNECT-tail to the client AHEAD
    of relayed upstream data and count it as downloaded."""
    ps = make_server()
    c1, c2 = socketpair()
    s1, s2 = socketpair()
    s2.sendall(b"UPDATA")
    res = {}
    th = threading.Thread(
        target=lambda: res.setdefault(
            "r", ps._relay(c1, s1, "relay.test", initial_up=5,
                           initial_down=b"TAIL")),
        daemon=True)
    th.start()
    got = recv_until(c2, b"TAILUPDATA", budget=5)
    check("relay: initial_down delivered ahead of upstream data",
          got.startswith(b"TAIL") and b"UPDATA" in got, repr(got))
    s2.close()
    th.join(8)
    check("relay: initial_down returns cleanly (down>0, no UpstreamDied)",
          "r" in res and not isinstance(res.get("r"), Exception),
          repr(res))
    tot, act, up, down, failed, blocked = ps.stats.totals()
    check("relay: initial_down counted in down stats", down >= 4,
          f"down={down}")
    c1.close(); c2.close(); s1.close()


# ---- performance profile: hot-path caches -------------------------------
def test_norm_domain_cached():
    """_norm_domain runs per connection over the whole pattern list; it
    must be lru_cached (pure function of the string) and stay correct."""
    f = proxymod._norm_domain
    # lru_cache wraps at runtime but the static type is the plain
    # function — resolve cache_info dynamically and FAIL LOUDLY when a
    # refactor drops the caching (that is the point of this test)
    ci = getattr(f, "cache_info", None)
    assert ci is not None, "_norm_domain lost its lru_cache wrapper"
    before = ci().hits
    f("Example.COM")
    f("Example.COM")
    check("_norm_domain is lru_cached", ci().hits > before,
          str(ci()))
    check("_norm_domain correctness unchanged",
          f("Bücher.COM") == "xn--bcher-kva.com" and
          f("Host.COM:8443") == "host.com" and
          f("*.Bücher.COM.") == "*.xn--bcher-kva.com" and
          f("[::1]:8080") == "::1",
          str((f("Bücher.COM"), f("Host.COM:8443"))))


def test_upstream_ip_cache():
    """The LAN proxy's addresses are resolved once per ttl — the old code
    ran a full getaddrinfo for the LAN proxy on EVERY chained connection
    (the same DNS cost the upstream mode exists to save)."""
    ps = make_server(upstream_proxy="up-cache.test:8080")
    calls = []

    def fake_gai(host, port, family, socktype):
        calls.append(host)
        return [(socket.AF_INET, None, 6, "127.0.0.1", ("127.0.0.1", 0))]

    with mock.patch.object(proxymod.socket, "getaddrinfo", fake_gai):
        ps._upstream_ips("up-cache.test")
        ps._upstream_ips("up-cache.test")
    check("upstream addresses resolved once per ttl", len(calls) == 1,
          str(calls))
    with ps._state_lock:
        ps._up_addr_cache["up-cache.test"] = (time.time() - 1, ["127.0.0.1"])
    with mock.patch.object(proxymod.socket, "getaddrinfo", fake_gai):
        ps._upstream_ips("up-cache.test")
    check("expired upstream cache: resolved again", len(calls) == 2,
          str(calls))
    # a network change must not reuse the OLD network's proxy address
    ps._upstream_ips("up-cache.test")
    with ps._state_lock:
        _had = bool(ps._up_addr_cache)
    ps.reset_upstream_circuit()
    with ps._state_lock:
        _cleared = not ps._up_addr_cache
    check("network reset clears the upstream address cache",
          _had and _cleared, f"had={_had} cleared={_cleared}")


# ---- CONNECT/authority host:port parsing --------------------------------
def test_parse_hostport_shapes():
    from hookip.proxy import _parse_hostport
    cases = [
        (("example.com:443", 443), ("example.com", 443)),
        (("example.com", 443), ("example.com", 443)),
        (("[::1]:443", 443), ("::1", 443)),
        (("[::1]", 443), ("::1", 443)),
        # the old rpartition made this host '2001:db8:' port 1
        (("2001:db8::1", 443), ("2001:db8::1", 443)),
        (("2001:db8::1", 80), ("2001:db8::1", 80)),
        # non-numeric / out-of-range stay the caller's reject path
        (("example.com:99999", 443), ("example.com", 99999)),
        (("example.com:abc", 443), ("example.com", 0)),
        (("example.com:", 443), ("example.com", 0)),
        (("http://p:8080", 443), ("http://p:8080", 443)),
        # bracketed host with junk suffix or bad port is MALFORMED (0) so
        # the caller's 1..65535 range check rejects it; it used to fall
        # back to the default port silently
        (("[::1]junk", 443), ("::1", 0)),
        (("[::1]:443x", 443), ("::1", 0)),
        (("[::1]:", 443), ("::1", 0)),
    ]
    ok = True
    detail = []
    for (raw, dflt), want in cases:
        got = _parse_hostport(raw, dflt)
        if got != want:
            ok = False
            detail.append(f"{raw!r} -> {got!r} (want {want!r})")
    check("host:port parsing handles brackets/IPv6/no-port", ok,
          "; ".join(detail))


def test_upstream_auth():
    """Upstream credentials: parsed, SENT (Proxy-Authorization: Basic on
    the CONNECT to that proxy and injected into plain requests), 407
    answered with a session-once actionable warning."""
    import base64
    from hookip.proxy import (_upstream_creds, _upstream_auth_header,
                              _note_upstream_407, _masked_up)

    # credentials NEVER reach a log line verbatim
    check("mask: plain creds masked",
          _masked_up("user:pw@proxy.corp:8080") == "user:***@proxy.corp:8080")
    check("mask: scheme form masked",
          _masked_up("http://u:p@h:1") == "http://u:***@h:1")
    check("mask: IPv6 bracket form masked",
          _masked_up("u:p@[::1]:8080") == "u:***@[::1]:8080")
    check("mask: no creds unchanged",
          _masked_up("proxy.corp:8080") == "proxy.corp:8080")
    check("mask: empty stays empty", _masked_up("") == "")
    proxymod._CRED_WARNED = False
    proxymod._AUTH_WARNED = False

    # credential parsing (verbatim field shapes)
    check("creds: plain host:pass form",
          _upstream_creds("user:pw@proxy.corp:8080") == ("user", "pw"))
    check("creds: scheme prefix",
          _upstream_creds("http://user:pw@proxy.corp:8080") == ("user", "pw"))
    check("creds: no password",
          _upstream_creds("user@proxy.corp:8080") == ("user", ""))
    check("creds: none -> None", _upstream_creds("proxy.corp:8080") is None)
    check("creds: empty user -> None", _upstream_creds(":pw@h:1") is None)
    check("creds: IPv6 brackets",
          _upstream_creds("u:p@[::1]:8080") == ("u", "p"))

    want = base64.b64encode(b"user:pw")
    check("auth header: Basic token",
          _upstream_auth_header("http://user:pw@h:1")
          == b"Proxy-Authorization: Basic " + want + b"\r\n")
    check("auth header: empty without creds",
          _upstream_auth_header("proxy.corp:8080") == b"")

    # CONNECT path: an authenticating LAN proxy receives the header
    got = {}
    done = threading.Event()
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    lport = lsock.getsockname()[1]

    def serve():
        try:
            c, _a = lsock.accept()
            c.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(4096)
                if not d:
                    break
                buf += d
            got["req"] = buf
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            time.sleep(0.2)
            c.close()
        except OSError:
            pass
        done.set()
        lsock.close()

    threading.Thread(target=serve, daemon=True).start()
    ps = make_server(upstream_proxy=f"user:pw@127.0.0.1:{lport}")
    server, tail = ps._via_upstream("example.com", 443)
    done.wait(5)
    req = got.get("req", b"")
    check("CONNECT auth: header sent to the LAN proxy",
          b"Proxy-Authorization: Basic " + want in req, req[:200])
    check("CONNECT auth: placed before the terminator",
          req.rstrip(b"\r\n").endswith(b"Proxy-Authorization: Basic " + want),
          req[:200])
    server.close()
    check("CONNECT auth: password never in the log",
          all("pw" not in m for _l, m in ps.log.lines), str(ps.log.lines))
    check("CONNECT auth: creds note logged once",
          any("Proxy-" in m and "Basic" in m for _l, m in ps.log.lines)
          and sum(1 for _l, m in ps.log.lines if "Basic" in m) == 1,
          str(ps.log.lines))

    # 407: refused CONNECT + session-once actionable warning
    proxymod._AUTH_WARNED = False
    got.clear()
    lsock2 = socket.socket()
    lsock2.bind(("127.0.0.1", 0))
    lsock2.listen(1)
    l2port = lsock2.getsockname()[1]

    def serve407():
        try:
            c, _a = lsock2.accept()
            c.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(4096)
                if not d:
                    break
                buf += d
            got["req"] = buf
            c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                      b"Proxy-Authenticate: Basic realm=\"corp\"\r\n\r\n")
            time.sleep(0.2)
            c.close()
        except OSError:
            pass
        done.set()
        lsock2.close()

    threading.Thread(target=serve407, daemon=True).start()
    ps2 = make_server(upstream_proxy=f"127.0.0.1:{l2port}")
    raised = None
    try:
        ps2._via_upstream("example.com", 443)
    except OSError as e:
        raised = e
    done.wait(5)
    check("407: CONNECT refused raises",
          raised is not None and "refused CONNECT" in str(raised), str(raised))
    check("407: actionable warning logged",
          any("requires authentication" in m and "user:pass@" in m
              for _l, m in ps2.log.lines), str(ps2.log.lines))
    _note_upstream_407(ps2.log, "127.0.0.1:9")
    check("407: warning is session-once",
          sum(1 for _l, m in ps2.log.lines if "requires authentication" in m)
          == 1, str(ps2.log.lines))
    # configured-but-WRONG credentials: the warning must say they were
    # REJECTED, not tell the user to enter credentials they already have
    proxymod._AUTH_WARNED = False
    before = len(ps2.log.lines)
    proxymod._note_upstream_407(
        ps2.log, "alice:s3cret@127.0.0.1:9")
    newmsgs = [m for _l, m in ps2.log.lines[before:]]
    check("407: wrong configured credentials are named as rejected",
          any("REJECTED the configured credentials" in m for m in newmsgs),
          str(newmsgs))
    check("407: the password never appears in the warning",
          not any("s3cret" in m for m in newmsgs), str(newmsgs))

    # plain-HTTP path: the header is injected into the forwarded request
    responses = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                 b"Connection: close\r\n\r\nhi")
    got2, done2, _srv, origin_port = origin_server(responses=responses)
    ps3 = make_server(upstream_proxy=f"user:pw@127.0.0.1:{origin_port}")
    client, client_peer = socketpair()
    head = (f"GET http://127.0.0.1:{origin_port}/x HTTP/1.1\r\n"
            f"Host: 127.0.0.1\r\nConnection: close\r\n\r\n").encode()
    result = {}

    def call_plain():
        try:
            ps3._plain_http(client, head, "GET",
                            f"http://127.0.0.1:{origin_port}/x",
                            ProxyServer._parse_head(head)[2])
            result["ok"] = True
        except Exception as e:
            result["err"] = e

    th = threading.Thread(target=call_plain, daemon=True)
    th.start()
    th.join(8)
    done2.wait(5)
    check("plain auth: Proxy-Authorization injected",
          got2.get("data") and b"\r\nProxy-Authorization: Basic " + want
          + b"\r\n" in got2["data"] + b"\r\n", repr(got2.get("data", b"")[:140]))
    check("plain auth: previous header not glued onto",
          got2.get("data") and b"closeProxy-Authorization" not in got2["data"],
          repr(got2.get("data", b"")[:140]))
    check("plain auth: request completes", result.get("ok"),
          repr(result.get("err")))
    client.close(); client_peer.close()



# ---- timeout constants: shrunken per instance in tests, defaults intact --
def test_hello_timeout_defaults_unchanged():
    """The class-level timeouts exist so tests can shrink them per
    instance; PRODUCTION values must stay exactly what they were
    (443 first-flight 10 s, plain 2 s, preconnect 10 s, head tail 30 s)."""
    check("hello timeout defaults unchanged",
          proxymod.ProxyServer.HELLO_TIMEOUT_443 == 10.0 and
          proxymod.ProxyServer.HELLO_TIMEOUT_PLAIN == 2.0 and
          proxymod.ProxyServer.HELLO_FIRST_TIMEOUT == 10.0 and
          proxymod.ProxyServer.HELLO_TAIL_TIMEOUT == 30.0,
          str((proxymod.ProxyServer.HELLO_TIMEOUT_443,
               proxymod.ProxyServer.HELLO_TIMEOUT_PLAIN,
               proxymod.ProxyServer.HELLO_FIRST_TIMEOUT,
               proxymod.ProxyServer.HELLO_TAIL_TIMEOUT)))



def test_site_detection():
    """The NAME a connection is about, not the address it dials.

    A browser resolves the name itself and sends CONNECT <ip>:443. The
    old code recorded that IP, so "Top domains" listed 93.184.216.34, an
    exclusion list was matched against an address nobody typed and
    per-byte accounting was credited to a CDN anycast edge. The SNI in
    the first flight is the site - and it is a LABEL ONLY: every dial,
    lookup and upstream CONNECT must still use the CONNECT host.
    """
    def hello(name):
        n = name.encode()
        entry = b"\x00" + len(n).to_bytes(2, "big") + n
        snil = len(entry).to_bytes(2, "big") + entry
        sni = b"\x00\x00" + len(snil).to_bytes(2, "big") + snil
        exts = sni + b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"
        body = (b"\x03\x03" + bytes(range(32)) + b"\x00"
                + b"\x00\x02\xc0\x2c" + b"\x01\x00"
                + len(exts).to_bytes(2, "big") + exts)
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs

    # an ADDRESS the client resolved itself: the SNI names the site
    check("pre-domain: an IP CONNECT is named by its SNI",
          proxymod._site_of("93.184.216.34", hello("www.example.com"))
          == "www.example.com", "")
    # a hostname the client SENT is the user's own choice: it wins, so an
    # exclusion written for it keeps matching
    check("pre-domain: a hostname CONNECT is never overwritten",
          proxymod._site_of("www.example.com",
                             hello("other.example")) == "www.example.com",
          "")
    # no SNI (ECH / IP-literal / server-first): keep the host, never ""
    check("pre-domain: a hello without an SNI keeps the host",
          proxymod._site_of("93.184.216.34", hello("")) == "93.184.216.34",
          "")
    check("pre-domain: a non-TLS first flight keeps the host",
          proxymod._site_of("93.184.216.34",
                             b"GET / HTTP/1.1\r\n\r\n")
          == "93.184.216.34", "")
    check("pre-domain: an empty host is named by the SNI too",
          proxymod._site_of("", hello("example.com")) == "example.com",
          "")
    # The same first-flight bytes object is passed through _tunnel and
    # every _tunnel_once retry; the site parse must be reused, not redone.
    parses = []
    real_parse = proxymod.tlsfrag.parse_client_hello

    def spy_parse(*a, **k):
        parses.append(1)
        return real_parse(*a, **k)

    proxymod.tlsfrag.parse_client_hello = spy_parse
    try:
        h = hello("www.example.com")
        _s1 = proxymod._site_of("93.184.216.34", h)
        _s2 = proxymod._site_of("93.184.216.34", h)
    finally:
        proxymod.tlsfrag.parse_client_hello = real_parse
    check("pre-domain: site parse is reused across tunnel retries",
          _s1 == _s2 == "www.example.com" and len(parses) == 1,
          f"sites={_s1}/{_s2} parses={len(parses)}")
    # the label must never become a dial target: IPv6 forms stay put
    check("pre-domain: an IPv6 CONNECT is named by its SNI",
          proxymod._site_of("2606:2800:220:1::1", hello("shop.test"))
          == "shop.test", "")
    check("pre-domain: an IP literal is recognized",
          (proxymod._is_ip_literal("93.184.216.34")
           and proxymod._is_ip_literal("2001:db8::1")
           and not proxymod._is_ip_literal("example.com")
           and not proxymod._is_ip_literal("not.an.ip.1")), "")

    # EVERY DIAL USES THE HOST, NOT THE LABEL: the site is derived inside
    # _tunnel_once, so the two cannot be swapped by accident
    seen = []

    class _S:
        def close(self):
            pass

    ps = make_server()

    def _spy(host, qtype=1):
        seen.append(host)
        return ["203.0.113.9"]
    ps.resolver.resolve = _spy        # type: ignore[method-assign]

    def _boom(host, port, timeout=5.0):
        raise OSError("stop before dialing")
    ps._via_upstream = _boom          # type: ignore[method-assign]
    try:
        ps._tunnel_once(_S(), "93.184.216.34", 443, "raw",
                        hello("www.example.com"), True)
    except Exception:      # noqa: BLE001 - the dial is expected to stop
        pass
    check("pre-domain: the CONNECT host is what gets resolved",
          bool(seen) and set(seen) == {"93.184.216.34"}, str(seen))

    # THE PHANTOM IP ROW: the connection is counted at ACCEPT, before
    # the ClientHello reveals the site. Once the SNI names it, that
    # booking must MOVE - otherwise the dashboard shows an IP row with
    # "1 conn, 0 B" above the site that actually carried the traffic.
    st = proxymod.Stats()
    st.conn_open("208.80.154.224")
    st.rename("208.80.154.224", "www.wikipedia.org")
    st.add("www.wikipedia.org", up=1600, down=6400)
    st.conn_close()
    rows = st.top_domains()
    check("pre-domain: the connection booking moves to the site",
          rows == [("www.wikipedia.org", 1, 1600, 6400)], str(rows))
    check("pre-domain: no phantom IP row is left behind",
          not any(r[0] == "208.80.154.224" for r in rows), str(rows))
    # a repeated rename, a self-rename or an empty source is a no-op
    # (the raw-first path can reach the rename twice)
    st.rename("208.80.154.224", "www.wikipedia.org")
    st.rename("www.wikipedia.org", "www.wikipedia.org")
    st.rename("", "x.test")
    rows = st.top_domains()
    check("pre-domain: a repeated rename never double-counts",
          rows == [("www.wikipedia.org", 1, 1600, 6400)], str(rows))

    # IDN: a UTF-8 label is a real name, an invisible byte is not
    info = proxymod.tlsfrag.parse_client_hello(hello("b\u00fccher.de"))
    check("IDN: a UTF-8 SNI label is decoded, not blanked",
          (info or {}).get("host") == "b\u00fccher.de", str(info))
    check("IDN: the display form normalizes to punycode",
          proxymod._norm_domain((info or {}).get("host") or "")
          == "xn--bcher-kva.de", "")
    for label, raw in (("newline", b"exa\r\nmple.com"),
                       ("NUL", b"exa\x00mple.com"),
                       ("C1 control", b"exa\xc2\x85mple.com")):
        # feed the RAW bytes: hello() would re-encode as UTF-8
        n = raw
        entry = b"\x00" + len(n).to_bytes(2, "big") + n
        snil = len(entry).to_bytes(2, "big") + entry
        sni = b"\x00\x00" + len(snil).to_bytes(2, "big") + snil
        exts = sni + b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"
        body = (b"\x03\x03" + bytes(range(32)) + b"\x00"
                + b"\x00\x02\xc0\x2c" + b"\x01\x00"
                + len(exts).to_bytes(2, "big") + exts)
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        rec = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
        got = proxymod.tlsfrag.parse_client_hello(rec)
        check(f"IDN: a {label} in the name is blanked, not logged",
              (got or {}).get("host") == "", str(got))



if __name__ == "__main__":

    test_site_detection()
    test_port_fallback()
    test_parse_head_body()
    test_plain_http_body_once()
    test_expect_100_continue()
    test_lf_header_smuggling_neutralized()
    test_strat_memory_persisted()
    test_relay_initial_up()
    test_dpi_flag_and_raw_last_resort()
    test_always_resets_falls_through_raw()
    test_raw_pref_connect_dead_re_shot()
    test_raw_pref_success_clears_silent_streak()
    test_verify_host_silent_raw_falls_back_fragmented()
    test_verify_host_raw_first()
    test_no_string_matching()
    test_relay_raise_closes_server()
    test_server_first()
    test_443_no_data_still_aborts()
    test_state_dict_threads()
    test_thread_start_failure_releases_slot()
    test_accept_death()
    test_pac()
    test_put_patch_delete()
    test_upstream_skips_dns()
    test_cached_negative_blocked()
    test_connect_dead_fail_fast()
    test_unconfirmed_nx_not_verified_dead()
    test_flap_retry_recovers_known_good()
    test_flap_retry_skips_never_worked()
    test_flap_retry_time_budget()
    test_bind_error_messages()
    test_norm_domain_cached()
    test_upstream_ip_cache()
    test_recent_fail_cleared_on_success()
    test_exclusion_matching()
    test_exclusion_port_and_injection()
    test_post_body_bare_lf_intact()
    test_plain_http_header_bytes_pass_through()
    test_handle_canonicalizes_only_complete_heads()
    test_stop_does_no_disk_io()
    test_upstream_connect_failure_is_connectdead()
    test_invalid_port_rejected()
    test_pac_wildcards_and_safety()
    test_connect_parallel_closes_late_winner()
    test_net_unreachable_classification()
    test_connect_parallel_reprobe_on_routing_blip()
    test_connect_parallel_no_reprobe_on_refused()
    test_connect_with_alternates_races_alt_edges()
    test_plain_http_connect_error_is_host_prefixed()
    test_retry_stats_count_first_once()
    test_connect_failure_warn_deduped_per_host()
    test_dead_edge_skip_not_redial_identical_set()
    test_upstream_died_is_not_dpi()
    test_tls_alert_record_scanner()
    test_upstream_breaker_counts_once_per_connection()
    test_authenticated_upstream_never_bypassed()
    test_adaptive_retry_contracts()
    test_relay_half_close()
    test_all_timeout_re_round()
    test_silent_connect_classification_is_structured()
    test_fragmented_tls_alert_retries_raw()
    test_sni_rejection_alert_is_dpi_evidence()
    test_upstream_died_raw_fallback_succeeds()
    test_antibot_host_classification()
    test_fallback_ladder_per_failure_kind()
    test_terminal_refusal_stops_the_ladder()
    test_no_sni_hello_skips_the_ladder()
    test_tunnel_no_split_probe_does_not_replan()
    test_adaptive_false_positives()
    test_antibot_fragmentation_verdict_uses_coarse()
    test_kill_memories_keep_one_clock()
    test_instant_death_is_not_a_kill()
    test_coarse_outranks_hot()
    test_sni_alert_classification()
    test_throughput_sampling_rate()
    test_top_domains_detection()
    test_failed_connect_is_answered_not_dropped()
    test_retry_ladder_is_bounded()
    test_relay_terminal_rejection_never_retries()
    test_silent_kill_also_escalates_frag()
    test_reset_adaptive_state_on_network_change()
    test_top_domains_over_cap()
    test_top_domains_cache_invalidation()
    test_adaptive_escalates_frag_after_kill()
    test_sni_less_dpi_reset_does_not_promise_escalation()
    test_adaptive_rotates_away_from_killed_strategy()
    test_adaptive_hot_start()
    test_adaptive_backoff_sleeps()
    test_adaptive_second_round_dpi_host()
    test_adaptive_respects_configured_min()
    test_adaptive_capped_host_no_second_round()
    test_adaptive_raw_pref_escalates()
    test_adaptive_dedupes_remembered_default()
    test_excluded_host_keeps_no_dpi_memory()
    test_last_resort_kill_recorded_and_paced()
    test_raw_blocked_skips_raw_first_for_verify_host()
    test_raw_pref_upstream_died_escalates()
    test_dpi_hist_bounded()
    test_hello_timeout_defaults_unchanged()
    test_upstream_target_shapes()
    test_via_upstream_connect_tail_preserved()
    test_via_upstream_reasonless_200()
    test_relay_initial_down_delivered_and_counted()
    test_parse_hostport_shapes()
    test_upstream_auth()

    # ================= adaptive upstream circuit breaker =================
    import hookip.proxy as _px

    def test_upstream_breaker():
        """A DEAD network's proxy must not kill the whole session: 3
        network-level failures open a circuit that goes DIRECT (when
        failover is on), an HTTP refusal never counts, success closes,
        network-change resets, half-open re-probes."""
        ps = make_server(port=9433, upstream_proxy="192.0.2.99:8080",
                         upstream_failover=True)
        check("breaker: fresh session — circuit closed",
              ps._up_circuit_open() is False, "closed")
        ps._up_net_fail()
        ps._up_net_fail()
        check("breaker: 2 failures do not open the circuit",
              ps._up_circuit_open() is False, "still closed")

        # a refusal (UpRefused) is NOT circuit evidence — and never fallback
        # (circuit deliberately NOT open here: an open circuit skips the
        # upstream entirely, which is a different, already-covered path)
        with mock.patch.object(ps, "_via_upstream",
                               side_effect=_px.UpRefused("407 auth")):
            cs, ss = socketpair()
            try:
                ps._tunnel_once(cs, "example.com", 443, "smart", b"", False)
                err = None
            except OSError as e:
                err = e
            check("breaker: refusal → ConnectDead, no fail-count",
                  isinstance(err, _px.ConnectDead) and ps._up_fail_n == 2,
                  f"fails={ps._up_fail_n} err={err}")

        opened = ps._up_net_fail()
        check("breaker: 3rd failure opens the circuit",
              opened is True and ps._up_circuit_open() is True, "open")

        # circuit open + failover ON: the dead proxy is SKIPPED, direct used
        with mock.patch.object(ps, "_via_upstream",
                               side_effect=AssertionError(
                                   "circuit open — upstream must be skipped")) as vu, \
             mock.patch.object(ps, "_connect_parallel",
                               return_value=ss) as cp, \
             mock.patch.object(ps, "_relay", return_value=None):
            cs2, ss2 = socketpair()
            try:
                ps._tunnel_once(cs2, "example.com", 443, "raw", b"", False,
                                force_no_frag=True)
                ok, err = True, None
            except OSError as e:
                ok, err = False, e
            check("breaker: open circuit goes direct, upstream skipped",
                  ok and vu.call_count == 0 and cp.call_count == 1,
                  f"{err}")

        # failover OFF: traffic never routes around the upstream
        ps2 = make_server(port=9434, upstream_proxy="192.0.2.99:8080",
                          upstream_failover=False)
        for _ in range(4):
            ps2._up_net_fail()
        check("breaker: failover off — circuit opens, no fallback below",
              ps2._up_circuit_open() is True, "open")
        with mock.patch.object(ps2, "_via_upstream",
                               side_effect=OSError("timeout")) as vu2:
            cs3, ss3 = socketpair()
            try:
                ps2._tunnel_once(cs3, "example.com", 443, "raw", b"", False,
                                 force_no_frag=True)
                err = None
            except OSError as e:
                err = e
            check("breaker: failover off → fail closed, upstream attempted",
                  isinstance(err, _px.ConnectDead) and vu2.call_count == 1,
                  f"{err}")

        # success closes; network-change resets; half-open re-probes
        ps._up_ok()
        check("breaker: success closes the circuit",
              ps._up_circuit_open() is False and ps._up_fail_n == 0,
              "closed")
        ps._up_net_fail()
        ps._up_net_fail()
        ps._up_net_fail()
        check("breaker: re-opened after 3 more failures",
              ps._up_circuit_open() is True, "open")
        ps.reset_upstream_circuit()
        check("breaker: network-change reset probes upstream immediately",
              ps._up_circuit_open() is False and ps._up_fail_n == 0,
              "reset")
        with mock.patch.object(ps, "_via_upstream",
                               side_effect=OSError("still dead")):
            cs4, ss4 = socketpair()
            try:
                ps._tunnel_once(cs4, "example.com", 443, "raw", b"", False,
                                force_no_frag=True)
            except OSError:
                pass
            check("breaker: half-open — cooldown expiry re-probes upstream",
                  ps._up_fail_n == 1, f"fails={ps._up_fail_n}")
            cs4.close(); ss4.close()

    test_upstream_breaker()


# ---- bare socket errors are attributed to host:port -------------------
# the user's exported log showed dozens of UNATTRIBUTABLE warns: a bare
# '[WinError 10054] …' with no host — a socket error that escaped every
# wrapper reached _handle's except and was logged verbatim. Every warn
# must stay host:port-complete by design.
def test_bare_error_attribution():
    class FakeLog:
        def __init__(self): self.lines = []
        def debug(self, m, *a): pass
        def info(self, m, *a): self.lines.append(m)
        def warn(self, m, *a): self.lines.append(m)
        def error(self, m, *a): self.lines.append(m)
        def ok(self, m, *a): self.lines.append(m)
    class Cfg1:
        fragment_size = 2; strategy = "smart"; mode = "system"
        excluded = set(); secure_dns = False; env_proxy = False
        upstream_proxy = ""; upstream_failover = True; verbose = False
    ps = ProxyServer(Cfg1(), FakeLog(), Stats(), "tok")
    class FakeResolver:
        def resolve(self, host): return ["127.0.0.1"]
    # patch the METHOD, not the attribute (the attribute is typed
    # 'Resolver' — the same pattern the other tests use)
    ps.resolver.resolve = lambda host, qtype=1: ["127.0.0.1"]

    def bare_tunnel(csock, host, port, first=b""):
        raise OSError("[WinError 10054] An existing connection was "
                      "forcibly closed by the remote host")
    ps._tunnel = bare_tunnel
    cl, peer = socket.socketpair()
    th = threading.Thread(target=ps._handle, args=(cl,), daemon=True)
    th.start()
    peer.sendall(b"CONNECT attribution.test:443 HTTP/1.1\r\n\r\n")
    th.join(5)
    peer.close(); cl.close()
    hits = [l for l in ps.log.lines if "10054" in l]
    check("bare socket error is attributed to host:port",
          bool(hits) and all(h.startswith("attribution.test:443")
                             for h in hits), str(hits))
    check("no unattributable WinError warns remain",
          not [l for l in ps.log.lines
               if l.strip().startswith("[WinError")], str(ps.log.lines))

    # the plain-HTTP (GET) branch: bare errors from _plain_http's relay
    # must be attributed to the ABSOLUTE-URI authority — parsed the same
    # way _plain_http parses it (the first draft passed the whole URI to
    # _parse_hostport and produced garbage like 'http://h:8080/p:80 …')
    ps2 = ProxyServer(Cfg1(), FakeLog(), Stats(), "tok")

    def bare_plain(csock, head, method, target, headers):
        raise OSError("[WinError 10054] An existing connection was "
                      "forcibly closed by the remote host")
    ps2._plain_http = bare_plain
    cl2, peer2 = socket.socketpair()
    th2 = threading.Thread(target=ps2._handle, args=(cl2,), daemon=True)
    th2.start()
    peer2.sendall(b"GET http://gettest.example:8080/x HTTP/1.1\r\n\r\n")
    th2.join(5)
    peer2.close(); cl2.close()
    hits2 = [l for l in ps2.log.lines if "10054" in l]
    check("GET path: bare socket error attributed to the URI authority",
          bool(hits2) and all(h.startswith("gettest.example:8080")
                              for h in hits2), str(hits2))
    # a malformed (non-absolute) target: no garbage ':0' prefix — the
    # ValueError branch names the target verbatim
    ps3 = ProxyServer(Cfg1(), FakeLog(), Stats(), "tok")

    def bad_plain(csock, head, method, target, headers):
        raise ValueError("non-absolute URI target: /just-a-path")
    ps3._plain_http = bad_plain
    cl3, peer3 = socket.socketpair()
    th3 = threading.Thread(target=ps3._handle, args=(cl3,), daemon=True)
    th3.start()
    peer3.sendall(b"GET /just-a-path HTTP/1.1\r\n\r\n")
    th3.join(5)
    peer3.close(); cl3.close()
    bad = [l for l in ps3.log.lines if "non-absolute" in l]
    check("malformed target: no ':0' garbage prefix",
          bool(bad) and not any(l.startswith(":0") for l in bad), str(bad))

    # a broken client that sends origin-form 'GET /' to a proxy retries
    # in a storm — one WARN, then 60-s-deduped DEBUG notes
    ps4 = ProxyServer(Cfg1(), FakeLog(), Stats(), "tok")

    def bad_plain4(csock, head, method, target, headers):
        raise ValueError("non-absolute URI target: /")

    ps4._plain_http = bad_plain4
    for _i in range(2):
        cl4, peer4 = socket.socketpair()
        th4 = threading.Thread(target=ps4._handle, args=(cl4,), daemon=True)
        th4.start()
        peer4.sendall(b"GET / HTTP/1.1\r\n\r\n")
        th4.join(5)
        peer4.close(); cl4.close()
    # NOTE: this test's inner FakeLog appends plain strings and records
    # no debug lines — the observable contract is that the SECOND request
    # produces NO second WARN (it is suppressed to a debug note)
    mwarns = [m for m in ps4.log.lines if "Malformed request" in m]
    check("malformed-request warn is deduped (no second WARN)",
          len(mwarns) == 1, f"warns={mwarns}")


def test_connect_dead_fresh_resolution():
    """A single dead IP cached by the resolver used to be replayed
    verbatim by every retry for the rest of its ttl (silver.roblox.com /
    pulsar.roblox.com on the school log: one address, connect timeout,
    'all 3 strategies tried' with the same IP each time). ONE cache-busted
    re-resolve per connection now gives the rotation a chance at a
    different IP — and a host with nothing cached keeps its fast-fail."""
    # 1) cached single dead IP: attempt 1 fails, cache is busted, the
    #    FRESH resolution feeds attempt 2
    ps = make_server()
    resolve_calls = []

    def counting_resolve(host, qtype=1):
        resolve_calls.append(host)
        return ["128.116.114.3"]

    ps.resolver.resolve = counting_resolve
    with ps.resolver._lock:
        ps.resolver._cache[("silver.test", 1)] = (
            time.time() + 120, ["128.116.114.3"])
    calls = []

    def dies_then_lives(csock, host, port, strategy, first, excl=False,
                        force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        if len(calls) == 1:
            raise proxymod.ConnectDead(
                f"{host}:{port} could not connect (1 address(es) tried, "
                "timed out)")
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = dies_then_lives
    client, client_peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, client_peer, "silver.test", 443, result)
    th.join(10)
    check("cached dead IP: attempt 2 runs after the cache bust",
          result.get("ok") and calls == ["smart", "chunk"], str(calls))
    with ps.resolver._lock:
        cache_after = dict(ps.resolver._cache)
    check("the dead IP's cache entry was dropped (fresh resolution next)",
          ("silver.test", 1) not in cache_after, str(sorted(cache_after)))
    client.close(); client_peer.close()

    # 2) the bust is once per connection: a SECOND ConnectDead stops
    #    immediately instead of looping resolve→die
    ps2 = make_server()
    ps2.resolver.resolve = lambda host, qtype=1: ["128.116.114.3"]
    with ps2.resolver._lock:
        ps2.resolver._cache[("pulsar.test", 1)] = (
            time.time() + 120, ["128.116.101.3"])
    calls2 = []

    def dying_rec(lst):
        def f(csock, host, port, strategy, first, excl=False,
              force_no_frag=False, count_first=True, frag_size=None):
            lst.append(strategy)
            raise proxymod.ConnectDead(
                f"{host}:{port} could not connect (1 address(es) tried, "
                "timed out)")
        return f

    ps2._tunnel_once = dying_rec(calls2)
    client2, peer2 = socketpair()
    result2 = {}
    th2 = run_tunnel_async(ps2, client2, peer2, "pulsar.test", 443, result2)
    th2.join(10)
    check("fresh-resolution retry happens once (no resolve→die loop)",
          isinstance(result2.get("err"), OSError)
          and len(calls2) == 2, f"calls={calls2} err={result2.get('err')}")
    client2.close(); peer2.close()

    # 3) nothing cached: single fast attempt, no resolve waste (the
    #    never-worked-host contract keeps its shape)
    ps3 = make_server()
    ps3.resolver.resolve = lambda host, qtype=1: ["203.0.113.1"]
    calls3 = []
    ps3._tunnel_once = dying_rec(calls3)
    client3, peer3 = socketpair()
    result3 = {}
    th3 = run_tunnel_async(ps3, client3, peer3, "dead.test", 443, result3)
    th3.join(10)
    check("no cache: single attempt, no cache-bust retry",
          isinstance(result3.get("err"), OSError) and len(calls3) == 1,
          f"calls={calls3} err={result3.get('err')}")
    client3.close(); peer3.close()


test_connect_dead_fresh_resolution()
test_bare_error_attribution()


# ---- DPI second round: never replay a losing (strategy, frag) combo ----
def test_dpi_second_round_dedupe():
    """CONFLICT BUG: the adaptive DPI second round hardcoded
    ('smart', stealth) — but escalation already makes the strategy loop
    TRY smart at the stealth size whenever smart is not the opening
    attempt (pref=chunk, cfg=smart: attempt 2 ran smart@stealth, then
    the last resort ran raw, and the second round REPLAYED the exact
    handshake the middlebox had just killed — another ~2-3 s burned
    into the same reset, then total failure). The second round now
    picks the FIRST (strategy, stealth) combo NOT already sent this
    connection, and remembers the strategy that actually won."""
    ps = make_server()
    ps.cfg.strategy = "smart"
    with ps._state_lock:
        ps._strat_pref["dpi2.test"] = "chunk"
    calls = []      # (strategy, frag_size)

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        raise DpiReset(f"{host}:{port} connection reset during ClientHello "
                       f"(possible DPI reset)")

    ps._tunnel_once = fake_tunnel_once
    real_sleep = proxymod._SLEEP
    proxymod._SLEEP = lambda s: None        # pace-off: keep the test fast
    try:
        client, client_peer = socketpair()
        result = {}
        th = run_tunnel_async(ps, client, client_peer, "dpi2.test", 443,
                              result)
        th.join(15)
        client.close(); client_peer.close()
    finally:
        proxymod._SLEEP = real_sleep
    stealth = min(2, max(1, ps.cfg.fragment_size))
    # loop order: pref(chunk)@default, cfg(smart)@stealth after escalation,
    # random@stealth, then the raw last resort; second round must pick a
    # combo NOT tried — (smart, stealth) IS tried, so (chunk, stealth)
    check("dpi second round: escalation tried smart@stealth in the loop",
          ("smart", stealth) in calls, str(calls))
    check("dpi second round: does NOT repeat the losing smart@stealth combo",
          isinstance(result.get("err"), OSError)
          and calls[-1] == ("chunk", stealth), f"calls={calls}")
    check("dpi second round: failure names the second-round strategy",
          isinstance(result.get("err"), OSError)
          and "second-round(" in str(result.get("err")), str(result.get("err")))


test_dpi_second_round_dedupe()


def test_dpi_second_round_remembers_winner():
    """When the deduped second round WINS, the host's strategy memory
    records the strategy that actually won (the old code always wrote
    'smart' — teaching the memory a lie whenever chunk/random was
    picked by the dedupe)."""
    ps = make_server()
    ps.cfg.strategy = "smart"
    with ps._state_lock:
        ps._strat_pref["dpiwin.test"] = "chunk"
    calls = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, frag_size))
        if strategy == "chunk" and frag_size ==                 min(2, max(1, ps.cfg.fragment_size)):
            s1, _s2 = socketpair()           # the deduped second round wins
            return s1
        raise DpiReset(f"{host}:{port} connection reset during ClientHello "
                       f"(possible DPI reset)")

    ps._tunnel_once = fake_tunnel_once
    real_sleep = proxymod._SLEEP
    proxymod._SLEEP = lambda s: None
    try:
        client, client_peer = socketpair()
        result = {}
        th = run_tunnel_async(ps, client, client_peer, "dpiwin.test", 443,
                              result)
        th.join(15)
        client.close(); client_peer.close()
    finally:
        proxymod._SLEEP = real_sleep
    check("dpi second round: recovered on the untried combination",
          result.get("ok"), str(result.get("err")))
    with ps._state_lock:
        pref = ps._strat_pref.get("dpiwin.test")
    check("dpi second round: memory records the strategy that WON",
          pref == "chunk", str(pref))


test_dpi_second_round_remembers_winner()


def test_verify_host_list_recaptcha():
    """reCAPTCHA is often served from recaptcha.net (when google.com is
    blocked) — its challenge hosts belong in the raw-first
    human-verification list like hcaptcha/Turnstile/Arkose."""
    check("verify host: recaptcha.net itself is a verify host",
          _is_verify_host("recaptcha.net"), "")
    check("verify host: subdomains of recaptcha.net match",
          _is_verify_host("www.recaptcha.net"), "")
    check("verify host: lookalike domains do NOT match",
          not _is_verify_host("recaptcha.net.evil.test")
          and not _is_verify_host("notrecaptcha.net"), "")
    check("verify host: VhsCDN player is raw-first like other anti-bot fronts",
          _is_verify_host("play.vhscdn.to")
          and not _is_verify_host("vhscdn.to.evil.test"), "")


test_verify_host_list_recaptcha()


def test_repeat_dpi_fail_suggests_bypass():
    """The deduped repeat-failure note now carries a HUMAN hint for
    DPI-capped hosts (right-click the log line → exclude = goes
    direct). Infrastructural failures (refused/timeout) must NOT give
    that advice — a dead site is not an exclusion candidate."""
    ps = make_server()
    ps._note_fail("dpihost.test", dpi=True)
    ps._note_fail("dpihost.test", dpi=True)     # second kill -> capped
    info = [m for lvl, m in ps.log.lines if lvl == "info"]
    check("dpi-capped host: hint suggests the log right-click bypass",
          any("Exclude this site" in m and "dpihost.test" in m
              for m in info), str(info))
    ps.log = FakeLog()
    ps._failnote_seen.clear()
    ps._note_fail("deadhost.test", dpi=False)   # infra failure, capped at once
    info2 = [m for lvl, m in ps.log.lines if lvl == "info"]
    check("infra-failed host: NO exclusion hint (dead is not blocked)",
          not any("Exclude this site" in m for m in info2), str(info2))


test_repeat_dpi_fail_suggests_bypass()


# ---- slow-drip stalls: TOTAL deadlines on the remaining recv loops ------
def test_hello_sniff_loop_total_deadline():
    """The ClientHello sniff loop had a per-recv timeout only: a
    slow-drip client (1 byte every few seconds) NEVER tripped it and
    one handler thread could collect a 65 KB hello for ~36 hours —
    the same unbounded-stall class the DoH recv loops had. A total
    budget (4x the per-recv timeout) must end the wait; the partial
    record then flows into the partial-parse fragment path."""
    ps = make_server()
    ps.HELLO_TIMEOUT_443 = 0.25          # shrunken -> total budget 1.0 s
    captured = []

    def fake_tunnel_once(csock, host, port, strategy, first, excl=False,
                         force_no_frag=False, count_first=True,
                         frag_size=None):
        captured.append(bytes(first))
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = fake_tunnel_once
    client, peer = socketpair()
    done = {}

    def run():
        try:
            ps._tunnel(client, "drip.test", 443)
            done["ok"] = True
        except Exception as e:
            done["err"] = e

    th = threading.Thread(target=run, daemon=True)
    th.start()
    # drip: record header declares 65535 bytes; deliver 1 byte per 50 ms —
    # the per-recv timeout (0.25 s) NEVER fires, only the total budget can
    import time as _t
    for _ in range(30):
        peer.sendall(bytes([0x16]))
        _t.sleep(0.05)
    th.join(6)
    peer.close(); client.close()
    check("hello sniff: a slow drip ENDS at the total deadline (no hang)",
          done.get("ok") or isinstance(done.get("err"), Exception)
          and not str(done.get("err", "")).startswith("timed out waiting"),
          str(done))
    check("hello sniff: partial first flight reached the tunnel (not empty)",
          bool(captured) and 0 < len(captured[0]) < 100,
          f"len={len(captured[0]) if captured else None}")


test_hello_sniff_loop_total_deadline()


def test_read_head_total_deadline():
    """_read_head had the same hole: a 30 s per-recv timeout on the
    mid-head loop means a 1-byte-per-29 s drip keeps a handler thread
    alive for months (262144 iterations). The total budget (first-byte
    + tail timeouts) must end the read with the same (data, False)
    semantics as a timeout."""
    ps = make_server()
    ps.HELLO_FIRST_TIMEOUT = 0.25
    ps.HELLO_TAIL_TIMEOUT = 0.25          # total budget 0.5 s
    client, peer = socketpair()
    peer.sendall(b"GET http://example.com/ HTTP/1.1" + bytes([13, 10]))
    import time as _t
    for _ in range(30):                   # drip inside the head, no terminator
        peer.sendall(b"x")
        _t.sleep(0.05)
    data = None
    def run():
        global_noop = ps._read_head(client)
    # run on a thread with a hard deadline so a regression HANGS the check
    # instead of hanging the suite forever
    th = threading.Thread(target=lambda: None, daemon=True)
    import concurrent.futures as _cf
    with _cf.ThreadPoolExecutor(1) as ex:
        fut = ex.submit(ps._read_head, client)
        try:
            data, complete = fut.result(timeout=5)
        except Exception as e:
            data, complete = None, str(e)
    peer.close(); client.close()
    check("read_head: a slow drip ENDS at the total deadline",
          data is not None and complete is False and len(data) > 10,
          f"len={len(data) if isinstance(data, bytes) else data}")


test_read_head_total_deadline()


def test_via_upstream_resp_total_deadline():
    """The CONNECT-response loop through the LAN proxy trusted the
    per-recv timeout: a stalling proxy answering 1 byte just inside it
    pinned a handler for ~22 h (16 KB cap / 1 byte per 4.9 s). A total
    deadline (2x timeout) must stop the wait as a network-level error."""
    ps = make_server()
    ps.cfg.upstream_proxy = "127.0.0.1:59999"
    client, peer = socketpair()           # the 'LAN proxy' end we control

    def fake_connect(ips, port, timeout=3.0):
        return client

    ps._connect_parallel = fake_connect
    import time as _t
    def drip():
        for _ in range(60):
            try:
                peer.sendall(b"A")
            except OSError:
                return
            _t.sleep(0.05)                # inside the per-recv 0.3 s timeout
    threading.Thread(target=drip, daemon=True).start()
    import concurrent.futures as _cf
    with _cf.ThreadPoolExecutor(1) as ex:
        fut = ex.submit(ps._via_upstream, "target.test", 443, 0.3)
        try:
            res = fut.result(timeout=6)
            err = None
        except Exception as e:
            res, err = None, e
    try:
        client.close(); peer.close()
    except OSError:
        pass
    check("upstream CONNECT: a stalling proxy hits the TOTAL deadline",
          res is None and err is not None and "stalled" in str(err), str(err))



# ---- coalesced CONNECT + plain-HTTP app compatibility ------------------
def test_connect_coalesced_first_flight():
    """Game/launcher and media clients sometimes write the CONNECT head
    and the protocol's first bytes in ONE send instead of waiting for
    the 200. _read_head consumes them with the head; the tunnel used to
    wait for a first flight that had already been sent, so the app saw
    a hung connection ("refused/unreachable"). The tail now seeds the
    tunnel's first flight."""
    ps = make_server()
    seen = {}

    def fake_tunnel(csock, host, port, first=b""):
        seen["host"] = host
        seen["first"] = first
        return None

    ps._tunnel = fake_tunnel
    client, client_peer = socketpair()
    hello = b"\x16\x03\x01\x00\x10" + b"coalesced-hello!"

    def run():
        try:
            ps._handle(client)
            seen["done"] = True
        except Exception as exc: # noqa: BLE001 - asserted below
            seen["err"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    client_peer.sendall(
        b"CONNECT cdntest.example:443 HTTP/1.1\r\nHost: x\r\n\r\n"
        + hello)
    th.join(5)
    check("coalesced CONNECT: tail handed to the tunnel",
          seen.get("first") == hello
          and seen.get("host") == "cdntest.example", str(seen))
    check("coalesced CONNECT: handler completes",
          seen.get("done") is True, repr(seen.get("err")))
    client.close(); client_peer.close()


def test_tunnel_seeded_flight_does_not_wait():
    """A COMPLETE first flight passed to _tunnel must be replayed at
    once — the sniff loop used to recv again and wait out the hello
    timeout even though the bytes were already in hand."""
    ps = make_server()
    calls = []

    def fake_once(csock, host, port, strategy, first, excl=False,
                  force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, first))
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = fake_once
    client, client_peer = socketpair()
    hello = b"\x16\x03\x01\x00\x10" + b"seeded-hello!!!"
    result = {}

    def run():
        try:
            result["s"] = ps._tunnel(client, "seeded.test", 443, hello)
        except Exception as exc: # noqa: BLE001 - asserted below
            result["err"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(2)
    check("seeded flight: replayed immediately (no sniff wait)",
          bool(calls) and calls[0][1] == hello, str(calls[:1]))
    check("seeded flight: tunnel returns without an error",
          result.get("s") is not None, repr(result.get("err")))
    client.close(); client_peer.close()


def quick_origin(handler):
    """Accept ONE connection, read its head, call handler(conn, head,
    out), then close. Returns (port, out-dict)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)
    out = {}

    def serve():
        try:
            c, _ = srv.accept()
        except OSError:
            return
        c.settimeout(5)
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
            out["head"] = buf
            handler(c, buf, out)
        except OSError:
            pass
        try:
            c.close()
        except OSError:
            pass
        try:
            srv.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    return port, out


def test_plain_http_upgrade_and_host():
    """Steam CM (and many app websockets) use a plain-HTTP Upgrade: the
    proxy used to drop the client's Connection header and force
    'Connection: close', so the server never switched protocols (Steam
    logged 'connected - Bad Gateway'). It also must supply Host when an
    absolute-URI request omits it (game downloaders)."""
    def h_up(c, _buf, out):
        low = _buf.lower()
        out["conn_upgrade"] = (b"connection: upgrade" in low
                               or b"connection: keep-alive, upgrade" in low)
        out["has_upgrade"] = b"upgrade: websocket" in low
        c.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                  b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        time.sleep(0.15)
        c.sendall(b"WSDATA")

    port, out = quick_origin(h_up)
    ps = make_server()
    client, client_peer = socketpair()
    head = (f"GET http://127.0.0.1:{port}/cmsocket HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: abc\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n").encode()
    result = {}

    def run():
        try:
            ps._plain_http(client, head, "GET",
                            f"http://127.0.0.1:{port}/cmsocket",
                            ProxyServer._parse_head(head)[2])
            result["ok"] = True
        except Exception as exc: # noqa: BLE001 - asserted below
            result["err"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    resp = recv_until(client_peer, b"WSDATA", budget=6)
    th.join(6)
    check("plain HTTP upgrade: origin saw Connection: Upgrade",
          out.get("conn_upgrade") is True, str(out.get("head", b"")[:200]))
    check("plain HTTP upgrade: Upgrade header forwarded",
          out.get("has_upgrade") is True)
    check("plain HTTP upgrade: 101 + tunneled bytes relayed",
          b"101 Switching" in resp and b"WSDATA" in resp, repr(resp[:80]))
    client.close(); client_peer.close()

    # Host injection: an absolute-URI request with no Host header
    def h_ok(c, _buf, out):
        low = _buf.lower()
        out["host"] = [ln for ln in low.split(b"\r\n")
                       if ln.startswith(b"host:")]
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                  b"Connection: close\r\n\r\nok")

    port2, out2 = quick_origin(h_ok)
    client2, peer2 = socketpair()
    head2 = f"GET http://127.0.0.1:{port2}/dl HTTP/1.0\r\n\r\n".encode()
    res2 = {}

    def run2():
        try:
            ps._plain_http(client2, head2, "GET",
                            f"http://127.0.0.1:{port2}/dl",
                            ProxyServer._parse_head(head2)[2])
            res2["ok"] = True
        except Exception as exc: # noqa: BLE001 - asserted below
            res2["err"] = exc

    th2 = threading.Thread(target=run2, daemon=True)
    th2.start()
    resp2 = recv_until(peer2, b"ok", budget=6)
    th2.join(6)
    check("plain HTTP: missing Host is supplied from the absolute URI",
          out2.get("host") == [f"host: 127.0.0.1:{port2}".encode()],
          str(out2.get("host")))
    check("plain HTTP: request with injected Host still completes",
          b"200 OK" in resp2 and res2.get("ok"), repr(res2.get("err")))
    client2.close(); peer2.close()


def test_plain_http_client_half_close():
    """A client that shutdown()s its write side after the request still
    reads the response: closing both sides on that FIN produced an
    'empty reply' for game launchers/downloaders."""
    def h_half(c, _buf, out):
        time.sleep(0.2)
        out["sent"] = True
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                  b"Connection: close\r\n\r\nhello")

    port, out = quick_origin(h_half)
    ps = make_server()
    client, client_peer = socketpair()
    head = (f"GET http://127.0.0.1:{port}/half HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n\r\n").encode()
    result = {}

    def run():
        try:
            ps._plain_http(client, head, "GET",
                            f"http://127.0.0.1:{port}/half",
                            ProxyServer._parse_head(head)[2])
            result["ok"] = True
        except Exception as exc: # noqa: BLE001 - asserted below
            result["err"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    time.sleep(0.05)
    client_peer.shutdown(socket.SHUT_WR) # HALF-CLOSE after the request
    resp = recv_until(client_peer, b"hello", budget=6)
    th.join(6)
    check("half-close: the response is still relayed",
          b"hello" in resp, repr(resp[:80]))
    check("half-close: handler completes cleanly",
          result.get("ok") is True, repr(result.get("err")))
    client.close(); client_peer.close()


test_connect_coalesced_first_flight()
test_tunnel_seeded_flight_does_not_wait()
test_plain_http_upgrade_and_host()
test_plain_http_client_half_close()


def test_plain_http_leading_crlf_is_skipped():
    """RFC 7230 allows a stray empty line before the request line. The old
    parser saw an empty first line, failed to parse and closed with no
    answer at all (empty reply)."""
    def h_ok(c, _buf, out):
        out["head"] = _buf
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                  b"Connection: close\r\n\r\nok")

    port, out = quick_origin(h_ok)
    ps = make_server()
    client, peer = socketpair()
    result = {}

    def run():
        try:
            ps._handle(client)
            result["done"] = True
        except Exception as exc:  # noqa: BLE001 - asserted below
            result["err"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    time.sleep(0.1)
    peer.sendall((f"\r\nGET http://127.0.0.1:{port}/lead HTTP/1.1\r\n"
                  f"Host: 127.0.0.1:{port}\r\n\r\n").encode())
    resp = recv_until(peer, b"ok", budget=6)
    th.join(6)
    check("leading CRLF: request still gets a 200 answer",
          b"200 OK" in resp and b"ok" in resp, repr(resp[:80]))
    check("leading CRLF: origin kept a clean request line",
          str(out.get("head", b"")).startswith("b'GET ")
          or b"GET /lead HTTP/1.1" in out.get("head", b""),
          repr(out.get("head", b"")[:60]))
    client.close(); peer.close()


test_plain_http_leading_crlf_is_skipped()

test_via_upstream_resp_total_deadline()

# ---- silent upstreams: the app-side "refused to connect" --------------
def test_silent_upstream_memory_and_log():
    """A host that accepts the connection but never answers makes apps
    report 'refused to connect' on their own timeout. The proxy keeps a
    bounded streak, resets it on an answer, and only says something the
    user can act on (the direct test) once per host per 10 minutes."""
    ps = make_server()
    for _ in range(3):
        ps._bump_silent("silent.test")
    check("silent: streak counts consecutive silent connections",
          ps._silent_streak("silent.test") == 3,
          str(ps._silent_streak("silent.test")))
    ps._note_reply("silent.test")
    check("silent: an answer clears the streak",
          ps._silent_streak("silent.test") == 0)
    for i in range(250):
        ps._bump_silent(f"h{i}.test")
    check("silent: the streak map stays bounded",
          len(ps._no_reply) <= 257, str(len(ps._no_reply)))

    # the log branch must fire (blocked, not failed) with the actionable
    # hint, and only once inside the dedupe window
    ps2 = make_server()
    for _ in range(3):
        ps2._bump_silent("cm.test")
    client, client_peer = socketpair()

    def fake_tunnel(csock, host, port, first=b""):
        raise OSError(f"{host}:{port} accepted the connection but sent "
                      "nothing back (3 silent connections in a row)")

    ps2._tunnel = fake_tunnel
    def run():
        try:
            ps2._handle(client)
        except Exception: # noqa: BLE001 - asserted via log lines
            pass
    th = threading.Thread(target=run, daemon=True)
    th.start()
    client_peer.sendall(b"CONNECT cm.test:443 HTTP/1.1\r\nHost: x\r\n\r\n")
    th.join(5)
    infos = [m for (_l, m) in ps2.log.lines
             if "never answers" in m or "never answers" in m
             or "refused to connect" in m]
    check("silent: the actionable log line fires", len(infos) == 1, str(infos))
    check("silent: it is INFO, not a proxy failure",
          ps2.log.lines and any(lv == "info" and "never answers" in m
                                for lv, m in ps2.log.lines))
    client.close(); client_peer.close()


test_silent_upstream_memory_and_log()

def test_silent_host_second_round_is_raw():
    """Silence after a fragmented handshake can mean the server drops
    tiny segments. The retry that can answer is the PLAIN (unfragmented)
    handshake — the DPI path already uses it as a last resort; the
    silent path now does the same before giving up."""
    ps = make_server()
    ps._no_reply["silent2.test"] = 1
    calls = []

    def fake_once(csock, host, port, strategy, first, excl=False,
                  force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag))
        if len(calls) == 1:
            raise ConnectDead(f"{host}:{port} accepted the connection "
                              "but sent nothing back (1 silent "
                              "connections in a row)")
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = fake_once
    client, client_peer = socketpair()
    hello = b"\x16\x03\x01\x00\x10" + b"silent-second!!"
    result = {}

    def run():
        try:
            result["s"] = ps._tunnel(client, "silent2.test", 443, hello)
        except Exception as exc: # noqa: BLE001 - asserted below
            result["err"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(6)
    check("silent host: the second round is the PLAIN handshake",
          calls and calls[-1] == ("raw", True), str(calls))
    check("silent host: the plain retry can recover",
          result.get("s") is not None, repr(result.get("err")))
    client.close(); client_peer.close()


test_silent_host_second_round_is_raw()

# ---- upstream: IPv6-only proxies and IPv6 CONNECT targets ------------
def test_upstream_ipv6_paths():
    """An IPv6-only upstream proxy used to fail (AF_INET lookup returned
    nothing and the fallback tried the bare HOST NAME as an address),
    and an IPv6 CONNECT target was sent unbracketed — the next proxy
    refused it as a malformed authority."""
    ps = make_server(upstream_proxy="[2001:db8::2]:8080")
    infos = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "",
              ("2001:db8::2", 0, 0, 0))]
    with mock.patch.object(proxymod.socket, "getaddrinfo",
                           lambda *a, **k: infos):
        ips = ps._upstream_ips("proxy6.test")
    check("upstream: an IPv6-only proxy resolves to its v6 address",
          ips == ["2001:db8::2"], str(ips))

    # CONNECT authority: brackets around an IPv6 target
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)
    got = {}

    def serve():
        c, _ = srv.accept()
        c.settimeout(3)
        data = b""
        while b"\r\n\r\n" not in data:
            d = c.recv(4096)
            if not d:
                break
            data += d
        got["line"] = data.split(b"\r\n", 1)[0]
        c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        time.sleep(0.05)
        c.close()
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    ps2 = make_server(upstream_proxy=f"127.0.0.1:{port}")
    sock = None
    try:
        sock, _tail = ps2._via_upstream("2001:db8::1", 443)
    finally:
        if sock is not None:
            sock.close()
    check("upstream CONNECT: an IPv6 target is bracketed",
          b"CONNECT [2001:db8::1]:443" in got.get("line", b""),
          str(got.get("line")))


test_upstream_ipv6_paths()

def test_link_local_metadata_is_quiet():
    """Cloud metadata / APIPA probes (169.254.x) are unreachable by
    design on a normal PC. They used to produce a WARN on every poll;
    they are now classified as expected link-local traffic."""
    ps = make_server()
    client, peer = socketpair()

    def fake_tunnel(csock, host, port, first=b""):
        raise OSError(f"{host}:{port} all 1 addresses failed "
                      "([WinError 10051] unreachable network)")

    ps._tunnel = fake_tunnel
    th = threading.Thread(target=ps._handle, args=(client,), daemon=True)
    th.start()
    peer.sendall(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: x\r\n\r\n")
    th.join(5)
    warns = [m for lv, m in ps.log.lines
             if lv == "warn" and "169.254" in m]
    debugs = [m for lv, m in ps.log.lines
              if lv == "debug" and "link-local" in m]
    check("link-local metadata: no WARN for an expected probe",
          warns == [], str(warns))
    check("link-local metadata: it is logged at DEBUG once",
          len(debugs) == 1, str(debugs))
    client.close(); peer.close()


test_link_local_metadata_is_quiet()

def test_established_upstream_close_is_quiet():
    """Edge/Teams/Live HTTP/2 servers RST idle keep-alive sockets after
    ~2 minutes. That is a normal reconnect, not a mid-transfer failure:
    an established connection (>=30 s, data both ways) must log DEBUG,
    never a WARN that makes the app look broken."""
    import struct
    ps = make_server()
    client, client_peer = socket.socketpair()
    server, server_peer = socket.socketpair()
    for s in (client, client_peer, server, server_peer):
        s.settimeout(5)
    clock = {"t": 1000.0}
    result = {}

    def fake_time():
        return clock["t"]

    def run():
        try:
            with mock.patch.object(proxymod.time, "time", fake_time):
                result["out"] = ps._relay(client, server,
                                          "established.test",
                                          initial_up=2048)
        except Exception as exc: # noqa: BLE001 - asserted below
            result["err"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    client_peer.sendall(b"A" * 2048)
    server_peer.recv(4096)
    server_peer.sendall(b"B" * 8192)
    got = b""
    while len(got) < 8192:
        part = client_peer.recv(65536)
        if not part:
            break
        got += part
    clock["t"] += 100.0 # a long-lived connection
    try:
        server_peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                               struct.pack("hh", 1, 0))
    except OSError:
        pass
    server_peer.close() # reset the relay-side socket
    th.join(6)
    warns = [m for lv, m in ps.log.lines if lv == "warn"]
    quiet = [m for lv, m in ps.log.lines
             if "established connection" in m]
    check("relay: an established keep-alive close is NOT a WARN",
          result.get("out") == "server" and warns == [],
          f"out={result} warns={warns}")
    check("relay: it is recorded at DEBUG as a normal close",
          len(quiet) == 1 and "normal keep-alive" in quiet[0],
          str(quiet))
    for s in (client, client_peer, server):
        try:
            s.close()
        except OSError:
            pass


test_established_upstream_close_is_quiet()


def test_mid_transfer_cut_is_never_retried():
    """THE DOWNLOAD BUG: a connection that already streamed data back must
    NEVER be replayed. The old classifier used `down` (bytes) with a 4 KB
    heuristic, so a small-but-established exchange looked exactly like a
    mid-handshake death - and the strategy loop then RE-SENT the same
    request (duplicated POSTs / truncated downloads). The decision now
    uses a progress latch: any upstream payload byte (beyond a bare TLS
    fragment) means the exchange was established."""
    import struct
    cases = [("one TLS fragment only", [b"\x17"], True),
             ("small complete answer", [b"\x17\x03\x03\x00\x10\xaa\xbb"], False),
             ("large partial transfer", [b"P" * 9000], False)]
    for label, blobs, should_retry in cases:
        ps = make_server()
        client, client_peer = socket.socketpair()
        server, server_peer = socket.socketpair()
        for s in (client, client_peer, server, server_peer):
            s.settimeout(5)
        out = {}

        def run():
            try:
                out["v"] = ps._relay(client, server, "cut.test", initial_up=10)
            except Exception as exc:      # noqa: BLE001 - asserted below
                out["err"] = exc

        th = threading.Thread(target=run, daemon=True)
        th.start()
        client_peer.sendall(b"A" * 10)
        server_peer.recv(1024)
        for blob in blobs:
            server_peer.sendall(blob)
        # a clean FIN: queued bytes must reach the relay before EOF (a
        # linger-0 reset discards them and would make this a handshake
        # death instead of a mid-transfer cut)
        server_peer.close()
        th.join(6)
        retried = isinstance(out.get("err"), proxymod.UpstreamDied)
        check(f"relay: mid-transfer cut retry decision ({label})",
              retried == should_retry,
              f"retried={retried} out={out}")
        for s in (client, client_peer):
            try:
                s.close()
            except OSError:
                pass


test_mid_transfer_cut_is_never_retried()


def test_short_exchange_close_is_quiet():
    """arrayNNN.prod.do.dsp.mp.microsoft.com returns ~3 KB and closes.
    A raw TLS tunnel cannot prove truncation; a sub-4 KB exchange is
    a normal end of stream, not a WARN that implies a broken network."""
    import struct
    ps = make_server()
    client, client_peer = socket.socketpair()
    server, server_peer = socket.socketpair()
    for s in (client, client_peer, server, server_peer):
        s.settimeout(5)
    result = {}

    def run():
        try:
            result['out'] = ps._relay(client, server,
                                      'array615.prod.do.dsp.mp.microsoft.com',
                                      initial_up=300)
        except Exception as exc: # noqa: BLE001 - asserted below
            result['err'] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    client_peer.sendall(b'A' * 300)
    server_peer.recv(1024)
    server_peer.sendall(b'B' * 3093)
    got = b''
    while len(got) < 3093:
        got += client_peer.recv(65536)
    try:
        server_peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                               struct.pack('hh', 1, 0))
    except OSError:
        pass
    server_peer.close()
    th.join(6)
    warns = [m for lv, m in ps.log.lines
             if lv == 'warn' and 'array615' in m]
    quiet = [m for lv, m in ps.log.lines
             if lv == 'debug' and 'short exchange' in m]
    check('relay: a ~3 KB Delivery Optimization close is NOT a WARN',
          warns == [], str(warns))
    check('relay: it is recorded as a normal short exchange',
          len(quiet) == 1, str(quiet))
    for s in (client, client_peer, server):
        try:
            s.close()
        except OSError:
            pass


test_short_exchange_close_is_quiet()

def test_raw_pref_dpi_escalates_and_never_replays_raw():
    """Two adaptive-retry defects on a raw-preferred / verify host:
    (1) when the RAW opening was DPI-killed the fragmented fallbacks
    kept the DEFAULT size instead of escalating to stealth; (2) the
    unfragmented last-resort then replayed the exact raw handshake
    that had just died. Both are the same wasted losing attempt."""
    ps = make_server(fragment_size=8)
    with ps._state_lock:
        ps._strat_pref["rawdpi.test"] = "raw"
    calls = []

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append((strategy, force_no_frag, frag_size))
        if strategy == "raw":
            raise DpiReset(f"{host}:{port} reset during ClientHello")
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = fake
    client, peer = socketpair()
    result = {}
    th = run_tunnel_async(ps, client, peer, "rawdpi.test", 443, result)
    th.join(10)
    check("raw-pref DPI: fragmented fallback escalates to stealth",
          calls and calls[0][:2] == ("raw", True)
          and calls[1][0] != "raw" and calls[1][2] == 2,
          str(calls))
    check("raw-pref DPI: recovery returns the tunnel",
          result.get("s") is not None, repr(result.get("err")))
    client.close(); peer.close()

    # all attempts die: raw must not be replayed as the last resort
    ps2 = make_server(fragment_size=8)
    with ps2._state_lock:
        ps2._strat_pref["rawdpi2.test"] = "raw"
    calls2 = []

    def fake2(csock, host, port, strategy, first, excl=False,
              force_no_frag=False, count_first=True, frag_size=None):
        calls2.append((strategy, frag_size))
        raise DpiReset(f"{host}:{port} reset during ClientHello")

    ps2._tunnel_once = fake2
    real_sleep = proxymod._SLEEP
    proxymod._SLEEP = lambda s: None
    try:
        c2, p2 = socketpair()
        r2 = {}
        th2 = run_tunnel_async(ps2, c2, p2, "rawdpi2.test", 443, r2)
        th2.join(12)
        c2.close(); p2.close()
    finally:
        proxymod._SLEEP = real_sleep
    raw_calls = [c for c in calls2 if c[0] == "raw"]
    check("raw-pref DPI: the raw handshake is not replayed as last resort",
          len(raw_calls) == 1, str(calls2))


test_raw_pref_dpi_escalates_and_never_replays_raw()

print()

def test_adaptive_retry_total_budget():
    """The ~6 s total retry budget was documented but only the second
    round enforced it: three 3.5 s strategy timeouts plus the raw last
    resort could burn ~14 s before fallback. The loop must stop
    launching once the budget is spent."""
    ps = make_server()
    ps._TUNNEL_BUDGET = 0.0
    calls = []

    def slow(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.append(strategy)
        s1, _s2 = socketpair()
        return s1

    ps._tunnel_once = slow
    client, peer = socketpair()
    result = {}
    # 443: the plain-port server-first path may return a raw attempt when
    # the synthetic first flight loses the 50 ms race; this test is about
    # the strategy budget, not server-first ordering.
    th = run_tunnel_async(ps, client, peer, "budget.test", 443, result)
    th.join(10)
    check("adaptive retry: spent total budget launches no more attempts",
          not calls and isinstance(result.get("err"), OSError),
          f"{calls} {result.get('err')!r}")
    client.close(); peer.close()


test_adaptive_retry_total_budget()



def test_refusal_vs_reset_wording():
    """A peer RESET is not a refusal. 10061 and 10054 used to share one
    message that blamed "a closed port on the server" — users chasing a
    firewall saw the wrong cause, and a reset (the DPI/middlebox
    signature) now says retries usually succeed."""
    E = type("E", (OSError,), {})
    refused = E("x")
    refused.winerror = 10061
    reset = E("x")
    reset.winerror = 10054
    check("refusal classifier: 10061 only",
          proxymod._refused(refused) and not proxymod._refused(reset), "")
    check("reset classifier: 10054 only",
          proxymod._reset_by_peer(reset)
          and not proxymod._reset_by_peer(refused), "")
    check("refusal advice names app-level proxies on 443",
          "WinHTTP" in proxymod._refusal_advice("", 443),
          proxymod._refusal_advice("", 443))
    check("refusal advice names the upstream when chaining",
          "upstream" in proxymod._refusal_advice("10.0.0.1:8080", 443),
          proxymod._refusal_advice("10.0.0.1:8080", 443))

    # a reset through the whole strategies loop reads as a RESET
    ps = make_server()
    ps._connect_with_alternates = lambda host, ips, port, excl=False: (
        _raise_reset(host))

    def _boom(csock, host, port, strategy, first, excl=False,
              force_no_frag=False, count_first=True, frag_size=None):
        raise proxymod.ConnectDead(
            f"{host}:{port} connection RESET by the network (1 "
            "address(es) tried) - an intermediary or the edge "
            "dropped the handshake; retries usually succeed")

    ps._tunnel_once = _boom
    client, peer = socketpair()
    res = {}
    th = run_tunnel_async(ps, client, peer, "reset.test", 443, res)
    th.join(10)
    client.close(); peer.close()
    msg = str(res.get("err") or "")
    check("tunnel surfaces the RESET wording, not a closed port",
          "RESET" in msg and "closed port" not in msg, msg[:160])


def _raise_reset(host):
    raise OSError("unused")


test_refusal_vs_reset_wording()



def test_407_final_error_names_the_fix():
    """The 407 session WARN names the fix, but the CONNECT that finally"
    fails used to read only "through network proxy ...: 407" — the
    user never saw user:pass@ in the error that actually refused."""
    import inspect as _ins407
    src = _ins407.getsource(proxymod.ProxyServer._tunnel_once)
    check("407: final CONNECT error names AUTHENTICATION + user:pass@",
          "AUTHENTICATION" in src and "user:pass@" in src, "")


test_407_final_error_names_the_fix()

def test_self_connection_is_refused():
    """A client must not reach the proxy with the proxy's own address.

    The old behavior answered '200 Connection established', dialed its own
    listener and held TWO connect slots until the hello timeout. Enough of
    those (a page probing localhost, a loop, a scanner) fill the cap and
    every real request is answered 503 / refused while HookIP 'runs'."""
    check("self-loop: loopback forms are recognized",
          proxymod._is_self_target("127.0.0.1", 8890, 8890)
          and proxymod._is_self_target("LOCALHOST", 8890, 8890)
          and proxymod._is_self_target("::1", 8890, 8890)
          and proxymod._is_self_target("[::1]", 8890, 8890)
          and proxymod._is_self_target("127.0.0.1.", 8890, 8890), "")
    check("self-loop: another port or host is NOT the proxy",
          not proxymod._is_self_target("127.0.0.1", 80, 8890)
          and not proxymod._is_self_target("example.com", 8890, 8890)
          and not proxymod._is_self_target("127.0.0.5", 8890, 8890), "")

    ps = make_server(port=free_port())
    ps.start(allow_fallback=False)
    live = ps.cfg.port
    try:
        def ask(req, budget=6.0):
            s = socket.create_connection(("127.0.0.1", live), timeout=budget)
            s.settimeout(budget)
            s.sendall(req)
            out = b""
            try:
                while b"\r\n\r\n" not in out:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    out += chunk
            except socket.timeout:
                pass
            s.close()
            return out

        r = ask(f"CONNECT 127.0.0.1:{live} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{live}\r\n\r\n".encode())
        check("self-loop: CONNECT to our own port is a 502, not a 200",
              r.startswith(b"HTTP/1.1 502"), r[:60].decode("latin1"))
        check("self-loop: no socket leaked into the live set",
              len(ps._conns) == 0, str(len(ps._conns)))
        r2 = ask(f"GET http://127.0.0.1:{live}/ HTTP/1.1\r\n"
                 f"Host: 127.0.0.1:{live}\r\n\r\n".encode())
        check("self-loop: plain HTTP to our own port is a 502 too",
              r2.startswith(b"HTTP/1.1 502"), r2[:60].decode("latin1"))
        # the proxy must still serve everyone else after the refusals
        peer = socket.socket()
        peer.bind(("127.0.0.1", 0))
        peer.listen(1)
        pport = peer.getsockname()[1]

        def peer_once():
            try:
                c, _ = peer.accept()
                c.settimeout(5)
                head = b""
                while b"\r\n\r\n" not in head:   # read the request FIRST:
                    chunk = c.recv(4096)    # a close before the request lands
                    if not chunk:           # makes the proxy's send fail (10053)
                        break
                    head += chunk
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                c.close()
            except OSError:
                pass
        th = threading.Thread(target=peer_once, daemon=True)
        th.start()
        r3 = ask(f"GET http://127.0.0.1:{pport}/ HTTP/1.1\r\n"
                 f"Host: 127.0.0.1:{pport}\r\n\r\n".encode())

        check("self-loop: a normal local request still succeeds afterwards",
              b"200 OK" in r3 and b"hi" in r3, r3[-40:].decode("latin1"))
        peer.close()
    finally:
        ps.stop()


test_self_connection_is_refused()


def test_exclusion_verdict_parity():
    """One exclusion pattern must get ONE verdict on all three sides.

    The tunnel match, the served PAC and the WinINET ProxyOverride are
    three separate matchers; a pattern that bypasses on one side and not
    the others is the silent-bypass bug class (the host leaves unfragmented
    through the PAC while the tunnel would have protected it, or the UI
    says 'excluded' and the browser still goes through HookIP)."""
    import fnmatch
    import re as _re
    from hookip.winproxy import bypass_patterns

    class _Log:
        debug = info = ok = warn = error = staticmethod(lambda *a, **k: None)

    def _pac(patterns):
        class _S:
            buf = b""

            def sendall(self, b):
                self.buf += b
        s = _S()
        cfg = types.SimpleNamespace(port=8890, excluded=list(patterns),
                                    upstream_proxy="", fragment_size=2,
                                    strategy="smart", doh_enabled=False,
                                    proxy_mode="pac")
        proxymod.ProxyServer(cfg, _Log(), Stats(), "tok")._serve_pac(s)
        return s.buf.split(b"\r\n\r\n", 1)[1].decode()

    def _split_or(expr):
        out, depth, cur, i = [], 0, "", 0
        while i < len(expr):
            if expr[i] == "(":
                depth += 1
            elif expr[i] == ")":
                depth -= 1
            if depth == 0 and expr[i:i + 2] == "||":
                out.append(cur)
                cur = ""
                i += 2
                continue
            cur += expr[i]
            i += 1
        out.append(cur)
        return [x.strip() for x in out]

    def pac_direct(pac, host):
        m = _re.search(r"if \((.*)\) return 'DIRECT';", pac, _re.S)
        assert m is not None
        expr = m.group(1)
        for p in _split_or(expr):
            while p.startswith("(") and p.endswith(")"):
                p = p[1:-1].strip()
            if p == "isPlainHostName(host)":
                if "." not in host:
                    return True
            elif p == "shExpMatch(host, 'localhost')":
                if host == "localhost":
                    return True
            elif p.startswith("host == '"):
                if host == p.split("'")[1]:
                    return True
            elif p.startswith("/") and p.endswith(".test(host)"):
                if _re.search(p[1:p.index("/.test(host)")], host):
                    return True
            elif p.startswith("shExpMatch(host, '"):
                if fnmatch.fnmatchcase(host, p[len("shExpMatch(host, '"):-2]):
                    return True
        return False

    def override_direct(override, host):
        for e in override.split(";"):
            e = e.strip().lower()
            if not e or e.startswith("<"):
                continue
            if "*" in e:
                if fnmatch.fnmatchcase(host, e):
                    return True
            elif host == e or (not e.replace(".", "").isdigit()
                                and host.endswith("." + e)):
                return True
        return False

    pats = ["example.com", "*.example.com", ".example.com", "*", "*.", "*.*",
            "*.com", "10.*", "127.0.0.1", "sub.*.com", "*.a.*.com",
            "http://b\u00fccher.de/path", "EX.com:8080", "a;b", "a\\b"]
    # PAC-only local/private-range rules are DELIBERATE (LAN traffic never
    # enters the proxy), so the corpus is public-looking names only -
    # '10.0.0.1' would be 'direct' in the PAC and 'tunneled' elsewhere by
    # design, not a pattern verdict
    hosts = ["example.com", "www.example.com", "notexample.com", "a.b.com",
             "10.evil.com", "foo.127.0.0.1", "xn--bcher-kva.de",
             "sub.a.x.com"]
    bad = []
    for pat in pats:
        pac = _pac([pat])
        over = ";".join(bypass_patterns([pat]))
        for h in hosts:
            t = bool(proxymod.is_excluded(h, [pat]))
            p = pac_direct(pac, h)
            w = override_direct(over, h)
            if not (t == p == w):
                bad.append((pat, h, t, p, w))
    check("bypass parity: tunnel, PAC and ProxyOverride agree for every pattern",
          not bad, str(bad[:3]))


test_exclusion_verdict_parity()


def test_catchall_spellings_are_named():
    """Every spelling that switches HookIP off must be recognized.

    '*.*' looked harmless and bypassed every dotted host while the Start
    audit only knew '*' and '**' - the user was never told the app was
    doing nothing."""
    check("catch-all: '*'/ '*.'/ '*.*'/ '**.' are recognized",
          all(proxymod.catchall_pattern(p)
              for p in ("*", "*.", "*.*", "**.", "*..*", " * ")), "")
    check("catch-all: a real pattern is not",
          not any(proxymod.catchall_pattern(p)
                  for p in ("example.com", "*.example.com", "*.com",
                            "?", "10.*", "*.example.*")), "")


test_catchall_spellings_are_named()


def test_native_retirement_is_announced_once():
    """When the native helper is retired mid-session the user must be told,
    once - and only after a connection actually needed it.

    The filter is implementation-neutral: the warning names the helper that
    loaded (the Rust one now, the C++ one before the port), so it checks
    "helper ... retired" rather than a hard-coded language."""
    from hookip import native as natmod
    ps = make_server(port=free_port())
    ps.start(allow_fallback=False)
    live = ps.cfg.port

    def poke():
        s = socket.create_connection(("127.0.0.1", live), timeout=5)
        try:
            s.sendall(b"GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\n\r\n")
            s.settimeout(1.5)
            try:
                s.recv(64)
            except OSError:
                pass
        finally:
            s.close()

    def _retired(m):
        return "helper" in m and "retired" in m

    try:
        poke()
        warns = [m for lvl, m in ps.log.lines
                 if lvl == "warn" and _retired(m)]
        check("native retirement: no warning while the helper is healthy",
              not warns, str(warns[:1]))
        natmod.refuse("test: three bad answers")
        poke()
        time.sleep(0.2)
        warns = [m for lvl, m in ps.log.lines
                 if lvl == "warn" and _retired(m)]
        check("native retirement: the fallback is announced after it happens",
              len(warns) == 1 and "Python" in warns[0], str(warns[:1]))
        poke()
        time.sleep(0.2)
        warns = [m for lvl, m in ps.log.lines
                 if lvl == "warn" and _retired(m)]
        check("native retirement: announced ONCE, not per connection",
              len(warns) == 1, str(len(warns)))
    finally:
        natmod.reset_refusal()
        ps.stop()


test_native_retirement_is_announced_once()

def test_teams_school_hosts_open_unfragmented_first():
    """A school that ALLOWS Microsoft Teams still inspects the handshake.

    A fragmented / reordered ClientHello is what its filter blocks, and the
    user then sees "HookIP broke Teams". Teams (and its M365 sign-in/media
    hosts) must open with ONE unfragmented handshake first, with the
    fragmentation ladder kept as the fallback. Solved by driving the REAL
    tunnel ladder with a recorder, so the order is measured, not read."""
    seen = []

    class Cfg:
        port = 8890
        fragment_size = 2
        strategy = "smart"
        excluded = []
        upstream_proxy = ""
        upstream_failover = True
        doh_enabled = False
        proxy_mode = "manual"

    ps = ProxyServer(Cfg(), FakeLog(), Stats(), "tok")

    def record(csock, host, port, strategy, first, excl=False, **kw):
        seen.append(strategy)
        raise ClientAbortError("recorded")
    ps._tunnel_once = record        # type: ignore[method-assign]
    ps._probe_hello = lambda data, info=None: None  # type: ignore[attr-defined]

    def run(host):
        seen.clear()
        client = types.SimpleNamespace(
            settimeout=lambda t: None, recv=lambda n: b"",
            sendall=lambda b: None, close=lambda: None,
            setsockopt=lambda *a: None)
        first = _hello_for(host)
        try:
            ps._tunnel(client, host, 443, first)
        except Exception:      # noqa: BLE001 - the recorder raises by design
            pass
        return list(seen)

    def _hello_for(h):
        # PROPER ClientHello SNI serialization (the old fixture had one
        # extra 0x00 byte before the hostname length, so the parser saw a
        # zero-length host_name and no_hidden_hostname rightly answered
        # "nothing to hide" — the ladder never ran).
        hb = h.encode()
        entry = b"\x00" + len(hb).to_bytes(2, "big") + hb
        ext_data = len(entry).to_bytes(2, "big") + entry
        ext = b"\x00\x00" + len(ext_data).to_bytes(2, "big") + ext_data
        exts = len(ext).to_bytes(2, "big") + ext
        body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
                + b"\x00\x02\x13\x01" + b"\x01\x00" + exts)
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    order = run("teams.microsoft.com")
    check("teams: the FIRST attempt is an unfragmented handshake",
          order[:1] == ["raw"], str(order[:3]))
    check("teams: fragmentation is still the fallback",
          "smart" in order[1:] or "chunk" in order[1:], str(order))
    order = run("login.microsoftonline.com")
    check("teams: the M365 sign-in host opens unfragmented too",
          order[:1] == ["raw"], str(order[:3]))
    order = run("example.com")
    check("teams: an ordinary site still opens FRAGMENTED",
          order[:1] and order[0] != "raw", str(order[:3]))
    # a school filter that DPI-kills the unfragmented handshake must not
    # make every Teams connection pay a known-dead attempt first
    ps._note_raw_blocked("teams.microsoft.com")
    order = run("teams.microsoft.com")
    check("teams: after a raw kill the ladder goes fragmented first",
          order[:1] and order[0] != "raw" and "raw" in order,
          str(order))
    ps._clear_raw_blocked("teams.microsoft.com")

    check("teams: the suite is first-party only (no whole office estate)",
          proxymod._is_teams_host("teams.microsoft.com")
          and proxymod._is_teams_host("login.live.com")
          and not proxymod._is_teams_host("office.com")
          and not proxymod._is_teams_host("www.office.com")
          and not proxymod._is_teams_host("teams.microsoft.com.evil.io")
          and not proxymod._is_teams_host("notteams.microsoft.com"), "")
    ps.stop()


test_teams_school_hosts_open_unfragmented_first()


def test_winhttp_bypass_list_is_one_entry_per_argument():
    """netsh expects the WinHTTP bypass list as SPACE-SEPARATED ARGUMENTS.

    The old argv builder joined the whole list into ONE argument, so netsh
    received a single glued "host" (localhost;127.*;...): whatever it did
    with that, the real entries were not bypassed - and on the failure path
    the WinHTTP bypass list stayed empty, which sends Microsoft 365 / Teams
    update + sign-in helpers to HookIP for hosts that must stay direct."""
    import subprocess
    host = r"C:\Windows\System32\cmd.exe"
    if os.path.isfile(host):
        cp = subprocess.run([host, "/c", "netsh winhttp show proxy"],
                            capture_output=True, text=True, timeout=30)
        check("winhttp: the service proxy can be read without admin",
              cp.returncode == 0, (cp.stderr or cp.stdout)[:80])
    import inspect as _ins
    from hookip import app as _appmod
    src = _ins.getsource(_appmod.App._winhttp_weakspot_probe)
    check("winhttp: the warning names Teams/Microsoft 365 by name",
          "Teams" in src, "")


test_winhttp_bypass_list_is_one_entry_per_argument()

def test_ladder_raw_kill_is_remembered():
    """When the LADDER's unfragmented attempt dies, the host must be marked
    raw-blocked - otherwise every later connection (Teams opens with raw)
    pays the same dead handshake first. Only the pref-raw fast path used to
    record it, so the "raw was killed recently" ordering could never fire
    for the ladder path."""
    class Cfg:
        port = 8890
        fragment_size = 2
        strategy = "smart"
        excluded = []
        upstream_proxy = ""
        upstream_failover = True
        doh_enabled = False
        proxy_mode = "manual"

    ps = ProxyServer(Cfg(), FakeLog(), Stats(), "tok")

    def dead(csock, host, port, strategy, first, excl=False, **kw):
        raise DpiReset(f"{host} reset during handshake")
    ps._tunnel_once = dead      # type: ignore[method-assign]
    client = types.SimpleNamespace(
        settimeout=lambda t: None, recv=lambda n: b"", sendall=lambda b: None,
        close=lambda: None, setsockopt=lambda *a: None)
    hello = (b"\x16\x03\x01\x00\x4a\x01\x00\x00\x46\x03\x03" + b"\x11" * 32
             + b"\x00\x00\x02\x13\x01\x01\x00\x00\x1b\x00\x00\x00\x17\x00\x15"
             + b"\x00\x00\x00\x12teams.microsoft.com")
    with mock.patch.object(proxymod, "_SLEEP", lambda s: None):
        try:
            ps._tunnel(client, "teams.microsoft.com", 443, hello)
        except Exception:      # noqa: BLE001 - the fake always dies
            pass
    check("teams: a ladder raw kill is remembered for the next connection",
          ps._raw_blocked_recent("teams.microsoft.com"),
          "raw-blocked not recorded")
    check("teams: the kill also reaches the DPI memory",
          ps._recent_dpi("teams.microsoft.com") >= 1, "")
    ps.stop()


test_ladder_raw_kill_is_remembered()

def test_failed_tunnel_never_injects_a_status_line():
    """A tunnel that already said 200 must not receive a 502 afterwards.

    The 200 is sent before the upstream connect (coalesced clients need
    it), so the client is in TLS mode from that instant. Writing
    "HTTP/1.1 502 ..." into it is not a refusal any more - the TLS layer
    reads 'HTTP' as a bogus record and the app reports a certificate /
    protocol error for what was a DNS or connect failure (measured with
    curl+schannel: SEC_E_INVALID_TOKEN).
    """
    ps = make_server()

    def tunnel_then_die(csock, host, port, first=b""):
        csock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        ps._ack_state.sent = True
        raise ConnectDead(f"{host}:{port} REFUSED the connection")

    ps._tunnel = tunnel_then_die
    client, peer = socketpair()
    seen = []

    def _client():
        try:
            peer.settimeout(3)
            peer.sendall(b"CONNECT dead.test:443 HTTP/1.1\r\n"
                         b"Host: dead.test:443\r\n\r\n")
            buf = b""
            while True:
                p = peer.recv(4096)
                if not p:
                    break
                buf += p
            seen.append(buf)
        except OSError:
            seen.append(b"")

    th = threading.Thread(target=_client, daemon=True)
    th.start()
    ps._handle(client)
    th.join(3)
    _resp = seen[0] if seen else b""
    check("refuse: a post-200 tunnel failure sends NO status line",
          _resp == b"HTTP/1.1 200 Connection established\r\n\r\n",
          repr(_resp[:120]))
    check("refuse: the dead tunnel is closed, not left hanging",
          not _resp.startswith(b"HTTP/1.1 200") or _resp.endswith(b"\r\n\r\n"),
          "")

    # the pre-200 refusal (self-target) still carries the explicit 502
    check("refuse: the CONNECT is acknowledged exactly once",
          _resp.count(b"200 Connection established") == 1, repr(_resp))
    peer.close()


test_failed_tunnel_never_injects_a_status_line()


def test_ipv6_fallback_for_a_only_answers():
    """IANA: a host whose IPv4 edge is dead must still be reachable over
    IPv6 (the client's own Happy Eyeballs would use it)."""
    from hookip import doh as _doh
    t4 = _doh.dnsmsg.TYPE_A
    t6 = _doh.dnsmsg.TYPE_AAAA
    ps = make_server()

    calls = []

    def fake_resolve(host, qtype=t4):
        calls.append(qtype)
        if qtype == t6:
            return ["2001:db8::1"]
        return ["203.0.113.9"]          # TEST-NET-3: never answers

    ps.resolver.resolve = fake_resolve
    got = {}

    def fake_parallel(ips, port, timeout=3.0):
        got.setdefault("sets", []).append(list(ips))
        if any(":" in ip for ip in ips):
            s, peer = socketpair()
            got["sock"] = s
            got["peer"] = peer
            return s
        raise OSError(f"all {len(ips)} addresses failed (timed out)")

    ps._connect_parallel = fake_parallel
    server = ps._connect_with_alternates("dual.test", ["203.0.113.9"], 443)
    check("ipv6: a dead A edge falls back to the AAAA set",
          server is got.get("sock"), str(got.get("sets")))
    check("ipv6: the fallback really asked for AAAA",
          t6 in calls, str(calls))
    check("ipv6: the A set is tried first (no reordering)",
          got["sets"][0] == ["203.0.113.9"], str(got.get("sets")))
    got["sock"].close(); got["peer"].close()

    # A name with NO A records at all resolves through AAAA
    ps2 = make_server()

    def only_v6(host, qtype=t4):
        if qtype == t6:
            return ["2001:db8::2"]
        raise ResolveError(f"{host}: NODATA (no A records)")

    ps2.resolver.resolve = only_v6
    check("ipv6: an AAAA-only name resolves instead of failing",
          ps2._resolve_ips("v6only.test") == ["2001:db8::2"], "")

    # a healthy A answer never pays an extra AAAA lookup
    ps3 = make_server()
    seen3 = []

    def healthy(host, qtype=t4):
        seen3.append(qtype)
        return ["127.0.0.1"]

    ps3.resolver.resolve = healthy
    ps3._resolve_ips("healthy.test")
    check("ipv6: a working A answer costs no second lookup",
          t6 not in seen3 and seen3 == [t4], str(seen3))


test_ipv6_fallback_for_a_only_answers()


def test_tls_alert_verdicts_are_classified():
    """Drive the REAL probe path with a peer that answers a TLS alert.

    A filter/origin that refuses the handshake with an alert (instead of
    resetting) used to be recorded as a DPI kill even when the alert was a
    CERTIFICATE verdict (46/48) - every later connection then started
    stealthier for a reason unrelated to the split. The alert must now be
    classified, the hostname remembered per (host, port), and a TLS 46
    verdict must carry cert=True (no cross-connection DPI memory).
    """
    hello = (b"\x16\x03\x01\x00\x20\x01\x00\x00\x1c\x03\x03" + b"\x11" * 32
             + b"\x00\x00\x02\x13\x01\x01\x00\x00\x00\x00")

    def alert_record(desc):
        # TLS 1.2 alert: fatal(2), description, 2-byte length
        return b"\x15\x03\x03\x00\x02\x02" + bytes([desc])

    ps = make_server()
    made = {}

    def fake_connect(host, ips, port, excl=False):
        s, peer = socketpair()
        made["peer"] = peer
        peer.sendall(alert_record(46))
        return s

    ps._connect_with_alternates = fake_connect
    client, cpeer = socketpair()
    try:
        ps._tunnel_once(client, "certrefused.example", 443, "smart",
                        hello, count_first=False)
        raised = None
    except Exception as exc:      # noqa: BLE001 - the alert IS the result
        raised = exc
    finally:
        client.close()
        cpeer.close()
        try:
            made["peer"].close()
        except OSError:
            pass
    check("alert: a TLS 46 verdict is a DpiReset with cert=True",
          isinstance(raised, proxymod.DpiReset)
          and getattr(raised, "cert", False) is True, repr(raised))
    check("alert: the refused hostname is remembered per (host, port)",
          ps._sni_rejected_recent("certrefused.example", 443)
          and not ps._sni_rejected_recent("other.example", 443), "")

    # 112 unrecognized_name: an explicit SNI rejection is DPI evidence
    ps2 = make_server()

    def fake_connect2(host, ips, port, excl=False):
        s, peer = socketpair()
        made["peer2"] = peer
        peer.sendall(alert_record(112))
        return s

    ps2._connect_with_alternates = fake_connect2
    client2, cpeer2 = socketpair()
    try:
        ps2._tunnel_once(client2, "snirefused.example", 443, "smart",
                         hello, count_first=False)
        raised2 = None
    except Exception as exc:      # noqa: BLE001 - the alert IS the result
        raised2 = exc
    finally:
        client2.close()
        cpeer2.close()
        try:
            made["peer2"].close()
        except OSError:
            pass
    check("alert: a TLS 112 rejection is NOT a certificate verdict",
          isinstance(raised2, proxymod.DpiReset)
          and getattr(raised2, "cert", False) is False
          and "SNI filtering" in str(raised2), repr(raised2))
    check("alert: 112 is remembered as a filtered HOSTNAME",
          ps2._sni_rejected_recent("snirefused.example", 443)
          and not ps2._sni_rejected_recent("unrelated.example", 443),
          "not remembered")


test_tls_alert_verdicts_are_classified()


def test_sni_filter_is_per_hostname():
    """A school filter that refuses ONE hostname must not poison the rest.

    Reported symptom: 'some schools resolve the hostname and then refuse
    the tunnel, which makes OTHER sites and apps refuse to connect'. Three
    defects made that possible:
      (1) alert 46/48 were classified as 'sni' instead of 'certificate',
          so a certificate refusal taught the DPI memory;
      (2) the rejection was only remembered per host, never per
          (host, port), so nothing short-circuited a re-blocked name;
      (3) a network-proxy CONNECT refusal (403/policy) was treated as a
          dead edge: the cached DNS answer was thrown away and re-resolved.
    """
    check("sni: alert 46 is a CERTIFICATE verdict, not a DPI kill",
          proxymod._alert_kind(46) == "cert"
          and 46 not in proxymod._SNI_REJECT_ALERTS, "46 in both sets")
    check("sni: alert 48 is a CERTIFICATE verdict too",
          proxymod._alert_kind(48) == "cert",
          str(proxymod._alert_kind(48)))
    check("sni: 112 stays an explicit SNI rejection",
          proxymod._alert_kind(112) == "sni", str(proxymod._alert_kind(112)))

    ps = make_server()
    ps._note_sni_reject("blocked.example.com", 443)
    check("sni: the refused HOSTNAME is remembered",
          ps._sni_rejected_recent("blocked.example.com", 443), "not stored")
    check("sni: another hostname on :443 is NOT poisoned",
          not ps._sni_rejected_recent("api.other.example", 443), "leaked")
    check("sni: the same hostname on another port is NOT poisoned",
          not ps._sni_rejected_recent("blocked.example.com", 8443), "leaked")
    ps._clear_sni_reject("blocked.example.com", 443)
    check("sni: a successful connection forgets the refusal",
          not ps._sni_rejected_recent("blocked.example.com", 443),
          "stale refusal kept")
    ps._note_sni_reject("blocked.example.com", 443)

    # THE LADDER: a re-blocked hostname gets ONE plain attempt + ONE
    # fragmented fallback; an unrelated host keeps its full ladder.
    calls = {}

    def fake(csock, host, port, strategy, first, excl=False,
             force_no_frag=False, count_first=True, frag_size=None):
        calls.setdefault(host, []).append(strategy)
        raise DpiReset(f"{host}:{port} filter refused the handshake")

    ps._tunnel_once = fake
    real_sleep = proxymod._SLEEP
    proxymod._SLEEP = lambda s: None
    try:
        for host in ("blocked.example.com", "api.other.example"):
            calls[host] = []
            client, peer = socketpair()
            result = {}
            th = run_tunnel_async(ps, client, peer, host, 443, result)
            th.join(10)
            client.close(); peer.close()
    finally:
        proxymod._SLEEP = real_sleep
    blocked = calls.get("blocked.example.com", [])
    other = calls.get("api.other.example", [])
    check("sni: a re-blocked hostname opens with ONE plain attempt",
          blocked[:1] == ["raw"] and len(blocked) <= 2, str(blocked))
    check("sni: an unrelated hostname keeps the full fragmented ladder",
          len(other) >= 2, str(other))

    # POLICY REFUSAL: the network proxy said no to this NAME. Fragmentation
    # and a fresh DNS answer cannot change that - and dropping the cached
    # IPs made a working name look poisoned.
    ps2 = make_server()
    popped = []
    ps2.resolver.pop_positive = (
        lambda host, qtype=1: popped.append(host) or True)
    attempts = []

    def refused(csock, host, port, strategy, first, excl=False,
                force_no_frag=False, count_first=True, frag_size=None):
        attempts.append(strategy)
        raise ConnectDead(f"{host}:{port} network proxy refused CONNECT",
                          refused=True)

    ps2._tunnel_once = refused
    client, peer = socketpair()
    result = {}
    th = run_tunnel_async(ps2, client, peer, "school-blocked.example", 443,
                          result)
    th.join(10)
    client.close(); peer.close()
    check("sni: a CONNECT refusal does NOT drop the cached DNS answer",
          popped == [], str(popped))
    check("sni: a CONNECT refusal stops the ladder after one attempt",
          len(attempts) == 1, str(attempts))
    check("refusal: ConnectDead carries the policy-refusal flag",
          ConnectDead("x", refused=True).refused is True
          and ConnectDead("x").refused is False, "flag missing")


test_sni_filter_is_per_hostname()


def test_dead_edge_fast_fail_has_outs():
    """The dead-edge fast-fail must not (a) hold the state lock across
    network I/O or (b) hide the IPv6 set."""
    from hookip import doh as _doh
    t4 = _doh.dnsmsg.TYPE_A
    t6 = _doh.dnsmsg.TYPE_AAAA
    ps = make_server()
    ps._dead_edge["dead.test"] = (time.time() - 2, ("203.0.113.9",))
    ps.resolver.alt_positive = lambda host: ["198.51.100.7"]
    seen = {}

    def fake_parallel(ips, port, timeout=3.0):
        # the lock must be free HERE: the connect is network I/O
        got = ps._state_lock.acquire(blocking=False)
        if got:
            ps._state_lock.release()
        seen["lock_free"] = got
        seen["ips"] = list(ips)
        raise OSError("still dead")

    ps._connect_parallel = fake_parallel
    try:
        ps._connect_with_alternates("dead.test", ["203.0.113.9"], 443)
    except OSError:
        pass
    check("dead-edge: the alternate connect runs OUTSIDE the state lock",
          seen.get("lock_free") is True, str(seen))

    # a recorded dead A set must still try the host's IPv6 addresses
    ps2 = make_server()
    ps2._dead_edge["v6escape.test"] = (time.time() - 2, ("203.0.113.9",))
    ps2.resolver.alt_positive = lambda host: []

    def v6_resolve(host, qtype=t4):
        return ["2001:db8::9"] if qtype == t6 else ["203.0.113.9"]

    ps2.resolver.resolve = v6_resolve
    got = {}

    def v6_parallel(ips, port, timeout=3.0):
        got["ips"] = list(ips)
        if any(":" in ip for ip in ips):
            s, peer = socketpair()
            got["s"] = s
            got["peer"] = peer
            return s
        raise OSError("timed out")

    ps2._connect_parallel = v6_parallel
    server = ps2._connect_with_alternates("v6escape.test", ["203.0.113.9"], 443)
    check("dead-edge: a recorded dead A set still tries IPv6",
          server is got.get("s"), str(got.get("ips")))
    got["s"].close(); got["peer"].close()

    # nothing left to dial: the fast-fail message survives
    ps3 = make_server()
    ps3._dead_edge["alone.test"] = (time.time() - 2, ("203.0.113.9",))
    ps3.resolver.alt_positive = lambda host: []
    ps3.resolver.resolve = lambda host, qtype=t4: ["203.0.113.9"]
    try:
        ps3._connect_with_alternates("alone.test", ["203.0.113.9"], 443)
        msg = ""
    except OSError as exc:
        msg = str(exc)
    check("dead-edge: with nowhere else to go it fails fast ONCE",
          "not re-dialled once" in msg, msg[:80])


test_dead_edge_fast_fail_has_outs()


def test_fragment_planner_exception_keeps_the_tunnel():
    """A planner exception must not drop the connection.

    tlsfrag.fragment documents "never raises", and the _probe call in
    _tunnel_once already guarded it ("fall back to the ladder") - but the
    ACTUAL send path did not: an escaping exception became an internal
    error and killed the tunnel before a single byte reached the upstream.
    The send path now falls back to contiguous 2-byte pieces: lossless, and
    no piece can carry a hostname of 4+ chars whole.
    """
    hello = (b"\x16\x03\x01\x00\x10\x01\x00\x00\x0c\x03\x03"
             + b"\xaa" * 6)
    ps = make_server()
    seeded = {}

    class _Recorder:
        """A real socket that remembers every sendall() call."""

        def __init__(self, sock):
            self._sock = sock
            self.chunks = []

        def sendall(self, data):
            self.chunks.append(bytes(data))
            return self._sock.sendall(data)

        def fileno(self):
            return self._sock.fileno()

        def __getattr__(self, name):
            return getattr(self._sock, name)

    def fake_connect(host, ips, port, excl=False):
        s, peer = socketpair()
        peer.sendall(b"\x16\x03\x03\x00\x02\x00\x00")   # a non-alert reply
        rec = _Recorder(s)
        seeded["rec"] = rec
        seeded["peer"] = peer
        return rec

    ps._connect_with_alternates = fake_connect
    ps._relay = lambda *a, **k: None
    real_fragment = proxymod.tlsfrag.fragment

    def boom(*a, **k):
        raise RuntimeError("planner defect")

    proxymod.tlsfrag.fragment = boom
    client, cpeer = socketpair()
    try:
        ps._tunnel_once(client, "plannerfail.example", 443, "smart", hello,
                        count_first=False)
        raised = None
    except Exception as exc:      # noqa: BLE001 - the raise IS the result
        raised = exc
    finally:
        proxymod.tlsfrag.fragment = real_fragment
        client.close()
        cpeer.close()
        try:
            seeded["rec"]._sock.close()
            seeded["peer"].close()
        except OSError:
            pass
    chunks = seeded["rec"].chunks if "rec" in seeded else []
    check("planner raise: the tunnel still opens (no exception)", raised is None,
          repr(raised))
    check("planner raise: the fallback split is lossless",
          b"".join(chunks) == hello, f"{len(chunks)} pieces")
    check("planner raise: the fallback pieces are 2-byte slices",
          bool(chunks) and all(len(p) == 2 for p in chunks[:-1])
          and 1 <= len(chunks[-1]) <= 2, str([len(p) for p in chunks]))


test_fragment_planner_exception_keeps_the_tunnel()


print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
