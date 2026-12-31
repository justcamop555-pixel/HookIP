"""Running-proxy truth audit regressions.

Every check here guards a promise the RUNNING proxy makes to the user
and a defect that made the promise false in reality:

  - the CONNECT acknowledgement is synchronous and NEVER followed by a
    status line inside the tunnel;
  - malformed CONNECT / HTTP targets are rejected instead of being sent
    to the resolver as part of a hostname;
  - restricted networks (an upstream proxy is configured) pause user
    exclusions and the built-in direct hosts consistently in the PAC,
    the Windows bypass list and the CLI NO_PROXY;
  - what the app says about exclusions, failover and machine policy in
    that mode (and while policy blocks HookIP) matches what it does;
  - network-change re-detection reads the original pre-HookIP snapshot,
    not HookIP's own loopback values;
  - a zero-length SNI host_name means "no hostname to hide";
  - a DoH upstream CONNECT accepts a valid status line without a reason
    phrase and still falls back to direct on a bad one.

No real network, no registry writes, no Tk root. Run:
  python tests/test_running_truth.py
"""
import json
import os
import socket
import sys
import tempfile
import types
import unittest.mock as mock
from typing import Any, Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import doh as dohmod  # noqa: E402
from hookip import proxy as proxymod  # noqa: E402
from hookip import tlsfrag  # noqa: E402
from hookip import winproxy as wpx  # noqa: E402
from hookip.proxy import ProxyServer, Stats  # noqa: E402

RESULTS: list[tuple[str, bool]] = []


def check(name: str, cond: object, extra: object = "") -> None:
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL"), name, extra, flush=True)


class FakeLog:
    def __init__(self) -> None:
        self.lines: list[tuple[str, str]] = []

    def _w(self, lvl: str) -> Callable[..., None]:
        def f(msg: object, *a: object, **k: object) -> None:
            self.lines.append((lvl, str(msg)))
        return f

    debug = property(lambda self: self._w("debug"))
    info = property(lambda self: self._w("info"))
    ok = property(lambda self: self._w("ok"))
    warn = property(lambda self: self._w("warn"))
    error = property(lambda self: self._w("error"))
    verbose = False


def make_proxy(port: int = 9410, **cfg_over: object) -> ProxyServer:
    cfg = types.SimpleNamespace(
        port=port, fragment_size=2, strategy="smart",
        excluded=[], doh_enabled=False, proxy_mode="manual",
        upstream_proxy="", upstream_failover=True)
    for k, v in cfg_over.items():
        setattr(cfg, k, v)
    ps = ProxyServer(cfg, FakeLog(), Stats(), "tok123")
    ps.HELLO_FIRST_TIMEOUT = 0.05
    ps.HELLO_TAIL_TIMEOUT = 0.05
    ps.HELLO_TIMEOUT_443 = 0.05
    ps.HELLO_TIMEOUT_PLAIN = 0.05
    return ps


class CaptureSock:
    """Minimal client socket for driving ProxyServer._handle / _plain_http."""
    def __init__(self, incoming: bytes = b"") -> None:
        self._in = [incoming]
        self.sent: list[bytes] = []
        self.closed = False
        self.timeout: float | None = None

    def settimeout(self, t: float | None) -> None:
        self.timeout = t

    def setsockopt(self, *a: object) -> None:
        pass

    def recv(self, n: int) -> bytes:
        return self._in.pop(0) if self._in else b""

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def shutdown(self, how: int) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    def data(self) -> bytes:
        return b"".join(self.sent)


def test_connect_ack_is_synchronous_and_never_followed_by_502() -> None:
    ps = make_proxy()
    sock = CaptureSock(
        b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n"
        b"Host: 127.0.0.1:1\r\n\r\n")
    try:
        ps._handle(sock)  # type: ignore[arg-type]
    except Exception:      # noqa: BLE001 - handler is expected to swallow
        pass
    out = sock.data()
    check("running: CONNECT gets its 200 immediately",
          out.count(b"HTTP/1.1 200 Connection established\r\n\r\n") == 1,
          repr(out[:160]))
    check("running: no 502 is ever written into the acknowledged tunnel",
          b"HTTP/1.1 502" not in out and b"X-HookIP-Refused" not in out,
          repr(out[:200]))
    check("running: stats stay balanced after a failed acknowledged tunnel",
          ps.stats.active == 0, f"active={ps.stats.active}")

    bad = CaptureSock(b"CONNECT example.com:abc HTTP/1.1\r\n\r\n")
    try:
        ps._handle(bad)  # type: ignore[arg-type]
    except Exception:      # noqa: BLE001
        pass
    check("running: malformed CONNECT port is never acknowledged",
          b"200 Connection established" not in bad.data(), repr(bad.data()))
    check("running: malformed CONNECT port gets HTTP 400, not empty reply",
          bad.data().startswith(b"HTTP/1.1 400"), repr(bad.data()[:80]))
    bad_host = CaptureSock(b"CONNECT bad/host:443 HTTP/1.1\r\n\r\n")
    try:
        ps._handle(bad_host)  # type: ignore[arg-type]
    except Exception:      # noqa: BLE001
        pass
    check("running: malformed CONNECT host gets HTTP 400, not empty reply",
          bad_host.data().startswith(b"HTTP/1.1 400"),
          repr(bad_host.data()[:80]))
    check("running: malformed CONNECT leaves active stats at zero",
          ps.stats.active == 0, f"active={ps.stats.active}")


def test_target_parsing_helpers() -> None:
    split = proxymod._split_absolute_target
    check("target: userinfo is stripped and host:port kept",
          split("http://user:pass@example.com:8080/path?x=1#frag")
          == ("http", "example.com:8080", "/path?x=1#frag"),
          str(split("http://user:pass@example.com:8080/path?x=1#frag")))
    check("target: query directly after the authority becomes the tail",
          split("http://example.com?x=1") == ("http", "example.com", "?x=1"),
          str(split("http://example.com?x=1")))
    check("target: fragment directly after the authority is a tail",
          split("http://example.com#f") == ("http", "example.com", "#f"),
          str(split("http://example.com#f")))
    check("target: non-absolute or empty authority is rejected",
          split("example.com:443") is None and split("http://") is None,
          f"{split('example.com:443')!r} {split('http://')!r}")

    valid = proxymod._valid_authority_host
    check("authority: normal names and addresses are accepted",
          valid("example.com") and valid("127.0.0.1")
          and valid("2001:db8::1") and valid("xn--bcher-kva.example"),
          "")
    check("authority: delimiters and whitespace are rejected",
          all(not valid(x) for x in (
              "example.com/path", "example.com?x=1", "example.com#f",
              "user@example.com", "host\\path", "[::1]", "a b",
              "bad\x00host")), "")

    check("host:port: non-numeric and empty port are caller-rejected (0)",
          proxymod._parse_hostport("example.com:abc", 443) == ("example.com", 0)
          and proxymod._parse_hostport("example.com:", 443) == ("example.com", 0)
          and proxymod._parse_hostport("[::1]:443", 80) == ("::1", 443), "")

    check("loopback helper: names and addresses, not substrings",
          all(proxymod._is_loopback_host(x) for x in (
              "localhost", "a.localhost", "127.0.0.1", "::1", "[::1]",
              "0.0.0.0", "::"))
          and not any(proxymod._is_loopback_host(x) for x in (
              "localhost.evil.com", "128.0.0.1", "10.0.0.1",
              "not::1", "localhost:8080")), "")


def test_plain_http_target_attribution_and_rejection() -> None:
    ps = make_proxy()
    sock = CaptureSock()
    try:
        ps._plain_http(  # type: ignore[arg-type]
            sock, b"GET http://user:pw@127.0.0.1:1/path?q=1#frag HTTP/1.1\r\n\r\n",
            "GET", "http://user:pw@127.0.0.1:1/path?q=1#frag", {})
    except Exception:      # noqa: BLE001 - connection refused by design
        pass
    check("plain HTTP: host attribution comes from the parsed authority",
          "127.0.0.1" in ps.stats.domains and "user" not in ps.stats.domains,
          str(list(ps.stats.domains)))
    check("plain HTTP: query/fragment never become part of the host",
          all("?" not in h and "#" not in h and "@" not in h
              for h in ps.stats.domains), str(list(ps.stats.domains)))

    bad = CaptureSock()
    try:
        ps._plain_http(  # type: ignore[arg-type]
            bad, b"GET http://bad host/ HTTP/1.1\r\n\r\n", "GET",
            "http://bad host/", {})
    except ValueError:
        pass
    except Exception:      # noqa: BLE001
        pass
    check("plain HTTP: a malformed authority gets 400 and is not dialled",
          b"400 Bad Request" in bad.data()
          and "bad host" not in ps.stats.domains,
          repr(bad.data()[:80]) + " domains=" + str(list(ps.stats.domains)))

    for scheme in ("https", "ftp"):
        ps_scheme = make_proxy()
        scheme_sock = CaptureSock()
        scheme_err = ""
        target = f"{scheme}://127.0.0.1:1/x"
        try:
            ps_scheme._plain_http(  # type: ignore[arg-type]
                scheme_sock, f"GET {target} HTTP/1.1\r\n\r\n".encode(),
                "GET", target, {})
        except ValueError as exc:
            scheme_err = str(exc)
        except Exception as exc:      # noqa: BLE001 - refused by old code
            scheme_err = "wrong exception: " + repr(exc)
        check(f"plain HTTP: a {scheme}:// target gets 400, not dialled as HTTP",
              b"400 Bad Request" in scheme_sock.data()
              and "unsupported URI scheme" in scheme_err
              and "127.0.0.1" not in ps_scheme.stats.domains,
              repr(scheme_sock.data()[:60]) + " err=" + scheme_err
              + " domains=" + str(list(ps_scheme.stats.domains)))


def test_pac_restricted_and_exclusion_parity() -> None:
    ps = make_proxy(port=9410, upstream_proxy="corp.local:8080",
                    excluded=["example.com", "https://pasted.test/a;b"])
    sock = CaptureSock()
    ps._serve_pac(sock)  # type: ignore[arg-type]
    pac = sock.data().split(b"\r\n\r\n", 1)[1].decode()
    check("PAC restricted: built-in direct hosts are not served DIRECT",
          "deepai.org" not in pac and "kmbaragona" not in pac, pac[:300])
    check("PAC restricted: user exclusions are not served DIRECT",
          "example.com" not in pac and "pasted.test" not in pac, pac[:300])
    check("PAC restricted: the network proxy is the middle fallback",
          "PROXY 127.0.0.1:9410; PROXY corp.local:8080; DIRECT" in pac,
          pac[-240:])

    ps6 = make_proxy(port=9411, upstream_proxy="[2001:db8::5]:8080")
    s6 = CaptureSock()
    ps6._serve_pac(s6)  # type: ignore[arg-type]
    pac6 = s6.data().split(b"\r\n\r\n", 1)[1].decode()
    check("PAC restricted: IPv6 upstream fallback is bracketed",
          "PROXY [2001:db8::5]:8080; DIRECT" in pac6, pac6[-200:])

    ps_loop = make_proxy(port=9412, upstream_proxy="[::1]:8899")
    sl = CaptureSock()
    ps_loop._serve_pac(sl)  # type: ignore[arg-type]
    pacl = sl.data().split(b"\r\n\r\n", 1)[1].decode()
    check("PAC restricted: a loopback upstream is never offered",
          "PROXY [::1]" not in pacl and "PROXY 127.0.0.1:9412; DIRECT" in pacl,
          pacl[-200:])

    ps_open = make_proxy(port=9413, excluded=[
        "https://example.com/a;b", "bad;pat.test", "good.test"])
    so = CaptureSock()
    ps_open._serve_pac(so)  # type: ignore[arg-type]
    paco = so.data().split(b"\r\n\r\n", 1)[1].decode()
    check("PAC open: built-in direct hosts are served again",
          "deepai.org" in paco and "kmbaragona" in paco, "")
    check("PAC open: pasted URL with ';' in its path normalizes to the host",
          "host == 'example.com'" in paco, paco[:400])
    check("PAC open: a ';' that survives normalization is still rejected",
          "bad;pat.test" not in paco and "host == 'good.test'" in paco, "")
    check("PAC open: the fallback has no upstream chain",
          "PROXY 127.0.0.1:9413; DIRECT" in paco, paco[-160:])


def test_restricted_env_and_bypass_lists() -> None:
    excluded = ["example.com", "https://pasted.test/a;b"]
    open_np = wpx._env_no_proxy(excluded, restricted=False)
    rest_np = wpx._env_no_proxy(excluded, restricted=True)
    check("CLI env open: exclusions and built-in hosts are in NO_PROXY",
          "example.com" in open_np and "pasted.test" in open_np
          and "deepai.org" in open_np, open_np[:300])
    rest_extra = wpx._env_no_proxy(excluded, extra=["corp-bypass.test"],
                                   restricted=True)
    check("CLI env restricted: user exclusions and built-in hosts are left out",
          "example.com" not in rest_np and "pasted.test" not in rest_np
          and "deepai.org" not in rest_np and "kmbaragona" not in rest_np,
          rest_np[:300])
    check("CLI env restricted: the network's own bypass list is left out too",
          "corp-bypass.test" not in rest_extra, rest_extra[:300])
    check("CLI env restricted: loopback and private ranges still bypass",
          "localhost" in rest_np and "127.0.0.1" in rest_np
          and "10.0.0.0/8" in rest_np and "192.168.0.0/16" in rest_np
          and "172.16.0.0/12" in rest_np, rest_np[:220])
    check("CLI env identity: restricted and open NO_PROXY do not match",
          wpx._is_our_env_value("NO_PROXY", rest_np, excluded=excluded,
                                restricted=True)
          and not wpx._is_our_env_value("NO_PROXY", rest_np,
                                        excluded=excluded, restricted=False),
          "")
    check("bypass list open: built-in hosts and user exclusions are present",
          (lambda ps: any("deepai.org" in p for p in ps)
           and any("example.com" in p for p in ps))
          (wpx.bypass_patterns(["example.com"], restricted=False)), "")
    check("bypass list restricted: built-in hosts AND user exclusions omitted",
          wpx.bypass_patterns(["example.com"], restricted=True) == [], "")


def test_network_change_detection_source() -> None:
    snap = {
        "ProxyEnable": 1,
        "ProxyServer": "corp.proxy:8080",
        "ProxyOverride": "*.corp.local",
        "AutoConfigURL": wpx._ABSENT,
        "_hookip": {"port": 8890, "token": "tok123"},
    }
    fd, path = tempfile.mkstemp(suffix=".json", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(snap, fh)
        with mock.patch.object(wpx, "backup_path", return_value=path):
            orig = wpx.original_network_vals()
            check("network change: original backup snapshot is read",
                  orig.get("ProxyServer") == "corp.proxy:8080"
                  and orig.get("ProxyEnable") == 1,
                  str(orig))
            check("network change: absent marker normalizes to None",
                  orig.get("AutoConfigURL") is None, str(orig))
            ours = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8890",
                    "ProxyOverride": "localhost", "AutoConfigURL": None}
            with mock.patch.object(wpx, "read_current", return_value=ours):
                det = wpx.network_proxy_vals(8890, "tok123")
            check("network change: HookIP's own values are never treated as "
                  "the network's proxy",
                  det.get("ProxyServer") == "corp.proxy:8080", str(det))
            foreign = {"ProxyEnable": 1, "ProxyServer": "10.9.8.7:3128",
                       "ProxyOverride": None, "AutoConfigURL": None}
            with mock.patch.object(wpx, "read_current", return_value=foreign):
                det2 = wpx.network_proxy_vals(8890, "tok123")
            check("network change: a foreign live proxy is the freshest source",
                  det2.get("ProxyServer") == "10.9.8.7:3128", str(det2))
            with mock.patch.object(wpx, "read_current", return_value={}):
                det3 = wpx.network_proxy_vals(8890, "tok123")
            check("network change: an empty registry read is not guessed from "
                  "an unrelated backup", det3 == {}, str(det3))
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def test_redetect_receives_network_values() -> None:
    from hookip import app as appmod

    seen: list[Any] = []

    class FakeProxy:
        def reset_upstream_circuit(self) -> None:
            pass

    class Q:
        def __init__(self) -> None:
            self.items: list[Any] = []

        def put(self, item: Any) -> None:
            self.items.append(item)

    a = types.SimpleNamespace(
        running=True, proxy=FakeProxy(), pac_token="tok123",
        cfg=types.SimpleNamespace(upstream_proxy="", port=8890),
        _detected_upstream=None, _ui_queue=Q(), log=FakeLog(),
        _wpad_before_start=True,
        _announce_upstream=lambda found: None)
    sentinel = {"ProxyEnable": 1, "ProxyServer": "orig.lan:8080"}

    def fake_detect(vals: Any, pac: bool = True, **kwargs: Any) -> str:
        seen.append((vals, pac, kwargs))
        return "orig.lan:8080"

    with mock.patch.object(appmod.winproxy, "network_proxy_vals",
                           return_value=sentinel), \
         mock.patch.object(appmod.winproxy, "detect_network_proxy",
                           side_effect=fake_detect):
        appmod.App._redetect_on_network_change(a)  # type: ignore[arg-type]
    check("network change: re-detection receives the original snapshot",
          bool(seen) and seen[0][0] is sentinel, str(seen[:1]))
    check("network change: re-detection keeps the Start-time WPAD snapshot",
          bool(seen) and seen[0][2].get("wpad") is True, str(seen[:1]))
    check("network change: a detected upstream is adopted",
          a.cfg.upstream_proxy == "orig.lan:8080", a.cfg.upstream_proxy)


def test_machine_policy_sets_bypass_pill() -> None:
    from hookip import app as appmod

    calls: list[bool] = []

    def make_fake() -> Any:
        a = types.SimpleNamespace(
            running=True, proxy=None, cfg=types.SimpleNamespace(
                port=8890, proxy_mode="manual", env_proxy=False),
            pac_token="tok123", log=FakeLog(), _live_port=8890,
            _last_vpn_state=None, _bypass_seen=0, _ident_seen=0,
            _policy_guard_at=0.0, _policy_warn_at=0.0,
            _proxy_tamper_reason=lambda cur: "",
            _guard_listener_up=lambda: True,
            _vpn_owns_now=lambda: False,
            _set_bypass_state=lambda on: (
                calls.append(bool(on)), setattr(a, "_bypass_state", bool(on))),
            _status_refresh_now=lambda: None)
        return a

    cur = {"ProxyEnable": 1, "ProxyServer": "127.0.0.1:8890",
           "ProxyOverride": "localhost", "AutoConfigURL": None}
    a = make_fake()
    with mock.patch.object(appmod.winproxy, "read_current",
                           return_value=cur), \
         mock.patch.object(appmod.winproxy, "read_wpad_detect",
                           return_value=False), \
         mock.patch.object(appmod.winproxy, "clear_wpad_bit",
                           return_value=True), \
         mock.patch.object(appmod.winproxy, "machine_proxy_policy",
                           return_value={"blocks_hookip": True}), \
         mock.patch.object(appmod.winproxy, "machine_proxy_policy_note",
                           return_value="a policy PAC outranks per-user"), \
         mock.patch.object(appmod.winproxy, "_read_env_values",
                           return_value={}), \
         mock.patch.object(appmod.winproxy, "_env_record",
                           return_value={}), \
         mock.patch.object(appmod.winproxy, "set_user_env_proxy",
                           return_value=(True, "set")), \
         mock.patch.object(appmod.winproxy, "mask_proxy", lambda p: p):
        appmod.App._system_proxy_guards(a)  # type: ignore[arg-type]
    check("policy: machine policy marks the running pill as bypassed",
          a._bypass_state is True and calls[-1:] == [True],
          f"state={getattr(a, '_bypass_state', None)} calls={calls}")
    check("policy: a bypassed pill's text is not a green Running",
          "bypassed" in appmod.App._pill_text(a).lower(),
          appmod.App._pill_text(a))

    a2 = make_fake()
    a2._policy_block_active = True
    with mock.patch.object(appmod.winproxy, "read_current",
                           return_value=cur), \
         mock.patch.object(appmod.winproxy, "read_wpad_detect",
                           return_value=False), \
         mock.patch.object(appmod.winproxy, "clear_wpad_bit",
                           return_value=True), \
         mock.patch.object(appmod.winproxy, "machine_proxy_policy",
                           return_value={"blocks_hookip": False}), \
         mock.patch.object(appmod.winproxy, "machine_proxy_policy_note",
                           return_value=""), \
         mock.patch.object(appmod.winproxy, "_read_env_values",
                           return_value={}), \
         mock.patch.object(appmod.winproxy, "_env_record",
                           return_value={}), \
         mock.patch.object(appmod.winproxy, "set_user_env_proxy",
                           return_value=(True, "set")), \
         mock.patch.object(appmod.winproxy, "mask_proxy", lambda p: p):
        appmod.App._system_proxy_guards(a2)  # type: ignore[arg-type]
    check("policy: removal of the policy clears the bypass pill",
          a2._bypass_state is False and calls[-1:] == [False],
          f"state={getattr(a2, '_bypass_state', None)} calls={calls}")


def test_zero_length_sni_is_no_hidden_hostname() -> None:
    host = b""
    entry = b"\x00" + len(host).to_bytes(2, "big") + host
    sni_data = len(entry).to_bytes(2, "big") + entry
    ext = (b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
           + b"\x00\x2b\x00\x03\x02\x03\x04")
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
            + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(ext).to_bytes(2, "big") + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    hello = b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs
    info = tlsfrag.parse_client_hello(hello, allow_partial=True)
    check("zero-length SNI: parser does not report a hidden hostname",
          isinstance(info, dict)
          and (info.get("host") in ("", None)
               or info.get("sni_start") == info.get("sni_end")),
          str(info))
    check("zero-length SNI: no_hidden_hostname is True",
          tlsfrag.no_hidden_hostname(hello, info) is True, str(info))
    plans = {s: len(tlsfrag.fragment(hello, s, 2))
             for s in ("smart", "chunk", "random", "coarse")}
    check("zero-length SNI: no strategy splits what has no hostname",
          all(n == 1 for n in plans.values()), str(plans))

    # A non-empty hostname the parser blanks for display (control chars)
    # still has bytes on the wire to hide: it must NOT be declared no-SNI.
    bad = b"bad\nhost"
    entry_bad = b"\x00" + len(bad).to_bytes(2, "big") + bad
    sni_bad = len(entry_bad).to_bytes(2, "big") + entry_bad
    ext_bad = b"\x00\x00" + len(sni_bad).to_bytes(2, "big") + sni_bad
    body_bad = (b"\x03\x03" + b"\x11" * 32 + b"\x00"
                + b"\x00\x02\x13\x01" + b"\x01\x00"
                + len(ext_bad).to_bytes(2, "big") + ext_bad)
    hs_bad = b"\x01" + len(body_bad).to_bytes(3, "big") + body_bad
    hello_bad = b"\x16\x03\x01" + len(hs_bad).to_bytes(2, "big") + hs_bad
    info_bad = tlsfrag.parse_client_hello(hello_bad, allow_partial=True)
    check("zero-length SNI: a blanked non-empty hostname still needs hiding",
          isinstance(info_bad, dict)
          and info_bad.get("sni_start") is not None
          and info_bad.get("sni_start") != info_bad.get("sni_end")
          and tlsfrag.no_hidden_hostname(hello_bad, info_bad) is False,
          str(info_bad))
    check("zero-length SNI: a control-char hostname is still fragmented",
          len(tlsfrag.fragment(hello_bad, "smart", 2)) > 1, "")


def test_doh_connect_status_line_parsing() -> None:
    class Sock:
        def __init__(self, reply: bytes) -> None:
            self.reply = reply
            self.sent: list[bytes] = []
            self.closed = False

        def settimeout(self, t: float | None) -> None:
            pass

        def sendall(self, data: bytes) -> None:
            self.sent.append(bytes(data))

        def recv(self, n: int) -> bytes:
            r, self.reply = self.reply, b""
            return r

        def close(self) -> None:
            self.closed = True

    ok = Sock(b"HTTP/1.1 200\r\n\r\n")
    with mock.patch.object(dohmod.socket, "create_connection",
                           lambda addr, timeout=None: ok):
        got = dohmod._open_doh_socket("1.1.1.1", 2, "proxy.corp:8080")
    check("DoH CONNECT: a 200 status line without a reason phrase works",
          got is ok, f"got={got!r}")

    bad = Sock(b"HTTP/1.1 2000 OK\r\n\r\n")
    direct = Sock(b"")
    calls: list[Any] = []

    def _connect(addr: Any, timeout: Any = None) -> Sock:
        calls.append(addr)
        return bad if len(calls) == 1 else direct

    with mock.patch.object(dohmod.socket, "create_connection", _connect):
        got2 = dohmod._open_doh_socket("1.1.1.1", 2, "proxy.corp:8080")
    check("DoH CONNECT: a non-200 status falls back to direct",
          got2 is direct and bad.closed and len(calls) == 2,
          f"got={got2!r} closed={bad.closed} calls={len(calls)}")


def test_socket_import_guard() -> None:
    # A tiny sanity check that this suite's socket helper is real socketpair
    # capable: guarantees the no-network policy still lets loopback tests run.
    a, b = socket.socketpair()
    try:
        b.sendall(b"x")
        check("suite: loopback socketpair works without real network",
              a.recv(1) == b"x", "")
    finally:
        a.close()
        b.close()


def main() -> None:
    test_connect_ack_is_synchronous_and_never_followed_by_502()
    test_target_parsing_helpers()
    test_plain_http_target_attribution_and_rejection()
    test_pac_restricted_and_exclusion_parity()
    test_restricted_env_and_bypass_lists()
    test_network_change_detection_source()
    test_redetect_receives_network_values()
    test_machine_policy_sets_bypass_pill()
    test_zero_length_sni_is_no_hidden_hostname()
    test_doh_connect_status_line_parsing()
    test_socket_import_guard()
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0 if all(c for _, c in RESULTS) else 1)


if __name__ == "__main__":
    main()
