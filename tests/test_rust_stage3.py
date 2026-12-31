"""Stage-3 Rust core helpers: proxy rules, firewall predicates, diag policy.

Every wrapper must match its preserved `_*_py` Python reference, must be
served by Rust when the optional 27-export group is loaded, and must fall
back silently when the DLL is missing, old (without the group), disabled,
or the bridge raises/refuses.
Run: python tests/test_rust_stage3.py
"""
import os
import subprocess
import sys
from typing import Any, cast

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import (diagui, diagupload, fwblock, proxy,  # noqa: E402
                    rustcore)

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (" " + str(detail)
                                                   if detail else ""))


def _outcome(fn, args):
    try:
        return ("ok", fn(*args))
    except Exception as exc:      # noqa: BLE001
        return ("err", type(exc).__name__)


def _same(pub, py, args):
    return _outcome(pub, args) == _outcome(py, args)


# ---------------------------------------------------------------------------
# Proxy helpers
# ---------------------------------------------------------------------------

def _proxy_parity():
    hosts = [
        "", " ", "localhost", "LOCALHOST.", "foo.localhost", "localhost..",
        ".localhost", "127.0.0.1", "127.1.2.3", "128.0.0.1", "0.0.0.0",
        "::", "::1", "::1%1", "::1%", "::1%eth0", "fe80::1%eth0",
        "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::ffff:128.0.0.1",
        "010.1.1.1", "[::1]", "[::1]:80", "example.com",
        "api.hcaptcha.com.", "API.HCAPTCHA.COM",
        "challenges.cloudflare.com", "roblox.com", "teams.microsoft.com",
        "login.microsoftonline.com", "169.254.169.254",
        "[fd00:ec2::254]", "fd00:ec2::254", "a:b", "exam?le.com",
        "*.example.com", "*.*", "*", "*.", "https://user@Example.COM:443/p?x=1",
        "http://bad", "HTTP://EXAMPLE.COM.", "foo/bar?x", "a@b.com",
        "https://a@b@c.example.com:80/x", "deepai.org", "\tExample.COM\n",
        "exa mple.com", "h" + chr(0xE9) + "llo.com", "xn--hllo-bpa.com",
        "0x7f.0.0.1", "localhost%00", "::1%a%b", "fe80::1%%", "fe80::1% ",
        "7", "1.2", "1.2.3", "127", "0", "0.0", "0.0.0", "127.0", "127.1",
    ]
    bad = []
    pairs = [
        (proxy._norm_domain, proxy._norm_domain_py),
        (proxy.catchall_pattern, proxy._catchall_pattern_py),
        (proxy._is_loopback_host, proxy._is_loopback_host_py),
        (proxy._is_ip_literal, proxy._is_ip_literal_py),
        (proxy._link_local, proxy._link_local_py),
        (proxy._is_challenge_host, proxy._is_challenge_host_py),
        (proxy._is_verify_host, proxy._is_verify_host_py),
        (proxy._is_teams_host, proxy._is_teams_host_py),
    ]
    for h in hosts:
        for pub, py in pairs:
            if not _same(pub, py, (h,)):
                bad.append((pub.__name__, h, _outcome(pub, (h,)),
                            _outcome(py, (h,))))
    check("stage3 proxy: domain/loopback/catchall/suffix parity",
          not bad, str(bad[:3]))

    pats = ["", "*", "**", "?", "*.example.com", "exam?le.com",
            "a[1-3]", "a.b", ".*", "a\n", "a$", "[a]", "a\\b", "foo",
            "a*b?c", chr(0xE9) + "*", "a\nb"]
    texts = ["", "a", "ab", "abc", "a\n", "\n", "a.b.example.com",
             "exam?le.com", "exam1le.com", "a[1-3]", "foo", "foobar",
             "a\nb", chr(0xE9) + "x", "A"]
    bad = []
    for p in pats:
        for t in texts:
            if not _same(proxy._shexp_match, proxy._shexp_match_py, (p, t)):
                bad.append((p, t))
    check("stage3 proxy: shExpMatch glob parity (incl. final newline)",
          not bad, str(bad[:3]))

    ups = [
        "", " ", "proxy", "proxy:8080", "proxy:0", "proxy:65535",
        "proxy:65536", "proxy:99999", "proxy:-1", "proxy:+80",
        "proxy: 80", "proxy:80 ", "proxy:abc", "proxy:",
        "http://proxy:8080/", "https://u:p@proxy:3128/path",
        "u:p@proxy:8080", "http://@h", "http://user:p@ss@proxy:80",
        "proxy:1_0", "proxy:\uff10\uff18\uff10", "[::1]:8080", "[::1]",
        "[::1]junk", "[::1]:abc", "[::1]:0", "2001:db8::1",
        "2001:db8::1:80", "http://[::1]:80/", "pro\nxy",
        "PROXY.CORP.LOCAL:080", "http://u:p@h:1", "http://u:p@[::1]:8080",
        "8080", "123", "http://8080", "user@123", "05",
    ]
    bad = []
    for u in ups:
        for pub, py in (
                (proxy._upstream_target, proxy._upstream_target_py),
                (proxy.upstream_field_error, proxy.upstream_field_error_py),
                (proxy._masked_up, proxy._masked_up_py)):
            if not _same(pub, py, (u,)):
                bad.append((pub.__name__, u, _outcome(pub, (u,)),
                            _outcome(py, (u,))))
    fields = [
        "", " ", "http://proxy:8080", "HTTP://proxy:8080",
        "socks5://proxy:1080", "://proxy", "http://@proxy",
        "http://u:p@proxy:80", "http://proxy/path", "http://proxy?x",
        "http://proxy#x", "http://proxy:80/", "http://proxy:80//",
        "http://bad host:80", "http://proxy\t", "http://proxy\n",
        "http://proxy:80\n", "http://[::1]", "http://[::1]:8080",
        "http://[::1", "http://[::1]junk", "http://[::1]:",
        "http://[::1]:abc", "http://[::1]:00080", "http://[::1]:99999",
        "http://[::1]:0", "http://fe80::1%eth0", "http://fe80::1%",
        "http://::1", "http://::1:80", "http://bad!host",
        "http://127.0.0.999", "http://proxy:", "http://proxy:+80",
        "http://proxy-1.test", "http://a_b:80", "http://proxy:65535",
        "http://proxy:65536", "http://proxy:00000000000000000000080",
        "http://u@proxy:80",
    ]
    for u in fields:
        if not _same(proxy.upstream_field_error,
                     proxy.upstream_field_error_py, (u,)):
            bad.append(("uerr", u, _outcome(proxy.upstream_field_error, (u,)),
                        _outcome(proxy.upstream_field_error_py, (u,))))
    check("stage3 proxy: upstream target/validation/mask parity",
          not bad, str(bad[:3]))

    hps = [
        "", " ", "example.com", "example.com:443", "example.com:0",
        "example.com:99999", ":80", ":abc", "host:", "host:abc",
        "host:00080", "host:+80", "[::1]:443", "[::1]", "[::1]junk",
        "[::1]:0", "[::1]:abc", "[::1]:00080", "[::1]:99999",
        "[::1]:999999999999999999999999", "2001:db8::1",
        "2001:db8::1:80", "[::1", "a:b:c", "http://p:8080", "exam:abc",
        "exam:\uff11\uff12",
    ]
    bad = []
    for s in hps:
        for dp in (80, 443, 0, -1, 99999, 2 ** 40):
            if not _same(proxy._parse_hostport, proxy._parse_hostport_py,
                         (s, dp)):
                bad.append((s, dp))
    targets = [
        "", " ", "example.com:443", "http://example.com",
        "http://example.com/a?b#c", "http://user@Host:80/a?b",
        "https://a@b@c/x", "http:///x", "://host", "http://@host",
        "HTTP://Host:80", "ht\ntp://host/path", "http://host\npath",
        "http://host\rpath", "http://host?q", "http://host#f",
        "http://host:80?q#f", "ftp://host", "http://[::1]:80/x",
    ]
    for t in targets:
        if not _same(proxy._split_absolute_target,
                     proxy._split_absolute_target_py, (t,)):
            bad.append(("split", t))
    for h in ["", " ", "example.com", "host/path", "host?x", "host#f",
              "user@host", "a\\b", "[::1]", "::1", "exa mple",
              "exa\tmple", chr(0xE9) + ".com", "\x7f", "\x20", "a:b",
              "host:80"]:
        for port in (80, 443, 99999):
            if not _same(proxy._host_header, proxy._host_header_py,
                         (h, port)):
                bad.append(("hdr", h, port))
        if not _same(proxy._valid_authority_host,
                     proxy._valid_authority_host_py, (h,)):
            bad.append(("valid", h))
    for ips in [[], ["::1"], ["::1", "2001:db8::1"],
                ["::1", "1.2.3.4"], ["::1%"], ["::1%eth0"],
                ["fe80::1%a b"], ["::ffff:127.0.0.1"],
                ["::ffff:1.2.3.4"], ["010.1.1.1"], ["::1", ""],
                [""], ["", ""], "::1", ["::1", 5], ("::1",), [chr(0xE9)]]:
        if not _same(proxy._ipv6_only, proxy._ipv6_only_py, (ips,)):
            bad.append(("ipv6", ips))
    check("stage3 proxy: hostport/split/authority/header/ipv6 parity",
          not bad, str(bad[:3]))

    info = proxy._norm_domain.cache_info()
    key = "Cache-Probe-%d.example" % os.getpid()
    first = proxy._norm_domain(key)
    second = proxy._norm_domain(key)
    after = proxy._norm_domain.cache_info()
    check("stage3 proxy: _norm_domain keeps its bounded lru_cache",
          first == second == key.lower()
          and after.hits >= info.hits + 1
          and after.maxsize == 2048, f"{info} -> {after}")


def _proxy_served_and_fallback():
    saved = {}
    names = [
        "_norm_domain_py", "_is_loopback_host_py", "_catchall_pattern_py",
        "_shexp_match_py", "_upstream_target_py",
        "upstream_field_error_py", "_masked_up_py", "_host_header_py",
        "_link_local_py", "_ipv6_only_py", "_parse_hostport_py",
        "_split_absolute_target_py", "_valid_authority_host_py",
        "_is_ip_literal_py", "_is_challenge_host_py", "_is_verify_host_py",
        "_is_teams_host_py",
    ]

    def _boom(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    try:
        for name in names:
            saved[name] = getattr(proxy, name)
            setattr(proxy, name, _boom)
        served = (
            proxy._norm_domain("Serve-Probe.EXAMPLE.") == "serve-probe.example"
            and proxy._is_loopback_host("127.0.0.1") is True
            and proxy.catchall_pattern("*.*") is True
            and proxy._shexp_match("*.example.com", "a.example.com") is True
            and proxy._upstream_target("http://u:p@proxy:3128")
            == ("proxy", 3128)
            and proxy.upstream_field_error("http://[::1")
            == "Upstream IPv6 proxy is missing its closing ']'."
            and proxy._masked_up("http://u:p@h:1") == "http://u:***@h:1"
            and proxy._host_header("::1", 443) == "[::1]:443"
            and proxy._link_local("169.254.1.1") is True
            and proxy._ipv6_only(["::1", "2001:db8::1"]) is True
            and proxy._parse_hostport("[::1]:8080", 80) == ("::1", 8080)
            and proxy._split_absolute_target("http://h:80/a?b")
            == ("http", "h:80", "/a?b")
            and proxy._split_absolute_target("not-absolute") is None
            and proxy._valid_authority_host("example.com") is True
            and proxy._is_ip_literal("1.2.3.4") is True
            and proxy._is_challenge_host("api.hcaptcha.com") is True
            and proxy._is_verify_host("account.roblox.com") is True
            and proxy._is_teams_host("teams.microsoft.com") is True
        )
    finally:
        for name, fn in saved.items():
            setattr(proxy, name, fn)
    check("stage3 proxy: public wrappers are served by Rust", served, "")

    # Whole bridge unavailable: every wrapper returns the Python answer.
    saved_avail = rustcore.available
    try:
        rustcore.available = lambda: False
        fb = (
            proxy._norm_domain("Fallback.EXAMPLE.") == "fallback.example"
            and proxy._is_loopback_host("localhost") is True
            and proxy.catchall_pattern("*") is True
            and proxy._shexp_match("*.a.com", "x.a.com") is True
            and proxy._upstream_target("http://u:p@h:3128") == ("h", 3128)
            and proxy.upstream_field_error("socks5://h:1")
            == proxy.upstream_field_error_py("socks5://h:1")
            and proxy._masked_up("http://u:p@h:1") == "http://u:***@h:1"
            and proxy._host_header("h", 80) == "h"
            and proxy._link_local("169.254.0.1") is True
            and proxy._ipv6_only(["::1"]) is True
            and proxy._parse_hostport("h:443", 80) == ("h", 443)
            and proxy._split_absolute_target("http://h/a")
            == ("http", "h", "/a")
            and proxy._valid_authority_host("h") is True
            and proxy._is_ip_literal("::1") is True
            and proxy._is_challenge_host("api.hcaptcha.com") is True
            and proxy._is_verify_host("roblox.com") is True
            and proxy._is_teams_host("teams.microsoft.com") is True
        )
    finally:
        rustcore.available = saved_avail
    check("stage3 proxy: every wrapper falls back when unavailable", fb, "")


# ---------------------------------------------------------------------------
# Firewall helpers
# ---------------------------------------------------------------------------

def _fw_parity():
    bad = []
    for raw in ["", " ", "*", "443", " 443 ", "80,443", "80, 443",
                "80,,443", ",", "400-500", "400 - 500", "400-", "-500",
                "-", "400-500-600", "abc", "80,abc", "1_0", "4_00",
                "+443", "443.0", "\uff10\uff18\uff10", "80\n,443",
                "80,443,", "400-443"]:
        for port in (0, 80, 443, 444, 500, 99999):
            if not _same(fwblock._port_scope_has, fwblock._port_scope_has_py,
                         (raw, port)):
                bad.append(("port", raw, port))
    check("stage3 firewall: port-scope parity (incl. short-circuit bounds)",
          not bad, str(bad[:3]))

    bad = []
    for proto in (256, 6, 17, 1, 58, 0, -1, 99, 2 ** 40):
        for rp in ("", "*", "443", "80", "bad", "1_0"):
            for lp in ("", "*", "1234"):
                for ra in ("", "*", "0.0.0.0/0", "::/0", "1.2.3.4"):
                    for svc in ("", "*", "svc"):
                        rule = {"protocol": proto, "remote_ports": rp,
                                "local_ports": lp, "remote_addr": ra,
                                "service_name": svc}
                        for pub, py in (
                                (fwblock._rule_scope, fwblock._rule_scope_py),
                                (fwblock._allow_covers,
                                 fwblock._allow_covers_py)):
                            if not _same(pub, py, (rule,)):
                                bad.append((pub.__name__, rule))
    for proto in (None, "", "6", " 6 ", "6.0", "006", "+6", "-1", "1_0",
                  "6\x1c", "\x1c17", "6\x1f", True, False, 0, 4294967296,
                  2 ** 70):
        rule = {"protocol": proto, "remote_ports": "443",
                "local_ports": "", "remote_addr": "", "service_name": ""}
        for pub, py in ((fwblock._rule_scope, fwblock._rule_scope_py),
                        (fwblock._allow_covers, fwblock._allow_covers_py)):
            if not _same(pub, py, (rule,)):
                bad.append((pub.__name__, rule))
    check("stage3 firewall: rule-scope and allow-covers parity",
          not bad, str(bad[:3]))

    bad = []
    for prof in ("", " ", "0", "1", "2", "3", "4", "1_0", "+2", " 2 ",
                 "abc", "\uff12", 0, 2, True, 2 ** 70):
        for mask in (0, 1, 2, 4, 7, -1, 2 ** 31 - 1, -2 ** 31):
            if not _same(fwblock._rule_profile_hit,
                         fwblock._rule_profile_hit_py,
                         ({"profiles": prof}, mask)):
                bad.append(("prof", prof, mask))
    for ent in ("", "abc", "abc :: p=2", "abc :: p=1", "abc :: p=0",
                "abc :: p=-1", "abc :: p=bad", "abc :: p= 2 ",
                "abc :: p=2 :: p=1", "x :: p=1_0",
                chr(0xE9) + " :: p=2"):
        for mask in (0, 1, 2, 4, 7, -1, 2 ** 31 - 1, -2 ** 31):
            if not _same(fwblock._out_block_on_active,
                         fwblock._out_block_on_active_py, (ent, mask)):
                bad.append(("out", ent, mask))
    for p in ("", "python.exe", "Python.EXE", r"C:\Python\python3.exe",
              r"C:\Windows\py.exe", r"C:\HookIP\HookIP.exe",
              "pythonw.exe", "mypython.exe", "/usr/bin/python3.exe",
              "C:\\dir\\\\", "C:\\dir\\python.exe\\\\",
              chr(0xE9) + "python.exe", None):
        if not _same(fwblock._is_python_exe, fwblock._is_python_exe_py,
                     (p,)):
            bad.append(("pyexe", p))
    for v in ("", "a'b", "''", "a$b", chr(0xE9) + "'", None, 0, 5):
        if not _same(fwblock._ps_quote, fwblock._ps_quote_py, (v,)):
            bad.append(("psq", v))
    check("stage3 firewall: profile/out-block/exe/quote parity",
          not bad, str(bad[:3]))


def _fw_served_and_fallback():
    names = ["_rule_profile_hit_py", "_rule_scope_py", "_port_scope_has_py",
             "_allow_covers_py", "_out_block_on_active_py",
             "_is_python_exe_py", "_ps_quote_py"]
    saved = {}

    def _boom(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    rule = {"protocol": 6, "remote_ports": "443", "local_ports": "",
            "remote_addr": "", "service_name": ""}
    try:
        for name in names:
            saved[name] = getattr(fwblock, name)
            setattr(fwblock, name, _boom)
        served = (
            fwblock._rule_profile_hit({"profiles": "2"}, 2) is True
            and fwblock._rule_scope(rule) == "TCP, remote port 443"
            and fwblock._port_scope_has("80,443", 443) is True
            and fwblock._allow_covers(rule) is True
            and fwblock._out_block_on_active("x :: p=2", 2) is True
            and fwblock._is_python_exe(r"C:\Python\python3.exe") is True
            and fwblock._ps_quote("a'b") == "'a''b'"
        )
    finally:
        for name, fn in saved.items():
            setattr(fwblock, name, fn)
    check("stage3 firewall: public wrappers are served by Rust", served, "")

    saved_avail = rustcore.available
    try:
        rustcore.available = lambda: False
        fb = (
            fwblock._rule_profile_hit({"profiles": "2"}, 2) is True
            and fwblock._rule_scope(rule) == "TCP, remote port 443"
            and fwblock._port_scope_has("80,443", 443) is True
            and fwblock._allow_covers(rule) is True
            and fwblock._out_block_on_active("x :: p=2", 2) is True
            and fwblock._is_python_exe(r"C:\Python\python3.exe") is True
            and fwblock._ps_quote("a'b") == "'a''b'"
        )
    finally:
        rustcore.available = saved_avail
    check("stage3 firewall: every wrapper falls back when unavailable",
          fb, "")


# ---------------------------------------------------------------------------
# Diagnostic policy helpers
# ---------------------------------------------------------------------------

def _diag_parity():
    bad = []
    texts = ["", "abc", "x" * 50,
             "prefix <host:0123456789ab> suffix", "abc<redacted>xyz",
             "<host:0123456789AB>", "<host:0123456789ab><redacted>",
             "<redacted><host:0123456789ab>", "a" * 39 + "<redacted>",
             chr(0xE9) * 50, "a" * 40 + "<host:0123456789ab>"]
    for t in texts:
        for lim in (-5, -1, 0, 1, 3, 4, 7, 10, 12, 15, 20, 40, 100, 2 ** 40):
            if not _same(diagupload._clip_context,
                         diagupload._clip_context_py, (t, lim)):
                bad.append((t[:12], lim))
    check("stage3 diag: _clip_context parity (safe-token boundaries)",
          not bad, str(bad[:3]))

    bad = []
    msgs = [
        ("boom", "OSError", "ctx"), ("boom (x2)", "OSError", "ctx"),
        ("boom (x22)", "", ""), ("boom (x)", "", ""),
        ("boom (x2) (x3)", "", ""), ("boom (x2) tail", "", ""),
        ("boom (y2)", "", ""), (" (x2)", "", ""), ("boom (x0)", "", ""),
        ("boom (x-1)", "", ""), ("boom (x2))", "", ""),
        ("a (x2)\n", "", ""), (chr(0xE9) + " (x2)", "", ""),
        ("a\"b\\c", "Exc\t", "ctx\n"), (None, None, None),
    ]
    for m, e, c in msgs:
        row = {"msg": m, "exc": e, "context": c}
        if not _same(diagupload._repeat_key, diagupload._repeat_key_py,
                     (row,)):
            bad.append(("repeat", m, e, c))
    for m in ["", " ", "sending reports", " Sending", "still trying to send",
              "could not send", "sent x", "error report upload failed: x",
              "diag: stored", "Diag: Stored", "error reports are",
              "error reports turned", "anonymous error reports",
              "waiting error report", "error reporting could not",
              "deleted x", "unknown", "sending\u00a0x", "\u001csending x",
              "sending\tx"]:
        if not _same(diagupload.is_self_report, diagupload.is_self_report_py,
                     (m,)):
            bad.append(("self", m))
    for b in ["", " ", "http 401", "http 403", "http 404", "HTTP 401 x",
              "http 4010", "http 402", "http 400", "http 407", "http 4040",
              "http 404 ", "http  404", "http 404\n", "http 401_",
              "http 4_01", "http 40_1", "http 401" + chr(0xE9),
              "permission denied", "Permission Denied", "x42P01y",
              "PGRST205", "HTTP 403", "winerror 403", "http", "http ",
              "http 403x", "http 403\t", "http +403", "http 0403",
              "http 403x\n", "http\n403"]:
        if not _same(diagupload._is_blocking, diagupload._is_blocking_py,
                     (b,)):
            bad.append(("block", b))
    check("stage3 diag: repeat-key/self-report/blocking parity",
          not bad, str(bad[:3]))

    bad = []
    errors = [
        "", "timeout", "TIMED OUT", "getaddrinfo failed",
        "name or service not known", "nodename nor servname",
        "no connection could be made", "actively refused", "errno 10061",
        "winerror 10061", "reset by peer", "errno 10054",
        "winerror 10060", "connection reset", "connection aborted",
        "connection was forcibly closed", "unexpected eof",
        "network is unreachable", "no route to host", "network is down",
        "errno 10051", "winerror 111", "errno 113", "test guard",
        "certificate verify failed", "SSL error", "not json",
        "intercepted", "unexpected json", "json error", "401 unauthorized",
        "403 forbidden", "permission denied", "http 404 missing", "42p01",
        "pgrst205", "http 400 pgrst102", "http 400 pgrst205",
        "http 400 23502", "http 400 42501", "http 400 23514",
        "http 400 nothing", "http 502 pgrst102", "http 500", "http 204",
        "http 404", "http 404x", "http 4040", "HTTP 400 PGRST102 extra",
        "x http 400 y pgrst102", "http \u2014 400 pgrst102",
        "xhttp 400 pgrst102", "http 400 \u2014 pgrst102", "http", "http 40",
        "http 400", "http 400 ", "http 400\t pgrst102",
        "http 400\npgrst102", "timeout but http 404", "x" * 50,
        "Could not send", "something else",
    ]
    for kind in ("offline", "refused", "blocked_local", "timeout", "reset",
                 "tls_scan", "portal", "dns_block", "tls_egress",
                 "app_blocked", "no_internet", "captive", "radio_off",
                 "no_link", "no_rule", "firewall_off", "OFFLINE",
                 " offline ", "unknown"):
        for rest in ("", " why", " why \u2014 act", " why. \u2014 act",
                     " \u2014 act", " \u2014 ", " \u2014 a \u2014 b",
                     " \u2014 ACT", " a\u2014b \u2014 c",
                     "  why...  \u2014  act  ",
                     " " + chr(0xE9) + " \u2014 act"):
            errors.append(kind + ":" + rest)
    for err in errors:
        status = {"last_error": err}
        if not _same(diagui.failure_text, diagui._failure_text_py, (status,)):
            bad.append((err, _outcome(diagui.failure_text, (status,)),
                        _outcome(diagui._failure_text_py, (status,))))
    check("stage3 diag: failure_text matches Python on every branch",
          not bad, str(bad[:2]))


def _diag_served_and_fallback():
    names = ["_clip_context_py", "_repeat_key_py", "is_self_report_py",
             "_is_blocking_py"]
    saved = {}

    def _boom(*_a, **_k):
        raise AssertionError("Python fallback called while Rust was loaded")

    saved_ui = diagui._failure_text_py
    try:
        for name in names:
            saved[name] = getattr(diagupload, name)
            setattr(diagupload, name, _boom)
        diagui._failure_text_py = _boom
        served = (
            diagupload._clip_context("prefix <host:0123456789ab>", 15)
            == "prefix "
            and diagupload._repeat_key({"msg": "boom (x2)",
                                        "exc": "E", "context": "c"})
            == ("boom", "E", "c")
            and diagupload.is_self_report("Sending reports") is True
            and diagupload._is_blocking("http 403") is True
            and diagui.failure_text({"last_error": "http 502 bad"})
            .startswith("The reporting server had a problem of its own")
        )
    finally:
        for name, fn in saved.items():
            setattr(diagupload, name, fn)
        diagui._failure_text_py = saved_ui
    check("stage3 diag: public wrappers are served by Rust", served, "")

    saved_avail = rustcore.available
    try:
        rustcore.available = lambda: False
        fb = (
            diagupload._clip_context("abc<redacted>xyz", 6) == "abc"
            and diagupload._repeat_key({"msg": "boom (x2)",
                                        "exc": "E", "context": "c"})
            == ("boom", "E", "c")
            and diagupload.is_self_report("Sending reports") is True
            and diagupload._is_blocking("http 403") is True
            and diagui.failure_text({"last_error": "http 502 bad"})
            == diagui._failure_text_py({"last_error": "http 502 bad"})
        )
    finally:
        rustcore.available = saved_avail
    check("stage3 diag: every wrapper falls back when unavailable", fb, "")


# ---------------------------------------------------------------------------
# Bridge protocol, raising bridge, optional group and HOOKIP_CORE=0
# ---------------------------------------------------------------------------

def _bridge_contract():
    saved_ready = rustcore._stage3_ready
    try:
        # The optional stage-3 group disappears as one unit on an old DLL.
        rustcore._stage3_ready = False
        old_group = (
            rustcore.available() is True
            and rustcore._stage3_dll() is None
            and rustcore.proxy_norm_domain("Example.COM") is None
            and rustcore.fw_port_scope_has("443", 443) is None
            and rustcore.diag_clip_context("abc", 2) is None
            and proxy._norm_domain("Old-DLL.EXAMPLE.") == "old-dll.example"
            and fwblock._port_scope_has("443", 443) is True
            and diagupload._clip_context("abc", 2) == "ab"
            and diagui.failure_text({"last_error": "timeout"})
            == diagui._failure_text_py({"last_error": "timeout"})
        )
    finally:
        rustcore._stage3_ready = saved_ready
    check("stage3 bridge: an old DLL without the group uses Python fallbacks",
          old_group, "")

    class _Fn:
        def __init__(self):
            self.argtypes = None
            self.restype = None

    class _MissingLast:
        def __getattr__(self, name):
            if name == "hookip_core_diag_failure_text":
                raise AttributeError(name)
            return _Fn()

    saved_ready = rustcore._stage3_ready
    try:
        rustcore._stage3_ready = True
        bound = rustcore._configure_stage3(cast(Any, _MissingLast()))
        after = rustcore._stage3_ready
    finally:
        rustcore._stage3_ready = saved_ready
    check("stage3 bridge: a missing export unbinds the whole group",
          bound is False and after is False, f"{bound} {after}")

    # Raising helper methods: every public wrapper returns to Python.
    bridge_names = (
        "proxy_norm_domain", "proxy_is_loopback", "proxy_catchall",
        "proxy_shexp_match", "proxy_upstream_target",
        "proxy_upstream_field_error", "proxy_masked_up", "proxy_host_header",
        "proxy_link_local", "proxy_ipv6_only", "proxy_parse_hostport",
        "proxy_split_abs_target", "proxy_valid_authority_host",
        "proxy_is_ip_literal", "proxy_host_flags",
        "fw_port_scope_has", "fw_rule_scope", "fw_allow_covers",
        "fw_rule_profile_hit", "fw_out_block_on_active",
        "fw_is_python_exe", "fw_ps_quote",
        "diag_is_self_report", "diag_is_blocking", "diag_clip_context",
        "diag_repeat_key", "diag_failure_text",
    )
    saved = {name: getattr(rustcore, name) for name in bridge_names}
    try:
        for name in bridge_names:
            setattr(rustcore, name,
                    lambda *_a, **_k: (_ for _ in ()).throw(
                        RuntimeError("broken core")))
        rule = {"protocol": 6, "remote_ports": "443", "local_ports": "",
                "remote_addr": "", "service_name": ""}
        fb = (
            proxy._norm_domain("Raise.EXAMPLE.") == "raise.example"
            and proxy._is_loopback_host("localhost") is True
            and proxy._upstream_target("h:8080") == ("h", 8080)
            and proxy._split_absolute_target("http://h/a")
            == ("http", "h", "/a")
            and proxy._is_teams_host("teams.microsoft.com") is True
            and fwblock._rule_scope(rule) == "TCP, remote port 443"
            and fwblock._port_scope_has("443", 443) is True
            and fwblock._ps_quote("a'b") == "'a''b'"
            and diagupload._clip_context("abc", 2) == "ab"
            and diagupload._repeat_key({"msg": "m (x2)", "exc": "",
                                        "context": ""}) == ("m", "", "")
            and diagupload.is_self_report("Sending x") is True
            and diagupload._is_blocking("http 404") is True
            and diagui.failure_text({"last_error": "timeout"})
            == diagui._failure_text_py({"last_error": "timeout"})
        )
    finally:
        for name, fn in saved.items():
            setattr(rustcore, name, fn)
    check("stage3 bridge: a raising helper returns to Python silently",
          fb, "")

    # Concrete bridge protocol refusals return None instead of garbage.
    refusals = (
        rustcore.fw_port_scope_has("1_0", 443) is None
        and rustcore.fw_port_scope_has("443", True) is None
        and rustcore.proxy_parse_hostport("h:80", True) is None
        and rustcore.proxy_parse_hostport("h:80", 2 ** 40) is None
        and rustcore.diag_clip_context("abc", -1) is None
        and rustcore.diag_failure_text("line\nbreak") is None
        and rustcore.diag_failure_text(chr(0xE9)) is None
    )
    check("stage3 bridge: refusals/overflow/bad types return None",
          refusals, "")


def _disabled_contract():
    env = dict(os.environ)
    env["HOOKIP_CORE"] = "0"
    code = (
        "import sys; sys.path.insert(0, %r);"
        "from hookip import diagui, diagupload, fwblock, proxy, rustcore;"
        "print(rustcore.available());"
        "print(rustcore._stage3_ready);"
        "print(proxy._norm_domain('Example.COM.'));"
        "print(proxy._upstream_target('http://u:p@h:3128'));"
        "print(fwblock._port_scope_has('80,443', 443));"
        "print(fwblock._rule_scope({'protocol': 6, 'remote_ports': '443'}));"
        "print(diagupload._clip_context('abc<redacted>xyz', 6));"
        "print(diagupload._is_blocking('http 403'));"
        "print(diagui.failure_text({'last_error': 'http 502 bad'})"
        ".startswith('The reporting server had a problem'));"
        % ROOT
    )
    try:
        proc = subprocess.run([sys.executable, "-c", code], env=env,
                              capture_output=True, text=True, timeout=60,
                              cwd=ROOT)
        lines = (proc.stdout or "").strip().splitlines()
        ok = (proc.returncode == 0 and len(lines) >= 9
              and lines[0] == "False" and lines[1] == "False"
              and lines[2] == "example.com"
              and lines[3] == "('h', 3128)"
              and lines[4] == "True"
              and lines[5] == "TCP, remote port 443"
              and lines[6] == "abc"
              and lines[7] == "True"
              and lines[8] == "True")
    except Exception as exc:      # noqa: BLE001
        lines, ok = [str(exc)], False
    check("stage3 bridge: HOOKIP_CORE=0 disables the group cleanly",
          ok, str(lines))


def main():
    check("stage3 bridge: built DLL loads with the 27-export group",
          rustcore.available() and rustcore.impl() == "rust"
          and rustcore._stage3_ready is True,
          f"{rustcore.path()} ready={rustcore._stage3_ready}")
    _proxy_parity()
    _proxy_served_and_fallback()
    _fw_parity()
    _fw_served_and_fallback()
    _diag_parity()
    _diag_served_and_fallback()
    _bridge_contract()
    _disabled_contract()
    passed = sum(1 for _n, ok in RESULTS if ok)
    print(f"Summary: {passed}/{len(RESULTS)} passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
