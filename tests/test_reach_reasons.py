"""Every unreachable-service cause is DETECTED and EXPLAINED.

The user's report: "needs search for real issues with all fallback to others
that does nothing, we do know nothing what caues it ... users said they
couldnt reach github for new update, couldnt reach to supabase for issues
bug reports. it needs more detection for firewall block."

What was actually wrong (all three parts measured in the shipped code):

1. `App._update_check_worker` did `except OSError:` and threw the exception
   away, so a school firewall cutting TLS, an antivirus HTTPS scanner, DNS
   filtering and an unplugged cable ALL showed the same
   "offline - will re-check later". Nothing named the cause.
2. `DiagSender._send_direct` did `except Exception: return None` - the whole
   reason for the retry vanished, so the report row fell through to the
   generic "Could not send the reports." The caller could not tell a
   firewall from a dead server.
3. Nothing distinguished "you are offline" from "this network drops that
   service", which is the ONLY distinction that tells a user what to do.

This suite pins the classifier that fixes all three, and pins that the two
product paths actually USE it (source-level, because both paths spawn
threads and talk to real hosts).
"""
import inspect
import os
import socket
import ssl
import sys
import urllib.request
import urllib.request as urllib_request      # the submodule, bound by NAME:
                                             # `urllib.request.x` is not
                                             # visible to a static checker

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import app as appmod                               # noqa: E402
from hookip import diagupload, diagui, reach                   # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


def _kind(exc=None, **kw):
    return reach.classify(exc, **kw)[0]


def _sentence(exc=None, **kw):
    return reach.classify(exc, **kw)[1]


def main():
    # ---- 1. a LOCAL firewall blocking HookIP.exe is named as such ------
    # WinError 10013 / EACCES. The remedy is entirely on the user's side,
    # so this must never read as "you are offline".
    exc = PermissionError(10013, "Access is denied")
    k, s, a = reach.classify(exc, stage="connect")
    check("reach: Windows denying the socket is a LOCAL firewall block",
          k == reach.BLOCKED_LOCAL
          and "firewall" in s.lower() and "hookip" in s.lower(), k)
    check("reach: a local block names the exact fix (allow HookIP.exe)",
          "hookip.exe" in a.lower() and "allow" in a.lower(), a)

    # ---- 2. a link that IS up turns "offline" into "filtered" ----------
    # The single most useful distinction in the whole file. Both halves are
    # pinned: with a link, a timeout is a FILTER; without one, it is the
    # user's own connection - and the advice differs completely.
    have_link = reach.local_ip_available()
    check("reach: this machine reports its link state without traffic",
          isinstance(have_link, bool), repr(have_link))
    if have_link:
        k, s, _a = reach.classify(TimeoutError("timed out"), stage="connect")
        check("reach: a timeout with a working link is a FIREWALL, not "
              "offline", k == reach.TIMEOUT and "firewall" in s.lower(), k)
        k, s, _a = reach.classify(socket.gaierror(11001, "getaddrinfo"),
                                 stage="dns")
        check("reach: an unresolvable name while online is DNS FILTERING",
              k == reach.DNS_BLOCK and "filtered" in s.lower(), k)
        k, s, _a = reach.classify(OSError(10051, "Network is unreachable"),
                                 stage="connect")
        check("reach: no route while online is attributed to the network",
              k == reach.TIMEOUT, k)
    else:
        # offline is the correct verdict when there is genuinely no link
        k, s, _a = reach.classify(TimeoutError("timed out"), stage="connect")
        check("reach: a timeout with NO link reads as offline",
              k == reach.OFFLINE and "no working connection" in s.lower(), k)
        k, _s, _a = reach.classify(socket.gaierror(11001, "getaddrinfo"),
                                   stage="dns")
        check("reach: an unresolvable name while offline reads as offline",
              k == reach.OFFLINE, k)

    # ---- 3. every cause the field reports name has its own verdict -----
    cases = [
        ("a refused socket", OSError(10061, "actively refused"),
         {}, reach.REFUSED, "refused"),
        ("a reset mid-flight", ConnectionResetError(10054, "reset by peer"),
         {}, reach.RESET, "cut"),
        ("an antivirus HTTPS scanner",
         ssl.SSLCertVerificationError("certificate verify failed"),
         {}, reach.TLS_SCAN, "intercepted"),
        # A captive portal rarely produces a clean error: the POST "succeeds"
        # and the BODY is a login page. A generic parse error plus an HTML
        # body is the shape the real code sees.
        ("an HTML login page",
         ValueError("not JSON"), {"body_head": "<!DOCTYPE html><html>"},
         reach.PORTAL, "login or filter page"),
    ]
    for label, exc, kw, want_kind, want_word in cases:
        kw.setdefault("stage", "connect")
        k, s, a = reach.classify(exc, **kw)
        check(f"reach: {label} is classified as {want_kind}",
              k == want_kind, k)
        check(f"reach: {label} is explained with a cause, not 'offline'",
              want_word in s.lower() and a, s[:80])

    # ---- 4. an HTTP answer is never reported as a reachability problem -
    # The network answered; blaming the connection would be a false
    # positive, and the user would chase their router over a server fault.
    for code, want in ((429, reach.REFUSED), (503, reach.UNKNOWN),
                       (401, reach.REFUSED)):
        k, s, _a = reach.classify(None, http_status=code)
        check(f"reach: HTTP {code} is about the SERVER, not the link",
              k == want, k)
    # 404 is deliberately NOT 'blocked': the host answered, so the link is
    # fine. It becomes a portal only when a LOGIN PAGE came with it.
    k, _s, _a = reach.classify(None, http_status=404)
    check("reach: a bare HTTP 404 is not called a firewall block",
          k == reach.UNKNOWN, k)
    k, s, _a = reach.classify(None, http_status=404,
                             body_head="<html><body>sign in</body></html>")
    check("reach: a 404 that is really a login page reads as a portal",
          k == reach.PORTAL and "login" in s.lower(), k)

    # NOTHING FAILED IS NOT A TIMEOUT. `classify(None)` with no status and
    # no body means "there is no exception to explain", but the final
    # transport branch is a TIMEOUT test and a bare TimeoutError carries
    # neither winerror nor errno - the exact shape `wn == 0` accepts. So
    # "no error" came back as "no answer came back in time", the one
    # headline a user must never get about a call that did not fail.
    k, s, _a = reach.classify(None)
    check("reach: no exception at all is NOT reported as a timeout",
          k == reach.UNKNOWN and "time" not in s.lower()[:40], f"{k}: {s}")
    # ...while a REAL timeout keeps its verdict.
    import socket as _socket
    k, _s, _a = reach.classify(_socket.timeout("timed out"))
    check("reach: a real bare timeout still reads as a timeout",
          k in (reach.TIMEOUT, reach.OFFLINE), k)

    # ---- 5. an unrecognised failure SAYS SO, never 'offline' ----------
    k, s, _a = reach.classify(ValueError("weird"), stage="send")
    check("reach: an unknown failure is admitted, not called offline",
          k == reach.UNKNOWN and "unexpected" in s.lower(), k)
    check("reach: an unknown failure still carries its own detail",
          "weird" in s.lower(), s[:80])
    k, s, _a = reach.classify(ValueError("weird"))
    check("reach: a bare ValueError on default stage is UNKNOWN, not timeout",
          k == reach.UNKNOWN and "unexpected" in s.lower(), f"{k}: {s[:60]}")
    # WinError 10060 is WSAETIMEDOUT, not a reset; a reset verdict gives the
    # wrong remedy ("cut by a filter") for a timeout.
    _to = OSError(10060, "operation timed out")
    setattr(_to, "winerror", 10060)
    _tk = reach.classify(_to, stage="connect")[0]
    check("reach: WinError 10060 is a TIMEOUT, never RESET",
          _tk in (reach.TIMEOUT, reach.OFFLINE) and _tk != reach.RESET, _tk)
    check("reach: remote IPv6 containing ::1 is not local",
          reach._to_self("timeout connecting 2001:db8::1") is False
          and reach._to_self("10.0.0.0") is False)
    check("reach: real loopback targets still match _to_self",
          reach._to_self("http://localhost:8890/x") is True
          and reach._to_self("127.0.0.1:8890") is True
          and reach._to_self("[::1]:8890") is True
          and reach._to_self("127.0.0.10") is False)
    k2, s2, _a = reach.classify(None, stage="send")
    check("reach: a failure with no exception still yields a sentence",
          bool(s2) and k2 == reach.UNKNOWN, s2[:60])

    # ---- 6. the classifier never raises, whatever it is handed ---------
    bad = [None, ValueError("x"), OSError(), Exception("boom")]

    class _Broken(Exception):
        def __str__(self):
            raise RuntimeError("broken __str__")

    bad.append(_Broken())
    _bk = reach.classify(_Broken(), stage="connect")[0]
    check("reach: a broken __str__ still yields an honest UNKNOWN",
          _bk == reach.UNKNOWN, _bk)
    ok = True
    for b in bad:
        try:
            k, s, a = reach.classify(b, stage="connect")
            ok = ok and bool(k) and isinstance(s, str) and isinstance(a, str)
        except Exception:      # noqa: BLE001 - that is the failure
            ok = False
    check("reach: classify() never raises, even on a broken exception", ok)

    # ---- 7. FOUR FALSE POSITIVES FOUND BY PROBING THE REAL HOSTS -------
    # Each of these was measured against github.com / the reporting host
    # and each produced a WRONG verdict before the fix. They are pinned
    # because a wrong verdict is worse than no verdict: it sends the user
    # to chase a router / a firewall that is not the problem.

    # (a) urllib.error.HTTPError is an OSError AND a URLError, so a caller
    # that forwards only the exception handed a 404 to the transport
    # branches - the host answered in 40 ms and the app said "no answer
    # came back in time (a firewall)". The status must come from the exc.
    import urllib.error
    from typing import Any
    _hdrs: Any = None      # the house style: HTTPError wants a Message
    he = urllib.error.HTTPError("https://api.github.com/x", 404, "Not Found",
                                _hdrs, None)
    check("reach: an HTTPError carries its own status, so a server answer "
          "is never reported as a dead link",
          reach.stage_of(he) == "server"
          and reach.classify(he)[0] == reach.UNKNOWN, reach.stage_of(he))
    check("reach: stage_of() never GUESSES 'connect' for a server answer",
          reach.stage_of(he) != "connect")

    # (b) a request that reached the server but timed out is NOT a firewall
    k, s, _a = reach.classify(TimeoutError("timed out"), stage="send")
    check("reach: a timeout AFTER the request was sent does not blame a "
          "firewall", k == reach.TIMEOUT and "accepted the connection" in s,
          s[:60])

    # (c) Windows raises a BARE TimeoutError('timed out') for a dead local
    # port (measured on 127.0.0.1:49999 - no winerror, no address), so a
    # caller that knows it dialled this machine must be able to say so.
    k, s, _a = reach.classify(TimeoutError("timed out"), stage="connect",
                              host_is_local=True)
    check("reach: a dead LOCAL port reads as a local problem, not a network "
          "block", k == reach.REFUSED and "local proxy" in s.lower(), s[:60])

    # (d) a modern capture portal answers HTML in ~40 ms and so does
    # github.com for a plain page - only a request that HAD to be JSON can
    # be mistaken for a portal, which is the caller's job. Prove the
    # classifier itself is inert without a body and decisive with one.
    k, _s, _a = reach.classify(None, stage="read")
    check("reach: without a body a success-path failure is not invented "
          "as a portal", k != reach.PORTAL, k)

    # urllib wraps the socket error in URLError.reason - the real shape a
    # caller sees. Model it with the documented attribute instead of
    # patching OSError.reason (which is not assignable in typeshed).
    import urllib.error

    def _wrapped(inner):
        outer_ = urllib.error.URLError(inner)
        return outer_

    wrapped = ConnectionRefusedError(10061, "refused")
    ue = _wrapped(wrapped)
    check("reach: stage_of() follows a wrapped socket error",
          reach.stage_of(ue) == "connect", reach.stage_of(ue))
    ge = socket.gaierror(11001, "getaddrinfo")
    check("reach: stage_of() reports a wrapped name lookup as 'dns'",
          reach.stage_of(_wrapped(ge)) == "dns",
          reach.stage_of(_wrapped(ge)))

    # ---- 8. the UPDATE path uses the diagnosis ------------------------
    wsrc = inspect.getsource(appmod.App._update_worker_impl)
    live = [ln for ln in wsrc.splitlines()
            if not ln.strip().startswith("#")]
    body = "\n".join(live)
    check("updates: the transport failure keeps its exception",
          "except OSError as exc:" in body)
    check("updates: the worker classifies the cause instead of dropping it",
          "reach.classify" in body or "classify(exc" in body)
    check("updates: the diagnosis is carried to the UI",
          "net_note" in body and body.count("net_note") >= 2)
    check("updates: the old silent 'offline = True' is not the only answer",
          "net_note = None" in body)
    rsrc = "\n".join(ln for ln in inspect.getsource(
        appmod.App._update_result).splitlines()
        if not ln.strip().startswith("#"))
    check("updates: _update_result accepts the diagnosis (old callers "
          "still work)", "net_note=None" in rsrc)
    check("updates: the label names the real cause, not 'offline'",
          "could not be reached" in rsrc and "net_note" in rsrc)
    check("updates: the flat 'offline - will re-check later' is gone",
          "offline — will re-check later" not in rsrc)

    # ---- 9. the REPORT path uses the diagnosis ------------------------
    dsrc = inspect.getsource(diagupload.DiagSender._send_direct)
    # strip comments AND the docstring: both legitimately QUOTE the old
    # `return None` to explain the bug, and a gate must test the CODE.
    dlines = [ln for ln in dsrc.splitlines()
              if not ln.strip().startswith("#")]
    dcode = "\n".join(dlines)
    doc = diagupload.DiagSender._send_direct.__doc__ or ""
    dcode = dcode.replace(doc.strip(), "") if doc.strip() else dcode
    check("reports: the direct retry keeps its exception",
          "except Exception as exc:" in dcode)
    check("reports: the direct retry returns a classified reason",
          "classify(exc" in dcode and "return False, detail" in dcode)
    check("reports: the direct retry no longer returns a bare None",
          "return None" not in dcode)
    ssrc = inspect.getsource(diagupload.DiagSender._send)
    check("reports: _send prefers the DIRECT attempt's reason",
          "if direct is not None:" in ssrc
          and "return direct" in ssrc)

    # ---- 10. failure_text() turns a classified reason into advice -----
    for kind, want in (("blocked_local", "firewall"),
                       ("timeout", "firewall or a network filter"),
                       ("reset", "blocked"),
                       ("tls_scan", "HTTPS"),
                       ("dns_block", "DNS"),
                       ("portal", "login or filter page"),
                       ("offline", "no working connection")):
        txt = diagui.failure_text({"last_error": f"{kind}: a cause \u2014 an action"})
        check(f"reports: the row explains a {kind} verdict in plain words",
              want.lower() in txt.lower(), txt[:60])
    txt = diagui.failure_text(
        {"last_error": "blocked_local: x \u2014 allow HookIP.exe in that app's rules"})
    check("reports: the row tells the user what to DO, not just what failed",
          "What helps:" in txt and "allow HookIP.exe" in txt)
    # a legacy raw error keeps its old classification (no regression)
    txt = diagui.failure_text(
        {"last_error": "URLError: [WinError 10061] actively refused"})
    check("reports: a legacy raw WinError still reads as a refused proxy",
          "proxy" in txt.lower(), txt[:60])

    # ---- 11. RUNTIME, not just source shape: the SENDER's real path -----
    # The source gates above prove the code was edited; this proves the
    # edited code actually behaves. A stub that answers with a refused
    # socket must leave the row queued and hand the caller a reason.
    import types as _types

    def _sender(open_direct=None):
        q = _types.SimpleNamespace(
            rows=[], drop=lambda rows: None, snapshot=lambda: [],
            clear=lambda: 0)
        s = diagupload.DiagSender(q, log=None)
        if open_direct is not None:
            s._open_direct = open_direct
        return s

    _rows = [{"app_version": "9.9.9", "level": "error", "exc": "probe",
              "msg": "reach probe", "redactions": 0, "install_id": "probe",
              "context": "probe", "client_ts": "now"}]
    proxy_refused = ConnectionRefusedError(
        10061, "No connection could be made because the target machine "
               "actively refused it")
    sender = _sender()
    real_urlopen = urllib_request.urlopen
    try:
        def _refuse(req, *a, **k):
            raise proxy_refused
        diagupload.urlopen = _refuse
        sender._open_direct = lambda req: (_ for _ in ()).throw(proxy_refused)
        ok, why = sender._send(list(_rows))
    finally:
        diagupload.urlopen = real_urlopen
        try:
            urllib_request.urlopen = real_urlopen
        except Exception:      # noqa: BLE001
            pass
    check("reports: a send through a refused proxy is NOT reported as sent",
          ok is False, repr(ok))
    check("reports: the refusal comes back with a CLASSIFIED reason, not a "
          "traceback", str(why).startswith(("refused:", "blocked_local:",
                                            "timeout:")), str(why)[:90])
    check("reports: the refusal's reason is readable plain English",
          "refused" in diagui.failure_text({"last_error": why}).lower(),
          diagui.failure_text({"last_error": why})[:70])

    total = len(RESULTS)
    good = sum(1 for _n, ok_ in RESULTS if ok_)    # The battery finds a suite by its "Summary:" line (tests/run_all.py).
    print(f"Summary: {good}/{total} passed", flush=True)
    return 0 if good == total else 1


if __name__ == "__main__":
    sys.exit(main())
