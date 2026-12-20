"""Why a host cannot be reached - and what the USER can do about it.

WHY THIS EXISTS. Two product features are useless when a network blocks
them: "Check for updates" (GitHub) and anonymous error reports (Supabase).
Both used to collapse EVERY transport failure into one sentence:

    "offline - will re-check later"            (updates)
    "Could not send the reports."              (reports)

so a user behind a school/office firewall, an antivirus HTTPS scanner or a
captive portal was told nothing, could do nothing, and could not even tell
the maintainer what happened - the exact "we know nothing what causes it"
report. The exception was caught and thrown away (`except OSError:` then
`offline = True`).

The classifier here turns the exception ALREADY IN HAND plus two cheap
passive checks into:

    (kind, sentence, action)

`kind` is a stable token for tests and logs; `sentence` is what the label
shows; `action` is one concrete thing the user can do. It never raises, it
never opens a network connection on its own, and it is pure with respect to
its arguments so it can be unit-tested without a network.

THE DISTINCTIONS MATTER, because the remedy differs:
  - you are offline          -> fix your connection
  - the host resolves but the
    connection is refused    -> a local firewall/AV is blocking HookIP.exe
  - the handshake times out  -> a middlebox drops TLS to that host
  - the connection resets    -> a filter/inspection device cuts the stream
  - the certificate is wrong -> antivirus HTTPS scanning is impersonating it
  - an HTML page answers     -> a captive portal or a filter login page
  - the name does not resolve-> DNS filtering (or genuinely offline)
"""
import socket
import ssl
import threading
import time

# ---- kinds -------------------------------------------------------------
OFFLINE = "offline"           # no route/DNS at all
REFUSED = "refused"           # something actively refused the socket
BLOCKED_LOCAL = "blocked_local"   # our own process was denied the socket
TIMEOUT = "timeout"           # nothing answered in time
RESET = "reset"               # the stream was cut mid-flight
TLS_SCAN = "tls_scan"         # certificate not trusted: AV/middlebox
PORTAL = "portal"             # an HTML page answered, not the API
DNS_BLOCK = "dns_block"       # the name does not resolve (filter)
TLS_EGRESS = "tls_egress"     # TLS refused outright: egress filtered
UNKNOWN = "unknown"           # genuinely not understood: say so honestly


def _to_self(low: str) -> bool:
    """Does this failure concern a connection to this very machine?"""
    for needle in ("127.0.0.1", "localhost", "[::1]", "::1", "0.0.0.0"):
        if needle in low:
            return True
    return False


def _status_of(exc) -> int:
    """The HTTP status an exception carries, or 0 for a transport failure.

    `urllib.error.HTTPError` subclasses both `OSError` and
    `urllib.error.URLError`, so EVERY transport-shaped `except` clause in
    the app catches it. Reading the status here is what keeps a server's
    answer out of the "your firewall dropped it" branches.
    """
    if exc is None:
        return 0
    code = getattr(exc, "code", None)
    if isinstance(code, int) and 100 <= code <= 599:
        return code
    return 0


def _low(exc) -> str:
    if exc is None:
        return ""
    try:
        return f"{type(exc).__name__}: {exc}".lower()
    except Exception:          # noqa: BLE001 - a broken __str__ is not fatal
        return ""


def _winerr(exc) -> int:
    """The Windows error number inside an OSError chain, or 0."""
    seen = 0
    cur = exc
    while cur is not None and seen < 6:
        code = getattr(cur, "winerror", None)
        if isinstance(code, int):
            return code
        nxt = getattr(cur, "reason", None)
        if nxt is None or nxt is cur:
            nxt = getattr(cur, "__cause__", None)
        cur = nxt
        seen += 1
    return 0


def classify(exc=None, *, stage="connect", http_status=0, body_head="",
             host_is_local=False, target=""):
    """(kind, sentence, action) for a failed reach to a service host.

    `http_status` may come from the caller OR from `exc` itself. An
    urllib.error.HTTPError IS an OSError, so a caller that forwards the
    exception and forgets the status would otherwise hand a server's 404
    to the transport branches - and "no answer came back in time" for a
    host that answered in 40 ms is the exact false positive this file
    exists to prevent. The status is therefore read off the exception.

    `stage` is where the caller got to: "dns" (name lookup), "connect"
    (the TCP/TLS handshake), "send" (the request went out), "read" (we
    were reading the answer). `body_head` is the first bytes of an
    unexpected body - pass it ONLY for a request that had to answer in
    JSON, never for a plain page.

    `host_is_local`/`target`: Windows raises a BARE `TimeoutError("timed
    out")` for a dead local port - no winerror, no address (measured) - so
    a caller that knows it was dialling this machine's own proxy listener
    must say so, or a stopped app gets blamed on the network.
    """
    if not http_status:
        http_status = _status_of(exc)
    low = _low(exc)
    if target:
        low += " " + str(target).lower()
    wn = _winerr(exc) if isinstance(exc, OSError) else 0

    # ---- NOTHING FAILED: there is no reach to explain -------------------
    # `exc=None` means no exception occurred at all. It used to fall
    # through to the transport branches, where the FINAL one is a TIMEOUT
    # test - and a bare TimeoutError is an OSError with neither winerror
    # nor errno, which is EXACTLY the shape this classifier treats as "a
    # timeout". So "I have no error to explain" came back as "no answer
    # came back in time", the one headline a user should never be given
    # about a call that succeeded. Say what is true instead of guessing at
    # an exception that is not there.
    if exc is None and not http_status and not body_head:
        return (UNKNOWN,
                "HookIP has no network error to explain",
                "nothing to fix - this is not a failure")

    # ---- an HTML page answered: a portal, whatever the exception says ---
    # FIRST, ON PURPOSE. A captive portal usually produces a generic
    # parse/JSON error (its POST "succeeds"), and sometimes a timeout while
    # its login page loads. Both would be misread by the branches below -
    # as a firewall timeout or an unknown fault - while the body in hand
    # says exactly what happened.
    #
    # ONLY WHEN HTML WAS IMPOSSIBLE. A modern capture portal answers in 40 ms
    # with an HTML login page, and so does github.com for a plain page
    # request - which is legitimate. The caller therefore passes
    # `body_head` ONLY for a request that had to answer in JSON (an API or
    # a REST insert). This function must never see a browser-shaped body.
    if _looks_html(body_head):
        return (PORTAL,
                "a login or filter page answered instead of the service",
                "this network intercepts the request - sign in to the "
                "network's portal in your browser, or use a phone hotspot")

    # ---- the server answered: not a reachability problem at all --------
    if http_status:
        if http_status in (401, 403):
            return (REFUSED,
                    "the service answered but refused this app's key",
                    "nothing to do on your side - the app's key must be "
                    "renewed by the maintainer")
        if http_status == 404:
            return (UNKNOWN,
                    "the service answered but has no place for this request",
                    "nothing to do on your side")
        if http_status in (407, 511):
            return (PORTAL,
                    "a proxy in front of the service wants a login",
                    "a corporate proxy is asking for credentials - sign in "
                    "to it in your browser, or turn HookIP's upstream proxy "
                    "off while you do")
        if http_status == 429:
            return (REFUSED,
                    "the service is rate-limiting this PC right now",
                    "waiting is the fix - it retries automatically in a "
                    "few minutes")
        if http_status >= 500:
            return (UNKNOWN,
                    f"the service had a problem of its own (HTTP "
                    f"{http_status})",
                    "nothing to do on your side - retried automatically")
        return (UNKNOWN, f"the service refused the request (HTTP "
                          f"{http_status})", "retried automatically")

    # ---- our own process was denied the socket (a LOCAL firewall) ------
    # WinError 10013 / EACCES. This is the clearest "a security product
    # blocked HookIP.exe itself" signal Windows produces, and the remedy
    # is entirely on the user's side, so it must never read as "offline".
    if wn == 10013 or "access is denied" in low or "permission denied" in low:
        return (BLOCKED_LOCAL,
                "Windows refused the connection from HookIP itself, so a "
                "local firewall or antivirus is blocking HookIP.exe",
                "allow HookIP.exe in that product's app rules (or set it to "
                "'ask' instead of 'block'), then press Check for updates "
                "again")

    # ---- nothing is listening / something said RST ---------------------
    # MEASURED ON THIS PLATFORM: Windows drops the SYN for a dead port and
    # raises a BARE `TimeoutError` - no winerror at all (127.0.0.1:49999 and
    # :59991 both). A ConnectionRefusedError with WinError 10061 appears
    # when something RSTs instead. Both mean "the thing that was supposed
    # to answer did not", and neither is a network block: the remedy is
    # local, so this comes BEFORE the timeout branch.
    if isinstance(exc, ConnectionRefusedError) or wn == 10061 \
            or "actively refused" in low or "10061" in low:
        return (REFUSED,
                "the connection was actively refused",
                "a proxy or firewall on this PC is refusing it - if HookIP "
                "has an upstream proxy set, clear or fix it, then retry")
    # A CONNECTION TO THIS VERY MACHINE CANNOT BE A NETWORK FIREWALL. When
    # the local proxy's listener is gone, HookIP's own port stops
    # answering - and telling the user "this network blocks that service"
    # sent them to check their router over a stopped app.
    if stage == "connect" and (host_is_local or _to_self(low)):
        return (REFUSED,
                "the local proxy HookIP talks to did not answer",
                "press Stop and then Start in HookIP, or turn its "
                "upstream proxy off - then retry")

    # ---- stream cut a second later (a filter, not a dead host) ---------
    # THE EXCEPTION TYPE COUNTS TOO. This branch used to rely on the
    # WinError number or the message wording alone. Windows raises these
    # classes for a cut stream with whatever text the socket layer
    # produced, and the number is absent when the error arrives as a bare
    # Errno (measured: ConnectionResetError(10054, "x") carried no
    # `winerror` at all) - so a RESET fell through to the timeout branch
    # below and the user was told "no answer came back in time", the exact
    # wrong remedy for a filter that cut the stream.
    if (isinstance(exc, (ConnectionResetError, ConnectionAbortedError,
                          BrokenPipeError))
            or wn in (10054, 10060) or "reset by peer" in low
            or "connection reset" in low or "connection aborted" in low
            or "forcibly closed" in low or "unexpected eof" in low
            or "broken pipe" in low or "eof occurred" in low):
        return (RESET,
                "the connection was cut while HookIP was talking to it, "
                "which is what a firewall or a network filter does",
                "this network is filtering that service - try a phone "
                "hotspot to confirm, or ask your admin to allow it")

    # ---- an antivirus HTTPS scanner: the certificate is not real ------
    if isinstance(exc, (ssl.SSLError, ssl.CertificateError)) \
            or "certificate" in low or "ssl" in low and "handshake" in low \
            or "sslerror" in low:
        return (TLS_SCAN,
                "the secure connection was intercepted: a security product "
                "is scanning HTTPS, so its certificate is not the real one",
                "turn off your antivirus's 'HTTPS/web shield/SSL scanning', "
                "or add HookIP to its exclusions - then retry")

    # ---- no name lookup: DNS filtering, or genuinely offline -----------
    if (stage == "dns" or "getaddrinfo" in low
            or "name or service not known" in low
            or "nodename nor servname" in low or "11001" in low
            or "name resolution" in low):
        if local_ip_available():
            return (DNS_BLOCK,
                    "the name could not be looked up even though this PC "
                    "has a working connection, so DNS is being filtered",
                    "switch HookIP's Secure DNS on (Settings) - it resolves "
                    "over HTTPS and usually gets past this - then retry")
        return (OFFLINE,
                "this PC has no working connection right now",
                "connect to Wi-Fi or plug the cable back in - it retries "
                "automatically")

    # ---- nothing answered in time --------------------------------------
    # A TIMEOUT ON A REQUEST THAT WAS SENT IS NOT PROOF OF A FIREWALL. When
    # api.github.com accepts the connection and then does not finish reading
    # (a big POST, a slow answer), stage is "send"/"read": blaming a
    # firewall there would be a false positive. Only a handshake that never
    # completed ("connect") is the firewall signature.
    if (stage == "connect" or "timed out" in low or "timeout" in low
            or wn == 10060):
        if local_ip_available() and stage == "connect":
            return (TIMEOUT,
                    "no answer came back in time although this PC has a "
                    "working connection, which is what a firewall that "
                    "silently drops traffic does",
                    "this network appears to block that service - try a "
                    "phone hotspot to confirm")
        if local_ip_available():
            return (TIMEOUT,
                    "the service accepted the connection but did not answer "
                    "in time",
                    "usually temporary - it is retried automatically")
        return (OFFLINE,
                "this PC has no working connection right now",
                "connect to Wi-Fi or plug the cable back in - it retries "
                "automatically")

    # ---- route-level failures ------------------------------------------
    if (wn in (10051, 10065, 111, 113) or "network is unreachable" in low
            or "no route to host" in low or "network is down" in low):
        if local_ip_available():
            return (TIMEOUT,
                    "this PC has an address but no route to that service, "
                    "so the network is dropping it",
                    "this network appears to block that service - try a "
                    "phone hotspot to confirm")
        return (OFFLINE,
                "this PC has no working connection right now",
                "connect to Wi-Fi or plug the cable back in")

    if _looks_html(body_head):
        return (PORTAL,
                "a login or filter page answered instead of the service",
                "this network intercepts the request - sign in to the "
                "network's portal, or use a phone hotspot")

    # ---- HONEST: a failure it cannot explain must SAY SO -------------------
    # The old code turned this into a confident "offline", which sent users
    # to restart a router that was working. Naming it is what makes the
    # next report diagnosable.
    detail = f"{type(exc).__name__}: {exc}" if exc is not None else "no detail"
    return (UNKNOWN,
            f"an unexpected network error ({detail[:120]})",
            "nothing on this PC to fix - this is retried automatically and "
            "the detail is in the activity log")


def _looks_html(head) -> bool:
    if isinstance(head, (bytes, bytearray)):
        head = bytes(head[:200]).decode("latin-1", "replace")
    h = str(head or "").lstrip()[:200].lower()
    return h.startswith("<!doctype") or h.startswith("<html") \
        or "<html" in h or "<head" in h or "<body" in h


def local_ip_available() -> bool:
    """True when this PC has a non-loopback IPv4 address (no traffic).

    This is the difference between "you are offline" and "this network
    drops that service". It reads the interface table only - no socket is
    opened - so it is safe on the UI thread and in a test process.
    """
    try:
        from .netif import active_link
        kind, name = active_link()
        if str(kind or "") in ("Ethernet", "Wi-Fi", "VPN"):
            return True
        if name:
            return True
    except Exception:          # noqa: BLE001 - never let a probe raise
        pass
    try:
        host = socket.gethostbyname(socket.gethostname())
        return bool(host) and not host.startswith("127.")
    except Exception:          # noqa: BLE001
        return False


def resolve_over_https(host, cfg, log=None, chunk=2, timeout_s=6.0):
    """{'ip': str} when HookIP's OWN secure resolver can find `host`, else {}.

    WHY THIS EXISTS. `classify()` can now NAME DNS filtering as the reason
    "Check for updates" and error reports fail, and its advice is to turn
    Secure DNS on. But the update check and the report uploader never used
    the resolver AT ALL: they handed the name to the OS (urllib), so on a
    network that Poisons/hijacks plain DNS both features were dead while
    HookIP's own DoH/secure path - the whole point of the app - was
    available and unused. A user could not even be told to "turn it on"
    while a better route existed for free.

    This does NOT change the user's settings and does NOT linger: it is
    used only to retrieve ONE address for a request that already failed on
    the plain-DNS route, so a working configuration is never altered.

    `cfg.doh_enabled` is honoured as-is: when the user has Secure DNS off,
    the resolver still uses its system/TCP fallbacks, which are no worse
    than what urllib just did. Never raises; bounded by `timeout_s`."""
    if not host:
        return {}
    deadline = time.monotonic() + max(1.0, float(timeout_s))
    try:
        from . import doh as _doh
        res = _doh.Resolver(cfg, log, chunk=chunk)
        # WALL-CLOCK GUARD: a resolver chain is bounded per attempt, but a
        # wedged socket can outlive its own timeout on this platform. The
        # caller is a background worker, so one thread that lingers is
        # acceptable - blocking the caller until it answers is not.
        box = {}

        def _work():
            try:
                box["ips"] = list(res.resolve(str(host)) or [])
            except Exception as exc:      # noqa: BLE001 - a fallback, not a contract
                box["err"] = f"{type(exc).__name__}: {exc}"

        th = None
        try:
            th = threading.Thread(target=_work, name="hookip-reach-resolve",
                                  daemon=True)
            th.start()
        except RuntimeError:
            _work()
        if th is not None:
            th.join(max(0.1, deadline - time.monotonic()))
        ips = box.get("ips") or []
    except Exception:      # noqa: BLE001 - never let a fallback raise
        return {}
    for ip in ips:
        # a block page/sinkhole is what a FILTER returns, not a route
        if not _is_unusable(ip):
            return {"ip": str(ip)}
    return {}


def _is_unusable(ip) -> bool:
    """True for addresses that are a filter's answer, never a destination."""
    try:
        from .doh import is_filter_blockpage, is_sinkhole
        return bool(is_sinkhole(ip) or is_filter_blockpage(ip))
    except Exception:      # noqa: BLE001
        return False


def stage_of(exc) -> str:
    """Which stage a failure happened in, from the exception itself.

    "dns", "connect", "server" (the host ANSWERED with a status), or
    "send" for anything else. Never guesses "connect": that guess is what
    let an HTTP 404 be explained as "no answer came back in time".
    """
    if _status_of(exc):
        return "server"
    cur = exc
    for _ in range(6):
        if cur is None:
            break
        if isinstance(cur, socket.gaierror):
            return "dns"
        if isinstance(cur, ssl.SSLError):
            return "connect"
        if isinstance(cur, (ConnectionRefusedError, ConnectionResetError,
                            ConnectionAbortedError, TimeoutError)):
            return "connect"
        nxt = getattr(cur, "reason", None)
        if nxt is None or nxt is cur:
            nxt = getattr(cur, "__cause__", None)
        cur = nxt
    return "send"
