"""HookIP local proxy: CONNECT tunnelling with fragmented TLS ClientHello,
plain-HTTP forwarding, PAC serving and live statistics."""
import errno
import functools
import ipaddress
import re
import select
import socket
import threading
import time
from collections import deque
from typing import Any, Callable

from . import antidebug, directlist, native as _native, tlsfrag
from .perf import profile
from . import dnsmsg
from .doh import Resolver, ResolveError

_MAX_CONNECTIONS = profile().max_connections
# adaptive cap for the learned host table (set by perf.apply_limits when
# the tuner tightens the profile; None = follow profile().domain_cap)
_DOMAIN_CAP_OVERRIDE = None


def _set_domain_cap(n):
    """Module-level override for the host-table cap (best effort)."""
    global _DOMAIN_CAP_OVERRIDE
    try:
        v = int(n or 0)
        _DOMAIN_CAP_OVERRIDE = v if v > 0 else None
    except (TypeError, ValueError):
        pass


def _stage3_call(name, *args):
    """Call an optional Rust stage-3 helper; None means use the Python path."""
    try:
        from . import rustcore
        if rustcore.available():
            fn = getattr(rustcore, name, None)
            if fn is not None:
                return fn(*args)
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return None


_hide_tls = threading.local()   # per-worker "debugger-hidden" latch


class _Worker:
    """An idle connection-worker thread parked in the pool.

    A worker is created with the socket it should serve; it runs
    `_handle(csock)` (which closes the socket and releases the connection
    slot in its own `finally`) and then parks waiting for the next socket
    handed over by `_spawn_worker`. It exits after _IDLE_WORKER_TTL so a
    quiet session does not keep a crowd of threads alive. The accept loop
    is the ONLY producer; the worker is the only consumer."""
    _IDLE_WORKER_TTL = 15.0

    def __init__(self, server, csock):
        self._server = server
        self._sock = csock
        self._run_next = True       # first job: the ctor's socket
        self._ev = threading.Event()
        self._lock = threading.Lock()
        self._done = False
        self._alive = True
        self._parked = False        # True only while waiting in the pool
        self.thread = threading.Thread(target=self._run, daemon=True,
                                       name="hookip-worker")

    def acquire(self, csock):
        """Hand a socket to this parked worker; True if accepted.

        LOCK ORDER: pool lock first, then the worker lock. Every other
        path that touches both uses the same order (parking, prune, the
        idle-timeout retirement), so the order cannot deadlock.

        The state is rechecked under the worker lock as well: retire()
        takes only the worker lock, so checking it solely under the pool
        lock let an acquire race a retire and return True for a worker
        that was exiting - dropping the accepted socket and leaking its
        connection slot. On refusal the caller keeps the socket and tries
        another candidate or spawns a fresh worker."""
        with self._server._idle_workers_lock:
            if self._done or not self._parked or self._sock is not None:
                return False
            try:
                self._server._idle_workers.remove(self)
            except ValueError:
                return False
            with self._lock:
                if self._done or not self._parked or self._sock is not None:
                    return False
                self._sock = csock
                self._parked = False
                self._ev.set()
        return True

    def retire(self):
        """Wake a parked worker so it exits without taking a new socket.

        A socket already handed off by acquire() is NOT dropped: the
        worker keeps it and handles it before exiting, so its connection
        slot is always released. Only an idle parked worker clears its
        socket here."""
        with self._lock:
            self._done = True
            if self._parked:
                self._parked = False
                self._sock = None
            self._ev.set()

    def wake(self):
        self._ev.set()

    def _run(self):
        # helper method keeps the loop body readable and the accounting
        # in ONE place: every exit path must drop this worker's live count
        # and take the worker out of the pool list (a retired worker must
        # never be handed to a later connection)
        try:
            self._loop()
        finally:
            with self._server._idle_workers_lock:
                try:
                    self._server._idle_workers.remove(self)
                except ValueError:
                    pass
            self._server._drop_worker()
            self._alive = False

    def _loop(self):
        first = True
        while True:
            csock = None
            if first:
                first = False
                with self._lock:
                    csock = self._sock
                    self._sock = None
            else:
                # Park under the pool lock and clear/append atomically with
                # respect to acquire(): an acquire can only see us after the
                # append, and our own timeout retirement uses the same
                # pool->worker lock order as acquire().
                with self._server._idle_workers_lock:
                    with self._lock:
                        if self._done:
                            return
                        self._ev.clear()
                        self._parked = True
                        self._server._idle_workers.append(self)
                woke = self._ev.wait(self._IDLE_WORKER_TTL)
                if not woke:
                    # The wait can time out just after acquire() stored the
                    # socket and set the event. Taking the pool lock first
                    # serializes with acquire(): either acquire won and the
                    # socket is here (handle it!), or we won and retire.
                    with self._server._idle_workers_lock:
                        with self._lock:
                            if self._sock is not None:
                                csock = self._sock
                                self._sock = None
                                self._parked = False
                            else:
                                self._done = True
                                self._parked = False
                            try:
                                self._server._idle_workers.remove(self)
                            except ValueError:
                                pass
                            if csock is None:
                                return
                else:
                    with self._lock:
                        self._parked = False
                        csock = self._sock
                        self._sock = None
                        if csock is None:
                            return
            if csock is None:
                continue
            try:
                self._server._handle(csock)
            except Exception:        # noqa: BLE001 - never kill a worker
                try:
                    csock.close()
                except OSError:
                    pass
                try:
                    self._server._conn_limit.release()
                except ValueError:
                    pass
            with self._lock:
                if self._done:
                    return


class ClientAbortError(OSError):
    """Client opened a connection but sent nothing / hung up early.
    Browsers do this constantly (speculative preconnects) — it is NOT a
    proxy failure and must not be counted or alarmed as one."""


# patchable for tests: adaptive backoff between DPI-killed attempts
_SLEEP = time.sleep


class DpiReset(OSError):
    """The upstream reset/killed the connection during the ClientHello
    exchange - the classic DPI fingerprint-kill signature. Fragmentation
    strategy retries exist to defeat exactly this.

    `cert=True` marks a CERTIFICATE verdict (a TLS alert 46/48): the
    split may still have been the trigger, so the in-connection
    escalation runs, but the cross-connection DPI memory must not learn
    from it.
    """

    def __init__(self, message="", *args, cert=False, terminal=False):
        super().__init__(message, *args)
        self.cert = cert
        # terminal: the server ANSWERED and refused (a fatal TLS alert that
        # is not an SNI rejection). The ladder must stop instead of
        # re-sending the same hello under another split.
        self.terminal = terminal


class ConnectDead(OSError):
    """The TCP connect itself failed (timed out / network unreachable /
    refused) before any ClientHello byte was sent. Fragmentation strategy
    changes cannot influence a SYN that never completed — retrying all 3
    strategies is pure waste (~9 s for a dead host).

    `silent=True` marks the subclass of failure where the server ACCEPTED
    the connection and sent nothing back. Callers must branch on this flag,
    not on English substrings in the message.

    `refused=True` marks a POLICY refusal: the network's own proxy is
    alive and answered CONNECT for this hostname with a status that is not
    200 (403 filter, 407 auth, policy page). The route and the DNS answer
    are FINE - dropping the cached IPs or re-resolving would "poison" a
    working name because a filter said no. Callers must not treat it as a
    dead edge."""

    def __init__(self, message="", *args, silent=False, refused=False):
        super().__init__(message, *args)
        self.silent = silent
        self.refused = refused


class UpstreamDied(DpiReset):
    """The upstream server accepted the connection but died before ever
    sending anything back (mid-handshake reset after our 1.5s probe window).
    Retrying with a different fragmentation strategy can defeat it."""


class UpRefused(OSError):
    """The network proxy is ALIVE but refused the CONNECT (407 auth, 403
    filter, ...). Deliberately NOT ConnectDead: a refusing proxy proves
    reachability, so it must not open the dead-upstream circuit breaker
    (and trigger direct failover — the network REQUIRES the proxy; going
    direct against an auth failure would leak filtered traffic)."""


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.total_conns = 0
        self.active = 0
        self.failed = 0
        self.blocked = 0
        self.up = 0
        self.down = 0
        self.domains = {}          # host -> [conns, up, down]
        self._dom_rev = 0          # bumped on every visible-domain change
        self._top_rev = -1         # revision the cached top slice describes
        self._top_cache = []       # [(host, conns, up, down)] for _top_rev
        # 4 Hz sampling: 720 slots = the same 3 minutes of history the
        # 1 Hz/180-slot ring held, but with four times the resolution - the
        # throughput graph gets a real curve instead of 180 steps.
        self.samples = deque(maxlen=720)   # (up/s, down/s)
        self._rate_seq = 0        # see sample_rate(): change counter
        self._rate_cache = (0.0, 0.0, -1)
        self._last_up = 0
        self._last_down = 0
        self._t = time.time()
        # THE HELPER'S MIRROR OF THIS RING: hookip_spark_push / spark_clear
        # keep a copy of the same 720 pairs inside the native helper so the
        # dashboard frame needs no Python flatten, peak scan or activity
        # scan. `_ring_rev` counts every mirror event attempted since this
        # object existed; `_ring_base` is the helper revision right after
        # the clear that emptied the ring for this Stats (None when the
        # helper is absent or its mirror lost a push). The two rings are in
        # sync only while the helper reports revision == base + _ring_rev
        # AND the same count - see spark_state().
        self._ring_rev = 0
        self._ring_base = _native.spark_clear()

    def conn_open(self, host):
        with self.lock:
            self.total_conns += 1
            self.active += 1
            d = self.domains.setdefault(host, [0, 0, 0])
            d[0] += 1
            self._dom_rev += 1

    def rename(self, old, new):
        """Move a connection's accounting from `old` to `new`.

        The connection is counted the moment it is accepted - long before the
        ClientHello reveals which site it is for - so it was first booked
        against the CONNECT address. Once the SNI names the real site, that
        booking has to MOVE: leaving it behind left a phantom IP row
        ("1 conn, 0 B") above the site that actually carried the bytes.
        Byte counters follow the connection too, so a rename mid-transfer
        cannot split one site's traffic across two rows.
        """
        if not old or old == new:
            return
        with self.lock:
            src = self.domains.get(old)
            if src is None:
                return
            dst = self.domains.setdefault(new, [0, 0, 0])
            dst[0] += src[0]
            dst[1] += src[1]
            dst[2] += src[2]
            del self.domains[old]
            self._dom_rev += 1

    def conn_close(self, failed=False, blocked=False):
        with self.lock:
            self.active = max(0, self.active - 1)
            if blocked:
                self.blocked += 1
            elif failed:
                self.failed += 1

    def add(self, host, up=0, down=0):
        with self.lock:
            self.up += up
            self.down += down
            d = self.domains.get(host)
            if d is None:
                # RE-CREATE, DO NOT DROP: the cap eviction below can remove
                # a host whose connection is STILL RUNNING, and every byte
                # it relays afterwards used to be discarded silently - a
                # long download disappeared from Top domains mid-transfer.
                d = self.domains[host] = [0, 0, 0]
            d[1] += up
            d[2] += down
            self._dom_rev += 1

    def tick(self):
        now = time.time()
        with self.lock:
            dt = max(0.001, now - self._t)
            up = (self.up - self._last_up) / dt
            down = (self.down - self._last_down) / dt
            self.samples.append((up, down))
            self._rate_seq += 1
            self._last_up, self._last_down, self._t = self.up, self.down, now
            # Mirror the pair into the helper's 720-slot ring: the dashboard
            # frame then reads the graph straight from the helper with no
            # Python flatten/peak scan. Pushed INSIDE the lock so a
            # concurrent reset() cannot slip its clear between the append
            # and the push. A failed push (helper absent or retired) drops
            # `_ring_base` for good, so spark_state() never claims the two
            # rings agree once the mirror has missed a pair.
            if self._ring_base is not None:
                if _native.spark_push(up, down) is None:
                    self._ring_base = None
            self._ring_rev += 1

    def top_domains(self, k=15):
        with self.lock:
            if self._top_rev == self._dom_rev:
                # no domain/byte change since the last dashboard tick:
                # re-sorting thousands of entries 2x/s bought nothing
                return [tuple(row) for row in self._top_cache]
            cap = profile().domain_cap
            if _DOMAIN_CAP_OVERRIDE is not None:
                cap = min(cap, _DOMAIN_CAP_OVERRIDE)
            if len(self.domains) > cap:
                # long sessions meet thousands of unique hosts; keeping every
                # one grows memory and makes this sort (2x/s) grind. Drop the
                # least-trafficked half when the table gets fat (hardware-scaled).
                keep = sorted(self.domains.items(),
                              key=lambda kv: -(kv[1][1] + kv[1][2]))[:cap // 2]
                self.domains = dict(keep)
                # the eviction sort just ranked EVERY entry: reuse it for the
                # display slice instead of sorting the whole table a
                # SECOND time on the same key (the old double sort paid
                # 2x the O(n log n) per dashboard tick while fat)
                items = keep[:k]
            else:
                # only the top k are needed — O(n log k), not a full sort
                import heapq
                items = heapq.nlargest(
                    k, self.domains.items(),
                    key=lambda kv: kv[1][1] + kv[1][2])
            # PSEUDO-HOSTS ARE NOT SITES: "(malformed request)" and
            # "(invalid port)" are internal accounting entries, and a
            # malformed-request storm could put one at the TOP of a
            # user-facing "Top domains" list.
            items = [(h, v) for h, v in items if not h.startswith("(")]
            result = [(h, c, u, d) for h, (c, u, d) in items]
            self._top_rev = self._dom_rev
            self._top_cache = [tuple(row) for row in result]
            return list(result)

    def snapshot_samples(self):
        """Thread-safe copy of the throughput samples. The dashboard used
        to do list(self.samples) straight off the deque while the ticker
        thread appended — CPython deques may raise RuntimeError('deque
        mutated during iteration') mid-copy, which the dashboard's catch-all
        then logged as a spurious 'dashboard refresh error'."""
        with self.lock:
            return list(self.samples)

    def sample_rate(self, seq=None):
        """The LAST throughput sample: (up B/s, down B/s, seq).

        Why not snapshot_samples()[-1]: the deque holds up to 720 samples
        and list() copies all of them. The dashboard sparkline may copy it
        once per refresh, but the STATUS BAR only needs the last pair - on
        a 1.5 s tick that was a 720-element copy every time. `seq` is a
        growing counter, so a caller can skip the locked read entirely
        when nothing new arrived."""
        with self.lock:
            if self._rate_seq == seq:
                return self._rate_cache
            last = self.samples[-1] if self.samples else (0.0, 0.0)
            self._rate_cache = (float(last[0]), float(last[1]),
                                self._rate_seq)
            return self._rate_cache

    def totals(self):
        with self.lock:
            return (self.total_conns, self.active, self.up, self.down,
                    self.failed, self.blocked)

    def reset(self):
        with self.lock:
            self.total_conns = self.active = self.failed = self.blocked = 0
            self.up = self.down = 0
            self.domains.clear()
            self._dom_rev += 1
            self._top_rev = -1
            self._top_cache = []
            self.samples.clear()
            # Empty the helper's mirror too, inside the lock (see tick()):
            # leaving the old curve in the helper would draw stale traffic
            # after Reset until the count happened to match again. The
            # clear bumps the helper revision like a push does, so
            # _ring_rev counts it too and the base stays the init value.
            if self._ring_base is not None:
                if _native.spark_clear() is None:
                    self._ring_base = None
            self._ring_rev += 1
            self._rate_seq += 1
            self._last_up = self._last_down = 0
            self._t = time.time()

    def spark_state(self):
        """Cheap sync probe for the helper's sparkline mirror (no copy).

        Returns `(count, expected_helper_rev, last_up, last_down)`:
        `samples` holds `count` pairs and its newest pair is `(last_up,
        last_down)`. `expected_helper_rev` is the revision
        hookip_spark_ring_info() must report for the helper's ring to hold
        EXACTLY these samples (it also requires the same count); None when
        the helper is absent or its mirror missed a push, which tells the
        Graph to keep its Python/flat path.
        """
        with self.lock:
            last = self.samples[-1] if self.samples else (0.0, 0.0)
            exp = None
            if self._ring_base is not None:
                exp = (int(self._ring_base) + self._ring_rev) & 0xFFFFFFFF
            return (len(self.samples), exp,
                    float(last[0]), float(last[1]))


def _norm_domain_py(s):
    """Comparable domain form: trimmed, lowercased, no trailing dot,
    no trailing :port (a pasted 'https://host:8080/x' pattern used to
    keep the port and never match), IDN labels in punycode (the wire
    form) so 'bücher.com' can match the punycode hostname that arrives
    in CONNECT targets.

    lru_cached: is_excluded() runs PER CONNECTION and re-normalized the
    whole pattern list on every call — on a weak machine with a large
    exclusion list that was thousands of IDN-encode attempts per second
    for patterns that never change. Pure function of the string; the
    cache is bounded."""
    s = (s or "").strip().lower().rstrip(".")
    # pasted-URL and userinfo forms in a hand-edited pattern: the UI
    # parser strips these, but a settings.json written by hand (or an
    # old config) could still carry them — every side must normalize
    # the same way or a pattern works on one side and dead on another
    had_scheme = bool(re.match(r"^[a-z0-9+.-]+://", s))
    if had_scheme:
        s = re.sub(r"^[a-z0-9+.-]+://", "", s)
    # cut path/userinfo — but NOT the '?' on a scheme-less pattern: '?'
    # is a legitimate shExpMatch WILDCARD ('exam?le.com' matches one
    # char); only a real URL's query string may be cut (the old
    # unconditional split('?') truncated the wildcard pattern to 'exam')
    s = (s.split("/")[0].split("?")[0] if had_scheme
         else s.split("/")[0]).split("@")[-1].strip(".")
    # '.strip(.)' also fixes the '.example.com' idiom (other tools write
    # subdomains like this): the old form matched NOTHING on the tunnel
    # side (a glob starting with a literal dot) and left the bare domain
    # unexcluded on the PAC — while 'example.com' (which already covers
    # subdomains) was what the user meant
    if s.startswith("[") and "]" in s:
        s = s[1:].split("]")[0]
    elif s.count(":") == 1 and s.split(":", 1)[1].isdigit():
        s = s.split(":", 1)[0]
    if any(ord(c) > 127 for c in s):
        # ONE IDNA CONVENTION: label by label, like the resolver's cache
        # key and the Windows bypass list. A whole-name encode() here
        # refused a name whose single long label is perfectly valid to
        # dnsmsg.encode_query, so the tunnel and the wire disagreed.
        s = dnsmsg.idna_name(s)
    return s


@functools.lru_cache(maxsize=2048)
def _norm_domain(s):
    """Rust-served cached wrapper around :func:`_norm_domain_py`."""
    if isinstance(s, str) and s.isascii():
        got = _stage3_call("proxy_norm_domain", s)
        if got is not None:
            return got
    return _norm_domain_py(s)


def _is_loopback_host_py(host):
    """True for loopback/unspecified hostnames and addresses (IPv6 safe)."""
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h or h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return bool(ip.is_loopback or ip.is_unspecified)
    except ValueError:
        return False


def _is_loopback_host(host):
    """True for loopback/unspecified hostnames and addresses (IPv6 safe)."""
    if isinstance(host, str) and host.isascii():
        got = _stage3_call("proxy_is_loopback", host)
        if got is not None:
            return got
    return _is_loopback_host_py(host)


def _is_self_target(host, port, own_port):
    """True when a client asked HookIP to tunnel to HOOKIP ITSELF.

    The classic proxy self-loop: a client (or a page that ignores the
    system bypass list) sends CONNECT 127.0.0.1:<proxy port>. The proxy
    answers 200, dials its own listener, and the new connection waits for
    a request head that never comes - two connect slots held for the whole
    hello timeout. Enough of them (a loop, a port scanner, a page that
    probes localhost) starve the connection cap and every real request
    starts getting 503s / refused connections while HookIP "runs".
    """
    try:
        if int(port) != int(own_port):
            return False
    except (TypeError, ValueError):
        return False
    h = str(host or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h.rstrip(".") in ("127.0.0.1", "localhost", "::1", "0.0.0.0")


def _catchall_pattern_py(pat):
    """True when an exclusion pattern matches essentially EVERY host.

    '*', '*.' and '*.*' all normalize to a glob of only wildcards and
    dots. All three exclusion sides (tunnel, served PAC, WinINET
    ProxyOverride) honor it - which means the whole app goes DIRECT and
    HookIP silently does nothing. The Start audit must WARN about every
    spelling that does this, not only the two literal forms it knew
    ('*' and '**'): '*.*' looked harmless and disabled everything.
    """
    q = _norm_domain(pat)
    return bool(q) and q.strip("*").strip(".") == ""


def catchall_pattern(pat):
    """True when an exclusion pattern matches essentially EVERY host."""
    if isinstance(pat, str) and pat.isascii():
        got = _stage3_call("proxy_catchall", pat)
        if got is not None:
            return got
    return _catchall_pattern_py(pat)


def _shexp_rx(pat):
    """Compiled shExpMatch-semantics glob for ONE exclusion pattern.

    The tunnel side used to match with fnmatch — whose [seq] character
    classes made a pattern like 'staging[1-3].example.com' exclude
    staging1…3 on the TUNNEL while the served PAC (shExpMatch: '* and
    ? are wildcards, everything else LITERAL') and the WinINET
    ProxyOverride treated it as a literal string. One pattern, three
    different behaviors — the [seq] divergence is gone now: * and ? are
    wildcards, every other character (including [ and ]) is literal,
    exactly like shExpMatch. lru_cached: compiled once per pattern."""
    parts = []
    for ch in pat:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    return re.compile("^" + "".join(parts) + "$", re.DOTALL)


def _shexp_match_py(pat, host):
    return _shexp_rx(pat).match(host) is not None


def _shexp_match(pat, host):
    if isinstance(pat, str) and isinstance(host, str):
        got = _stage3_call("proxy_shexp_match", pat, host)
        if got is not None:
            return got
    return _shexp_match_py(pat, host)


def is_excluded(host, patterns):
    """User exclusions — the tunnel-side match, ALIGNED with the served PAC
    (which emits both the bare domain and a subdomain rule) AND the
    WinINET ProxyOverride (manual mode):

      'example.com'    -> the domain itself AND every subdomain. The old
                          fnmatch-only check caught ONLY the bare domain,
                          so one exclusion behaved differently in manual
                          vs PAC mode (the tunnel ignored what the PAC
                          bypassed, and vice versa).
      '*.example.com'  -> subdomains AND the bare domain ('*.x' cannot
                          match the bare form in a glob — the PAC emits
                          both; now the tunnel does too).
      wildcard patterns-> shExpMatch semantics (* and ? only), same as
                          the PAC and WinINET.
      '127.0.0.1'      -> EXACT only (the PAC and ProxyOverride never
                          match 'subdomains' of a dotted-IP pattern; the
                          tunnel used to also match 'foo.127.0.0.1').

    'notexample.com' still never matches 'example.com'. Case and trailing
    dots are normalized; IDN patterns are compared in punycode."""
    if directlist.matches(host):
        # DeepAI Code's API/auth/download hosts: the local fragmented
        # proxy interrupted their long-lived HTTPS flows, which looked
        # like "internet off" while DeepAI was running. They never enter
        # the tunnel (see directlist.py); the PAC/Windows bypass list
        # carry the same hosts so all three sides agree.
        return True
    h = _norm_domain(host)
    for pat in patterns:
        p = _norm_domain(pat)
        if not p:
            continue
        # junk filter — the SAME one the served PAC and the WinINET
        # ProxyOverride apply (control chars, quotes, backslash, ';'):
        # an invalid pattern must be dead EVERYWHERE or nowhere, not
        # excluded through the tunnel while the PAC silently ignores it
        if any(ord(c) < 0x20 or ord(c) == 0x7f for c in p) \
                or '"' in p or "'" in p or "\\" in p or ";" in p:
            continue
        if _shexp_match(p, h):
            return True
        if p.startswith("*."):
            base = p[2:]
            if h == base or h.endswith("." + base):
                return True
        elif ("." in p and "*" not in p and "?" not in p
                and not p.replace(".", "").isdigit()):
            # bare dotted domain: every subdomain too (PAC parity).
            # All-digit patterns are IP literals — the PAC and WinINET
            # treat them as exact-only, so the tunnel does the same
            # (a host like 'foo.127.0.0.1' is not a subdomain of the
            # machine's loopback, it is a crafted lookalike name).
            if h.endswith("." + p):
                return True
    return False


# RAW-FIRST hosts: anti-bot engines (Arkose Labs 'press and hold',
# hCaptcha, Cloudflare Turnstile) fingerprint the TLS handshake. A
# fragmented ClientHello makes the segments arrive split across TCP
# boundaries — the risk engine flags the session and the verification
# loops forever ('Please try again', Roblox reference IDs) even though the
# tunnel itself is up. The Roblox DOWNLOAD/ASSET CDNs are here too: the
# installer pulls setup.rbxcdn.com and the client streams large assets from
# rbxcdn/rbxstatic/robloxusercontent; a fragmented opening was answered
# with a refused download even though the tunnel was healthy.
# This list is deliberately limited to CHALLENGE and FIRST-PARTY PLATFORM
# hosts. It is NOT a general media/piracy allowlist: site-specific
# streaming domains are not special-cased, and HookIP does not decide
# content legality. These hosts get the UNFRAGMENTED handshake first,
# with fragmented strategies kept as fallback (a filtered network can
# still reach them when raw is DPI-killed).
_VERIFY_SUFFIXES = (
    "roblox.com",                 # auth/captcha: Arkose press-and-hold
    "arkoselabs.com",             # Arkose endpoint host itself
    "funcaptcha.com",
    "hcaptcha.com",
    "challenges.cloudflare.com",  # Turnstile
    "turnstile.com",              # Turnstile's own domain (raw-first in
                                  # the CHALLENGE list; it was missing here,
                                  # so it fell back to a fragmented FIRST
                                  # attempt - exactly what the challenge
                                  # engine rejects)
    "recaptcha.net",              # reCAPTCHA's own domain (served when
                                  # google.com is unavailable/blocked)
    "robloxlabs.com",             # Roblox client/auth infrastructure
    "recaptcha.com",              # legacy reCAPTCHA redirect host
    "rbxcdn.com",                 # setup.rbxcdn.com + game asset CDN
    "rbx.com",                    # short Roblox download/redirect host
    "rbxstatic.com",              # Roblox static assets
    "robloxusercontent.com",      # Roblox asset/user-content delivery
    "vhscdn.to",                  # VhsCDN video player (Cloudflare anti-bot
                                  # fronts can reject a fragmented opening)
    # GOOGLE'S OWN SIGN-IN: every "Continue with Google" OAuth flow runs
    # through accounts.google.com, and its anti-abuse layer answers a
    # fragmented opening with "Couldn't sign you in" / "This browser or
    # app may not be secure" - the login never starts, so a fragmented
    # first attempt is not a trade-off here, it is a broken feature.
    # DELIBERATELY JUST THIS HOST: adding "google.com" would send
    # unfragmented handshakes to search/YouTube/Gmail, which is the
    # filtering this tool exists to defeat.
    "accounts.google.com",        # Google sign-in / OAuth consent
)


# ANTI-BOT CHALLENGE ENGINES (not the first-party asset CDNs): these MUST
# see the unfragmented opening handshake even on a network that just
# killed a raw handshake. A fragmented first attempt is exactly what makes
# Turnstile/hCaptcha/Arkose loop "please try again" — the user cannot
# enter the site at all. The raw timeout is the acceptable cost here.
_CHALLENGE_SUFFIXES = (
    "hcaptcha.com",
    "recaptcha.net",
    "recaptcha.com",
    "arkoselabs.com",
    "funcaptcha.com",
    # Cloudflare Turnstile is served from a DIFFERENT api host, not
    # challenges.cloudflare.com: omitting it left every Turnstile
    # widget on a host the loop treats as ordinary (fragmented first).
    "challenges.cloudflare.com",
    "turnstile.com",
)


def _is_challenge_host_py(host):
    h = (host or "").strip("[]").strip().lower().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in _CHALLENGE_SUFFIXES)


def _is_challenge_host(host):
    if isinstance(host, str) and host.isascii():
        flags = _stage3_call("proxy_host_flags", host)
        if flags is not None:
            return bool(flags & 1)
    return _is_challenge_host_py(host)


def _is_verify_host_py(host):
    h = (host or "").strip("[]").strip().lower().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in _VERIFY_SUFFIXES)


def _is_verify_host(host):
    if isinstance(host, str) and host.isascii():
        flags = _stage3_call("proxy_host_flags", host)
        if flags is not None:
            return bool(flags & 2)
    return _is_verify_host_py(host)


# SCHOOL / WORK COMMUNICATION (Microsoft Teams + the Microsoft 365 sign-in
# and media hosts it depends on). Schools that allow Teams through their
# filter only whitelist it for a COMPLIANT browser or app: it inspects the
# TLS handshake, sees a fragmented / reordered opening, and answers with a
# block page, a silent reset, or an endless "Signing in..." - the user
# reads that as "HookIP broke my internet" while every other site works.
# These hosts are communication the organisation already permits, so they
# open with ONE UNFRAGMENTED handshake first and only fall back to the
# fragmentation ladder when that attempt fails (temperamental DPI that
# resets the standard handshake). Checking e-mail in the browser does not
# need the bypass; the bypass is for the filtered sites that are NOT
# allowed. Deliberately FIRST-PARTY ONLY: "office.com" / "office.net" /
# "live.com" as bare suffixes would take the whole consumer estate
# (Word/Excel web, OneDrive, Outlook personal) out of the tunnel, which is
# not what schools permit.
_TEAMS_SUFFIXES = (
    "teams.microsoft.com",
    "teams.cloud.microsoft",      # the host the Teams web app moved to
    "teams.live.com",             # consumer/school fallback host
    "teams.microsoft.us",         # GCC (US government) Teams
    "teams.cdn.office.net",       # web-app assets + media origin
    "statics.teams.cdn.office.net",
    "login.microsoftonline.com",  # M365 / Entra sign-in (school account)
    "login.microsoft.com",
    "login.windows.net",
    "login.live.com",             # personal Microsoft account sign-in
    "login.partner.microsoftonline.cn",
    "outlook.office365.com",      # Outlook mail/calendar (Exchange O365)
    "graph.microsoft.com",        # Teams/M365 API the web app calls
)


def _is_teams_host_py(host):
    h = (host or "").strip("[]").strip().lower().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in _TEAMS_SUFFIXES)


def _is_teams_host(host):
    if isinstance(host, str) and host.isascii():
        flags = _stage3_call("proxy_host_flags", host)
        if flags is not None:
            return bool(flags & 4)
    return _is_teams_host_py(host)


# TLS alert descriptions that mean "the SNI / ClientHello did not get
# through" - either a middlebox could not parse the split handshake, or a
# real origin refused our hostname. Treating them as DPI evidence is what
# grants the raw last-resort and the adaptive round.
#
# 46 certificate_unknown and 48 unknown_ca were MISSING: an origin or proxy
# that cannot complete the SNI-based certificate selection answers 46, and
# a certificate-pinning filter that drops our connection for an unrelated
# pinned socket answers 48. Both went to UpstreamDied, were reported as
# "server rejected the handshake" and the raw fallback that usually fixes
# them never ran.
_SNI_REJECT_ALERTS = frozenset({
    40,    # handshake_failure
    49,    # access_denied
    70,    # protocol_version
    71,    # insufficient_security
    112,   # unrecognized_name (explicit SNI rejection)
})


# WHY a rejection happens decides how the request is retried - not only
# whether it counts as a DPI kill.
#   "sni"   the server/filter could not resolve or route OUR hostname:
#           a DIFFERENT split (or none) is the fix; the host's ports and
#           paths are untrusted
#   "cert"  the endpoint answered but refused the certificate for this
#           name: a real-origin verdict. Fragmentation cannot fix a
#           certificate policy, so the raw last resort is still offered
#           ONCE but no cross-connection DPI memory is recorded
_CERT_ALERTS = frozenset({46, 48})


def _alert_kind(desc):
    """'cert' | 'sni' | None for a TLS alert description.

    CERT IS CHECKED FIRST, on purpose. 46/48 used to sit in BOTH sets, and
    the old order returned "sni" for them: a school/proxy filter that
    answers certificate_unknown (46) for a hostname it will not mint a
    certificate for was recorded as a DPI kill, so every later connection
    started stealthier for a reason that has nothing to do with the split -
    one blocked hostname taught the host memory the wrong lesson. The
    classifier's own docstring always said 46/48 are certificate verdicts.
    """
    if desc in _CERT_ALERTS:
        return "cert"
    if desc in _SNI_REJECT_ALERTS:
        return "sni"
    return None


# HOSTS A FRAGMENTED OPENING CANNOT PLEASE: an anti-bot stack that scores
# ClientHello fragmentation (Cloudflare, Akamai, PerimeterX-style bot
# management) answered handshake_failure/unrecognized_name to every split
# - INCLUDING the unfragmented last resort, which means the verdict was
# about our network path, not our split. The next connection to such a
# host opens with the COARSE strategy: still not one segment (the SNI
# filter cannot read the hostname in a single read), but a TCP shape that
# looks like an ordinary client. Bounded, 10-minute memory.
_HOST_COARSE = {}          # host -> (expiry, why)
_HOST_COARSE_LOCK = threading.Lock()


def _note_coarse_host(host, why=""):
    """Remember that `host` refused the UNFRAGMENTED handshake with an SNI
    alert: an anti-bot engine scoring fragmentation itself, so the next
    attempts must look like an ordinary TCP flow (coarse segments).

    THIS MEMORY OWNS THE ADAPTIVE START TIER. Two witnesses decide how the
    next connection opens, and this one outranks "hot"
    (see ProxyServer._adaptive_stealth): a server that already said no to
    every shape is not helped by yet another stealthy one."""
    if not host:
        return
    with _HOST_COARSE_LOCK:
        if len(_HOST_COARSE) > 256 and host not in _HOST_COARSE:
            now = time.time()
            for h in [h for h, (t, _w) in _HOST_COARSE.items() if t < now]:
                _HOST_COARSE.pop(h, None)
            if len(_HOST_COARSE) > 256:
                _HOST_COARSE.pop(next(iter(_HOST_COARSE)), None)
        _HOST_COARSE[host] = (time.time() + 600.0, str(why or "")[:80])


def _coarse_reason(host):
    """Why `host` is remembered as coarse ("" when it is not)."""
    with _HOST_COARSE_LOCK:
        exp, why = _HOST_COARSE.get(host, (0.0, ""))
        if exp and exp > time.time():
            return why or "refused unfragmented"
        if exp:
            _HOST_COARSE.pop(host, None)
    return ""


def _coarse_host(host):
    return bool(_coarse_reason(host))



def _tls_alert(data):
    """Return (level, description) of the FIRST TLS Alert at a real record
    boundary, else None. Level 2 is fatal, 1 warning."""
    i = 0
    n = len(data or b"")
    while i + 7 <= n:
        typ = data[i]
        length = int.from_bytes(data[i + 3:i + 5], "big")
        if typ == 0x15:
            return data[i + 5], data[i + 6]
        if length == 0 or i + 5 + length > n:
            return None
        i += 5 + length
    return None


def _tls_alert_in(data):
    """True when a complete TLS record at a real record boundary is an Alert."""
    return _tls_alert(data) is not None


def _set_keepalive(sock, idle=30, interval=5):
    """Aggressive TCP keepalive so a silently-dropped connection (NAT/DPI)
    surfaces as an error instead of a zombie relay."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, idle * 1000, interval * 1000))
    except OSError:
        pass


def _upstream_target_py(up):
    """host, port of the configured upstream proxy. The Settings field
    stores the user's string VERBATIM, so this must tolerate every shape
    _clean_upstream normalizes away: a scheme prefix ('http://proxy:8080'
    used to make getaddrinfo resolve the literal host 'http://proxy...'),
    embedded user:pass@, '[::1]:8080' brackets, a no-port 'proxy.corp.local'
    (default 8080), and a bare unbracketed IPv6 (multiple colons)."""
    a = str(up or "").strip()
    if "://" in a:
        a = a.split("://", 1)[1]
    if "@" in a:
        a = a.rpartition("@")[2]
    a = a.strip("/")
    if a.startswith("[") and "]" in a:
        host = a[1:].split("]", 1)[0]
        rest = a.split("]", 1)[1]
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = a.rpartition(":")
        if not port.isdigit() or ":" in host:
            host, port = a, ""          # no port (or bare IPv6) -> default
    # A hand-edited/typo'd port must never reach socket.create_connection:
    # 99999 raises OverflowError (not OSError), which escaped the attempt
    # threads as an unhandled exception. Invalid/out-of-range falls back
    # to the upstream default port, same as a no-port host.
    try:
        pnum = int(port) if port.isdigit() else 8080
    except ValueError:
        pnum = 8080
    if not 1 <= pnum <= 65535:
        pnum = 8080
    return host.strip("[]"), pnum


def _upstream_target(up):
    if isinstance(up, str) and up.isascii():
        got = _stage3_call("proxy_upstream_target", up)
        if got is not None:
            return got
    return _upstream_target_py(up)


def upstream_field_error_py(field):
    """Human-readable error for an unusable Upstream-proxy setting,
    or None. The proxy only speaks plain HTTP CONNECT: reject schemes
    (SOCKS/HTTPS), paths, non-numeric/out-of-range ports and malformed
    hosts BEFORE they turn into an unexplained ConnectDead per request.
    Credentials (user:pass@) and IPv6 brackets are accepted."""
    raw = str(field or "").strip()
    if not raw:
        return None
    a = raw
    if "://" in a:
        scheme, a = a.split("://", 1)
        if scheme.lower() != "http":
            return ("Upstream proxy must be an HTTP proxy "
                    "(http://host:port); HookIP cannot chain through "
                    f"{scheme}://.")
    if "@" in a:
        creds, a = a.rsplit("@", 1)
        if not creds:
            return "Upstream proxy credentials are empty."
    a = a.strip().rstrip("/")
    if "/" in a or "?" in a or "#" in a:
        return "Upstream proxy must be host[:port] only (no path/query)."
    if any(ord(c) < 0x21 or c.isspace() for c in a):
        return "Upstream proxy contains spaces or control characters."
    if a.startswith("["):
        host, sep, rest = a[1:].partition("]")
        if not sep:
            return "Upstream IPv6 proxy is missing its closing ']'."
        if rest and not rest.startswith(":"):
            return "Upstream proxy has trailing text after the IPv6 host."
        ps = rest[1:] if rest.startswith(":") else ""
        if ps and not ps.isdigit():
            return "Upstream proxy port must be a number."
    elif a.count(":") > 1:
        # bare IPv6, no port; validate it rather than passing junk to DNS
        import ipaddress
        try:
            ipaddress.IPv6Address(a)
        except ValueError:
            return "Upstream proxy is not a valid IPv6 address."
        host, ps = a, ""
    elif ":" in a:
        host, ps = a.rsplit(":", 1)
        if ps and not ps.isdigit():
            return "Upstream proxy port must be a number."
    else:
        host, ps = a, ""
    if not host:
        return "Upstream proxy host is empty."
    if ps and not 1 <= int(ps) <= 65535:
        return "Upstream proxy port must be between 1 and 65535."
    if not all(c.isalnum() or c in ".-_:" for c in host):
        return "Upstream proxy host contains invalid characters."
    return None


def upstream_field_error(field):
    if isinstance(field, str) and field.isascii():
        got = _stage3_call("proxy_upstream_field_error", field)
        if got is not None:
            return got or None
    return upstream_field_error_py(field)


def _upstream_creds(up):
    """(user, password) of the configured upstream proxy, or None.
    The Settings field stores the string VERBATIM (['user:pass@']host[:port]
    after an optional scheme). Passwords containing '@' were never supported
    by the parser (rpartition takes the LAST '@' as the host separator) —
    unchanged. Everything is used ONLY for the Proxy-Authorization header
    sent to that one configured proxy; logs keep using mask_proxy()."""
    a = str(up or "").strip()
    if "@" not in a:
        return None
    creds = a.split("://", 1)[1] if "://" in a else a
    creds = creds.rpartition("@")[0]
    if not creds:
        return None
    user, _, pwd = creds.partition(":")
    if not user:
        return None
    return user, pwd


def _masked_up_py(up):
    """The upstream string with embedded credentials masked, for ANY log
    line. The verbatim value used to go into debug AND error messages
    ('user:pw@host' — a password straight into the activity log)."""
    a = str(up or "").strip()
    if "@" not in a:
        return a
    head, sep, tail = a.rpartition("@")
    creds = head.split("://", 1)[1] if "://" in head else head
    user, _, _pwd = creds.partition(":")
    return (head[: head.rindex(creds)] if creds else head) \
        + (user + ":***" if creds else "") + sep + tail


def _masked_up(up):
    if isinstance(up, str) and up.isascii():
        got = _stage3_call("proxy_masked_up", up)
        if got is not None:
            return got
    return _masked_up_py(up)


def _upstream_auth_header(up):
    """b'Proxy-Authorization: Basic <b64>\\r\\n' for the configured
    upstream, or b'' when it carries no credentials."""
    creds = _upstream_creds(up)
    if not creds:
        return b""
    import base64
    token = base64.b64encode(
        f"{creds[0]}:{creds[1]}".encode("utf-8", "surrogateescape"))
    return b"Proxy-Authorization: Basic " + token + b"\r\n"


def _net_unreachable(exc):
    """True when a connect error says 'network unreachable' (WinError
    10051 / WSAEHOSTUNREACH 10065, or the POSIX ENETUNREACH/EHOSTUNREACH
    equivalents). These fail INSTANTLY — unlike timeouts/refusals they
    usually mean a momentary ROUTING blip (VPN/WARP re-key, adapter
    flap), not a dead destination."""
    win = getattr(exc, "winerror", None)
    if win is not None:
        return win in (10051, 10065)
    return getattr(exc, "errno", None) in (
        getattr(errno, "ENETUNREACH", None),
        getattr(errno, "EHOSTUNREACH", None),
    )


def _os_refused(exc):
    """True when the OPERATING SYSTEM refused the socket itself (WSAEACCES,
    WinError 10013 - "access is forbidden by its access permissions").

    This is never the remote server and never a dead route: a local
    firewall, app-control product or security policy decided that this
    process may not open that connection. A user's report with a
    restrictive firewall (MiniWall-style "block everything" mode) turned
    every resolver, every DoH endpoint and every site into a bare
    'timed out'/'refused/unreachable', which reads like a dead network and
    sends people looking at the wrong thing."""
    win = getattr(exc, "winerror", None)
    if win is not None:
        return win == 10013
    return getattr(exc, "errno", None) == getattr(errno, "EACCES", None)


def _refused_by_os_detail(exc):
    """The human half of _os_refused: what to tell the user, or ''."""
    if not _os_refused(exc):
        return ""
    return ("Windows BLOCKED the connection itself (access denied, "
            "WinError 10013) - a local firewall or security policy, not "
            "the server and not a network outage")


def _silent_handshake_dead(exc):
    """A ConnectDead that says the server accepted and then went silent.
    That is the DPI signature a FRAGMENTED ClientHello can defeat — unlike
    a refused/unreachable TCP connect, which no split can fix. Human-
    verification hosts open with raw, so their ONLY fallback used to be a
    hard break here; the challenge then failed with no fragmented try."""
    if getattr(exc, "silent", False):
        return True
    # BACKWARD COMPAT: tests/older callers may still construct the message
    # by hand; never let the structured flag remove that fallback.
    s = str(exc or "").lower()
    return "accepted the connection" in s and "sent nothing back" in s


def _host_header_py(host, port):
    """Host header value for an absolute-URI request (IPv6 bracketed)."""
    h = f"[{host}]" if ":" in host else host
    return h if port == 80 else f"{h}:{port}"


def _host_header(host, port):
    if (isinstance(host, str) and isinstance(port, int)
            and not isinstance(port, bool)):
        got = _stage3_call("proxy_host_header", host, port)
        if got is not None:
            return got
    return _host_header_py(host, port)


def _link_local_py(host):
    """169.254.0.0/16 (APIPA / cloud metadata 169.254.169.254) and the
    AWS IMDS IPv6 address: a machine probing link-local metadata is not a
    proxy failure and must not produce a WARN on every poll."""
    h = str(host or "").strip("[]").lower()
    return h.startswith("169.254.") or h == "fd00:ec2::254"


def _link_local(host):
    if isinstance(host, str) and host.isascii():
        got = _stage3_call("proxy_link_local", host)
        if got is not None:
            return got
    return _link_local_py(host)


def _ipv6_only_py(ips):
    """True when EVERY candidate is an IPv6 literal. A VM/network with
    no IPv6 route answers EVERY IPv6 SYN with an instant 10051, so the
    routing-blip re-round only doubles the wasted delay (the wild log:
    ipv6.msftconnecttest.com / ipv6.msftncsi.com, all addresses 10051).
    A mixed A/AAAA set keeps the re-round: a v4 candidate may land."""
    try:
        import ipaddress
        return bool(ips) and all(
            ipaddress.ip_address(str(ip).split("%", 1)[0]).version == 6
            for ip in ips)
    except (ValueError, TypeError):
        return False


def _ipv6_only(ips):
    if (isinstance(ips, (list, tuple))
            and all(isinstance(ip, str) and ip.isascii()
                    and "\n" not in ip and "\r" not in ip for ip in ips)):
        got = _stage3_call("proxy_ipv6_only", "\n".join(ips))
        if got is not None:
            return got
    return _ipv6_only_py(ips)


def _timed_out(exc):
    """True when a connect error is a TIMEOUT (not refusals/resets,
    which have their own re-round). gai errors count: a momentary
    resolver stall is the same class of transient failure."""
    win = getattr(exc, "winerror", None)
    if win is not None:
        return win in (10060, 11001)
    errno_v = getattr(exc, "errno", None)
    return errno_v in (getattr(errno, "ETIMEDOUT", None),)


def _refused(exc):
    """True when a connect error is an immediate REFUSAL (WSAECONNREFUSED
    10061 / POSIX ECONNREFUSED) - the case users call 'refused to
    connect', distinct from a timeout AND from a peer reset."""
    win = getattr(exc, "winerror", None)
    if win is not None:
        return win == 10061
    return getattr(exc, "errno", None) == getattr(errno, "ECONNREFUSED", None)


def _reset_by_peer(exc):
    """True for a connection RESET by the remote side (WSAECONNRESET 10054
    / POSIX ECONNRESET). A reset is NOT a refusal: the server HAD the
    connection and killed it - a middlebox/DPI kill or an overloaded edge -
    so the refusal wording ('a closed port on the server') misled users."""
    win = getattr(exc, "winerror", None)
    if win is not None:
        return win == 10054
    return getattr(exc, "errno", None) == getattr(errno, "ECONNRESET", None)


def _refusal_advice(upstream, port):
    """Actionable suffix for a direct-connect REFUSAL. The old message only
    blamed 'a firewall/middlebox or a closed port', which sent users of
    managed machines (where the same refusal arrives through the
    service-level WinHTTP proxy) hunting the wrong cause."""
    if upstream:
        return (" - this machine chains through the upstream proxy; a "
                "refusal from the ORIGIN is usually the network's filter")
    if port in (80, 443):
        return (" - if EVERY site refuses, an app-level proxy "
                "(WinHTTP/UWP) or a third-party VPN/firewall is "
                "intercepting; otherwise it is this host only")
    return ""


def _parse_hostport_py(s, default_port):
    """host, port from a CONNECT target or an absolute-URI authority.
    The old rpartition(':') heuristic mis-parsed an unbracketed IPv6
    target: '2001:db8::1' became host '2001:db8:' port 1, a connection
    to nowhere. Bracketed IPv6 and host:port / no-port forms keep their
    old behavior. A non-numeric or empty port is MALFORMED: port 0 is
    returned so the caller's 1..65535 range check rejects it instead of
    silently dialing the default port for a target the client did not
    write (the old branch returned default_port for 'host:abc' and
    'host:', turning malformed authorities into live connections)."""
    s = str(s or "").strip()
    if s.startswith("[") and "]" in s:
        h, _, rest = s.partition("]")
        ps = rest[1:] if rest.startswith(":") else ""
        # only an empty suffix or ":port" is a bracketed host; junk such
        # as "[::1]junk" or "[::1]:443x" is malformed - report port 0 so
        # the caller's range check rejects it instead of silently using
        # the default port for a target the client did not write
        if rest and not rest.startswith(":"):
            return h[1:], 0
        if rest.startswith(":") and not (ps.isdigit() and int(ps) > 0):
            return h[1:], 0      # empty or non-numeric port: malformed
        return h[1:], (int(ps) if ps.isdigit() else default_port)
    if s.count(":") == 1:
        host, _, ps = s.rpartition(":")
        if not ps.isdigit() or not ps:
            return host, 0       # non-numeric or empty port: malformed
        return host, int(ps)
    return s, default_port


def _parse_hostport(s, default_port):
    if (isinstance(default_port, int) and not isinstance(default_port, bool)
            and (s is None or (isinstance(s, str) and s.isascii()))):
        got = _stage3_call("proxy_parse_hostport",
                           "" if s is None else s, default_port)
        if got is not None:
            return got
    return _parse_hostport_py(s, default_port)


def _split_absolute_target_py(target):
    """Split an absolute-form HTTP target into (scheme, authority, tail).

    `tail` starts at the first '/', '?' or '#' (empty when the URI has no
    path/query), so the authority parser never sees a query, fragment or
    path. '#' is not valid in a proxy request-target but a lenient
    client may send it; the caller strips the fragment from the path.
    Returns (scheme, authority, tail) or None when the target is not an
    absolute URI with an authority. Userinfo in the authority is removed
    so 'http://user:pass@host/path' dials `host`, never `user`.
    """
    raw = str(target or "").strip()
    scheme, sep, rest = raw.partition("://")
    if not sep or not scheme:
        return None
    end = len(rest)
    for ch in "/?#":
        i = rest.find(ch)
        if 0 <= i < end:
            end = i
    authority = rest[:end]
    tail = rest[end:]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if not authority:
        return None
    return scheme.lower(), authority, tail


def _split_absolute_target(target):
    if isinstance(target, str) and target.isascii():
        got = _stage3_call("proxy_split_abs_target", target)
        if got is not None:
            if got == []:
                return None
            if len(got) == 3:
                return (got[0], got[1], got[2])
    return _split_absolute_target_py(target)


def _valid_authority_host_py(host):
    """True when a parsed CONNECT host contains no authority delimiters.

    A valid host is a DNS name, an IPv4 address or a bare IPv6 address
    (brackets already stripped). Characters that belong to a URI path,
    query, fragment or userinfo are a malformed request: they used to
    reach the resolver as part of the hostname and fail with a confusing
    DNS error instead of being rejected.
    """
    h = str(host or "")
    if not h:
        return False
    for c in h:
        o = ord(c)
        if o < 0x21 or o == 0x7f or c in "/?#@\\[]":
            return False
    return True


def _valid_authority_host(host):
    if isinstance(host, str):
        got = _stage3_call("proxy_valid_authority_host", host)
        if got is not None:
            return got
    return _valid_authority_host_py(host)


# ONE parse per first flight per worker thread: _tunnel derives the site
# and _tunnel_once derives it again for every retry attempt with the SAME
# bytes object. Keeping the last (host, bytes) result saves a Python parse
# on every attempt. Bytes objects are immutable and compared by identity;
# entries over 8 KB are not cached so the per-thread memory stays tiny.
_SITE_PARSE_CACHE = threading.local()
_SITE_CACHE_MAX_BYTES = 8192


def _site_info(host, first):
    """(site, info): the display name and the parse it came from.

    One parse serves both the site label and the no-split decision; the
    old flow parsed the record for the label and then planned it again
    with fragment() just to learn whether there was a hostname to hide.
    Never raises."""
    host = host or ""
    if not first:
        return host, None
    cache = getattr(_SITE_PARSE_CACHE, "entry", None)
    if cache is not None and cache[0] == host and cache[1] is first:
        return cache[2], cache[3]
    try:
        info = tlsfrag.parse_client_hello(first, allow_partial=True)
        sni = (info.get("host") or "") if info else ""
    except Exception:      # noqa: BLE001 - never break a tunnel
        return host, None
    if sni and sni != host and (_is_ip_literal(host) or not host):
        site = sni
    else:
        site = host
    if isinstance(first, bytes) and len(first) <= _SITE_CACHE_MAX_BYTES:
        _SITE_PARSE_CACHE.entry = (host, first, site, info)
    return site, info


def _site_of(host, first):
    """The NAME a connection is about, for display and exclusion matching.

    A browser resolves the name itself and sends CONNECT <ip>:443, so the
    only domain HookIP used to know was that IP - "Top domains" listed
    93.184.216.34, an exclusion list was matched against an address nobody
    typed, and per-byte accounting was attributed to a CDN anycast edge.

    The SNI in the first flight IS the site. A hostname the client SENT is
    the user's own choice and always wins (an exclusion written for it must
    keep matching); an address is not a site at all, so the SNI replaces it.
    A hello without an SNI (ECH, IP-literal, a server-first protocol) keeps
    the original host.

    LABEL ONLY: never hand this to a socket, a DNS lookup or the upstream
    CONNECT - `host` is what the client asked to reach. Cheap (one parse of
    bytes already in hand, ~2.5 us) and never raises.
    """
    return _site_info(host, first)[0]


def _is_ip_literal_py(host):
    """True when the CONNECT host is an address, not a name.

    A client that resolved the name itself sends an address here - that
    address is NOT the site, so the ClientHello SNI may replace it. An
    IPv6 literal loses its brackets by the time it reaches this point, so
    a bare ':' besides the port separator is IPv6 too.
    """
    h = str(host or "").strip().strip("[]")
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # bracketed-and-stripped IPv6 ('2001:db8::1') still carries ':'s; a
    # hostname never does (the port was already split off)
    return ":" in h


def _is_ip_literal(host):
    if isinstance(host, str) and host.isascii():
        got = _stage3_call("proxy_is_ip_literal", host)
        if got is not None:
            return got
    return _is_ip_literal_py(host)


_CRED_WARNED = False      # module-level: note ONCE per session
_AUTH_WARNED = False      # module-level: 407 warning ONCE per session

_UP_FAIL_OPEN = 3         # consecutive dead-upstream attempts → circuit opens
_UP_COOLDOWN = 20.0       # direct-failover window before a half-open probe


def _note_upstream_creds(log, up):
    """The configured upstream carries user:pass@ — HookIP now SENDS them
    (Proxy-Authorization: Basic) on its CONNECT to that proxy. Say so ONCE
    per session so the credentials in the Settings field are visibly used
    (and so a masked field isn't mistaken for dead config)."""
    global _CRED_WARNED
    if _CRED_WARNED or _upstream_creds(up) is None:
        return
    _CRED_WARNED = True
    log.info(
        "Upstream proxy credentials configured — sent as Proxy-"
        "Authorization (Basic) to that proxy only. They are never logged "
        "(masked) and never forwarded anywhere else.")


def _note_upstream_407(log, up):
    """The network's proxy answered 407: it REQUIRES authentication and no
    credentials are configured. Every connection through it will keep
    failing — say so ONCE with the exact fix, instead of a per-connection
    'refused CONNECT' the user can't act on."""
    global _AUTH_WARNED
    if _AUTH_WARNED:
        return
    _AUTH_WARNED = True
    phost, pport = _upstream_target(up)
    target = (f"{phost}:{pport}" if phost else "host:port")
    if _upstream_creds(up) is not None:
        # CREDENTIALS ARE CONFIGURED — the proxy rejected them. The old
        # message always said 'chains without credentials' and told the
        # user to enter credentials they had already entered; a wrong
        # password/username looked like a config field that was ignored.
        log.warn(
            "The network's own proxy REJECTED the configured credentials "
            "(HTTP 407) — check the user:pass@ in Settings → Upstream "
            f"proxy for {target}. The credentials are sent only to that "
            "proxy (Proxy-Authorization: Basic) and never logged.")
        return
    log.warn(
        "The network's own proxy requires authentication (HTTP 407) — "
        "HookIP chains without credentials, so connections through it "
        "fail. Fix: enter it as user:pass@"
        + target
        + " in Settings → Upstream proxy (HookIP then sends the "
        "credentials to that proxy only).")


class ProxyServer:
    """Threaded proxy on 127.0.0.1:<port>."""

    # Socket timeouts, as CLASS attributes so tests can shrink them per
    # instance (call-time bound — production behavior is unchanged):
    HELLO_FIRST_TIMEOUT = 10.0    # idle preconnect before the first byte
    HELLO_TAIL_TIMEOUT = 30.0     # mid-head pause budget (slow clients)
    HELLO_TIMEOUT_443 = 10.0      # first-flight wait on CONNECT 443
    HELLO_TIMEOUT_PLAIN = 2.0     # first-flight wait on plain-HTTP requests

    def __init__(self, cfg, log, stats, pac_token, alive_token=None):
        self.cfg = cfg
        self.log = log
        self.stats = stats
        self.pac_token = pac_token
        # Identity-probe secret. The app passes a separate, per-session,
        # memory-only value; non-app callers/tests fall back to pac_token so
        # the 4-argument signature stays compatible.
        self.alive_token = str(alive_token or pac_token or "")
        self.resolver = Resolver(cfg, log, chunk=cfg.fragment_size)
        # PER-CONNECTION CONNECT status-line state: sent=True once a
        # status line (200, or an early 502 refusal) has been written to
        # the client. One handler thread serves exactly one connection, so
        # thread-local storage is per-connection; the refusal path must
        # never write a 502 status line into a tunnel the client already
        # treats as TLS.
        self._ack_state = threading.local()
        self._native_retired_logged = False   # the C++ helper fell back
        self._strat_pref = {}                 # host -> strategy that last worked
        self._strat_ts = {}                   # host -> epoch of the last put
        # host -> (expiry, strategy) of the split that DPI just killed.
        # The next connection must NOT start with that same losing split;
        # adaptive retry across connections is what breaks the browser's
        # "same handshake fails, retry forever" loop.
        self._strat_bad = {}
        self._strat_cap = 512                 # keep the memory map bounded
        # strategy memory SURVIVES restarts: seeded from settings at start,
        # persisted back every 5 min (and by the app AFTER the system
        # proxy is restored — stop() itself must not do disk I/O, it
        # would delay the internet restore behind a locked settings
        # file). DPI behavior of a filter does not change between runs,
        # so 'what worked last time' is worth keeping.
        try:
            seed = getattr(cfg, "strat_memory", None)
            if isinstance(seed, dict):
                # persisted form: {host: {"s": strategy, "t": epoch}};
                # the legacy {host: "smart"} form is still accepted
                # (stamped t=now). Entries older than the retention
                # window are strategy history — drop them like the logs.
                now = time.time()
                # the retention knob is log_retention_days; 0 means KEEP
                # FOREVER (the log purge already honors that — the old
                # `or 30` turned a user's keep-forever into 30 days and
                # silently dropped learned strategies)
                days = getattr(cfg, "log_retention_days", 14)
                max_age = days * 86400 \
                    if isinstance(days, int) and days > 0 else None
                for h, v in seed.items():
                    if not isinstance(h, str):
                        continue
                    if isinstance(v, dict):
                        s, t = v.get("s"), v.get("t")
                        if not (isinstance(s, str) and
                                s in ("smart", "chunk", "random", "raw")):
                            continue
                        t = t if (isinstance(t, (int, float)) and
                                  not isinstance(t, bool)) else now
                    elif isinstance(v, str) and \
                            v in ("smart", "chunk", "random", "raw"):
                        s, t = v, now
                    else:
                        continue
                    if max_age is not None and now - t > max_age:
                        continue              # stale history: dropped
                    self._strat_pref[h] = s
                    self._strat_ts[h] = float(t)
        except (OSError, ValueError, TypeError):
            pass
        self._strat_dirty = False
        self._strat_save_at = time.time() + 300
        # app hook: emergency restore (callback taking no arguments;
        # annotated so assigning the app's callable type-checks)
        self.on_accept_death: Callable[[], None] | None = None
        self._blocked_seen = {}               # host -> last 'blocked/dead' log ts
        self._lsock: Any = None   # listener socket (a stub in tests)
        self._accept_thread = None
        self._ticker = None
        self._conns = set()
        # idle connection-worker pool (threads that finished a previous
        # connection and wait for the next one instead of exiting and
        # costing a fresh thread/stack per accepted socket)
        self._idle_workers = []
        self._idle_workers_lock = threading.Lock()
        # worker threads currently alive (parked + busy): bounded with the
        # connection cap so thread stacks can never exceed the budget
        self._live_workers = 0
        self._fails = {}                      # host -> expiry (recent full-failure)
        self._fails_lock = threading.Lock()
        # host -> consecutive "first flight sent, NOTHING came back" counts
        # (bounded). Steam's own log shows the pattern this exists for —
        # 'failed talking to cm (timeout/neterror)' on every CM at once is
        # an app whose handshake never got an answer, not a per-host
        # filter kill. Once a host is in this state its retries skip the
        # 1.5 s hello probe (THAT wait is what the app was timing out on)
        # and only fail fast after repeated silence, so a retry storm
        # cannot burn 1.5 s per attempt. The app's own automatic exclusion
        # suggestion needs the same evidence (see _handle).
        self._no_reply = {}
        self._no_reply_seen = {} # host -> ts of the last suggestion
        self._tunnel_detail = {}              # host -> (strategy, dns_ms, conn_ms, segs, total_ms)
        self._detail_lock = threading.Lock()
        self._cut_seen = {}                   # host -> ts (mid-transfer cut dedupe)
        self._cut_n = {}                      # host -> session-wide cut count
        self._failnote_seen = {}              # host -> ts (repeat-failure note dedupe)
        self._malformed_seen = {}             # msg -> ts (malformed-request warn dedupe)
        self._connfail_seen = {}              # host -> ts (connect-failure
                                              # warn dedupe: an app polling a
                                              # server it can never reach used
                                              # to WARN every poll, all session)
        self._dead_edge = {}                  # host -> (ts, primary-ips tuple):
                                              # a set of addresses whose TCP
                                              # connect just TIMED OUT for
                                              # every candidate. Roblox-style
                                              # geo-DNS re-resolves the SAME
                                              # dead edge, so the cache-bust
                                              # re-shot and the next strategy
                                              # re-dial identical dead SYNs
                                              # (the wild log: 'raw raw smart'
                                              # = 9 s wasted per retry on one
                                              # IP). Identical re-dials within
                                              # the window fail instantly.
        # ADAPTIVE DPI-RETRY memory: host -> [kill timestamps] (bounded).
        # A host the filter keeps killing gets the stealthiest setup from
        # the first attempt of the NEXT connection, instead of replaying
        # the same losing handshake every time.
        self._dpi_hist = {}                   # guarded by _fails_lock
        self._raw_blocked = {}                # host -> raw-first suppressed until
        # PER-HOSTNAME SNI REJECTIONS: (host, port) -> expiry. A school or
        # corporate filter that RESOLVES our hostname (DNS works) and then
        # refuses the tunnel - a TLS alert, or a CONNECT refusal from the
        # network's own proxy - blocks THAT hostname only. It used to be
        # recorded as a DPI kill of the port, so every OTHER hostname on the
        # same :443 shared the penalty: one blocked site made the app's
        # unrelated APIs start stealthier, replay silent timeouts and look
        # "refused" (the reported school-network symptom).
        self._sni_reject = {}
        # (host, port) -> expiry: the network's OWN proxy refused CONNECT to
        # this hostname (403/407/policy page) although DNS resolved it.
        self._up_refused = {}
        # (host, port) -> (expiry, why): DNS answered, the CONNECT died
        self._route_fail = {}
        # one lock for the shared state dicts above (_strat_pref,
        # _blocked_seen, _cut_seen, _failnote_seen): they are mutated from
        # many threads and bare next(iter(...)) evictions can raise
        # 'dictionary changed size during iteration'
        self._state_lock = threading.Lock()
        self._conns_lock = threading.Lock()
        self._conn_limit = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        # adaptive budget view: the public cap may be lowered by the
        # hardware/load tuner (set_limit) without resizing the semaphore.
        self.conn_limit = _MAX_CONNECTIONS
        # resolved IPs of the network's own proxy, (host -> (expiry, ips)):
        # _via_upstream used to run a full getaddrinfo for the LAN proxy
        # on EVERY chained connection — the same DNS cost it was saving
        # by not resolving the target
        self._up_addr_cache = {}
        # ADAPTIVE upstream circuit breaker: the network's own proxy going
        # DOWN must not kill the whole session. After _UP_FAIL_OPEN
        # consecutive NETWORK-level failures (refusals with an HTTP status
        # do NOT count — the proxy is alive), the circuit opens for
        # _UP_COOLDOWN seconds: requests skip the dead proxy and try
        # direct (when cfg.upstream_failover). After the cooldown one real
        # attempt goes upstream again (half-open); success closes it.
        self._up_fail_n = 0
        self._up_open_until = 0.0        # time.monotonic() deadline
        # per-CLIENT-CONNECTION upstream failure marker (thread-local: one
        # connection is handled start-to-finish by one worker thread), so
        # the strategy retries of a single site count as ONE failure
        self._up_conn = threading.local()
        self._up_failover_noted = False  # one-time "failover engaged" log
        self.running = False

    # ---- adaptive upstream circuit breaker ---------------------------
    def _up_circuit_open(self):
        with self._state_lock:
            return time.monotonic() < self._up_open_until

    def _up_ok(self):
        """A real upstream success — close the circuit."""
        with self._state_lock:
            self._up_fail_n = 0
            self._up_open_until = 0.0
            self._up_failover_noted = False

    def _up_net_fail(self):
        """One NETWORK-level upstream failure (dead connect, timeout,
        reset — never an HTTP refusal: UpRefused proves the proxy is
        alive). Returns True when THIS failure just opened the circuit
        (the caller may immediately fail over to direct)."""
        with self._state_lock:
            self._up_fail_n += 1
            opened = (self._up_fail_n >= _UP_FAIL_OPEN
                      and time.monotonic() >= self._up_open_until)
            if opened:
                self._up_open_until = time.monotonic() + _UP_COOLDOWN
        return opened

    def reset_upstream_circuit(self):
        """Called on network-change re-detection: the network just moved,
        so old dead-upstream evidence is stale — probe again immediately."""
        with self._state_lock:
            self._up_fail_n = 0
            self._up_open_until = 0.0
            self._up_failover_noted = False
            # the proxy's address from the OLD network must not be reused
            # for up to its 60 s TTL after a Wi-Fi/VPN switch
            self._up_addr_cache.clear()

    def _upstream_ips(self, phost, ttl=60):
        """Addresses of the network's own proxy, cached ttl seconds
        (LAN proxies rarely move; a wrong cached answer self-heals on
        expiry). Resolution happens OUTSIDE the lock."""
        now = time.time()
        with self._state_lock:
            hit = self._up_addr_cache.get(phost)
        if hit and hit[0] > now:
            return list(hit[1])
        try:
            # BOTH families: an IPv6-only corporate proxy used to fail
            # here (AF_INET returned nothing, the fallback tried the bare
            # NAME as an address). create_connection accepts the IPv6
            # tuples the same way.
            infos = socket.getaddrinfo(phost, None, socket.AF_UNSPEC,
                                       socket.SOCK_STREAM)
            ips = list(dict.fromkeys(i[4][0] for i in infos))[:4]
        except OSError:
            ips = [phost]
        with self._state_lock:
            self._up_addr_cache[phost] = (now + ttl, ips)
        return list(ips)

    # ------------------------------------------------------------------
    def _bind_listener(self, allow_fallback=True):
        """Bind 127.0.0.1, falling back when the configured port is taken.

        "Always listen" cannot mean "always use one number": Windows
        reserves dynamic blocks (Hyper-V/WSL/Docker), another local app may
        own the port, and a stale HookIP can leave an exclusive listener.
        Try the configured port, a small deterministic range, then an OS-
        chosen ephemeral port. The ACTUAL port replaces cfg.port so the
        system proxy, PAC, watchdog and UI all point at what is listening.
        """
        try:
            base = int(self.cfg.port)
        except (TypeError, ValueError):
            base = 8890
        # A FALLBACK MUST NOT OUTLIVE ITS SESSION. cfg.port becomes the
        # LIVE port so the registry/PAC/UI follow what is listening - but
        # after Stop the next Start passed that fallback in as "the
        # configured port", so once 8890 had been taken once the user's own
        # number was never tried again (measured: session 2 asked for 18890
        # while 8890 was free). The original setting is remembered in
        # cfg._port_fallback_from; always retry THAT first.
        _user_port = getattr(self.cfg, "_port_fallback_from", None)
        if _user_port:
            try:
                _user_port = int(_user_port)
            except (TypeError, ValueError):
                _user_port = None
        if _user_port and _user_port != base:
            base = _user_port
            self.cfg.port = base            # live port follows the attempt
        candidates = [base]
        if allow_fallback:
            # The fallback range used to be tried UNCONDITIONALLY, so a
            # port inside a Windows exclusion range cost ten refused binds
            # before the OS-assigned one - on every Start. Asking the
            # exclusion table first (one netsh call) skips them.
            from . import portfree as _pf
            _reserved = _pf.reserved_ranges()
            candidates.extend(p for p in range(18890, 18900)
                              if p != base and not _pf.in_reserved(
                                  p, _reserved))
            candidates.append(0)             # OS chooses a free port
        last_exc = None
        for ask in candidates:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            # Exclusive bind: WITHOUT this, Windows lets a second process
            # bind the same port and a stale/zombie listener silently
            # steals the traffic. SO_REUSEADDR must NOT be used here.
            try:
                sock.setsockopt(socket.SOL_SOCKET,
                                socket.SO_EXCLUSIVEADDRUSE, 1)
            except (AttributeError, OSError):
                pass
            try:
                sock.bind(("127.0.0.1", ask))
                chosen = int(sock.getsockname()[1])
            except OSError as exc:
                last_exc = exc
                sock.close()
                continue
            if chosen != base:
                _why = str(last_exc) if last_exc is not None \
                    else "reserved or in use"
                self.log.warn(
                    f"Local port {base} is unavailable ({_why}); "
                    f"listening on 127.0.0.1:{chosen} instead for this "
                    "session. The system proxy and PAC use this port too; "
                    "change it in Settings if you need a fixed number.")
                # REMEMBER WHAT THE USER CONFIGURED. cfg.port becomes the
                # LIVE port (system proxy, PAC, watchdog and UI must follow
                # what is actually listening), but the SAVED setting must
                # not drift: persisting a fallback turned "for this
                # session" into a permanent silent change of the user port
                # - and an OS-assigned ephemeral port can sit inside a
                # Windows reserved range, so the NEXT launch failed to
                # bind the value HookIP had saved for itself.
                if not getattr(self.cfg, "_port_fallback_from", None):
                    self.cfg._port_fallback_from = base
            self.cfg.port = chosen
            return sock
        if not allow_fallback and last_exc is not None:
            # ONE reason, one wording (hookip/portfree.py): the Settings
            # probe, "Find free" and this bind must never disagree about
            # WHY a port is unusable. The sentence used to be hand-built
            # here, so the UI and the error could describe the same refusal
            # differently.
            from . import portfree as _pf
            _why = _pf.probe(base)[1] or str(last_exc)
            if getattr(last_exc, "winerror", None) == 10013:
                raise OSError(
                    f"port {base} {_why} — it falls inside a reserved port "
                    "range (Hyper-V/WSL/Docker reserve large blocks) or "
                    "policy. Pick a different port in Settings "
                    "('Find free' skips those ranges).") from last_exc
            raise OSError(
                f"port {base} is unusable ({_why}) — change the port in "
                "Settings or close the other app") from last_exc
        raise OSError(
            f"no usable local port (tried {base}, 18890-18899 and an "
            f"OS-assigned port): {last_exc}") from last_exc

    def start(self, allow_fallback=False):
        sock = self._bind_listener(allow_fallback)
        sock.listen(profile().accept_backlog)   # hardware-scaled backlog
        self._lsock = sock
        # the liveness probe's cached verdict described the port BEFORE
        # this listener existed; a cached "dead" would report our own
        # brand-new listener as gone on the very next guard tick
        try:
            from .winproxy import forget_port_probe
            forget_port_probe(self.cfg.port)
        except Exception:      # noqa: BLE001 - cache hygiene only
            pass
        self.running = True
        self._accept_thread = threading.Thread(target=self._accept_loop, name="hookip-accept", daemon=True)
        self._accept_thread.start()
        self._ticker = threading.Thread(target=self._tick_loop, name="hookip-tick", daemon=True)
        self._ticker.start()
        self.log.ok(f"Proxy listening on 127.0.0.1:{self.cfg.port}")

    def stop(self):
        # NO disk I/O here: the app's emergency restore calls stop() BEFORE
        # restoring the registry — a save (DPAPI + fsync) behind a locked
        # settings.json would delay the internet restore. Strategy memory
        # is persisted by the app via persist_strat_memory() AFTER the
        # system proxy is back (and by the 5-min ticker while running).
        self.running = False
        if self._lsock:
            try:
                self._lsock.close()
            except OSError:
                pass
        with self._conns_lock:
            conns = list(self._conns)
        for s in conns:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        with self._conns_lock:
            self._conns.clear()
        # wake the parked connection workers so they retire at once
        # instead of keeping a thread alive for the TTL after a stop
        try:
            with self._idle_workers_lock:
                parked = list(self._idle_workers)
                self._idle_workers.clear()
            for w in parked:
                try:
                    w.retire()
                except Exception:      # noqa: BLE001 - stop must not fail
                    pass
        except Exception:          # noqa: BLE001 - stop must not fail
            pass
        self.log.info("Proxy stopped.")

    # ------------------------------------------------------------------
    def _accept_loop(self):
        # HARDENED: the listener dying silently is the worst failure mode —
        # Windows keeps pointing traffic at a port nobody serves and the
        # user's internet breaks while the app looks 'Running'. Per-connection
        # errors are contained; anything that kills the loop anyway triggers
        # the emergency callback so the system proxy is restored at once.
        accept_errors = 0
        try:
            while self.running:
                # local snapshot: stop() can close/clear the socket between
                # iterations (and static analysis cannot narrow the attr)
                lsock = self._lsock
                if lsock is None:
                    break
                try:
                    csock, _addr = lsock.accept()
                except OSError:
                    # transient errors (e.g. a client resetting mid-connect)
                    # must not kill the accept loop; a persistent failure
                    # (~2 s of consecutive errors) breaks out so the finally
                    # fires on_accept_death instead of spinning forever
                    if self.running and self._lsock and self._lsock.fileno() != -1:
                        accept_errors += 1
                        if accept_errors >= 40:
                            break
                        time.sleep(0.05)
                        continue
                    break
                accept_errors = 0
                acquired = False
                try:
                    if not self._conn_limit.acquire(blocking=False):
                        try:
                            csock.sendall(b"HTTP/1.1 503 Service Unavailable\r\n"
                                          b"Connection: close\r\n\r\n")
                        except OSError:
                            pass
                        try:
                            csock.close()
                        except OSError:
                            pass
                        continue
                    # the tuner may have lowered the public cap below the
                    # semaphore size (connection slots cost thread stacks):
                    # count connections under the lock and refuse above the
                    # cap as well. The semaphore acquire above already
                    # succeeded, so release it on this private path.
                    with self._conns_lock:
                        over = len(self._conns) + 1 > self.conn_limit
                        if not over:
                            self._conns.add(csock)
                    if over:
                        try:
                            self._conn_limit.release()
                        except ValueError:
                            pass
                        try:
                            csock.sendall(b"HTTP/1.1 503 Service Unavailable\r\n"
                                          b"Connection: close\r\n\r\n")
                        except OSError:
                            pass
                        try:
                            csock.close()
                        except OSError:
                            pass
                        continue
                    acquired = True
                    self._spawn_worker(csock)
                except Exception as exc:      # noqa: BLE001 — never kill the loop
                    self.log.error(f"connection accept failed: {exc}")
                    with self._conns_lock:
                        self._conns.discard(csock)
                    # FIX: a failed Thread.start() leaked the semaphore slot
                    # forever (the limit drained one slot per failure)
                    if acquired:
                        try:
                            self._conn_limit.release()
                        except ValueError:
                            pass
                    try:
                        csock.close()
                    except OSError:
                        pass
        finally:
            if self.running and self.on_accept_death:
                try:
                    self.on_accept_death()
                except Exception:
                    pass

    # ---- adaptive connection budget ------------------------------------
    def _worker_cap(self):
        """How many worker threads may be alive at once.

        Linked to the connection cap: a connection needs one worker, and
        a pool adds a little headroom for parked workers. The absolute
        ceiling keeps a 512-slot high tier from pinning 50 MB of thread
        stacks on a 16 GB portable machine."""
        try:
            conn = int(self.conn_limit)
        except (TypeError, ValueError):
            conn = 160
        return max(16, min(conn + 16, profile().max_connections + 24,
                           self._WORKER_HARD_CAP))

    _WORKER_HARD_CAP = 256

    def _drop_worker(self):
        with self._idle_workers_lock:
            self._live_workers = max(0, self._live_workers - 1)

    def set_limit(self, n):
        """Lower/raise the PUBLIC connection cap (never the semaphore).

        The semaphore is sized once (its max is the base budget); the
        public cap can be lower when the tuner sees CPU/RAM pressure, so
        a busy machine stops opening new worker threads (each one costs
        a stack) while existing connections drain normally. Returns the
        effective cap (clamped to [8, semaphore max])."""
        try:
            n = int(n)
        except (TypeError, ValueError):
            return self.conn_limit
        self.conn_limit = max(8, min(n, _MAX_CONNECTIONS))
        # surplus parked workers are thread-stack memory: prune the pool
        # down to a small reserve so a tightened budget really frees it
        self._prune_workers(max_idle=min(12, max(2, self.conn_limit // 8)))
        return self.conn_limit

    def _prune_workers(self, max_idle=24):
        """Retire surplus parked workers (called from the accept loop
        when the tuner tightens the budget: an idle pool of threads is
        pure thread-stack memory on a portable machine).

        Pops surplus workers under the pool lock and calls retire() on
        them; each wake lets the worker exit, and its _run() finally
        drops the live count. Idle-only: a busy worker is never touched.
        Returns the number retired (<= 0 on error)."""
        try:
            n = 0
            with self._idle_workers_lock:
                while len(self._idle_workers) > max_idle:
                    self._idle_workers.pop().retire()
                    n += 1
            return n
        except Exception:          # noqa: BLE001 - best effort
            return 0

    def _spawn_worker(self, csock):
        """Start a connection worker for csock (thread OR reused worker).

        Reuses an IDLE parked worker when one is available (a burst of
        accepted sockets used to create a fresh thread per connection and
        throw it away; at ~512 KB of stack each that is tens of MB of
        churn on a portable machine). A parked worker that sits idle past
        the reaper window exits on its own. Starting a new worker's
        thread can fail (rare) - that is caught by the accept loop, which
        releases the connection slot and closes the socket.

        USE COUNT: a popped worker stays counted as alive until its
        _run() has finished (the try/finally in _run bumps it down), so
        the pool's idle COUNT plus the live workers never exceeds the
        connection cap."""
        w = None
        for _ in range(64):
            with self._idle_workers_lock:
                if not self._idle_workers:
                    break
                cand = self._idle_workers[-1]
                # a parked worker that is retiring (or not parked yet)
                # cannot take work: drop it here so the list shrinks and
                # the loop does not spin on the same entry
                if cand._done or not cand._parked:
                    self._idle_workers.pop()
                    continue
            # acquire() takes the pool lock itself and removes the
            # worker atomically; a stale entry loses the race and the
            # loop retries with the next candidate
            if cand.acquire(csock):
                w = cand
                break
        if w is not None:
            return True
        with self._idle_workers_lock:
            if self._live_workers >= self._worker_cap():
                # pool at its thread ceiling: run this connection on a
                # plain short-lived thread (no parked extra) so the cap
                # bounds memory, not service
                threading.Thread(target=self._handle, args=(csock,),
                                 daemon=True).start()
                return True
            self._live_workers += 1
        w = _Worker(self, csock)
        w.thread.start()
        return True

    def _tick_loop(self):
        while self.running:
            self.stats.tick()
            if self._strat_dirty and time.time() >= self._strat_save_at:
                self.persist_strat_memory()
            # 250 ms: the sampling rate the sparkline draws at. The counter
            # math is dt-based, so the RATE stays per-second whatever the
            # cadence is; only the resolution changes.
            time.sleep(0.25)

    def persist_strat_memory(self):
        """Write the learned host->strategy map into settings (capped to
        256 entries, aged by the retention window — the config layer
        prunes on load too). Persists with the CURRENT form
        {host: {"s": strategy, "t": epoch}}; only writes when the map
        actually changed (strat_dirty). Returns True when something was
        persisted (or there was nothing to do); a failed save keeps the
        dirty flag and retries within 60 s. Never raises: a failed save
        must not stop the proxy or the exit sequence."""
        if not self._strat_dirty:
            return True            # nothing to do — not an error
        try:
            days = getattr(self.cfg, "log_retention_days", 14)
            max_age = days * 86400 \
                if isinstance(days, int) and days > 0 else None
            now = time.time()
            with self._state_lock:
                items = [(h, s, self._strat_ts.get(h, now))
                         for h, s in self._strat_pref.items()]
            items = [(h, s, t) for (h, s, t) in items
                     if max_age is None or now - t <= max_age]
            # 'newest 256' by TIMESTAMP: the old [-256:] sliced in dict
            # insertion order — re-learning an existing host never moved
            # it, so long-lived entries could be evicted while fresh
            # ones were kept only by luck of insertion order
            items.sort(key=lambda it: it[2])
            items = items[-256:]
            snap = {h: {"s": s, "t": int(t)} for (h, s, t) in items}
            self.cfg.strat_memory = snap
            ok = True
            if getattr(self.cfg, "remember", True):
                ok = self.cfg.save()   # True/False — never raises
            if ok:
                self._strat_dirty = False
                self._strat_save_at = time.time() + 300
            else:
                # keep the dirty flag: the data is NOT on disk yet; retry
                # soon but never further out than 60 s
                self._strat_save_at = min(self._strat_save_at,
                                          time.time() + 60)
            return ok
        except Exception:  # noqa: BLE001 — persistence is best-effort
            return False

    # compatibility alias (older callers/tests use the private name)
    _persist_strat_memory = persist_strat_memory

    def reset_adaptive_state(self):
        """Forget EVERYTHING learned about the previous network: the
        per-host strategy memory, DPI-kill memory, fail caps and the
        resolver's DNS caches (answers, negatives, DoH bypasses, circuit
        breaker). Called by the app when the network identity changes —
        a laptop moving between Wi-Fi/Ethernet/hotspots otherwise carries
        state that is wrong at the new location: a remembered 'raw'
        strategy disables fragmentation exactly on the filtered network
        where it matters, DPI-kill memory starts new connections on
        2-byte fragments for no reason, and cached CDN IPs from another
        region refuse connections or fail TLS.

        All maps are simply replaced under their own locks (single
        rebind, no per-key iteration): readers take the lock and get
        either the old or the new dict."""
        with self._state_lock:
            self._strat_pref = {}
            self._strat_ts = {}
            # these two are MUTATED IN PLACE under _state_lock elsewhere
            # (clear-on-overflow) — clear them the same way instead of
            # rebinding, so a writer holding a reference stays coherent
            self._failnote_seen.clear()
            self._cut_seen.clear()
            self._malformed_seen.clear()
            self._connfail_seen.clear()
            self._dead_edge.clear()
            self._no_reply_seen.clear() # silence evidence is stale too
        with self._fails_lock:
            self._fails = {}
            self._dpi_hist = {}
            self._sni_reject = {}
            self._up_refused = {}
            self._raw_blocked = {}
            self._strat_bad = {}
            self._no_reply.clear()
        self._strat_dirty = True            # persisted history forgets too
        r = self.resolver
        with r._lock:
            r._cache = {}
            r._neg_cache = {}
            r._doh_bypass = {}
            r._cb_fail = {}
            r._cb_open = {}
            # THE REST OF THE DNS STATE IS NETWORK-SPECIFIC TOO: the
            # alternate CDN edges (_alt_addrs, up to 120 s) are exactly the
            # "cached CDN IPs from another region" this reset exists to
            # discard; a stale outage/backoff would keep DoH cooling on a
            # network where it works; and a degraded badge carried across
            # a move blamed the new Wi-Fi for the old one's filtering.
            try:
                r._alt_addrs.clear()
            except AttributeError:
                r._alt_addrs = {}
            r._stale_since.clear()
            r._nx_flip_warned.clear()
            r._spoof_warned.clear()
            r._doh_outage_until = 0.0
            r._doh_outage_strikes = 0
            r._doh_degraded = False
            r._plain_fallback_count = 0
            r._last_source = None
            r._last_udp_source = None
            r._last_nx_servers = []
        # the POOLED DoH SESSIONS were established over the OLD network:
        # a Wi-Fi→Ethernet (or VPN toggle) move leaves keep-alive TLS
        # connections whose TCP route is gone — every lookup on them
        # would pay a failed request + fresh-session retry first. Same
        # discipline as clear_cache: checked-out conns are marked dead
        # (their in-flight lookup fails fast, never reused), idle ones
        # are closed — the next lookup dials the NEW network's route.
        with r._pool_lock:
            for pool in r._pool.values():
                for conn in pool:
                    if r._lock_held(conn):
                        conn.alive = False
                    else:
                        conn.close()
            r._pool.clear()
        with r._inflight_lock:
            # in-flight lookups keep THEIR events (the waiters follow them
            # to completion); the next lookup per host starts fresh
            pass
        self.log.ok("Network changed — per-site strategy/DPI memory and "
                    "DNS caches from the previous network cleared.")

    def _remember_strat(self, host, strategy):
        """Record the winning strategy for a host — preference AND age —
        under _state_lock, bounded. Every put updates _strat_ts so the
        persisted history can be aged out by the retention window."""
        with self._state_lock:
            if len(self._strat_pref) >= self._strat_cap and host not in self._strat_pref:
                # evict the SAME victim from both maps: popping each map's
                # own first key independently could evict host A's pref and
                # host B's ts — B's pref entry would then survive without a
                # timestamp and persist with t=now (never aged out)
                victim = next(iter(self._strat_pref))
                self._strat_pref.pop(victim, None)
                self._strat_ts.pop(victim, None)
            self._strat_pref[host] = strategy
            self._strat_ts[host] = time.time()
            if len(self._strat_ts) > self._strat_cap:
                # keep both maps bounded together (arbitrary eviction)
                self._strat_ts.pop(next(iter(self._strat_ts)), None)
        self._strat_dirty = True

    def _bounded_state_put(self, d, key, value, cap):
        """Store in a shared state dict under _state_lock with bounded
        size: drop an arbitrary entry when full (the duplicated eviction
        code, factored out)."""
        with self._state_lock:
            if len(d) >= cap and key not in d:
                d.pop(next(iter(d)), None)
            d[key] = value

    def _note_fail(self, host, dpi=False):
        """Remember a fully-failed host so repeat connections skip the
        3-strategy retry storm. Infrastructural failures (timeout/refused/DNS
        blocked/client gone) cap immediately; a DPI reset gets ONE more full
        cycle (fragmentation may defeat it) before capping."""
        with self._fails_lock:
            prev = self._fails.get(host)
            count = prev[1] + 1 if (prev and prev[0] > time.time()) else 1
            capped = (not dpi) or count >= 2
            if len(self._fails) > 256:
                now = time.time()
                for h, entry in list(self._fails.items()):
                    if entry[0] < now:
                        del self._fails[h]
                if len(self._fails) > 256:
                    # expired entries freed nothing (a <60 s burst of >256
                    # distinct failing hosts): drop the OLDEST entries, not
                    # none — the old fallback left the map growing for the
                    # rest of the minute
                    oldest = sorted(self._fails.items(),
                                    key=lambda kv: kv[1][0])
                    for h, _ in oldest[:len(self._fails) - 256]:
                        del self._fails[h]
            self._fails[host] = (time.time() + 60, count, capped)
        if capped:
            # dedupe the per-host DEBUG note: a browser retry-storm against a
            # dead host used to print 'marked as repeat-failure' on EVERY
            # connection (the user's pstream.net session showed it ~40×)
            now_s = time.time()
            with self._state_lock:
                if len(self._failnote_seen) > 500:
                    self._failnote_seen.clear()
                note_recent = now_s - self._failnote_seen.get(host, 0) <= 60
                if not note_recent:
                    self._failnote_seen[host] = now_s
            if not note_recent:
                self.log.debug(f"{host}: marked as repeat-failure — "
                               "next connections will try a single strategy")
                # HUMAN-FRIENDLY hint (once per host per 60 s, same dedupe
                # as the debug note, DPI-CAPPED hosts only): the filter
                # beat two full strategy cycles — the site may loop on a
                # CAPTCHA the user can SEE. There is a one-click exit:
                # exclude it so the browser connects DIRECTLY (the site
                # then sees the plain Wi-Fi/Ethernet connection, no
                # proxy, no fragmentation). Infrastructural failures
                # (refused/timeout/DNS) suggest no such thing — a dead
                # site is not an exclusion candidate.
                if dpi:
                    self.log.info(
                        f"{host} keeps being killed — if the site is "
                        "stuck on a CAPTCHA / 'verify you are human' "
                        "loop, right-click its line in the Log tab and "
                        "choose 'Exclude this site (goes direct)'.")

    def _note_raw_blocked(self, host):
        """Remember that raw/unfragmented TLS was just killed for this
        host. A fresh anti-bot host still gets raw first, but a network
        that kills raw must not make every later page load pay the same
        failed raw attempt. Fragmented strategies go first while blocked;
        raw remains the fallback."""
        if not host:
            return
        with self._fails_lock:
            if len(self._raw_blocked) > 256:
                now = time.time()
                for h in [h for h, t in self._raw_blocked.items()
                          if t < now - 300]:
                    self._raw_blocked.pop(h, None)
                if len(self._raw_blocked) > 256:
                    oldest = sorted(self._raw_blocked.items(),
                                    key=lambda kv: kv[1])
                    for h, _t in oldest[:len(self._raw_blocked) - 256]:
                        self._raw_blocked.pop(h, None)
            self._raw_blocked[host] = time.time()

    def _raw_blocked_recent(self, host, window=300.0):
        with self._fails_lock:
            t = self._raw_blocked.get(host)
            return bool(t and time.time() - t < window)

    def _clear_raw_blocked(self, host):
        with self._fails_lock:
            self._raw_blocked.pop(host, None)

    def _note_sni_reject(self, host, port, why=""):
        """Remember that the FILTER refused this hostname (bounded, 10 min).

        Kept per (host, port), never per port alone: 'some schools resolve
        the hostname and then refuse the tunnel' must not make the rest of
        the machine's traffic look filtered."""
        if not host:
            return
        key = (host, int(port or 0))
        with self._fails_lock:
            now = time.time()
            if len(self._sni_reject) > 256 and key not in self._sni_reject:
                for k in [k for k, exp in self._sni_reject.items() if exp < now]:
                    del self._sni_reject[k]
                while len(self._sni_reject) > 256:
                    self._sni_reject.pop(next(iter(self._sni_reject)), None)
            self._sni_reject[key] = now + 600.0
        self.log.debug(
            f"{host}:{port} the filter refused this HOSTNAME "
            f"({why or 'refused'}) - later connections to it skip the full "
            "DPI ladder; other hostnames are not affected")

    def _sni_rejected_recent(self, host, port):
        """True when the filter refused this exact hostname within 10 min."""
        key = (host, int(port or 0))
        with self._fails_lock:
            exp = self._sni_reject.get(key)
            if exp is None:
                return False
            if exp > time.time():
                return True
            self._sni_reject.pop(key, None)
        return False

    def _note_up_refused(self, host, port):
        """The network's own proxy refused CONNECT to this hostname."""
        if not host:
            return
        key = (host, int(port or 0))
        with self._fails_lock:
            # BOUNDED, AND EVICTING THE OLDEST. `next(iter(...))` removed an
            # ARBITRARY entry: a dict's insertion order is the order keys
            # were first added, and an entry is re-added on every refusal,
            # so the victim could be the most recently refused host - and
            # the stale entry that should have expired stayed. Expired
            # entries go first (they mean nothing any more), then the
            # oldest refusal, which is the one closest to its own expiry.
            if len(self._up_refused) > 256:
                _now = time.time()
                for _k in [k for k, exp in self._up_refused.items()
                           if exp <= _now]:
                    self._up_refused.pop(_k, None)
                while (len(self._up_refused) > 256
                       and key not in self._up_refused):
                    oldest = min(self._up_refused.items(),
                                 key=lambda kv: kv[1])[0]
                    self._up_refused.pop(oldest, None)
            self._up_refused[key] = time.time() + 600.0

    def _up_refused_recent(self, host, port):
        key = (host, int(port or 0))
        with self._fails_lock:
            exp = self._up_refused.get(key)
            if exp is None:
                return False
            if exp > time.time():
                return True
            self._up_refused.pop(key, None)
        return False

    def _clear_sni_reject(self, host, port):
        """The hostname connected: the filter's refusal is over."""
        with self._fails_lock:
            self._sni_reject.pop((host, int(port or 0)), None)
            self._up_refused.pop((host, int(port or 0)), None)

    def _note_route_fail(self, host, port, why=""):
        """The NAME was fine (DNS answered) and the TCP connect died.

        Per (host, port), 2 minutes. An app retrying every 0.5 s against
        an ISP-blocked destination IP used to start a FRESH connect timeout
        on every retry and pay a fresh DoH -> TCP -> UDP -> system chain
        for the same 60 s name, so it looked frozen instead of failing.
        Only DNS-answered hostnames are recorded here: a name that does not
        resolve at all fails earlier, in the resolver."""
        if not host:
            return
        key = (host, int(port or 0))
        with self._fails_lock:
            now = time.time()
            if len(self._route_fail) > 256 and key not in self._route_fail:
                for k in [k for k, exp in self._route_fail.items() if exp < now]:
                    del self._route_fail[k]
                while len(self._route_fail) > 256:
                    self._route_fail.pop(next(iter(self._route_fail)), None)
            self._route_fail[key] = (now + 120.0, why or "connect failed")

    def _route_fail_recent(self, host, port):
        """(True, why) when this hostname's connect just died (2 min).

        ONE probe per window: reading it CONSUMES the entry, so the next
        connection really dials again. A recovery is therefore noticed
        at the next attempt, not 2 minutes later."""
        key = (host, int(port or 0))
        with self._fails_lock:
            entry = self._route_fail.pop(key, None)
        if entry and entry[0] > time.time():
            return True, str(entry[1])
        return False, ""

    def _note_strat_bad(self, host, strategy):
        """Remember the split DPI just killed for this host (bounded)."""
        if not host or not strategy:
            return
        with self._fails_lock:
            if len(self._strat_bad) > 256 and host not in self._strat_bad:
                self._strat_bad.pop(next(iter(self._strat_bad)), None)
            self._strat_bad[host] = (time.time() + 300, strategy)

    def _strat_bad_retire(self, host):
        """THE TWO MEMORIES ARE QUALIFIED ALIKE, or they mix two different
        windows and contradict each other.

        `_dpi_hist` is stamped on EVERY kill and `_strat_bad` only by the
        branches that choose to call this method — yet three of those
        sites quietly skipped the call (the CERT verdict, the raw
        last-resort kill, the UpstreamDied tier). The result was a
        permanent disagreement after ANY one success: `_clear_strat_bad`
        runs on success, `_dpi_hist` does not, so the very next
        :class`ConnectDead` was recorded and `_strat_bad_recent` was `None`
        at once. The tunnel then read `hot_kills >= 2 and _bad is None` and
        treated "no split information" as "the configured split is FINE" —
        the adaptive start kept sending the kill-prone default to a host
        the memory knew was hot, and the rotation that reads `_bad` had
        nothing to rotate away from. Called on every kill, `_strat_bad`
        ages exactly with the kill history it is compared to.

        Deliberately NOT the same fact as one evidence tier: it carries a
        split name only (never a verdict), so the anti-bot / CERT / upstream
        branches record it without thereby claiming a DPI kill."""
        if not host:
            return
        with self._fails_lock:
            for _k, (exp, _strat) in list(self._strat_bad.items()):
                if exp <= time.time():
                    self._strat_bad.pop(_k, None)

    def _strat_bad_recent(self, host):
        """The split DPI killed for this host in the last 5 min, or None.

        A HOST IS NEVER BOTH "HOT" AND "NO BAD SPLIT JUMPED OUT". The kill
        history is not cleared by a success and this entry is, so without
        the guard below a host that answered once between two kills came
        back as hot with nothing to rotate away from — and the tunnel read
        "no information" as "the configured split is fine", sending the
        kill-prone default to a host the memory knew was hot. When this
        memory has nothing to say but the kills are recent, the split that
        was actually killed is offered instead (tlsfrag's default strategy,
        the one the ladder would have opened with)."""
        with self._fails_lock:
            entry = self._strat_bad.get(host)
            if entry and entry[0] > time.time():
                return entry[1]
            if entry:
                self._strat_bad.pop(host, None)
            hist = self._dpi_hist.get(host) or []
            _now = time.time()
            if sum(1 for t in hist if _now - t < 300) >= 2:
                return self._fallback_killed_split(host)
        return None

    def _fallback_killed_split(self, host):
        """Which split to rotate AWAY from when only the kill count is known.

        The configured strategy is the one a connection opens with (see
        `_tunnel`), so it is the split that the kills most likely came from.

        It used to be a staticmethod that ignored the host and always answered
        "smart" - but the user can configure `chunk` or `random`, and the
        connection then opens with THAT split (the first candidate in
        `_tunnel`'s list). Naming "smart" there rotated away from a split the
        host never used and re-sent the one that was killed."""
        try:
            cfg = getattr(self, "cfg", None)
            configured = str(getattr(cfg, "strategy", "") or "").strip().lower()
        except (AttributeError, TypeError):
            configured = ""
        if configured in ("smart", "chunk", "random"):
            return configured
        return "smart"

    def _clear_strat_bad(self, host):
        with self._fails_lock:
            self._strat_bad.pop(host, None)

    def _filter_hint(self, host, msg):
        """Append the honest cause to a connect failure nobody explained.

        The user's NextDNS-run log showed a named site failing as
        "could not connect (1 address(es) tried, timed out)" and
        "all 3 addresses failed (unreachable network)" while the network
        was in fact FILTERING it. When the resolver proved that (its block
        page, its filtered answer, or port 53 refused while an exact
        'blocked by this network' verdict is known) the failure says so.
        """
        try:
            text = str(msg or "")
            if not host or not text or "filter" in text.lower():
                return msg
            res = getattr(self, "resolver", None)
            if res is None:
                return msg
            why = ""
            getter = getattr(res, "filtered_reason", None)
            if getter is not None:
                why = getter(host) or ""
            if not why:
                return msg
            return f"{text} — {why}"
        except Exception:      # noqa: BLE001 - a log line never raises
            return msg

    def _note_dpi(self, host):
        """Record a DPI reset for `host` — the adaptive-retry memory.

        Kills inside ONE connection are handled by escalation there
        (backoff + stealthier fragments); this makes the memory survive
        across connections: a host the filter keeps killing starts its
        NEXT connection with the stealthiest fragmentation instead of
        replaying the same losing handshake. Bounded; guarded by
        _fails_lock (shared with the small _fails map)."""
        now = time.time()
        with self._fails_lock:
            hist = self._dpi_hist.get(host)
            if hist is None:
                if len(self._dpi_hist) > 256:
                    # drop hosts whose newest kill is older than 10 min
                    for h in [h for h, ts in self._dpi_hist.items()
                              if not ts or ts[-1] < now - 600]:
                        del self._dpi_hist[h]
                    if len(self._dpi_hist) > 256:
                        # drop the OLDEST hosts by newest kill — the old
                        # fallback cleared the WHOLE map, wiping the DPI
                        # memory of the hot hosts this map exists for
                        oldest = sorted(
                            self._dpi_hist,
                            key=lambda h: self._dpi_hist[h][-1]
                            if self._dpi_hist[h] else 0)
                        for h in oldest[:len(self._dpi_hist) - 256]:
                            del self._dpi_hist[h]
                hist = self._dpi_hist[host] = []
            hist.append(now)
            del hist[:-8]              # keep the newest 8 kills per host
        self._strat_bad_retire(host)   # the other map ages with kills too

    def _note_kill(self, host, strategy, count=True):
        """ONE place that records "a handshake for `host` just died".
        Three call sites and the raw last resort each hand-rolled their
        own subset — which is exactly how `_dpi_hist` and `_strat_bad`
        drifted apart (some sites stamped one, some the other, three did
        neither). This keeps the two maps stamped from the SAME event:
        `strategy` is always recorded as the split to rotate away from,
        and `count` says whether it also counts as a DPI kill (a CERT
        verdict or an upstream death deliberately does not).

        Returns nothing: pacing has its own counter (_pace_retry)."""
        if not host or not strategy:
            return
        if count:
            self._note_dpi(host)
        # the split information is separate from the DPI verdict: the
        # raw last resort and the CERT tier are NOT DPI kills, but they
        # still prove that split loses on this host
        self._note_strat_bad(host, strategy)

    def _recent_dpi(self, host, window=300.0):
        """DPI kills for `host` within the last `window` seconds (0 when
        none / memory empty)."""
        now = time.time()
        with self._fails_lock:
            hist = self._dpi_hist.get(host)
            return sum(1 for t in (hist or []) if now - t < window)

    def _adaptive_stealth(self, host, excl=False):
        """Which fragment size the NEXT connection of `host` should open with.

        ``None`` = a fresh host: open with the configured split.

        OTHERWISE THE ANSWER IS THE FLAG OR THE STEALTH SIZE, and the FLAG
        WINS. This is not a stylistic choice — it is the only combination
        that can actually reach every weapon:

          * HOT (the filter killed two or more of this host's handshakes in
            the last 5 minutes) opens on the stealth size, so a filtered
            host stops replaying the handshake that just died;
          * a COARSE host (the origin refused everything, including the
            unfragmented handshake: an anti-bot engine scoring the shape)
            must not be handed a stealthy split, which is exactly what it
            rejected — and the coarse rung is only entered from the
            adaptive SECOND ROUND, whose shape follows the SAME flag. So
            "coarse" is passed as a FLAG (`frag_size=tlsfrag.COARSE_SEG`
            on a coarse host) and the strategy is chosen from it, instead
            of overloading the fragment size: a coarse host that is also
            hot still opens stealthy (the DPI tier it earned), and the
            coarse flag still steers the rung.

        The user's configured size is the CEILING: a connection at 1-byte
        fragments is never "escalated" to 2. Excluded hosts keep their
        single plain attempt."""
        if excl or not host:
            return None
        if self._recent_dpi(host) >= 2:
            return self._stealth_frag()
        return None

    def _stealth_frag(self):
        """The stealthiest split this configuration may use (never coarser
        than the user's own fragment size)."""
        return min(2, max(1, int(getattr(self.cfg, "fragment_size", 2) or 2)))

    def _coarse_frag(self, stealth=False):
        """The ordinary-TCP-shape segment size an anti-bot host needs.

        ``COARSE_SEG = 1400`` is the ONE definition: tlsfrag's "coarse"
        strategy and this shared rung both send ~1400-byte write-order
        segments. It used to be defaulted here from a non-existent
        ``tlsfrag.COARSE_CHUNK`` (and taught to the next connection as
        ``frag_size=1400``, which the planner interpreted as the user's
        per-fragment size — 1400 segments instead of 1400-byte ones).
        Keeping the two in step matters: a host remembered here is STARTED
        on this size, so a mismatch would send a different shape than the
        one that was actually named coarse."""
        try:
            size = int(tlsfrag.COARSE_SEG)
        except (AttributeError, TypeError, ValueError):
            size = 1400
        return max(size, self._stealth_frag())

    def _note_reply(self, host):
        """The host answered - clear its 'silent' history."""
        if not host:
            return
        with self._fails_lock:
            self._no_reply.pop(host, None)

    def _bump_silent(self, host):
        """Count one 'accepted, then nothing back' connection (bounded)."""
        if not host:
            return
        with self._fails_lock:
            if len(self._no_reply) > 256 and host not in self._no_reply:
                self._no_reply.pop(next(iter(self._no_reply)), None)
            self._no_reply[host] = min(self._no_reply.get(host, 0) + 1, 99)

    def _silent_reason(self, host):
        """Short human explanation for a silent connection (for logs)."""
        n = self._silent_streak(host)
        return f"{n} silent connection(s) in a row"

    def _silent_streak(self, host):
        """Consecutive 'first flight sent, nothing came back'
        connections for this host (0 when none)."""
        with self._fails_lock:
            return self._no_reply.get(host, 0)

    def _recent_fail(self, host):
        with self._fails_lock:
            entry = self._fails.get(host)
            return bool(entry and entry[0] > time.time() and entry[2])

    def _forget(self, csock):
        with self._conns_lock:
            self._conns.discard(csock)

    # ------------------------------------------------------------------
    def _handle(self, csock):
        if not self._native_retired_logged and _native.refused_reason():
            # The runtime breaker retired the native helper (a DLL that
            # keeps raising / returning impossible plans). Say it ONCE: the
            # user sees the fast path is gone, and hookip still works.
            # NAME THE HELPER: the Rust helper and the C++ one satisfy the
            # same ABI, so the warning names the one that loaded.
            self._native_retired_logged = True
            _kind = ""
            try:
                _kind = str(_native.helper_kind() or "")
            except Exception:             # noqa: BLE001 - a log line only
                _kind = ""
            _what = (_kind + " helper") if _kind else "native helper"
            self.log.warn(
                "The " + _what + " was retired after repeated bad answers ("
                + str(_native.refused_reason()) + "). Every connection "
                "continues on the pure-Python path - nothing is disabled. "
                "Restart HookIP (or reinstall it) to try the " + _what
                + " again.")
        if not getattr(_hide_tls, "hidden", False):
            # Hide each connection worker from ordinary debugger events too:
            # hiding only the UI thread left proxy threads breakpoint-able.
            # Thread-local means once per worker, no object monkey-patching
            # (and no unbounded thread-id map).
            antidebug.hide_current_thread()
            _hide_tls.hidden = True
        ssock = None
        host = ""
        port = 0               # bound before try: the attribution fix in
        # the except reads it (a parse failure reaches there too)
        failed = False
        blocked = False
        opened = False
        is_connect = False
        try:
            csock.settimeout(self.HELLO_TAIL_TIMEOUT)
            head, complete = self._read_head(csock)
            if head:
                # RFC 7230 allows a client to send a leading empty line before
                # the request line. Left in place, the first line was empty
                # and _parse_head returned (None, "", {}) - the connection was
                # then closed with NO response (empty reply). Skip the stray
                # CRLFs so parsing, body split and the CONNECT coalesced tail
                # all start at the request line.
                while head.startswith(b"\r\n") or head.startswith(b"\n"):
                    head = head[2:] if head.startswith(b"\r\n") else head[1:]
                # Every byte here was a prefix: an empty prefix leaves the
                # head's terminator intact, so completeness is unchanged.
                #
                # canonicalize bare-LF line endings ONCE, up front, so that
                # parsing, body splitting and the plain-HTTP rebuild all see
                # the SAME bytes. Without this, a head mixing LF and CRLF
                # (the \r\n\r\n terminator made it "complete") let an
                # interior bare \n inside one header value survive parsing —
                # the rebuild in _plain_http joins values with \r\n, and the
                # embedded \n then became a real attacker-chosen header line
                # in the upstream request (request smuggling).
                # 1:1 byte-for-byte, so length checks stay valid.
                # ONLY the header block is canonicalized: the recv buffer
                # also carries the start of the request BODY, and rewriting
                # every bare \n there broke Content-Length (uploads were
                # received byte-shifted upstream).
                hdr, term, body = head.partition(b"\r\n\r\n")
                if term:
                    head = hdr.replace(b"\r\n", b"\n").replace(
                        b"\n", b"\r\n") + term + body
                complete = term != b""
            if not complete:
                if len(head) >= 262144:
                    # headers too big to be a legitimate request — tell the
                    # client instead of silently closing (which looks like a
                    # dead proxy to apps like Steam)
                    try:
                        csock.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\n"
                                      b"Connection: close\r\n\r\n")
                    except OSError:
                        pass
                return   # empty or timed-out preconnect — normal, stay silent
            method, target, headers = self._parse_head(head)
            if method is None:
                return

            # PAC file served by ourselves, URL is random per session
            if method == "GET" and self.pac_token in target and target.lower().endswith(".pac"):
                self._serve_pac(csock)
                return

            # LIVENESS PROBE (anti-tamper): the user's own EXE asks "are
            # you still MY proxy?" every so often. The client sends a random
            # nonce; only this session's memory-only alive_token can compute
            # the HMAC reply, and the token itself is never sent on the wire.
            # A local impostor that returned the old constant "hookip" cannot
            # imitate it. Not a request for the internet: answered and closed
            # here, never forwarded, never counted as traffic.
            if method == "GET":
                _alive_path, _sep, _alive_q = target.partition("?")
                if _alive_path == "/.hookip-alive":
                    _n = ""
                    for _part in _alive_q.split("&"):
                        _k, _eq, _v = _part.partition("=")
                        if _eq and _k == "n":
                            _n = _v
                            break
                    if (len(_n) >= 16 and len(_n) <= 128
                            and all(c in "0123456789abcdefABCDEF"
                                    for c in _n)):
                        import hashlib as _hashlib
                        import hmac as _hmac
                        _mac = _hmac.new(
                            self.alive_token.encode("utf-8", "replace"),
                            _n.encode("ascii"), _hashlib.sha256).hexdigest()
                        _body = ("hookip " + _mac + "\n").encode("ascii")
                        csock.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Length: "
                            + str(len(_body)).encode("ascii")
                            + b"\r\nConnection: close\r\n\r\n" + _body)
                    else:
                        csock.sendall(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0"
                            b"\r\nConnection: close\r\n\r\n")
                    return

            if method == "CONNECT":
                is_connect = True
                hostport = target
                host, port = _parse_hostport(hostport, 443)
                # 'host:99999' passed isdigit() and later raised
                # OverflowError deep in a worker thread — validate here,
                # before anything is opened (stats stay balanced)
                if not 1 <= port <= 65535:
                    # Answer the malformed CONNECT with a real 400 instead
                    # of closing silently (an empty reply looks like a dead
                    # proxy to clients and triggers a PAC DIRECT retry).
                    try:
                        csock.sendall(
                            b"HTTP/1.1 400 Bad Request\r\n"
                            b"Connection: close\r\n"
                            b"Content-Length: 0\r\n\r\n")
                    except OSError:
                        pass
                    raise ValueError("invalid port")
                host = host.strip("[]").lower()
                if not _valid_authority_host(host):
                    try:
                        csock.sendall(
                            b"HTTP/1.1 400 Bad Request\r\n"
                            b"Connection: close\r\n"
                            b"Content-Length: 0\r\n\r\n")
                    except OSError:
                        pass
                    raise ValueError(f"malformed CONNECT host: {host[:80]!r}")
                # COALESCED FIRST FLIGHT: some clients (game/launcher and
                # media apps that pipeline their handshake rather than
                # wait for a 200) write the CONNECT head and the
                # protocol's first bytes in the SAME send. _read_head
                # consumes them with the head; the tunnel then waited for
                # a first flight the client had already sent, and the
                # connection hung until the hello timeout — the app
                # reported 'refused/unreachable'. Hand the buffered tail
                # to the tunnel as its opening bytes.
                _sep = head.find(b"\r\n\r\n")
                _tail = head[_sep + 4:] if _sep >= 0 else b""
                opened = True
                # did the tunnel already write a status line (200 or an
                # early 502)? A 502 after 200 is NOT a status line any more:
                # the client is in TLS mode and reads "HTTP/1.1 502 ..." as
                # a bogus TLS record (ERR_SSL_PROTOCOL_ERROR / schannel
                # SEC_E_INVALID_TOKEN, measured with curl). The refusal in
                # the except block must only be written when no status line
                # has been sent on THIS connection.
                self._ack_state.sent = False   # per-connection (thread-local)
                ssock = self._tunnel(csock, host, port, _tail)
                # a SUCCESSFUL connection clears the repeat-failure cap
                # (this runs after the connection ends, not instantly): a
                # host that flapped once used to stay capped for its full
                # 60 s expiry even after recovery, so connections that
                # would work via another strategy were refused in that
                # window
                with self._fails_lock:
                    self._fails.pop(host, None)
            elif method in ("GET", "POST", "HEAD", "OPTIONS",
                            "PUT", "PATCH", "DELETE"):
                # the target is an absolute URI — give the except block the
                # same host:port attribution the CONNECT branch has (bare
                # relay errors from _plain_http would otherwise log with
                # no host at all). Parse EXACTLY like _plain_http does:
                # _parse_hostport on the full URI mis-parses (two colons →
                # the whole URI as 'host') and the prefix would be garbage.
                _split = _split_absolute_target(target)
                if _split is not None:
                    host, port = _parse_hostport(_split[1], 80)
                    host = host.strip("[]").lower()
                opened = True
                ssock = self._plain_http(csock, head, method, target, headers)
            else:
                csock.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
        except ClientAbortError as exc:
            # normal browser behavior — inform, don't alarm, don't count
            self.log.info(f"{exc}")
        except (OSError, ResolveError, ValueError) as exc:
            msg = f"{exc}"
            # a bare socket error that escaped every wrapper would log as
            # just '[WinError 10054] …' with NO attribution — the user's
            # exported log showed dozens of unattributable 10054s (the
            # relay's mid-transfer deaths raise bare OSErrors). Tag the
            # connection target on when the message does not already
            # carry it, so every warn stays host:port-complete by design.
            # host empty (e.g. 'non-absolute URI target') → no prefix: the
            # ValueError branch already names the target verbatim
            if opened and host and msg and \
                    not msg.startswith((f"{host}:{port}",
                                f"{host} ", f"{host}:")):
                msg = f"{host}:{port} {msg}"
            # "unconfirmed" NXDOMAIN is deliberately NOT here: a single-vote
            # NXDOMAIN is exactly the case the vote exists for — it must fall
            # through to the 'DNS could not resolve' branch (a network/DNS
            # problem), not be dressed up as a verified dead upstream.
            # ("rcode 2"/"SERVFAIL" checks removed: rcode text only ever
            # reached the logs, never a raised message — dead branches.)
            if (("NXDOMAIN" in msg and "unconfirmed" not in msg)
                    or "sinkhole" in msg or "NODATA" in msg):
                # VERIFIED dead: resolvers confirm the name does not exist,
                # has no address records, or is deliberately sunk — a feature
                # working, not a proxy failure
                blocked = True
                key = host or msg[:80]
                now_s = time.time()
                # shared dict mutated from every handler thread — under
                # _state_lock like the rest (the class comment declares it)
                with self._state_lock:
                    if len(self._blocked_seen) > 500:
                        self._blocked_seen.clear()
                    # 300 s: an ad SDK polling a permanently dead/
                    # NODATA host every ~30 s must not re-warn at
                    # INFO forever (real btlr.sharethrough.com
                    # session: an INFO every ~30 s for 4 minutes)
                    note_recent = now_s - self._blocked_seen.get(key, 0) <= 300
                    if not note_recent:
                        self._blocked_seen[key] = now_s
                if not note_recent:
                    self.log.info(f"{msg} — blocked/dead upstream, not a HookIP failure")
                else:
                    # parallel connections to the same dead host: log once
                    self.log.debug(f"{msg} — blocked/dead upstream (repeat within 5 min, suppressed)")
            elif (getattr(exc, "silent", False)
                  or "sent nothing back" in msg) and (
                    self._silent_streak(host) >= 3):
                blocked = True
                key2 = host or msg[:80]
                now2 = time.time()
                noted = (now2
                         - self._no_reply_seen.get(key2, 0)) <= 600
                with self._state_lock:
                    if len(self._no_reply_seen) > 500:
                        self._no_reply_seen.clear()
                    if not noted:
                        self._no_reply_seen[key2] = now2
                if not noted:
                    self.log.info(
                        f"{host}: connection accepted, but the "
                        f"server never answers ({self._silent_reason(host)})"
                        "; apps report this as 'refused to connect'. "
                        "Right-click the host's line in the Log tab "
                        "and choose 'Exclude this site (goes direct)' "
                        "to test whether HookIP's path is the cause.")
            elif _link_local(host):
                # cloud metadata / APIPA probes: unreachable by design from
                # this machine, expected, and NOT a proxy failure
                blocked = True
                self.log.debug(f"{msg} - link-local metadata address, ignored")
            elif "no addresses" in msg:
                # UNVERIFIED: no resolver even answered NXDOMAIN — this is a
                # network/DNS outage, not a dead domain. Never dress it up
                # as 'blocked upstream' (that would be a false positive).
                blocked = True
                # NETWORK DOWN vs DNS BROKEN: during a real outage EVERY
                # host fails at once (the reporting log: 32 distinct hosts,
                # 89 WARNs for one browser's beacons alone). One line for
                # the outage, not one per host - the old per-host text made
                # an unplugged Wi-Fi look like a broken HookIP.
                try:
                    _down = self.resolver._network_down()
                except Exception:      # noqa: BLE001 - duck-typed resolver
                    _down = False
                _now = time.time()
                if _down:
                    if _now - getattr(self, "_dns_down_warn_at", 0.0) > 300.0:
                        self._dns_down_warn_at = _now
                        self.log.warn(
                            "Secure DNS unreachable for every host - the "
                            "network itself looks down (Wi-Fi/VPN "
                            "disconnected). HookIP keeps trying; browsing "
                            "works again as soon as the connection is back.")
                    self.log.debug(f"{msg} - network down, not a HookIP "
                                   "failure")
                else:
                    self.log.warn(f"{msg} - DNS could not resolve this name "
                                  "(network or DNS problem, or a very new "
                                  "domain)")
            elif isinstance(exc, ValueError):
                failed = True
                mmsg = str(exc or "unparseable target")[:120]
                mnow = time.time()
                # a broken client (sends origin-form 'GET /' to a proxy)
                # retries in a storm — one WARN instead of one per attempt
                with self._state_lock:
                    if len(self._malformed_seen) > 200:
                        self._malformed_seen.clear()
                    m_recent = mnow - self._malformed_seen.get(mmsg, 0) <= 60
                    self._malformed_seen[mmsg] = mnow
                if m_recent:
                    self.log.debug(f"Malformed request from client: {mmsg} "
                                   "(repeat within 60s, suppressed)")
                else:
                    self.log.warn(f"Malformed request from client: {mmsg}")
            else:
                failed = True
                # CONNECT-FAILURE WARN DEDUPE: the wild log showed an app
                # (Alertus, a corporate emergency-alert client) polling its
                # server every couple of minutes over plain HTTP — a server
                # this network can never reach. DNS resolved fine; the
                # connect always timed out; the SAME warn fired 24× with no
                # new information. Every connect failure still carries
                # host:port detail, but an identical host's warn is
                # repeated at DEBUG for 5 minutes — the FIRST one is the
                # event, the repeats are the noise. A success (or simply
                # time) makes the next failure warn again.
                cf_key = host or msg[:80]
                cfnow = time.time()
                with self._state_lock:
                    if len(self._connfail_seen) > 500:
                        self._connfail_seen.clear()
                    cf_recent = cfnow - self._connfail_seen.get(cf_key, 0) \
                        <= 300
                    self._connfail_seen[cf_key] = cfnow
                msg = self._filter_hint(host, msg)
                if cf_recent:
                    self.log.debug(f"{msg} — connect failure repeat "
                                   "within 5min, suppressed")
                else:
                    self.log.warn(msg)   # messages are host:port-complete by design
            # ANSWER A FAILED CONNECT - never just drop it. A proxy that
            # accepts CONNECT and closes WITHOUT a status line looks like a
            # DEAD PROXY, and a PAC of "PROXY 127.0.0.1:port; DIRECT" then
            # makes the client retry DIRECT: the request leaves WITHOUT
            # HookIP's fragmentation and the DPI reads the SNI, silently -
            # the exact bypass this proxy exists to prevent. An explicit
            # 502 is a refusal the client reports as a proxy error instead.
            if (is_connect and opened and ssock is None
                    and not getattr(self._ack_state, "sent", False)):
                try:
                    csock.sendall(
                        b"HTTP/1.1 502 Bad Gateway\r\n"
                        b"Connection: close\r\n"
                        b"Content-Length: 0\r\n"
                        b"X-HookIP-Refused: tunnel\r\n\r\n")
                except OSError:
                    pass
        except Exception as exc:  # noqa: BLE001 — contain the unexpected;
            # an unknown error type must still mark the connection failed and
            # release the slot cleanly (stats/semaphore stay balanced)
            failed = True
            self.log.error(f"{host or 'connection'}: internal handler error "
                           f"({type(exc).__name__}: {exc})")
        finally:
            if opened:
                self.stats.conn_close(failed, blocked)
            self._forget(csock)
            try:
                self._conn_limit.release()
            except ValueError:
                # insurance: _handle is always entered after an acquire in the
                # accept loop, but never let an accounting slip kill a thread
                pass
            for s in (csock, ssock):
                if s:
                    try:
                        s.close()
                    except OSError:
                        pass

    # ------------------------------------------------------------------
    def _read_head(self, csock, first_byte_timeout=None):
        """Read one HTTP request head. Returns (data, complete).

        The cap must be generous: Steam-style clients ship several KB of
        session cookies on EVERY request, and cookie-heavy browsers push a
        single request head well past 32 KB. The old 32 KB cap silently
        truncated such requests (no terminator, parsed anyway, upstream saw
        garbage) — that was the 'Steam sometimes refuses to connect' bug.

        The FIRST byte gets a shorter timeout than the rest: idle browser
        preconnects (connect then send nothing) used to pin a full
        connection slot for the whole 30 s — a burst of them could starve
        the connection budget and make real requests hit the 503 path.
        10 s covers every real preconnect; genuine slow clients that are
        mid-request still get 30 s for the remainder."""
        if first_byte_timeout is None:
            first_byte_timeout = self.HELLO_FIRST_TIMEOUT
        data = b""
        try:
            csock.settimeout(first_byte_timeout)
            first = csock.recv(16384)
            if not first:
                return (b"", False)
            data = first
            csock.settimeout(self.HELLO_TAIL_TIMEOUT)
            # TOTAL budget for the whole head, not just per-recv: a
            # slow-drip client (1 byte every 29 s) never trips the 30 s
            # per-recv timeout and could keep one handler thread alive for
            # MONTHS (262144 iterations). Browsers send the head in one
            # burst; genuine slow clients get the same total a first-byte
            # wait plus one tail budget allows.
            head_deadline = time.time() + (self.HELLO_FIRST_TIMEOUT
                                           + self.HELLO_TAIL_TIMEOUT)
            while b"\r\n\r\n" not in data and len(data) < 262144:
                if time.time() >= head_deadline:
                    return (data, False)   # same semantics as a mid-head timeout
                part = csock.recv(16384)
                if not part:
                    return (data, b"\r\n\r\n" in data)
                data += part
        except socket.timeout:
            return (data, False)
        return (data, b"\r\n\r\n" in data)

    @staticmethod
    def _parse_head(data):
        try:
            # parse ONLY the head: a request body rides along in the same
            # buffer and any body line containing ':' (every JSON body)
            # would become a bogus header. Body bytes are handled via
            # body = head[sep:] in _plain_http.
            sep = data.find(b"\r\n\r\n")
            if sep < 0:
                sep = len(data)
            text = data[:sep].decode("latin1", "replace")
            line, _, rest = text.partition("\r\n")
            method, target, _ver = (line.split(" ") + ["", ""])[:3]
            headers = {}
            for hl in rest.split("\r\n"):
                if ":" in hl:
                    k, _, v = hl.partition(":")
                    k = k.strip().lower()
                    v = v.strip()
                    # duplicate headers are LEGAL and meaningful: two Cookie:
                    # lines carry different auth cookies (Steam does this) —
                    # overwriting the first silently logged people out
                    if k in headers:
                        sep = "; " if k in ("cookie", "authorization") else ", "
                        headers[k] = headers[k] + sep + v
                    else:
                        headers[k] = v
            return method.upper(), target, headers
        except ValueError:
            return None, "", {}

    def _serve_pac(self, csock):
        # direct (bypass) rules: local ranges plus the user's excluded list,
        # so domains HookIP would not touch never even enter the proxy
        # Private-range rules as REGEX tests on dotted-quad form: the old
        # shExpMatch(host,'10.*') also matched hostnames like 10.example.com.
        # IPv6 loopback arrives as '::1' or bracketed '[::1]'.
        rules = [
            "isPlainHostName(host)",
            "shExpMatch(host, 'localhost')",
            ("/^(?:10\\.\\d+\\.\\d+\\.\\d+"
             "|127\\.\\d+\\.\\d+\\.\\d+"
             "|192\\.168\\.\\d+\\.\\d+"
             "|172\\.(?:1[6-9]|2[0-9]|3[01])\\.\\d+\\.\\d+"
             "|169\\.254\\.\\d+\\.\\d+)$/.test(host)"),
            "host == '::1'",
            "host == '[::1]'",
        ]
        # On restricted networks (network proxy required) DIRECT is blocked,
        # so user exclusions AND the built-in direct hosts are deliberately
        # NOT served as DIRECT — everything must go through the chain or it
        # breaks. (DeepAI stays direct only when a direct connection is
        # actually available; on a restricted network the tunnel also puts
        # it through the upstream because `excl` is false there.)
        net_up = str(getattr(self.cfg, "upstream_proxy", "") or "").strip()
        # built-in direct services (DeepAI Code) — exact + subdomains,
        # same match the tunnel side applies
        if not net_up:
            rules.extend(directlist.pac_rules())

        for pat in (() if net_up else (self.cfg.excluded or [])):
            raw = str(pat).strip().lower()
            # Normalize FIRST, then apply the junk filter to the pattern
            # that will actually be emitted. The old raw check rejected a
            # pasted URL whose PATH contained ';' or a quote (e.g.
            # 'https://example.com/a;b') while the tunnel and ProxyOverride
            # normalized it to 'example.com' and excluded it — one pattern,
            # two verdicts. If the junk survives normalization it is still
            # skipped here, exactly like the other two sides.
            pat = _norm_domain(raw)
            if not pat:
                continue
            # a control character, a double quote, a single quote, a
            # backslash or a ';' in a hand-edited pattern breaks or
            # corrupts the PAC script — the browser then goes DIRECT
            # silently for everything. Skip those patterns (the single
            # quote sits inside a JS single-quoted string; a backslash
            # can escape it). ';' matches the WinINET override side,
            # where it IS the entry separator: one pattern, one verdict
            # on every side.
            if any(ord(c) < 0x20 or ord(c) == 0x7f for c in pat) \
                    or '"' in pat or "'" in pat or "\\" in pat \
                    or ";" in pat:
                continue
            if pat.startswith("*."):
                host = pat[2:]
                if not host:
                    continue               # bare '*.' would match nothing
                if "*" in host or "?" in host:
                    # '*.a.*.com': the remainder is still a GLOB, not a
                    # domain — emitting shExpMatch(host, '*.com') (the
                    # prefix stripped) would bypass EVERY .com site: a
                    # sloppy pattern silently disabled HookIP for all
                    # of .com in PAC mode. One glob, exact semantics.
                    rules.append(f"shExpMatch(host, '{pat}')")
                else:
                    rules.append(f"shExpMatch(host, '*.{host}')")
                    rules.append(f"host == '{host}'")   # bare domain too
            elif "*" in pat or "?" in pat:
                # wildcards other than a leading '*.' are the same glob
                # on the tunnel side (_shexp_match: * and ? only) — emit
                # shExpMatch so the PAC matches the same (the old code
                # emitted an exact host == 'a*.com' that never matched
                # anything)
                rules.append(f"shExpMatch(host, '{pat}')")
            elif "." in pat and not pat.replace(".", "").isdigit():
                rules.append(f"host == '{pat}'")
                rules.append(f"shExpMatch(host, '*.{pat}')")   # subdomains
            else:
                rules.append(f"shExpMatch(host, '{pat}')")
        # fallback chain: HookIP first, then — on a RESTRICTED network
        # (its own proxy is chained) — the NETWORK's own proxy before the
        # final DIRECT. A browser-side DIRECT is BLOCKED there: if HookIP
        # died, the old PAC told the browser to go direct and every site
        # failed. The network proxy keeps the user online. Only offered
        # when it needs NO credentials (the browser could never supply
        # them — a 407 loop), never loopback (self-loop), and in the
        # EXACT host:port form _upstream_target chains to (a no-port
        # entry offered at :80 while HookIP chains :8080 would disagree).
        fallback = "DIRECT"
        if net_up and "@" not in net_up:
            fhost, fport = _upstream_target(net_up)
            if fhost and not _is_loopback_host(fhost):
                # IPv6 PAC entries must be bracketed (an unbracketed
                # '::1:8080' / '2001:db8::1:8080' is not a valid
                # host:port), and loopback must be detected as an
                # ADDRESS, not a substring of 'host:port'.
                fh = f"[{fhost}]" if ":" in fhost else fhost
                fallback = f"PROXY {fh}:{fport}; DIRECT"
        pac = (
            "function FindProxyForURL(url, host) {\n"
            "  host = host.toLowerCase();\n"
            f"  if ({' || '.join(rules)}) return 'DIRECT';\n"
            f"  return 'PROXY 127.0.0.1:{self.cfg.port}; {fallback}';\n"
            "}\n"
        ).encode()
        csock.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n"
            b"Content-Length: " + str(len(pac)).encode() + b"\r\nConnection: close\r\n\r\n" + pac
        )

    # ------------------------------------------------------------------
    _TUNNEL_BUDGET = 6.0   # total strategy-retry time for ONE connection
    # Between DPI-killed attempts: a middlebox commonly kills an IMMEDIATE
    # reconnect (the retry looks like the same flow), so the adaptive layer
    # pauses. An attempt that dies in under this long either never reached
    # the network (DNS/cached-IP failure, policy refusal) or was refused
    # before any ClientHello byte went out: it says nothing about the
    # middlebox's reconnect pattern, so it must not SPEND a kill.
    _PACE_MIN_ATTEMPT_S = 0.15

    def _attempt_lived(self, t0, exc=None):
        """Did the attempt last long enough to be evidence about the SPLIT?

        A handshake that dies in under _PACE_MIN_ATTEMPT_S either never
        reached the network or was refused before a ClientHello byte left.
        The ladder still escalates and still paces (see _pace_retry), but
        the KILL MEMORY must not learn from a local refusal: the memory
        decides how the NEXT connection opens, and a cached refusal says
        nothing about the split.

        Two things count as "it reached the wire": the attempt lasted, or
        the failure is one only an upstream can raise (see _lasted)."""
        return self._lasted(t0, exc)

    def _lasted(self, t0, exc):
        """Did this attempt reach the wire?

        A DpiReset is raised by ``_tunnel_once`` AFTER the connect (and,
        for UpstreamDied, after the handshake), never by a local refusal,
        so an instantaneous DpiReset is a harness artefact rather than a
        network event (a real connect + ClientHello cannot complete in a
        millisecond). A SILENT handshake counts for the same reason one
        step earlier: the server accepted and read the hello."""
        try:
            if (time.monotonic() - t0) >= self._PACE_MIN_ATTEMPT_S:
                return True
        except (TypeError, AttributeError):
            return True
        return (isinstance(exc, DpiReset)
                or bool(getattr(exc, "silent", False)))

    def _second_round_frag(self, host, saw_dpi, stealth):
        """The fragment size the ADAPTIVE SECOND ROUND will actually use.

        ONE function, because the duplicate-combo check and the send must
        agree: the check used to predict `None` (the configured size) for
        every non-DPI case while the send passed a coarse size for a
        coarse host, so the check looked at a different key than the one
        about to be replayed."""
        if _coarse_host(host):
            return self._coarse_frag()
        return stealth if saw_dpi else None

    def _pace_retry(self, shifts=0, dpi_kills=0):
        """Escalating pause between attempts and the new shift count.

        HOW LONG TO WAIT IS A FUNCTION OF HOW OFTEN WE HAVE RETRIED, in the
        classic shape ``2 ** shifts`` — the number of retries already made,
        which is what the TCP RFCs and every retry library use. The exponent
        used to be the DPI KILL COUNT under a wall clock, which is neither:
        ``2 ** (dpi_kills - 1)`` pinned at the cap after four kills and, in
        a long attempt (a 3 s connect timeout), not retrying at all, a host
        killed three times waited exactly as long as one killed once —
        "escalating backoff" that stopped escalating.

        Both counters are passed in BECAUSE THEY BELONG TO ONE CONNECTION:
        a paced call is a single worker-thread call, but the state must not
        outlive it (the next connection starts its own ladder).

        Returns the new shift count."""
        shifts = int(shifts or 0) + 1
        _SLEEP(min(0.05 * (2 ** (shifts - 1)), 0.25))
        return shifts

    def _tunnel(self, csock, host, port, first=b""):
        # WHAT THE USER SEES vs WHAT WE DIAL: `host` is the CONNECT target
        # (often an address the client resolved itself - it must keep
        # driving every socket, every lookup and the upstream CONNECT),
        # while `site` is the NAME the client asked for, read from its own
        # ClientHello. Early paths below (raw-first, frozen raw) answer
        # before a hello ever arrives, so `site` starts as the host and is
        # refined the moment the handshake is in hand.
        site = host
        self.stats.conn_open(site)
        if _is_self_target(host, port, getattr(self.cfg, "port", 0)):
            # never dial our own listener: a client that reaches the proxy
            # with the proxy's own address would otherwise hold two slots
            # until the hello timeout (see _is_self_target)
            raise ConnectDead(
                f"{host}:{port} is HookIP's own proxy port "
                "(self-connection refused)")
        # (this raise is BEFORE the 200 below: the handler may still answer
        # the CONNECT with its explicit 502)
        # Exclusions are honored ONLY when the app is not chaining
        # through a required upstream. On such a network the PAC/
        # ProxyOverride intentionally send these hosts to HookIP, so a
        # user-excluded verification host must still get the raw-first
        # anti-bot handshake (and the full fallback budget).
        _upstream = str(getattr(self.cfg, "upstream_proxy", "") or "").strip()
        excl = bool(is_excluded(site, self.cfg.excluded)) and not _upstream
        # ADAPTIVE START (computed early — the verify-host raw placement
        # below depends on it): ONE decision, two witnesses, one tier
        # order (see _adaptive_stealth). A host the filter killed RECENTLY
        # begins with the stealthiest fragmentation instead of replaying
        # the handshake that just died; a host that refused every
        # including the unfragmented handshake begins COARSE (an ordinary
        # TCP shape) — that verdict OUTRANKS hot, or the anti-bot tier
        # could never be reached from the start of a connection.
        # NEVER coarser than the user's configured size for stealth.
        # Excluded hosts keep their single plain attempt.
        stealth = self._stealth_frag()
        frag_now = self._adaptive_stealth(host, excl)
        # kept as a local BESIDE the shared tier decision: the raw-first
        # guard below asks "is this host hot" separately from "what shape
        # do we open with", because a coarse host is still not hot
        hot_kills = 0 if excl else self._recent_dpi(host)
        # COARSE IS A FLAG, NOT A SIZE: a host that refused every handshake
        # gets the coarse SHAPE whenever the ladder fragments (see
        # _launch), and the rung is spent once it has been opened.
        coarse_start = bool(_coarse_host(host)) and not excl
        if coarse_start:
            self.log.debug(
                f"{host}: this host refused the unfragmented handshake "
                f"({_coarse_reason(host) or 'SNI alert'}) — fragmented "
                "attempts use coarse (1400-byte write-order) segments, "
                "SNI still split")
        if frag_now is not None:
            hot_kills = self._recent_dpi(host)
            self.log.debug(
                f"{host}: DPI killed {hot_kills} recent handshakes — "
                f"starting with {stealth}-byte fragments (adaptive)")
        # order: remembered winner for this host first, then the configured
        # default, then the rest — connections after a DPI fight start with
        # what actually worked last time
        with self._state_lock:
            pref = self._strat_pref.get(host)
        # DPI ACROSS CONNECTIONS: do not open the next connection with the
        # split that was JUST killed. A browser retries the same URL many
        # times; replaying the same losing strategy made the site look
        # permanently disconnected even though another split could work.
        _bad = self._strat_bad_recent(host)
        if _bad:
            if not pref or pref == _bad:
                for _cand in ("smart", "chunk", "random"):
                    if _cand != _bad:
                        pref = _cand
                        break
                if _is_verify_host(host):
                    # Challenge compatibility outranks rotation for exactly
                    # these hosts (a short, named list — see _is_verify_host):
                    # a rotated opening pushed raw BEHIND a fragment and
                    # handed an Arkose/Turnstile challenge a fragmented
                    # handshake (measured: [('chunk', False), ('raw', True)]
                    # for login.roblox.com — the "Please try again" loop).
                    # The placement rules below put raw back where it belongs.
                    self.log.debug(
                        f"{host}: DPI killed {_bad} last time, but this is "
                        "a human-verification host — its opening is decided "
                        "by the anti-bot rules, not by rotation")
                    pref = None
                else:
                    self.log.debug(
                        f"{host}: DPI killed {_bad} last time — starting the "
                        f"next connection with {pref} instead")
        strategies = [s for s in (pref, self.cfg.strategy) if s and s != "raw"]
        # did the filter already refuse THIS hostname? (set by the
        # per-(host, port) branch below; the adaptive second round must
        # not replay a blocked hello when it is true)
        sni_refused = False
        # DEDUPE: the remembered winner is often the configured default
        # (smart won while smart is the default) — the list comprehension
        # above then contained it TWICE and the loop replayed the identical
        # losing handshake twice before moving on (a wasted full attempt
        # cycle: connect + ClientHello + probe on every failure).
        seen_strats = set()
        strategies = [s for s in strategies
                      if not (s in seen_strats or seen_strats.add(s))]
        for alt in ("smart", "chunk", "random"):
            if alt not in strategies:
                strategies.append(alt)
        # HUMAN-VERIFICATION host: unfragmented FIRST (see _VERIFY_SUFFIXES).
        # The strategies loop normally never runs raw (it is filtered out
        # above and only reached via the pref=='raw' fast path); verify
        # hosts need it as the OPENING attempt or the challenge engine
        # sees a fragmented handshake and keeps failing the check.
        # WEAK-SPOT GUARD: on a network that just killed this host's
        # PLAIN (unfragmented) handshakes, raw-first hands the
        # filter a free kill on every roblox connection — put raw LAST so
        # the fragmented (SNI-hidden) attempts go first. A capped verify
        # host keeps raw first regardless (its 2-attempt budget must
        # include the challenge-compatible attempt).
        # SCHOOL/WORK COMMUNICATION FIRST (see _TEAMS_SUFFIXES): one plain
        # handshake before any fragmented attempt. This runs
        # BEFORE the verify/challenge logic on purpose - a challenge host
        # that is also on the Teams suite (login.live.com is reached
        # through hcaptcha pages) would otherwise let the challenge rule
        # insert raw at index 0 AND this rule insert it again at index 0,
        # giving the same handshake two full attempts.
        if not excl and _is_teams_host(host) and "raw" not in strategies:
            if self._raw_blocked_recent(host):
                # the school's filter is NOT the "allowlisted" kind for
                # this host - it just DPI-killed the unfragmented
                # handshake. Keep raw as the fallback, but do not open
                # every Teams connection with a known-dead attempt.
                strategies.insert(1, "raw")
                self.log.debug(
                    f"{host}: school/work host - unfragmented handshake "
                    "was killed recently, fragmented first (raw kept as "
                    "the fallback)")
            else:
                strategies.insert(0, "raw")
                self.log.debug(
                    f"{host}: school/work communication host - unfragmented "
                    "handshake first, fragmentation kept as the fallback")
        elif not excl and _is_verify_host(host) and "raw" not in strategies:
            # Remembered winner wins: if fragmentation ALREADY worked for
            # this host, replaying the raw handshake first costs a full
            # timeout on a filtered network and makes Roblox gameplay
            # stutter ("sometimes refused"). Raw still remains the second
            # attempt so an anti-bot challenge can fall back to it. Only a
            # fresh host (or one whose remembered winner IS raw) opens raw.
            if _is_challenge_host(host):
                # CHALLENGE ENGINE: raw first even after a raw DPI kill.
                # A fragmented opening is the actual failure mode here;
                # one raw timeout is cheaper than making the site
                # unenterable. Fragmented strategies remain fallback.
                strategies.insert(0, "raw")
                self.log.debug(
                    f"{host}: anti-bot challenge host — unfragmented "
                    "handshake first even after an earlier raw loss")
            elif self._raw_blocked_recent(host):
                # Fresh anti-bot hosts still open raw; once raw has just
                # been DPI-killed on this network, replaying it first on
                # every page load is what made some sites look broken.
                strategies.insert(1, "raw")
                self.log.debug(
                    f"{host}: raw was DPI-killed recently — fragmented "
                    "attempt first; raw kept as the anti-bot fallback")
            elif pref in ("smart", "chunk", "random"):
                strategies.insert(1, "raw")
                self.log.debug(
                    f"{host}: remembered {pref} strategy first; raw "
                    "reserved as the anti-bot fallback")
            else:
                strategies.insert(0, "raw")
                self.log.debug(
                    f"{host}: human-verification host — unfragmented "
                    "handshake first (anti-bot engines flag fragmented TLS; "
                    "Roblox/Arkose 'Please try again' loops); fragmented "
                    "strategies remain fallback if raw is blocked")
        if excl:
            # excluded hosts: single attempt, no retry noise (strategies is
            # never empty — cfg.strategy is validated — but slicing keeps
            # the IndexError impossible rather than incidental)
            strategies = strategies[:1]
        elif (self._sni_rejected_recent(host, port)
              or self._up_refused_recent(host, port)):
            # THIS HOSTNAME WAS REFUSED BY THE FILTER MINUTES AGO (TLS alert
            # or the network proxy's CONNECT refusal). The refusal is about
            # the NAME, not the split: replaying the fragmentation ladder
            # just re-sends the same blocked hello five times and makes the
            # app wait 6 s before the same refusal. Start with the plain
            # handshake once (the filter may have changed, and a real origin
            # accepts it), then ONE fragmented fallback - never the full
            # DPI ladder. The memory is per (host, port), so an unrelated
            # site on :443 is untouched.
            self.log.debug(
                f"{host}:{port} this hostname was refused by the network's "
                "filter recently - one plain attempt, then one fragmented "
                "fallback instead of the full DPI ladder; OTHER hostnames "
                "keep their own state")
            sni_refused = True
            strategies = ["raw"] + [s for s in strategies if s != "raw"][:1]
        elif self._route_fail_recent(host, port)[0] and not excl:
            # THE DESTINATION ITSELF WAS UNREACHABLE A MOMENT AGO (DNS
            # answered, the CONNECT died - an ISP blocking that IP, a
            # blackholed destination, a dead edge). Only ONE probe per
            # window: an app retrying every 0.5 s used to start a fresh
            # 3 s connect timeout and a fresh DoH -> TCP -> UDP -> system
            # chain on EVERY retry, which reads as a frozen app instead of
            # a blocked destination. Fragmentation cannot help a SYN that
            # never completes, so the retry is one plain attempt - the next
            # connection after that dials normally (the read consumed the
            # memory, so a recovery is never hidden for long).
            self.log.debug(
                f"{host}:{port} the destination was unreachable moments ago "
                "- one plain probe instead of the full ladder; DNS answers "
                "are kept (this is a route/IP block, not a name problem)")
            sni_refused = True
            strategies = ["raw"]
        elif self._recent_fail(host):
            # this host failed everything moments ago — one attempt instead of
            # re-burning 3 full strategy cycles on every new connection
            # (a capped VERIFY host keeps TWO: if the network DPI-kills the
            # raw opening, one fragmented fallback must still run, or the
            # challenge host would be unreachable for the whole cap window
            # — every connection during the cap would replay only raw)
            # STRONG ROBLOX FALLBACK: raw + TWO fragmented strategies.
            # The old 2-attempt cap left a blocked raw + one unlucky
            # fragmentation with no third chance on a game/download
            # connection.
            # A host with RECENT DPI kills gets a second fragmented try
            # even while repeat-capped: one strategy + raw was the
            # "fails again and does nothing" case on networks that kill
            # the remembered split but allow another pattern.
            # A CAPPED host keeps a SECOND, different attempt even hot:
            # a game/login connection that fails once and then does NOTHING
            # for 30 s (the repeat-cap window) reads as 'refused' to the
            # user. Two attempts at most - the cap still exists.
            _cap_attempts = (3 if _is_verify_host(host) else 2)
            strategies = strategies[:_cap_attempts]
        # was this host ALREADY repeat-failure-capped BEFORE this connection?
        # (captured here: _note_fail below caps non-DPI failures immediately,
        # so reading it after the loop would be always-true)
        was_capped = self._recent_fail(host)
        # ADAPTIVE per-connection state (initialized BEFORE the raw-pref
        # attempt so a DPI kill THERE also escalates and backs off)
        dpi_kills = 0
        shifts = 0                  # this connection's own elapsed estimate
                                    # (the backoff exponent - see _pace_retry)
        need_backoff = False
        cache_busted = False        # one fresh-resolution retry per connection
        # every (strategy, fragment-size) handshake ALREADY SENT this
        # connection — the DPI second round must not replay a losing
        # combination (the old hardcoded ('smart', stealth) repeated the
        # identical handshake whenever the escalation had already made
        # the loop try smart at the stealth size: pref=chunk + cfg=smart
        # produced attempt-2 = smart@stealth, then the second round
        # burned another ~2-3 s reconnecting into the exact same kill)
        tried_combos = set()
        # ONE upstream failure per CLIENT CONNECTION (see _tunnel_once):
        # reset here so the strategy retries of one stubborn site cannot
        # open the dead-upstream breaker for every other site.
        try:
            self._up_conn.counted = False
        except AttributeError:
            pass

        shifts = 0                  # this connection's own elapsed estimate
                                    # (the backoff exponent - see _pace_retry)

        def _mark_tried(strategy, frag):
            tried_combos.add((strategy, None if strategy == "raw" else frag))

        def _launch(strategy):
            """THE STRATEGY THAT IS ACTUALLY SENT for this (strategy, frag).

            A COARSE host must not have its budget spent on the split it
            already refused: a remembered coarse host that opened with the
            default strategy replayed the refused shape on the FIRST
            attempt and, when that died instantly, the elapsed clock ended
            the whole ladder ("retry budget ran out after 1 attempt" - the
            coarse rung never ran, measured). The strategy therefore
            follows the FLAG: any fragmented attempt on a coarse host is
            sent as "coarse" (1400-byte write-order segments, SNI still
            split), whatever fragment size the start picked, so the cost is
            one send of the shape that is known to be the only remaining
            candidate."""
            if (strategy != "raw" and frag_now is not None
                    and _coarse_host(host)):
                return "coarse"
            return strategy

        last_err = None
        attempt_errors = []
        saw_dpi = False
        count_first = True         # stats: only the FIRST attempt that reached
                                   # the relay adds len(first) — each
                                   # UpstreamDied retry used to re-add it
        t_start = time.time()      # flap-retry budget: total elapsed across
                                   # attempts must stay under ~6 s
        try:
            # THE 200 GOES OUT ON THIS THREAD, BEFORE THE UPSTREAM DIAL.
            # A browser waits for the 200 before sending its ClientHello,
            # and HookIP needs that ClientHello to choose a split, so the
            # handshake cannot be read before the acknowledgement. The old
            # separate watchdog thread only raced this send and left the
            # handler's `sent` flag false for port 443, which let a later
            # failure write "HTTP/1.1 502 ..." INTO the TLS stream (the
            # client reads it as a bogus TLS record). `sent` is set BEFORE
            # sendall: a partial write still leaves the client in tunnel
            # mode, so a refusal must never follow it.
            self._ack_state.sent = True
            csock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        except OSError as exc:
            # client hung up before we could even acknowledge — WinError
            # 10053/10054 here used to be miscounted as a proxy failure
            raise ClientAbortError(
                f"{host}:{port} client aborted (gone before connect)") from exc
        csock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        # Sniff the client's first flight (normally the TLS ClientHello) ONCE.
        # Strategy retries reuse this captured data — the client cannot resend.
        csock.settimeout(self.HELLO_TIMEOUT_443 if port == 443
                         else self.HELLO_TIMEOUT_PLAIN)
        # `first` arrives NON-EMPTY when the client coalesced its
        # opening bytes with the CONNECT head (see _handle). Those bytes
        # are the flight the loop below would otherwise wait for — and
        # had already been sent. A complete one is used as-is; a partial
        # one continues collecting under the tail timeout.
        wait_timed_out = False
        if first:
            csock.settimeout(self.HELLO_TAIL_TIMEOUT)
        # TOTAL budget on the whole first flight: a slow-drip client (1
        # byte every few seconds) never trips the per-recv timeout above —
        # the SAME unbounded-stall class the DoH recv loops had (fixed
        # there, missed here). One handler thread would collect a 65 KB
        # hello at 1 byte/2 s for ~36 hours; thousands of such connections
        # starve the thread budget. Browsers send the flight in one burst;
        # a handshake that drips for 40 s (443) is not a handshake.
        hello_deadline = time.time() + 4.0 * (self.HELLO_TIMEOUT_443
                                              if port == 443 else
                                              self.HELLO_TIMEOUT_PLAIN)
        while True:
            if first and tlsfrag.hello_needed(first) == 0:
                # a COMPLETE first flight arrived with the CONNECT head —
                # nothing left to sniff (the old code always read again,
                # waiting out the timeout for bytes that were already in
                # hand)
                break
            if time.time() >= hello_deadline:
                # same semantics as a per-recv timeout: the partial-record
                # path (partial parse / emergency split) handles what came
                wait_timed_out = True
                break
            try:
                part = csock.recv(65536)
            except socket.timeout:
                wait_timed_out = True
                break
            except OSError as exc:
                raise ClientAbortError(
                    f"{host}:{port} client aborted during handshake ({exc})") from exc
            if not part:
                break     # client closed without data — same as preconnect
            first += part
            if tlsfrag.hello_needed(first) == 0:
                break
        csock.settimeout(None)
        # PRE-DOMAIN DETECTION: the name the CLIENT meant, read from its own
        # ClientHello, BEFORE the strategy memory is consulted or a split is
        # chosen.
        #
        # A browser resolves the name itself and sends CONNECT <ip>:443, so
        # the only domain HookIP used to know was that IP - "Top domains"
        # listed 93.184.216.34, the exclusion matcher tested an address the
        # user never typed, and the per-site strategy memory was keyed by an
        # address that changes every few minutes (CDN anycast), so a site
        # that fought the DPI once was never remembered as that site again.
        #
        # The SNI in the handshake IS the site. It is a LABEL ONLY: `host`
        # still drives every dial, every DNS lookup and the upstream CONNECT
        # (changing it would send the client's traffic to an address the
        # client never asked for), while `site` names what the user sees and
        # what the exclusion list is matched against. A hello without an SNI
        # (ECH, IP-literal, a server-first protocol) keeps the original host.
        site, first_info = _site_info(host, first)
        if site != host:
            # the connection was already counted against the address
            # (conn_open at the top): move that booking onto the site so
            # no phantom IP row is left behind
            self.stats.rename(host, site)
            self.log.debug(f"{site} (from the ClientHello SNI) is what the "
                           f"CONNECT address {host} serves")
            # EXCLUSIONS ARE MATCHED AGAINST THE SNI SITE TOO. An IP
            # CONNECT (browsers resolve the name themselves and send
            # CONNECT <ip>:443) had excl computed from the address, so a
            # hostname the user excluded was still fragmented when the
            # SNI arrived. Recompute here; an exclusion that already
            # matched the CONNECT target stays in force. The strategy
            # list was built before the hello was read, so collapse it
            # to its single plain attempt as the excluded path expects.
            if not excl and not _upstream \
                    and is_excluded(site, self.cfg.excluded):
                excl = True
                frag_now = None
                hot_kills = 0
                coarse_start = False
                strategies = strategies[:1]
                self.log.debug(
                    f"{site}: excluded by your exclusions (SNI) — plain "
                    "single attempt")
        # NOTHING TO HIDE = NOTHING TO RETRY: a ClientHello without an SNI
        # (IP-literal host, ECH-only, server-first protocol) is sent WHOLE
        # by every strategy, so "retry with another split" replays
        # byte-identical segments - up to 6 s of dead time per connection on
        # a host whose name filter has nothing to read. Detect it once and
        # try the handshake exactly once.
        no_split = False
        if first:
            try:
                # READ THE PARSE ALREADY MADE FOR THE SITE LABEL. Planning
                # the record here just to count its pieces doubled the
                # first-flight parse/plan cost on every connection; the
                # real plan still runs once in _tunnel_once.
                no_split = tlsfrag.no_hidden_hostname(first, first_info)
            except Exception:      # noqa: BLE001 - fall back to the ladder
                no_split = False
        if not first:
            if not wait_timed_out or port == 443:
                # client connected but sent nothing (or closed) — normal
                # browser preconnect, not a proxy failure (do not count it
                # in the Failed stat). 443 behavior unchanged.
                raise ClientAbortError(
                    f"{host}:{port} client sent no data (browser preconnect)")
            # server-first protocol (SSH/SMTP/FTP via CONNECT): the client
            # waits for the SERVER's banner. Try one unfragmented attempt
            # and let the relay carry the banner back. The CONNECT was
            # already acknowledged above (every successful CONNECT gets
            # its 200 before any payload is read).
            return self._tunnel_once(csock, host, port, "raw", b"", excl,
                                     force_no_frag=True)
        # a host whose memory says "raw" only accepts unfragmented handshakes
        # — go straight there (fragmented attempts would all fail).
        # WEAK-SPOT CONSISTENCY: NOT when the network is hot-killing
        # unfragmented handshakes right now (and the host is not capped —
        # a capped verify host keeps raw first: its 2-attempt budget must
        # include the challenge-compatible attempt). The strategies loop's
        # hot-aware ordering exists for exactly this situation, but the
        # fast path used to bypass it and hand the filter a free kill on
        # every connection of a raw-pref host — the same hole the
        # verify-host guard closed for non-pref hosts.
        fast_raw = (pref == "raw"
                    and not self._raw_blocked_recent(host)
                    and (_is_verify_host(host)
                         or not (hot_kills >= 2
                                 and not self._recent_fail(host))))
        if pref == "raw" and not fast_raw:
            self.log.debug(
                f"{host}: raw is remembered, but the network is currently "
                "killing unfragmented handshakes — fragmented attempts "
                "first (raw kept for last)")
        if fast_raw and _is_teams_host(host):
            # SCHOOL FILTER: never OPEN a communication host unfragmented
            # when this network is killing unfragmented handshakes right
            # now - that is one dead timeout in the middle of a Teams call.
            # The ladder below already starts with the fragmented split and
            # keeps raw as the fallback, so the host still gets every
            # attempt it would have had.
            fast_raw = False
            self.log.debug(
                f"{host}: school/work host - network is killing unfragmented "
                "handshakes, so the fallback ladder runs first")
        if fast_raw:
            # raw_shots: a ConnectDead with a cached IP can drop the dead
            # IP(s) and re-resolve fresh — the remembered winner deserves
            # ONE shot on the new addresses (the strategies loop still
            # never re-runs raw, so the re-shot belongs here; cache_busted
            # is set FIRST so the loop's own ConnectDead branch cannot
            # re-bust a second time). The old flow re-resolved and then
            # ran only fragmented strategies against a host whose memory
            # says ONLY unfragmented handshakes work — all of them failed
            # and the fresh resolution was wasted.
            raw_shots = 0
            while True:
                _attempt_t0 = time.monotonic()
                try:
                    _mark_tried("raw", None)
                    ssock = self._tunnel_once(csock, host, port, "raw", first,
                                              excl, force_no_frag=True,
                                              count_first=count_first)
                    # the raw preference was CORRECT: refresh its memory and
                    # clear any 'silent connection' streak. The loop path
                    # always did this; the raw-pref FAST PATH used to return
                    # without it, so a host that answered cleanly on raw kept
                    # a stale silence counter (and paid the adaptive second
                    # round on its next connections).
                    self._remember_strat(host, "raw")
                    self._clear_raw_blocked(host)
                    self._note_reply(host)
                    self._clear_strat_bad(host)
                    return ssock
                except ResolveError:
                    raise
                except OSError as exc:
                    if isinstance(exc, UpstreamDied):
                        count_first = False    # its first flight was counted
                        # an upstream death mid-connection CAN be a DPI kill
                        # through the tunnel (strategies still retry), but
                        # it is NOT evidence about THIS host's DPI behavior:
                        # no cross-connection DPI memory, no saw_dpi, no raw
                        # last resort (the old isinstance chain hit the
                        # DpiReset branch too — UpstreamDied subclasses it —
                        # and poisoned the host's DPI memory)
                        if frag_now != stealth:
                            # SAME escalation as the in-loop UpstreamDied
                            # branch: the raw-pref path used to keep the
                            # default size, so the first fragmented retry
                            # replayed a coarser split than the equivalent
                            # non-raw-pref flow
                            frag_now = stealth
                        need_backoff = True
                    elif isinstance(exc, DpiReset):
                        saw_dpi = True
                        # EXCLUDED HOSTS record nothing: they never fragment
                        # and never use the hot-start memory — recording
                        # kills for them only polluted the bounded map (their
                        # fake 'kills' could evict a REAL host's adaptive
                        # memory). A CERT verdict is fragmentation evidence
                        # but NOT DPI evidence: the split information is
                        # still recorded (so the next connection rotates off
                        # the split that lost), the kill count is not.
                        if not excl:
                            self._note_kill(
                                host, "raw",
                                count=not getattr(exc, "cert", False)
                                and self._attempt_lived(_attempt_t0, exc))
                            self._note_raw_blocked(host)
                        dpi_kills += 1
                        if frag_now != stealth and not _coarse_host(host):
                            # SAME ESCALATION as the in-loop path: the raw
                            # opening was killed, so the fragmented fallbacks
                            # must use the stealthiest split immediately, not
                            # replay the default size the filter just saw.
                            # A COARSE host keeps its shape: it refused every
                            # handshake, so stealthier segments are the one
                            # thing already proven to fail.
                            frag_now = stealth
                            self.log.debug(
                            f"{host}: raw opening killed - retrying "
                            f"fragmented at {stealth} bytes")
                        need_backoff = True    # the strategies loop backs off
                    last_err = exc
                    attempt_errors.append(f"raw: {exc}")
                    self.log.debug(f"{host}: raw attempt failed: {exc}")
                    if excl:
                        raise OSError(f"{host}:{port} failed (raw): {exc}")
                    # The fast path JUST ran the unfragmented handshake.
                    # The strategies loop never re-runs raw (raw is
                    # dropped from the list), so a raw death must always
                    # fall through to the fragmented fallbacks — never
                    # replay the identical losing handshake (worst on a
                    # capped verify host: the replay consumed the whole
                    # 2-attempt budget with no fragmented try).
                    if "raw" in strategies:
                        strategies = [s for s in strategies if s != "raw"]
                    if isinstance(exc, ConnectDead):
                        if getattr(exc, "refused", False):
                            # POLICY REFUSAL (network proxy said no to this
                            # hostname): the route is alive and the DNS
                            # answer is right - keep both, stop the ladder.
                            self.log.info(
                                f"{host}:{port} refused by the network's "
                                f"own proxy ({exc}) - filtered by "
                                "hostname, not a dead route")
                            break
                        # SILENT HANDSHAKE on a human-verification host:
                        # the server accepted TCP and then went quiet. A
                        # fragmented ClientHello is exactly the fallback
                        # that can defeat it — do not stop retrying.
                        if _is_verify_host(host) and _silent_handshake_dead(exc):
                            self._note_raw_blocked(host)
                            need_backoff = True
                            self.log.debug(
                                f"{host}: unfragmented handshake accepted "
                                "but went silent — trying fragmented")
                            break
                        # the TCP connect itself died — fragmentation
                        # cannot fix a dead route. A cached IP is not the
                        # same as a dead resolution: drop the cached
                        # IP(s) and give the remembered winner ONE more
                        # shot on the fresh addresses.
                        if not cache_busted and self.resolver.pop_positive(host):
                            cache_busted = True
                            self.log.debug(
                                f"{host}: connect died — cached IP(s) "
                                "dropped, re-resolving fresh")
                            if raw_shots == 0:
                                raw_shots = 1
                                continue     # one more raw attempt, fresh IPs
                        break
                    break

        if no_split and len(strategies) > 1:
            # every strategy would send the identical segment (see no_split)
            self.log.debug(
                f"{host}:{port} no hidden hostname in this handshake - every "
                "split is byte-identical, so the retry ladder is skipped "
                f"({len(strategies)} attempts -> 1)")
            strategies = ["raw"]
        for attempt, strategy in enumerate(strategies):
            if (time.time() - t_start) >= self._TUNNEL_BUDGET:
                # HARD BUDGET: the comment above promises ~6 s across ALL
                # attempts, but only the second round enforced it. With
                # three 3.5 s connect timeouts a DPI-blocked host spent
                # ~10.5 s in strategies (plus the raw last resort) before
                # the caller ever saw a fallback. Stop launching once the
                # budget is spent; the in-flight attempt still lands.
                attempt_errors.append("strategy budget exhausted")
                break
            if need_backoff:
                # DPI middleboxes commonly kill IMMEDIATE reconnects (the
                # retry looks like the same flow). A short escalating
                # pause defeats that cheaply (see _pace_retry).
                shifts = self._pace_retry(shifts=shifts)
                need_backoff = False
            _attempt_t0 = time.monotonic()
            _sent_as = _launch(strategy)
            try:
                _mark_tried(_sent_as, frag_now)
                ssock = self._tunnel_once(csock, host, port, _sent_as,
                                          first, excl,
                                          count_first=count_first,
                                          frag_size=frag_now,
                                          force_no_frag=(_sent_as == "raw"))
                self._remember_strat(host, _sent_as)
                self._clear_raw_blocked(host)
                self._clear_sni_reject(host, port)   # the refusal is over
                if getattr(self, "_route_fail", None):
                    with self._fails_lock:
                        self._route_fail.pop((host, int(port or 0)), None)
                self._note_reply(host) # the host answers — forget the silence
                self._clear_strat_bad(host)
                return ssock
            except ResolveError:
                # DNS-level failure (NXDOMAIN / SERVFAIL / sinkhole-only /
                # verified NODATA): re-fragmenting the ClientHello cannot
                # make a name resolve, so retrying strategies is pure waste
                # — AND the adaptive-retry memory must not record it: a
                # real btlr.sharethrough.com session (NODATA on 4
                # resolvers) logged 'marked as repeat-failure' and an INFO
                # blocked-upstream warning every ~30 s forever, all for a
                # name that simply has no address records. Raise past the
                # _note_fail machinery; the connection handler's own
                # longer dedupe keeps the log honest.
                raise
            except ConnectDead as exc:
                # A SILENT HANDSHAKE IS A DPI KILL. The middlebox let the
                # TCP connect through and then swallowed the ClientHello -
                # the same signature as a reset, just quieter. It used to
                # be evidence only for verify hosts, so a NON-verify host
                # killed this way kept frag_now=None and every remaining
                # strategy replayed the DEFAULT fragment size: the
                # adaptive escalation never happened ("fragment size does
                # not respond when DPI kills"). Escalate here too; the
                # cross-connection memory keeps its own rule below.
                if _silent_handshake_dead(exc):
                    saw_dpi = True
                    # AN INSTANT DEATH STILL ESCALATES AND PACES, but it does
                    # NOT count as a kill: this exact ladder ran every
                    # attempt in ~50 ms in this workspace, and a count that
                    # also stopped pacing would have collapsed the
                    # escalating backoff into a constant 0.25 s. A SILENT
                    # handshake is the exception: the server ACCEPTED and
                    # read the hello (that is what `silent` means), so a
                    # fast one is still evidence - only a CONNECT refusal
                    # never sent a byte.
                    _lived = (getattr(exc, "silent", False)
                              or self._attempt_lived(_attempt_t0, exc))
                    if _lived:
                        dpi_kills += 1
                    if not excl:
                        self._note_kill(host, _sent_as, count=_lived)
                        if strategy == "raw":
                            # the LADDER just ran the unfragmented handshake
                            # (Teams opens with it, a verify host inserts
                            # it): remember the kill, or the next
                            # connection pays the same silent timeout - the
                            # keyed memory only the pref-raw fast path used
                            # to set
                            self._note_raw_blocked(host)
                    if frag_now != stealth and not _coarse_host(host):
                        frag_now = stealth
                        self.log.debug(
                            f"{host}: handshake swallowed silently - "
                            f"escalating the remaining attempts to "
                            f"{stealth}-byte fragments")
                    need_backoff = True
                # SILENT HANDSHAKE on a human-verification host (same rule
                # as the raw-pref branch): fragmentation is the fallback.
                if _is_verify_host(host) and _silent_handshake_dead(exc):
                    need_backoff = True
                    last_err = exc
                    attempt_errors.append(f"{strategy}: {exc}")
                    self.log.debug(
                        f"{host}: {strategy} handshake accepted but went "
                        "silent — trying the next fragmented strategy")
                    continue
                # the TCP connect itself died (timeout / unreachable network /
                # refused) — that happens BEFORE any ClientHello byte, so a
                # different fragmentation strategy cannot help. But a DEAD
                # IP is not the same as a DEAD RESOLUTION: silver.roblox.com
                # and pulsar.roblox.com on a managed network each resolved
                # (via one resolver) to a SINGLE address that timed out, and
                # the cached answer was then replayed verbatim by every
                # retry for the rest of its ttl. ONE cache-busted re-resolve
                # per connection gives the rotation a chance at a different
                # IP before giving up; a resolver that genuinely answers the
                # same IP twice just fails twice (~3 s extra, once).
                # Do NOT erase earlier DPI evidence from this SAME
                # connection: the first strategy may have been reset by
                # DPI and the next connect may die for a route reason.
                # Clearing saw_dpi here skipped the raw last resort and
                # the adaptive second round, so a host with one transient
                # dead edge looked like a plain dead route ("error but
                # nothing retried").
                last_err = exc
                attempt_errors.append(f"{strategy}: {exc}")
                self.log.debug(f"{host}: attempt {attempt+1} ({strategy}) failed: {exc}")
                if getattr(exc, "refused", False):
                    # POLICY REFUSAL: the network's proxy answered CONNECT
                    # with 403/407 for THIS hostname. The DNS answer and the
                    # route are fine, so dropping the cached IP would poison
                    # the name; re-resolving only repeats the same CONNECT.
                    # The per-hostname memory already tells the next
                    # connection to skip the ladder.
                    self.log.info(
                        f"{host}:{port} refused by the network's own proxy "
                        f"({exc}) - the hostname is filtered, not the "
                        "connection; keeping the cached DNS answer and not "
                        "retrying other splits")
                    break
                if cache_busted or excl:
                    break
                if self.resolver.pop_positive(host):
                    cache_busted = True
                    self.log.debug(
                        f"{host}: connect died for every resolved address — "
                        "dropping the cached IP(s) and re-resolving fresh")
                    continue
                break
            except OSError as exc:
                # TERMINAL REFUSAL: the server ANSWERED and said no (a
                # fatal TLS alert that is not an SNI rejection). Another
                # split cannot change a server-side verdict - re-sending
                # the same hello only multiplies the refusal and gives a
                # rate-limited front a reason to block the address.
                # `_terminal` reached the RELAY but never the LADDER: four
                # to five more handshakes went out against a server that
                # had already refused this connection.
                if getattr(exc, "terminal", False):
                    last_err = exc
                    attempt_errors.append(f"{strategy}: {exc}")
                    self.log.info(
                        f"{host}:{port} the server refused the {strategy} "
                        "handshake with a TLS alert - other splits are not "
                        "retried (fragmentation cannot change a "
                        "server-side refusal)")
                    break
                if isinstance(exc, UpstreamDied):
                    # the relay RAN: its stats.add already included the
                    # first flight — a retry must not re-add len(first).
                    # Escalate fragments + pace the retry (the death CAN
                    # be a DPI kill through the tunnel), but record NO
                    # cross-connection DPI memory and NO saw_dpi — the
                    # old `if isinstance(exc, DpiReset)` fell through for
                    # UpstreamDied (it SUBCLASSES DpiReset) and the host
                    # was remembered as DPI-killed even when the LAN
                    # upstream had simply died.
                    count_first = False
                    need_backoff = True
                    if frag_now != stealth:
                        frag_now = stealth
                        self.log.debug(
                            f"{host}: upstream died mid-connection — "
                            f"retrying with {stealth}-byte fragments")
                elif isinstance(exc, DpiReset):
                    saw_dpi = True
                    dpi_kills += 1
                    # A CERTIFICATE verdict is not fragmentation evidence:
                    # keep the in-connection escalation (raw may still be
                    # accepted) but do NOT teach the cross-connection
                    # memory, or every later connection starts stealthier
                    # for a reason that has nothing to do with the split.
                    # The SPLIT information is still recorded (the kill
                    # history and the bad-split map must keep the same
                    # clock - see _strat_bad_retire), and an attempt that
                    # died in a blink never sent a hello, so it is not a
                    # middlebox kill either.
                    _is_cert = bool(getattr(exc, "cert", False))
                    if not excl:
                        self._note_kill(
                            host, _sent_as,
                            count=(not _is_cert
                                   and self._attempt_lived(_attempt_t0, exc)))
                        if not _is_cert and strategy == "raw":
                            self._note_raw_blocked(host)
                    if (frag_now != stealth and not _coarse_host(host)
                            and attempt + 1 < len(strategies)):
                        # ADAPTIVE ESCALATION: after the first kill in
                        # this connection, every remaining fragmented
                        # attempt uses the stealthiest split (a COARSE host
                        # keeps its shape - see _adaptive_stealth).
                        # Only when an attempt is left: the SNI-less
                        # no_split ladder is ["raw"] alone, and the log
                        # promised "escalating ... for the remaining
                        # attempts" with zero remaining (wild log:
                        # 69.171.211.205:443 "attempt 1 (raw) failed" then
                        # the budget WARN in the same millisecond).
                        frag_now = stealth
                        self.log.debug(
                            f"{host}: DPI reset — escalating to "
                            f"{stealth}-byte fragments for the remaining "
                            "attempts")
                    need_backoff = True
                last_err = exc
                attempt_errors.append(f"{strategy}: {exc}")
                self.log.debug(f"{host}: attempt {attempt+1} ({strategy}) failed: {exc}")
                if excl:
                    break
        # Only cap retries for infrastructural failures (timeout/refused/DNS
        # blocked/client gone). A DPI reset is exactly what fragmentation is
        # meant to defeat — keep full strategy retries for those. The DPI
        # flag comes from the raised exception type, not message text.
        self._note_fail(host, dpi=saw_dpi)
        if isinstance(last_err, ResolveError):
            # DNS-level failure — strategies are irrelevant; surface the
            # resolver's own verdict (classified as blocked/dead upstream)
            raise last_err
        # LAST RESORT: a few servers/middleboxes normalize or reset
        # tiny-segment handshakes (TCP scrubbers dislike 1–2 byte segments),
        # and some streaming/CDN fronts reject a fragmented TLS opening.
        # After every fragmented strategy failed, try ONE plain, unfragmented
        # ClientHello. A DPI reset is the strong case; a mid-handshake
        # UpstreamDied is the other concrete "server closed before answering"
        # signature (it is deliberately NOT recorded as DPI evidence).
        # NOT when raw was ALREADY tried this connection (a raw-pref or
        # verify host opens with it): replaying the identical losing
        # handshake is exactly the waste the dedupe exists for.
        def _reset_during_handshake(err):
            """A socket RESET/ABORT after the ClientHello was sent.

            Distinct from a transport failure (timeout / refused /
            unreachable): those say nothing about the split, so the raw
            last resort would just burn the budget. A reset mid-handshake
            is what a scrubber dislikes about tiny segments, even when it
            surfaces as a bare OSError instead of the classified DpiReset.
            """
            if isinstance(err, (ConnectionResetError,
                                ConnectionAbortedError)):
                return True
            text = str(err).lower()
            return "reset" in text or "aborted" in text

        _raw_last_reason = (not getattr(last_err, "terminal", False)
                            and (saw_dpi
                            or isinstance(last_err, UpstreamDied)
                            or _silent_handshake_dead(last_err)
                            # UNCLASSIFIED MID-HANDSHAKE ERROR: a scrubber
                            # that dislikes tiny segments often raises a
                            # bare ConnectionResetError instead of the
                            # classified DpiReset, and the ladder then
                            # stopped after the fragmented attempts -
                            # never sending the one handshake that works.
                            # A ConnectDead is excluded: it failed BEFORE
                            # any ClientHello byte, so the split is not
                            # what died and the loop already breaks.
                            or (_reset_during_handshake(last_err)
                                and not isinstance(last_err, ConnectDead))))
        # ONE EVIDENCE RUNG PER CONNECTION: the ladder escalates (fragmented
        # -> stealthier -> raw -> adaptive round); it must not run the WHOLE
        # ladder again. The old code let the raw last resort run, then the
        # first fragmented strategies loop AGAIN, then a second verdict - so
        # one connection could pay 6+ attempts (~13 s) on a flapping host.
        rung_fragmented = False
        rung_raw = False
        if (_raw_last_reason and not excl
                and (time.time() - t_start) < self._TUNNEL_BUDGET
                and not any(s == "raw" for s, _f in tried_combos)):
            # honor the pending backoff here too: the last resort IS another
            # reconnect, and the middlebox that killed three fragmented
            # handshakes kills immediate reconnects just the same (the loop
            # only paced ATTEMPTS 2..n — the kills after the final loop
            # iteration used to flow straight into this connect)
            if need_backoff:
                shifts = self._pace_retry(shifts=shifts)
                need_backoff = False
            rung_raw = True
            try:
                _mark_tried("raw", None)
                ssock = self._tunnel_once(csock, host, port, "raw", first,
                                          excl, force_no_frag=True,
                                          count_first=count_first)
                self.log.info(
                    f"{host}:{port} fragmented handshakes kept dying — "
                    "sent one unfragmented (server or middlebox dislikes "
                    "tiny segments); protection was still active for the "
                    "handshake attempt itself.")
                self._remember_strat(host, "raw")
                self._clear_raw_blocked(host)
                self._note_reply(host) # the host answers — forget the silence
                self._clear_strat_bad(host)
                return ssock
            except (OSError, ResolveError) as exc2:
                attempt_errors.append(f"unfragmented: {exc2}")
                last_err = exc2
                if ("rejected the raw handshake" in str(exc2)
                        and not getattr(exc2, "cert", False)):
                    # ANTI-BOT VERDICT (not a DPI kill): the server
                    # answered our UNfragmented hello with an SNI alert,
                    # so the split shape itself was rejected. Remember
                    # the host so this connection and later ones open
                    # COARSE (ordinary TCP shape, SNI still split) — the
                    # raw last resort is the ONLY site that can see this
                    # verdict, so it must also record the split that lost
                    # (the ladder already dropped "raw" from its list, so
                    # without this the next connection replayed it).
                    _note_coarse_host(host, "unfragmented hello refused "
                                            "(anti-bot)")
                    self._note_kill(host, "raw", count=False)
                    self.log.info(
                        f"{host}:{port} refused the fragmented AND the "
                        "unfragmented handshake - an anti-bot check "
                        "scoring ClientHello fragmentation, not the SNI "
                        "filter. Switching to coarse (1400-byte) "
                        "segments: the SNI is still split across "
                        "segments, but the TCP shape looks ordinary.")
                if isinstance(exc2, DpiReset) and not isinstance(exc2, UpstreamDied):
                    # the PLAIN handshake was killed too — the strongest
                    # DPI evidence in the whole flow (every fragmentation
                    # pattern AND the default handshake died). The old flow
                    # recorded nothing: the second round fired instantly
                    # (no pacing) and the cross-connection memory saw only
                    # 3 of the 4 kills, under-counting the hot threshold.
                    dpi_kills += 1
                    self._note_kill(
                        host, "raw",
                        count=not getattr(exc2, "cert", False))
                    self._note_raw_blocked(host)
                    need_backoff = True
        # FLAP RETRY / ADAPTIVE SECOND ROUND: one more fresh attempt when
        # the 6 s budget allows.
        #   - a host that tunneled successfully BEFORE and now fails every
        #     strategy is flapping, not dead (www.gnu.org's single A record:
        #     some SYNs land, the rest die mid-handshake) — retry 'smart';
        #   - a host the filter DPI-killed through every strategy AND the
        #     unfragmented last resort gets a second round with the
        #     STEALTHIEST split (2-byte fragments) — a different weapon,
        #     not a repeat of the losing handshakes.
        # Excluded hosts keep their single attempt by design.
        # A host ALREADY repeat-failure-capped keeps its fast-fail contract
        # for the DPI second round (the raw last resort above was its extra
        # chance). Hosts with remembered history keep the flap-retry round
        # they always had. (The pref membership check runs under the same
        # lock every other reader uses — a bare `in` against a dict other
        # threads are re-binding was the one unlocked read in the flow.)
        with self._state_lock:
            has_pref = host in self._strat_pref
        # pick the second-round weapon: for a DPI-fought host the FIRST
        # (strategy, stealth) combination NOT already sent this connection
        # — replaying one that died is a pure repeat (the middlebox kills
        # the same handshake again); for a flapping host a repeat of
        # 'smart' IS the tool (another SYN in the lottery).
        # A ConnectDead after an earlier DPI kill no longer erases that
        # evidence (the raw last resort and this round are still valid).
        # A pure silent round is the 'host went silent' signature this
        # second attempt exists for.
        # ANTI-BOT FRAGMENTATION VERDICT (recorded by the last-resort
        # branch below): retry the host COARSE right now - still not one
        # segment, but an ordinary TCP shape. Whether the rung is already
        # spent depends on the FLAG having been acted on, not on a size
        # comparison: a hot+coarse host opens stealthy (see _launch), so
        # its coarse rung is still available.
        _launch_done_coarse = any(_s == "coarse" for _s, _f in tried_combos)
        _coarse_now = (bool(_coarse_host(host)) and not excl
                       and not _launch_done_coarse)
        silent_round = dpi_kills == 0 and self._silent_streak(host) > 0
        if no_split:
            # a second round would replay the same single segment
            _coarse_now = False
        # both rungs spent and no new evidence: the ladder is exhausted -
        # do not round-trip once more just to replay a losing handshake.
        # A host with REMEMBERED history (has_pref) keeps its flap-retry
        # round: it tunneled before, so another SYN is a real lottery -
        # the exhausted-ladder cut used to remove that round from exactly
        # the hosts it exists for.
        if rung_raw and dpi_kills == 0 and not silent_round:
            with self._state_lock:
                _remembered = host in self._strat_pref
            second_strategy = "smart" if _remembered else None
        else:
            second_strategy = "smart"
        if silent_round and not saw_dpi:
            # SILENCE after a fragmented handshake has a second reading:
            # the server/middlebox drops tiny segments rather than RSTing
            # (classic for some load balancers and hardened stacks). The
            # retry that can answer is the PLAIN handshake — the same
            # last-resort weapon the DPI path uses — not another split.
            # A raw-pref host already SENT raw this connection: repeat
            # the split combo only if it was not tried, never raw again.
            if not any(s == "raw" for s, _f in tried_combos):
                second_strategy = "raw"
            else:
                # the mark is the strategy that was SENT (see _launch): on a
                # coarse host every fragmented send is recorded as "coarse"
                for cand in ("smart", "chunk", "random", "coarse"):
                    if (cand, None if cand == "coarse" else stealth) \
                            not in tried_combos:
                        second_strategy = cand
                        break
                else:
                    second_strategy = None
        elif saw_dpi:
            for cand in ("smart", "chunk", "random"):
                if (cand, stealth) not in tried_combos:
                    second_strategy = cand
                    break
            else:
                second_strategy = None   # every combination already died
        # Never replay a (strategy, stealth) combination that already
        # died in this connection; the old has_pref branch could set the
        # default "smart" a second time and burn the whole retry budget
        # on an identical handshake.
        if second_strategy is not None:
            # THE PREDICTED SHAPE IS THE ONE THE SECOND ROUND WILL USE. It
            # used to test `None` (the configured size) for every
            # non-saw_dpi case, while the call below passes a coarse size
            # for a coarse host — so the duplicate check MISSED the combo
            # that was about to be replayed, and the "never send a losing
            # handshake twice" rule passed the check by looking at the
            # wrong key. `_second_frag` is computed once, below, and both
            # the check and the send read it.
            _second_frag_for = self._second_round_frag(host, saw_dpi, stealth)
            _second_frag = (None if second_strategy == "raw"
                            else _second_frag_for)
            _combo_key = (second_strategy, _second_frag)
            if (_combo_key in tried_combos
                    and (saw_dpi or silent_round)):
                for cand in ("smart", "chunk", "random"):
                    if (cand, _second_frag_for) not in tried_combos:
                        second_strategy = cand
                        _combo_key = (cand, _second_frag_for)
                        break
                else:
                    second_strategy = None
        # BOUNDED LADDER: every round below re-checks the SAME clock, so a
        # chain of connect timeouts (3.5 s each) can no longer run the
        # ladder past the budget: the old check measured the time spent
        # BEFORE the last connect, not the elapsed total.
        if no_split:
            # NOTHING TO HIDE, NOTHING TO RETRY: every strategy emits this
            # same single segment, so a second round is a byte-identical
            # replay (the ladder collapse above only covered the in-loop
            # attempts - the adaptive round fired anyway and doubled the
            # dead time on IP-literal / ECH-only hosts).
            second_strategy = None
        if sni_refused:
            # THE FILTER REFUSED THIS NAME MINUTES AGO: the ladder already
            # gave it one plain and one fragmented handshake. A second
            # round re-sends the same blocked hello and costs another
            # timeout - the memory exists so a filtered hostname fails
            # FAST and leaves the budget to the sites that work.
            second_strategy = None
        if _coarse_now:
            # a host that refused EVERY handshake (including the
            # unfragmented one) gets its coarse try even when the usual
            # gates (pref / silence / DPI evidence) say no - ONCE. A host
            # still marked coarse while THIS connection already sent a
            # coarse handshake must not replay it: every connection to
            # such a host used to redo the identical losing send for the
            # whole 10-minute memory window.
            if ("coarse", None) in tried_combos:
                # the shape itself was sent as a strategy (see _launch)
                _coarse_now = False
                second_strategy = None
            else:
                second_strategy = "coarse"
        if not excl and second_strategy and (has_pref or silent_round or
                         _coarse_now or
                         (saw_dpi and not was_capped)) and \
                (time.time() - t_start) < self._TUNNEL_BUDGET:
            # pace the second round as well (see the last resort above):
            # an immediate reconnect after the final kill is the exact
            # pattern DPI middleboxes detect and reset
            if need_backoff:
                shifts = self._pace_retry(shifts=shifts)
                need_backoff = False
            try:
                ssock = self._tunnel_once(csock, host, port, second_strategy,
                                          first, excl, count_first=count_first,
                                          frag_size=self._second_round_frag(
                                              host, saw_dpi, stealth),
                                         force_no_frag=(second_strategy == "raw"))
                if saw_dpi or silent_round:
                    # saw_dpi is THIS connection's evidence; the old
                    # `and host not in self._strat_pref` mislabeled a real
                    # DPI recovery as 'flapping' whenever a stale pref
                    # (e.g. 'raw' from a previous network) existed
                    self.log.info(
                        f"{host}:{port} recovered on the adaptive second "
                        f"round ({second_strategy}, {stealth}-byte fragments) "
                        "after DPI kills — a split that had not been tried "
                        "got through where the earlier handshakes died.")
                else:
                    self.log.info(
                        f"{host}:{port} ANSWERED on a second round after "
                        "strategies failed — the host was silent or flapping "
                        "upstream), not blocked.")
                # Do NOT overwrite a verify host's remembered 'raw' with
                # 'smart': the challenge engine needs the unfragmented
                # handshake, and one fluke fragmented recovery would
                # forget that (the strategies loop re-inserts raw first
                # anyway, but the raw-wins knowledge itself would be gone
                # and the last resort would have to re-learn it the hard
                # way on every connection).
                with self._state_lock:
                    keep_raw = self._strat_pref.get(host) == "raw"
                if not (_is_verify_host(host) and keep_raw):
                    # remember the strategy that ACTUALLY won this round
                    # (the old hardcoded 'smart' would have taught the
                    # memory the wrong winner whenever chunk/random was
                    # picked by the dedupe above)
                    self._remember_strat(host, second_strategy)
                self._note_reply(host) # the host answers
                self._clear_strat_bad(host)
                return ssock
            except (OSError, ResolveError) as exc3:
                attempt_errors.append(f"second-round({second_strategy}): {exc3}")
                last_err = exc3
        _launched = len(tried_combos)
        raise OSError(
            f"{host}:{port} failed — "
            + (f"all {len(strategies)} strategies tried "
               if _launched >= len(strategies) and len(strategies) > 1
               else f"the retry budget ran out after {_launched} "
               + ("attempt " if _launched == 1 else "attempts "))
            + f"({'; '.join(attempt_errors)})")

    def _connect_parallel(self, ips, port, timeout=3.0):
        """Happy Eyeballs (RFC 8305-style) with STAGGERED attempts: the first
        address connects immediately, further candidates launch 150 ms apart.
        The old version fired up to 6 SYNs at once, which CDN anti-flood
        (Cloudflare & co.) sometimes answers with resets — Steam-style apps
        then 'sometimes refuse to connect'.

        ROUTING-BLIP RE-ROUND: when EVERY attempt died INSTANTLY with
        network-unreachable (WinError 10051/10065 — the user's log showed
        hosts whose connections flapped between success and instant
        10051s, a VPN/WARP re-key or route flap), one quick re-round
        after REPROBE_DELAY turns those refusals into connections. A
        genuinely dead network keeps failing, just ~0.3 s later; time-
        outs/refusals never pay the delay (they are not routing blips)."""
        candidates = ips[:6]
        socks, errors = self._connect_round(candidates, port, timeout)
        if not socks and errors and all(_net_unreachable(e) for e in errors) \
                and not _ipv6_only(candidates):
            time.sleep(self.REPROBE_DELAY)
            socks, errors = self._connect_round(candidates, port, timeout)
        if not socks and errors and all(_refused(e) or _reset_by_peer(e)
                                         for e in errors):
            # REFUSAL/RESET RE-ROUND: a firewall that RSTs the FIRST SYN
            # of a hostname (CDN anti-flood, a load balancer draining an
            # edge, a filter that drops-and-retries) refused every
            # attempt of the connection, and NOTHING retried - the whole
            # tunnel failed on one instant RST ("sometimes refused to
            # connect"). One re-round after a short pause, only when
            # EVERY candidate refuses/resets (a mixed timeout stays
            # alone; exclusions never reach here).
            time.sleep(self.REFUSAL_REDIAL_DELAY)
            socks, errors = self._connect_round(candidates, port, timeout)
        if not socks and errors and all(
                _timed_out(e) for e in errors) and not _ipv6_only(candidates):
            # ALL-TIMEOUT RE-ROUND (the Alertus session: a plain-HTTP
            # corporate alerting client polled its server every few
            # minutes and every SYN timed out, 15 WARNs in one log):
            # the strategies loop above already retried the CONNECT, but
            # plain HTTP has NO strategies, so that retry never happened
            # for non-443 traffic. The SAME one-shot re-dial the tunnel
            # path gets - once per connect, never twice.
            time.sleep(self.REPROBE_DELAY)
            socks, errors = self._connect_round(candidates, port, timeout)
        if socks:
            return socks[0]
        last = errors[-1] if errors else "timeout"
        raise OSError(f"all {len(candidates)} addresses failed ({last})")

    REPROBE_DELAY = 0.3
    # one re-dial after an all-refused/all-reset round (see above):
    # short, so a genuinely closed port still fails fast
    REFUSAL_REDIAL_DELAY = 0.2
    _DEAD_EDGE_WINDOW = 10.0    # an identical re-dial inside this window
                                # after a full connect-timeout fails instantly
                                # (short: transient windows recover in
                                # seconds — the log showed dead-then-alive
                                # within ~30 s; 10 s keeps honest retries)
    _DEAD_EDGE_MIN_GAP = 1.0    # ... and NOT again for at least this long:
                                # an app retrying every 0.5 s re-dialled the
                                # blackholed IP for a fresh 3 s each time

    def _resolve_ips(self, host):
        """IPv4 addresses first, then the host's IPv6 set.

        A name with only AAAA records (or a resolver that answers NODATA
        for A) used to fail the whole connection with "no addresses"
        even though the browser - which resolves both families - opened
        the very same site. Harmony Eyeballs is the client's job; the
        proxy has to at least ASK for both families."""
        try:
            return self.resolver.resolve(host)
        except ResolveError as exc:
            try:
                v6 = self.resolver.resolve(host, dnsmsg.TYPE_AAAA)
            except ResolveError:
                raise exc from None
            if not v6:
                raise exc from None
            return v6

    def _aaaa_ips(self, host):
        """The host's IPv6 addresses (empty when there are none)."""
        try:
            return [ip for ip in self.resolver.resolve(host, dnsmsg.TYPE_AAAA)
                    if ":" in ip]
        except (ResolveError, OSError, ValueError):
            return []

    def _connect_with_alternates(self, host, ips, port, excl=False):
        """Happy-Eyeballs connect, with the resolver's ALTERNATE addresses
        raced in when the primary answer's TCP connect dies.

        Roblox-style geo-DNS answers ONE edge IP per name; when that
        single edge's TCP path dies (the wild log: minutes-long windows
        where the same edge that connected in 10 ms stops answering
        SYNs), the strategies loop only re-dials the same dead SYN —
        fragmentation changes the handshake, not the connect. The hedged
        DoH race saw OTHER resolvers answer DIFFERENT regional edges of
        the same service (the wild log: ControlD said 128.116.30.3 while
        Google/AdGuard said 128.116.102.3 for the same host) — those
        discarded answers are launched here alongside the primary.

        Safety: the SNI is unchanged, so the CLIENT's own TLS still
        validates whatever answers — a wrong edge serving a different
        certificate fails the handshake visibly, never silently."""
        # DEAD-EDGE SKIP: the same address set that just timed out for
        # EVERY candidate within the window is not re-dialled — a geo-DNS
        # host re-resolves the identical dead edge, so the cache-bust
        # re-shot and the next strategy's connect are guaranteed re-runs
        # (9 s wasted per Roblox retry in the wild log). Failing instantly
        # lets the app retry at its own cadence; the window is short, so a
        # recovered edge is re-dialled within seconds. Routing blips
        # (10051/10065) never record a skip: they have their own re-round.
        primary_key = tuple(ips)
        now_s = time.time()
        _dead_skip = False
        dead_ts = 0.0
        with self._state_lock:
            if len(self._dead_edge) > 256:
                self._dead_edge.clear()
            dead = self._dead_edge.get(host)
            if dead and now_s - dead[0] <= self._DEAD_EDGE_WINDOW \
                    and dead[1] == primary_key:
                _dead_skip = True
                dead_ts = dead[0]
                # ONE fast-fail per record: the NEXT retry dials fresh
                self._dead_edge.pop(host, None)
        if _dead_skip and now_s - dead_ts < self._DEAD_EDGE_MIN_GAP:
            # A BLACKHOLED IP NEVER ANSWERS, so an app's own retry cadence
            # (1-3 s) can out-run the connect timeout: every retry started a
            # FRESH 3 s dial of the same dead address and the app waited
            # again and again, which reads as 'frozen', not 'blocked'. The
            # fast-fail was designed as ONCE per record; honour that - BUT
            # never when another regional edge may still work.
            _alt_probe = self.resolver.alt_positive(host)
            if not _alt_probe:
                self._note_route_fail(host, port, "dead edge")
                raise OSError(f"all {len(ips)} address(es) timed out moments "
                              "ago - the same dead set is not re-dialled "
                              "again this soon; the next retry dials fresh")
        if _dead_skip:
            # NO NETWORK I/O UNDER _state_lock: alt_positive/query_other_edges
            # are lookups (the ask path runs DoH queries) and the connect
            # below is a 3 s timeout. Both used to run INSIDE the lock, so
            # one dead-edge host stalled every other handler (DPI memory,
            # strategy reads) for their whole duration.
            _alt_fn = getattr(self.resolver, "alt_positive", None)
            _alts = [ip for ip in (_alt_fn(host) if _alt_fn else [])
                     if ip not in ips][:3]
            if not _alts:
                _ask_fn = getattr(self.resolver, "query_other_edges", None)
                if _ask_fn is not None:
                    try:
                        _alts = [ip for ip in _ask_fn(host)
                                 if ip not in ips][:3]
                    except Exception:  # noqa: BLE001
                        _alts = []
            if not _alts:
                self._note_route_fail(host, port, "dead edge")
            if _alts:
                # STRONG ROBLOX FALLBACK: never fail fast when another
                # regional edge is known/advertisable. Race the alternates
                # instead of telling the game client "refused" on a host
                # whose geo-DNS gave it a different working edge.
                self.log.debug(
                    f"{host}:{port} dead edge recorded, but "
                    f"{len(_alts)} alternate edge(s) are available - "
                    "trying them before failing fast")
                try:
                    return self._connect_parallel(
                        ips + _alts, port, timeout=3.0)
                except OSError as alt_exc:
                    self.log.debug(
                        f"{host}:{port} alternate Roblox edge(s) "
                        f"also failed: {alt_exc}")
                    # A BLACKHOLED ALTERNATE IS STILL A DEAD EDGE: the
                    # alternate ROUND used to raise without recording
                    # anything, so the skip was lost exactly on the
                    # network this exists for (one geo edge advertised,
                    # that IP itself blocked) and every app retry paid a
                    # fresh timeout again.
                    if "timed out" in str(alt_exc):
                        with self._state_lock:
                            self._dead_edge[host] = (time.time(), primary_key)
                        self._note_route_fail(host, port, str(alt_exc))
                    raise
            if not any(":" in ip for ip in ips):
                # ... and the IPv6 set is another way out of a dead A edge
                # (the fail-fast must not hide it).
                _v6 = self._aaaa_ips(host)
                if _v6:
                    try:
                        return self._connect_parallel(_v6[:4], port,
                                                      timeout=3.0)
                    except OSError as _v6_exc:
                        self.log.debug(
                            f"{host}:{port} dead edge and its IPv6 set both "
                            f"failed: {_v6_exc}")
            # FAIL FAST EXACTLY ONCE, only when there is nowhere else to go:
            # the optimization exists for the IMMEDIATE retry the client
            # fires after a timeout.
            raise OSError(f"all {len(ips)} address(es) timed out moments "
                          "ago - identical set not re-dialled once; "
                          "the next retry dials fresh")
        try:
            return self._connect_parallel(ips, port, timeout=3.0)
        except OSError as primary_exc:
            # IPV6 FALLBACK: the A answer can be a dead edge (a geo-DNS
            # front that moved, a filtered IPv4 address) while the SAME
            # host is reachable over IPv6 - the browser's Happy Eyeballs
            # uses it, but HookIP only ever asked for A records, so the
            # site failed through HookIP and worked directly (measured:
            # neverssl.com, A edge timing out, AAAA answering).
            # Not a retry of the same handshake: same single connect, a
            # different address family the client itself would have used.
            if not any(":" in ip for ip in ips):
                _v6 = self._aaaa_ips(host)
                if _v6:
                    try:
                        return self._connect_parallel(_v6[:4], port,
                                                      timeout=3.0)
                    except OSError as _v6_exc:
                        self.log.debug(
                            f"{host}:{port} IPv4 address set failed and the "
                            f"IPv6 set did too ({_v6_exc})")
            if excl or _net_unreachable(primary_exc):
                self._note_route_fail(host, port, str(primary_exc))
                raise
            # first round timed out with alternates available: race them
            # (a pure connect timeout is the dead-edge signature; refusal
            # means something IS answering — a different edge may refuse
            # identically, so the alternates round still runs, it just
            # never records a skip)
            alt_fn = getattr(self.resolver, "alt_positive", None)
            alts = [ip for ip in (alt_fn(host) if alt_fn else [])
                    if ip not in ips][:3]
            if not alts and not excl:
                # POOL EMPTY BUT THE ANSWER MAY BE WRONG/REACHABLE-ELSEWHERE:
                # the resolved set was cached by a resolver that answered
                # an address this network cannot reach (Umbrella-style
                # filtered/geo answer). Ask the resolver for a FRESH answer
                # from the other resolvers ONLY on a connect failure - the
                # old flow replayed the identical cached set via the
                # strategies loop and never re-asked.
                bust = getattr(self.resolver, "query_other_edges", None)
                if bust is not None:
                    try:
                        alts = [ip for ip in bust(host)
                                if ip not in ips][:3]
                    except Exception:   # noqa: BLE001 - best effort only
                        alts = []
            if not alts and not excl:
                # the pool was empty — ASK the other resolvers for their
                # regional edges (the clientsettingscdn case: every
                # resolver agreed on one edge, so the hedged race never
                # collected an alternate; only a direct question reveals
                # the other regions' answers)
                ask_fn = getattr(self.resolver, "query_other_edges", None)
                if ask_fn is not None:
                    try:
                        alts = [ip for ip in ask_fn(host)
                                if ip not in ips][:3]
                    except Exception:   # noqa: BLE001 — best effort only
                        alts = []
            if not alts:
                # no alternates (the common geo-DNS case: one resolver
                # ever answers): record the dead edge for the skip if
                # this was a pure connect timeout
                if "timed out" in str(primary_exc):
                    with self._state_lock:
                        self._dead_edge[host] = (time.time(), primary_key)
                self._note_route_fail(host, port, str(primary_exc))
                raise
            self.log.debug(
                f"{host}:{port} primary edge(s) dead ({primary_exc}) — "
                f"racing {len(alts)} alternate address(es) seen from "
                "other DoH resolvers")
            try:
                return self._connect_parallel(ips + alts, port, timeout=3.0)
            except OSError as alt_exc:
                # BOTH rounds dead: if the whole thing timed out, remember
                # the primary set so identical re-dials fail instantly for
                # the skip window (routing blips and refusals never record)
                if "timed out" in str(alt_exc):
                    with self._state_lock:
                        self._dead_edge[host] = (time.time(), primary_key)
                self._note_route_fail(host, port, str(alt_exc))
                # report the PRIMARY failure (the alternates are a bonus,
                # not the diagnosis) — chain none of their noise
                raise primary_exc from None

    def _connect_round(self, candidates, port, timeout):
        """One staggered Happy-Eyeballs round. Returns ([winning socket],
        errors) or ([], errors); losing sockets are closed, not leaked."""
        socks = []
        errors = []
        lock = threading.Lock()
        won = threading.Event()

        def attempt(ip):
            try:
                s = socket.create_connection((ip, port), timeout=timeout)
                with lock:
                    if won.is_set():
                        s.close()
                        return
                    socks.append(s)
                    won.set()
            except (OSError, OverflowError, ValueError) as exc:
                # OverflowError is what an out-of-range port raises; it is
                # not an OSError and used to kill the attempt thread.
                with lock:
                    errors.append(exc)

        threads = []
        deadline = time.time() + timeout + 0.5
        for i, ip in enumerate(candidates):
            with lock:
                if won.is_set():
                    break
            t = threading.Thread(target=attempt, args=(ip,), daemon=True)
            threads.append(t)
            t.start()
            if i < len(candidates) - 1:
                # stagger: launch candidates 150 ms apart (no SYN burst),
                # but cut the wait short when a winner appeared or the
                # previous attempt already failed
                stagger_end = time.time() + 0.15
                while time.time() < stagger_end:
                    if won.wait(0.02):
                        break
                    with lock:
                        prev_failed = (not t.is_alive()) and bool(errors)
                    if prev_failed:
                        break
        while not won.is_set() and time.time() < deadline:
            if won.wait(0.02):
                break
            if not any(t.is_alive() for t in threads) and not socks:
                break
        # set `won` UNDER the lock: a connection completing in this instant
        # could otherwise append to `socks` after the final check and leak
        # (never closed). The attempt() callback closes anything that
        # arrives after won is set — but only if it SEES won set.
        with lock:
            won.set()
        if socks:
            # winner found — do NOT wait for losing attempts to finish; a hung
            # connect on a dead IP would otherwise delay the return (measured 2s)
            with lock:
                extras = socks[1:]
            for s in extras:          # a late second winner: closed, not leaked
                try:
                    s.close()
                except OSError:
                    pass
            return [socks[0]], errors
        for t in threads:
            t.join(timeout=0.5)
        return [], errors

    def _via_upstream_plain(self):
        """Open a connection to the network's own proxy for a plain-HTTP
        request (the request itself carries the absolute-URI target)."""
        up = str(getattr(self.cfg, "upstream_proxy", "") or "").strip()
        _note_upstream_creds(self.log, up)
        phost, pport_i = _upstream_target(up)
        ips = self._upstream_ips(phost)
        server = self._connect_parallel(ips, pport_i, timeout=5.0)
        self.log.debug(f"plain HTTP through network proxy {_masked_up(up)}")
        return server

    def _via_upstream(self, host, port, timeout=5.0):
        """Restricted networks (offices/hotels/campuses) block direct internet
        and require every connection to go through the network's own proxy.
        Chain through it: CONNECT to the LAN proxy, then fragment our
        ClientHello INSIDE that tunnel — the LAN proxy sees only a TLS
        handshake to the target, its filtering cannot read the SNI either.
        Credentials configured as user:pass@host:port are sent as
        Proxy-Authorization (Basic) to THAT proxy only — an authenticating
        LAN proxy used to answer 407 to every CONNECT."""
        up = str(getattr(self.cfg, "upstream_proxy", "") or "").strip()
        _note_upstream_creds(self.log, up)
        auth = _upstream_auth_header(up)
        phost, pport_i = _upstream_target(up)
        ips = self._upstream_ips(phost)
        server = self._connect_parallel(ips, pport_i, timeout=timeout)
        try:
            server.settimeout(timeout)
            # IPv6 targets need brackets in the CONNECT authority/Host;
            # an unbracketed 'a:b:c:443' is parsed by the next proxy as
            # a bad host and refused.
            th = f"[{host}]" if ":" in host else host
            server.sendall(
                f"CONNECT {th}:{port} HTTP/1.1\r\nHost: {th}:{port}\r\n".encode()
                + auth + b"\r\n")
            resp = b""
            # TOTAL deadline for the CONNECT response, not just per-recv: a
            # malicious/stalling LAN proxy answering 1 byte just inside the
            # per-recv timeout would keep this handler for ~22 h (16 KB at
            # 1 byte/4.9 s) — the same unbounded-stall class fixed on the
            # DoH recv loops and the hello sniff loop.
            resp_deadline = time.time() + 2.0 * timeout
            while b"\r\n\r\n" not in resp and len(resp) < 16384:
                if time.time() >= resp_deadline:
                    raise OSError(
                        f"network proxy stalled during CONNECT to "
                        f"{host}:{port} (no progress within "
                        f"{2.0 * timeout:.0f}s)")
                part = server.recv(4096)
                if not part:
                    raise OSError("network proxy closed during CONNECT")
                resp += part
            if b"\r\n\r\n" not in resp:
                # header cap hit without a terminator: the old code fell
                # through to resp.split(b'\r\n\r\n', 1)[1] — an IndexError
                # (not an OSError) that escaped the connection error types
                # and surfaced as 'internal handler error'
                raise UpRefused(
                    f"network proxy sent an oversized/malformed CONNECT "
                    f"response to {host}:{port}")
            line = resp.split(b"\r\n", 1)[0]
            # Parse the STATUS CODE, not a substring: 'HTTP/1.1 200' with
            # no reason phrase is valid, and ' 407 ' can appear in a
            # reason/header-like line. parts[1] is the numeric code.
            _parts = line.split()
            _code = _parts[1] if len(_parts) >= 2 else b""
            if _code != b"200":
                if _code == b"407":
                    _note_upstream_407(self.log, up)
                raise UpRefused(f"network proxy refused CONNECT to {host}:{port} "
                                f"({line.decode(errors='replace')[:80]})")
            server.settimeout(None)
            # a chatty proxy can push bytes right after the header
            # terminator — they are TUNNEL bytes (server -> client) and
            # used to be silently dropped (a truncated handshake the
            # client could never diagnose). Returned as (socket, tail);
            # _relay delivers the tail to the client first.
            tail = resp.split(b"\r\n\r\n", 1)[1]
            self.log.debug(f"{host}:{port} chained through network proxy {_masked_up(up)}")
            return server, tail
        except OSError:
            try:
                server.close()
            except OSError:
                pass
            raise

    # NOTE: the parameter is named `excl` (matching every caller, including
    # the test fakes); it is passed positionally in-tree
    def _tunnel_once(self, csock, host, port, strategy, first, excl=False,
                     force_no_frag=False, count_first=True, frag_size=None):
        # `host` dials; `site` is the name the bytes are attributed to. It is
        # DERIVED here (not passed in) so that every caller - and every test
        # stub - keeps its signature, and so the two can never disagree.
        site = _site_of(host, first)
        t0 = time.time()
        upstream_set = bool(str(getattr(self.cfg, "upstream_proxy", "") or "").strip())
        if upstream_set:
            # the CONNECT to the network proxy carries the hostname —
            # resolving it ourselves is wasted work
            ips = []
            dns_ms = 0.0
        else:
            try:
                ips = self._resolve_ips(host)
            except ResolveError:
                # re-raise unwrapped: DNS-level failures cannot be fixed by
                # re-fragmenting, so _tunnel must see them to skip the retries
                raise
            dns_ms = (time.time() - t0) * 1000
        t1 = time.time()
        up_tail = b""   # CONNECT-tail bytes (non-empty only when chaining)
        server = None   # every branch below either binds this or raises;
        # the explicit check after the branches is the visible narrowing
        upstream = str(getattr(self.cfg, "upstream_proxy", "") or "").strip()
        if upstream:
            # ADAPTATION: a DEAD network proxy must not kill the whole
            # session. When the circuit is open (_UP_FAIL_OPEN consecutive
            # network-level failures) and failover is on, skip the dead
            # proxy and go direct for this request; after the cooldown one
            # real attempt goes upstream again (half-open → success closes).
            # AN AUTHENTICATED UPSTREAM IS NEVER BYPASSED: user:pass@ means a
            # corporate proxy that REQUIRES the credentials. Going direct
            # there means every request leaves WITHOUT them - blocked, or
            # worse, unauthenticated traffic the network can see. Keep
            # retrying the proxy (the circuit still opens, so the retries
            # are fast) and say why.
            _needs_auth = "@" in upstream
            failover = bool(getattr(self.cfg, "upstream_failover", True)) \
                and not _needs_auth
            open_c = self._up_circuit_open()
            use_direct = failover and open_c
            if not use_direct:
                try:
                    server, up_tail = self._via_upstream(host, port)
                    self._up_ok()
                except UpRefused as exc:
                    # the proxy is ALIVE but refusing (auth/filter) — that
                    # is not dead-upstream evidence AND no direct fallback:
                    # a restricted network REQUIRES its proxy; going direct
                    # here would push filtered traffic into the open.
                    # REFUSED, NOT DEAD: remember THE HOSTNAME (a school's
                    # proxy filters by CONNECT target) and mark the failure
                    # so the ladder keeps the cached DNS answer and stops
                    # re-sending the same blocked CONNECT.
                    if "407" not in str(exc):
                        self._note_up_refused(host, port)
                    raise ConnectDead(
                        f"{host}:{port} through network proxy {_masked_up(upstream)}: {exc}"
                        + (" - the proxy requires AUTHENTICATION: enter it as "
                           "user:pass@host:port in Settings -> Upstream proxy "
                           "(a masked value in the field is not sent)"
                           if "407" in str(exc) else ""),
                        refused=True) from exc
                except OSError as exc:
                    # ONE COUNT PER CLIENT CONNECTION: the strategy loop
                    # calls _tunnel_once several times for the SAME
                    # connection, and every call used to increment the
                    # breaker. Three retries of one stubborn site could
                    # therefore open the circuit for EVERY site - on a
                    # restricted network that sends all traffic DIRECT,
                    # so unrelated sites "refuse for a while and work
                    # later" with nothing on screen explaining why.
                    if getattr(getattr(self, "_up_conn", None),
                                  "counted", False):
                        # ALREADY COUNTED: the connect itself is not retried
                        # here (ConnectDead stops the ladder), so the LAST
                        # resort and the adaptive round must still know the
                        # upstream is down and that failover is allowed.
                        # Returning the raw "circuit open" value stopped a
                        # dead-upstream connection dead after ONE attempt
                        # even with only 1 of 3 failures on the counter.
                        opened = (failover
                                  and (open_c or self._up_fail_n >= _UP_FAIL_OPEN))
                    else:
                        opened = self._up_net_fail()
                        try:
                            self._up_conn.counted = True
                        except AttributeError:
                            pass
                    if not (failover and (open_c or opened)):
                        # A CREDENTIALED PROXY IS NEVER BYPASSED (failover
                        # is off for it), but once its breaker is open the
                        # user is owed the one-time reason. This branch is
                        # the only one that runs for such a proxy: the
                        # general warning below belongs to the failover path.
                        if (_needs_auth and (open_c or opened)
                                and not self._up_failover_noted):
                            self._up_failover_noted = True
                            self.log.warn(
                                f"network proxy {_masked_up(upstream)} is "
                                "not answering ("
                                + str(self._up_fail_n) + " failed "
                                "attempts). It is configured WITH "
                                "credentials, so HookIP keeps using it "
                                "instead of bypassing it - check the "
                                "address/port in Settings, or that the "
                                "proxy is reachable from this network.")
                        # ConnectDead (not a plain OSError): the CONNECT to
                        # the network proxy died BEFORE any ClientHello
                        # byte, so a different fragmentation strategy
                        # cannot help — a plain OSError made _tunnel
                        # re-try all three strategies against a proxy that
                        # had just refused/timed out
                        raise ConnectDead(
                            f"{host}:{port} through network proxy {_masked_up(upstream)}: {exc}") from exc
                    use_direct = True
                    if not self._up_failover_noted:
                        self._up_failover_noted = True
                        self.log.warn(
                            f"network proxy {_masked_up(upstream)} "
                            "looks DEAD (" + str(self._up_fail_n)
                            + " failed attempts) - trying DIRECT "
                            "for " + str(int(_UP_COOLDOWN))
                            + "s per request until it answers again "
                            "(Settings -> Upstream proxy can turn "
                            "this off)")
            if use_direct:
                self.log.debug(
                    f"{host}:{port} upstream circuit open — direct attempt")
                try:
                    ips = self._resolve_ips(host)
                except ResolveError:
                    raise
                try:
                    server = self._connect_parallel(ips, port, timeout=3.0)
                except OSError as exc:
                    raise ConnectDead(
                        f"{host}:{port} could not connect directly (network "
                        f"proxy {_masked_up(upstream)} is dead too): {exc}") from exc
                up_tail = b""
        else:
            try:
                server = self._connect_with_alternates(host, ips, port, excl)
            except OSError as exc:
                kind = "timed out" if "timed out" in str(exc) else "refused/unreachable"
                extra = ""
                if _net_unreachable(exc):
                    # a network-unreachable DIRECT connect on a machine with
                    # no upstream configured is the signature of a restricted
                    # network whose proxy HookIP never detected (network
                    # changed while running: the re-detection reads OUR OWN
                    # registry values and can only ever find them gone)
                    extra = (" — this network may REQUIRE its own proxy; "
                             "stop and start HookIP to re-detect it, or "
                             "enter it in Settings → Upstream proxy")
                if _os_refused(exc):
                    # THE OS SAID NO - say so. A restrictive firewall makes
                    # this the ONLY error of the session, and
                    # 'refused/unreachable' reads like a dead site, so users
                    # went hunting for network problems. Name the cause,
                    # keep the trailing text every caller already parses,
                    # and say the one thing an admin-free user can do.
                    raise ConnectDead(
                        f"{host}:{port} {_refused_by_os_detail(exc)}; "
                        f"{len(ips)} address(es) tried. Allow HookIP.exe in "
                        "that firewall's app rules (or set it to 'ask' "
                        "instead of 'block'), then reconnect; {exc}"
                    ) from exc
                if _refused(exc):
                    # a REFUSAL is the app-visible "refused to connect"
                    # wording, not a timeout: name the cause precisely
                    # (SYN refused by the host/filter) so a log reader
                    # stops guessing.
                    raise ConnectDead(
                        f"{host}:{port} REFUSED the connection (the host "
                        f"answered RST on {len(ips)} address(es)) - the "
                        "server sent a reset before any handshake, so TLS "
                        f"never started; {exc}"
                        + _refusal_advice(upstream, port) + extra) from exc
                if _reset_by_peer(exc):
                    # RESET, not refusal: something answered and then killed
                    # the connection - the middlebox/DPI signature - so this
                    # message must not read like a closed port.
                    raise ConnectDead(
                        f"{host}:{port} connection RESET by the network "
                        f"({len(ips)} address(es) tried) - an intermediary "
                        "or the edge dropped the handshake; retries usually "
                        f"succeed; {exc}{extra}") from exc
                raise ConnectDead(
                    f"{host}:{port} could not connect ({len(ips)} address(es) "
                    f"tried, {kind}){extra}") from exc
        if server is None:
            # unreachable today (each branch binds or raises) — but a
            # future edit that skips both must fail HERE, not on a send
            raise ConnectDead(
                f"{host}:{port} could not connect (no path assigned)")
        conn_ms = (time.time() - t1) * 1000
        server.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # set when the upstream REFUSED this handshake for good (a non-DPI
        # TLS alert, or the silent-accept verdict): the relay must not let
        # the strategy loop retry the client's traffic elsewhere
        _terminal = False

        try:
            frag = (first[:1] == b"\x16") and not excl and not force_no_frag
            if frag:
                # frag_size=None keeps the user's configured size; the
                # ADAPTIVE path passes a SMALLER (stealthier) size after
                # DPI kills — 2 bytes is the hardest-to-fingerprint split
                size = self.cfg.fragment_size if frag_size is None else frag_size
                try:
                    chunks = tlsfrag.fragment(first, strategy, size)
                except Exception:  # noqa: BLE001 - a planner defect must not
                    # kill the tunnel. tlsfrag.fragment documents "never
                    # raises", but the _probe call above ALREADY guarded this
                    # same function ("fall back to the ladder") while the
                    # send path did not: any escaping error became an
                    # internal error and dropped the connection. The safest
                    # split without re-entering the planner is contiguous
                    # 2-byte pieces - lossless, and no piece can carry a
                    # hostname of 4+ chars whole (the same shape the chunk
                    # strategy at size 2 produces).
                    chunks = [first[i:i + 2]
                              for i in range(0, len(first), 2)] or [b""]
            elif first:
                chunks = [first]
            else:
                chunks = []
            t2 = time.time()
            try:
                for chunk in chunks:
                    server.sendall(chunk)
            except (ConnectionResetError, ConnectionAbortedError,
                    BrokenPipeError) as exc:
                # DPI resets are DETECTED, not string-matched: a reset while
                # the ClientHello is going out is the fingerprint-kill
                # signature (only when a hello was actually being sent)
                if first:
                    raise DpiReset(
                        f"{host}:{port} connection reset during ClientHello "
                        f"(possible DPI reset)") from exc
                raise

            if first:
                # Detect immediate RST/close (DPI kill) → propagate to caller
                # so the outer loop can retry with a different strategy.
                # (Any error here propagates — swallowing it would relay on a
                # dead socket instead of retrying.)
                try:
                    # adaptive probe wait: the full 1.5 s only while the
                    # host still answers; a host that has been silent
                    # for several connections gets 0.5 s (see
                    # _silent_streak).
                    quiet = self._silent_streak(host) >= 4
                    wait_s = 0.5 if quiet else 1.5
                    r, _, _ = select.select([server], [], [], wait_s)
                    probe_ms = (time.time() - t2) * 1000
                    if r:
                        self._note_reply(host)
                        # Peek a whole first flight, not just one byte:
                        # video/CDN fronts may send a ServerHello record
                        # and THEN an Alert rejecting the fragmented
                        # opening. Scanning record boundaries catches that;
                        # a raw single-byte check missed it and relayed the
                        # refusal to the browser.
                        probe = server.recv(4096, socket.MSG_PEEK)
                        if probe == b"":
                            raise DpiReset(
                                f"{host}:{port} server closed right after "
                                f"ClientHello (possible DPI reset)")
                        _alert = _tls_alert(probe)
                        if _alert is not None:
                            _level, _desc = _alert
                            # SNI rejections AND certificate verdicts both
                            # need the classified path below (the cert
                            # ones set cert=True instead of teaching the
                            # DPI memory).
                            if (_level == 2 and
                                    (_desc in _SNI_REJECT_ALERTS
                                     or _desc in _CERT_ALERTS)):
                                # EXPLICIT SNI/fragment rejection: the
                                # server or filter answered instead of
                                # dying, so this is evidence about the
                                # SPLIT, not a dead upstream - the raw last
                                # resort still runs.
                                _kind = _alert_kind(_desc)
                                if _kind == "sni":
                                    # HOSTNAME-LEVEL EVIDENCE: the filter
                                    # resolved our name (we got this far)
                                    # and refused the tunnel. Remember THE
                                    # HOSTNAME so a later connection uses
                                    # the ladder that worked here instead
                                    # of treating the port as DPI-hot.
                                    self._note_sni_reject(host, port,
                                                          f"TLS alert {_desc}")
                                    raise DpiReset(
                                        f"{host}:{port} server/filter "
                                        f"rejected the {strategy} handshake "
                                        f"with TLS alert {_desc} (possible "
                                        "SNI filtering)")
                                # CERTIFICATE verdict: the endpoint picked
                                # a certificate for our name and refused.
                                # Retrying the split can help ONE more time
                                # (raw), but recording it as a DPI kill for
                                # the host would make every later
                                # connection start stealthier for a reason
                                # that is not about fragmentation.
                                self._note_sni_reject(host, port,
                                                      f"certificate {_desc}")
                                raise DpiReset(
                                    f"{host}:{port} rejected the "
                                    f"{strategy} handshake with TLS alert "
                                    f"{_desc} (certificate for this "
                                    "hostname refused - not a DPI reset)",
                                    cert=True)
                                
                            # TERMINAL REJECTION: the server did
                            # not die - it answered and refused. A
                            # retry must close the client too, not
                            # re-send its traffic into a new tunnel.
                            _terminal = True
                            _exc_term = UpstreamDied(
                                f"{host}:{port} server rejected the "
                                f"{strategy} handshake with a TLS alert "
                                f"(level {_level}, description {_desc})",
                                terminal=True)
                            # TERMINAL travels WITH the exception: the
                            # strategy loop must stop, not re-send this
                            # client's hello to a server that already
                            # answered "no" (it used to replay the whole
                            # ladder, 4-5 more handshakes, against the
                            # refusal it had just been given).
                            raise _exc_term
                    else:
                        self._bump_silent(host)
                        if quiet:
                            # REPEATED silence: fail fast instead of
                            # paying 1.5 s on every retry of a host that
                            # never answers (Steam's 'failed talking to
                            # cm (timeout/neterror)' storm). The
                            # strategies loop still re-tries - with a
                            # shorter wait.
                            # TERMINAL: the upstream ACCEPTED and then
                            # refused to speak - a retry would re-send the
                            # client's data into a fresh tunnel while the
                            # client still waits on this one.
                            _terminal = True
                            raise ConnectDead(
                                f"{host}:{port} accepted the connection "
                                "but sent nothing back (the app's own "
                                "connect timeout is what reports this "
                                "as refused/unreachable) "
                                f"({self._silent_streak(host)} silent "
                                "connections in a row)", silent=True)
                except (ConnectionResetError, ConnectionAbortedError,
                        BrokenPipeError) as exc:
                    raise DpiReset(
                        f"{host}:{port} connection reset during ClientHello "
                        f"(possible DPI reset)") from exc
            else:
                probe_ms = 0.0
        except OSError:
            try:
                server.close()
            except OSError:
                pass
            raise
        # detailed per-connection tunnel record (DEBUG + diagnostics)
        total_ms = (time.time() - t0) * 1000
        nseg = len(chunks) if frag else 0
        self.log.debug(
            f"{host}:{port} tunnel up via {strategy} in {total_ms:.0f}ms "
            f"(dns {dns_ms:.0f}ms · connect {conn_ms:.0f}ms · "
            f"{nseg} fragment{'s' if nseg != 1 else ''} · "
            f"hello-probe {probe_ms:.0f}ms)")
        with self._detail_lock:
            if len(self._tunnel_detail) > 256:
                self._tunnel_detail.clear()
            self._tunnel_detail[host] = (strategy, dns_ms, conn_ms, nseg, total_ms)
        try:
            self._relay(csock, server, host, initial_up=len(first),
                        count_first=count_first, initial_down=up_tail,
                        tunnel_failed=_terminal, site=site)
        except BaseException:
            # FIX: the _relay call sat outside the close-on-error guard —
            # an exception leaked the upstream socket
            try:
                server.close()
            except OSError:
                pass
            raise
        return server

    def _relay(self, csock, server, host, initial_up=0, count_first=True,
               initial_down=b"", tunnel_failed=False, site=None):
        # host is the dialed address; site is the name the bytes are
        # attributed to (see _tunnel_once).
        if site is None:
            site = host
        # MOVE THE CONNECTION BOOKING ONTO THE SITE. conn_open() counted this
        # connection against the CONNECT address, before the ClientHello
        # revealed the site; some paths (raw-first) return straight into the
        # relay without ever running the rename in _tunnel. Doing it here -
        # the one place bytes are attributed - guarantees the count and the
        # bytes always land on the same row, and leaves no phantom IP row.
        self.stats.rename(host, site)
        # tunnel_failed: the upstream already REJECTED this handshake
        # (a non-DPI TLS alert, the silent-accept path) - nothing the
        # client sends now belongs to a live request. Retrying such a
        # connection with another strategy RE-SENT the client's next
        # bytes into a new upstream while the client kept waiting for the
        # refused socket: a duplicate request / half-applied login.
        # (Diagnosis only: the bytes still flow so the client sees the
        # server's own error.)
        # initial_up: bytes already pushed upstream before relay started
        # (the ClientHello). Without counting them, a clean FIN right
        # after the handshake read as outcome 'ok' and UpstreamDied never
        # fired — and the first flight was missing from the stats.
        # count_first: whether initial_up belongs in the stats. A retry
        # attempt after UpstreamDied re-sends the SAME captured first
        # flight — counting it again double-counted the upload stats,
        # while the DETECTION must always see it (a retry whose ClientHello
        # was sent but got nothing back is still 'died mid-handshake').
        sent = initial_up          # detection counter (always counts)
        up = initial_up if count_first else 0
        down = len(initial_down)   # CONNECT-tail bytes came from upstream
        down_progress = bool(initial_down)   # ...so that IS progress
        if initial_down:
            try:
                csock.sendall(initial_down)
            except OSError:
                pass                # client already gone — relay ends below
        started = time.time()
        sockets = [csock, server]
        _set_keepalive(csock)
        _set_keepalive(server)
        outcome = "ok"
        # HALF-CLOSE STATE: a client that closes its WRITE side has not
        # said "stop" - it has said "my request is complete". Closing both
        # sockets here is what made some HTTP/1.0-style clients and apps
        # that delimit a body by FIN hang until their own timeout (the
        # server never saw the end of the request, so it never answered).
        drain_deadline = 0.0
        try:
            while self.running:
                if drain_deadline and time.time() > drain_deadline:
                    break
                r, _, _ = select.select(sockets, [], [], 30)
                if not r:
                    continue
                stop = False
                _retry_select = False
                for s in r:
                    peer = server if s is csock else csock
                    try:
                        data = s.recv(65536)
                    except (OSError, ConnectionError):
                        # upstream dying here is a real failure; the client
                        # quitting is the client's own choice
                        outcome = "server" if s is server else "client"
                        stop = True
                        break
                    if not data:
                        if s is server:
                            # request sent but zero bytes ever came back and
                            # the upstream closed → died mid-handshake;
                            # anything else is a normal end of stream
                            outcome = "server" if (sent and not down_progress) \
                                else "ok"
                            try:
                                csock.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            stop = True
                            break
                        # CLIENT HALF-CLOSE: forward the FIN upstream (the
                        # server needs it to know the request ended) and
                        # keep relaying the RESPONSE until the server is
                        # done, bounded so a silent upstream cannot pin the
                        # handler thread.
                        outcome = "client"
                        try:
                            server.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        sockets = [x for x in sockets if x is not csock]
                        drain_deadline = time.time() + 10.0
                        _retry_select = True
                        break
                    try:
                        peer.sendall(data)
                    except OSError:
                        outcome = "client" if peer is csock else "server"
                        stop = True
                        break
                    if s is csock:
                        sent += len(data)
                        up += len(data)
                    else:
                        down += len(data)
                        # PROGRESS LATCH: something real came back (TLS
                        # record length > 1). The retry classifier below
                        # uses this instead of the 4 KB heuristic, which
                        # let a small-but-established exchange be treated
                        # as a mid-HANDSHAKE death and DUPLICATED on
                        # retry (the exact "upstream cut mid-transfer" a
                        # user sees as a broken download).
                        if len(data) > 1:
                            down_progress = True
                if stop:
                    break
                if _retry_select:
                    continue        # one direction ended; watch the other
        finally:
            self.stats.add(site, up=up, down=down)
            self.log.debug(
                f"{host} relay closed after {time.time()-started:.1f}s "
                f"({up} B up, {down} B down) [{outcome}]")
        if outcome == "server" and not down_progress and not tunnel_failed:
            # let the strategy loop retry — a mid-HANDSHAKE reset can be
            # defeated by a different fragmentation pattern. (A mid-transfer
            # death must NOT be retried: requests may already have been
            # processed upstream and a retry would duplicate them.)
            raise UpstreamDied(
                f"{host} upstream died mid-connection "
                f"({up} B sent, {down} B received back)")
        if outcome == "server":
            # ESTABLISHED KEEP-ALIVE CLOSES ARE NOT FAILURES: Edge/Teams/
            # Live HTTP/2 servers RST their idle sockets after ~2 minutes
            # (the new log showed exactly that: 124-127 s, data both ways,
            # then a reset). Treating each as a WARN made the app look
            # broken while the browser had already reconnected. Only
            # short/early server deaths — the actual mid-transfer aborts —
            # stay WARN.
            age = max(0.0, time.time() - started)
            if age >= 30.0 and down >= 4096 and up >= 1024:
                self.log.debug(
                    f"{host} upstream closed an established connection "
                    f"after {age:.0f}s ({down} B down) - normal "
                    "keep-alive/HTTP2 close")
                return outcome
            # SHORT-EXCHANGE CLOSE IS NOT A CUT: a small response followed
            # by the server's FIN/RST is how Delivery Optimization's
            # arrayNNN.prod.do.dsp.mp.microsoft.com endpoints work (the
            # user's log: six different array hosts, ~3 KB each, instantly
            # closed). Windows health probes and HTTP/1.0-style servers do
            # the same. There is no Content-Length in a raw TLS tunnel to
            # prove truncation, so a sub-4 KB exchange is normal end of
            # stream; only larger partial transfers stay WARN-worthy.
            # (a bare TLS fragment from a cut connection is 1 byte, which
            # the progress latch already excludes from the retry path)
            if not down_progress or (down < 4096 and up < 4096):
                self.log.debug(
                    f"{host} upstream closed after a short exchange "
                    f"({down} B down) - normal end of stream")
                return outcome
            if host.endswith(".prod.do.dsp.mp.microsoft.com"):
                # Delivery Optimization deliberately closes these array
                # endpoints after a tiny response; no retry, no WARN.
                self.log.debug(
                    f"{host} Delivery Optimization close after {down} B "
                    "down - normal")
                return outcome
            key = host
            now_s = time.time()
            # shared dict mutated from many handler threads — under
            # _state_lock like the rest
            with self._state_lock:
                if len(self._cut_seen) > 500:
                    self._cut_seen.clear()
                # ONE warning per host per 10 min, not per 30 s: the
                # user's log showed 66 'upstream cut' WARNs in 40 min
                # (Teams/Edge HTTP/2 servers resetting idle sockets) —
                # the repeated ones stayed scary long after the first.
                # Every cut still appears at DEBUG (with the byte count).
                cut_recent = now_s - self._cut_seen.get(key, 0) <= 600
                if not cut_recent:
                    self._cut_seen[key] = now_s
                # session-wide repeat count per host: the user's exported
                # log showed the SAME host (Teams/webroot) cut every few
                # minutes for hours — 17 identical warns with no hint what
                # is doing the cutting. Every cut is still logged (each is
                # a real event), but from the 3rd one the message names
                # the actual suspect: the network or security software
                # resetting long-lived connections.
                if len(self._cut_n) > 2000:      # marathon-session bound:
                    self._cut_n.clear()          # counts restart, the hint
                                                 # re-learns after 3 more
                self._cut_n[key] = self._cut_n.get(key, 0) + 1
                cut_n = self._cut_n[key]
            hint = (f" — cut {cut_n}× this session; the network or a "
                    "security product is resetting long connections "
                    "(antivirus HTTPS scanning, captive/filtered Wi-Fi)"
                    if cut_n >= 3 else "")
            if not cut_recent:
                self.log.warn(f"{host} upstream cut the connection mid-transfer "
                              f"({down} B received before the cut){hint}")
            else:
                self.log.debug(f"{host} upstream cut mid-transfer "
                               f"({down} B) — repeat within 10 min, suppressed")
        return outcome

    # ------------------------------------------------------------------
    def _plain_http(self, csock, head, method, target, headers):
        # absolute-URI form: http://host/path[?query]
        _split = _split_absolute_target(target)
        if _split is None:
            # count it so conn_close() stays balanced (otherwise 'Active now'
            # would drift negative on malformed requests)
            self.stats.conn_open("(malformed request)")
            csock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            raise ValueError(f"non-absolute URI target: {target[:80]}")
        _scheme, hostport, _tail = _split
        if _scheme != "http":
            # A proxy request-target may be absolute-form, but this handler
            # speaks plain HTTP to the origin. An 'https://' or 'ftp://'
            # target used to be dialled as origin HTTP on port 80 (the
            # scheme was parsed and then ignored). Reject it instead.
            self.stats.conn_open("(malformed request)")
            csock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            raise ValueError(f"unsupported URI scheme: {_scheme[:20]}")
        host, port = _parse_hostport(hostport, 80)
        if not 1 <= port <= 65535:
            # count it like the malformed-URI path above: _handle has
            # already set opened=True, so conn_close would otherwise
            # decrement a connection that was never counted (the comment
            # claimed balance; the counter actually went negative)
            self.stats.conn_open("(invalid port)")
            csock.sendall(b"HTTP/1.1 400 Bad Request\r\n"
                          b"Connection: close\r\n\r\n")
            raise ValueError("invalid port")
        host = host.strip("[]").lower()
        if not _valid_authority_host(host):
            self.stats.conn_open("(malformed request)")
            csock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            raise ValueError(f"malformed URI host: {host[:80]!r}")
        if _is_self_target(host, port, getattr(self.cfg, "port", 0)):
            self.stats.conn_open(host)
            try:
                csock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n"
                              b"Connection: close\r\n"
                              b"X-HookIP-Refused: self\r\n\r\n")
            except OSError:
                pass
            raise ConnectDead(
                f"{host}:{port} is HookIP's own proxy port "
                "(self-connection refused)")
        self.stats.conn_open(host)
        # The authority was split off at the first '/', '?' or '#', so
        # 'http://host?x=1' keeps its query in the origin-form path
        # ('/?x=1') instead of looking up a hostname literally containing
        # '?x=1'. A fragment is never sent to the origin: strip it.
        if _tail.startswith("/"):
            path = _tail
        elif _tail.startswith("?"):
            path = "/" + _tail
        else:
            path = "/"
        _hash = path.find("#")
        if _hash >= 0:
            path = path[:_hash] or "/"
        upstream = str(getattr(self.cfg, "upstream_proxy", "") or "").strip()
        # ADAPTATION: same dead-upstream circuit as the CONNECT path —
        # when the network's proxy is down, plain HTTP falls back to a
        # direct rebuild instead of 502-ing every request for 20 s
        # SAME RULE as the CONNECT path: an upstream that carries
        # credentials is REQUIRED - going direct would drop the auth and
        # leave the network filtering it (or seeing it unauthenticated).
        failover = (bool(getattr(self.cfg, "upstream_failover", True))
                    and "@" not in upstream)
        open_c = self._up_circuit_open() if upstream else False
        use_up = bool(upstream) and not (failover and open_c)
        server = None
        if upstream and not use_up:
            self.log.debug(
                f"{host} upstream circuit open — direct rebuild attempt")
        if use_up:
            # plain HTTP through the network's own proxy: a proxy request IS
            # the original absolute-URI head — forward it verbatim
            try:
                server = self._via_upstream_plain()
                self._up_ok()
            except UpRefused:
                # alive but refusing — not circuit evidence, no fallback
                try:
                    csock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                raise
            except OSError:
                opened = self._up_net_fail()
                if not (failover and (open_c or opened)):
                    try:
                        csock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    except OSError:
                        pass
                    raise
                if not self._up_failover_noted:
                    self._up_failover_noted = True
                    self.log.warn(
                        f"network proxy {_masked_up(upstream)} looks DEAD "
                        "(" + str(self._up_fail_n) + " failed attempts) — "
                        "trying DIRECT for " + str(int(_UP_COOLDOWN)) + "s "
                        "per request until it answers again (Settings → "
                        "Upstream proxy can turn this off)")
                use_up = False          # fall through to the direct rebuild
            else:
                server.settimeout(30)
        if use_up:
            # header lines come from the HEAD ONLY — the buffer also
            # holds the start of the body, and splitting the whole blob
            # duplicated body lines (then appended the body again)
            sep = head.find(b"\r\n\r\n")
            sep = len(head) if sep < 0 else sep
            body = head[sep + 4:]
            out = [l for l in head[:sep].split(b"\r\n")
                   if l and not l.lower().startswith((b"proxy-connection:",
                                                      b"proxy-authorization:"))]
            payload = b"\r\n".join(out)
            # same Host rule as the direct rebuild: an HTTP/1.1
            # absolute-URI request without Host must not reach the
            # upstream proxy bare
            if not any(l.lower().startswith(b"host:") for l in out):
                payload += b"\r\nHost: " + _host_header(
                    host, port).encode("latin1")
            # upstream credentials: injected as Proxy-Authorization (the
            # client's own proxy-auth header was stripped above — the
            # request now carries HookIP's configured credentials, which
            # never appear in any log). On its OWN line: a bare append
            # used to glue it onto the previous header
            # ('Connection: closeProxy-Authorization: …' — one header the
            # proxy read as a mangled Connection value, auth lost).
            _auth = _upstream_auth_header(upstream).rstrip(b"\r\n")
            if _auth:
                payload += b"\r\n" + _auth
            # NO Content-Length pre-read here: a client that sent
            # 'Expect: 100-continue' withholds its body until it sees an
            # interim response — pre-reading stalled the request for 30 s.
            # The relay loop below streams the rest of the body upstream.
            if server is None:      # unreachable (use_up bound it above);
                raise OSError(      # hard stop instead of a send on None
                    f"{host}:{port} no upstream connection to send on")
            server.sendall(payload + b"\r\n\r\n" + body)
        else:
            ips = self._resolve_ips(host)
            try:
                server = self._connect_with_alternates(host, ips, port)
            except OSError as exc:
                try:
                    csock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
                # the plain-HTTP path used to re-raise the bare
                # 'all N addresses failed' message — the ONLY unprefixed
                # connect error in the log ('messages are host:port-
                # complete by design'); the user's log showed dozens of
                # unattributable 10051 WARNs from this exact spot
                raise OSError(f"{host}:{port} {exc}") from exc
            server.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            server.settimeout(30)
            # PASS THE HEAD THROUGH AS SENT. The old rebuild parsed the
            # headers into a dict and re-serialized them lowercased and
            # merged — duplicate Cookie lines, header-name casing and
            # order were rewritten on every plain-HTTP request. Keep the
            # original line bytes (and original method/version spelling),
            # changing ONLY what a forward proxy must change:
            #   * the request target becomes origin-form (the absolute
            #     URI was only for the proxy),
            #   * Proxy-Connection / Proxy-Authorization are removed,
            #   * Host is supplied if the client omitted it (RFC 7230),
            #   * Connection is replaced with close (or Upgrade) because
            #     this relay handles one request per client connection.
            # Body bytes are forwarded untouched below.
            _raw_head = head.partition(b"\r\n\r\n")[0]
            _raw_lines = _raw_head.split(b"\r\n")
            _req_parts = (_raw_lines[0].split(b" ") if _raw_lines
                          else [b"", b"", b""])
            _raw_method = (_req_parts[0] if _req_parts and _req_parts[0]
                           else method.encode("latin1"))
            _raw_ver = (_req_parts[2] if len(_req_parts) >= 3
                        and _req_parts[2] else b"HTTP/1.1")
            out = [_raw_method + b" " + path.encode("latin1", "replace")
                   + b" " + _raw_ver]
            have_host = False
            upgrade = False
            for _line in _raw_lines[1:]:
                if b":" not in _line:
                    continue
                _name, _, _val = _line.partition(b":")
                _lname = _name.strip().lower()
                if _lname in (b"proxy-connection", b"proxy-authorization"):
                    continue
                if _lname == b"connection":
                    continue
                if _lname == b"host":
                    have_host = True
                if _lname == b"upgrade" and _val.strip():
                    upgrade = True
                out.append(_line)
            if not have_host:
                out.append(b"Host: " + _host_header(host, port).encode("latin1"))
            # WEBSOCKET / PROTOCOL UPGRADE: a client that asked for an
            # upgrade (Steam CM's plain ws, many app websockets) MUST
            # reach the server with a Connection header that says Upgrade.
            out.append(b"Connection: Upgrade" if upgrade
                       else b"Connection: close")
            # forward whatever body bytes are already buffered; the
            # relay loop below streams the rest (a client that sent
            # 'Expect: 100-continue' withholds its body until it sees an
            # interim response — the pre-read loop stalled 30 s here too)
            sep = head.find(b"\r\n\r\n")
            sep = len(head) if sep < 0 else sep
            body = head[sep + 4:]
            server.sendall(b"\r\n".join(out) + b"\r\n\r\n" + body)
        if server is None:
            # unreachable today (both branches bind or raise); a future
            # edit that skips both must fail HERE, not on a send
            raise OSError(f"{host}:{port} no connection to relay on")
        # ESTABLISHED IS NOT HANDSHAKING: the 30 s timeout belongs to the
        # connect/request phase. Left in place, a socket.timeout (an
        # OSError) reachable the relay loop aborted the connection after
        # 30 quiet seconds - a game lobby long-poll, a matchmaking queue,
        # a chunked download between packets. Plain-HTTP console and
        # launcher endpoints do exactly that on a filtered/parental
        # network, which is where "game connections keep interrupting"
        # came from. The TLS path always cleared it here; plain HTTP did
        # not. Liveness is TCP keep-alive (SO_KEEPALIVE) instead.
        try:
            csock.settimeout(None)
            server.settimeout(None)
        except OSError:
            pass
        # relay response until close
        up = down = 0
        client_eof = False
        client_eof_at = 0.0
        try:
            while True:
                watch = [server] if client_eof else [server, csock]
                r, _, _ = select.select(watch, [], [], 30)
                if not r:
                    # 30 s of complete silence on BOTH ends: keep waiting
                    # (same policy as _relay) — a slow server pausing mid-
                    # response used to be answered with a silent close and
                    # an 'empty reply' on the client
                    if client_eof and \
                            time.time() - client_eof_at >= 20.0:
                        # a client that HALF-CLOSED still reads the
                        # response — give the server a bounded window to
                        # finish before giving up on it
                        return server
                    continue
                for s in r:
                    try:
                        data = s.recv(65536)
                    except (OSError, ConnectionError):
                        if s is csock:
                            # client reset mid-relay — its own choice,
                            # end quietly instead of failing the request
                            return server
                        raise            # server-side: as before
                    if not data:
                        if s is csock:
                            # HALF-CLOSE: some clients shutdown their
                            # write side after the request and still read
                            # the response. Tearing both sides down here
                            # dropped that response (a game downloader saw
                            # an 'empty reply' / refused transfer). Forward
                            # the FIN and keep relaying answers (bounded by
                            # the 20 s grace above).
                            client_eof = True
                            client_eof_at = time.time()
                            try:
                                server.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            continue
                        return server
                    other = csock if s is server else server
                    try:
                        other.sendall(data)
                    except (OSError, ConnectionError):
                        if other is csock:
                            return server   # client gone — quiet
                        raise
                    if s is server:
                        down += len(data)
                    else:
                        up += len(data)
        finally:
            self.stats.add(host, up=up, down=down)
            try:
                server.close()
            except OSError:
                pass
        return server
